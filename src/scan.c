/* Decode all instructions, then require consistent stack heights at joins.
   Modes:
     SCAN_T1 (0): read-only T1 runtime (no SSTORE, no external calls, refusals 128..132).
     SCAN_INIT (1): creation loader (CODECOPY, single refusal 128).
     SCAN_T6 (2): standalone T6 verifier (no SLOAD/SSTORE/external calls, <=1 SHA3, refusals 128/139).
     SCAN_T1_VERIFIED (3): verified write-capable T1 (pinned STATICCALL to nonzero verifier,
                           all SSTOREs dominated by T6 acceptance + WATCH_STOP==0 + EFFECT!=0,
                           refusals 128..132 and 139). */
#include "docket_evm.h"
#include "keccak.h"
#include <stdlib.h>
#include <string.h>

typedef struct {
  unsigned char op, pop, push, size;
  unsigned jump;
  int height;
  int gate;
} Insn;

static int refusal(const unsigned char *b, size_t n, const Insn *v, size_t end, int mode, size_t *bad_proof_out) {
  if (end < 6 || v[end-5].op != 0x52 ||
      v[end-4].op != 0x60 || b[end-3] != 1 ||
      v[end-2].op != 0x60 || b[end-1] != 31) return 0;
  size_t zero = end-6;
  if (v[zero].op != 0x5f) {
    if (!zero || v[zero-1].op != 0x60 || b[zero]) return 0;
    --zero;
  }
  if (zero < 2) return 0;
  if (mode == SCAN_INIT) return v[zero-2].op == 0x60 && b[zero-1] == BAD_INPUT;
  size_t label = zero-1;
  if (v[label].op != 0x5b || v[label-1].op != 0x56) return 0;
  unsigned seen = 0;
  for (size_t i = 0; i < n; i += v[i].size) {
    if ((v[i].op != 0x56 && v[i].op != 0x57) || v[i].jump != label) continue;
    if (v[i].op != 0x56 || i < 5 || v[i-5].op != 0x60) return 0;
    unsigned code = b[i-4];
    if (mode == SCAN_T1) {
      if (code < BAD_INPUT || code > RESOURCE) return 0;
      seen |= 1u << (code - BAD_INPUT);
    } else if (mode == SCAN_T6) {
      if (code != BAD_INPUT && code != BAD_PROOF) return 0;
      seen |= code == BAD_INPUT ? 1u : 2u;
    } else if (mode == SCAN_T1_VERIFIED) {
      if (code >= BAD_INPUT && code <= RESOURCE) {
        seen |= 1u << (code - BAD_INPUT);
      } else if (code == BAD_PROOF) {
        if (i < 6 || v[i-6].op != 0x5b) return 0;
        if (bad_proof_out) *bad_proof_out = i - 6;
        seen |= 1u << 5;
      } else return 0;
    } else return 0;
  }
  if (mode == SCAN_T1) return seen == (1u << (RESOURCE - BAD_INPUT + 1)) - 1;
  if (mode == SCAN_T6) return seen == 3u;
  return seen == 63u;
}

static int decode(const unsigned char *b, size_t n, int mode, Insn *v, size_t *bad_proof_out, unsigned *sstore_cnt, unsigned *scall_cnt) {
  unsigned char trap[32];
  keccak256((const unsigned char *)"Trap()", 6, trap);
  size_t prev = n, end = n;
  unsigned reverts = 0, returns = 0, sha3s = 0;
  *sstore_cnt = 0;
  *scall_cnt = 0;
  for (size_t i = 0; i < n;) {
    Insn *s = v + i;
    s->height = -1;
    s->gate = -1;
    s->op = b[i];
    s->size = 1;
    if (s->op >= 0x5f && s->op <= 0x7f) {
      s->size += s->op - 0x5f;
      if (s->size > n - i) return 0;
      if (s->size == 5 && (!memcmp(b + i + 1, trap, 4) || !memcmp(b + i + 1, "\x4e\x48\x7b\x71", 4))) return 0;
      s->push = 1;
    } else switch (s->op) {
    case 0x01: case 0x02: case 0x03: case 0x10: case 0x11: case 0x14:
    case 0x16: case 0x17: case 0x18: case 0x1b: case 0x1c:
      s->pop = 2; s->push = 1; break;
    case 0x20:
      s->pop = 2; s->push = 1; ++sha3s; break;
    case 0x08: case 0x09: /* ADDMOD, MULMOD: T6 prime field arithmetic */
      if (mode != SCAN_T6) return 0;
      s->pop = 3; s->push = 1; break;
    case 0x19: /* NOT */
      if (mode != SCAN_T6) return 0;
      s->pop = 1; s->push = 1; break;
    case 0x1a: /* BYTE */
      if (mode != SCAN_T6) return 0;
      s->pop = 2; s->push = 1; break;
    case 0x15: case 0x35: case 0x51:
      s->pop = 1; s->push = 1; break;
    case 0x54: /* SLOAD */
      if (mode == SCAN_T6) return 0;
      s->pop = 1; s->push = 1; break;
    case 0x55: /* SSTORE: only verified T1 */
      if (mode != SCAN_T1_VERIFIED) return 0;
      s->pop = 2; ++(*sstore_cnt); break;
    case 0x34: case 0x36: s->push = 1; break;
    case 0x30: case 0x3d: case 0x46: case 0x5a: /* ADDRESS, RETURNDATASIZE, CHAINID, GAS */
      if (mode != SCAN_T1_VERIFIED) return 0;
      s->push = 1; break;
    case 0x37: case 0x39:
      if ((s->op == 0x39) != (mode == SCAN_INIT)) return 0;
      s->pop = 3; break;
    case 0x52: s->pop = 2; break;
    case 0x53: /* MSTORE8 */
      if (mode != SCAN_T6 && mode != SCAN_T1_VERIFIED) return 0;
      s->pop = 2; break;
    case 0x56: case 0x57:
      if (prev == n || b[prev] != 0x61) return 0;
      s->jump = b[prev + 1] * 256u + b[prev + 2];
      if (s->jump >= n) return 0;
      s->pop = s->op == 0x56 ? 1 : 2;
      break;
    case 0x5b: break;
    case 0x80: s->pop = 1; s->push = 2; break;
    case 0x90: /* SWAP1 */
      if (mode != SCAN_T6) return 0;
      s->pop = 2; s->push = 2; break;
    case 0x91: /* SWAP2 */
      if (mode != SCAN_T6) return 0;
      s->pop = 3; s->push = 3; break;
    case 0xfa: /* STATICCALL */
      if (mode != SCAN_T1_VERIFIED) return 0;
      s->pop = 6; s->push = 1; ++(*scall_cnt); break;
    case 0xf3: s->pop = 2; ++returns; break;
    case 0xfd:
      end = i;
      s->pop = 2; ++reverts; break;
    default: return 0;
    }
    prev = i;
    i += s->size;
  }
  if (mode == SCAN_T6 && sha3s > 1) return 0;
  if (mode == SCAN_T1_VERIFIED && (*scall_cnt != 1 || *sstore_cnt == 0)) return 0;
  return reverts == 1 && returns > 0 && refusal(b, n, v, end, mode, bad_proof_out);
}

/* Match exact pinned T6 STATICCALL + acceptance checks + WATCH_STOP/EFFECT checks.
   Returns 1 and sets gate1_pc / gate2_pc on exact match, else 0. */
static int verify_t6_gate(const unsigned char *b, size_t n, const Insn *v,
                          const unsigned char verifier[20], size_t bad_proof,
                          size_t *gate1_pc, size_t *gate2_pc) {
  size_t sc = n;
  for (size_t i = 0; i < n; i += v[i].size)
    if (v[i].op == 0xfa) { sc = i; break; }
  if (sc == n || sc < 39) return 0;
  /* Preceded by PUSH0; PUSH2 T6_RET; MSTORE; PUSH1 1; PUSH2 T6_RET; ...; PUSH20 verifier; GAS; STATICCALL */
  if (v[sc - 39].op != 0x5f || v[sc - 38].op != 0x61 || b[sc - 37] != 0x05 || b[sc - 36] != 0xa0 ||
      v[sc - 35].op != 0x52 || v[sc - 34].op != 0x60 || b[sc - 33] != 1 ||
      v[sc - 32].op != 0x61 || b[sc - 31] != 0x05 || b[sc - 30] != 0xa0 ||
      v[sc - 22].op != 0x73 || memcmp(b + sc - 21, verifier, 20) != 0 || v[sc - 1].op != 0x5a)
    return 0;
  /* Check 1: ISZERO; PUSH2 bad_proof; JUMPI */
  size_t p = sc + 1;
  if (p + 5 > n || v[p].op != 0x15 || v[p + 1].op != 0x61 || v[p + 4].op != 0x57 || v[p + 4].jump != bad_proof)
    return 0;
  p += 5;
  /* Check 2: RETURNDATASIZE; PUSH1 1; EQ; ISZERO; PUSH2 bad_proof; JUMPI */
  if (p + 9 > n || v[p].op != 0x3d || v[p + 1].op != 0x60 || b[p + 2] != 1 ||
      v[p + 3].op != 0x14 || v[p + 4].op != 0x15 || v[p + 5].op != 0x61 ||
      v[p + 8].op != 0x57 || v[p + 8].jump != bad_proof)
    return 0;
  p += 9;
  /* Check 3: PUSH2 T6_RET; MLOAD; PUSH1 248; SHR; PUSH1 1; EQ; ISZERO; PUSH2 bad_proof; JUMPI */
  if (p + 15 > n || v[p].op != 0x61 || b[p + 1] != 0x05 || b[p + 2] != 0xa0 ||
      v[p + 3].op != 0x51 || v[p + 4].op != 0x60 || b[p + 5] != 248 ||
      v[p + 6].op != 0x1c || v[p + 7].op != 0x60 || b[p + 8] != 1 || v[p + 9].op != 0x14 ||
      v[p + 10].op != 0x15 || v[p + 11].op != 0x61 || v[p + 14].op != 0x57 || v[p + 14].jump != bad_proof)
    return 0;
  p += 15;
  *gate1_pc = p;
  /* Gate 1 -> Gate 2:
     PUSH1 WATCH_STOP (32); MLOAD; PUSH2 ret_ok; JUMPI;
     PUSH2 EFFECT (352); MLOAD; ISZERO; PUSH2 ret_ok; JUMPI; */
  if (p + 7 > n || v[p].op != 0x60 || b[p + 1] != WATCH_STOP || v[p + 2].op != 0x51 ||
      v[p + 3].op != 0x61 || v[p + 6].op != 0x57)
    return 0;
  size_t ret_ok = v[p + 6].jump;
  p += 7;
  if (p + 9 > n || v[p].op != 0x61 || b[p + 1] != 1 || b[p + 2] != 96 ||
      v[p + 3].op != 0x51 || v[p + 4].op != 0x15 || v[p + 5].op != 0x61 ||
      v[p + 8].op != 0x57 || v[p + 8].jump != ret_ok)
    return 0;
  p += 9;
  *gate2_pc = p;
  return p < n && v[*gate1_pc].op != 0x5b && v[*gate2_pc].op != 0x5b;
}

static int join_state(Insn *v, unsigned *work, size_t *top, size_t n, unsigned i, int h, int g) {
  if (i >= n || !v[i].size) return 0;
  if (v[i].height >= 0) {
    if (v[i].height != h) return 0;
    if (g < v[i].gate) {
      v[i].gate = g;
      work[(*top)++] = i;
    }
    return 1;
  }
  v[i].height = h;
  v[i].gate = g;
  work[(*top)++] = i;
  return 1;
}

static int scan_internal(const unsigned char *b, size_t n, int mode, const unsigned char *verifier, unsigned *max) {
  if (!n || n > ASM_RUNTIME_MAX) return 0;
  if (mode == SCAN_T1_VERIFIED) {
    if (!verifier) return 0;
    unsigned nz = 0;
    for (unsigned i = 0; i < 20; i++) nz |= verifier[i];
    if (!nz) return 0;
  }
  Insn *v = calloc(n, sizeof *v);
  unsigned *work = malloc(4 * n * sizeof *work);
  size_t bad_proof = n, gate1 = n, gate2 = n;
  unsigned sstore_cnt = 0, scall_cnt = 0;
  int ok = v && work && decode(b, n, mode, v, &bad_proof, &sstore_cnt, &scall_cnt);
  if (ok && mode == SCAN_T1_VERIFIED)
    ok = verify_t6_gate(b, n, v, verifier, bad_proof, &gate1, &gate2);
  size_t top = 0;
  unsigned peak = 0;
  if (ok) ok = join_state(v, work, &top, n, 0, 0, 0);
  while (ok && top) {
    unsigned i = work[--top];
    Insn s = v[i];
    int h = s.height - s.pop + s.push;
    int g = s.gate;
    if (s.height < s.pop || h > 1024) { ok = 0; break; }
    if ((unsigned)h > peak) peak = (unsigned)h;
    if (s.op == 0x55 && g < 2) { ok = 0; break; }
    if (s.op == 0xf3 || s.op == 0xfd) {
      ok = h == 0;
      continue;
    }
    if (s.op == 0x56 || s.op == 0x57) {
      ok = v[s.jump].op == 0x5b && join_state(v, work, &top, n, s.jump, h, g);
      if (s.op == 0x56) continue;
    }
    unsigned next = i + s.size;
    int ng = g;
    if (mode == SCAN_T1_VERIFIED) {
      if (next == gate1) ng = 1;
      else if (next == gate2 && g >= 1) ng = 2;
    }
    if (ok) ok = join_state(v, work, &top, n, next, h, ng);
  }
  if (ok) for (size_t i = 0; i < n; i += v[i].size)
    if (v[i].height < 0 || (v[i].op == 0x55 && v[i].gate < 2)) { ok = 0; break; }
  free(work);
  free(v);
  if (ok && *max < peak) *max = peak;
  return ok;
}

int scan_code(const unsigned char *b, size_t n, int init, unsigned *max) {
  if (init == SCAN_T1_VERIFIED) return 0;
  return scan_internal(b, n, init, NULL, max);
}

int scan_verified_t1(const unsigned char *b, size_t n, const unsigned char verifier[20], unsigned *max) {
  return scan_internal(b, n, SCAN_T1_VERIFIED, verifier, max);
}
