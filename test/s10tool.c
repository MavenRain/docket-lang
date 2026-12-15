/* S10 offline EVM verifier, gas meter and mandatory Q10/Q5 call checks.
   Tests standalone T6 bytecode and write-capable T1+T6 bytecode against the
   S9 stark.cases corpus and adversarial negative controls. */
#include "docket_evm.h"
#include "stark.h"
#include "keccak.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef unsigned char B;
static unsigned g_row, g_passed, g_neg_t6, g_neg_t1, g_q10_blocked, g_replays;
#define CHECK(e) do { if (!(e)) { fprintf(stderr, "S10 row %u line %d failed: %s\n", g_row, __LINE__, #e); exit(1); } } while (0)

/* In-memory T4 stream for direct S9 vs T6 verdict cross-checks. */
static const B *g_s9_buf;
static size_t g_s9_pos, g_s9_end;
int t4_read(B *data, unsigned n) {
  if (!n) return g_s9_pos == g_s9_end;
  if (g_s9_end - g_s9_pos < (size_t)n) return 0;
  memcpy(data, g_s9_buf + g_s9_pos, n);
  g_s9_pos += n;
  return 1;
}
#ifdef DOCKET_LIGERO
/* Compare output as it arrives. Keep only one T4 proof in memory. */
int t4_write(const B *b, unsigned n) {
  if (!g_s9_buf || n > g_s9_end - g_s9_pos || memcmp(g_s9_buf + g_s9_pos, b, n)) return 0;
  g_s9_pos += n;
  return 1;
}
#else
int t4_write(const B *b, unsigned n) { (void)b; (void)n; return 0; }
#endif
static unsigned s9_verify_mem(const B *cmd, size_t cmd_len, const B *stmt, size_t stmt_len,
                              const B *proof, size_t proof_len, unsigned ranks, unsigned cells) {
  Statement s;
  s.size = stmt_len;
  memcpy(s.bytes, stmt, stmt_len);
  AirCall call = {cmd, cmd_len};
  g_s9_buf = proof; g_s9_pos = 0; g_s9_end = proof_len;
  return t4_run(T4_VERIFY, call, &s, NULL, ranks, cells, NULL);
}

/* Exact 256-bit EVM arithmetic (portable C99, no 128-bit extension). */
static U256 u_from64(uint64_t v) { U256 z = {{v, 0, 0, 0}}; return z; }
static int u_zero(U256 a) { return !(a.limb[0] | a.limb[1] | a.limb[2] | a.limb[3]); }
static size_t u_size(U256 x) {
  CHECK(!x.limb[1] && !x.limb[2] && !x.limb[3]);
  return (size_t)x.limb[0];
}
static U256 u_shift(U256 x, unsigned n, int left) {
  U256 z = {{0}};
  if (n >= 256) return z;
  unsigned whole = n / 64, bits = n % 64;
  for (unsigned i = 0; i < 4 - whole; i++) {
    unsigned j = i + whole;
    if (left) {
      z.limb[j] = x.limb[i] << bits;
      if (bits && i) z.limb[j] |= x.limb[i - 1] >> (64 - bits);
    } else {
      z.limb[i] = x.limb[j] >> bits;
      if (bits && j < 3) z.limb[i] |= x.limb[j + 1] << (64 - bits);
    }
  }
  return z;
}
static U256 u_add_wrap(U256 a, U256 b, uint64_t *carry_out) {
  U256 r;
  uint64_t c = 0;
  for (unsigned i = 0; i < 4; i++) {
    uint64_t t = a.limb[i] + b.limb[i];
    uint64_t u = t + c;
    c = (t < a.limb[i]) | (u < t);
    r.limb[i] = u;
  }
  if (carry_out) *carry_out = c;
  return r;
}
static U256 u_sub_wrap(U256 a, U256 b) {
  U256 r;
  uint64_t br = 0;
  for (unsigned i = 0; i < 4; i++) {
    uint64_t t = a.limb[i] - b.limb[i];
    uint64_t next = (a.limb[i] < b.limb[i]) | (t < br);
    r.limb[i] = t - br;
    br = next;
  }
  return r;
}
static U256 u_mod(U256 a, U256 m) {
  if (u_zero(m)) return u_from64(0);
  if (u256_cmp(&a, &m) < 0) return a;
  U256 rem = {{0}};
  for (int bit = 255; bit >= 0; bit--) {
    uint64_t top = rem.limb[3] >> 63;
    rem = u_shift(rem, 1, 1);
    rem.limb[0] |= (a.limb[bit / 64] >> (bit % 64)) & 1u;
    if (top || u256_cmp(&rem, &m) >= 0) rem = u_sub_wrap(rem, m);
  }
  return rem;
}
static U256 evm_addmod(U256 a, U256 b, U256 m) {
  if (u_zero(m)) return u_from64(0);
  a = u_mod(a, m);
  b = u_mod(b, m);
  uint64_t c = 0;
  U256 s = u_add_wrap(a, b, &c);
  if (c || u256_cmp(&s, &m) >= 0) s = u_sub_wrap(s, m);
  return s;
}
static U256 evm_mulmod(U256 a, U256 b, U256 m) {
  if (u_zero(m)) return u_from64(0);
  a = u_mod(a, m);
  b = u_mod(b, m);
  uint32_t x[8], y[8], prod[16] = {0};
  for (unsigned i = 0; i < 8; i++) {
    x[i] = (uint32_t)(a.limb[i >> 1] >> (32 * (i & 1)));
    y[i] = (uint32_t)(b.limb[i >> 1] >> (32 * (i & 1)));
  }
  for (unsigned i = 0; i < 8; i++) {
    uint64_t c = 0;
    for (unsigned j = 0; j < 8; j++) {
      c += (uint64_t)x[i] * y[j] + prod[i + j];
      prod[i + j] = (uint32_t)c;
      c >>= 32;
    }
    prod[i + 8] = (uint32_t)c;
  }
  int hi = 511;
  while (hi >= 0 && !((prod[hi >> 5] >> (hi & 31)) & 1u)) hi--;
  U256 rem = {{0}};
  for (int bit = hi; bit >= 0; bit--) {
    uint64_t top = rem.limb[3] >> 63;
    rem = u_shift(rem, 1, 1);
    rem.limb[0] |= (prod[bit >> 5] >> (bit & 31)) & 1u;
    if (top || u256_cmp(&rem, &m) >= 0) rem = u_sub_wrap(rem, m);
  }
  return rem;
}

/* Offline EVM execution & Yellow Paper / EIP-2929 / EIP-2028 gas meter. */
typedef struct {
  U256 chain_id;
  U256 self_addr;
  U256 verifier_addr;
  const Asm *t6_code;
  U256 slots[CELLS + 2 * MODEL_LIMIT];
  B warm[CELLS + 2 * MODEL_LIMIT];
  int warm_verifier;
  /* Outputs & metrics */
  int reverted;
  size_t ret_len;
  B ret_buf[ASM_RUNTIME_MAX];
  uint64_t steps, exec_gas, calldata_gas, mem_gas, total_gas;
  size_t peak_mem;
  unsigned max_sp, sloads, sstores, staticcalls, sha3s;
} Evm;

typedef struct {
  B *mem;
  size_t mem_cap, mem_words;
  uint64_t mem_cost;
  B ret_data[64];
  size_t ret_size;
} FrameMem;

static uint64_t mem_gas_words(size_t w) {
  return (uint64_t)w * 3ull + ((uint64_t)w * (uint64_t)w) / 512ull;
}
static size_t mem_ensure(FrameMem *fm, size_t off, size_t len, uint64_t *gas_acc, uint64_t *mem_gas_acc) {
  if (!len) return off;
  CHECK(off <= (size_t)32 * 1024 * 1024 && len <= (size_t)32 * 1024 * 1024 - off);
  size_t end = off + len;
  size_t words = (end + 31) / 32;
  if (words > fm->mem_words) {
    size_t need = words * 32;
    if (need > fm->mem_cap) {
      size_t ncap = fm->mem_cap ? fm->mem_cap : 65536;
      while (ncap < need) ncap *= 2;
      B *p = realloc(fm->mem, ncap);
      CHECK(p != NULL);
      memset(p + fm->mem_cap, 0, ncap - fm->mem_cap);
      fm->mem = p;
      fm->mem_cap = ncap;
    }
    uint64_t nc = mem_gas_words(words);
    uint64_t delta = nc - fm->mem_cost;
    *gas_acc += delta;
    *mem_gas_acc += delta;
    fm->mem_cost = nc;
    fm->mem_words = words;
  }
  return off;
}
static U256 cd_load(const B *input, size_t length, size_t i) {
  B buf[32] = {0};
  if (i < length) {
    size_t n = length - i;
    memcpy(buf, input + i, n > 32 ? 32 : n);
  }
  return word_load(buf);
}

static int evm_exec_frame(Evm *e, const Asm *a, const B *input, size_t length,
                          unsigned value, int is_static, U256 active_addr,
                          B *out_buf, size_t out_cap, size_t *out_len) {
  FrameMem fm;
  memset(&fm, 0, sizeof fm);
  U256 s[64];
  unsigned sp = 0;
  size_t pc = 0;
  const B *b = a->code;
  U256 saved_slots[CELLS + 2 * MODEL_LIMIT];
  if (!is_static) memcpy(saved_slots, e->slots, sizeof saved_slots);
  int reverted = 1;
  *out_len = 0;

  for (;;) {
    CHECK(pc < a->size && sp < 62);
    e->steps++;
    unsigned op = b[pc++];
    if (op >= 0x5f && op <= 0x7f) {
      unsigned n = op - 0x5f;
      B t[32] = {0};
      CHECK(n <= a->size - pc);
      if (n) memcpy(t + 32 - n, b + pc, n);
      s[sp++] = word_load(t);
      pc += n;
      e->exec_gas += n ? 3 : 2;
      if (sp > e->max_sp) e->max_sp = sp;
      continue;
    }
    if (op == 0x5b) { e->exec_gas += 1; continue; }
    if (op == 0x30) { s[sp++] = active_addr; e->exec_gas += 2; if (sp > e->max_sp) e->max_sp = sp; continue; }
    if (op == 0x34) { s[sp++] = u_from64(value); e->exec_gas += 2; if (sp > e->max_sp) e->max_sp = sp; continue; }
    if (op == 0x36) { s[sp++] = u_from64(length); e->exec_gas += 2; if (sp > e->max_sp) e->max_sp = sp; continue; }
    if (op == 0x3d) { s[sp++] = u_from64(fm.ret_size); e->exec_gas += 2; if (sp > e->max_sp) e->max_sp = sp; continue; }
    if (op == 0x46) { s[sp++] = e->chain_id; e->exec_gas += 2; if (sp > e->max_sp) e->max_sp = sp; continue; }
    if (op == 0x5a) { s[sp++] = u_from64(1000000000ull); e->exec_gas += 2; if (sp > e->max_sp) e->max_sp = sp; continue; }
    if (op == 0x80) { CHECK(sp >= 1); s[sp] = s[sp - 1]; sp++; e->exec_gas += 3; if (sp > e->max_sp) e->max_sp = sp; continue; }
    if (op == 0x90) { CHECK(sp >= 2); U256 t = s[sp - 1]; s[sp - 1] = s[sp - 2]; s[sp - 2] = t; e->exec_gas += 3; continue; }
    if (op == 0x91) { CHECK(sp >= 3); U256 t = s[sp - 1]; s[sp - 1] = s[sp - 3]; s[sp - 3] = t; e->exec_gas += 3; continue; }
    if (op == 0x50) { CHECK(sp >= 1); sp--; e->exec_gas += 2; continue; }

    CHECK(sp >= 1);
    U256 x = s[--sp], z = {{0}};
    if (op == 0x15) { s[sp++] = u_from64(u_zero(x)); e->exec_gas += 3; continue; }
    if (op == 0x19) {
      for (unsigned i = 0; i < 4; i++) z.limb[i] = ~x.limb[i];
      s[sp++] = z; e->exec_gas += 3; continue;
    }
    if (op == 0x35) { s[sp++] = cd_load(input, length, u_size(x)); e->exec_gas += 3; continue; }
    if (op == 0x51) {
      size_t off = mem_ensure(&fm, u_size(x), 32, &e->exec_gas, &e->mem_gas);
      s[sp++] = word_load(fm.mem + off);
      e->exec_gas += 3;
      continue;
    }
    if (op == 0x54) {
      size_t k = u_size(x);
      CHECK(k < CELLS + 2 * MODEL_LIMIT);
      e->exec_gas += e->warm[k] ? 100 : 2100;
      e->warm[k] = 1;
      e->sloads++;
      s[sp++] = e->slots[k];
      continue;
    }
    if (op == 0x56 || op == 0x57) {
      CHECK(op == 0x56 || sp >= 1);
      e->exec_gas += op == 0x56 ? 8 : 10;
      if (op == 0x56 || !u_zero(s[--sp])) {
        pc = u_size(x);
        CHECK(pc < a->size && b[pc] == 0x5b);
      }
      continue;
    }
    CHECK(sp >= 1);
    U256 y = s[--sp];
    if (op == 0x52) {
      size_t off = mem_ensure(&fm, u_size(x), 32, &e->exec_gas, &e->mem_gas);
      word_store(fm.mem + off, y);
      e->exec_gas += 3;
      continue;
    }
    if (op == 0x53) {
      size_t off = mem_ensure(&fm, u_size(x), 1, &e->exec_gas, &e->mem_gas);
      fm.mem[off] = (B)(y.limb[0] & 0xffu);
      e->exec_gas += 3;
      continue;
    }
    if (op == 0x55) {
      CHECK(!is_static);
      size_t k = u_size(x);
      CHECK(k < CELLS + 2 * MODEL_LIMIT);
      uint64_t cold = e->warm[k] ? 0 : 2100;
      e->warm[k] = 1;
      if (!u256_cmp(&e->slots[k], &y)) e->exec_gas += cold + 100;
      else if (u_zero(e->slots[k])) e->exec_gas += cold + 20000;
      else e->exec_gas += cold + 2900;
      e->slots[k] = y;
      e->sstores++;
      continue;
    }
    if (op == 0x08 || op == 0x09) {
      CHECK(sp >= 1);
      U256 m = s[--sp];
      z = op == 0x08 ? evm_addmod(x, y, m) : evm_mulmod(x, y, m);
      s[sp++] = z;
      e->exec_gas += 8;
      continue;
    }
    if (op == 0x37 || op == 0x39) {
      CHECK(sp >= 1);
      size_t n = u_size(s[--sp]), src = u_size(y), dst = u_size(x);
      size_t lim = op == 0x37 ? length : a->size;
      const B *from = op == 0x37 ? input : b;
      mem_ensure(&fm, dst, n, &e->exec_gas, &e->mem_gas);
      if (n) {
        size_t avail = src < lim ? lim - src : 0;
        size_t cp = n < avail ? n : avail;
        if (cp) memcpy(fm.mem + dst, from + src, cp);
        if (cp < n) memset(fm.mem + dst + cp, 0, n - cp);
      }
      e->exec_gas += 3 + 3 * ((n + 31) / 32);
      continue;
    }
    if (op == 0xfa) { /* STATICCALL(gas, addr, argsOff, argsSize, retOff, retSize) */
      CHECK(sp >= 4);
      U256 args_off = s[--sp], args_sz = s[--sp], ret_off = s[--sp], ret_sz = s[--sp];
      size_t ao = u_size(args_off), as = u_size(args_sz), ro = u_size(ret_off), rs = u_size(ret_sz);
      mem_ensure(&fm, ao, as, &e->exec_gas, &e->mem_gas);
      mem_ensure(&fm, ro, rs, &e->exec_gas, &e->mem_gas);
      e->exec_gas += e->warm_verifier ? 100 : 2600;
      e->warm_verifier = 1;
      e->staticcalls++;
      CHECK(e->t6_code != NULL && !u256_cmp(&y, &e->verifier_addr));
      size_t sub_len = 0;
      B sub_ret[64] = {0};
      int sub_rev = evm_exec_frame(e, e->t6_code, fm.mem + ao, as, 0, 1, y, sub_ret, sizeof sub_ret, &sub_len);
      fm.ret_size = sub_len;
      if (sub_len) memcpy(fm.ret_data, sub_ret, sub_len < 64 ? sub_len : 64);
      size_t cp = sub_len < rs ? sub_len : rs;
      if (cp) memcpy(fm.mem + ro, sub_ret, cp);
      s[sp++] = u_from64(!sub_rev);
      if (sp > e->max_sp) e->max_sp = sp;
      continue;
    }
    if (op == 0xf3 || op == 0xfd) {
      CHECK(sp == 0);
      size_t len = u_size(y), off = u_size(x);
      mem_ensure(&fm, off, len, &e->exec_gas, &e->mem_gas);
      reverted = (op == 0xfd);
      *out_len = len;
      if (len && len <= out_cap) memcpy(out_buf, fm.mem + off, len);
      break;
    }
    switch (op) {
    case 0x01: z = u_add_wrap(x, y, NULL); e->exec_gas += 3; break;
    case 0x02: CHECK(u256_mul(&z, &x, &y)); e->exec_gas += 5; break;
    case 0x03: z = u_sub_wrap(x, y); e->exec_gas += 3; break;
    case 0x10: z = u_from64(u256_cmp(&x, &y) < 0); e->exec_gas += 3; break;
    case 0x11: z = u_from64(u256_cmp(&x, &y) > 0); e->exec_gas += 3; break;
    case 0x14: z = u_from64(!u256_cmp(&x, &y)); e->exec_gas += 3; break;
    case 0x16: case 0x17: case 0x18:
      for (unsigned i = 0; i < 4; i++)
        z.limb[i] = op == 0x16 ? x.limb[i] & y.limb[i] : op == 0x17 ? x.limb[i] | y.limb[i] : x.limb[i] ^ y.limb[i];
      e->exec_gas += 3;
      break;
    case 0x1a: { /* BYTE(i=x, val=y) */
      size_t idx = u_size(x);
      if (idx < 32) {
        unsigned bi = (unsigned)(31 - idx);
        z = u_from64((y.limb[bi / 8] >> (8 * (bi % 8))) & 0xffu);
      }
      e->exec_gas += 3;
      break;
    }
    case 0x1b: case 0x1c: z = u_shift(y, (unsigned)u_size(x), op == 0x1b); e->exec_gas += 3; break;
    case 0x20: {
      size_t off = u_size(x), len = u_size(y);
      mem_ensure(&fm, off, len, &e->exec_gas, &e->mem_gas);
      B h[32];
      keccak256(fm.mem + off, len, h);
      z = word_load(h);
      e->exec_gas += 30 + 6 * ((len + 31) / 32);
      e->sha3s++;
      break;
    }
    default: CHECK(0);
    }
    s[sp++] = z;
    if (sp > e->max_sp) e->max_sp = sp;
  }
  if (fm.mem_words * 32 > e->peak_mem) e->peak_mem = fm.mem_words * 32;
  free(fm.mem);
  if (reverted && !is_static) memcpy(e->slots, saved_slots, sizeof saved_slots);
  return reverted;
}

static uint64_t data_gas(const B *input, size_t length) {
  uint64_t gas = 0;
  for (size_t i = 0; i < length; i++) gas += input[i] ? 16 : 4;
  return gas;
}

/* Charge every proof byte, even for cases too large for the local EVM.
   A partial file must not pass as an estimate. */
static uint64_t proof_data_gas(FILE *f, uint32_t remaining) {
  B chunk[16384];
  uint64_t gas = 0;
  while (remaining) {
    size_t n = remaining < sizeof chunk ? remaining : sizeof chunk;
    CHECK(fread(chunk, 1, n, f) == n);
    gas += data_gas(chunk, n);
    remaining -= (uint32_t)n;
  }
  return gas;
}

static void evm_run(Evm *e, const Asm *a, const B *input, size_t length, unsigned value) {
  memset(e->warm, 0, sizeof e->warm);
  e->warm_verifier = 0;
  e->steps = e->exec_gas = e->mem_gas = 0;
  e->peak_mem = 0;
  e->max_sp = e->sloads = e->sstores = e->staticcalls = e->sha3s = 0;
  e->calldata_gas = data_gas(input, length);
  e->reverted = evm_exec_frame(e, a, input, length, value, 0, e->self_addr, e->ret_buf, sizeof e->ret_buf, &e->ret_len);
  e->total_gas = 21000ull + e->calldata_gas + e->exec_gas;
}

/* Helpers to load/compare storage snapshots. */
static void load_slots(Evm *e, const Raw *r, const Raw *empty) {
  memset(e->slots, 0, sizeof e->slots);
  e->slots[0] = u_from64(r->used);
  e->slots[1] = u_from64(r->head);
  e->slots[2] = u_from64(r->count);
  B x[64] = {0};
  for (unsigned i = 0; i < 48; i++) x[i] = r->root[i] ^ empty->root[i];
  e->slots[3] = word_load(x);
  e->slots[4] = word_load(x + 32);
  for (unsigned i = 0; i < MODEL_LIMIT; i++) {
    e->slots[KEYS + 2 * i] = r->entry[i].key;
    e->slots[KEYS + 2 * i + 1] = r->entry[i].value;
    e->slots[CELLS + 2 * i] = u_from64(r->cell[i].present);
    e->slots[CELLS + 2 * i + 1] = r->cell[i].data;
  }
}

static void check_slots_match(const Evm *e, Profile p, const Raw *want, const Raw *empty) {
  CHECK(u_size(e->slots[0]) == want->used);
  CHECK(u_size(e->slots[1]) == want->head);
  CHECK(u_size(e->slots[2]) == want->count);
  B x[64] = {0};
  word_store(x, e->slots[3]);
  word_store(x + 32, e->slots[4]);
  for (unsigned i = 0; i < 48; i++) CHECK((x[i] ^ empty->root[i]) == want->root[i]);
  for (unsigned i = 48; i < 64; i++) CHECK(x[i] == 0);
  for (unsigned i = 0; i < MODEL_LIMIT; i++) {
    CHECK(!u256_cmp(&e->slots[KEYS + 2 * i], &want->entry[i].key));
    CHECK(!u256_cmp(&e->slots[KEYS + 2 * i + 1], &want->entry[i].value));
    if (i < p.capacity) {
      CHECK(u_size(e->slots[CELLS + 2 * i]) == want->cell[i].present);
      CHECK(!u256_cmp(&e->slots[CELLS + 2 * i + 1], &want->cell[i].data));
    }
  }
}

/* Build T6 standalone calldata: call_len(2) || base_call || stmt_len(2) || stmt || proof */
static size_t build_t6_input(B *out, const B *base_call, size_t call_len,
                             const B *stmt, size_t stmt_len,
                             const B *proof, size_t proof_len) {
  size_t pos = 0;
  out[pos++] = (B)(call_len >> 8);
  out[pos++] = (B)call_len;
  memcpy(out + pos, base_call, call_len); pos += call_len;
  out[pos++] = (B)(stmt_len >> 8);
  out[pos++] = (B)stmt_len;
  memcpy(out + pos, stmt, stmt_len); pos += stmt_len;
  if (proof_len) { memcpy(out + pos, proof, proof_len); pos += proof_len; }
  return pos;
}

/* Extract proposed tagged reply (Field 11) and proposed end_root (Field 12) from 13-field statement. */
static void extract_stmt_tail(const B *stmt, size_t stmt_len,
                              const B **reply_ptr, size_t *reply_len,
                              const B **end_ptr) {
  size_t pos = 0;
  for (unsigned i = 0; i < 13; i++) {
    CHECK(pos + 4 <= stmt_len && !stmt[pos] && !stmt[pos + 1]);
    size_t n = (size_t)stmt[pos + 2] * 256u + stmt[pos + 3];
    pos += 4;
    CHECK(pos + n <= stmt_len);
    if (i == 11) { *reply_ptr = stmt + pos; *reply_len = n; }
    if (i == 12) { CHECK(n == 48); *end_ptr = stmt + pos; }
    pos += n;
  }
  CHECK(pos == stmt_len);
}

/* Build verified-T1 calldata: base_call || reply_len(1) || reply || end_root(48) || proof */
static size_t build_t1v_input(B *out, const B *base_call, size_t call_len,
                              const B *reply, size_t reply_len,
                              const B *end_root, const B *proof, size_t proof_len) {
  size_t pos = 0;
  memcpy(out + pos, base_call, call_len); pos += call_len;
  out[pos++] = (B)reply_len;
  memcpy(out + pos, reply, reply_len); pos += reply_len;
  memcpy(out + pos, end_root, 48); pos += 48;
  if (proof_len) { memcpy(out + pos, proof, proof_len); pos += proof_len; }
  return pos;
}

/* Verify evm_addmod / evm_mulmod against S9 fp_add / t4_product. */
static void check_field_math(void) {
  U256 prime = {{1, 0, 0, 0x0800000000000011ull}};
  Fp a = {{~0ull, ~0ull, ~0ull, 0x07ffffffffffffffull}}, b = {{1, 2, 3, 4}};
  for (unsigned i = 0; i < 64; i++) {
    U256 ua, ub;
    memcpy(ua.limb, a.w, 32);
    memcpy(ub.limb, b.w, 32);
    Fp fa = fp_add(a, b), fm = t4_product(a, b);
    U256 ea = evm_addmod(ua, ub, prime), em = evm_mulmod(ua, ub, prime);
    CHECK(!memcmp(fa.w, ea.limb, 32));
    CHECK(!memcmp(fm.w, em.limb, 32));
    a = fp_add(fm, b);
    b = fp_add(fa, a);
  }
}

static uint64_t g_k384_block_gas = 0;

/* Component microbenchmarks: pure Keccak-384, prime field ops + domain(), FRI fold on EVM. */
static void bench_components(void) {
  Asm kcode, fcode, fricode;
  CHECK(t6_bench_code(0, &kcode) && t6_bench_code(1, &fcode) && t6_bench_code(2, &fricode));
  Evm evm;
  memset(&evm, 0, sizeof evm);

  /* 1. Pure Keccak-384 on EVM (0B, 2B "DE", 103B [1 block], 104B [2 blocks], 183B [DS]). */
  B msg[200], want[48];
  for (unsigned i = 0; i < sizeof msg; i++) msg[i] = (B)(i * 37u + 11u);
  const size_t lens[] = {0, 2, 103, 104, 183};
  uint64_t k_steps[5], k_gas[5];
  for (unsigned i = 0; i < 5; i++) {
    const B *in = (lens[i] == 2) ? (const B *)"DE" : msg;
    keccak384(in, lens[i], want);
    evm_run(&evm, &kcode, in, lens[i], 0);
    CHECK(!evm.reverted && evm.ret_len == 48 && !memcmp(evm.ret_buf, want, 48));
    k_steps[i] = evm.steps;
    k_gas[i] = evm.exec_gas;
  }
  g_k384_block_gas = k_gas[3] - k_gas[2];
  printf("S10 pure Keccak-384 (code %zu B, stack %u): 0B=%llu steps/%llu gas, 2B(DE)=%llu/%llu, "
         "103B(1blk)=%llu/%llu, 104B(2blk)=%llu/%llu, 183B(DS)=%llu/%llu, +1blk=%llu gas\n",
         kcode.size, evm.max_sp,
         (unsigned long long)k_steps[0], (unsigned long long)k_gas[0],
         (unsigned long long)k_steps[1], (unsigned long long)k_gas[1],
         (unsigned long long)k_steps[2], (unsigned long long)k_gas[2],
         (unsigned long long)k_steps[3], (unsigned long long)k_gas[3],
         (unsigned long long)k_steps[4], (unsigned long long)k_gas[4],
         (unsigned long long)g_k384_block_gas);

  /* 2. Prime field ADDMOD/MULMOD/sub_fp + canonical < p + 249-step order-8 domain(). */
  Fp fa = {{0x123456789abcdef0ull, 0, 0, 0}};
  Fp fb = {{0xfedcba9876543210ull, 0, 0, 0}};
  Fp fz = {{0, 0, 0, 0}}, f1 = {{1, 0, 0, 0}};
  fa = t4_product(fa, fa);
  fb = fp_sub(fz, fb);
  B fin[64], exp_add[32], exp_mul[32], exp_sub[32];
  fp_encode(fin, fa);
  fp_encode(fin + 32, fb);
  fp_encode(exp_add, fp_add(fa, fb));
  fp_encode(exp_mul, t4_product(fa, fb));
  fp_encode(exp_sub, fp_sub(fa, fb));
  evm_run(&evm, &fcode, fin, 64, 0);
  CHECK(!evm.reverted && evm.ret_len == 128);
  CHECK(!memcmp(evm.ret_buf, exp_add, 32) &&
        !memcmp(evm.ret_buf + 32, exp_mul, 32) &&
        !memcmp(evm.ret_buf + 64, exp_sub, 32));
  Fp w_ev;
  CHECK(fp_decode(&w_ev, evm.ret_buf + 96));
  Fp w2 = t4_product(w_ev, w_ev), w4 = t4_product(w2, w2), w8 = t4_product(w4, w4);
  CHECK(memcmp(&w4, &f1, sizeof f1) != 0 && !memcmp(&w8, &f1, sizeof f1));
  uint64_t fld_steps = evm.steps, fld_gas = evm.exec_gas;
  /* Noncanonical p rejected by canonical < p check. */
  B prime_b[32] = {0x08,0,0,0,0,0,0,0x11};
  prime_b[31] = 1;
  memcpy(fin, prime_b, 32);
  evm_run(&evm, &fcode, fin, 64, 0);
  CHECK(evm.reverted && evm.ret_len == 1 && evm.ret_buf[0] == BAD_PROOF);
  printf("S10 field + order-8 domain() (code %zu B, stack %u): %llu steps / %llu exec gas "
         "(ADDMOD=8 MULMOD=8 sub_fp=20 canonical_lt=9)\n",
         fcode.size, evm.max_sp, (unsigned long long)fld_steps, (unsigned long long)fld_gas);

  /* 3. 4-pair FRI fold cross-multiplication on a valid degree-1 polynomial B(x)=c0 + c1*x. */
  Fp dom[8];
  dom[0] = f1;
  for (unsigned i = 1; i < 8; i++) dom[i] = t4_product(dom[i - 1], w_ev);
  Fp c0 = {{42424242ull, 0, 0, 0}}, c1 = {{987654321ull, 0, 0, 0}}, gam = {{7777777ull, 0, 0, 0}};
  Fp last = fp_add(c0, t4_product(gam, c1));
  B fri_in[448];
  for (unsigned i = 0; i < 4; i++) fp_encode(fri_in + 32 * i, dom[i]);
  for (unsigned i = 0; i < 8; i++) fp_encode(fri_in + 128 + 32 * i, fp_add(c0, t4_product(c1, dom[i])));
  fp_encode(fri_in + 384, gam);
  fp_encode(fri_in + 416, last);
  evm_run(&evm, &fricode, fri_in, 448, 0);
  CHECK(!evm.reverted && evm.ret_len == 1 && evm.ret_buf[0] == 1);
  uint64_t fri_steps = evm.steps, fri_gas = evm.exec_gas;
  fri_in[447] ^= 1; /* mutate fold constant -> reject 139 */
  evm_run(&evm, &fricode, fri_in, 448, 0);
  CHECK(evm.reverted && evm.ret_len == 1 && evm.ret_buf[0] == BAD_PROOF);
  printf("S10 4-pair FRI fold (code %zu B, stack %u): %llu steps / %llu exec gas\n",
         fricode.size, evm.max_sp, (unsigned long long)fri_steps, (unsigned long long)fri_gas);
}

static size_t read_chunk(FILE *f, B *buf, size_t cap) {
  int hi = fgetc(f);
  if (hi == EOF) return 0;
  int lo = fgetc(f);
  CHECK(lo >= 0);
  size_t n = (size_t)hi * 256u + (size_t)lo;
  CHECK(n > 0 && n <= cap && fread(buf, 1, n, f) == n);
  return n;
}

static uint32_t read_u32(FILE *f) {
  B b[4];
  CHECK(fread(b, 1, 4, f) == 4);
  return ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) | ((uint32_t)b[2] << 8) | b[3];
}

/* Decode profile and Raw snapshot from S9 command + fixture. */
static Profile profile_from_cmd(const B *cmd) {
  Profile p = {{cmd[56] + 1, cmd[57] + 1, cmd[58] + 1, D_UNIT}, cmd[59], cmd[91]};
  return p;
}

/* Build Raw from S9 fixture (same format as client.c snapshot). */
static void raw_from_fixture(Profile p, const B *fix, size_t m, Raw *r) {
  memset(r, 0, sizeof *r);
  CHECK(m >= 180);
  const B *h = fix + RECORD;
  r->used = (size_t)h[48] * 256u + h[49];
  r->head = (size_t)h[50] * 256u + h[51];
  r->count = (size_t)h[52] * 256u + h[53];
  size_t pos = RECORD + 54;
  for (size_t i = 0; i < r->used; i++) {
    r->entry[i].key = word_load(fix + pos);
    r->entry[i].value = word_load(fix + pos + 32);
    pos += 64;
  }
  size_t ncells = (size_t)fix[pos] * 256u + fix[pos + 1];
  pos += 2;
  for (size_t i = 0; i < ncells; i++) {
    unsigned idx = fix[pos];
    r->cell[idx].present = 1;
    r->cell[idx].data = word_load(fix + pos + 1);
    pos += 33;
  }
  CHECK(pos == m);
  storage_root(p, r, r->root);
  CHECK(!memcmp(r->root, h, 48));
}

/* Extract expected final Raw from S9 expected client output envelope. */
static void raw_from_output(Profile p, const B *out, size_t n, Raw *r) {
  memset(r, 0, sizeof *r);
  CHECK(n > 40 && !memcmp(out, "DKO\1", 4));
  size_t pos = 37;
  pos += 1 + out[pos]; /* public reply */
  pos += 1 + out[pos]; /* private reply */
  const B *h = out + pos;
  r->used = (size_t)h[48] * 256u + h[49];
  r->head = (size_t)h[50] * 256u + h[51];
  r->count = (size_t)h[52] * 256u + h[53];
  pos += 54;
  for (size_t i = 0; i < r->used; i++) {
    r->entry[i].key = word_load(out + pos);
    r->entry[i].value = word_load(out + pos + 32);
    pos += 64;
  }
  size_t ncells = (size_t)out[pos] * 256u + out[pos + 1];
  pos += 2;
  for (size_t i = 0; i < ncells; i++) {
    unsigned idx = out[pos];
    r->cell[idx].present = 1;
    r->cell[idx].data = word_load(out + pos + 1);
    pos += 33;
  }
  storage_root(p, r, r->root);
  CHECK(!memcmp(r->root, h, 48));
}

/* Additional Q10 & Q5 direct tests on verified T1 (direct put, erase, enq, deq,
   equal write, present erase, aborting program in active and unused arm, caller authority). */
static void check_q10_q5_direct(const B verifier_bytes[20]) {
  Profile p = {{D_NAT, D_NAT, D_NAT, D_UNIT}, 1, 2};
  Target t6, t1v;
  CHECK(lower_t6(p, &t6) && lower_t1_verified(p, verifier_bytes, &t1v));
  Raw empty = {0}, non = {0};
  storage_root(p, &empty, empty.root);
  /* Populate nonempty state: key 7 -> val 42, queue [99] at head=0, count=1. */
  non.used = 1; non.entry[0].key = u_from64(7); non.entry[0].value = u_from64(42);
  non.head = 0; non.count = 1; non.cell[0].present = 1; non.cell[0].data = u_from64(99);
  storage_root(p, &non, non.root);

  Evm evm;
  memset(&evm, 0, sizeof evm);
  evm.chain_id = u_from64(7);
  evm.self_addr = u_from64(42);
  B vpad[32] = {0};
  memcpy(vpad + 12, verifier_bytes, 20);
  evm.verifier_addr = word_load(vpad);
  evm.t6_code = &t6.runtime;
  load_slots(&evm, &non, &empty);

  /* 1. Direct put (equal write 7->42 AND new write 8->10), direct erase (present 7 & absent 9),
        direct enq (room & full), direct deq (nonempty): ALL require proof (130) with zero SSTORE! */
  struct { unsigned sel; unsigned n; uint64_t a, b; } writers[] = {
    {T_PUT, 2, 7, 42},  /* equal write */
    {T_PUT, 2, 8, 10},  /* fresh write */
    {T_ERASE, 1, 7, 0}, /* present erase */
    {T_ERASE, 1, 9, 0}, /* absent erase */
    {T_ENQ, 1, 55, 0},  /* room enq */
    {T_DEQ, 0, 0, 0}    /* nonempty deq */
  };
  B call[FRAME + 64];
  for (unsigned i = 0; i < sizeof writers / sizeof writers[0]; i++) {
    memset(call, 0, sizeof call);
    call[0] = 'D'; call[1] = 'K'; call[2] = 1; call[3] = (B)writers[i].sel;
    memcpy(call + 4, non.root, 48);
    if (writers[i].n >= 1) word_store(call + 52, u_from64(writers[i].a));
    if (writers[i].n >= 2) word_store(call + 84, u_from64(writers[i].b));
    size_t clen = FRAME + 32 * writers[i].n;
    /* Missing proof -> 130 */
    evm_run(&evm, &t1v.runtime, call, clen, 0);
    CHECK(evm.reverted && evm.ret_len == 1 && evm.ret_buf[0] == NO_T6 && evm.sstores == 0 && evm.staticcalls == 0);
    check_slots_match(&evm, p, &non, &empty);
    g_q10_blocked++;
    /* Malformed/truncated proof -> 139 */
    B bad[FRAME + 64 + 700];
    memset(bad, 0, sizeof bad);
    memcpy(bad, call, clen);
    bad[clen] = 1; /* reply_len = 1, reply = 0 */
    memcpy(bad + clen + 2, non.root, 48);
    memcpy(bad + clen + 50, "DK\x04\x01\x01", 5);
    evm_run(&evm, &t1v.runtime, bad, clen + 50 + 600, 0);
    CHECK(evm.reverted && evm.ret_len == 1 && evm.ret_buf[0] == BAD_PROOF && evm.sstores == 0);
    check_slots_match(&evm, p, &non, &empty);
    g_neg_t1++;
    /* Wrong route (T7 Ligero = 7) in proof header -> 139 */
    bad[clen + 52] = 7;
    evm_run(&evm, &t1v.runtime, bad, clen + 50 + 600, 0);
    CHECK(evm.reverted && evm.ret_len == 1 && evm.ret_buf[0] == BAD_PROOF && evm.sstores == 0);
    g_neg_t1++;
  }
  /* 2. Direct enq on FULL ring (cap=2, count=2): missing proof -> 130 (never waives on Full stop!). */
  Raw full = non;
  full.count = 2; full.cell[1].present = 1; full.cell[1].data = u_from64(100);
  storage_root(p, &full, full.root);
  load_slots(&evm, &full, &empty);
  memset(call, 0, sizeof call);
  call[0] = 'D'; call[1] = 'K'; call[2] = 1; call[3] = T_ENQ;
  memcpy(call + 4, full.root, 48);
  word_store(call + 52, u_from64(101));
  evm_run(&evm, &t1v.runtime, call, FRAME + 32, 0);
  CHECK(evm.reverted && evm.ret_len == 1 && evm.ret_buf[0] == NO_T6 && evm.sstores == 0);
  check_slots_match(&evm, p, &full, &empty);
  g_q10_blocked++;
  /* 3. Direct get/peek/size on nonempty state without proof -> succeed read-only, 0 SSTORE, 0 STATICCALL! */
  load_slots(&evm, &non, &empty);
  call[3] = T_GET; memcpy(call + 4, non.root, 48); word_store(call + 52, u_from64(7));
  evm_run(&evm, &t1v.runtime, call, FRAME + 32, 0);
  CHECK(!evm.reverted && evm.ret_len == 34 && evm.ret_buf[0] == 0 && evm.ret_buf[1] == 1 &&
        u_size(word_load(evm.ret_buf + 2)) == 42 && evm.sstores == 0 && evm.staticcalls == 0);
  call[3] = T_PEEK;
  evm_run(&evm, &t1v.runtime, call, FRAME, 0);
  CHECK(!evm.reverted && evm.ret_len == 34 && evm.ret_buf[0] == 0 && evm.ret_buf[1] == 1 &&
        u_size(word_load(evm.ret_buf + 2)) == 99 && evm.sstores == 0 && evm.staticcalls == 0);
  call[3] = T_SIZE;
  evm_run(&evm, &t1v.runtime, call, FRAME, 0);
  CHECK(!evm.reverted && evm.ret_len == 33 && evm.ret_buf[0] == 0 &&
        u_size(word_load(evm.ret_buf + 1)) == 1 && evm.sstores == 0 && evm.staticcalls == 0);
  /* 4. Q5 aborting program (kind = 3 in active arm AND in unused arm) rejected with 128 before SLOAD! */
  B abort_call[PREFIX + 5 + 700];
  memset(abort_call, 0, sizeof abort_call);
  abort_call[0] = 'D'; abort_call[1] = 'K'; abort_call[2] = 1; abort_call[3] = 0;
  memcpy(abort_call + 4, non.root, 48);
  abort_call[52] = D_UNIT;
  abort_call[53] = 3; /* invalid/abort node kind */
  evm_run(&evm, &t1v.runtime, abort_call, PREFIX + 5, 0);
  CHECK(evm.reverted && evm.ret_len == 1 && evm.ret_buf[0] == BAD_INPUT && evm.sloads == 0 && evm.sstores == 0);
  /* Even with a proof-sized suffix, aborting program still reverts 128 before SLOAD! */
  evm_run(&evm, &t1v.runtime, abort_call, PREFIX + 5 + 660, 0);
  CHECK(evm.reverted && evm.ret_len == 1 && evm.ret_buf[0] == BAD_INPUT && evm.sloads == 0 && evm.sstores == 0);
  g_neg_t1 += 2;
  /* 5. Stale start_root reverts 131 before any STATICCALL or SSTORE. */
  call[3] = T_GET; memcpy(call + 4, non.root, 48); call[4] ^= 1;
  evm_run(&evm, &t1v.runtime, call, FRAME + 32, 0);
  CHECK(evm.reverted && evm.ret_len == 1 && evm.ret_buf[0] == STALE && evm.sstores == 0 && evm.staticcalls == 0);
  g_neg_t1++;
  /* 6. Creation code tests: value=0 reproduces exact runtime bytes, value=1 reverts 128. */
  evm_run(&evm, &t6.creation, NULL, 0, 0);
  CHECK(!evm.reverted && evm.ret_len == t6.runtime.size && !memcmp(evm.ret_buf, t6.runtime.code, t6.runtime.size));
  evm_run(&evm, &t6.creation, NULL, 0, 1);
  CHECK(evm.reverted && evm.ret_len == 1 && evm.ret_buf[0] == BAD_INPUT);
  evm_run(&evm, &t1v.creation, NULL, 0, 0);
  CHECK(!evm.reverted && evm.ret_len == t1v.runtime.size && !memcmp(evm.ret_buf, t1v.runtime.code, t1v.runtime.size));
  evm_run(&evm, &t1v.creation, NULL, 0, 1);
  CHECK(evm.reverted && evm.ret_len == 1 && evm.ret_buf[0] == BAD_INPUT);
  g_neg_t6++; g_neg_t1++;
  /* 7. Faulty/non-accepting T6 return shapes (0B, 2B, 0x00) rejected by verified T1 with 0 SSTORE. */
  {
    const B stub0[] = {0x60, 0x00, 0x60, 0x00, 0xf3}; /* RETURN(0,0) */
    const B stub2[] = {0x60, 0x02, 0x60, 0x00, 0xf3}; /* RETURN(0,2) */
    const B stubz[] = {0x60, 0x01, 0x60, 0x00, 0xf3}; /* RETURN(0,1) -> 0x00 */
    const B *stubs[3] = {stub0, stub2, stubz};
    B put_bad[FRAME + 64 + 650];
    memset(put_bad, 0, sizeof put_bad);
    put_bad[0] = 'D'; put_bad[1] = 'K'; put_bad[2] = 1; put_bad[3] = T_PUT;
    memcpy(put_bad + 4, non.root, 48);
    word_store(put_bad + 52, u_from64(8));
    word_store(put_bad + 84, u_from64(10));
    put_bad[FRAME + 64] = 1; /* reply_len = 1, tag 0 (Ok) */
    memcpy(put_bad + FRAME + 66, non.root, 48);
    memcpy(put_bad + FRAME + 114, "DK\x04\x01\x01", 5);
    for (unsigned i = 0; i < 3; i++) {
      Asm fake;
      memset(&fake, 0, sizeof fake);
      memcpy(fake.code, stubs[i], 5);
      fake.size = 5;
      load_slots(&evm, &non, &empty);
      evm.t6_code = &fake;
      evm_run(&evm, &t1v.runtime, put_bad, FRAME + 114 + 600, 0);
      CHECK(evm.reverted && evm.ret_len == 1 && evm.ret_buf[0] == BAD_PROOF && evm.staticcalls == 1 && evm.sstores == 0);
      check_slots_match(&evm, p, &non, &empty);
      g_neg_t1++;
    }
    evm.t6_code = &t6.runtime;
  }
}

/* PDF pages 1 and 4. The first two O6 calls differ only in their key
   literals. Their reply, roots and proof length agree. Pair each valid
   call and statement with the other proof, in both directions. */
static void swap_proofs(Evm *evm, const Asm *t1, const B *cmd, size_t n,
                        const B *stmt, size_t m, const B *proof, size_t z,
                        B *in6, B *in1) {
  static B first[COMMAND_MAX], statement[A_PUBLIC], saved[1024];
  static size_t first_n, first_m, first_z;
  CHECK(n <= sizeof first && m <= sizeof statement && z <= sizeof saved);
  if (g_row == 1) {
    first_n = n; first_m = m; first_z = z;
    memcpy(first, cmd, n);
    memcpy(statement, stmt, m);
    memcpy(saved, proof, z);
    return;
  }
  CHECK(first_n == n && first_m == m && first_z == z && memcmp(first, cmd, n));
  CHECK(!memcmp(first, cmd, RECORD + 52) && memcmp(statement, stmt, m));
  const B *a, *b, *root_a, *root_b;
  size_t len_a, len_b;
  extract_stmt_tail(statement, m, &a, &len_a, &root_a);
  extract_stmt_tail(stmt, m, &b, &len_b, &root_b);
  CHECK(len_a == len_b && !memcmp(a, b, len_a) && !memcmp(root_a, root_b, 48));
  for (unsigned i = 0; i < 2; i++) {
    const B *call = i ? cmd : first, *s = i ? stmt : statement, *wrong = i ? saved : proof;
    CHECK(s9_verify_mem(call, n, s, m, wrong, z, 0, 0) == T4_INVALID);
    size_t size = build_t6_input(in6, call + RECORD, n - RECORD, s, m, wrong, z);
    evm_run(evm, evm->t6_code, in6, size, 0);
    CHECK(evm->reverted && evm->ret_len == 1 && evm->ret_buf[0] == BAD_PROOF);
    size = build_t1v_input(in1, call + RECORD, n - RECORD, a, len_a, root_a, wrong, z);
    evm_run(evm, t1, in1, size, 0);
    CHECK(evm->reverted && evm->ret_len == 1 && evm->ret_buf[0] == BAD_PROOF &&
          evm->staticcalls == 1 && evm->sstores == 0);
    g_replays++;
  }
}

#ifdef DOCKET_LIGERO
#include "ligero.inc"
#endif
int main(int argc, char **argv) {
#ifdef DOCKET_LIGERO
  if (argc >= 2 && !strcmp(argv[1], "--ligero")) return ligero_cases(argc - 2, argv + 2);
#endif
  int run_row18 = argc == 2 && !strcmp(argv[1], "--row18");
  int writes = argc == 2 && !strcmp(argv[1], "--profile-write");
  int fixed = writes || (argc == 2 && !strcmp(argv[1], "--profile"));
  if (argc != 1 && !run_row18 && !fixed) {
    fprintf(stderr, "usage: s10tool [--row18 | --profile | --profile-write]\n");
    return 2;
  }
  if (!fixed) {
    check_field_math();
    bench_components();
  }

  B verifier_bytes[20] = {0};
  verifier_bytes[0] = 0xd6; verifier_bytes[19] = 0x56;
  B vpad[32] = {0};
  memcpy(vpad + 12, verifier_bytes, 20);
  U256 ver_u256 = word_load(vpad);

  static Target t6, t1v;
  static Evm accepted;
  B record[RECORD];
  if (fixed) {
    /* Emit once before opening the corpus. No tree or proof is an input
       to the two emitters. Start at the all-zero storage image. */
    Profile ring = {{D_NAT, D_NAT, D_NAT, D_UNIT}, 1, 2};
    CHECK(lower_t6(ring, &t6) && lower_t1_verified(ring, verifier_bytes, &t1v));
  } else check_q10_q5_direct(verifier_bytes);

  const char *path = writes ? "build/profile-write.cases" :
                     fixed ? "build/profile.cases" : "build/stark.cases";
  FILE *f = fopen(path, "rb");
  CHECK(f != NULL);
  static B cmd[COMMAND_MAX + 1], fix[FIXTURE_MAX], stmt[A_PUBLIC], out[OUTPUT_MAX];
  B shape[3], seed[48];
  static B row21_proof[1024];
  size_t row21_proof_len = 0;

  /* Default covers all 23 sub-100 KB S9 rows; --row18 also executes 9.7 MB Row 18 end-to-end. */
  size_t max_buf = run_row18 || writes ? (12u * 1024u * 1024u) : (100u * 1024u);
  B *proof = malloc(max_buf);
  B *t6_in = malloc(max_buf + 4096);
  B *t1_in = malloc(max_buf + 4096);
  CHECK(proof && t6_in && t1_in);

  unsigned verified_t6 = 0, verified_t1 = 0, real_sstore_rows = 0, oversized_rows = 0, fits = 0;
  size_t cmd_len;
  while ((cmd_len = read_chunk(f, cmd, sizeof cmd)) > 0) {
    g_row++;
    size_t fix_len = read_chunk(f, fix, sizeof fix);
    size_t stmt_len = read_chunk(f, stmt, sizeof stmt);
    size_t out_len = read_chunk(f, out, sizeof out);
    CHECK(fread(shape, 1, 3, f) == 3 && fread(seed, 1, 48, f) == 48);
    uint32_t proof_len = read_u32(f);

    CHECK(cmd_len >= RECORD + 52 && fix_len >= FIXTURE_MIN && out_len > 39);
    Profile p = profile_from_cmd(cmd);
    if (fixed) {
      CHECK(cmd[127] == 0 && p.bounded && p.capacity == 2 &&
            !cmd[56] && !cmd[57] && !cmd[58] && !shape[0] && !shape[1] && !shape[2]);
      if (g_row == 1) memcpy(record, cmd, RECORD);
      CHECK(!memcmp(record, cmd, RECORD) && !memcmp(record, fix, RECORD));
      CHECK(proof_len <= max_buf && out[37] == 1 && out[38] == NO_T6);
    }
    const B *base_call = cmd + RECORD;
    size_t base_len = cmd_len - RECORD;

    /* Row 17 is linear mode (cap=0): verify bounded ring T6 rejects linear statement! */
    if (!p.bounded) {
      CHECK(proof_len <= max_buf && fread(proof, 1, proof_len, f) == proof_len);
      Profile ring1 = {{p.types.key, p.types.value, p.types.item, D_UNIT}, 1, 1};
      Target t6;
      CHECK(lower_t6(ring1, &t6));
      size_t n6 = build_t6_input(t6_in, base_call, base_len, stmt, stmt_len, proof, proof_len);
      Evm evm;
      memset(&evm, 0, sizeof evm);
      evm_run(&evm, &t6.runtime, t6_in, n6, 0);
      CHECK(evm.reverted && evm.ret_len == 1 && evm.ret_buf[0] == BAD_PROOF);
      g_neg_t6++;
      printf("T6 row %2u (linear) rejected by ring T6 as expected (code 139)\n", g_row);
      continue;
    }

    /* Count data exactly. Keep the hash estimate separate from execution. */
    if (proof_len > max_buf) {
      uint64_t charge = proof_data_gas(f, proof_len);
      CHECK(charge >= 4ull * proof_len && charge <= 16ull * proof_len && charge > 30000000);
      uint64_t k384_blocks = (proof_len + 103ull) / 104ull;
      uint64_t k384_gas_est = k384_blocks * g_k384_block_gas;
      printf("T6 row %2u size %9u B exceeds local 30M budget, proof data %llu gas, leaf K384 estimate %llu gas, no EVM run\n",
             g_row, proof_len, (unsigned long long)charge, (unsigned long long)k384_gas_est);
      oversized_rows++;
      continue;
    }

    CHECK(fread(proof, 1, proof_len, f) == proof_len);
    if (g_row == 21) {
      CHECK(proof_len <= sizeof row21_proof);
      memcpy(row21_proof, proof, proof_len);
      row21_proof_len = proof_len;
    }

    if (!fixed) CHECK(lower_t6(p, &t6) && lower_t1_verified(p, verifier_bytes, &t1v));
    Raw empty = {0}, start_raw = {0}, want_raw = {0};
    storage_root(p, &empty, empty.root);
    raw_from_fixture(p, fix, fix_len, &start_raw);
    raw_from_output(p, out, out_len, &want_raw);

    const B *reply_ptr = NULL, *end_ptr = NULL;
    size_t reply_len = 0;
    extract_stmt_tail(stmt, stmt_len, &reply_ptr, &reply_len, &end_ptr);
    CHECK(!memcmp(end_ptr, want_raw.root, 48));

    /* Check creation loader reproduces runtime bytes and rejects nonzero CALLVALUE. */
    Evm evm;
    memset(&evm, 0, sizeof evm);
    evm.chain_id = word_load(cmd + 4);
    B apad[32] = {0};
    memcpy(apad + 12, cmd + 36, 20);
    evm.self_addr = word_load(apad);
    evm.verifier_addr = ver_u256;
    evm.t6_code = &t6.runtime;

    /* 1. Standalone T6 verification on exact S9 vector, cross-checked against S9 C verifier. */
    unsigned ranks = shape[0], cells = (unsigned)shape[1] * 256u + shape[2];
    if (fixed || proof_len < 100000) {
      CHECK(s9_verify_mem(cmd, cmd_len, stmt, stmt_len, proof, proof_len, ranks, cells) == T4_OK);
    }
    size_t n6 = build_t6_input(t6_in, base_call, base_len, stmt, stmt_len, proof, proof_len);
    clock_t c0 = clock();
    evm_run(&evm, &t6.runtime, t6_in, n6, 0);
    double secs = (double)(clock() - c0) / CLOCKS_PER_SEC;
    CHECK(!evm.reverted && evm.ret_len == 1 && evm.ret_buf[0] == 1 && evm.sstores == 0 && evm.sloads == 0);
    verified_t6++;
    uint64_t t6_steps = evm.steps, t6_gas = evm.total_gas, t6_exec = evm.exec_gas, t6_cd = evm.calldata_gas, t6_mem = evm.mem_gas;
    size_t t6_pmem = evm.peak_mem;
    unsigned t6_sp = evm.max_sp;

    /* Row 1 exhaustive T6 negative controls (matching S9's 31 byte flips + noncanonical + route/version). */
    if (g_row == 1) {
      /* Nonzero CALLVALUE -> 128 */
      evm_run(&evm, &t6.runtime, t6_in, n6, 1);
      CHECK(evm.reverted && evm.ret_len == 1 && evm.ret_buf[0] == BAD_INPUT);
      g_neg_t6++;
      /* Truncated & trailing proofs -> 139 */
      evm_run(&evm, &t6.runtime, t6_in, n6 - proof_len, 0);
      CHECK(evm.reverted && evm.ret_buf[0] == BAD_PROOF);
      evm_run(&evm, &t6.runtime, t6_in, n6 - 1, 0);
      CHECK(evm.reverted && evm.ret_buf[0] == BAD_PROOF);
      t6_in[n6] = 0;
      evm_run(&evm, &t6.runtime, t6_in, n6 + 1, 0);
      CHECK(evm.reverted && evm.ret_buf[0] == BAD_PROOF);
      g_neg_t6 += 3;
      /* Flip 18 proof offsets (header, route, version, bounds, root, u, v, batch, last, salt, sibs, opening). */
      const unsigned bad_off[] = {0,1,2,3,4,5,6,7,8,56,88,120,376,408,456,504,552,600};
      size_t p_off = n6 - proof_len;
      for (unsigned j = 0; j < sizeof bad_off / sizeof bad_off[0]; j++) {
        t6_in[p_off + bad_off[j]] ^= 1;
        evm_run(&evm, &t6.runtime, t6_in, n6, 0);
        CHECK(evm.reverted && evm.ret_len == 1 && evm.ret_buf[0] == BAD_PROOF);
        t6_in[p_off + bad_off[j]] ^= 1;
        g_neg_t6++;
      }
      /* Noncanonical field elements == p and p+1 in u, last, opening word. */
      B prime_b[32] = {0x08,0,0,0,0,0,0,0x11};
      prime_b[31] = 1;
      const unsigned fld_off[] = {56, 376, 600};
      for (unsigned j = 0; j < 3; j++) {
        B saved[32];
        memcpy(saved, t6_in + p_off + fld_off[j], 32);
        memcpy(t6_in + p_off + fld_off[j], prime_b, 32);
        evm_run(&evm, &t6.runtime, t6_in, n6, 0);
        CHECK(evm.reverted && evm.ret_buf[0] == BAD_PROOF);
        t6_in[p_off + fld_off[j] + 31] = 2; /* p + 1 */
        evm_run(&evm, &t6.runtime, t6_in, n6, 0);
        CHECK(evm.reverted && evm.ret_buf[0] == BAD_PROOF);
        memcpy(t6_in + p_off + fld_off[j], saved, 32);
        g_neg_t6 += 2;
      }
      /* Flip each of the 13 statement fields individually -> all 13 rejected! */
      size_t s_off = 4 + base_len, sp = 0;
      for (unsigned j = 0; j < 13; j++) {
        size_t fl = (size_t)stmt[sp + 2] * 256u + stmt[sp + 3];
        size_t pos = sp + 4 + (fl ? fl - 1 : 0);
        t6_in[s_off + pos] ^= 1;
        evm_run(&evm, &t6.runtime, t6_in, n6, 0);
        CHECK(evm.reverted && evm.ret_buf[0] == BAD_PROOF);
        t6_in[s_off + pos] ^= 1;
        sp += 4 + fl;
        g_neg_t6++;
      }
      CHECK(sp == stmt_len);
      /* Wrong call selector and wrong start root in call -> rejected! */
      t6_in[5] ^= 1;
      evm_run(&evm, &t6.runtime, t6_in, n6, 0);
      CHECK(evm.reverted && evm.ret_buf[0] == BAD_PROOF);
      t6_in[5] ^= 1;
      t6_in[6] ^= 1;
      evm_run(&evm, &t6.runtime, t6_in, n6, 0);
      CHECK(evm.reverted && evm.ret_buf[0] == BAD_PROOF);
      t6_in[6] ^= 1;
      g_neg_t6 += 2;
    } else if (proof_len < 100000) {
      /* Per-vector negative controls on tail byte and end root. */
      t6_in[n6 - 1] ^= 1;
      evm_run(&evm, &t6.runtime, t6_in, n6, 0);
      CHECK(evm.reverted && evm.ret_buf[0] == BAD_PROOF);
      t6_in[n6 - 1] ^= 1;
      t6_in[4 + base_len + stmt_len - 1] ^= 1;
      evm_run(&evm, &t6.runtime, t6_in, n6, 0);
      CHECK(evm.reverted && evm.ret_buf[0] == BAD_PROOF);
      t6_in[4 + base_len + stmt_len - 1] ^= 1;
      g_neg_t6 += 2;
    }

    /* Cross-call replay rejection (Row 21 proof replayed on Rows 22, 23, 24, 26). */
    if (g_row >= 22 && g_row <= 26 && row21_proof_len) {
      size_t nr = build_t6_input(t6_in, base_call, base_len, stmt, stmt_len, row21_proof, row21_proof_len);
      evm_run(&evm, &t6.runtime, t6_in, nr, 0);
      CHECK(evm.reverted && evm.ret_buf[0] == BAD_PROOF);
      g_replays++;
    }

    /* 2. End-to-end verified T1 -> STATICCALL T6 -> verified SSTORE (Q10 & Q5!). */
    int is_writer = (out[37] == 1 && out[38] == NO_T6);
    load_slots(&evm, &start_raw, &empty);
    if (fixed) {
      CHECK(!memcmp(accepted.slots, evm.slots, sizeof evm.slots));
      if (g_row <= 2) {
        swap_proofs(&evm, &t1v.runtime, cmd, cmd_len, stmt, stmt_len, proof, proof_len, t6_in, t1_in);
        CHECK(!memcmp(accepted.slots, evm.slots, sizeof evm.slots));
      }
    }
    /* (a) Proof-free call on verified T1: writers MUST revert 130; views MUST succeed with 0 STATICCALL/SSTORE! */
    evm_run(&evm, &t1v.runtime, base_call, base_len, 0);
    if (is_writer) {
      CHECK(evm.reverted && evm.ret_len == 1 && evm.ret_buf[0] == NO_T6 && evm.staticcalls == 0 && evm.sstores == 0);
      check_slots_match(&evm, p, &start_raw, &empty);
      g_q10_blocked++;
    } else {
      CHECK(!evm.reverted && evm.ret_len == reply_len && !memcmp(evm.ret_buf, reply_ptr, reply_len) &&
            evm.staticcalls == 0 && evm.sstores == 0);
      check_slots_match(&evm, p, &start_raw, &empty);
    }

    /* (b) Full call WITH valid T4 proof on verified T1 (BOTH writers AND read-only calls!). */
    size_t n1 = build_t1v_input(t1_in, base_call, base_len, reply_ptr, reply_len, end_ptr, proof, proof_len);
    if (g_row == 1 || g_row == 9) {
      /* Nonzero CALLVALUE must revert 128 before SLOAD, STATICCALL, or SSTORE even with valid proof! */
      load_slots(&evm, &start_raw, &empty);
      evm_run(&evm, &t1v.runtime, t1_in, n1, 1);
      CHECK(evm.reverted && evm.ret_len == 1 && evm.ret_buf[0] == BAD_INPUT &&
            evm.sloads == 0 && evm.staticcalls == 0 && evm.sstores == 0);
      check_slots_match(&evm, p, &start_raw, &empty);
      g_neg_t1++;
    }
    if (fixed) memcpy(evm.slots, accepted.slots, sizeof evm.slots);
    else load_slots(&evm, &start_raw, &empty);
    evm_run(&evm, &t1v.runtime, t1_in, n1, 0);
    CHECK(!evm.reverted && evm.ret_len == reply_len && !memcmp(evm.ret_buf, reply_ptr, reply_len));
    CHECK(evm.staticcalls == 1);
    if (!is_writer || reply_ptr[0] != 0) {
      /* Read-only calls AND Occupied/Full stops MUST execute zero SSTOREs and preserve start_raw! */
      CHECK(evm.sstores == 0);
      check_slots_match(&evm, p, &start_raw, &empty);
    } else {
      check_slots_match(&evm, p, &want_raw, &empty);
      if (evm.sstores > 0) real_sstore_rows++;
    }
    verified_t1++;
    uint64_t t1_gas = evm.total_gas;
    unsigned t1_sst = evm.sstores;
    if (t1_gas <= 30000000) fits++;
    if (fixed) {
      CHECK(reply_ptr[0] == (g_row == 4 ? 1 : g_row == 5 ? 2 : 0));
      CHECK(t1_sst == (g_row > 6 ? 3u : 0u));
      if (g_row > 6) CHECK(evm.calldata_gas > 30000000);
      memcpy(accepted.slots, evm.slots, sizeof evm.slots);
    }

    /* (c) Negative T1 controls: tampered proof, wrong CHAINID, wrong ADDRESS, wrong proposed reply,
           wrong proposed end_root, stale start_root -> ALL revert with ZERO SSTORE and intact state! */
    if (proof_len < 100000) {
      load_slots(&evm, &start_raw, &empty);
      t1_in[n1 - 1] ^= 1; /* bad proof byte */
      evm_run(&evm, &t1v.runtime, t1_in, n1, 0);
      CHECK(evm.reverted && evm.ret_buf[0] == BAD_PROOF && evm.sstores == 0);
      check_slots_match(&evm, p, &start_raw, &empty);
      t1_in[n1 - 1] ^= 1;

      evm.chain_id.limb[0] ^= 1; /* wrong EVM CHAINID */
      evm_run(&evm, &t1v.runtime, t1_in, n1, 0);
      CHECK(evm.reverted && evm.ret_buf[0] == BAD_PROOF && evm.sstores == 0);
      check_slots_match(&evm, p, &start_raw, &empty);
      evm.chain_id.limb[0] ^= 1;

      evm.self_addr.limb[0] ^= 1; /* wrong EVM ADDRESS */
      evm_run(&evm, &t1v.runtime, t1_in, n1, 0);
      CHECK(evm.reverted && evm.ret_buf[0] == BAD_PROOF && evm.sstores == 0);
      check_slots_match(&evm, p, &start_raw, &empty);
      evm.self_addr.limb[0] ^= 1;

      t1_in[base_len + 1] ^= 1; /* mismatched proposed reply */
      evm_run(&evm, &t1v.runtime, t1_in, n1, 0);
      CHECK(evm.reverted && evm.ret_buf[0] == BAD_PROOF && evm.sstores == 0);
      check_slots_match(&evm, p, &start_raw, &empty);
      t1_in[base_len + 1] ^= 1;

      t1_in[base_len + 1 + reply_len] ^= 1; /* mismatched proposed end_root */
      evm_run(&evm, &t1v.runtime, t1_in, n1, 0);
      CHECK(evm.reverted && evm.ret_buf[0] == BAD_PROOF && evm.sstores == 0);
      check_slots_match(&evm, p, &start_raw, &empty);
      t1_in[base_len + 1 + reply_len] ^= 1;

      t1_in[4] ^= 1; /* stale start_root */
      evm_run(&evm, &t1v.runtime, t1_in, n1, 0);
      CHECK(evm.reverted && evm.ret_buf[0] == STALE && evm.sstores == 0 && evm.staticcalls == 0);
      check_slots_match(&evm, p, &start_raw, &empty);
      t1_in[4] ^= 1;
      g_neg_t1 += 6;
    } else {
      /* 9.7 MB Row 18 negative controls (all reject before opening with 0 SSTORE and intact state). */
      load_slots(&evm, &start_raw, &empty);
      t1_in[4] ^= 1; /* stale start_root */
      evm_run(&evm, &t1v.runtime, t1_in, n1, 0);
      CHECK(evm.reverted && evm.ret_buf[0] == STALE && evm.sstores == 0 && evm.staticcalls == 0);
      check_slots_match(&evm, p, &start_raw, &empty);
      t1_in[4] ^= 1;

      t1_in[base_len + 1 + reply_len + 48] ^= 1; /* bad proof header byte */
      evm_run(&evm, &t1v.runtime, t1_in, n1, 0);
      CHECK(evm.reverted && evm.ret_buf[0] == BAD_PROOF && evm.sstores == 0);
      check_slots_match(&evm, p, &start_raw, &empty);
      t1_in[base_len + 1 + reply_len + 48] ^= 1;

      evm.chain_id.limb[0] ^= 1; /* wrong EVM CHAINID */
      evm_run(&evm, &t1v.runtime, t1_in, n1, 0);
      CHECK(evm.reverted && evm.ret_buf[0] == BAD_PROOF && evm.sstores == 0);
      check_slots_match(&evm, p, &start_raw, &empty);
      evm.chain_id.limb[0] ^= 1;

      evm.self_addr.limb[0] ^= 1; /* wrong EVM ADDRESS */
      evm_run(&evm, &t1v.runtime, t1_in, n1, 0);
      CHECK(evm.reverted && evm.ret_buf[0] == BAD_PROOF && evm.sstores == 0);
      check_slots_match(&evm, p, &start_raw, &empty);
      evm.self_addr.limb[0] ^= 1;

      t1_in[base_len + 1] ^= 1; /* wrong proposed reply */
      evm_run(&evm, &t1v.runtime, t1_in, n1, 0);
      CHECK(evm.reverted && evm.ret_buf[0] == BAD_PROOF && evm.sstores == 0);
      check_slots_match(&evm, p, &start_raw, &empty);
      t1_in[base_len + 1] ^= 1;

      t1_in[base_len + 1 + reply_len] ^= 1; /* wrong proposed end_root */
      evm_run(&evm, &t1v.runtime, t1_in, n1, 0);
      CHECK(evm.reverted && evm.ret_buf[0] == BAD_PROOF && evm.sstores == 0);
      check_slots_match(&evm, p, &start_raw, &empty);
      t1_in[base_len + 1 + reply_len] ^= 1;
      g_neg_t1 += 6;
    }

    printf("T6 row %2u %s tag %u size %7u B: steps %10llu gas %10llu (exec %10llu cd %7llu mem %6llu) "
           "peakMem %zu sp %u T1gas %10llu sstore %u (%.2fs)\n",
           g_row, is_writer ? "W" : "R", (unsigned)reply_ptr[0], proof_len,
           (unsigned long long)t6_steps, (unsigned long long)t6_gas,
           (unsigned long long)t6_exec, (unsigned long long)t6_cd, (unsigned long long)t6_mem,
           t6_pmem, t6_sp, (unsigned long long)t1_gas, t1_sst, secs);
    fflush(stdout);
    g_passed++;
  }

  CHECK(!ferror(f) && !fclose(f));
  free(t1_in); free(t6_in); free(proof);
  if (fixed) {
    static const Evm initial = {0};
    CHECK(g_row == (writes ? 8u : 6u) && verified_t6 == g_row && verified_t1 == g_row &&
          g_q10_blocked == g_row && g_replays == 2 && !oversized_rows &&
          real_sstore_rows == (writes ? 2u : 0u));
    CHECK(!memcmp(accepted.slots, initial.slots, sizeof initial.slots));
    printf("O6 one T1 and T6 pair, %u programs, %u missing proofs and %u swaps refused, "
           "%u changes, %u within 30M gas, original slots restored\n",
           g_row, g_q10_blocked, g_replays, real_sstore_rows, fits);
    return 0;
  }
  unsigned want_v = run_row18 ? 24u : 23u, want_over = run_row18 ? 7u : 8u;
  CHECK(g_row == 32 && verified_t6 == want_v && verified_t1 == want_v &&
        oversized_rows == want_over && g_replays == 4 && (!run_row18 || real_sstore_rows >= 1));
  printf("S10 summary: %u/%u vectors verified on T6 and T1+T6 (%u real SSTORE transition, "
         "1 linear rejected, %u oversized >30M gas reported), %u T6 negatives, %u T1 negatives, "
         "%u Q10 missing-proof blocks, %u cross-call replays rejected.\n",
         verified_t6, g_row, real_sstore_rows, oversized_rows, g_neg_t6, g_neg_t1, g_q10_blocked, g_replays);
  return 0;
}
