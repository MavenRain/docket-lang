/* Docket T6. Standalone EVM verifier for T4 STARK proofs (SPEC section 7).
   Uses pure Keccak-384 (never EVM KECCAK256 for state/transcript), native
   ADDMOD/MULMOD over p = 2^251 + 17*2^192 + 1, static PUSH2 jumps only,
   and zero SSTORE or external calls. */
#include "docket_evm.h"
#include <string.h>

enum {
  /* Fixed constants and protocol scalars (bytes 32 .. 2016) */
  M_PRIME = 32, M_MASK64 = 64, M_FIXED_BIT = 96, M_VAL_MASK = 128,
  M_CALL_LEN = 160, M_STMT_OFF = 192, M_STMT_LEN = 224,
  M_PROOF_OFF = 256, M_PROOF_POS = 288, M_PROOF_END = 320,
  M_RANKS = 352, M_CELLS = 384, M_FRESH = 416, M_EMPTY_END = 448,
  M_RESULT_TYPE = 480, M_DKP = 512,
  M_ALPHA = 544, M_BETA = 576, M_GAMMA = 608, M_Q = 640, M_XQ = 672,
  M_U = 704, M_V = 736, M_LAST = 768, M_B0 = 800, M_C1 = 832,
  M_REPLY0 = 864, M_REPLY1 = 896, M_REPLY2 = 928, /* 4 words: 928..1055 */
  /* Keccak-384 layer scratch (1056 .. 1823) */
  M_KCUR = 1056, K_RND = 1088, K_X = 1120, K_T0 = 1152, K_T1 = 1184,
  K_T2 = 1216, K_CARRY = 1248, K_STEP = 1280, K_I = 1312, K_BYTE = 1344,
  K_N = 1376, K_PTR = 1408, K_LEN = 1440, K_OUT = 1472, K_TAG = 1504,
  K_IDX = 1536, K_HPTR = 1568, K_DPTR = 1600, K_DLEN = 1632,
  K_STAG = 1664, K_SHPTR = 1696, K_SID = 1728, K_SI = 1760, R_SAMP = 1792,
  M_KPREF = 1824, M_KSID = 1856, M_KWORD = 1888,
  /* Layer 1..5 AIR subroutine regs (1920 .. 3199) */
  R_COL = 1920, E_A = 1952, E_B = 1984,
  C_A = 2016, C_X = 2048, C_Y = 2080, R_V = 2112,
  L_A = 2144, L_B = 2176,
  B_X = 2208, B_Y = 2240, B_IN = 2272, B_W = 2304, B_WEQ = 2336,
  B_OUT = 2368, B_BOR = 2400, B_D = 2432, B_ALL = 2464, B_I = 2496,
  B_T = 2528, R_BOR = 2560, R_EQ = 2592,
  BW_AP = 2624, BW_BP = 2656, BW_J = 2688, BW_BOR = 2720, R_BW = 2752,
  VAC_USED = 2784, VAC_PTR = 2816, VAC_N = 2848, VAC_J = 2880,
  UNP_X = 2912, UNP_OUT = 2944, UNP_W = 2976, UNP_I = 3008, UNP_J = 3040,
  UNP_V = 3072, R_UNP = 3104,
  /* Sponge / Root regs (3136 .. 4351) */
  SP_SIZE = 3136, SP_OUT = 3168, SP_TOT = 3200, SP_OFF = 3232,
  SP_I = 3264, SP_J = 3296, SP_B = 3328, SP_AT = 3360, SP_BIG = 3392,
  SP_IDX = 3424, SP_SLOT = 3456, SP_RND = 3488, SP_LFSR = 3520,
  SP_Z = 3552, SP_T0 = 3584, SP_T1 = 3616, SP_T2 = 3648, SP_PACK = 3680,
  RT_PRES = 3712, RT_EXP = 3744, RT_I = 3776, RT_J = 3808, RT_K = 3840,
  RT_LVL = 3872, RT_POS = 3904, RT_CELL = 3936, RT_ID = 3968,
  RT_VPTR = 4000, RT_LPTR = 4032, RT_EMPTY = 4064, RT_CNT = 4096,
  RT_SZ = 4128, RT_T0 = 4160, RT_T1 = 4192,
  /* Transition / Decoder / Protocol regs (4224 .. 5631) */
  TR_I = 4224, TR_J = 4256, TR_K = 4288, TR_LIM = 4320, TR_ROM = 4352,
  TR_OP = 4384, TR_D = 4416, TR_ON = 4448, TR_BIND = 4480, TR_STOP = 4512,
  TR_FIN = 4544, TR_RSN = 4576, TR_HIT = 4608, TR_PUT = 4640, TR_INS = 4672,
  TR_DEL = 4704, TR_READ = 4736, TR_POP = 4768, TR_PUSH = 4800, TR_AT = 4832,
  TR_FND = 4864, TR_PTR = 4896, TR_HERE = 4928, TR_SH = 4960,
  TR_ERANKS = 4992, TR_ECELLS = 5024,
  TR_T0 = 5056, TR_T1 = 5088, TR_T2 = 5120, TR_T3 = 5152, TR_T4 = 5184, TR_T5 = 5216,
  /* Call decoder & statement parser regs (shareable before transition) */
  DC_SEL = 4224, DC_PC = 4256, DC_END = 4288, DC_BEND = 4320, DC_USED = 4352,
  DC_DEPTH = 4384, DC_PEND = 4416, DC_KIND = 4448, DC_OP = 4480, DC_GRD = 4512,
  DC_TYPE = 4544, DC_LOC = 4576, DC_DATA = 4608, DC_IX = 4640, DC_X = 4672,
  DC_LIM = 4704, DC_PTR = 4736, DC_NODE = 4768, DC_POS = 4800, DC_N = 4832,
  DC_FLD = 4864, DC_I = 4896, DC_T0 = 4928,
  /* Return slots for 26 subroutines (5248 .. 6079) */
  RET_BASE = 5248,
  VP_A = 6080, VP_B = 6112, R_VP = 6144,
  /* Tables & buffers (6400 .. 16383) */
  M_RC = 6400,          /* 192 bytes (6 words) */
  M_DOMAIN = 6656,      /* 256 bytes (8 words) */
  M_BATCH = 6912,       /* 256 bytes (8 words) */
  M_KLEAF = 7168,       /* 832 bytes (26 words) */
  M_KTMP = 8000,        /* 832 bytes (26 words) */
  M_KCHI = 8832,        /* 160 bytes (5 words) */
  M_KSBUF = 8992,       /* 64 bytes */
  M_CTX = 9056,         /* 64 bytes */
  M_BASE = 9120,        /* 64 bytes */
  M_FS = 9184,          /* 64 bytes */
  M_START = 9248,       /* 64 bytes */
  M_END = 9312,         /* 64 bytes */
  M_PATH = 9376,        /* 64 bytes */
  M_COINS = 9440,       /* 64 bytes */
  M_D_TMP = 9504,       /* 192 bytes (6 words) */
  M_X = 9696,           /* 160 bytes (5 words) */
  M_Y = 9856,           /* 160 bytes (5 words) */
  M_REP = 10016,        /* 160 bytes (5 words) */
  M_ANS = 10176,        /* 160 bytes (5 words) */
  M_HDR_BUF = 10496,    /* 600 bytes (T4_HEADER) */
  M_STMT_BUF = 11264,   /* 2048 bytes (A_PUBLIC) */
  M_EMPTY_H = 13312,    /* 640 bytes (10 * 64) */
  M_EMPTY_L = 13952,    /* 1920 bytes (10 * 192) */
  /* Decoder scratch (16384 .. 36863) */
  M_CODE = 16416,       /* M_CODE-32..M_CODE-1 holds DKP prefix; 1536B tree */
  M_TYPES = 18432,      /* 64 * 32 = 2048 bytes */
  M_ARMS = 20480,       /* 128 * 128 = 16384 bytes (end, depth, node, payload) */
  /* Public ROM (36864 .. 90111) */
  M_ROM = 36864,        /* 128 * 13 * 32 = 53248 bytes */
  /* Image & execution arrays (90112 .. 204799) */
  M_IM_USED = 90112, M_IM_HEAD = 90144, M_IM_COUNT = 90176,
  M_IM_RANK = 90208,    /* 128 * 8 * 32 = 32768 bytes */
  M_IM_CELL = 122976,   /* 256 * 5 * 32 = 40960 bytes */
  M_ACTIVE = 163936,    /* 129 * 32 = 4128 bytes */
  M_DEPTH = 168064,     /* 129 * 32 = 4128 bytes */
  M_ENV = 172192,       /* 64 * 5 * 32 = 10240 bytes */
  M_LESS = 182432,      /* 128 * 32 = 4096 bytes */
  M_PREV = 186528,      /* 8 * 32 = 256 bytes */
  M_USED_ARR = 186784,  /* 128 * 32 = 4096 bytes */
  /* Root & Sponge arrays (192512 .. 260095) */
  M_STACK = 192512,     /* 10 * 7 * 32 = 2240 bytes */
  M_RIGHT = 194752,     /* 7 * 32 = 224 bytes */
  M_MSG_B = 195072,     /* 224 bytes (7 words >= 208) */
  M_MSG_N = 195296,
  M_MSG_POS = 195328,   /* 12 * 32 = 384 bytes */
  M_MSG_SWAP = 195712,  /* 12 * 32 = 384 bytes */
  M_MSG_V = 196096,     /* 12 * 32 = 384 bytes */
  M_BITS = 196608,      /* 25 * 64 * 32 = 51200 bytes */
  M_CBITS = 247808,     /* 5 * 64 * 32 = 10240 bytes */
  M_UBITS = 258048      /* 64 * 32 = 2048 bytes */
};

typedef struct {
  Label entry;
  unsigned ret_slot;
  Label rets[64];
  unsigned count;
} Sub;

typedef struct {
  Label bad_input, bad_proof, refuse;
  Profile p;
  Sub s_perm, s_kzero, s_kabs, s_kfin, s_kstart, s_kdig, s_ksamp;
  Sub s_col, s_eq, s_choose, s_bit, s_both, s_either, s_parity;
  Sub s_borrow, s_bword, s_vacant, s_unpack, s_sponge, s_root, s_expr;
  Sub s_vplus, s_vminus, s_lt10, s_match10, s_field;
} T6;

#define P(x) asm_push(a, (x))
#define O(name) asm_op(a, EVM_OP_##name)
#define OP_ADDMOD asm_put(a, 0x08)
#define OP_MULMOD asm_put(a, 0x09)
#define OP_XOR asm_put(a, 0x18)
#define OP_BYTE asm_put(a, 0x1a)
#define OP_CALLDATACOPY asm_put(a, 0x37)
#define OP_MSTORE8 asm_put(a, 0x53)
#define OP_SWAP1 asm_put(a, 0x90)
#define OP_SWAP2 asm_put(a, 0x91)
#define M(x) do { P(x); O(MLOAD); } while (0)
#define W(x) do { P(x); O(MSTORE); } while (0)
#define SET(x, y) do { P(y); W(x); } while (0)
#define CP(x, y) do { M(y); W(x); } while (0)
#define INC(x, n) do { M(x); P(n); O(ADD); W(x); } while (0)
#define DEC(x, n) do { P(n); M(x); O(SUB); W(x); } while (0)
#define IS(x, n) do { M(x); P(n); O(EQ); } while (0)
#define L() asm_label(a)
#define AT(l) asm_jumpdest(a, l)
#define GO(l) asm_jump(a, l)
#define IF(l) asm_jump_if(a, l)
#define NEED(l) do { O(ISZERO); IF(l); } while (0)

static void sub_init(Asm *a, Sub *s, unsigned idx) {
  s->entry = L();
  s->ret_slot = RET_BASE + 32 * idx;
  s->count = 0;
}

static void sub_call(Asm *a, Sub *s) {
  Label r = L();
  if (s->count >= 64) { a->full = 1; return; }
  unsigned id = s->count++;
  s->rets[id] = r;
  P(id); W(s->ret_slot);
  GO(s->entry);
  AT(r);
}

static void sub_dispatch(Asm *a, const Sub *s, unsigned lo, unsigned hi, Label bad) {
  if (hi - lo <= 4) {
    for (unsigned i = lo; i < hi; i++) {
      M(s->ret_slot); P(i); O(EQ); IF(s->rets[i]);
    }
    GO(bad);
    return;
  }
  unsigned mid = lo + (hi - lo) / 2;
  Label left = L();
  P(mid); M(s->ret_slot); O(LT); IF(left);
  sub_dispatch(a, s, mid, hi, bad);
  AT(left);
  sub_dispatch(a, s, lo, mid, bad);
}

static void sub_return(Asm *a, Sub *s, Label bad) {
  sub_dispatch(a, s, 0, s->count, bad);
}

#include "t6_keccak.inc"
#include "t6_air.inc"

/* Emit literal big-endian n of width bytes at memory offset pos. */
static void lit_mem(Asm *a, unsigned pos, unsigned n, unsigned width) {
  P(n); P(256 - 8 * width); O(SHL); W(pos);
}

/* Decoder helpers: check span and read n bytes from M_CODE buffer. */
static void dc_span(Asm *a, T6 *t, unsigned n) {
  M(DC_END); M(DC_PC); P(n); O(ADD); O(GT); IF(t->bad_proof);
}
static void dc_field(Asm *a, T6 *t, unsigned n, unsigned dst) {
  dc_span(a, t, n);
  M(DC_PC); O(MLOAD); P(256 - 8 * n); O(SHR); W(dst);
  INC(DC_PC, n);
}

/* Expression decoder subroutine: outputs DC_TYPE, DC_LOC (0 or slot+1), DC_DATA. */
static void emit_dc_expr(Asm *a, T6 *t) {
  Label is_loc = L(), done = L();
  AT(t->s_expr.entry);
  dc_field(a, t, 1, DC_X);
  IS(DC_X, 0); IF(is_loc);
  P(3); M(DC_X); O(GT); IF(t->bad_proof);
  P(1); M(DC_X); O(SUB); W(DC_TYPE);
  SET(DC_LOC, 0); SET(DC_DATA, 0);
  IS(DC_X, 1); IF(done);
  dc_span(a, t, 32);
  M(DC_PC); O(MLOAD); W(DC_DATA);
  INC(DC_PC, 32);
  GO(done);
  AT(is_loc);
  dc_field(a, t, 4, DC_IX);
  M(DC_DEPTH); M(DC_IX); O(LT); NEED(t->bad_proof);
  M(DC_IX); M(DC_DEPTH); O(SUB); W(DC_LOC); /* depth - index in 1..depth */
  P(1); M(DC_LOC); O(SUB); P(5); O(SHL); P(M_TYPES); O(ADD); O(MLOAD); W(DC_TYPE);
  SET(DC_DATA, 0);
  AT(done);
  sub_return(a, &t->s_expr, t->bad_proof);
}

/* Store 4 little-endian 64-bit limbs of DC_DATA into ROM row at DC_PTR + offset. */
static void store_limbs(Asm *a, unsigned off) {
  for (unsigned j = 0; j < 4; j++) {
    M(DC_DATA);
    if (j) { P(64 * j); O(SHR); }
    M(M_MASK64); O(AND);
    M(DC_PTR); P(off + 32 * j); O(ADD); O(MSTORE);
  }
}

/* Decode base_call (calldata offset 2, length M_CALL_LEN) -> M_DKP, M_RESULT_TYPE,
   M_START (48 bytes + 16 pad), M_ROM[0..127][0..12]. */
static void emit_decode_call_full(Asm *a, T6 *t) {
  Label is_prog = L(), ready = L();
  SET(M_START, 0); SET(M_START + 32, 0);
  P(48); P(6); P(M_START); OP_CALLDATACOPY;
  P(2); O(CALLDATALOAD); P(224); O(SHR); W(DC_SEL);
  IS(DC_SEL, SELECT); IF(is_prog);
  for (unsigned op = 1; op <= 7; op++) {
    Label next = L();
    unsigned n = op == T_PUT ? 2 : op <= T_ENQ ? 1 : 0;
    unsigned rtype = op == T_GET ? t->p.types.value + 2 :
                     op == T_DEQ || op == T_PEEK ? t->p.types.item + 2 :
                     op == T_SIZE ? D_NAT : D_UNIT;
    IS(DC_SEL, SELECT + op); O(ISZERO); IF(next);
    IS(M_CALL_LEN, FRAME + 32 * n); NEED(t->bad_proof);
    SET(M_RESULT_TYPE, rtype);
    lit_mem(a, M_CODE, 1, 1);
    lit_mem(a, M_CODE + 1, 11 + 33 * n, 4);
    lit_mem(a, M_CODE + 5, op - 1 + (op == T_ENQ ? 128 : 0), 1);
    unsigned pos = M_CODE + 6;
    for (unsigned j = 0; j < n; j++) {
      unsigned sort = j ? t->p.types.value : op == T_ENQ ? t->p.types.item : t->p.types.key;
      lit_mem(a, pos, sort + 1, 1);
      P(2 + FRAME + 32 * j); O(CALLDATALOAD); W(pos + 1);
      pos += 33;
    }
    lit_mem(a, pos, 0, 1);
    lit_mem(a, pos + 1, 5, 4);
    SET(pos + 5, 0);
    SET(DC_BEND, pos + 10);
    GO(ready);
    AT(next);
  }
  GO(t->bad_proof);
  AT(is_prog);
  P(PREFIX); M(M_CALL_LEN); O(GT); NEED(t->bad_proof);
  P(PREFIX + WIRE_MAX); M(M_CALL_LEN); O(GT); IF(t->bad_proof);
  P(2 + FRAME); O(CALLDATALOAD); P(248); O(SHR); W(M_RESULT_TYPE);
  P(4); M(M_RESULT_TYPE); O(GT); IF(t->bad_proof);
  P(PREFIX); M(M_CALL_LEN); O(SUB); W(DC_X);
  P(M_CODE); M(DC_X); O(ADD); W(DC_BEND);
  M(DC_X); P(2 + PREFIX); P(M_CODE); OP_CALLDATACOPY;
  AT(ready);
  P(0x444b50); P(40); O(SHL); M(DC_SEL); P(8); O(SHL); O(OR); M(M_RESULT_TYPE); O(OR);
  W(M_CODE - 32);
  P(M_CODE - 8); M(DC_BEND); O(SUB); P(M_CODE - 8); O(SHA3); W(M_DKP);

  Label zrom = L(), loop = L(), done = L(), k_call = L(), k_case = L(), k_ret_pop = L();
  Label arg_key = L(), arg_val = L(), arg_done = L();
  Label rt_get = L(), rt_opt = L(), rt_size = L(), rt_ok = L(), pad_rom = L(), pad_done = L();
  SET(DC_I, 0);
  AT(zrom);
  P(0); P(M_ROM); M(DC_I); O(ADD); O(MSTORE);
  INC(DC_I, 32);
  P(128 * 13 * 32); M(DC_I); O(LT); IF(zrom);
  SET(DC_PC, M_CODE); CP(DC_END, DC_BEND);
  SET(DC_USED, 0); SET(DC_DEPTH, 0); SET(DC_PEND, 0);
  AT(loop);
  M(DC_END); M(DC_PC); O(LT); NEED(t->bad_proof);
  P(NODE_MAX); M(DC_USED); O(LT); NEED(t->bad_proof);
  dc_field(a, t, 1, DC_KIND);
  dc_field(a, t, 4, DC_X);
  M(DC_X); M(DC_PC); O(ADD); M(DC_END); O(EQ); NEED(t->bad_proof);
  CP(DC_NODE, DC_USED); INC(DC_USED, 1);
  M(DC_NODE); P(13 * 32); O(MUL); P(M_ROM); O(ADD); W(DC_PTR);
  IS(DC_KIND, 2); IF(k_case);
  IS(DC_KIND, 1); IF(k_call);
  IS(DC_KIND, 0); NEED(t->bad_proof);
  sub_call(a, &t->s_expr);
  M(DC_TYPE); M(M_RESULT_TYPE); O(EQ); NEED(t->bad_proof);
  M(DC_PC); M(DC_END); O(EQ); NEED(t->bad_proof);
  M(DC_LOC); M(DC_PTR); P(3 * 32); O(ADD); O(MSTORE);
  store_limbs(a, 5 * 32);
  M(DC_PEND); IF(k_ret_pop);
  M(DC_END); M(DC_BEND); O(EQ); NEED(t->bad_proof);
  GO(done);
  AT(k_ret_pop);
  DEC(DC_PEND, 1);
  M(DC_PEND); P(7); O(SHL); P(M_ARMS); O(ADD); W(DC_T0);
  CP(DC_PC, DC_END);
  M(DC_T0); O(MLOAD); W(DC_END);
  M(DC_T0); P(32); O(ADD); O(MLOAD); W(DC_DEPTH);
  M(DC_T0); P(96); O(ADD); O(MLOAD);
  M(DC_DEPTH); P(5); O(SHL); P(M_TYPES); O(ADD); O(MSTORE);
  INC(DC_DEPTH, 1);
  M(DC_USED);
  M(DC_T0); P(64); O(ADD); O(MLOAD); P(13 * 32); O(MUL); P(M_ROM + 64); O(ADD); O(MSTORE);
  GO(loop);

  AT(k_case);
  sub_call(a, &t->s_expr);
  P(2); M(DC_TYPE); O(GT); NEED(t->bad_proof);
  P(TREE_DEPTH); M(DC_DEPTH); O(LT); NEED(t->bad_proof);
  P(NODE_MAX); M(DC_PEND); O(LT); NEED(t->bad_proof);
  dc_span(a, t, 10);
  M(DC_PC); P(1); O(ADD); O(MLOAD); P(224); O(SHR); W(DC_X);
  M(DC_PC); M(DC_END); O(SUB); M(DC_X); P(10); O(ADD); O(GT); IF(t->bad_proof);
  M(DC_PC); P(5); O(ADD); M(DC_X); O(ADD); W(DC_LIM);
  P(8); M(DC_PTR); O(MSTORE);
  M(DC_LOC); M(DC_PTR); P(3 * 32); O(ADD); O(MSTORE);
  store_limbs(a, 5 * 32);
  M(DC_PEND); P(7); O(SHL); P(M_ARMS); O(ADD); W(DC_T0);
  M(DC_END); M(DC_T0); O(MSTORE);
  M(DC_DEPTH); M(DC_T0); P(32); O(ADD); O(MSTORE);
  M(DC_NODE); M(DC_T0); P(64); O(ADD); O(MSTORE);
  P(2); M(DC_TYPE); O(SUB); M(DC_T0); P(96); O(ADD); O(MSTORE);
  INC(DC_PEND, 1);
  CP(DC_END, DC_LIM);
  GO(loop);

  AT(k_call);
  dc_field(a, t, 1, DC_OP);
  P(TREE_DEPTH); M(DC_DEPTH); O(LT); NEED(t->bad_proof);
  M(DC_OP); P(7); O(SHR); W(DC_GRD);
  M(DC_OP); P(127); O(AND); P(1); O(ADD); W(DC_OP);
  P(7); M(DC_OP); O(GT); IF(t->bad_proof);
  IS(DC_OP, T_PUT); IS(DC_OP, T_ENQ); O(OR); O(ISZERO); M(DC_GRD); O(AND); IF(t->bad_proof);
  IS(DC_OP, T_ENQ); M(DC_GRD); O(ISZERO); O(AND); IF(t->bad_proof);
  M(DC_OP); M(DC_PTR); O(MSTORE);
  M(DC_GRD); M(DC_PTR); P(32); O(ADD); O(MSTORE);
  P(T_ENQ); M(DC_OP); O(GT); IF(arg_done);
  sub_call(a, &t->s_expr);
  M(DC_LOC); M(DC_PTR); P(3 * 32); O(ADD); O(MSTORE);
  store_limbs(a, 5 * 32);
  IS(DC_OP, T_ENQ); O(ISZERO); IF(arg_key);
  IS(DC_TYPE, t->p.types.item); NEED(t->bad_proof);
  GO(arg_done);
  AT(arg_key);
  IS(DC_TYPE, t->p.types.key); NEED(t->bad_proof);
  IS(DC_OP, T_PUT); IF(arg_val);
  GO(arg_done);
  AT(arg_val);
  sub_call(a, &t->s_expr);
  IS(DC_TYPE, t->p.types.value); NEED(t->bad_proof);
  M(DC_LOC); M(DC_PTR); P(4 * 32); O(ADD); O(MSTORE);
  store_limbs(a, 9 * 32);
  AT(arg_done);
  SET(DC_TYPE, D_UNIT);
  IS(DC_OP, T_GET); IF(rt_get);
  IS(DC_OP, T_SIZE); IF(rt_size);
  P(T_ENQ); M(DC_OP); O(GT); IF(rt_opt);
  GO(rt_ok);
  AT(rt_get); SET(DC_TYPE, t->p.types.value + 2); GO(rt_ok);
  AT(rt_opt); SET(DC_TYPE, t->p.types.item + 2); GO(rt_ok);
  AT(rt_size); SET(DC_TYPE, D_NAT);
  AT(rt_ok);
  M(DC_TYPE); M(DC_DEPTH); P(5); O(SHL); P(M_TYPES); O(ADD); O(MSTORE);
  INC(DC_DEPTH, 1);
  GO(loop);

  AT(done);
  CP(DC_I, DC_USED);
  AT(pad_rom);
  P(128); M(DC_I); O(LT); NEED(pad_done);
  P(9); M(DC_I); P(13 * 32); O(MUL); P(M_ROM); O(ADD); O(MSTORE);
  INC(DC_I, 1);
  GO(pad_rom);
  AT(pad_done);
}

static void emit_take_field(Asm *a, T6 *t) {
  AT(t->s_field.entry);
  P(4); M(DC_POS); M(M_STMT_LEN); O(SUB); O(LT); IF(t->bad_proof);
  P(M_STMT_BUF); M(DC_POS); O(ADD); O(MLOAD); P(224); O(SHR); W(DC_N);
  P(65535); M(DC_N); O(GT); IF(t->bad_proof);
  INC(DC_POS, 4);
  M(DC_POS); M(M_STMT_LEN); O(SUB); M(DC_N); O(GT); IF(t->bad_proof);
  P(M_STMT_BUF); M(DC_POS); O(ADD); W(DC_FLD);
  M(DC_POS); M(DC_N); O(ADD); W(DC_POS);
  sub_return(a, &t->s_field, t->bad_proof);
}
static void take_field(Asm *a, T6 *t) { sub_call(a, &t->s_field); }

/* Verify all 13 framed fields of SPEC section 7 in M_STMT_BUF. */
static void emit_check_statement(Asm *a, T6 *t, const unsigned char inst[36], const unsigned char empty_root[48]) {
  SET(DC_POS, 0);
  /* Field 0: "DK" (2 bytes) */
  take_field(a, t);
  IS(DC_N, 2); NEED(t->bad_proof);
  M(DC_FLD); O(MLOAD); P(240); O(SHR); P(0x444b); O(EQ); NEED(t->bad_proof);
  /* Field 1: route = 4 (1 byte) */
  take_field(a, t);
  IS(DC_N, 1); NEED(t->bad_proof);
  M(DC_FLD); O(MLOAD); P(248); O(SHR); P(4); O(EQ); NEED(t->bad_proof);
  /* Field 2: interpreter version = 1 (1 byte) */
  take_field(a, t);
  IS(DC_N, 1); NEED(t->bad_proof);
  M(DC_FLD); O(MLOAD); P(248); O(SHR); P(1); O(EQ); NEED(t->bad_proof);
  /* Field 3: constraint version = 1 (1 byte) */
  take_field(a, t);
  IS(DC_N, 1); NEED(t->bad_proof);
  M(DC_FLD); O(MLOAD); P(248); O(SHR); P(1); O(EQ); NEED(t->bad_proof);
  /* Field 4: nonzero 32-byte chain ID */
  take_field(a, t);
  IS(DC_N, 32); NEED(t->bad_proof);
  M(DC_FLD); O(MLOAD); O(ISZERO); IF(t->bad_proof);
  /* Field 5: nonzero 20-byte contract address */
  take_field(a, t);
  IS(DC_N, 20); NEED(t->bad_proof);
  M(DC_FLD); O(MLOAD); P(96); O(SHR); O(ISZERO); IF(t->bad_proof);
  /* Field 6: exact 36-byte compile-time instance */
  take_field(a, t);
  IS(DC_N, 36); NEED(t->bad_proof);
  asm_push_word(a, inst); M(DC_FLD); O(MLOAD); O(EQ); NEED(t->bad_proof);
  {
    unsigned char w1[32] = {0};
    memcpy(w1, inst + 32, 4);
    asm_push_word(a, w1); M(DC_FLD); P(32); O(ADD); O(MLOAD); P(224); O(SHR); P(224); O(SHL);
    O(EQ); NEED(t->bad_proof);
  }
  /* Field 7: exact 12-byte resource profile: 01 06 00 80 40 80 80 01 00 02 00 80 */
  take_field(a, t);
  IS(DC_N, 12); NEED(t->bad_proof);
  {
    unsigned char lim[32] = {1,6,0,128,64,128,128,1,0,2,0,128};
    asm_push_word(a, lim); M(DC_FLD); O(MLOAD); P(160); O(SHR); P(160); O(SHL);
    O(EQ); NEED(t->bad_proof);
  }
  /* Field 8: exact 32-byte DKP program ID */
  take_field(a, t);
  IS(DC_N, 32); NEED(t->bad_proof);
  M(DC_FLD); O(MLOAD); M(M_DKP); O(EQ); NEED(t->bad_proof);
  /* Field 9: typed arguments == base_call[52 .. M_CALL_LEN-1] */
  take_field(a, t);
  P(FRAME); M(M_CALL_LEN); O(SUB); M(DC_N); O(EQ); NEED(t->bad_proof);
  {
    Label arg_loop = L(), arg_done = L();
    SET(DC_I, 0);
    AT(arg_loop);
    M(DC_N); M(DC_I); O(LT); NEED(arg_done);
    M(DC_FLD); M(DC_I); O(ADD); O(MLOAD); P(248); O(SHR);
    P(2 + FRAME); M(DC_I); O(ADD); O(CALLDATALOAD); P(248); O(SHR);
    O(EQ); NEED(t->bad_proof);
    INC(DC_I, 1);
    GO(arg_loop);
    AT(arg_done);
  }
  /* Field 10: exact 48-byte start root == M_START */
  take_field(a, t);
  IS(DC_N, 48); NEED(t->bad_proof);
  M(DC_FLD); O(MLOAD); M(M_START); O(EQ); NEED(t->bad_proof);
  M(DC_FLD); P(32); O(ADD); O(MLOAD); P(128); O(SHR); P(128); O(SHL);
  M(M_START + 32); O(EQ); NEED(t->bad_proof);
  /* Field 11: tagged result -> unpack M_REPLY0..M_REPLY5 */
  take_field(a, t);
  M(DC_N); O(ISZERO); IF(t->bad_proof);
  SET(M_REPLY1, 0);
  for (unsigned j = 0; j < 4; j++) SET(M_REPLY2 + 32 * j, 0);
  M(DC_FLD); O(MLOAD); P(248); O(SHR); W(M_REPLY0);
  P(2); M(M_REPLY0); O(GT); IF(t->bad_proof);
  {
    Label rep_stop = L(), rep_noopt = L(), rep_nodata = L(), rep_check = L();
    SET(DC_X, 1); /* at = 1 */
    M(M_REPLY0); IF(rep_stop);
    P(D_OPT_NAT); M(M_RESULT_TYPE); O(LT); IF(rep_noopt);
    P(2); M(DC_N); O(LT); IF(t->bad_proof);
    M(DC_FLD); P(1); O(ADD); O(MLOAD); P(248); O(SHR); W(M_REPLY1);
    P(1); M(M_REPLY1); O(GT); IF(t->bad_proof);
    SET(DC_X, 2);
    AT(rep_noopt);
    /* data present iff type == NAT || type == WORD || reply[1] != 0 */
    IS(M_RESULT_TYPE, D_NAT); IS(M_RESULT_TYPE, D_WORD); O(OR); M(M_REPLY1); O(OR);
    O(ISZERO); IF(rep_nodata);
    M(DC_X); M(DC_N); O(SUB); P(32); O(EQ); NEED(t->bad_proof);
    M(DC_FLD); M(DC_X); O(ADD); O(MLOAD); W(DC_DATA);
    for (unsigned j = 0; j < 4; j++) {
      M(DC_DATA);
      if (j) { P(64 * j); O(SHR); }
      M(M_MASK64); O(AND);
      W(M_REPLY2 + 32 * j);
    }
    INC(DC_X, 32);
    AT(rep_nodata);
    AT(rep_stop);
    AT(rep_check);
    M(DC_X); M(DC_N); O(EQ); NEED(t->bad_proof);
    (void)rep_check;
  }
  /* Field 12: exact 48-byte end root, and exact end of statement! */
  take_field(a, t);
  IS(DC_N, 48); NEED(t->bad_proof);
  M(DC_POS); M(M_STMT_LEN); O(EQ); NEED(t->bad_proof);
  M(DC_FLD); O(MLOAD); W(M_END);
  M(DC_FLD); P(32); O(ADD); O(MLOAD); P(128); O(SHR); P(128); O(SHL); W(M_END + 32);
  /* If reason != 0, end_root must equal start_root. */
  {
    Label ok_end = L();
    M(M_REPLY0); O(ISZERO); IF(ok_end);
    M(M_END); M(M_START); O(EQ); NEED(t->bad_proof);
    M(M_END + 32); M(M_START + 32); O(EQ); NEED(t->bad_proof);
    AT(ok_end);
  }
  /* Compute M_FRESH and M_EMPTY_END against compile-time empty_root. */
  {
    unsigned char e0[32], e1[32] = {0};
    memcpy(e0, empty_root, 32);
    memcpy(e1, empty_root + 32, 16);
    asm_push_word(a, e0); M(M_START); O(EQ);
    asm_push_word(a, e1); M(M_START + 32); O(EQ); O(AND); W(M_FRESH);
    asm_push_word(a, e0); M(M_END); O(EQ);
    asm_push_word(a, e1); M(M_END + 32); O(EQ); O(AND); W(M_EMPTY_END);
  }
}

/* Compute order-8 domain powers M_DOMAIN[0..7] = 3^((p-1)/8 * i) mod p. */
static void emit_domain(Asm *a, T6 *t) {
  Label exp_loop = L(), no_mul = L(), dom_loop = L();
  SET(TR_T0, 3); /* a = 3 */
  SET(TR_T1, 1); /* w = 1 */
  SET(TR_I, 0);
  AT(exp_loop);
  IS(TR_I, 248); IS(TR_I, 193); O(OR); IS(TR_I, 189); O(OR); O(ISZERO); IF(no_mul);
  M(TR_T1); M(TR_T0); fp_mul_s(a); W(TR_T1);
  AT(no_mul);
  M(TR_T0); M(TR_T0); fp_mul_s(a); W(TR_T0);
  INC(TR_I, 1);
  P(249); M(TR_I); O(LT); IF(exp_loop);
  /* Fill M_DOMAIN[0..7] */
  SET(TR_T0, 1);
  SET(TR_I, 0);
  AT(dom_loop);
  M(TR_T0); P(M_DOMAIN); M(TR_I); P(5); O(SHL); O(ADD); O(MSTORE);
  M(TR_T0); M(TR_T1); fp_mul_s(a); W(TR_T0);
  INC(TR_I, 1);
  P(8); M(TR_I); O(LT); IF(dom_loop);
  /* Check w^8 == 1 and domain[4] == p - 1. */
  IS(TR_T0, 1); NEED(t->bad_proof);
  P(1); M(M_PRIME); O(SUB); M(M_DOMAIN + 4 * 32); O(EQ); NEED(t->bad_proof);
}

/* Full T4 verification protocol matching src/stark_fri.inc. */
static void emit_protocol(Asm *a, T6 *t) {
  /* Check header bytes 0..4 == "DK\x04\x01\x01", ranks <= 128, cells <= 256. */
  M(M_HDR_BUF); P(216); O(SHR); P(0x444b040101ull); O(EQ); NEED(t->bad_proof);
  M(M_HDR_BUF); P(208); O(SHR); P(255); O(AND); W(M_RANKS);
  M(M_HDR_BUF); P(192); O(SHR); P(65535); O(AND); W(M_CELLS);
  P(128); M(M_RANKS); O(GT); IF(t->bad_proof);
  P(256); M(M_CELLS); O(GT); IF(t->bad_proof);
  /* M_CTX = H(1, M_STMT_LEN, M_HDR_BUF[0..7] || M_STMT_BUF[0..M_STMT_LEN-1]) */
  SET(M_KCUR, M_KTMP); SET(K_TAG, 1); CP(K_IDX, M_STMT_LEN);
  sub_call(a, &t->s_kstart);
  SET(K_PTR, M_HDR_BUF); SET(K_LEN, 8); sub_call(a, &t->s_kabs);
  SET(K_PTR, M_STMT_BUF); CP(K_LEN, M_STMT_LEN); sub_call(a, &t->s_kabs);
  SET(K_OUT, M_CTX); sub_call(a, &t->s_kfin);
  /* M_BASE = H(6, 0, M_CTX || M_HDR_BUF[8..55]) */
  SET(K_TAG, 6); SET(K_IDX, 0); SET(K_HPTR, M_CTX);
  SET(K_DPTR, M_HDR_BUF + 8); SET(K_DLEN, 48); SET(K_OUT, M_BASE);
  sub_call(a, &t->s_kdig);
  /* alpha = sample(6, M_BASE, 1), beta = sample(7, M_BASE, 2), both nonzero. */
  SET(K_STAG, 6); SET(K_SHPTR, M_BASE); SET(K_SID, 1); sub_call(a, &t->s_ksamp);
  CP(M_ALPHA, R_SAMP); M(M_ALPHA); O(ISZERO); IF(t->bad_proof);
  SET(K_STAG, 7); SET(K_SHPTR, M_BASE); SET(K_SID, 2); sub_call(a, &t->s_ksamp);
  CP(M_BETA, R_SAMP); M(M_BETA); O(ISZERO); IF(t->bad_proof);
  /* Decode canonical u, v, b[0..7], last (< M_PRIME). */
  M(M_HDR_BUF + 56); W(M_U); M(M_PRIME); M(M_U); O(LT); NEED(t->bad_proof);
  M(M_HDR_BUF + 88); W(M_V); M(M_PRIME); M(M_V); O(LT); NEED(t->bad_proof);
  {
    Label bl = L();
    SET(TR_I, 0);
    AT(bl);
    P(M_HDR_BUF + 120); M(TR_I); O(ADD); O(MLOAD); W(TR_T0);
    M(M_PRIME); M(TR_T0); O(LT); NEED(t->bad_proof);
    M(TR_T0); P(M_BATCH); M(TR_I); O(ADD); O(MSTORE);
    INC(TR_I, 32);
    P(256); M(TR_I); O(LT); IF(bl);
  }
  /* M_FS = H(8, 0, M_BASE || M_HDR_BUF[56..375]) (320 bytes); gamma = sample(8, M_FS, 0) */
  SET(K_TAG, 8); SET(K_IDX, 0); SET(K_HPTR, M_BASE);
  SET(K_DPTR, M_HDR_BUF + 56); SET(K_DLEN, 320); SET(K_OUT, M_FS);
  sub_call(a, &t->s_kdig);
  SET(K_STAG, 8); SET(K_SHPTR, M_FS); SET(K_SID, 0); sub_call(a, &t->s_ksamp);
  CP(M_GAMMA, R_SAMP);
  M(M_HDR_BUF + 376); W(M_LAST); M(M_PRIME); M(M_LAST); O(LT); NEED(t->bad_proof);
  /* FRI fold check for i = 0..3:
     (2*last - (b[i]+b[i+4])) * domain[i] == gamma * (b[i] - b[i+4]) (mod p). */
  {
    Label fl = L();
    SET(TR_I, 0);
    AT(fl);
    P(M_BATCH); M(TR_I); O(ADD); O(MLOAD); W(TR_T0);         /* a */
    P(M_BATCH + 128); M(TR_I); O(ADD); O(MLOAD); W(TR_T1);   /* d */
    M(M_LAST); M(M_LAST); fp_add_s(a);
    M(TR_T0); M(TR_T1); fp_add_s(a);
    fp_sub_s(a);
    P(M_DOMAIN); M(TR_I); O(ADD); O(MLOAD);
    fp_mul_s(a);
    W(TR_T2); /* lhs */
    M(M_GAMMA); M(TR_T0); M(TR_T1); fp_sub_s(a); fp_mul_s(a);
    M(TR_T2); O(EQ); NEED(t->bad_proof);
    INC(TR_I, 32);
    P(128); M(TR_I); O(LT); IF(fl);
  }
  /* M_COINS = H(9, 0, M_FS || M_HDR_BUF[376..407]); q = coins[0] & 7 */
  SET(K_TAG, 9); SET(K_IDX, 0); SET(K_HPTR, M_FS);
  SET(K_DPTR, M_HDR_BUF + 376); SET(K_DLEN, 32); SET(K_OUT, M_COINS);
  sub_call(a, &t->s_kdig);
  M(M_COINS); P(248); O(SHR); P(7); O(AND); W(M_Q);
  P(M_DOMAIN); M(M_Q); P(5); O(SHL); O(ADD); O(MLOAD); W(M_XQ);
  /* Begin leaf hash: H(4, q, ctx || salt[48]) on M_KLEAF */
  SET(M_KCUR, M_KLEAF); SET(K_TAG, 4); CP(K_IDX, M_Q);
  sub_call(a, &t->s_kstart);
  SET(K_PTR, M_CTX); SET(K_LEN, 48); sub_call(a, &t->s_kabs);
  SET(K_PTR, M_HDR_BUF + 408); SET(K_LEN, 48); sub_call(a, &t->s_kabs);
  /* Execute AIR verifier pass. */
  SET(M_B0, 0); SET(M_C1, 0);
  emit_transition(a, t, (unsigned)t->p.capacity);
  /* Read blinding columns u1 and d1; fold u1 * x_q into M_C1. */
  sub_call(a, &t->s_col);
  M(M_C1); M(R_COL); M(M_XQ); fp_mul_s(a); fp_add_s(a); W(M_C1);
  sub_call(a, &t->s_col);
  /* Require exact EOF! */
  M(M_PROOF_POS); M(M_PROOF_END); O(EQ); NEED(t->bad_proof);
  /* Finish leaf hash and verify 3 Merkle siblings against M_HDR_BUF[8..55]. */
  SET(M_KCUR, M_KLEAF); SET(K_OUT, M_PATH); sub_call(a, &t->s_kfin);
  {
    Label ml = L(), is_odd = L(), m_next = L();
    M(M_Q); P(8); O(ADD); W(TR_T0); /* node = 8 + q */
    SET(TR_I, 1);
    AT(ml);
    /* sib at M_HDR_BUF + 408 + 48 * TR_I */
    M(TR_I); P(48); O(MUL); P(M_HDR_BUF + 408); O(ADD); W(TR_T1);
    SET(K_TAG, 5); M(TR_T0); P(1); O(SHR); W(K_IDX);
    M(TR_T0); P(1); O(AND); IF(is_odd);
    SET(K_HPTR, M_PATH); CP(K_DPTR, TR_T1); GO(m_next);
    AT(is_odd);
    CP(K_HPTR, TR_T1); SET(K_DPTR, M_PATH);
    AT(m_next);
    SET(K_DLEN, 48); SET(K_OUT, M_PATH);
    sub_call(a, &t->s_kdig);
    M(TR_T0); P(1); O(SHR); W(TR_T0);
    INC(TR_I, 1);
    P(4); M(TR_I); O(LT); IF(ml);
  }
  /* Compare M_PATH (48B) == M_HDR_BUF[8..55] (48B) */
  M(M_PATH); M(M_HDR_BUF + 8); O(EQ); NEED(t->bad_proof);
  M(M_PATH + 32); M(M_HDR_BUF + 40); P(128); O(SHR); P(128); O(SHL); O(EQ); NEED(t->bad_proof);
  /* Compare M_B0 == M_BATCH[M_Q] */
  P(M_BATCH); M(M_Q); P(5); O(SHL); O(ADD); O(MLOAD); M(M_B0); O(EQ); NEED(t->bad_proof);
  /* Compare M_C1 == (u + v * x_q) * x_q (mod p) */
  M(M_U); M(M_V); M(M_XQ); fp_mul_s(a); fp_add_s(a); M(M_XQ); fp_mul_s(a);
  M(M_C1); O(EQ); NEED(t->bad_proof);
  /* Accepted: return 1 byte 0x01. */
  SET(0, 1); P(1); P(31); O(RETURN);
}

static int t6_runtime(Asm *a, Profile p, const Raw *empty) {
  unsigned char inst[INSTANCE_BYTES];
  instance_bytes(p, inst);
  asm_init(a);
  T6 t;
  memset(&t, 0, sizeof t);
  t.p = p;
  t.bad_input = L(); t.bad_proof = L(); t.refuse = L();
  sub_init(a, &t.s_perm, 0); sub_init(a, &t.s_kzero, 1);
  sub_init(a, &t.s_kabs, 2); sub_init(a, &t.s_kfin, 3);
  sub_init(a, &t.s_kstart, 4); sub_init(a, &t.s_kdig, 5);
  sub_init(a, &t.s_ksamp, 6); sub_init(a, &t.s_col, 7);
  sub_init(a, &t.s_eq, 8); sub_init(a, &t.s_choose, 9);
  sub_init(a, &t.s_bit, 10); sub_init(a, &t.s_both, 11);
  sub_init(a, &t.s_either, 12); sub_init(a, &t.s_parity, 13);
  sub_init(a, &t.s_borrow, 14); sub_init(a, &t.s_bword, 15);
  sub_init(a, &t.s_vacant, 16); sub_init(a, &t.s_unpack, 17);
  sub_init(a, &t.s_sponge, 18); sub_init(a, &t.s_root, 19);
  sub_init(a, &t.s_expr, 20); sub_init(a, &t.s_vplus, 21);
  sub_init(a, &t.s_vminus, 22); sub_init(a, &t.s_lt10, 23);
  sub_init(a, &t.s_match10, 24); sub_init(a, &t.s_field, 25);

  /* Entry: reject call value, initialize constants, frame calldata. */
  O(CALLVALUE); IF(t.bad_input);
  {
    unsigned char prime_b[32] = {0x08,0,0,0,0,0,0,0x11};
    prime_b[31] = 1;
    asm_push_word(a, prime_b); W(M_PRIME);
    P(0xffffffffffffffffull); W(M_MASK64);
    unsigned char fbit[32] = {0x80};
    asm_push_word(a, fbit); W(M_FIXED_BIT);
    unsigned char vmask[32];
    memset(vmask, 0xff, 32);
    vmask[0] = 0x7f;
    asm_push_word(a, vmask); W(M_VAL_MASK);
  }
  emit_rc_init(a);
  /* Frame: call_len(2) || base_call || stmt_len(2) || statement || proof (>=600) */
  P(4); O(CALLDATASIZE); O(LT); IF(t.bad_proof);
  P(0); O(CALLDATALOAD); P(240); O(SHR); W(M_CALL_LEN);
  P(FRAME); M(M_CALL_LEN); O(LT); IF(t.bad_proof);
  P(PREFIX + WIRE_MAX); M(M_CALL_LEN); O(GT); IF(t.bad_proof);
  O(CALLDATASIZE); M(M_CALL_LEN); P(4); O(ADD); O(GT); IF(t.bad_proof);
  M(M_CALL_LEN); P(2); O(ADD); W(M_STMT_OFF);
  M(M_STMT_OFF); O(CALLDATALOAD); P(240); O(SHR); W(M_STMT_LEN);
  M(M_STMT_LEN); O(ISZERO); IF(t.bad_proof);
  P(2048); M(M_STMT_LEN); O(GT); IF(t.bad_proof);
  M(M_STMT_OFF); P(2); O(ADD); M(M_STMT_LEN); O(ADD); W(M_PROOF_OFF);
  O(CALLDATASIZE); M(M_PROOF_OFF); O(GT); IF(t.bad_proof);
  O(CALLDATASIZE); W(M_PROOF_END);
  P(600); M(M_PROOF_OFF); M(M_PROOF_END); O(SUB); O(LT); IF(t.bad_proof);
  /* Copy statement to M_STMT_BUF and 600-byte T4 header to M_HDR_BUF. */
  M(M_STMT_LEN); M(M_STMT_OFF); P(2); O(ADD); P(M_STMT_BUF); OP_CALLDATACOPY;
  P(600); M(M_PROOF_OFF); P(M_HDR_BUF); OP_CALLDATACOPY;
  M(M_PROOF_OFF); P(600); O(ADD); W(M_PROOF_POS);

  emit_decode_call_full(a, &t);
  emit_check_statement(a, &t, inst, empty->root);
  emit_domain(a, &t);
  emit_protocol(a, &t);

  /* Shared refusal exits. */
  AT(t.bad_input); P(BAD_INPUT); GO(t.refuse);
  AT(t.bad_proof); P(BAD_PROOF); GO(t.refuse);
  AT(t.refuse); W(0); P(1); P(31); O(REVERT);

  /* Emit subroutine bodies after main flow (order matches reverse DAG). */
  emit_take_field(a, &t);
  emit_dc_expr(a, &t);
  emit_root_of(a, &t, inst);
  emit_sponge(a, &t);
  emit_unpack(a, &t);
  emit_vacant(a, &t);
  emit_bword(a, &t);
  emit_lt_match(a, &t);
  emit_borrow(a, &t);
  emit_parity(a, &t);
  emit_either(a, &t);
  emit_both(a, &t);
  emit_bit(a, &t);
  emit_choose(a, &t);
  emit_equal(a, &t);
  emit_v_arith(a, &t);
  emit_col(a, &t);
  emit_k384_sample(a, &t);
  emit_k384_digest(a, &t);
  emit_k384_start(a, &t);
  emit_k384_fin(a, &t);
  emit_k384_abs(a, &t);
  emit_k384_zero(a, &t);
  emit_k384_permute(a, &t);
  return asm_finish(a, stderr) && a->size <= ASM_RUNTIME_MAX;
}

static int t6_creation(Asm *a, const Asm *rt, size_t *prefix) {
  asm_init(a);
  Label bad = L(), data = L();
  O(CALLVALUE); IF(bad);
  P(rt->size); asm_push_label(a, data); P(0); O(CODECOPY);
  P(rt->size); P(0); O(RETURN);
  AT(bad); P(BAD_INPUT); W(0); P(1); P(31); O(REVERT);
  asm_bind(a, data);
  *prefix = a->size;
  for (size_t i = 0; i < rt->size; i++) asm_put(a, rt->code[i]);
  return asm_finish(a, stderr);
}

int lower_t6(Profile p, Target *out) {
  if (!p.bounded || !p.capacity || p.capacity > MODEL_LIMIT) return 0;
  Diag d;
  Raw empty;
  ModelState s = {0};
  diag_init(&d);
  if (!realize(p, &s, 0, &empty, &d)) return 0;
  out->stack = 0;
  if (!t6_runtime(&out->runtime, p, &empty) ||
      !t6_creation(&out->creation, &out->runtime, &out->init)) return 0;
  return scan_code(out->runtime.code, out->runtime.size, SCAN_T6, &out->stack) &&
         scan_code(out->creation.code, out->init, SCAN_INIT, &out->stack);
}

/* Standalone microbenchmark emitters using exact T6 Keccak-384, field and FRI code.
   kind 0: pure Keccak-384(calldata) -> 48B digest;
   kind 1: prime field ADDMOD/MULMOD/sub_fp + order-8 domain() -> 96B (add,mul,sub) + 32B w;
   kind 2: 4-pair FRI fold over calldata (448B: dom0..3, b0..7, gamma, last) -> 1B 0x01 or revert 139. */
int t6_bench_code(unsigned kind, Asm *a) {
  asm_init(a);
  T6 t;
  memset(&t, 0, sizeof t);
  t.bad_proof = L();
  if (kind == 0) {
    sub_init(a, &t.s_perm, 0); sub_init(a, &t.s_kzero, 1);
    sub_init(a, &t.s_kabs, 2); sub_init(a, &t.s_kfin, 3);
    P(0xffffffffffffffffull); W(M_MASK64);
    emit_rc_init(a);
    O(CALLDATASIZE); P(0); P(M_STMT_BUF); OP_CALLDATACOPY;
    SET(M_KCUR, M_KTMP);
    sub_call(a, &t.s_kzero);
    SET(K_PTR, M_STMT_BUF); O(CALLDATASIZE); W(K_LEN);
    sub_call(a, &t.s_kabs);
    SET(K_OUT, M_CTX);
    sub_call(a, &t.s_kfin);
    P(48); P(M_CTX); O(RETURN);
    AT(t.bad_proof); P(BAD_PROOF); W(0); P(1); P(31); O(REVERT);
    emit_k384_fin(a, &t); emit_k384_abs(a, &t);
    emit_k384_zero(a, &t); emit_k384_permute(a, &t);
    return asm_finish(a, stderr);
  }
  {
    unsigned char prime_b[32] = {0x08,0,0,0,0,0,0,0x11};
    prime_b[31] = 1;
    asm_push_word(a, prime_b); W(M_PRIME);
  }
  if (kind == 1) {
    /* Calldata: a (32B) || b (32B). Checks canonical < p, computes add, mul, sub, domain(). */
    P(0); O(CALLDATALOAD); W(TR_T0); M(M_PRIME); M(TR_T0); O(LT); NEED(t.bad_proof);
    P(32); O(CALLDATALOAD); W(TR_T1); M(M_PRIME); M(TR_T1); O(LT); NEED(t.bad_proof);
    M(TR_T0); M(TR_T1); fp_add_s(a); W(M_CTX);
    M(TR_T0); M(TR_T1); fp_mul_s(a); W(M_CTX + 32);
    M(TR_T0); M(TR_T1); fp_sub_s(a); W(M_CTX + 64);
    emit_domain(a, &t);
    CP(M_CTX + 96, M_DOMAIN + 32);
    P(128); P(M_CTX); O(RETURN);
    AT(t.bad_proof); P(BAD_PROOF); W(0); P(1); P(31); O(REVERT);
    return asm_finish(a, stderr);
  }
  if (kind == 2) {
    /* Calldata (448B): domain[0..3](128), batch[0..7](256), gamma(32), last(32). */
    P(128); P(0); P(M_DOMAIN); OP_CALLDATACOPY;
    P(256); P(128); P(M_BATCH); OP_CALLDATACOPY;
    P(384); O(CALLDATALOAD); W(M_GAMMA);
    P(416); O(CALLDATALOAD); W(M_LAST);
    Label fl = L();
    SET(TR_I, 0);
    AT(fl);
    P(M_BATCH); M(TR_I); O(ADD); O(MLOAD); W(TR_T0);
    P(M_BATCH + 128); M(TR_I); O(ADD); O(MLOAD); W(TR_T1);
    M(M_LAST); M(M_LAST); fp_add_s(a);
    M(TR_T0); M(TR_T1); fp_add_s(a);
    fp_sub_s(a);
    P(M_DOMAIN); M(TR_I); O(ADD); O(MLOAD);
    fp_mul_s(a);
    W(TR_T2);
    M(M_GAMMA); M(TR_T0); M(TR_T1); fp_sub_s(a); fp_mul_s(a);
    M(TR_T2); O(EQ); NEED(t.bad_proof);
    INC(TR_I, 32);
    P(128); M(TR_I); O(LT); IF(fl);
    SET(0, 1); P(1); P(31); O(RETURN);
    AT(t.bad_proof); P(BAD_PROOF); W(0); P(1); P(31); O(REVERT);
    return asm_finish(a, stderr);
  }
  return 0;
}
