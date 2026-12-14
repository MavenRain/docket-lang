/* Pure Keccak-f[1600] and Keccak-384 (rate 104, suffix 0x01) in EVM bytecode.
   Never uses EVM KECCAK256 (0x20). Included by src/t6.c. */

static void emit_rc_init(Asm *a) {
  static const uint64_t rc[24] = {
    0x0000000000000001ull, 0x0000000000008082ull, 0x800000000000808aull,
    0x8000000080008000ull, 0x000000000000808bull, 0x0000000080000001ull,
    0x8000000080008081ull, 0x8000000000008009ull, 0x000000000000008aull,
    0x0000000000000088ull, 0x0000000080008009ull, 0x000000008000000aull,
    0x000000008000808bull, 0x800000000000008bull, 0x8000000000008089ull,
    0x8000000000008003ull, 0x8000000000008002ull, 0x8000000000000080ull,
    0x000000000000800aull, 0x800000008000000aull, 0x8000000080008081ull,
    0x8000000000008080ull, 0x0000000080000001ull, 0x8000000080008008ull
  };
  for (unsigned w = 0; w < 6; w++) {
    unsigned char buf[32];
    for (unsigned j = 0; j < 4; j++) {
      uint64_t v = rc[4 * w + j];
      for (unsigned k = 0; k < 8; k++) buf[8 * j + k] = (unsigned char)(v >> (56 - 8 * k));
    }
    asm_push_word(a, buf);
    W(M_RC + 32 * w);
  }
}

/* Rotate 64-bit value at top of stack left by 1 bit. Keeps mask 2^64-1. */
static void rotl1_64(Asm *a) {
  O(DUP1); P(1); O(SHL); M(M_MASK64); O(AND);
  OP_SWAP1; P(63); O(SHR); O(OR);
}

/* Permute 25 lanes at M[M_KCUR]. Uses M_KCHI (5 words) and K_* scratch. */
static void emit_k384_permute(Asm *a, T6 *t) {
  static const unsigned char rot_w[32] = {
    1,3,6,10,15,21,28,36,45,55,2,14,27,41,56,8,25,43,62,18,39,61,20,44,
    0,0,0,0,0,0,0,0
  };
  static const unsigned char dst_w[32] = {
    10,7,11,17,18,3,5,16,8,21,24,4,15,23,19,13,12,2,20,14,22,9,6,1,
    0,0,0,0,0,0,0,0
  };
  Label loop = L(), theta2 = L(), rhopi = L(), chi = L();
  AT(t->s_perm.entry);
  SET(K_RND, 0);
  AT(loop);
  /* Theta step 1: C[x] = A[x] ^ A[x+5] ^ A[x+10] ^ A[x+15] ^ A[x+20] */
  for (unsigned x = 0; x < 5; x++) {
    M(M_KCUR); P(32 * x); O(ADD); O(MLOAD);
    for (unsigned y = 5; y < 25; y += 5) {
      M(M_KCUR); P(32 * (y + x)); O(ADD); O(MLOAD); OP_XOR;
    }
    W(M_KCHI + 32 * x);
  }
  /* Theta step 2: D = C[(x+4)%5] ^ rotl64(C[(x+1)%5], 1), XOR into column x. */
  SET(K_X, 0);
  AT(theta2);
  /* prev = (x+4)%5, next = (x+1)%5 */
  M(K_X); P(4); O(ADD); W(K_T0);
  Label p_ok = L();
  P(5); M(K_T0); O(LT); IF(p_ok);
  DEC(K_T0, 5);
  AT(p_ok);
  M(K_X); P(1); O(ADD); W(K_T1);
  Label n_ok = L();
  P(5); M(K_T1); O(LT); IF(n_ok);
  SET(K_T1, 0);
  AT(n_ok);
  M(K_T1); P(5); O(SHL); P(M_KCHI); O(ADD); O(MLOAD);
  rotl1_64(a);
  M(K_T0); P(5); O(SHL); P(M_KCHI); O(ADD); O(MLOAD);
  OP_XOR; W(K_T2);
  /* XOR K_T2 into A[x + 5y] for y = 0..4 */
  M(K_X); P(5); O(SHL); M(M_KCUR); O(ADD); W(K_T0);
  for (unsigned y = 0; y < 5; y++) {
    M(K_T0); P(160 * y); O(ADD); O(DUP1); O(MLOAD); M(K_T2); OP_XOR; OP_SWAP1; O(MSTORE);
  }
  INC(K_X, 1);
  P(5); M(K_X); O(LT); IF(theta2);
  /* Rho + Pi walk: carried = A[1], 24 steps. */
  M(M_KCUR); P(32); O(ADD); O(MLOAD); W(K_CARRY);
  SET(K_STEP, 0);
  AT(rhopi);
  /* dst = BYTE(K_STEP, dst_w), rot = BYTE(K_STEP, rot_w) */
  asm_push_word(a, dst_w); M(K_STEP); OP_BYTE; P(5); O(SHL); M(M_KCUR); O(ADD); W(K_T0);
  M(K_T0); O(MLOAD); W(K_T1); /* next = A[dst] */
  asm_push_word(a, rot_w); M(K_STEP); OP_BYTE; W(K_T2); /* r = rot */
  /* A[dst] = ((carried << r) | (carried >> (64 - r))) & MASK64 */
  M(K_CARRY); M(K_T2); O(SHL); M(M_MASK64); O(AND);
  M(K_CARRY); M(K_T2); P(64); O(SUB); O(SHR); O(OR);
  M(K_T0); O(MSTORE);
  CP(K_CARRY, K_T1);
  INC(K_STEP, 1);
  P(24); M(K_STEP); O(LT); IF(rhopi);
  /* Chi: 5 rows at y = 0, 160, 320, 480, 640 */
  SET(K_X, 0);
  AT(chi);
  M(M_KCUR); M(K_X); O(ADD); W(K_T0);
  for (unsigned x = 0; x < 5; x++) {
    M(K_T0); P(32 * x); O(ADD); O(MLOAD); W(M_KCHI + 32 * x);
  }
  for (unsigned x = 0; x < 5; x++) {
    M(M_KCHI + 32 * ((x + 1) % 5)); O(NOT);
    M(M_KCHI + 32 * ((x + 2) % 5)); O(AND);
    M(M_KCHI + 32 * x); OP_XOR;
    M(M_MASK64); O(AND);
    M(K_T0); P(32 * x); O(ADD); O(MSTORE);
  }
  INC(K_X, 160);
  P(800); M(K_X); O(LT); IF(chi);
  /* Iota: A[0] ^= RC[K_RND] */
  M(M_KCUR); O(DUP1); O(MLOAD);
  M(K_RND); P(3); O(SHL); P(M_RC); O(ADD); O(MLOAD); P(192); O(SHR);
  OP_XOR; OP_SWAP1; O(MSTORE);
  INC(K_RND, 1);
  P(24); M(K_RND); O(LT); IF(loop);
  sub_return(a, &t->s_perm, t->bad_proof);
}

/* Zero 26 words of *M_KCUR (25 lanes + byte count n at +800). */
static void emit_k384_zero(Asm *a, T6 *t) {
  Label loop = L();
  AT(t->s_kzero.entry);
  SET(K_I, 0);
  AT(loop);
  P(0); M(M_KCUR); M(K_I); O(ADD); O(MSTORE);
  INC(K_I, 32);
  P(832); M(K_I); O(LT); IF(loop);
  sub_return(a, &t->s_kzero, t->bad_proof);
}

/* Absorb K_LEN bytes from memory at K_PTR into *M_KCUR. */
static void emit_k384_abs(Asm *a, T6 *t) {
  Label loop = L(), done = L(), no_perm = L();
  AT(t->s_kabs.entry);
  SET(K_I, 0);
  AT(loop);
  M(K_LEN); M(K_I); O(LT); NEED(done);
  /* byte b = MLOAD(K_PTR + K_I) >> 248 */
  M(K_PTR); M(K_I); O(ADD); O(MLOAD); P(248); O(SHR); W(K_BYTE);
  /* n = M[M_KCUR + 800] */
  M(M_KCUR); P(800); O(ADD); O(MLOAD); W(K_N);
  /* lane_off = (n >> 3) << 5, bit_shift = (n & 7) << 3 */
  M(K_N); P(3); O(SHR); P(5); O(SHL); M(M_KCUR); O(ADD); W(K_T0);
  M(K_BYTE); M(K_N); P(7); O(AND); P(3); O(SHL); O(SHL);
  M(K_T0); O(MLOAD); OP_XOR; M(K_T0); O(MSTORE);
  INC(K_N, 1);
  M(K_N); M(M_KCUR); P(800); O(ADD); O(MSTORE);
  IS(K_N, 104); O(ISZERO); IF(no_perm);
  P(0); M(M_KCUR); P(800); O(ADD); O(MSTORE);
  sub_call(a, &t->s_perm);
  AT(no_perm);
  INC(K_I, 1);
  GO(loop);
  AT(done);
  sub_return(a, &t->s_kabs, t->bad_proof);
}

/* Finish *M_KCUR (suffix 0x01 at n, 0x80 at 103, permute) -> 48 bytes at K_OUT
   followed by 16 zero pad bytes (total 64 bytes written). */
static void emit_k384_fin(Asm *a, T6 *t) {
  Label out = L();
  AT(t->s_kfin.entry);
  M(M_KCUR); P(800); O(ADD); O(MLOAD); W(K_N);
  /* state[n/8] ^= 0x01 << (8*(n%8)) */
  M(K_N); P(3); O(SHR); P(5); O(SHL); M(M_KCUR); O(ADD); W(K_T0);
  P(1); M(K_N); P(7); O(AND); P(3); O(SHL); O(SHL);
  M(K_T0); O(MLOAD); OP_XOR; M(K_T0); O(MSTORE);
  /* state[12] ^= 0x80 << 56 (byte 103 = lane 12, byte 7) */
  M(M_KCUR); P(384); O(ADD); O(DUP1); O(MLOAD);
  P(0x8000000000000000ull); OP_XOR; OP_SWAP1; O(MSTORE);
  sub_call(a, &t->s_perm);
  /* Clear output 64 bytes, then write 48 digest bytes little-endian per lane. */
  P(0); M(K_OUT); O(MSTORE);
  P(0); M(K_OUT); P(32); O(ADD); O(MSTORE);
  SET(K_I, 0);
  AT(out);
  M(K_I); P(3); O(SHR); P(5); O(SHL); M(M_KCUR); O(ADD); O(MLOAD);
  M(K_I); P(7); O(AND); P(3); O(SHL); O(SHR);
  M(K_OUT); M(K_I); O(ADD); OP_MSTORE8;
  INC(K_I, 1);
  P(48); M(K_I); O(LT); IF(out);
  sub_return(a, &t->s_kfin, t->bad_proof);
}

/* hash_start(K_TAG, K_IDX) on *M_KCUR: zero state, absorb "DKT4\x01" || tag || idx_be32. */
static void emit_k384_start(Asm *a, T6 *t) {
  AT(t->s_kstart.entry);
  sub_call(a, &t->s_kzero);
  /* Pack 10 bytes into high bytes of M_KPREF:
     "DKT4" (0x444b5434) << 224 | 1 << 216 | tag << 208 | idx << 176 */
  P(0x444b543401ull); P(216); O(SHL);
  M(K_TAG); P(208); O(SHL); O(OR);
  M(K_IDX); P(176); O(SHL); O(OR);
  W(M_KPREF);
  SET(K_PTR, M_KPREF); SET(K_LEN, 10);
  sub_call(a, &t->s_kabs);
  sub_return(a, &t->s_kstart, t->bad_proof);
}

/* digest(K_TAG, K_IDX, K_H_PTR, K_DPTR, K_DLEN, K_OUT) on M_KTMP. */
static void emit_k384_digest(Asm *a, T6 *t) {
  Label skip = L();
  AT(t->s_kdig.entry);
  SET(M_KCUR, M_KTMP);
  sub_call(a, &t->s_kstart);
  CP(K_PTR, K_HPTR); SET(K_LEN, 48);
  sub_call(a, &t->s_kabs);
  M(K_DLEN); O(ISZERO); IF(skip);
  CP(K_PTR, K_DPTR); CP(K_LEN, K_DLEN);
  sub_call(a, &t->s_kabs);
  AT(skip);
  sub_call(a, &t->s_kfin);
  sub_return(a, &t->s_kdig, t->bad_proof);
}

/* sample(K_STAG, K_SHPTR, K_SID) -> R_SAMP (strictly < p). Reverts 139 if 256 fail. */
static void emit_k384_sample(Asm *a, T6 *t) {
  Label loop = L(), hit = L();
  AT(t->s_ksamp.entry);
  M(K_SID); P(192); O(SHL); W(M_KSID);
  SET(K_SI, 0);
  AT(loop);
  CP(K_TAG, K_STAG); CP(K_IDX, K_SI);
  CP(K_HPTR, K_SHPTR); SET(K_DPTR, M_KSID); SET(K_DLEN, 8); SET(K_OUT, M_KSBUF);
  sub_call(a, &t->s_kdig);
  /* Clear top 4 bits of byte 0 and check < M_PRIME. */
  M(M_KSBUF);
  {
    unsigned char mask[32];
    memset(mask, 0xff, 32);
    mask[0] = 0x0f;
    asm_push_word(a, mask);
  }
  O(AND); W(R_SAMP);
  M(M_PRIME); M(R_SAMP); O(LT); IF(hit);
  INC(K_SI, 1);
  P(256); M(K_SI); O(LT); IF(loop);
  GO(t->bad_proof);
  AT(hit);
  sub_return(a, &t->s_ksamp, t->bad_proof);
}
