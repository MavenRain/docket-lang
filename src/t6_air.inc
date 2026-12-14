/* S9 T4 AIR verifier in EVM bytecode: V operations, borrow_bit, unpack,
   sponge/rounds, root_of, initial_image, map_op, queue_op, execute_rows,
   transition. Included by src/t6.c. */

/* Field arithmetic on raw field elements (< M_PRIME) on top of EVM stack.
   Push a, push b -> stack top is b, second is a. */
static void fp_add_s(Asm *a) { M(M_PRIME); OP_SWAP2; OP_ADDMOD; }
static void fp_mul_s(Asm *a) { M(M_PRIME); OP_SWAP2; OP_MULMOD; }
/* Compute (a - b) mod p where a is second, b is top: addmod(a, p - b, p). */
static void fp_sub_s(Asm *a) { M(M_PRIME); O(SUB); M(M_PRIME); OP_SWAP2; OP_ADDMOD; }

/* Leaf subroutines for V plus and V minus (preserving FIXED_BIT). */
static void emit_v_arith(Asm *a, T6 *t) {
  AT(t->s_vplus.entry);
  M(VP_A); M(M_VAL_MASK); O(AND);
  M(VP_B); M(M_VAL_MASK); O(AND);
  fp_add_s(a);
  M(VP_A); M(VP_B); O(AND); M(M_FIXED_BIT); O(AND);
  O(OR); W(R_VP);
  sub_return(a, &t->s_vplus, t->bad_proof);

  AT(t->s_vminus.entry);
  M(VP_A); M(M_VAL_MASK); O(AND);
  M(VP_B); M(M_VAL_MASK); O(AND);
  fp_sub_s(a);
  M(VP_A); M(VP_B); O(AND); M(M_FIXED_BIT); O(AND);
  O(OR); W(R_VP);
  sub_return(a, &t->s_vminus, t->bad_proof);
}
static void v_plus_to(Asm *a, T6 *t, unsigned sa, unsigned sb, unsigned dst) {
  CP(VP_A, sa); CP(VP_B, sb); sub_call(a, &t->s_vplus); CP(dst, R_VP);
}
static void v_minus_to(Asm *a, T6 *t, unsigned sa, unsigned sb, unsigned dst) {
  CP(VP_A, sa); CP(VP_B, sb); sub_call(a, &t->s_vminus); CP(dst, R_VP);
}
/* Emit V inv(slot) = minus(k(1), slot) -> result on stack. */
static void v_inv(Asm *a, unsigned sa) {
  P(1); M(sa); M(M_VAL_MASK); O(AND); fp_sub_s(a);
  M(sa); M(M_FIXED_BIT); O(AND); O(OR);
}
/* Push V constant k(n) onto stack. */
static void push_k(Asm *a, uint64_t n) {
  M(M_FIXED_BIT);
  if (n) { P(n); O(OR); }
}

/* column_read() -> R_COL (also absorbs into M_KLEAF and folds into M_B0). */
static void emit_col(Asm *a, T6 *t) {
  AT(t->s_col.entry);
  /* Require M_PROOF_POS + 32 <= M_PROOF_END. */
  M(M_PROOF_END); M(M_PROOF_POS); P(32); O(ADD); O(GT); IF(t->bad_proof);
  M(M_PROOF_POS); O(CALLDATALOAD); W(R_COL);
  INC(M_PROOF_POS, 32);
  /* Canonical check: R_COL < M_PRIME. */
  M(M_PRIME); M(R_COL); O(LT); NEED(t->bad_proof);
  CP(M_KWORD, R_COL);
  SET(M_KCUR, M_KLEAF);
  SET(K_PTR, M_KWORD); SET(K_LEN, 32);
  sub_call(a, &t->s_kabs);
  /* M_B0 = addmod(mulmod(M_B0, M_BETA, p), R_COL, p) */
  M(M_B0); M(M_BETA); fp_mul_s(a); M(R_COL); fp_add_s(a); W(M_B0);
  sub_return(a, &t->s_col, t->bad_proof);
}

/* equal(E_A, E_B): M_C1 = addmod(mulmod(M_C1, M_ALPHA, p), val(E_A) - val(E_B), p). */
static void emit_equal(Asm *a, T6 *t) {
  AT(t->s_eq.entry);
  M(M_C1); M(M_ALPHA); fp_mul_s(a);
  M(E_A); M(M_VAL_MASK); O(AND);
  M(E_B); M(M_VAL_MASK); O(AND);
  fp_sub_s(a);
  fp_add_s(a);
  W(M_C1);
  sub_return(a, &t->s_eq, t->bad_proof);
}

/* choose(C_A, C_X, C_Y) -> R_V. */
static void emit_choose(Asm *a, T6 *t) {
  Label not_afix = L(), use_y = L(), done = L(), do_col = L();
  AT(t->s_choose.entry);
  M(C_A); M(M_FIXED_BIT); O(AND); O(ISZERO); IF(not_afix);
  M(C_A); M(M_VAL_MASK); O(AND); O(ISZERO); IF(use_y);
  CP(R_V, C_X); GO(done);
  AT(use_y);
  CP(R_V, C_Y); GO(done);
  AT(not_afix);
  M(C_X); M(C_Y); O(AND); M(M_FIXED_BIT); O(AND); O(ISZERO); IF(do_col);
  M(C_X); M(C_Y); O(EQ); O(ISZERO); IF(do_col);
  CP(R_V, C_X); GO(done);
  AT(do_col);
  sub_call(a, &t->s_col);
  CP(R_V, R_COL);
  /* d = val(X) - val(Y); z = val(A) * d; e = val(Y) - w; acc(z + e). */
  M(M_C1); M(M_ALPHA); fp_mul_s(a);
  M(C_A); M(M_VAL_MASK); O(AND);
  M(C_X); M(M_VAL_MASK); O(AND);
  M(C_Y); M(M_VAL_MASK); O(AND);
  fp_sub_s(a);
  fp_mul_s(a);
  M(C_Y); M(M_VAL_MASK); O(AND);
  M(R_V);
  fp_sub_s(a);
  fp_add_s(a);
  fp_add_s(a);
  W(M_C1);
  AT(done);
  sub_return(a, &t->s_choose, t->bad_proof);
}

/* bit() -> R_V. Reads column a, accumulates a*a - a into M_C1. */
static void emit_bit(Asm *a, T6 *t) {
  AT(t->s_bit.entry);
  sub_call(a, &t->s_col);
  CP(R_V, R_COL);
  M(M_C1); M(M_ALPHA); fp_mul_s(a);
  M(R_V); M(R_V); fp_mul_s(a);
  M(R_V); fp_sub_s(a);
  fp_add_s(a);
  W(M_C1);
  sub_return(a, &t->s_bit, t->bad_proof);
}

/* both(L_A, L_B) -> R_V. */
static void emit_both(Asm *a, T6 *t) {
  Label dyn = L(), zero_b = L(), done = L();
  AT(t->s_both.entry);
  M(L_B); M(M_FIXED_BIT); O(AND); O(ISZERO); IF(dyn);
  M(L_B); M(M_VAL_MASK); O(AND); O(ISZERO); IF(zero_b);
  CP(R_V, L_A); GO(done);
  AT(zero_b);
  push_k(a, 0); W(R_V); GO(done);
  AT(dyn);
  CP(C_A, L_A); CP(C_X, L_B); push_k(a, 0); W(C_Y);
  sub_call(a, &t->s_choose);
  AT(done);
  sub_return(a, &t->s_both, t->bad_proof);
}

/* either(L_A, L_B) -> R_V. */
static void emit_either(Asm *a, T6 *t) {
  Label dyn = L(), zero_b = L(), done = L();
  AT(t->s_either.entry);
  M(L_B); M(M_FIXED_BIT); O(AND); O(ISZERO); IF(dyn);
  M(L_B); M(M_VAL_MASK); O(AND); O(ISZERO); IF(zero_b);
  push_k(a, 1); W(R_V); GO(done);
  AT(zero_b);
  CP(R_V, L_A); GO(done);
  AT(dyn);
  CP(C_A, L_A); push_k(a, 1); W(C_X); CP(C_Y, L_B);
  sub_call(a, &t->s_choose);
  AT(done);
  sub_return(a, &t->s_either, t->bad_proof);
}

/* parity(L_A, L_B) -> R_V. */
static void emit_parity(Asm *a, T6 *t) {
  Label dyn = L(), zero_b = L(), done = L();
  AT(t->s_parity.entry);
  M(L_B); M(M_FIXED_BIT); O(AND); O(ISZERO); IF(dyn);
  M(L_B); M(M_VAL_MASK); O(AND); O(ISZERO); IF(zero_b);
  v_inv(a, L_A); W(R_V); GO(done);
  AT(zero_b);
  CP(R_V, L_A); GO(done);
  AT(dyn);
  CP(C_A, L_A); v_inv(a, L_B); W(C_X); CP(C_Y, L_B);
  sub_call(a, &t->s_choose);
  AT(done);
  sub_return(a, &t->s_parity, t->bad_proof);
}

/* Helper macros for calling V subroutines. */
#define DO_EQ(a_s, b_s) do { CP(E_A, a_s); CP(E_B, b_s); sub_call(a, &t->s_eq); } while (0)
#define DO_EQ_K(a_s, k_v) do { CP(E_A, a_s); push_k(a, k_v); W(E_B); sub_call(a, &t->s_eq); } while (0)
#define DO_CHOOSE(a_s, x_s, y_s, dst) do { CP(C_A, a_s); CP(C_X, x_s); CP(C_Y, y_s); sub_call(a, &t->s_choose); CP(dst, R_V); } while (0)
#define DO_BOTH(a_s, b_s, dst) do { CP(L_A, a_s); CP(L_B, b_s); sub_call(a, &t->s_both); CP(dst, R_V); } while (0)
#define DO_EITHER(a_s, b_s, dst) do { CP(L_A, a_s); CP(L_B, b_s); sub_call(a, &t->s_either); CP(dst, R_V); } while (0)
#define DO_PARITY(a_s, b_s, dst) do { CP(L_A, a_s); CP(L_B, b_s); sub_call(a, &t->s_parity); CP(dst, R_V); } while (0)

/* borrow_bit(B_X, B_Y, B_IN, B_W, B_WEQ) -> R_BOR, R_EQ. */
static void emit_borrow(Asm *a, T6 *t) {
  Label dyn = L(), loop = L(), no_eq = L(), done = L(), fixed_lt = L();
  AT(t->s_borrow.entry);
  M(B_X); M(B_Y); O(AND); M(B_IN); O(AND); M(M_FIXED_BIT); O(AND); O(ISZERO); IF(dyn);
  /* All three fixed: vx = B_X & VAL_MASK, vy = B_Y & VAL_MASK, vin = B_IN & VAL_MASK. */
  M(B_X); M(M_VAL_MASK); O(AND); W(B_T);
  M(B_Y); M(M_VAL_MASK); O(AND); W(B_D);
  M(B_T); M(B_D); O(EQ); M(M_FIXED_BIT); O(OR); W(R_EQ);
  /* borrow = (vx < vy) || (vx == vy && vin != 0) */
  M(B_D); M(B_T); O(LT); IF(fixed_lt);
  M(B_T); M(B_D); O(EQ); M(B_IN); M(M_VAL_MASK); O(AND); O(ISZERO); O(ISZERO); O(AND);
  M(M_FIXED_BIT); O(OR); W(R_BOR); GO(done);
  AT(fixed_lt);
  push_k(a, 1); W(R_BOR); GO(done);
  AT(dyn);
  sub_call(a, &t->s_bit);
  CP(B_OUT, R_V); CP(B_BOR, R_V);
  SET(B_D, 0);
  push_k(a, 1); W(B_ALL);
  CP(B_I, B_W);
  AT(loop);
  sub_call(a, &t->s_bit);
  CP(B_T, R_V);
  /* B_D = (2*B_D + B_T) mod p; B_BOR = 2*B_BOR mod p */
  M(B_D); M(B_D); fp_add_s(a); M(B_T); fp_add_s(a); W(B_D);
  M(B_BOR); M(B_BOR); fp_add_s(a); W(B_BOR);
  M(B_WEQ); O(ISZERO); IF(no_eq);
  CP(L_A, B_ALL); v_inv(a, B_T); W(L_B);
  sub_call(a, &t->s_both);
  CP(B_ALL, R_V);
  AT(no_eq);
  DEC(B_I, 1);
  M(B_I); IF(loop);
  /* equal(x + borrow, d + y + in) */
  M(B_X); M(M_VAL_MASK); O(AND); M(B_BOR); fp_add_s(a); W(E_A);
  M(B_D); M(B_Y); M(M_VAL_MASK); O(AND); fp_add_s(a);
  M(B_IN); M(M_VAL_MASK); O(AND); fp_add_s(a); W(E_B);
  sub_call(a, &t->s_eq);
  CP(R_BOR, B_OUT); CP(R_EQ, B_ALL);
  AT(done);
  sub_return(a, &t->s_borrow, t->bad_proof);
}

/* before_word(BW_AP, BW_BP) -> R_BW (4 limbs). */
static void emit_bword(Asm *a, T6 *t) {
  Label loop = L();
  AT(t->s_bword.entry);
  push_k(a, 0); W(BW_BOR);
  SET(BW_J, 0);
  AT(loop);
  M(BW_AP); M(BW_J); O(ADD); O(MLOAD); W(B_X);
  M(BW_BP); M(BW_J); O(ADD); O(MLOAD); W(B_Y);
  CP(B_IN, BW_BOR); SET(B_W, 64); SET(B_WEQ, 0);
  sub_call(a, &t->s_borrow);
  CP(BW_BOR, R_BOR);
  INC(BW_J, 32);
  P(128); M(BW_J); O(LT); IF(loop);
  CP(R_BW, BW_BOR);
  sub_return(a, &t->s_bword, t->bad_proof);
}

/* vacant(VAC_USED, VAC_PTR, VAC_N). */
static void emit_vacant(Asm *a, T6 *t) {
  Label loop = L(), done = L();
  AT(t->s_vacant.entry);
  SET(VAC_J, 0);
  AT(loop);
  M(VAC_N); M(VAC_J); O(LT); NEED(done);
  CP(C_A, VAC_USED); push_k(a, 0); W(C_X);
  M(VAC_PTR); M(VAC_J); P(5); O(SHL); O(ADD); O(MLOAD); W(C_Y);
  sub_call(a, &t->s_choose);
  DO_EQ_K(R_V, 0);
  INC(VAC_J, 1);
  GO(loop);
  AT(done);
  sub_return(a, &t->s_vacant, t->bad_proof);
}

/* unpack(UNP_X, UNP_OUT, UNP_W) -> R_UNP. */
static void emit_unpack(Asm *a, T6 *t) {
  Label loop = L(), is_dyn = L(), store = L(), no_eq = L();
  AT(t->s_unpack.entry);
  push_k(a, 0); W(UNP_V);
  CP(UNP_I, UNP_W);
  AT(loop);
  DEC(UNP_I, 1);
  M(UNP_X); M(M_FIXED_BIT); O(AND); O(ISZERO); IF(is_dyn);
  M(UNP_X); M(M_VAL_MASK); O(AND); M(UNP_I); O(SHR); P(1); O(AND);
  M(M_FIXED_BIT); O(OR); W(UNP_J); GO(store);
  AT(is_dyn);
  sub_call(a, &t->s_bit);
  CP(UNP_J, R_V);
  AT(store);
  M(UNP_J); M(UNP_OUT); M(UNP_I); P(5); O(SHL); O(ADD); O(MSTORE);
  /* UNP_V = 2*UNP_V + UNP_J (preserving fixedness). */
  v_plus_to(a, t, UNP_V, UNP_V, UNP_V);
  v_plus_to(a, t, UNP_V, UNP_J, UNP_V);
  M(UNP_I); IF(loop);
  M(UNP_X); M(M_FIXED_BIT); O(AND); IF(no_eq);
  DO_EQ(UNP_V, UNP_X);
  AT(no_eq);
  CP(R_UNP, UNP_V);
  sub_return(a, &t->s_unpack, t->bad_proof);
}

/* sponge(SP_SIZE, SP_OUT) on M_MSG. Inlines 24-round AIR Keccak-f[1600]. */
static void emit_sponge(Asm *a, T6 *t) {
  static const unsigned char rot_w[32] = {
    1,3,6,10,15,21,28,36,45,55,2,14,27,41,56,8,25,43,62,18,39,61,20,44,
    0,0,0,0,0,0,0,0
  };
  static const unsigned char dst_w[32] = {
    10,7,11,17,18,3,5,16,8,21,24,4,15,23,19,13,12,2,20,14,22,9,6,1,
    0,0,0,0,0,0,0,0
  };
  Label tot2 = L(), tot_ok = L(), zloop = L(), bloop = L(), bdone = L();
  Label fl0 = L(), fl1 = L(), fl_skip = L(), fl_bit_skip = L();
  Label iloop = L(), idone = L(), iskip = L(), uloop = L(), uskip = L();
  Label rloop = L(), th1_j = L(), th1_b = L(), th1_i = L();
  Label th2_j = L(), th2_b = L(), th2_i = L();
  Label cp_f = L(), rp_b = L(), rp_i = L();
  Label ch_j = L(), ch_b = L(), ch_r = L(), ch_w = L();
  Label io_i = L(), io_no = L(), io_no_xor = L();
  Label pk_j = L(), pk_i = L();
  AT(t->s_sponge.entry);
  SET(SP_TOT, 104);
  P(104); M(SP_SIZE); O(LT); IF(tot_ok);
  SET(SP_TOT, 208);
  AT(tot_ok);
  /* m->b[size] = 1; m->b[total-1] |= 128; */
  P(1); P(M_MSG_B); M(SP_SIZE); O(ADD); OP_MSTORE8;
  P(M_MSG_B); M(SP_TOT); O(ADD); P(1); OP_SWAP1; O(SUB); W(SP_T0);
  M(SP_T0); O(MLOAD); P(248); O(SHR); P(128); O(OR); M(SP_T0); OP_MSTORE8;
  /* Zero M_BITS[0..1599] to k(0). */
  SET(SP_I, 0);
  AT(zloop);
  push_k(a, 0); P(M_BITS); M(SP_I); O(ADD); O(MSTORE);
  INC(SP_I, 32);
  P(1600 * 32); M(SP_I); O(LT); IF(zloop);
  /* Block loop: SP_OFF = 0, 104 (< SP_TOT). */
  SET(SP_OFF, 0);
  AT(bloop);
  M(SP_TOT); M(SP_OFF); O(LT); NEED(bdone);
  /* Fixed bytes XOR: for i=0..103, j=0..7 */
  SET(SP_I, 0);
  AT(fl0);
  P(M_MSG_B); M(SP_OFF); O(ADD); M(SP_I); O(ADD); O(MLOAD); P(248); O(SHR); W(SP_B);
  M(SP_B); O(ISZERO); IF(fl_skip);
  SET(SP_J, 0);
  AT(fl1);
  M(SP_B); M(SP_J); O(SHR); P(1); O(AND); O(ISZERO); IF(fl_bit_skip);
  /* slot = ((i>>3)*64 + 8*(i&7) + j)*32 */
  M(SP_I); P(3); O(SHR); P(6); O(SHL);
  M(SP_I); P(7); O(AND); P(3); O(SHL); O(OR);
  M(SP_J); O(OR); P(5); O(SHL); P(M_BITS); O(ADD); W(SP_SLOT);
  M(SP_SLOT); O(MLOAD); W(SP_T0);
  v_inv(a, SP_T0); M(SP_SLOT); O(MSTORE);
  AT(fl_bit_skip);
  INC(SP_J, 1);
  P(8); M(SP_J); O(LT); IF(fl1);
  AT(fl_skip);
  INC(SP_I, 1);
  P(104); M(SP_I); O(LT); IF(fl0);
  /* Inserted dynamic V words: j = 0 .. M_MSG_N-1 */
  SET(SP_J, 0);
  AT(iloop);
  M(M_MSG_N); M(SP_J); O(LT); NEED(idone);
  P(M_MSG_POS); M(SP_J); P(5); O(SHL); O(ADD); O(MLOAD); W(SP_AT);
  /* skip if at + 8 <= off || at >= off + 104 */
  M(SP_OFF); M(SP_AT); P(8); O(ADD); O(GT); NEED(iskip);
  M(SP_OFF); P(104); O(ADD); M(SP_AT); O(LT); NEED(iskip);
  P(M_MSG_SWAP); M(SP_J); P(5); O(SHL); O(ADD); O(MLOAD); W(SP_BIG);
  P(M_MSG_V); M(SP_J); P(5); O(SHL); O(ADD); O(MLOAD); W(UNP_X);
  SET(UNP_OUT, M_UBITS); SET(UNP_W, 64);
  sub_call(a, &t->s_unpack);
  SET(SP_I, 0);
  AT(uloop);
  /* index = at + (big ? 7 - (i>>3) : (i>>3)) */
  M(SP_I); P(3); O(SHR); W(SP_T0);
  Label no_swap = L();
  M(SP_BIG); O(ISZERO); IF(no_swap);
  M(SP_T0); P(7); O(SUB); W(SP_T0);
  AT(no_swap);
  M(SP_AT); M(SP_T0); O(ADD); W(SP_IDX);
  /* if index >= off && index < off + 104 */
  M(SP_OFF); M(SP_IDX); O(LT); IF(uskip);
  M(SP_OFF); P(104); O(ADD); M(SP_IDX); O(LT); NEED(uskip);
  M(SP_OFF); M(SP_IDX); O(SUB); W(SP_IDX);
  M(SP_IDX); P(3); O(SHR); P(6); O(SHL);
  M(SP_IDX); P(7); O(AND); P(3); O(SHL); O(OR);
  M(SP_I); P(7); O(AND); O(OR); P(5); O(SHL); P(M_BITS); O(ADD); W(SP_SLOT);
  M(SP_SLOT); O(MLOAD); W(L_A);
  P(M_UBITS); M(SP_I); P(5); O(SHL); O(ADD); O(MLOAD); W(L_B);
  sub_call(a, &t->s_parity);
  M(R_V); M(SP_SLOT); O(MSTORE);
  AT(uskip);
  INC(SP_I, 1);
  P(64); M(SP_I); O(LT); IF(uloop);
  AT(iskip);
  INC(SP_J, 1);
  GO(iloop);
  AT(idone);
  /* 24 AIR Keccak rounds on M_BITS[25][64]. */
  SET(SP_LFSR, 1);
  SET(SP_RND, 0);
  AT(rloop);
  /* Theta 1: c[j][b] = XOR_{i=j,j+5..j+20} a[i][b] */
  SET(SP_J, 0);
  AT(th1_j);
  SET(SP_B, 0);
  AT(th1_b);
  M(SP_J); P(6); O(SHL); M(SP_B); O(OR); P(5); O(SHL); P(M_BITS); O(ADD); O(MLOAD); W(SP_T0);
  M(SP_J); P(5); O(ADD); W(SP_I);
  AT(th1_i);
  CP(L_A, SP_T0);
  M(SP_I); P(6); O(SHL); M(SP_B); O(OR); P(5); O(SHL); P(M_BITS); O(ADD); O(MLOAD); W(L_B);
  sub_call(a, &t->s_parity);
  CP(SP_T0, R_V);
  INC(SP_I, 5);
  P(25); M(SP_I); O(LT); IF(th1_i);
  M(SP_T0); M(SP_J); P(6); O(SHL); M(SP_B); O(OR); P(5); O(SHL); P(M_CBITS); O(ADD); O(MSTORE);
  INC(SP_B, 1);
  P(64); M(SP_B); O(LT); IF(th1_b);
  INC(SP_J, 1);
  P(5); M(SP_J); O(LT); IF(th1_j);
  /* Theta 2: d = parity(c[(j+4)%5][b], c[(j+1)%5][(b+63)&63]); a[i][b] ^= d */
  SET(SP_J, 0);
  AT(th2_j);
  M(SP_J); P(4); O(ADD); W(SP_T1);
  Label p5a = L(); P(5); M(SP_T1); O(LT); IF(p5a); DEC(SP_T1, 5); AT(p5a);
  M(SP_J); P(1); O(ADD); W(SP_T2);
  Label p5b = L(); P(5); M(SP_T2); O(LT); IF(p5b); SET(SP_T2, 0); AT(p5b);
  SET(SP_B, 0);
  AT(th2_b);
  M(SP_T1); P(6); O(SHL); M(SP_B); O(OR); P(5); O(SHL); P(M_CBITS); O(ADD); O(MLOAD); W(L_A);
  M(SP_T2); P(6); O(SHL); M(SP_B); P(63); O(ADD); P(63); O(AND); O(OR);
  P(5); O(SHL); P(M_CBITS); O(ADD); O(MLOAD); W(L_B);
  sub_call(a, &t->s_parity);
  CP(SP_T0, R_V); /* d */
  CP(SP_I, SP_J);
  AT(th2_i);
  M(SP_I); P(6); O(SHL); M(SP_B); O(OR); P(5); O(SHL); P(M_BITS); O(ADD); W(SP_SLOT);
  M(SP_SLOT); O(MLOAD); W(L_A); CP(L_B, SP_T0);
  sub_call(a, &t->s_parity);
  M(R_V); M(SP_SLOT); O(MSTORE);
  INC(SP_I, 5);
  P(25); M(SP_I); O(LT); IF(th2_i);
  INC(SP_B, 1);
  P(64); M(SP_B); O(LT); IF(th2_b);
  INC(SP_J, 1);
  P(5); M(SP_J); O(LT); IF(th2_j);
  /* Rho + Pi: copy a[1][0..63] to M_CBITS[0..63], then 64 x 24 walk. */
  SET(SP_B, 0);
  AT(cp_f);
  P(M_BITS + 64 * 32); M(SP_B); O(ADD); O(MLOAD);
  P(M_CBITS); M(SP_B); O(ADD); O(MSTORE);
  INC(SP_B, 32);
  P(64 * 32); M(SP_B); O(LT); IF(cp_f);
  SET(SP_B, 0);
  AT(rp_b);
  P(M_CBITS); M(SP_B); P(5); O(SHL); O(ADD); O(MLOAD); W(SP_T0); /* v = first[b] */
  CP(SP_Z, SP_B);
  SET(SP_I, 0);
  AT(rp_i);
  asm_push_word(a, rot_w); M(SP_I); OP_BYTE; M(SP_Z); O(ADD); P(63); O(AND); W(SP_Z);
  asm_push_word(a, dst_w); M(SP_I); OP_BYTE; P(6); O(SHL); M(SP_Z); O(OR);
  P(5); O(SHL); P(M_BITS); O(ADD); W(SP_SLOT);
  M(SP_SLOT); O(MLOAD); W(SP_T1);
  M(SP_T0); M(SP_SLOT); O(MSTORE);
  CP(SP_T0, SP_T1);
  INC(SP_I, 1);
  P(24); M(SP_I); O(LT); IF(rp_i);
  INC(SP_B, 1);
  P(64); M(SP_B); O(LT); IF(rp_b);
  /* Chi: j = 0,5,10,15,20; b = 0..63; r[0..4] in M_CBITS[0..4]. */
  SET(SP_J, 0);
  AT(ch_j);
  SET(SP_B, 0);
  AT(ch_b);
  SET(SP_I, 0);
  AT(ch_r);
  M(SP_J); M(SP_I); O(ADD); P(6); O(SHL); M(SP_B); O(OR); P(5); O(SHL); P(M_BITS); O(ADD); O(MLOAD);
  P(M_CBITS); M(SP_I); P(5); O(SHL); O(ADD); O(MSTORE);
  INC(SP_I, 1);
  P(5); M(SP_I); O(LT); IF(ch_r);
  SET(SP_I, 0);
  AT(ch_w);
  /* (i+1)%5 -> SP_T1, (i+2)%5 -> SP_T2 */
  M(SP_I); P(1); O(ADD); W(SP_T1);
  Label c5a = L(); P(5); M(SP_T1); O(LT); IF(c5a); SET(SP_T1, 0); AT(c5a);
  M(SP_I); P(2); O(ADD); W(SP_T2);
  Label c5b = L(); P(5); M(SP_T2); O(LT); IF(c5b); DEC(SP_T2, 5); AT(c5b);
  P(M_CBITS); M(SP_T1); P(5); O(SHL); O(ADD); O(MLOAD); W(SP_T0);
  v_inv(a, SP_T0); W(L_A);
  P(M_CBITS); M(SP_T2); P(5); O(SHL); O(ADD); O(MLOAD); W(L_B);
  sub_call(a, &t->s_both);
  CP(L_B, R_V);
  P(M_CBITS); M(SP_I); P(5); O(SHL); O(ADD); O(MLOAD); W(L_A);
  sub_call(a, &t->s_parity);
  M(R_V); M(SP_J); M(SP_I); O(ADD); P(6); O(SHL); M(SP_B); O(OR); P(5); O(SHL); P(M_BITS); O(ADD); O(MSTORE);
  INC(SP_I, 1);
  P(5); M(SP_I); O(LT); IF(ch_w);
  INC(SP_B, 1);
  P(64); M(SP_B); O(LT); IF(ch_b);
  INC(SP_J, 5);
  P(25); M(SP_J); O(LT); IF(ch_j);
  /* Iota: 7 LFSR steps on lane 0. */
  SET(SP_I, 0);
  AT(io_i);
  M(SP_LFSR); P(1); O(AND); O(ISZERO); IF(io_no);
  /* z = (1 << SP_I) - 1 */
  P(1); M(SP_I); O(SHL); P(1); OP_SWAP1; O(SUB); P(5); O(SHL); P(M_BITS); O(ADD); W(SP_SLOT);
  M(SP_SLOT); O(MLOAD); W(SP_T0);
  v_inv(a, SP_T0); M(SP_SLOT); O(MSTORE);
  AT(io_no);
  M(SP_LFSR); P(1); O(SHL); W(SP_T0);
  M(SP_LFSR); P(128); O(AND); O(ISZERO); IF(io_no_xor);
  M(SP_T0); P(0x71); OP_XOR; W(SP_T0);
  AT(io_no_xor);
  M(SP_T0); P(255); O(AND); W(SP_LFSR);
  INC(SP_I, 1);
  P(7); M(SP_I); O(LT); IF(io_i);
  INC(SP_RND, 1);
  P(24); M(SP_RND); O(LT); IF(rloop);
  INC(SP_OFF, 104);
  GO(bloop);
  AT(bdone);
  /* Pack a[0..5] into SP_OUT[0..5]. */
  SET(SP_J, 0);
  AT(pk_j);
  push_k(a, 0); W(SP_PACK);
  SET(SP_I, 64);
  AT(pk_i);
  DEC(SP_I, 1);
  v_plus_to(a, t, SP_PACK, SP_PACK, SP_PACK);
  M(SP_J); P(6); O(SHL); M(SP_I); O(OR); P(5); O(SHL); P(M_BITS); O(ADD); O(MLOAD); W(SP_T0);
  v_plus_to(a, t, SP_PACK, SP_T0, SP_PACK);
  M(SP_I); IF(pk_i);
  M(SP_PACK); M(SP_OUT); M(SP_J); P(5); O(SHL); O(ADD); O(MSTORE);
  INC(SP_J, 1);
  P(6); M(SP_J); O(LT); IF(pk_j);
  (void)tot2;
  sub_return(a, &t->s_sponge, t->bad_proof);
}

/* Clear M_MSG_B (208 bytes = 7 words) and reset M_MSG_N = 0. */
static void msg_clear(Asm *a) {
  for (unsigned w = 0; w < 7; w++) SET(M_MSG_B + 32 * w, 0);
  SET(M_MSG_N, 0);
}

/* Insert dynamic V word at runtime/const offset into M_MSG.
   Expects V word at v_slot, byte pos on stack (pushed by caller). */
static void msg_insert_dyn(Asm *a, unsigned v_slot, unsigned swap_val) {
  M(M_MSG_N); P(5); O(SHL); W(RT_T0);
  P(M_MSG_POS); M(RT_T0); O(ADD); O(MSTORE); /* stores pos from stack */
  P(swap_val); P(M_MSG_SWAP); M(RT_T0); O(ADD); O(MSTORE);
  M(v_slot); P(M_MSG_V); M(RT_T0); O(ADD); O(MSTORE);
  INC(M_MSG_N, 1);
}

/* hash_node helper (inline inside root_of): hashes M_MSG of size sz into
   M_RIGHT (live at M_RIGHT + 6*32, d[0..5] at M_RIGHT + 0..5*32) against empty level. */
static void emit_hash_node(Asm *a, T6 *t, unsigned size_slot, unsigned lvl_slot) {
  Label do_sp = L(), after_sp = L(), z_j = L(), ch_j = L();
  /* if (!live.fixed || live.v) sponge(size, M_D_TMP); else M_D_TMP[0..5]=k(0) */
  M(M_RIGHT + 192); M(M_FIXED_BIT); O(AND); O(ISZERO); IF(do_sp);
  M(M_RIGHT + 192); M(M_VAL_MASK); O(AND); IF(do_sp);
  SET(RT_J, 0);
  AT(z_j);
  push_k(a, 0); P(M_D_TMP); M(RT_J); O(ADD); O(MSTORE);
  INC(RT_J, 32);
  P(192); M(RT_J); O(LT); IF(z_j);
  GO(after_sp);
  AT(do_sp);
  CP(SP_SIZE, size_slot); SET(SP_OUT, M_D_TMP);
  sub_call(a, &t->s_sponge);
  AT(after_sp);
  /* For j=0..5: right.d[j] = choose(right.live, M_D_TMP[j], k(empty_lane[lvl][j])) */
  M(lvl_slot); P(192); O(MUL); P(M_EMPTY_L); O(ADD); W(RT_EMPTY);
  SET(RT_J, 0);
  AT(ch_j);
  CP(C_A, M_RIGHT + 192);
  P(M_D_TMP); M(RT_J); O(ADD); O(MLOAD); W(C_X);
  M(RT_EMPTY); M(RT_J); O(ADD); O(MLOAD); M(M_FIXED_BIT); O(OR); W(C_Y);
  sub_call(a, &t->s_choose);
  M(R_V); P(M_RIGHT); M(RT_J); O(ADD); O(MSTORE);
  INC(RT_J, 32);
  P(192); M(RT_J); O(LT); IF(ch_j);
}

/* root_of(RT_PRES, RT_EXP). Computes empty_hashes once, reduces 512 leaves, checks DS root. */
static void emit_root_of(Asm *a, T6 *t, const unsigned char inst[36]) {
  Label eh_l = L(), eh_j = L(), eh_j0 = L();
  Label leaf_loop = L(), is_cell = L(), is_pad = L(), live_ok = L();
  Label ins_loop = L(), ins_done = L(), red_loop = L(), red_done = L();
  Label dn_j = L(), st_cp = L(), ds_j = L(), exp_j = L(), le_k = L();
  AT(t->s_root.entry);
  /* Compute empty[0..9] into M_EMPTY_H (10*64) and lanes into M_EMPTY_L (10*192). */
  SET(M_KCUR, M_KTMP);
  sub_call(a, &t->s_kzero);
  P(0x4445); P(240); O(SHL); W(M_KPREF); /* "DE" */
  SET(K_PTR, M_KPREF); SET(K_LEN, 2);
  sub_call(a, &t->s_kabs);
  SET(K_OUT, M_EMPTY_H);
  sub_call(a, &t->s_kfin);
  SET(RT_J, 0);
  AT(eh_j0);
  P(M_KTMP); M(RT_J); O(ADD); O(MLOAD); P(M_EMPTY_L); M(RT_J); O(ADD); O(MSTORE);
  INC(RT_J, 32);
  P(192); M(RT_J); O(LT); IF(eh_j0);
  SET(RT_LVL, 1);
  AT(eh_l);
  SET(M_KCUR, M_KTMP);
  sub_call(a, &t->s_kzero);
  /* "DN" || level || 0xff || 0xff */
  P(0x444e); P(240); O(SHL);
  M(RT_LVL); P(232); O(SHL); O(OR);
  P(0xffff); P(216); O(SHL); O(OR);
  W(M_KPREF);
  SET(K_PTR, M_KPREF); SET(K_LEN, 5);
  sub_call(a, &t->s_kabs);
  /* Absorb empty[lvl-1] twice (48 + 48 bytes). */
  P(1); M(RT_LVL); O(SUB); P(6); O(SHL); P(M_EMPTY_H); O(ADD); W(RT_T0);
  CP(K_PTR, RT_T0); SET(K_LEN, 48);
  sub_call(a, &t->s_kabs);
  CP(K_PTR, RT_T0); SET(K_LEN, 48);
  sub_call(a, &t->s_kabs);
  M(RT_LVL); P(6); O(SHL); P(M_EMPTY_H); O(ADD); W(K_OUT);
  sub_call(a, &t->s_kfin);
  M(RT_LVL); P(192); O(MUL); P(M_EMPTY_L); O(ADD); W(RT_EMPTY);
  SET(RT_J, 0);
  AT(eh_j);
  P(M_KTMP); M(RT_J); O(ADD); O(MLOAD); M(RT_EMPTY); M(RT_J); O(ADD); O(MSTORE);
  INC(RT_J, 32);
  P(192); M(RT_J); O(LT); IF(eh_j);
  INC(RT_LVL, 1);
  P(10); M(RT_LVL); O(LT); IF(eh_l);
  /* Reduce 512 leaves. */
  SET(RT_I, 0);
  AT(leaf_loop);
  msg_clear(a);
  /* cell = i >= 256 (0 or 1); id = i & 255 */
  M(RT_I); P(8); O(SHR); W(RT_CELL);
  M(RT_I); P(255); O(AND); W(RT_ID);
  /* Header: 'D','L', cell, id, 1 */
  P(0x444c); P(240); O(SHL);
  M(RT_CELL); P(232); O(SHL); O(OR);
  M(RT_ID); P(224); O(SHL); O(OR);
  P(1); P(216); O(SHL); O(OR);
  W(M_MSG_B);
  /* Set right.live and insert limbs. */
  P(128); M(RT_I); O(LT); O(ISZERO); IF(is_pad);
  /* Rank i (0..127) */
  M(RT_PRES); M(RT_I); P(5); O(SHL); O(ADD); O(MLOAD); W(M_RIGHT + 192);
  M(RT_I); P(8); O(SHL); P(M_IM_RANK); O(ADD); W(RT_VPTR);
  SET(RT_CNT, 8); SET(RT_SZ, 69); GO(live_ok);
  AT(is_pad);
  M(RT_CELL); IF(is_cell);
  push_k(a, 0); W(M_RIGHT + 192);
  SET(RT_CNT, 0); SET(RT_SZ, 69); GO(ins_done);
  AT(is_cell);
  M(RT_ID); P(160); O(MUL); P(M_IM_CELL); O(ADD); W(RT_VPTR);
  M(RT_VPTR); O(MLOAD); W(M_RIGHT + 192);
  INC(RT_VPTR, 32); /* cell[id]+1 */
  SET(RT_CNT, 4); SET(RT_SZ, 37);
  AT(live_ok);
  SET(RT_J, 0);
  AT(ins_loop);
  M(RT_CNT); M(RT_J); O(LT); NEED(ins_done);
  M(RT_VPTR); M(RT_J); P(3); OP_XOR; P(5); O(SHL); O(ADD); O(MLOAD); W(RT_T1);
  M(RT_J); P(3); O(SHL); P(5); O(ADD);
  msg_insert_dyn(a, RT_T1, 1);
  INC(RT_J, 1);
  GO(ins_loop);
  AT(ins_done);
  SET(RT_LVL, 0);
  emit_hash_node(a, t, RT_SZ, RT_LVL);
  /* Stack reduction: for (pos = i; pos & 1; pos >>= 1) */
  CP(RT_POS, RT_I);
  AT(red_loop);
  M(RT_POS); P(1); O(AND); O(ISZERO); IF(red_done);
  /* left = &stack[level], level++ */
  M(RT_LVL); P(224); O(MUL); P(M_STACK); O(ADD); W(RT_LPTR);
  INC(RT_LVL, 1);
  msg_clear(a);
  P(0x444e); P(240); O(SHL);
  M(RT_LVL); P(232); O(SHL); O(OR);
  M(RT_POS); P(1); O(SHR); P(216); O(SHL); O(OR);
  W(M_MSG_B);
  SET(RT_J, 0);
  AT(dn_j);
  M(RT_LPTR); M(RT_J); P(5); O(SHL); O(ADD); O(MLOAD); W(RT_T1);
  M(RT_J); P(3); O(SHL); P(5); O(ADD);
  msg_insert_dyn(a, RT_T1, 0);
  P(M_RIGHT); M(RT_J); P(5); O(SHL); O(ADD); O(MLOAD); W(RT_T1);
  M(RT_J); P(3); O(SHL); P(53); O(ADD);
  msg_insert_dyn(a, RT_T1, 0);
  INC(RT_J, 1);
  P(6); M(RT_J); O(LT); IF(dn_j);
  M(RT_LPTR); P(192); O(ADD); O(MLOAD); W(L_A);
  CP(L_B, M_RIGHT + 192);
  sub_call(a, &t->s_either);
  CP(M_RIGHT + 192, R_V);
  SET(RT_SZ, 101);
  emit_hash_node(a, t, RT_SZ, RT_LVL);
  M(RT_POS); P(1); O(SHR); W(RT_POS);
  GO(red_loop);
  AT(red_done);
  /* stack[level] = right (7 words = 224 bytes) */
  M(RT_LVL); P(224); O(MUL); P(M_STACK); O(ADD); W(RT_LPTR);
  SET(RT_J, 0);
  AT(st_cp);
  P(M_RIGHT); M(RT_J); O(ADD); O(MLOAD);
  M(RT_LPTR); M(RT_J); O(ADD); O(MSTORE);
  INC(RT_J, 32);
  P(224); M(RT_J); O(LT); IF(st_cp);
  INC(RT_I, 1);
  P(512); M(RT_I); O(LT); IF(leaf_loop);
  /* DS root: 'D','S',1 || instance[36] + used@63, head@95, count@127, stack[9]@135..182 */
  msg_clear(a);
  {
    unsigned char w0[32] = {'D','S',1}, w1[32] = {0};
    memcpy(w0 + 3, inst, 29);
    memcpy(w1, inst + 29, 7);
    asm_push_word(a, w0); W(M_MSG_B);
    asm_push_word(a, w1); W(M_MSG_B + 32);
  }
  P(63); msg_insert_dyn(a, M_IM_USED, 1);
  P(95); msg_insert_dyn(a, M_IM_HEAD, 1);
  P(127); msg_insert_dyn(a, M_IM_COUNT, 1);
  SET(RT_J, 0);
  AT(ds_j);
  P(M_STACK + 9 * 224); M(RT_J); P(5); O(SHL); O(ADD); O(MLOAD); W(RT_T1);
  M(RT_J); P(3); O(SHL); P(135); O(ADD);
  msg_insert_dyn(a, RT_T1, 0);
  INC(RT_J, 1);
  P(6); M(RT_J); O(LT); IF(ds_j);
  SET(SP_SIZE, 183); SET(SP_OUT, M_D_TMP);
  sub_call(a, &t->s_sponge);
  /* Compare M_D_TMP[0..5] with little(RT_EXP + 8*j). */
  SET(RT_J, 0);
  AT(exp_j);
  M(RT_EXP); M(RT_J); P(3); O(SHL); O(ADD); O(MLOAD); W(RT_T0);
  SET(RT_T1, 0); SET(RT_K, 0);
  AT(le_k);
  M(RT_T0); M(RT_K); OP_BYTE; M(RT_K); P(3); O(SHL); O(SHL); M(RT_T1); O(OR); W(RT_T1);
  INC(RT_K, 1);
  P(8); M(RT_K); O(LT); IF(le_k);
  P(M_D_TMP); M(RT_J); P(5); O(SHL); O(ADD); O(MLOAD); W(E_A);
  M(RT_T1); M(M_FIXED_BIT); O(OR); W(E_B);
  sub_call(a, &t->s_eq);
  INC(RT_J, 1);
  P(6); M(RT_J); O(LT); IF(exp_j);
  sub_return(a, &t->s_root, t->bad_proof);
}

/* Subroutines for 10-bit lt and match (wrap s_borrow). */
static void emit_lt_match(Asm *a, T6 *t) {
  AT(t->s_lt10.entry);
  push_k(a, 0); W(B_IN); SET(B_W, 10); SET(B_WEQ, 0);
  sub_call(a, &t->s_borrow);
  sub_return(a, &t->s_lt10, t->bad_proof);

  AT(t->s_match10.entry);
  push_k(a, 0); W(B_IN); SET(B_W, 10); SET(B_WEQ, 1);
  sub_call(a, &t->s_borrow);
  sub_return(a, &t->s_match10, t->bad_proof);
}

static void do_lt10(Asm *a, T6 *t, unsigned sa, unsigned sb, unsigned dst) {
  CP(B_X, sa); CP(B_Y, sb); sub_call(a, &t->s_lt10); CP(dst, R_BOR);
}
static void do_lt10_k(Asm *a, T6 *t, unsigned sa, uint64_t kb, unsigned dst) {
  CP(B_X, sa); push_k(a, kb); W(B_Y); sub_call(a, &t->s_lt10); CP(dst, R_BOR);
}
static void do_k_lt10(Asm *a, T6 *t, uint64_t ka, unsigned sb, unsigned dst) {
  push_k(a, ka); W(B_X); CP(B_Y, sb); sub_call(a, &t->s_lt10); CP(dst, R_BOR);
}
static void do_match10(Asm *a, T6 *t, unsigned sa, unsigned sb, unsigned dst) {
  CP(B_X, sa); CP(B_Y, sb); sub_call(a, &t->s_match10); CP(dst, R_EQ);
}
static void do_cycle(Asm *a, T6 *t, unsigned at_slot, unsigned cap, unsigned dst) {
  do_lt10_k(a, t, at_slot, cap, TR_HERE);
  CP(C_A, TR_HERE); push_k(a, 0); W(C_X); push_k(a, cap); W(C_Y);
  sub_call(a, &t->s_choose);
  CP(TR_SH, R_V);
  v_minus_to(a, t, at_slot, TR_SH, dst);
}

/* Loop helper: select_value(test_slot, x_base, y_base, dst_base) (5 words). */
static void do_sel_val(Asm *a, T6 *t, unsigned test_s, unsigned x_base, unsigned y_base, unsigned dst_base) {
  Label l = L();
  SET(TR_K, 0);
  AT(l);
  CP(C_A, test_s);
  P(x_base); M(TR_K); O(ADD); O(MLOAD); W(C_X);
  P(y_base); M(TR_K); O(ADD); O(MLOAD); W(C_Y);
  sub_call(a, &t->s_choose);
  M(R_V); P(dst_base); M(TR_K); O(ADD); O(MSTORE);
  INC(TR_K, 32);
  P(160); M(TR_K); O(LT); IF(l);
}

/* Complete transition(NULL) for fixed ring capacity cap in 1..128. */
static void emit_transition(Asm *a, T6 *t, unsigned cap) {
  /* --- 1. initial_image --- */
  Label init_c = L(), c_done = L();
  /* used, head, count = counter() */
  M(M_FRESH); O(ISZERO); IF(init_c);
  push_k(a, 0); W(M_IM_USED);
  push_k(a, 0); W(M_IM_HEAD);
  push_k(a, 0); W(M_IM_COUNT);
  GO(c_done);
  AT(init_c);
  for (unsigned k = 0; k < 3; k++) {
    sub_call(a, &t->s_col);
    CP(UNP_X, R_COL); SET(UNP_OUT, M_UBITS); SET(UNP_W, 10);
    sub_call(a, &t->s_unpack);
    CP(M_IM_USED + 32 * k, R_UNP);
  }
  AT(c_done);
  /* equal(lt(used, ranks+1), 1); lt(count, 129)==1; lt(head, cap)==1; lt(count, cap+1)==1 */
  M(M_RANKS); P(1); O(ADD); M(M_FIXED_BIT); O(OR); W(TR_T2);
  do_lt10(a, t, M_IM_USED, TR_T2, TR_T0); DO_EQ_K(TR_T0, 1);
  do_lt10_k(a, t, M_IM_COUNT, 129, TR_T0); DO_EQ_K(TR_T0, 1);
  do_lt10_k(a, t, M_IM_HEAD, cap, TR_T0); DO_EQ_K(TR_T0, 1);
  do_lt10_k(a, t, M_IM_COUNT, cap + 1, TR_T0); DO_EQ_K(TR_T0, 1);
  /* Ranks 0..127 */
  Label r_loop = L(), r_dis = L(), r_fill = L(), r_after = L(), r_next = L();
  SET(TR_I, 0);
  AT(r_loop);
  M(TR_I); P(8); O(SHL); P(M_IM_RANK); O(ADD); W(TR_PTR);
  M(M_FRESH); IF(r_dis);
  M(M_RANKS); M(TR_I); O(LT); NEED(r_dis);
  /* enabled */
  M(TR_I); M(M_FIXED_BIT); O(OR); W(TR_T2);
  do_lt10(a, t, TR_T2, M_IM_USED, TR_T0);
  M(TR_T0); P(M_USED_ARR); M(TR_I); P(5); O(SHL); O(ADD); O(MSTORE);
  SET(TR_J, 0);
  AT(r_fill);
  sub_call(a, &t->s_col);
  M(R_COL); M(TR_PTR); M(TR_J); O(ADD); O(MSTORE);
  INC(TR_J, 32);
  P(256); M(TR_J); O(LT); IF(r_fill);
  CP(VAC_USED, TR_T0); CP(VAC_PTR, TR_PTR); SET(VAC_N, 8);
  sub_call(a, &t->s_vacant);
  M(TR_I); O(ISZERO); IF(r_next);
  P(256); M(TR_PTR); O(SUB); W(BW_AP); CP(BW_BP, TR_PTR);
  sub_call(a, &t->s_bword);
  P(M_USED_ARR); M(TR_I); P(5); O(SHL); O(ADD); O(MLOAD); W(L_A);
  v_inv(a, R_BW); W(L_B);
  sub_call(a, &t->s_both);
  DO_EQ_K(R_V, 0);
  GO(r_next);
  AT(r_dis);
  push_k(a, 0); P(M_USED_ARR); M(TR_I); P(5); O(SHL); O(ADD); O(MSTORE);
  SET(TR_J, 0);
  AT(r_after);
  push_k(a, 0); M(TR_PTR); M(TR_J); O(ADD); O(MSTORE);
  INC(TR_J, 32);
  P(256); M(TR_J); O(LT); IF(r_after);
  AT(r_next);
  INC(TR_I, 1);
  P(128); M(TR_I); O(LT); IF(r_loop);
  /* Cells 0..255 (ring cap in 1..128) */
  Label c_loop = L(), c_dis = L(), c_fill = L(), c_disf = L(), c_live = L(), c_next = L();
  SET(TR_I, 0);
  AT(c_loop);
  M(TR_I); P(160); O(MUL); P(M_IM_CELL); O(ADD); W(TR_PTR);
  M(M_FRESH); IF(c_dis);
  M(M_CELLS); M(TR_I); O(LT); NEED(c_dis);
  P(cap); M(TR_I); O(LT); NEED(c_dis);
  sub_call(a, &t->s_bit);
  M(R_V); M(TR_PTR); O(MSTORE);
  SET(TR_J, 32);
  AT(c_fill);
  sub_call(a, &t->s_col);
  M(R_COL); M(TR_PTR); M(TR_J); O(ADD); O(MSTORE);
  INC(TR_J, 32);
  P(160); M(TR_J); O(LT); IF(c_fill);
  M(TR_PTR); O(MLOAD); W(VAC_USED);
  M(TR_PTR); P(32); O(ADD); W(VAC_PTR); SET(VAC_N, 4);
  sub_call(a, &t->s_vacant);
  GO(c_live);
  AT(c_dis);
  SET(TR_J, 0);
  AT(c_disf);
  push_k(a, 0); M(TR_PTR); M(TR_J); O(ADD); O(MSTORE);
  INC(TR_J, 32);
  P(160); M(TR_J); O(LT); IF(c_disf);
  AT(c_live);
  P(cap); M(TR_I); O(LT); NEED(c_next);
  /* below = lt(k(i), head); base = choose(below, k(i+cap), k(i));
     live = lt(minus(base, head), count); equal(both(live, inv(cell[i][0])), 0) */
  M(TR_I); M(M_FIXED_BIT); O(OR); W(TR_T2);
  do_lt10(a, t, TR_T2, M_IM_HEAD, TR_T0);
  CP(C_A, TR_T0); M(TR_I); P(cap); O(ADD); M(M_FIXED_BIT); O(OR); W(C_X); CP(C_Y, TR_T2);
  sub_call(a, &t->s_choose);
  CP(TR_T1, R_V);
  v_minus_to(a, t, TR_T1, M_IM_HEAD, TR_T1);
  do_lt10(a, t, TR_T1, M_IM_COUNT, TR_T0);
  M(TR_PTR); O(MLOAD); W(TR_T1);
  CP(L_A, TR_T0); v_inv(a, TR_T1); W(L_B);
  sub_call(a, &t->s_both);
  DO_EQ_K(R_V, 0);
  AT(c_next);
  INC(TR_I, 1);
  P(256); M(TR_I); O(LT); IF(c_loop);
  /* if (!M_FRESH) root_of(M_USED_ARR, M_START) */
  Label skip_sroot = L();
  M(M_FRESH); IF(skip_sroot);
  SET(RT_PRES, M_USED_ARR); SET(RT_EXP, M_START);
  sub_call(a, &t->s_root);
  AT(skip_sroot);

  /* --- 2. execute_rows --- */
  Label z_act = L(), z_env = L(), er_loop = L(), er_next = L();
  Label er_pad = L(), er_ret = L(), er_case = L(), er_req = L(), er_env = L();
  SET(TR_I, 0);
  AT(z_act);
  push_k(a, 0); P(M_ACTIVE); M(TR_I); O(ADD); O(MSTORE);
  P(0); P(M_DEPTH); M(TR_I); O(ADD); O(MSTORE);
  INC(TR_I, 32);
  P(129 * 32); M(TR_I); O(LT); IF(z_act);
  SET(TR_I, 0);
  AT(z_env);
  push_k(a, 0); P(M_ENV); M(TR_I); O(ADD); O(MSTORE);
  INC(TR_I, 32);
  P(64 * 5 * 32); M(TR_I); O(LT); IF(z_env);
  push_k(a, 0); W(TR_FIN);
  push_k(a, 0); W(TR_RSN);
  for (unsigned j = 0; j < 5; j++) { push_k(a, 0); W(M_ANS + 32 * j); }
  SET(TR_LIM, 0);
  Label lim_ok = L();
  M(M_FRESH); IF(lim_ok);
  CP(TR_LIM, M_RANKS);
  AT(lim_ok);
  /* active[0] = bit(); equal(active[0], 1) */
  sub_call(a, &t->s_bit);
  CP(M_ACTIVE, R_V);
  DO_EQ_K(M_ACTIVE, 1);
  SET(TR_I, 0);
  AT(er_loop);
  M(TR_I); P(13 * 32); O(MUL); P(M_ROM); O(ADD); W(TR_ROM);
  M(TR_ROM); O(MLOAD); W(TR_OP);
  P(M_DEPTH); M(TR_I); P(5); O(SHL); O(ADD); O(MLOAD); W(TR_D);
  P(M_ACTIVE); M(TR_I); P(5); O(SHL); O(ADD); O(MLOAD); W(TR_ON);
  P(8); M(TR_OP); O(GT); IF(er_pad);
  /* Load operands x (M_X) and y (M_Y), reset reply (M_REP = unit()). */
  for (unsigned oi = 0; oi < 2; oi++) {
    unsigned dst = oi ? M_Y : M_X;
    Label is_lit = L(), op_done = L();
    M(TR_ROM); P((3 + oi) * 32); O(ADD); O(MLOAD); W(TR_T0);
    M(TR_T0); O(ISZERO); IF(is_lit);
    P(1); M(TR_T0); O(SUB); P(160); O(MUL); P(M_ENV); O(ADD); W(TR_T1);
    for (unsigned j = 0; j < 5; j++) {
      M(TR_T1); P(32 * j); O(ADD); O(MLOAD); W(dst + 32 * j);
    }
    GO(op_done);
    AT(is_lit);
    push_k(a, 0); W(dst);
    for (unsigned j = 0; j < 4; j++) {
      M(TR_ROM); P((5 + 4 * oi + j) * 32); O(ADD); O(MLOAD); M(M_FIXED_BIT); O(OR); W(dst + 32 * (j + 1));
    }
    AT(op_done);
  }
  for (unsigned j = 0; j < 5; j++) { push_k(a, 0); W(M_REP + 32 * j); }
  M(TR_OP); O(ISZERO); IF(er_ret);
  P(64); M(TR_D); O(LT); NEED(t->bad_proof);
  CP(TR_BIND, TR_ON);
  IS(TR_OP, 8); IF(er_case);
  GO(er_req);

  AT(er_pad);
  DO_EQ_K(TR_ON, 0);
  GO(er_next);

  AT(er_ret);
  do_sel_val(a, t, TR_ON, M_X, M_ANS, M_ANS);
  v_plus_to(a, t, TR_FIN, TR_ON, TR_FIN);
  GO(er_next);

  AT(er_case);
  M(TR_ROM); P(64); O(ADD); O(MLOAD); W(TR_T0); /* right */
  M(TR_I); P(1); O(ADD); M(TR_T0); O(GT); NEED(t->bad_proof);
  P(128); M(TR_T0); O(LT); NEED(t->bad_proof);
  DO_BOTH(TR_ON, M_X, TR_BIND);
  v_minus_to(a, t, TR_ON, TR_BIND, TR_T1);
  M(TR_T1); P(M_ACTIVE); M(TR_I); P(1); O(ADD); P(5); O(SHL); O(ADD); O(MSTORE);
  M(TR_BIND); P(M_ACTIVE); M(TR_T0); P(5); O(SHL); O(ADD); O(MSTORE);
  M(TR_D); P(M_DEPTH); M(TR_I); P(1); O(ADD); P(5); O(SHL); O(ADD); O(MSTORE);
  M(TR_D); P(1); O(ADD); P(M_DEPTH); M(TR_T0); P(5); O(SHL); O(ADD); O(MSTORE);
  push_k(a, 0); W(M_REP);
  for (unsigned j = 1; j < 5; j++) CP(M_REP + 32 * j, M_X + 32 * j);
  GO(er_env);

  AT(er_req);
  Label do_queue = L(), req_after = L();
  P(3); M(TR_OP); O(GT); IF(do_queue);
  /* --- map_op --- */
  Label lim_no_inc = L(), mp_s = L(), mp_s_done = L(), mp_noget = L(), mp_w = L();
  Label mp_g0 = L(), mp_p0 = L(), mp_e0 = L(), mp_u = L(), mp_u_done = L();
  IS(TR_OP, 2); O(ISZERO); IF(lim_no_inc);
  P(128); M(TR_LIM); O(LT); NEED(lim_no_inc);
  INC(TR_LIM, 1);
  AT(lim_no_inc);
  push_k(a, 0); W(TR_HIT);
  SET(TR_J, 0);
  AT(mp_s);
  M(TR_LIM); M(TR_J); O(LT); NEED(mp_s_done);
  M(TR_J); P(8); O(SHL); P(M_IM_RANK); O(ADD); W(TR_PTR);
  M(TR_J); M(M_FIXED_BIT); O(OR); W(TR_T2);
  do_lt10(a, t, TR_T2, M_IM_USED, TR_T3); /* valid */
  CP(BW_AP, TR_PTR); SET(BW_BP, M_X + 32);
  sub_call(a, &t->s_bword); CP(TR_T4, R_BW); /* before */
  DO_BOTH(TR_T3, TR_T4, TR_T0);
  M(TR_T0); P(M_LESS); M(TR_J); P(5); O(SHL); O(ADD); O(MSTORE);
  SET(BW_AP, M_X + 32); CP(BW_BP, TR_PTR);
  sub_call(a, &t->s_bword); CP(TR_T5, R_BW); /* after */
  v_inv(a, TR_T4); W(L_A); v_inv(a, TR_T5); W(L_B);
  sub_call(a, &t->s_both); CP(TR_T0, R_V); /* same_key */
  DO_BOTH(TR_T3, TR_T0, TR_T1); /* found */
  DO_EITHER(TR_HIT, TR_T1, TR_HIT);
  IS(TR_OP, 1); O(ISZERO); IF(mp_noget);
  {
    Label gl = L();
    SET(TR_K, 0);
    AT(gl);
    CP(C_A, TR_T1); M(TR_PTR); P(128); O(ADD); M(TR_K); O(ADD); O(MLOAD); W(C_X);
    P(M_REP + 32); M(TR_K); O(ADD); O(MLOAD); W(C_Y);
    sub_call(a, &t->s_choose);
    M(R_V); P(M_REP + 32); M(TR_K); O(ADD); O(MSTORE);
    INC(TR_K, 32);
    P(128); M(TR_K); O(LT); IF(gl);
  }
  AT(mp_noget);
  INC(TR_J, 1);
  GO(mp_s);
  AT(mp_s_done);
  IS(TR_OP, 1); O(ISZERO); IF(mp_w);
  CP(M_REP, TR_HIT); push_k(a, 0); W(TR_STOP);
  GO(req_after);
  AT(mp_w);
  /* stop = guard ? both(on, hit) : k(0) */
  push_k(a, 0); W(TR_STOP);
  M(TR_ROM); P(32); O(ADD); O(MLOAD); O(ISZERO); IF(mp_g0);
  DO_BOTH(TR_ON, TR_HIT, TR_STOP);
  AT(mp_g0);
  /* put = op==2 ? minus(on, stop) : k(0) */
  push_k(a, 0); W(TR_PUT);
  IS(TR_OP, 2); O(ISZERO); IF(mp_p0);
  v_minus_to(a, t, TR_ON, TR_STOP, TR_PUT);
  AT(mp_p0);
  /* ins = both(put, inv(hit)) */
  CP(L_A, TR_PUT); v_inv(a, TR_HIT); W(L_B);
  sub_call(a, &t->s_both); CP(TR_INS, R_V);
  /* del = op==3 ? both(on, hit) : k(0) */
  push_k(a, 0); W(TR_DEL);
  IS(TR_OP, 3); O(ISZERO); IF(mp_e0);
  DO_BOTH(TR_ON, TR_HIT, TR_DEL);
  AT(mp_e0);
  /* full = match(used, 128); equal(both(full, ins), 0) */
  push_k(a, 128); W(TR_T2);
  do_match10(a, t, M_IM_USED, TR_T2, TR_T0);
  DO_BOTH(TR_T0, TR_INS, TR_T1);
  DO_EQ_K(TR_T1, 0);
  /* used = used + ins - del */
  v_plus_to(a, t, M_IM_USED, TR_INS, TR_T0);
  v_minus_to(a, t, TR_T0, TR_DEL, M_IM_USED);
  for (unsigned j = 0; j < 8; j++) { push_k(a, 0); W(M_PREV + 32 * j); }
  SET(TR_J, 0);
  AT(mp_u);
  M(TR_LIM); M(TR_J); O(LT); NEED(mp_u_done);
  M(TR_J); P(8); O(SHL); P(M_IM_RANK); O(ADD); W(TR_PTR);
  P(M_LESS); M(TR_J); P(5); O(SHL); O(ADD); O(MLOAD); W(TR_T0);
  v_inv(a, TR_T0); W(TR_T1); /* suffix */
  Label f0 = L(), f_ok = L();
  M(TR_J); O(ISZERO); IF(f0);
  P(M_LESS); P(1); M(TR_J); O(SUB); P(5); O(SHL); O(ADD); O(MLOAD); W(L_B);
  GO(f_ok);
  AT(f0); push_k(a, 1); W(L_B);
  AT(f_ok);
  CP(L_A, TR_T1); sub_call(a, &t->s_both); CP(TR_T2, R_V); /* first */
  DO_BOTH(TR_PUT, TR_T2, TR_T3); /* edit */
  DO_BOTH(TR_INS, TR_T1, TR_T4); /* right */
  DO_BOTH(TR_DEL, TR_T1, TR_T5); /* left */
  /* Loop k = 0..7 over rank[j][k] */
  Label mk_loop = L(), mk_z = L(), mk_nx = L(), mk_y = L(), mk_ed = L();
  SET(TR_K, 0);
  AT(mk_loop);
  M(TR_PTR); M(TR_K); P(5); O(SHL); O(ADD); O(MLOAD); W(TR_HERE);
  /* next_val = (j+1 < lim) ? rank[j+1][k] : k(0) */
  M(TR_LIM); M(TR_J); P(1); O(ADD); O(LT); NEED(mk_z);
  M(TR_PTR); P(256); O(ADD); M(TR_K); P(5); O(SHL); O(ADD); O(MLOAD); W(C_X);
  GO(mk_nx);
  AT(mk_z); push_k(a, 0); W(C_X);
  AT(mk_nx);
  CP(C_A, TR_T5); CP(C_Y, TR_HERE); sub_call(a, &t->s_choose); CP(TR_SH, R_V);
  CP(C_A, TR_T4); P(M_PREV); M(TR_K); P(5); O(SHL); O(ADD); O(MLOAD); W(C_X); CP(C_Y, TR_SH);
  sub_call(a, &t->s_choose); CP(TR_SH, R_V);
  /* edit_val = k < 4 ? x.data[k] : y.data[k-4] */
  P(4); M(TR_K); O(LT); O(ISZERO); IF(mk_y);
  P(M_X + 32); M(TR_K); P(5); O(SHL); O(ADD); O(MLOAD); W(C_X); GO(mk_ed);
  AT(mk_y);
  P(M_Y + 32); P(4); M(TR_K); O(SUB); P(5); O(SHL); O(ADD); O(MLOAD); W(C_X);
  AT(mk_ed);
  CP(C_A, TR_T3); CP(C_Y, TR_SH); sub_call(a, &t->s_choose);
  M(R_V); M(TR_PTR); M(TR_K); P(5); O(SHL); O(ADD); O(MSTORE);
  M(TR_HERE); P(M_PREV); M(TR_K); P(5); O(SHL); O(ADD); O(MSTORE);
  INC(TR_K, 1);
  P(8); M(TR_K); O(LT); IF(mk_loop);
  INC(TR_J, 1);
  GO(mp_u);
  AT(mp_u_done);
  GO(req_after);

  /* --- queue_op (cap in 1..128) --- */
  AT(do_queue);
  Label q_nosize = L(), q_noenq = L(), q_deq = L(), q_pop_ok = L();
  Label q_enq2 = L(), q_enq_done = L(), q_loop = L();
  IS(TR_OP, 7); O(ISZERO); IF(q_nosize);
  CP(M_REP + 32, M_IM_COUNT); push_k(a, 0); W(TR_STOP);
  GO(req_after);
  AT(q_nosize);
  do_k_lt10(a, t, 0, M_IM_COUNT, TR_T0); /* nonempty */
  push_k(a, 0); W(TR_READ);
  IS(TR_OP, 4); IF(q_noenq);
  DO_BOTH(TR_ON, TR_T0, TR_READ);
  AT(q_noenq);
  push_k(a, 0); W(TR_POP);
  IS(TR_OP, 5); O(ISZERO); IF(q_pop_ok);
  CP(TR_POP, TR_READ);
  AT(q_pop_ok);
  CP(TR_AT, M_IM_HEAD);
  push_k(a, 0); W(TR_PUSH);
  push_k(a, 0); W(TR_STOP);
  IS(TR_OP, 4); O(ISZERO); IF(q_enq2);
  push_k(a, cap); W(TR_T2);
  do_match10(a, t, M_IM_COUNT, TR_T2, TR_T1);
  DO_BOTH(TR_ON, TR_T1, TR_STOP);
  v_minus_to(a, t, TR_ON, TR_STOP, TR_PUSH);
  v_plus_to(a, t, M_IM_HEAD, M_IM_COUNT, TR_T1);
  do_cycle(a, t, TR_T1, cap, TR_AT);
  do_lt10_k(a, t, M_IM_COUNT, 128, TR_T1);
  CP(L_A, TR_PUSH); v_inv(a, TR_T1); W(L_B); sub_call(a, &t->s_both); DO_EQ_K(R_V, 0);
  do_lt10_k(a, t, TR_AT, 256, TR_T1);
  CP(L_A, TR_PUSH); v_inv(a, TR_T1); W(L_B); sub_call(a, &t->s_both); DO_EQ_K(R_V, 0);
  GO(q_enq_done);
  AT(q_enq2);
  CP(M_REP, TR_READ);
  AT(q_enq_done);
  push_k(a, 0); W(TR_FND);
  SET(TR_J, 0);
  AT(q_loop);
  M(TR_J); P(160); O(MUL); P(M_IM_CELL); O(ADD); W(TR_PTR);
  M(TR_J); M(M_FIXED_BIT); O(OR); W(TR_T2);
  do_match10(a, t, TR_T2, TR_AT, TR_T0); /* take */
  DO_BOTH(TR_T0, TR_READ, TR_T1); /* get */
  DO_BOTH(TR_T0, TR_POP, TR_T3);  /* clear */
  DO_BOTH(TR_T0, TR_PUSH, TR_T4); /* write */
  M(TR_PTR); O(MLOAD); W(TR_T5);
  DO_CHOOSE(TR_T0, TR_T5, TR_FND, TR_FND);
  CP(C_A, TR_T3); push_k(a, 0); W(C_X); CP(C_Y, TR_T5); sub_call(a, &t->s_choose); CP(TR_T5, R_V);
  CP(C_A, TR_T4); push_k(a, 1); W(C_X); CP(C_Y, TR_T5); sub_call(a, &t->s_choose);
  M(R_V); M(TR_PTR); O(MSTORE);
  {
    Label ql = L();
    SET(TR_K, 32);
    AT(ql);
    M(TR_PTR); M(TR_K); O(ADD); O(MLOAD); W(TR_T5);
    CP(C_A, TR_T1); CP(C_X, TR_T5); P(M_REP); M(TR_K); O(ADD); O(MLOAD); W(C_Y);
    sub_call(a, &t->s_choose);
    M(R_V); P(M_REP); M(TR_K); O(ADD); O(MSTORE);
    CP(C_A, TR_T3); push_k(a, 0); W(C_X); CP(C_Y, TR_T5); sub_call(a, &t->s_choose); CP(TR_T5, R_V);
    CP(C_A, TR_T4); P(M_X); M(TR_K); O(ADD); O(MLOAD); W(C_X); CP(C_Y, TR_T5);
    sub_call(a, &t->s_choose);
    M(R_V); M(TR_PTR); M(TR_K); O(ADD); O(MSTORE);
    INC(TR_K, 32);
    P(160); M(TR_K); O(LT); IF(ql);
  }
  INC(TR_J, 1);
  P(cap); M(TR_J); O(LT); IF(q_loop);
  CP(L_A, TR_READ); v_inv(a, TR_FND); W(L_B); sub_call(a, &t->s_both); DO_EQ_K(R_V, 0);
  v_plus_to(a, t, M_IM_COUNT, TR_PUSH, TR_T0);
  v_minus_to(a, t, TR_T0, TR_POP, M_IM_COUNT);
  v_plus_to(a, t, M_IM_HEAD, TR_POP, TR_T0);
  do_cycle(a, t, TR_T0, cap, M_IM_HEAD);
  (void)q_deq;

  AT(req_after);
  /* reason += (op==4 ? 2*stop : stop); finished += stop; bind = on - stop; */
  Label rsn_1 = L(), rsn_ok = L();
  IS(TR_OP, 4); O(ISZERO); IF(rsn_1);
  v_plus_to(a, t, TR_STOP, TR_STOP, TR_T0);
  v_plus_to(a, t, TR_RSN, TR_T0, TR_RSN);
  GO(rsn_ok);
  AT(rsn_1);
  v_plus_to(a, t, TR_RSN, TR_STOP, TR_RSN);
  AT(rsn_ok);
  v_plus_to(a, t, TR_FIN, TR_STOP, TR_FIN);
  v_minus_to(a, t, TR_ON, TR_STOP, TR_BIND);
  M(TR_BIND); P(M_ACTIVE); M(TR_I); P(1); O(ADD); P(5); O(SHL); O(ADD); O(MSTORE);
  M(TR_D); P(1); O(ADD); P(M_DEPTH); M(TR_I); P(1); O(ADD); P(5); O(SHL); O(ADD); O(MSTORE);

  AT(er_env);
  /* env[d] = select_value(bind, reply, env[d]) */
  M(TR_D); P(160); O(MUL); P(M_ENV); O(ADD); W(TR_PTR);
  {
    Label el = L();
    SET(TR_K, 0);
    AT(el);
    CP(C_A, TR_BIND); P(M_REP); M(TR_K); O(ADD); O(MLOAD); W(C_X);
    M(TR_PTR); M(TR_K); O(ADD); O(MLOAD); W(C_Y);
    sub_call(a, &t->s_choose);
    M(R_V); M(TR_PTR); M(TR_K); O(ADD); O(MSTORE);
    INC(TR_K, 32);
    P(160); M(TR_K); O(LT); IF(el);
  }
  AT(er_next);
  INC(TR_I, 1);
  P(128); M(TR_I); O(LT); IF(er_loop);

  /* Post-execute_rows boundary checks. */
  DO_EQ_K(M_ACTIVE + 128 * 32, 0);
  DO_EQ_K(TR_FIN, 1);
  M(M_REPLY0); M(M_FIXED_BIT); O(OR); W(E_B); CP(E_A, TR_RSN); sub_call(a, &t->s_eq);
  M(M_REPLY1); M(M_FIXED_BIT); O(OR); W(E_B); CP(E_A, M_ANS); sub_call(a, &t->s_eq);
  {
    Label rl = L();
    SET(TR_K, 0);
    AT(rl);
    P(M_REPLY2); M(TR_K); O(ADD); O(MLOAD); M(M_FIXED_BIT); O(OR); W(E_B);
    P(M_ANS + 32); M(TR_K); O(ADD); O(MLOAD); W(E_A);
    sub_call(a, &t->s_eq);
    INC(TR_K, 32);
    P(128); M(TR_K); O(LT); IF(rl);
  }

  /* --- 3. Final image & end root --- */
  Label tr_done = L(), end_set0 = L(), end_rloop = L(), end_rge = L(), end_rnext = L();
  Label end_cloop = L(), end_cdone = L(), end_nonempty = L();
  M(M_REPLY0); IF(tr_done);
  CP(TR_ERANKS, M_RANKS); CP(TR_ECELLS, M_CELLS);
  M(M_EMPTY_END); O(ISZERO); IF(end_set0);
  SET(TR_ERANKS, 0); SET(TR_ECELLS, 0);
  AT(end_set0);
  M(TR_ERANKS); P(1); O(ADD); M(M_FIXED_BIT); O(OR); W(TR_T2);
  do_lt10(a, t, M_IM_USED, TR_T2, TR_T0); DO_EQ_K(TR_T0, 1);
  SET(TR_I, 0);
  AT(end_rloop);
  M(TR_ERANKS); M(TR_I); O(LT); NEED(end_rge);
  M(TR_I); M(M_FIXED_BIT); O(OR); W(TR_T2);
  do_lt10(a, t, TR_T2, M_IM_USED, TR_T0);
  M(TR_T0); P(M_USED_ARR); M(TR_I); P(5); O(SHL); O(ADD); O(MSTORE);
  GO(end_rnext);
  AT(end_rge);
  push_k(a, 0); P(M_USED_ARR); M(TR_I); P(5); O(SHL); O(ADD); O(MSTORE);
  push_k(a, 0); W(VAC_USED);
  M(TR_I); P(8); O(SHL); P(M_IM_RANK); O(ADD); W(VAC_PTR); SET(VAC_N, 8);
  sub_call(a, &t->s_vacant);
  AT(end_rnext);
  INC(TR_I, 1);
  P(128); M(TR_I); O(LT); IF(end_rloop);
  CP(TR_I, TR_ECELLS);
  AT(end_cloop);
  P(256); M(TR_I); O(LT); NEED(end_cdone);
  push_k(a, 0); W(VAC_USED);
  M(TR_I); P(160); O(MUL); P(M_IM_CELL); O(ADD); W(VAC_PTR); SET(VAC_N, 5);
  sub_call(a, &t->s_vacant);
  push_k(a, 0); M(VAC_PTR); O(MSTORE);
  INC(TR_I, 1);
  GO(end_cloop);
  AT(end_cdone);
  M(M_EMPTY_END); O(ISZERO); IF(end_nonempty);
  DO_EQ_K(M_IM_HEAD, 0);
  DO_EQ_K(M_IM_COUNT, 0);
  GO(tr_done);
  AT(end_nonempty);
  SET(RT_PRES, M_USED_ARR); SET(RT_EXP, M_END);
  sub_call(a, &t->s_root);
  AT(tr_done);
}
