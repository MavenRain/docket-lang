/* Docket T1. Produce one checked interpreter for a fixed ring. All state
   changes stay in EVM memory. Only the proof-free view can return. */
#include "docket_evm.h"
#include <string.h>

enum {
  PC = 192, END = 224, BASE_END = 256, MODE = 288, NODES = 320, EFFECT = 352,
  DEPTH = 384, PENDING = 416, KIND = 448, REQUEST = 480, GUARD = 512,
  TYPE = 544, TAG = 576, DATA = 608, RESULT = 640, X = 672, IX = 704,
  PTR = 736, I = 768, POS = 800, HIT = 832, ADDR = 864, LIMIT = 896,
  ARG = 928, ARG2 = 960, SEL = 992, REPLY = 1024,
  CODE = 2048, ENV = 4096, WORK = 11264,
  USED = RAW_BASE, HEAD = USED+32, COUNT = HEAD+32, ROOT = COUNT+32,
  MAP = RAW_BASE+32*KEYS, CELL = RAW_BASE+32*CELLS
};

typedef struct {
  Label bad, store, proof, stale, limit, next, bind, done, refuse, load;
  Profile p;
} Flow;

/* Each binary operation takes its left operand from the top.
   Branch targets are literal PUSH2 instructions from the assembler. */
#define P(x) asm_push(a,(x))
#define O(name) asm_op(a,EVM_OP_##name)
#define M(x) do { P(x); O(MLOAD); } while (0)
#define W(x) do { P(x); O(MSTORE); } while (0)
#define SET(x,y) do { P(y); W(x); } while (0)
#define CP(x,y) do { M(y); W(x); } while (0)
#define INC(x,n) do { M(x); P(n); O(ADD); W(x); } while (0)
#define DEC(x,n) do { P(n); M(x); O(SUB); W(x); } while (0)
#define IS(x,n) do { M(x); P(n); O(EQ); } while (0)
#define L() asm_label(a)
#define AT(l) asm_jumpdest(a,l)
#define GO(l) asm_jump(a,l)
#define IF(l) asm_jump_if(a,l)
#define NEED(l) do { O(ISZERO); IF(l); } while (0)
#define PTR_LOAD(x,n) do { M(x); P(n); O(ADD); O(MLOAD); } while (0)
#define PTR_SAVE(x,n) do { M(x); P(n); O(ADD); O(MSTORE); } while (0)
#define FLAG_OR do { M(EFFECT); O(OR); W(EFFECT); } while (0)
#define EQ_TYPE(n) do { IS(TYPE,n); NEED(f.bad); } while (0)

static void address(Asm *a, unsigned base, unsigned i, unsigned stride, unsigned out) {
  M(i); P(stride); O(MUL); P(base); O(ADD); W(out);
}

static void literal(Asm *a, unsigned pos, unsigned n, unsigned width) {
  P(n); P(256-8*width); O(SHL); W(pos);
}

static void wrapper(Asm *a, Flow f, unsigned op) {
  unsigned n = op == T_PUT ? 2 : op <= T_ENQ ? 1 : 0;
  unsigned type = op == T_GET ? f.p.types.value+2 :
                  op == T_DEQ || op == T_PEEK ? f.p.types.item+2 :
                  op == T_SIZE ? D_NAT : D_UNIT;
  O(CALLDATASIZE); P(FRAME+32*n); O(EQ); NEED(f.bad);
  SET(RESULT,type);
  literal(a,CODE,1,1);
  literal(a,CODE+1,11+33*n,4);
  literal(a,CODE+5,op-1+(op == T_ENQ ? 128 : 0),1);
  unsigned pos = CODE+6;
  for (unsigned j=0;j<n;++j) {
    unsigned sort = j ? f.p.types.value : op == T_ENQ ? f.p.types.item : f.p.types.key;
    literal(a,pos,sort+1,1);
    P(FRAME+32*j); O(CALLDATALOAD); W(pos+1);
    pos += 33;
  }
  /* Pure, length five, local index zero. */
  literal(a,pos,0,1);
  literal(a,pos+1,5,4);
  SET(BASE_END,pos+10);
}

static void frame(Asm *a, Flow f) {
  Label ready = L(), program = L();
  O(CALLVALUE); IF(f.bad);
  P(FRAME); O(CALLDATASIZE); O(LT); IF(f.bad);
  P(0); O(CALLDATALOAD); P(224); O(SHR); W(SEL);
  IS(SEL,SELECT); IF(program);
  for (unsigned i=1;i<=7;++i) {
    Label other = L();
    IS(SEL,SELECT+i); O(ISZERO); IF(other);
    wrapper(a,f,i); GO(ready);
    AT(other);
  }
  GO(f.bad);
  AT(program);
  P(PREFIX); O(CALLDATASIZE); O(GT); NEED(f.bad);
  P(PREFIX+WIRE_MAX); O(CALLDATASIZE); O(GT); IF(f.bad);
  P(FRAME); O(CALLDATALOAD); P(248); O(SHR); W(RESULT);
  P(4); M(RESULT); O(GT); IF(f.bad);
  P(PREFIX); O(CALLDATASIZE); O(SUB); O(DUP1);
  P(CODE); O(ADD); W(BASE_END);
  P(PREFIX); P(CODE); asm_put(a,0x37); /* CALLDATACOPY */
  AT(ready);
  /* Keccak-256("DKP" || selector || result || canonical tree).
     It has a separate domain from the 48-byte state commitment. */
  P(0x444b50); P(40); O(SHL); M(SEL); P(8); O(SHL); O(OR); M(RESULT); O(OR);
  W(CODE-32);
  P(CODE-8); M(BASE_END); O(SUB); P(CODE-8); O(SHA3); W(WATCH_ID);
  SET(PC,CODE); CP(END,BASE_END);
}

/* Only validated spans can reach the next read. A cursor and each
   computed end use less than 34 bits, including bad four-byte lengths. */
static void span(Asm *a, Flow f, unsigned n) {
  M(END); M(PC); P(n); O(ADD); O(GT); IF(f.bad);
}
static void field(Asm *a, Flow f, unsigned n, unsigned dst) {
  span(a,f,n);
  M(PC); O(MLOAD); P(256-8*n); O(SHR); W(dst);
  INC(PC,n);
}
static void expression(Asm *a, Flow f) {
  Label local = L(), join = L();
  field(a,f,1,X);
  IS(X,0); IF(local);
  P(3); M(X); O(GT); IF(f.bad);
  P(1); M(X); O(SUB); W(TYPE);
  SET(TAG,0); SET(DATA,0);
  IS(X,1); IF(join);
  span(a,f,32);
  M(PC); O(MLOAD); W(DATA); INC(PC,32); GO(join);
  AT(local);
  field(a,f,4,IX);
  M(DEPTH); M(IX); O(LT); NEED(f.bad);
  M(IX); M(DEPTH); O(SUB); W(IX); DEC(IX,1);
  address(a,ENV,IX,96,PTR);
  PTR_LOAD(PTR,0); W(TYPE);
  PTR_LOAD(PTR,32); W(TAG);
  PTR_LOAD(PTR,64); W(DATA);
  AT(join);
}

static void push_env(Asm *a, Flow f) {
  AT(f.bind);
  P(TREE_DEPTH); M(DEPTH); O(LT); NEED(f.bad);
  address(a,ENV,DEPTH,96,PTR);
  M(TYPE); PTR_SAVE(PTR,0);
  M(TAG); PTR_SAVE(PTR,32);
  M(DATA); PTR_SAVE(PTR,64);
  INC(DEPTH,1);
  GO(f.next);
}

/* Check the none arm first. Save the some arm and its original
   environment depth. Deeper bindings cannot overwrite the prefix. */
static void split(Asm *a, Flow f) {
  Label choose = L();
  expression(a,f);
  P(2); M(TYPE); O(GT); NEED(f.bad);
  DEC(TYPE,2);
  span(a,f,5);
  PTR_LOAD(PC,1); P(224); O(SHR); M(PC); O(ADD); P(5); O(ADD); W(LIMIT);
  M(END); M(LIMIT); O(LT); NEED(f.bad);
  M(MODE); IF(choose);
  P(NODE_MAX); M(PENDING); O(LT); NEED(f.bad);
  address(a,WORK,PENDING,96,PTR);
  M(END); PTR_SAVE(PTR,0);
  M(DEPTH); PTR_SAVE(PTR,32);
  M(TYPE); PTR_SAVE(PTR,64);
  INC(PENDING,1);
  CP(END,LIMIT); GO(f.next);
  AT(choose);
  Label some = L();
  M(TAG); IF(some);
  CP(END,LIMIT); GO(f.next);
  AT(some); CP(PC,LIMIT); SET(TAG,0); GO(f.bind);
}

static void visit(Asm *a, Flow f) {
  Label choice = L(), call = L();
  AT(f.next);
  INC(NODES,1);
  P(NODE_MAX); M(NODES); O(GT); IF(f.bad);
  field(a,f,1,KIND);
  field(a,f,4,X);
  M(X); M(PC); O(ADD); M(END); O(EQ); NEED(f.bad);
  IS(KIND,2); IF(choice);
  IS(KIND,1); IF(call);
  IS(KIND,0); NEED(f.bad);
  expression(a,f);
  M(RESULT); M(TYPE); O(EQ); NEED(f.bad);
  M(PC); M(END); O(EQ); NEED(f.bad);
  M(MODE); IF(f.done);
  M(PENDING); O(ISZERO); IF(f.load);
  DEC(PENDING,1); address(a,WORK,PENDING,96,PTR);
  PTR_LOAD(PTR,0); W(END);
  PTR_LOAD(PTR,32); W(DEPTH);
  PTR_LOAD(PTR,64); W(TYPE);
  GO(f.bind);
  AT(choice);
  split(a,f);
  AT(call);
  field(a,f,1,REQUEST);
  M(REQUEST); P(7); O(SHR); W(GUARD);
  M(REQUEST); P(127); O(AND); P(1); O(ADD); W(REQUEST);
  P(7); M(REQUEST); O(GT); IF(f.bad);
  IS(REQUEST,T_PUT); IS(REQUEST,T_ENQ); O(OR); O(ISZERO); M(GUARD); O(AND); IF(f.bad);
  IS(REQUEST,T_ENQ); M(GUARD); O(ISZERO); O(AND); IF(f.bad);
  P(T_GET); M(REQUEST); O(GT); P(T_PEEK); M(REQUEST); O(LT); O(AND); FLAG_OR;
  Label args = L(), key = L(), ready = L();
  P(T_ENQ); M(REQUEST); O(GT); IF(ready);
  expression(a,f);
  CP(ARG,DATA);
  IS(REQUEST,T_ENQ); O(ISZERO); IF(key);
  EQ_TYPE(f.p.types.item); GO(ready);
  AT(key);
  EQ_TYPE(f.p.types.key);
  IS(REQUEST,T_PUT); IF(args); GO(ready);
  AT(args);
  expression(a,f);
  EQ_TYPE(f.p.types.value);
  CP(ARG2,DATA);
  AT(ready);
  SET(TYPE,D_UNIT); SET(DATA,0); SET(TAG,0);
  Label get = L(), opt = L(), size = L(), end = L();
  IS(REQUEST,T_GET); IF(get);
  IS(REQUEST,T_SIZE); IF(size);
  P(T_ENQ); M(REQUEST); O(GT); IF(opt);
  GO(end);
  AT(get); SET(TYPE,f.p.types.value+2); GO(end);
  AT(opt); SET(TYPE,f.p.types.item+2); GO(end);
  AT(size); SET(TYPE,D_NAT);
  AT(end);
  M(MODE); O(ISZERO); IF(f.bind);
}

/* The storage image uses distinct integer slots. Its two root words
   use XOR with the known empty root. All-zero storage means genesis. */
static void snapshot(Asm *a, Flow f, const Raw *empty) {
  Label read = L(), map = L(), padding = L(), step = L(), skip = L();
  Label cells = L(), live = L(), next = L(), start = L();
  AT(f.load);
  SET(I,0);
  AT(read);
  M(I); O(SLOAD); M(I); P(32); O(MUL); P(RAW_BASE); O(ADD); O(MSTORE);
  INC(I,1);
  P(CELLS+2*f.p.capacity); M(I); O(LT); IF(read);
  for (unsigned i=0;i<2;++i) {
    unsigned char b[32] = {0};
    memcpy(b,empty->root+32*i,i ? 16 : 32);
    asm_push_word(a,b);
    M(ROOT+32*i); asm_put(a,0x18); W(ROOT+32*i); /* XOR */
  }
  M(WATCH_STOP); IF(f.proof);
  M(ROOT+32); P(128); O(SHL); IF(f.store);
  P(4); O(CALLDATALOAD); M(ROOT); O(EQ); NEED(f.stale);
  P(36); O(CALLDATALOAD); P(128); O(SHR); P(128); O(SHL);
  M(ROOT+32); O(EQ); NEED(f.stale);
  P(MODEL_LIMIT); M(USED); O(GT); IF(f.store);
  P(f.p.capacity); M(HEAD); O(LT); NEED(f.store);
  P(f.p.capacity); M(COUNT); O(GT); IF(f.store);
  SET(I,0);
  AT(map);
  address(a,MAP,I,64,PTR);
  M(USED); M(I); O(LT); O(ISZERO); IF(padding);
  IS(I,0); IF(step);
  M(PTR); O(MLOAD); P(64); M(PTR); O(SUB); O(MLOAD); O(LT); NEED(f.store);
  GO(step);
  AT(padding);
  PTR_LOAD(PTR,0); PTR_LOAD(PTR,32); O(OR); IF(f.store);
  AT(step);
  INC(I,1);
  P(MODEL_LIMIT); M(I); O(LT); IF(map);
  SET(I,0);
  AT(cells);
  address(a,CELL,I,64,PTR);
  P(1); PTR_LOAD(PTR,0); O(GT); IF(f.store);
  PTR_LOAD(PTR,0); IF(skip);
  PTR_LOAD(PTR,32); IF(f.store);
  AT(skip);
  INC(I,1);
  P(f.p.capacity); M(I); O(LT); IF(cells);
  SET(I,0); CP(POS,HEAD);
  AT(live);
  M(COUNT); M(I); O(EQ); IF(start);
  address(a,CELL,POS,64,PTR);
  PTR_LOAD(PTR,0); NEED(f.store);
  INC(POS,1);
  IS(POS,f.p.capacity); O(ISZERO); IF(next);
  SET(POS,0);
  AT(next);
  INC(I,1); GO(live);
  AT(start);
  SET(MODE,1); SET(NODES,0); SET(DEPTH,0); SET(PC,CODE); CP(END,BASE_END); GO(f.next);
}

static void queue_step(Asm *a, Flow f) {
  Label enq = L(), peek = L(), room = L(), tail = L(), map = L();
  P(T_ENQ); M(REQUEST); O(LT); IF(map);
  IS(REQUEST,T_ENQ); IF(enq);
  IS(REQUEST,T_SIZE); O(ISZERO); IF(peek);
  CP(DATA,COUNT); GO(f.bind);
  AT(peek);
  IS(COUNT,0); IF(f.bind);
  address(a,CELL,HEAD,64,PTR);
  PTR_LOAD(PTR,0); NEED(f.store);
  SET(TAG,1); PTR_LOAD(PTR,32); W(DATA);
  IS(REQUEST,T_PEEK); IF(f.bind);
  P(0); PTR_SAVE(PTR,0); P(0); PTR_SAVE(PTR,32);
  DEC(COUNT,1); INC(HEAD,1);
  IS(HEAD,f.p.capacity); O(ISZERO); IF(f.bind);
  SET(HEAD,0); GO(f.bind);
  AT(enq);
  IS(COUNT,f.p.capacity); O(ISZERO); IF(room);
  SET(WATCH_STOP,D_FULL); GO(f.load);
  AT(room);
  M(HEAD); M(COUNT); O(ADD); W(POS);
  P(f.p.capacity); M(POS); O(LT); IF(tail);
  DEC(POS,f.p.capacity);
  AT(tail);
  address(a,CELL,POS,64,PTR);
  P(1); PTR_SAVE(PTR,0); M(ARG); PTR_SAVE(PTR,32);
  INC(COUNT,1); GO(f.bind);
  AT(map);
}

static void map_step(Asm *a, Flow f) {
  Label seek = L(), found = L(), done = L(), write = L(), erase = L(), shift = L();
  Label replace = L(), fresh = L(), copy = L(), put = L(), clear = L();
  SET(I,0); SET(HIT,0);
  AT(seek);
  address(a,MAP,I,64,PTR);
  M(I); M(USED); O(EQ); IF(done);
  M(ARG); M(PTR); O(MLOAD); O(LT); O(ISZERO); IF(found);
  INC(I,1); GO(seek);
  AT(found);
  M(PTR); O(MLOAD); M(ARG); O(EQ); W(HIT);
  AT(done);
  IS(REQUEST,T_GET); O(ISZERO); IF(write);
  M(HIT); O(ISZERO); IF(f.bind);
  SET(TAG,1); PTR_LOAD(PTR,32); W(DATA); GO(f.bind);
  AT(write);
  IS(REQUEST,T_ERASE); IF(erase);
  M(HIT); O(ISZERO); IF(fresh);
  M(GUARD); O(ISZERO); IF(replace);
  SET(WATCH_STOP,D_OCCUPIED); GO(f.load);
  AT(fresh);
  IS(USED,MODEL_LIMIT); IF(f.limit);
  address(a,MAP,USED,64,ADDR);
  INC(USED,1);
  AT(copy);
  M(ADDR); M(PTR); O(EQ); IF(put);
  DEC(ADDR,64);
  PTR_LOAD(ADDR,0); PTR_SAVE(ADDR,64);
  PTR_LOAD(ADDR,32); PTR_SAVE(ADDR,96); GO(copy);
  AT(put); M(ARG); PTR_SAVE(PTR,0);
  AT(replace); M(ARG2); PTR_SAVE(PTR,32); GO(f.bind);
  AT(erase);
  M(HIT); O(ISZERO); IF(f.bind);
  DEC(USED,1);
  address(a,MAP,USED,64,ADDR);
  AT(shift);
  M(ADDR); M(PTR); O(EQ); IF(clear);
  PTR_LOAD(PTR,64); PTR_SAVE(PTR,0);
  PTR_LOAD(PTR,96); PTR_SAVE(PTR,32);
  INC(PTR,64); GO(shift);
  AT(clear); P(0); PTR_SAVE(PTR,0); P(0); PTR_SAVE(PTR,32); GO(f.bind);
}

static void refuse(Asm *a) {
  W(0); P(1); P(31); O(REVERT);
}

static void exits(Asm *a, Flow f) {
  Label unit = L(), scalar = L(), absent = L();
  AT(f.done);
  CP(WATCH_TYPE,TYPE); CP(WATCH_TAG,TAG); CP(WATCH_DATA,DATA);
  M(EFFECT); IF(f.proof);
  SET(REPLY,0);
  IS(TYPE,D_UNIT); IF(unit);
  P(D_OPT_NAT); M(TYPE); O(LT); IF(scalar);
  IS(TAG,0); IF(absent);
  literal(a,REPLY+1,1,1); CP(REPLY+2,DATA);
  P(34); P(REPLY); O(RETURN);
  AT(absent); P(2); P(REPLY); O(RETURN);
  AT(scalar); CP(REPLY+1,DATA); P(33); P(REPLY); O(RETURN);
  AT(unit); P(1); P(REPLY); O(RETURN);
  AT(f.bad); P(BAD_INPUT); GO(f.refuse);
  AT(f.store); P(BAD_STORE); GO(f.refuse);
  AT(f.stale); P(STALE); GO(f.refuse);
  AT(f.limit); P(RESOURCE); GO(f.refuse);
  AT(f.proof); P(NO_T6); GO(f.refuse);
  AT(f.refuse); refuse(a);
}

static int runtime(Asm *a, Profile p, const Raw *empty) {
  asm_init(a);
  Flow f = {.p=p};
  f.bad=L(); f.store=L(); f.stale=L(); f.limit=L(); f.proof=L(); f.next=L();
  f.done=L(); f.bind=L(); f.refuse=L(); f.load=L();
  frame(a,f);
  visit(a,f);
  queue_step(a,f);
  map_step(a,f);
  push_env(a,f);
  snapshot(a,f,empty);
  exits(a,f);
  return asm_finish(a,stderr) && a->size <= ASM_RUNTIME_MAX;
}

static int creation(Asm *a, const Asm *rt, size_t *prefix) {
  asm_init(a);
  Label bad=L(), data=L();
  O(CALLVALUE); IF(bad);
  P(rt->size); asm_push_label(a,data); P(0); O(CODECOPY);
  P(rt->size); P(0); O(RETURN);
  AT(bad); P(BAD_INPUT); refuse(a);
  asm_bind(a,data);
  *prefix=a->size;
  for (size_t i=0;i<rt->size;++i) asm_put(a,rt->code[i]);
  return asm_finish(a,stderr);
}

int lower_target(Profile p, int writer, Target *out) {
  if (writer || !p.bounded || p.capacity > MODEL_LIMIT) return 0;
  Diag d;
  Raw empty;
  ModelState s = {0};
  diag_init(&d);
  if (!realize(p,&s,0,&empty,&d)) return 0;
  out->stack=0;
  if (!runtime(&out->runtime,p,&empty) ||
      !creation(&out->creation,&out->runtime,&out->init)) return 0;
  return scan_code(out->runtime.code,out->runtime.size,0,&out->stack) &&
         scan_code(out->creation.code,out->init,1,&out->stack);
}

/* S10 write-capable T1 runtime pinned to a fixed nonzero T6 verifier address.
   All SSTOREs are statically gated on STATICCALL acceptance, WATCH_STOP==0
   and EFFECT!=0. Read-only calls may omit a proof; any supplied proof is verified. */
enum {
  CALL_LEN = 1120, HAS_PROOF = 1152, PROP_REP_LEN = 1184, PROP_REP_OFF = 1216,
  PROP_END_OFF = 1248, PROOF_OFF = 1280, PROOF_LEN = 1312, COMP_REP_LEN = 1344,
  STMT_LEN = 1376, T6_IN_LEN = 1408, T6_RET = 1440, WR_POS = 1472,
  STMT_LEN_AT = 1504, STMT_START = 1536, T6_BUF = 45056
};

static void push20(Asm *a, const unsigned char addr[20]) {
  asm_put(a, 0x73); /* PUSH20 exact 20-byte literal for static scanner verification */
  for (unsigned i = 0; i < 20; i++) asm_put(a, addr[i]);
}

static void emit_v_frame(Asm *a, Flow f, Label bad_proof) {
  Label ready = L(), program = L(), no_proof = L();
  O(CALLVALUE); IF(f.bad);
  P(FRAME); O(CALLDATASIZE); O(LT); IF(f.bad);
  P(0); O(CALLDATALOAD); P(224); O(SHR); W(SEL);
  IS(SEL,SELECT); IF(program);
  for (unsigned i=1;i<=7;++i) {
    Label other = L();
    unsigned n = i == T_PUT ? 2 : i <= T_ENQ ? 1 : 0;
    unsigned type = i == T_GET ? f.p.types.value+2 :
                    i == T_DEQ || i == T_PEEK ? f.p.types.item+2 :
                    i == T_SIZE ? D_NAT : D_UNIT;
    IS(SEL,SELECT+i); O(ISZERO); IF(other);
    P(FRAME+32*n); O(CALLDATASIZE); O(LT); IF(f.bad);
    SET(CALL_LEN,FRAME+32*n);
    SET(RESULT,type);
    literal(a,CODE,1,1);
    literal(a,CODE+1,11+33*n,4);
    literal(a,CODE+5,i-1+(i == T_ENQ ? 128 : 0),1);
    unsigned pos = CODE+6;
    for (unsigned j=0;j<n;++j) {
      unsigned sort = j ? f.p.types.value : i == T_ENQ ? f.p.types.item : f.p.types.key;
      literal(a,pos,sort+1,1);
      P(FRAME+32*j); O(CALLDATALOAD); W(pos+1);
      pos += 33;
    }
    literal(a,pos,0,1);
    literal(a,pos+1,5,4);
    SET(BASE_END,pos+10);
    GO(ready);
    AT(other);
  }
  GO(f.bad);
  AT(program);
  P(PREFIX+5); O(CALLDATASIZE); O(LT); IF(f.bad);
  P(FRAME); O(CALLDATALOAD); P(248); O(SHR); W(RESULT);
  P(4); M(RESULT); O(GT); IF(f.bad);
  /* Root node payload length at calldata offset PREFIX+1 determines exact tree end. */
  P(PREFIX+1); O(CALLDATALOAD); P(224); O(SHR); W(X);
  P(WIRE_MAX-5); M(X); O(GT); IF(f.bad);
  M(X); P(5); O(ADD); W(X); /* tree_len */
  M(X); P(PREFIX); O(ADD); W(CALL_LEN);
  M(CALL_LEN); O(CALLDATASIZE); O(LT); IF(f.bad);
  M(X); P(CODE); O(ADD); W(BASE_END);
  M(X); P(PREFIX); P(CODE); asm_put(a,0x37); /* CALLDATACOPY */
  AT(ready);
  /* Detect optional proof suffix; validate proof framing only after Pass 1 Q5 admission. */
  SET(HAS_PROOF,0);
  M(CALL_LEN); O(CALLDATASIZE); O(EQ); IF(no_proof);
  SET(HAS_PROOF,1);
  AT(no_proof);
  (void)bad_proof;
  /* Keccak-256("DKP" || selector || result || canonical tree). */
  P(0x444b50); P(40); O(SHL); M(SEL); P(8); O(SHL); O(OR); M(RESULT); O(OR);
  W(CODE-32);
  P(CODE-8); M(BASE_END); O(SUB); P(CODE-8); O(SHA3); W(WATCH_ID);
  SET(PC,CODE); CP(END,BASE_END);
}

static void emit_v_snapshot(Asm *a, Flow f, const Raw *empty) {
  Label read = L(), map = L(), padding = L(), step = L(), skip = L();
  Label cells = L(), live = L(), next = L(), start = L();
  AT(f.load);
  SET(I,0);
  AT(read);
  M(I); O(SLOAD); M(I); P(32); O(MUL); P(RAW_BASE); O(ADD); O(MSTORE);
  INC(I,1);
  P(CELLS+2*f.p.capacity); M(I); O(LT); IF(read);
  for (unsigned i=0;i<2;++i) {
    unsigned char b[32] = {0};
    memcpy(b,empty->root+32*i,i ? 16 : 32);
    asm_push_word(a,b);
    M(ROOT+32*i); asm_put(a,0x18); W(ROOT+32*i);
  }
  /* On Occupied or Full stop, reload finished: route to f.done for mandatory T6 check. */
  M(WATCH_STOP); IF(f.done);
  M(ROOT+32); P(128); O(SHL); IF(f.store);
  P(4); O(CALLDATALOAD); M(ROOT); O(EQ); NEED(f.stale);
  P(36); O(CALLDATALOAD); P(128); O(SHR); P(128); O(SHL);
  M(ROOT+32); O(EQ); NEED(f.stale);
  P(MODEL_LIMIT); M(USED); O(GT); IF(f.store);
  P(f.p.capacity); M(HEAD); O(LT); NEED(f.store);
  P(f.p.capacity); M(COUNT); O(GT); IF(f.store);
  SET(I,0);
  AT(map);
  address(a,MAP,I,64,PTR);
  M(USED); M(I); O(LT); O(ISZERO); IF(padding);
  IS(I,0); IF(step);
  M(PTR); O(MLOAD); P(64); M(PTR); O(SUB); O(MLOAD); O(LT); NEED(f.store);
  GO(step);
  AT(padding);
  PTR_LOAD(PTR,0); PTR_LOAD(PTR,32); O(OR); IF(f.store);
  AT(step);
  INC(I,1);
  P(MODEL_LIMIT); M(I); O(LT); IF(map);
  SET(I,0);
  AT(cells);
  address(a,CELL,I,64,PTR);
  P(1); PTR_LOAD(PTR,0); O(GT); IF(f.store);
  PTR_LOAD(PTR,0); IF(skip);
  PTR_LOAD(PTR,32); IF(f.store);
  AT(skip);
  INC(I,1);
  P(f.p.capacity); M(I); O(LT); IF(cells);
  SET(I,0); CP(POS,HEAD);
  AT(live);
  M(COUNT); M(I); O(EQ); IF(start);
  address(a,CELL,POS,64,PTR);
  PTR_LOAD(PTR,0); NEED(f.store);
  INC(POS,1);
  IS(POS,f.p.capacity); O(ISZERO); IF(next);
  SET(POS,0);
  AT(next);
  INC(I,1); GO(live);
  AT(start);
  SET(MODE,1); SET(NODES,0); SET(DEPTH,0); SET(PC,CODE); CP(END,BASE_END); GO(f.next);
}

/* Append 4-byte BE length header to T6_BUF at WR_POS and advance WR_POS by 4. */
static void wr_len4(Asm *a, unsigned len_val) {
  P(len_val); P(224); O(SHL); M(WR_POS); O(MSTORE);
  INC(WR_POS, 4);
}
static void wr_len4_mem(Asm *a, unsigned len_slot) {
  M(len_slot); P(224); O(SHL); M(WR_POS); O(MSTORE);
  INC(WR_POS, 4);
}

/* Write verified T1 exits: Q10 gating, 13-field statement assembly, pinned
   STATICCALL to T6, and verified SSTORE commit loop. */
static void emit_v_exits(Asm *a, Flow f, Label bad_proof, const Raw *empty, const unsigned char verifier[20]) {
  Label is_stop = L(), unit = L(), scalar = L(), absent = L(), rep_ready = L();
  Label verify_t6 = L(), cmp_rep = L(), cmp_done = L(), check_same = L(), end_checked = L();
  Label ret_ok = L(), w_loop = L(), w_skip = L();
  unsigned char inst[INSTANCE_BYTES];
  instance_bytes(f.p, inst);

  AT(f.done);
  CP(WATCH_TYPE,TYPE); CP(WATCH_TAG,TAG); CP(WATCH_DATA,DATA);
  /* Format computed tagged reply at REPLY with length COMP_REP_LEN. */
  M(WATCH_STOP); IF(is_stop);
  SET(REPLY,0);
  IS(TYPE,D_UNIT); IF(unit);
  P(D_OPT_NAT); M(TYPE); O(LT); IF(scalar);
  IS(TAG,0); IF(absent);
  literal(a,REPLY+1,1,1); CP(REPLY+2,DATA); SET(COMP_REP_LEN,34); GO(rep_ready);
  AT(absent); SET(COMP_REP_LEN,2); GO(rep_ready);
  AT(scalar); CP(REPLY+1,DATA); SET(COMP_REP_LEN,33); GO(rep_ready);
  AT(unit); SET(COMP_REP_LEN,1); GO(rep_ready);
  AT(is_stop);
  M(WATCH_STOP); P(248); O(SHL); W(REPLY); SET(COMP_REP_LEN,1);

  AT(rep_ready);
  M(HAS_PROOF); IF(verify_t6);
  /* No proof supplied: Q10 requires refusal 130 on every possible writer. */
  M(EFFECT); IF(f.proof);
  M(COMP_REP_LEN); P(REPLY); O(RETURN);

  AT(verify_t6);
  /* Parse optional proof suffix:
     reply_len(1) || proposed_reply(reply_len) || proposed_end_root(48) || proof(>=600). */
  M(CALL_LEN); P(650); O(ADD); O(CALLDATASIZE); O(LT); IF(bad_proof);
  M(CALL_LEN); O(CALLDATALOAD); P(248); O(SHR); W(PROP_REP_LEN);
  M(PROP_REP_LEN); O(ISZERO); IF(bad_proof);
  P(34); M(PROP_REP_LEN); O(GT); IF(bad_proof);
  M(CALL_LEN); P(1); O(ADD); W(PROP_REP_OFF);
  M(PROP_REP_OFF); M(PROP_REP_LEN); O(ADD); W(PROP_END_OFF);
  M(PROP_END_OFF); P(48); O(ADD); W(PROOF_OFF);
  M(PROOF_OFF); P(600); O(ADD); O(CALLDATASIZE); O(LT); IF(bad_proof);
  M(PROOF_OFF); O(CALLDATASIZE); O(SUB); W(PROOF_LEN);
  /* Check proposed_reply == computed_reply byte for byte. */
  M(PROP_REP_LEN); M(COMP_REP_LEN); O(EQ); NEED(bad_proof);
  SET(I,0);
  AT(cmp_rep);
  M(COMP_REP_LEN); M(I); O(LT); NEED(cmp_done);
  M(PROP_REP_OFF); M(I); O(ADD); O(CALLDATALOAD); P(248); O(SHR);
  P(REPLY); M(I); O(ADD); O(MLOAD); P(248); O(SHR);
  O(EQ); NEED(bad_proof);
  INC(I,1); GO(cmp_rep);
  AT(cmp_done);
  /* On Occupied/Full stop or read-only call, proposed_end_root must equal start_root. */
  M(WATCH_STOP); IF(check_same);
  M(EFFECT); O(ISZERO); IF(check_same);
  GO(end_checked);
  AT(check_same);
  M(PROP_END_OFF); O(CALLDATALOAD); M(ROOT); O(EQ); NEED(bad_proof);
  M(PROP_END_OFF); P(32); O(ADD); O(CALLDATALOAD); P(128); O(SHR); P(128); O(SHL);
  M(ROOT+32); O(EQ); NEED(bad_proof);
  AT(end_checked);

  /* Assemble T6 STATICCALL input at T6_BUF:
     call_len(2) || base_call || stmt_len(2) || 13-field statement || proof */
  SET(WR_POS, T6_BUF);
  M(CALL_LEN); P(240); O(SHL); M(WR_POS); O(MSTORE);
  INC(WR_POS, 2);
  M(CALL_LEN); P(0); M(WR_POS); asm_put(a,0x37); /* CALLDATACOPY base_call */
  M(WR_POS); M(CALL_LEN); O(ADD); W(WR_POS);
  CP(STMT_LEN_AT, WR_POS);
  INC(WR_POS, 2);
  CP(STMT_START, WR_POS);
  /* Field 0: "DK" (2) */
  wr_len4(a, 2); P(0x444b); P(240); O(SHL); M(WR_POS); O(MSTORE); INC(WR_POS, 2);
  /* Field 1: route 4 (1), Field 2: interp 1 (1), Field 3: air 1 (1) */
  wr_len4(a, 1); P(4); P(248); O(SHL); M(WR_POS); O(MSTORE); INC(WR_POS, 1);
  wr_len4(a, 1); P(1); P(248); O(SHL); M(WR_POS); O(MSTORE); INC(WR_POS, 1);
  wr_len4(a, 1); P(1); P(248); O(SHL); M(WR_POS); O(MSTORE); INC(WR_POS, 1);
  /* Field 4: CHAINID (32) */
  wr_len4(a, 32); asm_put(a, 0x46); M(WR_POS); O(MSTORE); INC(WR_POS, 32);
  /* Field 5: ADDRESS (20, right-aligned in 256-bit word -> << 96) */
  wr_len4(a, 20); asm_put(a, 0x30); P(96); O(SHL); M(WR_POS); O(MSTORE); INC(WR_POS, 20);
  /* Field 6: instance (36) */
  wr_len4(a, 36);
  asm_push_word(a, inst); M(WR_POS); O(MSTORE);
  {
    unsigned char w1[32] = {0};
    memcpy(w1, inst + 32, 4);
    asm_push_word(a, w1); M(WR_POS); P(32); O(ADD); O(MSTORE);
  }
  INC(WR_POS, 36);
  /* Field 7: resource profile (12) */
  wr_len4(a, 12);
  {
    unsigned char lim[32] = {1,6,0,128,64,128,128,1,0,2,0,128};
    asm_push_word(a, lim); M(WR_POS); O(MSTORE);
  }
  INC(WR_POS, 12);
  /* Field 8: DKP program ID (32) */
  wr_len4(a, 32); M(WATCH_ID); M(WR_POS); O(MSTORE); INC(WR_POS, 32);
  /* Field 9: typed arguments = calldata[FRAME .. CALL_LEN] */
  P(FRAME); M(CALL_LEN); O(SUB); W(X);
  wr_len4_mem(a, X);
  M(X); P(FRAME); M(WR_POS); asm_put(a,0x37);
  M(WR_POS); M(X); O(ADD); W(WR_POS);
  /* Field 10: authenticated stored start_root (48) */
  wr_len4(a, 48);
  M(ROOT); M(WR_POS); O(MSTORE);
  M(ROOT+32); M(WR_POS); P(32); O(ADD); O(MSTORE);
  INC(WR_POS, 48);
  /* Field 11: computed tagged reply (COMP_REP_LEN) */
  wr_len4_mem(a, COMP_REP_LEN);
  M(REPLY); M(WR_POS); O(MSTORE);
  M(REPLY+32); M(WR_POS); P(32); O(ADD); O(MSTORE);
  M(WR_POS); M(COMP_REP_LEN); O(ADD); W(WR_POS);
  /* Field 12: proposed_end_root (48) */
  wr_len4(a, 48);
  P(48); M(PROP_END_OFF); M(WR_POS); asm_put(a,0x37);
  INC(WR_POS, 48);
  /* Patch 2-byte STMT_LEN using MSTORE8 so adjacent bytes are untouched. */
  M(STMT_START); M(WR_POS); O(SUB); W(STMT_LEN);
  M(STMT_LEN); P(8); O(SHR); M(STMT_LEN_AT); asm_put(a, 0x53); /* MSTORE8 */
  M(STMT_LEN); M(STMT_LEN_AT); P(1); O(ADD); asm_put(a, 0x53); /* MSTORE8 */
  /* Append proof bytes from calldata PROOF_OFF. */
  M(PROOF_LEN); M(PROOF_OFF); M(WR_POS); asm_put(a,0x37);
  M(WR_POS); M(PROOF_LEN); O(ADD); W(WR_POS);
  P(T6_BUF); M(WR_POS); O(SUB); W(T6_IN_LEN);

  /* --- STATICALLY VERIFIED T6 ACCEPTANCE GATE (CFG gate 0 -> 1 -> 2) --- */
  SET(T6_RET, 0);
  P(1); P(T6_RET); M(T6_IN_LEN); P(T6_BUF); push20(a, verifier); O(GAS);
  asm_put(a, 0xfa); /* STATICCALL */
  NEED(bad_proof);
  O(RETURNDATASIZE); P(1); O(EQ); NEED(bad_proof);
  M(T6_RET); P(248); O(SHR); P(1); O(EQ); NEED(bad_proof);
  /* Gate 1: T6 accepted. Gate 2: only Ok writers may execute SSTORE. */
  M(WATCH_STOP); IF(ret_ok);
  M(EFFECT); NEED(ret_ok);

  /* Verified SSTORE commit: update ROOT to proposed_end_root XOR empty_root,
     then commit only changed slots in 0 .. CELLS + 2*C - 1. */
  P(48); M(PROP_END_OFF); P(ROOT); asm_put(a,0x37);
  M(ROOT+32); P(128); O(SHR); P(128); O(SHL); W(ROOT+32);
  for (unsigned i=0;i<2;++i) {
    unsigned char b[32] = {0};
    memcpy(b,empty->root+32*i,i ? 16 : 32);
    asm_push_word(a,b);
    M(ROOT+32*i); asm_put(a,0x18); W(ROOT+32*i);
  }
  SET(I,0);
  AT(w_loop);
  M(I); P(32); O(MUL); P(RAW_BASE); O(ADD); O(MLOAD); W(X);
  M(I); O(SLOAD); M(X); O(EQ); IF(w_skip);
  M(X); M(I); O(SSTORE);
  AT(w_skip);
  INC(I,1);
  P(CELLS+2*f.p.capacity); M(I); O(LT); IF(w_loop);

  AT(ret_ok);
  M(COMP_REP_LEN); P(REPLY); O(RETURN);

  AT(f.bad); P(BAD_INPUT); GO(f.refuse);
  AT(f.store); P(BAD_STORE); GO(f.refuse);
  AT(f.stale); P(STALE); GO(f.refuse);
  AT(f.limit); P(RESOURCE); GO(f.refuse);
  AT(f.proof); P(NO_T6); GO(f.refuse);
  AT(bad_proof); P(BAD_PROOF); GO(f.refuse);
  AT(f.refuse); refuse(a);
}

static int verified_runtime(Asm *a, Profile p, const Raw *empty, const unsigned char verifier[20]) {
  asm_init(a);
  Flow f = {.p=p};
  f.bad=L(); f.store=L(); f.stale=L(); f.limit=L(); f.proof=L(); f.next=L();
  f.done=L(); f.bind=L(); f.refuse=L(); f.load=L();
  Label bad_proof = L();
  emit_v_frame(a,f,bad_proof);
  visit(a,f);
  queue_step(a,f);
  map_step(a,f);
  push_env(a,f);
  emit_v_snapshot(a,f,empty);
  emit_v_exits(a,f,bad_proof,empty,verifier);
  return asm_finish(a,stderr) && a->size <= ASM_RUNTIME_MAX;
}

int lower_t1_verified(Profile p, const unsigned char verifier[20], Target *out) {
  if (!p.bounded || !p.capacity || p.capacity > MODEL_LIMIT || !verifier) return 0;
  unsigned nonzero = 0;
  for (unsigned i = 0; i < 20; i++) nonzero |= verifier[i];
  if (!nonzero) return 0;
  Diag d;
  Raw empty;
  ModelState s = {0};
  diag_init(&d);
  if (!realize(p,&s,0,&empty,&d)) return 0;
  out->stack = 0;
  if (!verified_runtime(&out->runtime,p,&empty,verifier) ||
      !creation(&out->creation,&out->runtime,&out->init)) return 0;
  return scan_verified_t1(out->runtime.code,out->runtime.size,verifier,&out->stack) &&
         scan_code(out->creation.code,out->init,SCAN_INIT,&out->stack);
}
