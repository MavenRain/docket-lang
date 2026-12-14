/* Emit once for the version 1 profile. No access to a program or trace.
   PDF pages 1 to 8. Each block is straight-line polynomial shorthand. */
#include "air.h"
#include <stdlib.h>
#include <string.h>

Ref air_gate(Block *b, unsigned op, Ref x, Ref y, Ref z, Lane k) {
  if (b->count>=b->limit) {
    b->failed=1;
    return 0;
  }
  b->gate[b->count]=(Gate){op,x,y,z,k};
  return b->inputs+b->count++;
}
Ref air_const(Block *b, Lane k) { return air_gate(b,CONST64,0,0,0,k); }
Ref air_mux(Block *b, Ref c, Ref x, Ref y) { return air_gate(b,MUX64,c,x,y,0); }
void air_require(Block *b, Ref x, Ref y) { air_gate(b,REQUIRE_EQ,x,y,0,0); }
#define K(k) air_const(b,k)
#define IF(c,x,y) air_mux(b,c,x,y)
#define REQUIRE(x,y) air_require(b,x,y)
#define BINARY(op,x,y) air_gate(b,op,x,y,0,0)
#define EQ(x,y) BINARY(EQ64,x,y)
#define LT(x,y) BINARY(LT64,x,y)
#define AND(x,y) BINARY(AND64,x,y)
#define ADD(x,y) BINARY(PLUS64,x,y)
#define SUB(x,y) BINARY(MINUS64,x,y)
#define XOR(x,y) BINARY(XOR64,x,y)
#define NOT(x) XOR(x,one)
#define OR(x,y) IF(x,one,y)
#define R(i) (ROW+(i))
#define SEL(i) R(SELECTOR+(i))

/* Limb zero is least significant. Replace the decision at each higher
   difference. EQ and LT are bit products and a comparison from bits. */
static Ref before(Block *b, Ref x, Ref y) {
  Ref less=LT(x,y);
  for (unsigned j=1;j<4;j++) less=IF(EQ(x+j,y+j),less,LT(x+j,y+j));
  return less;
}

static void initial(Block *b) {
  Ref one=K(1), zero=K(0), cap=IMAGE, bounded=LT(zero,cap);
  REQUIRE(LT(S_USED,K(129)),one);
  REQUIRE(LT(S_COUNT,K(129)),one);
  REQUIRE(IF(bounded,LT(S_HEAD,cap),LT(S_HEAD,K(257))),one);
  REQUIRE(IF(bounded,LT(cap,S_COUNT),LT(K(256),ADD(S_HEAD,S_COUNT))),zero);
  for (unsigned i=0;i<128;i++) {
    Ref rank=RANK+8*i, used=LT(K(i),S_USED);
    if (i) REQUIRE(IF(used,before(b,rank-8,rank),one),one);
    for (unsigned j=0;j<8;j++) REQUIRE(IF(used,zero,rank+j),zero);
  }
  for (unsigned i=0;i<256;i++) {
    Ref cell=CELL+5*i, index=K(i), below=LT(index,S_HEAD);
    Ref allowed=IF(bounded,LT(index,cap),one);
    Ref offset=SUB(IF(AND(below,bounded),ADD(index,cap),index),S_HEAD);
    Ref live=AND(allowed,AND(IF(bounded,one,NOT(below)),LT(offset,S_COUNT)));
    REQUIRE(LT(cell,K(2)),one);
    REQUIRE(IF(live,cell,one),one);
    REQUIRE(IF(allowed,zero,cell),zero);
    for (unsigned j=1;j<=4;j++) REQUIRE(IF(cell,zero,cell+j),zero);
  }
  for (unsigned j=0;j<STATE;j++) b->out[j]=j<IMAGE?j:zero;
}

/* A read is the unique hit in the sorted prefix. The first rank
   at or above k starts a suffix. A shift uses the old adjacent ranks. */
static Ref map_step(Block *b, Ref *read) {
  Ref zero=K(0), one=K(1), hit=zero, lt[128], same[128];
  for (unsigned i=0;i<128;i++) {
    Ref rank=RANK+8*i, valid=LT(K(i),S_USED);
    lt[i]=AND(valid,before(b,rank,R(ARG_A)));
    same[i]=AND(valid,AND(NOT(lt[i]),NOT(before(b,R(ARG_A),rank))));
    hit=OR(hit,same[i]);
    for (unsigned j=0;j<4;j++) read[j]=IF(same[i],rank+4+j,read[j]);
  }
  Ref ins=AND(SEL(T_PUT),NOT(hit)), del=AND(SEL(T_ERASE),hit);
  REQUIRE(AND(ins,EQ(S_USED,K(128))),zero);
  b->out[S_USED]=SUB(ADD(S_USED,ins),del);
  Ref busy=AND(SEL(T_PUT),AND(ROM+GUARD,hit));
  Ref put=AND(SEL(T_PUT),NOT(busy));
  for (unsigned i=0;i<128;i++) {
    Ref rank=RANK+8*i, suffix=NOT(lt[i]);
    Ref edit=AND(put,AND(suffix,i?lt[i-1]:one));
    Ref right=AND(ins,suffix), left=AND(del,suffix);
    for (unsigned j=0;j<8;j++) {
      Ref here=rank+j;
      Ref shifted=IF(right,i?here-8:zero,IF(left,i<127?here+8:zero,here));
      b->out[here]=IF(edit,j<4?R(ARG_A)+j:R(ARG_B)+j-4,shifted);
    }
  }
  return hit;
}

static Ref cycle(Block *b, Ref x) {
  Ref wrap=AND(LT(K(0),CAP),LT(CAP,ADD(x,K(1))));
  return IF(wrap,SUB(x,CAP),x);
}

static void step_block(Block *b) {
  Ref zero=K(0), one=K(1), active=EQ(IP,STEP_NO);
  /* The zero row has a unique extension with unchanged carry. The
     evaluator can elide the active subcircuit when this guard is zero. */
  REQUIRE(R(ACTIVE),active);
  REQUIRE(R(PC),STEP_NO);
  Ref total=zero;
  for (unsigned i=0;i<=A_CASE;i++) {
    REQUIRE(SEL(i),EQ(ROM+OP,K(i)));
    total=BINARY(FIELD_SUM,total,SEL(i));
  }
  REQUIRE(total,one);
  Ref data[2][5];
  for (unsigned a=0;a<2;a++) {
    Ref local=ROM+LOCAL_A+a;
    REQUIRE(LT(DEPTH,local),zero);
    data[a][0]=zero;
    for (unsigned j=1;j<=4;j++) data[a][j]=ROM+LIT_A+4*a+j-1;
    for (unsigned i=0;i<64;i++) {
      Ref take=EQ(local,K(i+1));
      for (unsigned j=0;j<5;j++) data[a][j]=IF(take,ENV+5*i+j,data[a][j]);
    }
    for (unsigned j=1;j<=4;j++) REQUIRE(R(ARG_A)+a*4+j-1,data[a][j]);
  }
  REQUIRE(R(A_TAG),data[0][0]);
  Ref rank[4]={zero,zero,zero,zero}, cell[4]={zero,zero,zero,zero};
  Ref hit=map_step(b,rank);
  Ref occupied=AND(SEL(T_PUT),AND(ROM+GUARD,hit));
  Ref full=AND(SEL(T_ENQ),AND(LT(zero,CAP),EQ(S_COUNT,CAP)));
  Ref push=AND(SEL(T_ENQ),NOT(full)), nonempty=LT(zero,S_COUNT);
  Ref pop=AND(SEL(T_DEQ),nonempty), tail=cycle(b,ADD(S_HEAD,S_COUNT));
  REQUIRE(AND(push,OR(EQ(S_COUNT,K(128)),LT(K(255),tail))),zero);
  Ref read_head=AND(OR(SEL(T_DEQ),SEL(T_PEEK)),nonempty);
  Ref index=IF(push,tail,S_HEAD), found=zero;
  for (unsigned i=0;i<256;i++) {
    Ref p=CELL+5*i, selected=EQ(K(i),index);
    Ref clear=AND(selected,pop), write=AND(selected,push);
    found=IF(selected,p,found);
    b->out[p]=IF(write,one,IF(clear,zero,p));
    for (unsigned j=0;j<4;j++) {
      cell[j]=IF(selected,p+1+j,cell[j]);
      b->out[p+1+j]=IF(write,R(ARG_A)+j,IF(clear,zero,p+1+j));
    }
  }
  REQUIRE(IF(read_head,found,one),one);
  b->out[S_COUNT]=SUB(ADD(S_COUNT,push),pop);
  b->out[S_HEAD]=IF(pop,cycle(b,ADD(S_HEAD,one)),S_HEAD);
  for (unsigned i=0;i<3;i++) REQUIRE(R(USED)+i,b->out[i]);
  Ref map=AND(LT(zero,ROM+OP),LT(ROM+OP,K(4)));
  Ref read_cell=OR(push,read_head);
  REQUIRE(R(READ_TAG),IF(map,hit,AND(read_cell,found)));
  Ref put=AND(SEL(T_PUT),NOT(occupied));
  REQUIRE(R(WRITE_TAG),OR(push,put));
  Ref reason=BINARY(FIELD_SUM,occupied,BINARY(FIELD_PRODUCT,K(2),full));
  REQUIRE(R(STOP),reason);
  Ref pure=SEL(0), branch=SEL(A_CASE), some=AND(branch,R(A_TAG));
  Ref done=OR(pure,OR(occupied,full));
  Ref next=IF(done,K(A_HALT),IF(some,ROM+RIGHT,ADD(STEP_NO,one)));
  REQUIRE(R(NEXT),next);
  REQUIRE(IF(done,one,LT(next,K(A_HALT))),one);
  Ref binds=AND(NOT(done),OR(NOT(branch),some));
  REQUIRE(AND(binds,EQ(DEPTH,K(64))),zero);
  REQUIRE(R(RESULT_TAG),IF(pure,R(A_TAG),OR(AND(SEL(T_GET),hit),read_head)));
  for (unsigned j=0;j<4;j++) {
    Ref read=IF(map,rank[j],IF(read_cell,cell[j],zero));
    REQUIRE(R(READ_DATA)+j,read);
    REQUIRE(R(WRITE_DATA)+j,IF(put,R(ARG_B)+j,IF(push,R(ARG_A)+j,zero)));
    Ref value=IF(OR(pure,some),R(ARG_A)+j,
                 IF(OR(SEL(T_GET),read_head),read,IF(SEL(T_SIZE),j?zero:S_COUNT,zero)));
    REQUIRE(R(RESULT_DATA)+j,value);
  }
  for (unsigned i=0;i<64;i++) {
    Ref write=AND(binds,EQ(DEPTH,K(i)));
    for (unsigned j=0;j<5;j++) {
      Ref slot=ENV+5*i+j;
      b->out[slot]=IF(write,R(RESULT_TAG)+j,slot);
    }
  }
  b->out[IP]=next;
  b->out[DEPTH]=ADD(DEPTH,binds);
  b->out[REASON]=reason;
  for (unsigned i=0;i<5;i++) b->out[ANSWER+i]=IF(pure,R(RESULT_TAG)+i,zero);
}

static int block(Block *b, Ref inputs, Ref outputs, Ref limit) {
  b->inputs=inputs;
  b->outputs=outputs;
  b->limit=limit;
  b->gate=calloc(limit,sizeof *b->gate);
  b->out=calloc(outputs,sizeof *b->out);
  return b->gate && b->out;
}
static void release(Block *b) { free(b->gate); free(b->out); }
void air_release(Air *a) {
  release(&a->initial);
  release(&a->dispatch);
  release(&a->step);
  release(&a->final);
  release(&a->tree);
  release(&a->round);
  memset(a,0,sizeof *a);
}

int air_emit(Air *a) {
  memset(a,0,sizeof *a);
  if (!block(&a->initial,IMAGE+1,STATE,16000) ||
      !block(&a->dispatch,STEP_IN,1,160) ||
      !block(&a->step,STEP_IN,STATE,32000) ||
      !block(&a->final,FINAL_IN,6,6000) ||
      !block(&a->tree,TREE_IN,6,128000) ||
      !block(&a->round,26,25,200)) goto fail;
  initial(&a->initial);
  step_block(&a->step);
  Block *b=&a->dispatch;
  Ref active=EQ(IP,STEP_NO), zero=K(0);
  REQUIRE(R(ACTIVE),active);
  for (unsigned i=0;i<ROW_SIZE;i++) REQUIRE(IF(active,zero,R(i)),zero);
  b->out[0]=active;
  b=&a->final;
  REQUIRE(IP,K(A_HALT));
  Ref ok=EQ(REASON,K(0));
  for (unsigned i=0;i<IMAGE;i++) REQUIRE(STATE+IMAGE+i,IF(ok,i,STATE+i));
  for (unsigned i=0;i<6;i++) b->out[i]=REASON+i;
  if (!air_round_block(&a->round) || !air_tree_block(&a->tree) ||
      b->failed || a->initial.failed || a->dispatch.failed || a->step.failed) goto fail;
  return 1;
fail:
  air_release(a);
  return 0;
}
