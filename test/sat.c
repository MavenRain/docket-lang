/* Independent evaluator. Does not call a step, a storage hash, the
   witness generator or the client runner. See docs/AIR.md for gates. */
#include "air.h"
#include "air_field.h"
#include <string.h>

static Lane scratch[TREE_IN+128000];
static Lane input[TREE_IN], carry[STATE];

static int evaluate(const Block *, const Block *, Lane *, Lane *);

static int sponge(const Block *round, const Lane *m, unsigned n, Lane *out) {
  Lane a[26+200]={0};
  for (unsigned i=0;i<n;i+=13) {
    for (unsigned j=0;j<13;j++) a[j]^=m[i+j];
    unsigned lfsr=1;
    for (unsigned j=0;j<24;j++) {
      a[25]=0;
      for (unsigned k=0;k<7;k++) {
        a[25]^=(Lane)(lfsr&1)<<((1u<<k)-1);
        lfsr=((lfsr<<1)^((lfsr&128)?0x71:0))&255;
      }
      Lane next[25];
      if (!evaluate(round,NULL,a,next)) return 0;
      memcpy(a,next,sizeof next);
    }
  }
  memcpy(out,a,48);
  return 1;
}

/* A word gate evaluates 64 Boolean polynomials in parallel. For
   example x XOR y = x+y-2xy componentwise. Arithmetic on a packed
   counter is the low 64 bits of the full-adder recurrence. */
static int evaluate(const Block *b, const Block *round, Lane *v, Lane *out) {
  Lane hash[6]={0};
  for (Ref i=0;i<b->count;i++) {
    const Gate *g=b->gate+i;
    Lane x=v[g->a], y=v[g->b], z=0;
    switch ((GateKind)g->op) {
    case CONST64: z=g->k; break;
    case XOR64: z=x^y; break;
    case AND64: z=x&y; break;
    case NOT64: z=~x; break;
    case ROL64: z=(x<<g->k)|(x>>(64-g->k)); break;
    case REVERSE_BYTES:
      for (unsigned j=0;j<8;j++) z=(z<<8)|((x>>(8*j))&255);
      break;
    case EQ64: z=x==y; break;
    case LT64: z=x<y; break;
    case PLUS64: z=x+y; break;
    case MINUS64: z=x-y; break;
    case MUX64:
      if (x>1) return 0;
      z=x?y:v[g->c];
      break;
    case REQUIRE_EQ:
      if (x!=y) return 0;
      break;
    case FIELD_SUM:
    case FIELD_PRODUCT: {
      Fp l={{x}}, r={{y}};
      Fp f=g->op==FIELD_SUM?fp_add(l,r):fp_mul(l,r);
      if (f.w[1] || f.w[2] || f.w[3]) return 0;
      z=f.w[0];
      break;
    }
    case SPONGE:
      if (!round || x>1) return 0;
      if (!x) memset(hash,0,sizeof hash);
      else if (!sponge(round,v+g->b,(unsigned)g->k,hash)) return 0;
      break;
    case DIGEST_WORD: z=hash[g->k]; break;
    default: return 0;
    }
    v[b->inputs+i]=z;
  }
  for (Ref i=0;i<b->outputs;i++) out[i]=v[b->out[i]];
  return 1;
}

static int apply(const Air *a, const Block *b, Lane *out) {
  memcpy(scratch,input,b->inputs*sizeof(Lane));
  return evaluate(b,&a->round,scratch,out);
}

static int root(const Air *a, const AirTrace *t, unsigned side, const AirByte *instance, AirByte *h) {
  memcpy(input,side?t->end:t->start,IMAGE*sizeof(Lane));
  memcpy(input+TREE_DIGEST,t->tree[side],sizeof t->tree[side]);
  memset(input+INSTANCE,0,5*sizeof(Lane));
  for (unsigned i=0;i<36;i++) {
    unsigned offset=i<4?i:i+4;
    input[INSTANCE+offset/8]|=(Lane)instance[i]<<(8*(offset%8));
  }
  Digest digest;
  if (!apply(a,&a->tree,digest)) return 0;
  for (unsigned i=0;i<48;i++) h[i]=(AirByte)(digest[i/8]>>(8*(i%8)));
  return 1;
}

/* Only the public call is decoded. The witness contains no code,
   bounds, host decisions, trusted hash or proof waiver. */
int sat_check(const Air *a, AirCall call, const Statement *s, const AirTrace *t) {
  AirCode pub;
  if (!s || s->size>A_PUBLIC || !t || !air_decode(call,&pub)) return 0;
  const AirByte *instance=call.command+56;
  AirByte h[48];
  Lane capacity=pub.profile.capacity;
  memcpy(input,t->start,sizeof t->start);
  input[IMAGE]=capacity;
  if (!apply(a,&a->initial,carry)) return 0;
  for (unsigned i=0;i<NODE_MAX;i++) {
    Lane active;
    input[IP]=carry[IP];
    input[STEP_NO]=i;
    memcpy(input+ROW,t->row[i],sizeof t->row[i]);
    if (!apply(a,&a->dispatch,&active)) return 0;
    if (active) {
      memcpy(input,carry,sizeof carry);
      input[CAP]=capacity;
      memcpy(input+ROM,pub.rom[i],sizeof pub.rom[i]);
      if (!apply(a,&a->step,carry)) return 0;
    }
  }
  memcpy(input,carry,sizeof carry);
  memcpy(input+STATE,t->start,sizeof t->start);
  memcpy(input+STATE+IMAGE,t->end,sizeof t->end);
  Lane reply[6];
  if (!apply(a,&a->final,reply)) return 0;
  if (!root(a,t,0,instance,h) || memcmp(h,call.command+RECORD+4,48)) return 0;
  if (!root(a,t,1,instance,h)) return 0;
  Statement expected;
  return air_frame(call,&pub,reply,reply+1,h,&expected) &&
         s->size==expected.size && !memcmp(s->bytes,expected.bytes,s->size);
}
