/* Offline T4. Straight-line S8 constraints, one trace point per
   column. See docs/STARK.md for the polynomial identities and limits. */
#include "stark.h"
#include "keccak.h"
#include <string.h>

typedef AirByte B;
typedef struct { B b[48]; } Hash;
#include "air_mont.inc"
Fp t4_product(Fp a, Fp b) {
  field_init();
  return mul(a,b);
}

enum { SEAL, COMPOSE, OPEN, VERIFY };
enum {
  CONTEXT=1, SEED, MASK, LEAF, NODE, COMBINE, BATCH, FOLD, QUERY, SALT
};
enum { BUFFER=4096, N=T4_DOMAIN };
typedef struct {
  unsigned pass, error, q, at, ranks, cells, fresh, empty_end;
  Lane serial;
  Hash ctx, key;
  K384 leaf[N];
  Fp domain[N], point[N], alpha, beta;
  Fp c1,c2,b0,b1;
  B io[BUFFER];
  AirCode pub;
  Lane reply[6];
  B start[48], end[48], instance[36];
} Proof;
/* One bounded, nonreentrant workspace for both hosts. */
static Proof p;
#ifdef DOCKET_LIGERO
size_t t4_workspace(void) { return sizeof p; }
#endif
static void reject(void) { if (!p.error) p.error=T4_INVALID; }
static void put32(B *b, unsigned x) {
  for (unsigned i=0;i<4;i++) b[3-i]=(B)(x>>(8*i));
}
static K384 hash_start(unsigned tag, unsigned i) {
  B head[]={'D','K','T','4',1,(B)tag,0,0,0,0};
  put32(head+6,i);
  K384 s={{0},0};
  k384_update(&s,head,sizeof head);
  return s;
}
static Hash finish_hash(K384 *s) {
  Hash h;
  k384_finish(s,h.b);
  return h;
}
static Hash digest(unsigned tag, unsigned i, const Hash *a, const B *b, unsigned n) {
  K384 s=hash_start(tag,i);
  k384_update(&s,a->b,48);
  if (n) k384_update(&s,b,n);
  return finish_hash(&s);
}
static Fp sample(unsigned tag, Hash h, Lane id) {
  B b[8];
  put32(b,(unsigned)(id>>32));
  put32(b+4,(unsigned)id);
  for (unsigned i=0;i<256;i++) {
    Hash u=digest(tag,i,&h,b,8);
    u.b[0]&=15;
    Fp x;
    if (fp_decode(&x,u.b)) return x;
  }
  reject();
  return zero;
}
static Fp random_field(void) {
  return sample(MASK,p.key,p.serial++);
}
static void flush(void) {
  if (p.at && !p.error && !t4_write(p.io,p.at)) p.error=T4_STREAM;
  p.at=0;
}
static Fp read_word(B b[32]) {
  Fp y;
  if (!p.error && t4_read(b,32) && fp_decode(&y,b)) return y;
  reject();
  return zero;
}
static void send_word(const B *b) {
  memcpy(p.io+p.at,b,32);
  p.at+=32;
  if (p.at==BUFFER) flush();
}

/* Each private column is v+X m. At verification m holds the one
   opened evaluation instead. Tag constants separately. Never skip
   a constraint because a sampled point happens to equal zero. */
typedef struct { Lane v; Fp m; unsigned fixed; } V;
static V k(Lane v) {
  V a={v,{{v,0,0,0}},1};
  if (p.pass!=VERIFY) a.m=zero;
  return a;
}
static Fp column(Fp value) {
  B b[32]={0};
  Fp m=zero;
  if (p.error) return zero;
  if (p.pass==VERIFY) {
    m=read_word(b);
    k384_update(&p.leaf[p.q],b,32);
    p.b0=add(mont(p.b0,p.beta),m);
  } else {
    m=random_field();
    if (p.pass==COMPOSE) {
      p.b0=add(mont(p.b0,p.beta),value);
      p.b1=add(mont(p.b1,p.beta),m);
    } else if (p.pass==SEAL) {
      for (unsigned j=0;j<N/2;j++) {
        Fp d=j?mont(m,p.point[j]):m;
        fp_encode(b,add(value,d));
        k384_update(&p.leaf[j],b,32);
        fp_encode(b,sub(value,d));
        k384_update(&p.leaf[j+N/2],b,32);
      }
    } else {
      fp_encode(b,add(value,mont(m,p.point[p.q])));
      send_word(b);
    }
  }
  return m;
}
static V private_word(Lane v) {
  V a={v,{{0}},0};
  a.m=column(small(v));
  return a;
}
static V plus(V a, V b) {
  V c={a.v+b.v,{{0}},a.fixed & b.fixed};
  c.m=add(a.m,b.m);
  return c;
}
static V minus(V a, V b) {
  V c={a.v-b.v,{{0}},a.fixed & b.fixed};
  c.m=sub(a.m,b.m);
  return c;
}
static void accumulate(Fp c1, Fp c2) {
  p.c1=add(mont(p.c1,p.alpha),c1);
  if (p.pass==COMPOSE) p.c2=add(mont(p.c2,p.alpha),c2);
}
static void equal(V a, V b) {
  if (p.pass==VERIFY || p.pass==COMPOSE) accumulate(sub(a.m,b.m),zero);
  if (p.pass!=VERIFY && a.v!=b.v) reject();
}
static Fp times_small(Fp m, Lane v) {
  if (!v) return zero;
  return v==1?m:mul(m,small(v));
}
/* a is a bit. y+a(x-y)=w. Keep x-y as a field difference. */
static void require_mux(V a, V x, V y, V w) {
  if (p.pass==VERIFY || p.pass==COMPOSE) {
    Fp d=sub(x.m,y.m), z=mul(a.m,d), e=sub(y.m,w.m);
    if (p.pass==VERIFY) accumulate(add(z,e),zero);
    else {
      e=add(e,sub(times_small(a.m,x.v),times_small(a.m,y.v)));
      accumulate(a.v?add(e,d):e,z);
    }
  }
}
static V bit(Lane v) {
  V a=private_word(v);
  if (p.pass!=VERIFY && v>1) reject();
  require_mux(a,a,k(0),a);
  return a;
}
static V choose(V a, V x, V y) {
  if (a.fixed) return a.v?x:y;
  if (x.fixed && y.fixed && x.v==y.v) return x;
  V w=private_word(a.v?x.v:y.v);
  require_mux(a,x,y,w);
  return w;
}
#include "air_bits.inc"

#include "stark_tree.inc"
#include "stark_air.inc"
#include "stark_fri.inc"
