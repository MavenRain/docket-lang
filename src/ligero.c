/* Docket S11. Packed secret sharing over the S8 prime. See LIGERO.md.
   The public interpreter equations are shared. No T4 proof code is used. */
#include "ligero.h"
#include "air_field.h"
#include "keccak.h"
#include <stdlib.h>
#include <string.h>

typedef AirByte B;
typedef struct { B b[48]; } Hash;
#include "air_mont.inc"

enum {
  K=T7_K, N=T7_N, D=K+1, WIDTH=2*D+1, FIRST=D+1, GRID=FIRST+N,
  MAX_GATES=7000000, MAX_SUMS=20000000, MAX_EQUAL=1000000,
  L_COUNT, L_COMMIT, L_WEIGHTS, L_ANSWER, L_OPEN, L_VERIFY
};
enum { CONTEXT=1, KEY, RANDOM, SALT, COLUMN, BAND, MATRIX, COINS,
       WIRING, PRODUCT, CODE, BLIND, QUERY, RECEIPT };
enum { A, X, Y, W, ROLES };
enum { LOW, HIGH, QUAD0, QUAD1, PAD, MASK_ROWS };
/* Each nonconstant sum has at most one literal operand. Bit 31 of
   the second index selects subtraction. Index zero names a literal. */
typedef struct { unsigned a,b; Lane literal; } Sum;
typedef struct { Lane v; unsigned id, fixed; } V;
typedef struct { Fp code[D+1], linear[WIDTH], quad[WIDTH]; } Checks;
typedef struct {
  unsigned error, pass, ranks, cells, fresh, empty_end, q, d;
  AirCode pub;
  B start[48],end[48],instance[36];
  Lane reply[6];
  T7Stats size;
  unsigned gates,sums,equalities,groups,bands,rows,points[2];
  Fp *weight;
  Sum *sum;
  Fp alpha,beta,rho,delta,wire_power,eq_power,constant;
  Fp z[GRID],quad_factor[GRID];
  Hash ctx,key,root,salt[2];
  K384 column[N];
  Lane serial;
  size_t directory,opening,length;
  B *out;
  const B *in;
  Fp block[ROLES][GRID];
  Checks check,observed;
} Ligero;
static Ligero p;
static void reject(void) { if (!p.error) p.error=T7_INVALID; }
static void range_error(void) { if (!p.error) p.error=T7_RANGE; }
static void put32(B *b,unsigned x) {
  for (unsigned i=0;i<4;i++) b[3-i]=(B)(x>>(8*i));
}
static K384 begin(unsigned tag,unsigned index) {
  B h[]={'D','K','T','7',1,(B)tag,0,0,0,0};
  put32(h+6,index);
  K384 s={{0},0};
  k384_update(&s,h,sizeof h);
  return s;
}
static Hash finish(K384 *s) {
  Hash h;
  k384_finish(s,h.b);
  return h;
}
static Hash digest(unsigned tag,unsigned index,Hash h,const B *data,size_t n) {
  K384 s=begin(tag,index);
  k384_update(&s,h.b,48);
  if (n) k384_update(&s,data,n);
  return finish(&s);
}
static Fp sample(unsigned tag,Hash h,Lane id) {
  B b[8];
  put32(b,(unsigned)(id>>32));
  put32(b+4,(unsigned)id);
  for (unsigned i=0;i<256;i++) {
    Hash u=digest(tag,i,h,b,8);
    u.b[0]&=15;
    Fp x;
    if (fp_decode(&x,u.b)) return x;
  }
  reject();
  return zero;
}
static Fp random_field(void) { return sample(RANDOM,p.key,p.serial++); }
static Fp power(Fp a,unsigned n) {
  Fp x=one;
  while (n) {
    if (n&1) x=mul(x,a);
    a=mul(a,a);
    n>>=1;
  }
  return x;
}

/* Extend f(0)..f(d) by forward differences. This works in Fp because
   all nodes are distinct. The last difference stays constant. */
static void extend(Fp *f,unsigned d,unsigned count) {
  Fp diff[WIDTH];
  for (unsigned i=0;i<=d;i++) diff[i]=f[i];
  for (unsigned j=1;j<=d;j++)
    for (unsigned i=d;i>=j;i--) diff[i]=sub(diff[i],diff[i-1]);
  /* diff[j] is now the j-th difference at zero. */
  for (unsigned i=1;i<count;i++) {
    for (unsigned j=0;j<d;j++) diff[j]=add(diff[j],diff[j+1]);
    if (i>d) f[i]=diff[0];
  }
}
static void group(unsigned);

#include "ligero_wire.inc"
#include "ligero_rs.inc"

/* DK and the one-byte route are framed separately. Only that byte
   changes in the S8 public encoding. The T7 proof has its own decoder. */
int t7_frame(AirCall call,const AirCode *code,const Lane *reason,
             const Lane *answer,const B *end,Statement *s) {
  if (!code || !reason || !answer || !end || !s ||
      !air_frame(call,code,reason,answer,end,s)) return 0;
  s->bytes[10]=7;
  return 1;
}
static int decode(AirCall call,const Statement *s) {
  if (!s || s->size>A_PUBLIC || !call.command || call.size<RECORD+FRAME ||
      call.size>COMMAND_MAX || !air_decode(call,&p.pub)) return 0;
  size_t off=0;
  for (unsigned i=0;i<A_FIELDS;i++) {
    if (s->size-off<4) return 0;
    const B *b=s->bytes+off;
    if (b[0] || b[1]) return 0;
    unsigned n=256*b[2]+b[3];
    off+=4;
    if (n>s->size-off) return 0;
    b+=4;
    off+=n;
    if (i==1 && (n!=1 || b[0]!=7)) return 0;
    if (i==11) {
      if (!n || b[0]>2) return 0;
      p.reply[0]=b[0];
      unsigned at=1;
      if (!b[0]) {
        if (p.pub.type>=D_OPT_NAT) {
          if (n<2 || b[1]>1) return 0;
          p.reply[1]=b[at++];
        }
        if (p.pub.type==D_WORD || p.pub.type==D_NAT || p.reply[1]) {
          if (n-at!=32) return 0;
          U256 word=word_load(b+at);
          memcpy(p.reply+2,word.limb,32);
          at+=32;
        }
      }
      if (n!=at) return 0;
    } else if (i==12) {
      if (n!=48) return 0;
      memcpy(p.end,b,48);
    }
  }
  memcpy(p.start,call.command+RECORD+4,48);
  memcpy(p.instance,call.command+56,36);
  Statement expected;
  if (off!=s->size || (p.reply[0] && memcmp(p.start,p.end,48)) ||
      !t7_frame(call,&p.pub,p.reply,p.reply+1,p.end,&expected) ||
      expected.size!=s->size || memcmp(expected.bytes,s->bytes,s->size)) return 0;
  Raw empty={0};
  B root[48];
  storage_root(p.pub.profile,&empty,root);
  p.fresh=!memcmp(root,p.start,48);
  p.empty_end=!memcmp(root,p.end,48);
  return 1;
}
static int snapshot(const Raw *r) {
  unsigned cap=(unsigned)p.pub.profile.capacity;
  if (r->used>p.ranks || r->count>128 ||
      (cap?(r->head>=cap || r->count>cap):r->head>256-r->count) ||
      (p.fresh && (r->used || r->head || r->count)) ||
      memcmp(p.start,r->root,48)) return 0;
  for (unsigned i=(unsigned)r->used;i<128;i++)
    for (unsigned j=0;j<4;j++)
      if (r->entry[i].key.limb[j] || r->entry[i].value.limb[j]) return 0;
  for (unsigned i=0;i<256;i++) {
    if (r->cell[i].present) {
      if (p.fresh || i>=p.cells || (cap && i>=cap) || r->cell[i].present!=1) return 0;
    } else for (unsigned j=0;j<4;j++) if (r->cell[i].data.limb[j]) return 0;
  }
  B root[48];
  storage_root(p.pub.profile,r,root);
  return !memcmp(root,p.start,48);
}
static void run(AirCall call,const Statement *s,T7Shape shape,const Raw *r,
                const B *seed,const B *data,size_t bytes) {
  if (shape.ranks>128 || shape.cells>256 || !shape.queries || shape.queries>2) {
    range_error();
    return;
  }
  p.ranks=shape.ranks;
  p.cells=shape.cells;
  p.q=shape.queries;
  p.d=K+p.q-1;
  B header[32]={'D','K',7,1,1,1,K,N,(B)p.q,(B)p.d,(B)p.ranks,
                (B)(p.cells>>8),(B)p.cells};
  if (!r && (!data || bytes<T7_PREFIX || memcmp(header,data,16))) {
    reject();
    return;
  }
  if (!decode(call,s) || (r && !snapshot(r))) { reject(); return; }
  field_init();
  circuit(L_COUNT,NULL);
  if (p.error) return;
  put32(header+16,p.size.gates);
  put32(header+20,p.size.sums);
  put32(header+24,p.size.rows);
  put32(header+28,p.size.equalities);
  p.bands=(p.size.rows+T7_BAND-1)/T7_BAND;
  p.directory=T7_PREFIX+32*(4*p.d+K+3);
  p.opening=p.directory+p.bands*N*48;
  p.length=view(p.q);
  if (r) {
    p.out=malloc(p.length);
    if (!p.out) { p.error=T7_MEMORY; return; }
    memcpy(p.out,header,32);
    p.in=p.out;
  } else {
    if (bytes!=p.length || memcmp(header,data,32)) { reject(); return; }
    p.in=data;
  }
  K384 h=begin(CONTEXT,(unsigned)s->size);
  k384_update(&h,header,sizeof header);
  k384_update(&h,s->bytes,s->size);
  p.ctx=finish(&h);
  protocol(r,seed);
}
static unsigned close_proof(T7Stats *stats) {
  unsigned status=p.error;
  if (stats) *stats=p.size;
  free(p.sum);
  free(p.weight);
  if (status) free(p.out);
  memset(&p,0,sizeof p);
  return status;
}
unsigned t7_prove(unsigned mode,AirCall call,const Statement *s,const Raw *r,
                  T7Shape shape,const B *seed,size_t n,T7Proof *proof,T7Stats *stats) {
  if (!proof) return T7_INVALID;
  proof->data=NULL;
  proof->size=0;
  if (mode==T7_PRODUCTION || !seed || n!=T7_SEED) return T7_ENTROPY;
  if (!r || mode!=T7_FIXTURE) return T7_INVALID;
  run(call,s,shape,r,seed,NULL,0);
  if (!p.error) {
    proof->data=p.out;
    proof->size=p.length;
  }
  return close_proof(stats);
}
unsigned t7_verify(AirCall call,const Statement *s,T7Shape shape,
                   const B *data,size_t bytes,T7Log *log,T7Stats *stats) {
  if (!log || !log->ids || log->count>=log->capacity) return T7_INVALID;
  run(call,s,shape,NULL,NULL,data,bytes);
  if (!p.error) {
    Hash id=digest(RECEIPT,0,p.ctx,p.root.b,48);
    for (size_t i=0;i<log->count;i++)
      if (!memcmp(id.b,log->ids[i],48)) { reject(); break; }
    if (!p.error) memcpy(log->ids[log->count++],id.b,48);
  }
  return close_proof(stats);
}
