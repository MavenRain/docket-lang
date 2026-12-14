/* Compile A*(X-Y)+Y=W for each mux. The four rows of a group
   hold eight such equations. W also names a wire for later use.
   Fold the fan-out of every affine expression back to its sources. */
static V k(Lane v) {
  V a={v,0,1};
  return a;
}
static void charge(unsigned id,Lane literal,Fp value) {
  if (id) p.weight[id]=add(p.weight[id],value);
  else if (literal) p.constant=add(p.constant,literal==1?value:mul(value,small(literal)));
}
static V affine(V x,V y,unsigned minus_y) {
  Lane n=minus_y?x.v-y.v:x.v+y.v;
  if (x.fixed && y.fixed) return k(n);
  if (p.error) return k(0);
  if (p.sums>=MAX_SUMS || (p.pass!=L_COUNT && p.sums>=p.size.sums)) {
    range_error();
    return k(0);
  }
  if (p.pass==L_WEIGHTS) {
    Sum *s=p.sum+p.sums;
    s->a=x.id;
    s->b=y.id|(minus_y<<31);
    s->literal=x.fixed?x.v:y.v;
  }
  V z={n,p.size.gates+1+p.sums++,0};
  return z;
}
static V plus(V a,V b) { return affine(a,b,0); }
static V minus(V a,V b) { return affine(a,b,1); }

static void equal(V a,V b) {
  if (p.error) return;
  if (p.equalities>=MAX_EQUAL) { range_error(); return; }
  p.equalities++;
  if (p.pass==L_WEIGHTS) {
    charge(a.id,a.v,p.eq_power);
    charge(b.id,b.v,sub(zero,p.eq_power));
    p.eq_power=mont(p.eq_power,p.alpha);
  } else if (p.out && a.v!=b.v) reject();
}
static void bind_input(V a) {
  charge(a.id,a.v,sub(zero,p.wire_power));
  p.wire_power=mont(p.wire_power,p.alpha);
}
enum { MUX_GATE, BIT_GATE, INPUT_GATE };
static V gate(unsigned kind,V a,V x,V y,Lane value) {
  if (p.error) return k(0);
  if (p.gates>=MAX_GATES || (p.pass!=L_COUNT && p.gates>=p.size.gates)) {
    range_error();
    return k(0);
  }
  unsigned index=p.gates++;
  V w={value,index+1,0};
  if (kind==BIT_GATE) a=x=w;
  if (kind==INPUT_GATE) y=w;
  if (p.pass==L_WEIGHTS) {
    bind_input(a);
    bind_input(x);
    bind_input(y);
  } else if (p.pass!=L_COUNT) {
    unsigned j=index%K;
    p.block[A][j]=small(a.v);
    p.block[X][j]=small(x.v);
    p.block[Y][j]=small(y.v);
    p.block[W][j]=small(value);
    if (j==K-1) group(index/K);
  }
  return w;
}
static V private_word(Lane v) {
  return gate(INPUT_GATE,k(0),k(0),k(0),v);
}
static V bit(Lane v) {
  if (v>1) reject();
  return gate(BIT_GATE,k(0),k(0),k(0),v);
}
static V choose(V a,V x,V y) {
  if (a.fixed) return a.v?x:y;
  if (x.fixed && y.fixed && x.v==y.v) return x;
  return gate(MUX_GATE,a,x,y,a.v?x.v:y.v);
}

#include "air_bits.inc"
#include "stark_tree.inc"
#include "stark_air.inc"

static void circuit(unsigned pass,const Raw *r) {
  p.pass=pass;
  p.gates=p.sums=p.equalities=p.rows=0;
  p.serial=0;
  p.wire_power=one;
  transition(r);
  if (p.error) return;
  if (pass==L_COUNT) {
    p.size.gates=p.gates;
    p.size.sums=p.sums;
    p.size.equalities=p.equalities;
    p.groups=(p.gates+K-1)/K;
    p.size.rows=ROLES*p.groups+MASK_ROWS;
    return;
  }
  if (p.gates!=p.size.gates || p.sums!=p.size.sums ||
      p.equalities!=p.size.equalities) { reject(); return; }
  if (pass!=L_WEIGHTS && p.gates%K) {
    for (unsigned i=0;i<ROLES;i++)
      for (unsigned j=p.gates%K;j<K;j++) p.block[i][j]=zero;
    group(p.groups-1);
  }
}
/* Gate inputs use consecutive powers of alpha, including padding.
   Equality weights start after all three input rows of all groups. */
static void wiring(Fp alpha) {
  size_t nb=((size_t)p.size.gates+1+p.size.sums)*sizeof(Fp);
  size_t ns=(size_t)p.size.sums*sizeof(Sum);
  p.size.workspace=sizeof p+nb+ns;
  p.weight=calloc(1,nb);
  if (ns) p.sum=malloc(ns);
  if (!p.weight || (ns && !p.sum)) { p.error=T7_MEMORY; return; }
  p.eq_power=power(alpha,3*K*p.groups);
  circuit(L_WEIGHTS,NULL);
  if (p.error) return;
  for (unsigned i=p.sums;i>0;i--) {
    Sum *s=p.sum+i-1;
    Fp v=p.weight[p.gates+i];
    charge(s->a,s->literal,v);
    charge(s->b&0x7fffffffu,s->literal,(s->b>>31)?sub(zero,v):v);
  }
  free(p.sum);
  p.sum=NULL;
}
