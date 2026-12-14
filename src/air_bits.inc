static V both(V a, V b) { return b.fixed?(b.v?a:k(0)):choose(a,b,k(0)); }
static V inv(V a) { return minus(k(1),a); }
static V either(V a, V b) { return b.fixed?(b.v?k(1):a):choose(a,k(1),b); }
static V parity(V a, V b) { return b.fixed?(b.v?inv(a):a):choose(a,inv(b),b); }
static V unpack(V x, V *out, unsigned width) {
  V v=k(0);
  for (unsigned i=width;i>0;i--) {
    unsigned j=i-1;
    out[j]=x.fixed?k((x.v>>j)&1):bit((x.v>>j)&1);
    v=plus(plus(v,v),out[j]);
  }
  if (!x.fixed) equal(v,x);
  return v;
}
static V pack(const V *bits) {
  V x=k(0);
  for (int i=63;i>=0;i--) x=plus(plus(x,x),bits[i]);
  return x;
}
