static const Fp zero={{0}}, one={{1}};
static Fp r2;

static Fp small(Lane n) {
  Fp a={{n,0,0,0}};
  return a;
}
static int same(Fp a, Fp b) {
  return !memcmp(&a,&b,sizeof a);
}
#define add fp_add
#define sub fp_sub

/* Base 2^32 Montgomery reduction. R = 2^256. p[0]=1.
   One product plus a digit and a carry is at most 2^64-1. */
static Fp mont(Fp a, Fp b) {
  uint32_t t[18]={0}, y[8];
  for (unsigned i=0;i<8;i++) y[i]=(uint32_t)(b.w[i>>1]>>(32*(i&1)));
  for (unsigned i=0;i<8;i++) {
    Lane x=(uint32_t)(a.w[i>>1]>>(32*(i&1))), c=0;
    for (unsigned j=0;j<8;j++) {
      c+=x*y[j]+t[i+j];
      t[i+j]=(uint32_t)c;
      c>>=32;
    }
    t[i+8]=(uint32_t)c;
  }
  for (unsigned i=0;i<8;i++) {
    Lane m=(uint32_t)(0u-t[i]), c=(m+t[i])>>32;
    for (unsigned j=1;j<8;j++) {
      c+=t[i+j]+m*(j==6?17:j==7?0x08000000u:0u);
      t[i+j]=(uint32_t)c;
      c>>=32;
    }
    for (unsigned j=i+8;c && j<18;j++) {
      c+=t[j];
      t[j]=(uint32_t)c;
      c>>=32;
    }
  }
  /* ab/R + mp/R < 2p < R. Normalize once. */
  Fp v;
  for (unsigned i=0;i<4;i++) v.w[i]=t[8+2*i]|((Lane)t[9+2*i]<<32);
  return add(v,zero);
}
static Fp scaled(Fp a) { return mont(a,r2); }
static Fp mul(Fp a, Fp b) { return mont(a,scaled(b)); }
static void field_init(void) {
  r2=one;
  for (unsigned i=0;i<512;i++) r2=add(r2,r2);
}
