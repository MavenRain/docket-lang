/* 2^251 + 17 * 2^192 + 1. Portable C99. No wide integer extension. */
#include "air_field.h"

static const Fp prime={{1,0,0,0x0800000000000011ULL}};

static int ge(Fp a, Fp b) {
  for (int i=3;i>=0;i--) if (a.w[i]!=b.w[i]) return a.w[i]>b.w[i];
  return 1;
}
int fp_decode(Fp *out, const unsigned char *p) {
  Fp a={{0}};
  for (unsigned i=0;i<32;i++) a.w[i/8]|=(uint64_t)p[31-i]<<(8*(i%8));
  if (ge(a,prime)) return 0;
  *out=a;
  return 1;
}
void fp_encode(unsigned char *p, Fp a) {
  for (unsigned i=0;i<32;i++) p[31-i]=(unsigned char)(a.w[i/8]>>(8*(i%8)));
}
static Fp minus(Fp a, Fp b) {
  uint64_t borrow=0;
  for (unsigned i=0;i<4;i++) {
    uint64_t v=a.w[i]-b.w[i];
    uint64_t next=(a.w[i]<b.w[i])|(v<borrow);
    a.w[i]=v-borrow;
    borrow=next;
  }
  return a;
}
Fp fp_sub(Fp a, Fp b) {
  return ge(a,b)?minus(a,b):minus(prime,minus(b,a));
}
Fp fp_add(Fp a, Fp b) {
  uint64_t carry=0;
  for (unsigned i=0;i<4;i++) {
    uint64_t t=a.w[i]+b.w[i], u=t+carry;
    carry=(t<a.w[i])|(u<t);
    a.w[i]=u;
  }
  return ge(a,prime)?minus(a,prime):a;
}
Fp fp_mul(Fp a, Fp b) {
  Fp r={{0}};
  int top=251;
  while (top>=0 && !((b.w[top/64]>>(top%64))&1)) top--;
  for (int i=top;i>=0;i--) {
    r=fp_add(r,r);
    if ((b.w[i/64]>>(i%64))&1) r=fp_add(r,a);
  }
  return r;
}
