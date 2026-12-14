/* Bit columns over Fp. Rotation and byte reversal are wire permutations.
   Pure Keccak-384, rate 104, suffix 01. PDF pages 5, 6 and 8. */
#include "air.h"

#define K(x) air_const(b,x)
#define XOR(x,y) air_gate(b,XOR64,x,y,0,0)
#define AND(x,y) air_gate(b,AND64,x,y,0,0)
#define ROL(x,n) air_gate(b,ROL64,x,0,0,n)
#define SWAP(x) air_gate(b,REVERSE_BYTES,x,0,0,0)
#define MUX(c,x,y) air_mux(b,c,x,y)

int air_round_block(Block *b) {
  static const unsigned rho[25]={
    0,1,62,28,27,36,44,6,55,20,3,10,43,25,39,41,45,15,21,8,18,2,61,56,14
  };
  Ref c[5], r[25];
  for (unsigned x=0;x<5;x++)
    c[x]=XOR(XOR(x,x+5),XOR(x+10,XOR(x+15,x+20)));
  for (unsigned x=0;x<5;x++) {
    Ref d=XOR(c[(x+4)%5],ROL(c[(x+1)%5],1));
    for (unsigned y=0;y<5;y++) {
      unsigned i=x+5*y;
      Ref a=XOR(i,d);
      r[y+5*((2*x+3*y)%5)]=rho[i]?ROL(a,rho[i]):a;
    }
  }
  for (unsigned i=0;i<25;i++) {
    unsigned j=i-i%5;
    Ref neg=air_gate(b,NOT64,r[j+(i+1)%5],0,0,0);
    Ref v=XOR(r[i],AND(neg,r[j+(i+2)%5]));
    b->out[i]=i?v:XOR(v,25);
  }
  return !b->failed;
}

typedef struct { Ref lane[26]; } Message;
static void begin(Message *m, Ref zero, Ref tag) {
  m->lane[0]=tag;
  for (unsigned i=1;i<26;i++) m->lane[i]=zero;
}

/* Pack a little-endian limb at a fixed byte offset. */
static void put(Block *b, Message *m, unsigned at, Ref v) {
  unsigned i=at/8, n=(at%8)*8;
  if (!n) m->lane[i]=XOR(m->lane[i],v);
  else {
    Lane mask=((Lane)1<<n)-1;
    Ref rot=ROL(v,n);
    m->lane[i]=XOR(m->lane[i],AND(rot,K(~mask)));
    m->lane[i+1]=XOR(m->lane[i+1],AND(rot,K(mask)));
  }
}

static void digest(Block *b, Message *m, unsigned n, Ref active, Ref *out) {
  unsigned words=n<104?13:26;
  unsigned i=n/8;
  m->lane[i]=XOR(m->lane[i],K((Lane)1<<(8*(n%8))));
  m->lane[words-1]=XOR(m->lane[words-1],K((Lane)1<<63));
  Ref zero=K(0), base=b->inputs+b->count;
  for (i=0;i<words;i++) XOR(m->lane[i],zero);
  Ref call=air_gate(b,SPONGE,active,base,0,words);
  for (i=0;i<6;i++) out[i]=air_gate(b,DIGEST_WORD,call,0,0,i);
}

static void bind_path(Block *b, unsigned slot, Ref active, Ref *hash, Ref *empty) {
  for (unsigned i=0;i<6;i++)
    air_require(b,TREE_DIGEST+6*slot+i,MUX(active,hash[i],empty[i]));
}

int air_tree_block(Block *b) {
  Ref zero=K(0), one=K(1), live[1023], empty[6], h[6];
  Message m;
  begin(&m,zero,K(0x4544));
  digest(b,&m,2,one,empty);
  for (unsigned i=0;i<512;i++) {
    unsigned j=511+i;
    live[j]=zero;
    if (i<128 || i>=256) {
      unsigned cell=i>=256, x=cell?CELL+5*(i-256):RANK+8*i;
      live[j]=cell?x:air_gate(b,LT64,K(i),S_USED,0,0);
      begin(&m,zero,K(0x100004c44ULL+((Lane)(i%256)<<24)+((Lane)cell<<16)));
      for (unsigned k=0;k<(cell?4:8);k++)
        put(b,&m,5+8*k,SWAP(x+cell+(k^3)));
      digest(b,&m,cell?37:69,live[j],h);
    } else for (unsigned k=0;k<6;k++) h[k]=zero;
    bind_path(b,j,live[j],h,empty);
  }
  for (unsigned n=256,level=1;n;n>>=1,level++) {
    Lane prefix=0x4e44+((Lane)level<<16);
    begin(&m,zero,K(prefix+0xffff000000ULL));
    for (unsigned k=0;k<12;k++) put(b,&m,5+8*k,empty[k%6]);
    digest(b,&m,101,one,empty);
    for (unsigned i=0;i<n;i++) {
      unsigned j=n-1+i, left=2*j+1;
      live[j]=MUX(live[left],one,live[left+1]);
      begin(&m,zero,K(prefix+((Lane)i<<32)));
      for (unsigned k=0;k<12;k++) put(b,&m,5+8*k,TREE_DIGEST+6*left+k);
      digest(b,&m,101,live[j],h);
      bind_path(b,j,live[j],h,empty);
    }
  }
  begin(&m,zero,K(0x15344));
  put(b,&m,3,INSTANCE);
  for (unsigned i=0;i<4;i++) put(b,&m,7+8*i,INSTANCE+1+i);
  for (unsigned i=0;i<3;i++) put(b,&m,63+32*i,SWAP(i));
  for (unsigned i=0;i<6;i++) put(b,&m,135+8*i,TREE_DIGEST+i);
  digest(b,&m,183,one,b->out);
  return !b->failed;
}
