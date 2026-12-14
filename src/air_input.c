/* Boundary and private authentication data. SPEC 7, PDF pages 5 to 8. */
#include "air.h"
#include "keccak.h"
#include <string.h>

void air_flatten(const Raw *r, Lane *x) {
  x[S_USED]=r->used;
  x[S_HEAD]=r->head;
  x[S_COUNT]=r->count;
  for (unsigned i=0;i<128;i++) {
    memcpy(x+RANK+8*i,r->entry[i].key.limb,32);
    memcpy(x+RANK+8*i+4,r->entry[i].value.limb,32);
  }
  for (unsigned i=0;i<256;i++) {
    x[CELL+5*i]=r->cell[i].present;
    memcpy(x+CELL+5*i+1,r->cell[i].data.limb,32);
  }
}

void air_paths(const Raw *r, Digest *tree) {
  AirByte h[1023][48], b[101]={'D','L',0,0,1}, empty[48];
  unsigned live[1023]={0};
  keccak384((const AirByte *)"DE",2,empty);
  for (unsigned i=0;i<512;i++) {
    unsigned j=511+i;
    b[3]=(AirByte)i;
    if (i<r->used) {
      word_store(b+5,r->entry[i].key);
      word_store(b+37,r->entry[i].value);
      keccak384(b,69,h[j]);
      live[j]=1;
    } else if (i>=256 && r->cell[i-256].present) {
      b[2]=1;
      word_store(b+5,r->cell[i-256].data);
      keccak384(b,37,h[j]);
      live[j]=1;
    } else memcpy(h[j],empty,48);
  }
  b[1]='N';
  for (unsigned n=256,level=1;n;n>>=1,level++) {
    b[2]=(AirByte)level;
    b[3]=b[4]=255;
    memcpy(b+5,empty,48);
    memcpy(b+53,empty,48);
    keccak384(b,101,empty);
    for (unsigned i=0;i<n;i++) {
      unsigned j=n-1+i;
      live[j]=live[2*j+1]|live[2*j+2];
      if (live[j]) {
        b[3]=0;
        b[4]=(AirByte)i;
        memcpy(b+5,h[2*j+1],48);
        memcpy(b+53,h[2*j+2],48);
        keccak384(b,101,h[j]);
      } else memcpy(h[j],empty,48);
    }
  }
  for (unsigned i=0;i<1023;i++) for (unsigned j=0;j<6;j++) {
    Lane x=0;
    for (unsigned k=0;k<8;k++) x|=(Lane)h[i][8*j+k]<<(8*k);
    tree[i][j]=x;
  }
}

static int field(Statement *s, const AirByte *v, size_t n) {
  if (s->size>A_PUBLIC-4 || n>A_PUBLIC-4-s->size) return 0;
  AirByte *b=s->bytes+s->size;
  b[0]=b[1]=0;
  b[2]=(AirByte)(n>>8);
  b[3]=(AirByte)n;
  memcpy(b+4,v,n);
  s->size+=4+n;
  return 1;
}

int air_frame(AirCall call, const AirCode *code, const Lane *reason, const Lane *answer,
              const AirByte *end, Statement *s) {
  static const AirByte version=1, route=4;
  /* DK, route, interpreter, constraints, chain, address, instance with C,
     resource profile, DKP, typed arguments, start, result, end. */
  static const AirByte limits[]={1,6,0,128,64,128,128,1,0,2,0,128};
  AirByte result[34]={0};
  unsigned n=1;
  if (call.size<RECORD+FRAME || call.size>COMMAND_MAX || !call.command ||
      *reason>2 || answer[0]>1 || code->type>D_OPT_WORD) return 0;
  result[0]=(AirByte)*reason;
  if (!*reason) {
    if (code->type>=D_OPT_NAT) result[n++]=(AirByte)answer[0];
    if (code->type==D_NAT || code->type==D_WORD || answer[0]) {
      U256 u;
      memcpy(u.limb,answer+1,32);
      word_store(result+n,u);
      n+=32;
    }
  }
  const AirByte *c=call.command, *f=c+RECORD;
  s->size=0;
  return field(s,(const AirByte *)"DK",2) && field(s,&route,1) &&
    field(s,&version,1) && field(s,&version,1) && field(s,c+4,32) &&
    field(s,c+36,20) && field(s,c+56,36) && field(s,limits,sizeof limits) &&
    field(s,code->program,32) && field(s,f+FRAME,call.size-RECORD-FRAME) &&
    field(s,f+4,48) && field(s,result,n) && field(s,end,48);
}
