/* Offline T1 bundle. The output includes no signing or submission step. */
#include "docket_evm.h"
#include "keccak.h"
#include <string.h>

static void hex(FILE *out, const unsigned char *b, size_t n) {
  static const char digits[]="0123456789abcdef";
  for (size_t i=0;i<n;++i) {
    fputc(digits[b[i]>>4],out);
    fputc(digits[b[i]&15],out);
  }
}

static void identity(FILE *out, const Asm *a) {
  unsigned char h[32];
  keccak256(a->code,a->size,h);
  hex(out,h,32);
}

int emit_bundle(FILE *, Profile, const char *);
#ifndef DOCKET_TABLE
int main(int argc, char **argv) {
  Profile p={{D_NAT,D_NAT,D_NAT,D_UNIT},1,0};
  if (argc!=3 || strlen(argv[1])!=3 || strspn(argv[1],"01")!=3 ||
      !*argv[2] || *argv[2]=='0' || strlen(argv[2])>3 || strspn(argv[2],"0123456789")!=strlen(argv[2])) {
    fputs("Use docket-evm KVA C. Use three bits and a ring capacity of 1 to 128.\n",stderr);
    return 2;
  }
  p.types.key = argv[1][0]=='1' ? D_WORD : D_NAT;
  p.types.value = argv[1][1]=='1' ? D_WORD : D_NAT;
  p.types.item = argv[1][2]=='1' ? D_WORD : D_NAT;
  for (const char *s=argv[2];*s;++s) p.capacity=p.capacity*10+(*s-'0');
  return emit_bundle(stdout,p,argv[1]);
}
#endif

int emit_bundle(FILE *out, Profile p, const char *sorts) {
  static Target t;
  if (!lower_target(p,0,&t)) {
    fputs("REFUSE_TARGET. Check the capacity and code limits.\n",stderr);
    return 1;
  }
  Raw r;
  Diag d;
  ModelState s={0};
  diag_init(&d);
  if (!realize(p,&s,0,&r,&d)) return 1;
  unsigned char instance[INSTANCE_BYTES];
  instance_bytes(p,instance);
  fprintf(out,"{\"version\":1,\"target\":\"Docket-T1-offline\",\"instance\":\"");
  hex(out,instance,sizeof instance);
  fprintf(out,"\",\"capacity\":%zu,\"initialRoot\":\"",p.capacity);
  hex(out,r.root,48);
  fprintf(out,"\",\"stateHash\":\"Keccak-384\",\"programHash\":\"Keccak-256/DKP\","
         "\"programs\":\"validated per call\",\"sorts\":\"%s\","
         "\"writers\":\"closed pending T6 of T4\",\"proofBytes\":0,\"writes\":0,"
         "\"slots\":%zu,\"treeBytes\":%d,\"nodes\":%d,\"depth\":%u,"
         "\"memoryBytes\":%d,\"stack\":%u,\"stepBound\":%d,"
         "\"abi\":{\"version\":1,\"gasBound\":%d,\"format\":\"selector4 root48 payload\","
         "\"selectors\":{\"program\":\"444b0100\",\"get\":\"444b0101\",\"put\":\"444b0102\","
         "\"erase\":\"444b0103\",\"enq\":\"444b0104\",\"deq\":\"444b0105\","
         "\"peek\":\"444b0106\",\"size\":\"444b0107\"},"
         "\"results\":[\"Ok\",\"Occupied\",\"Full\"],\"refusalsFrom128\":[\"input\","
         "\"store\",\"T6 required\",\"stale\",\"limit\"]},\"creationKeccak256\":\"",
         sorts,CELLS+2*p.capacity,WIRE_MAX,NODE_MAX,TREE_DEPTH,EXEC_MEMORY,t.stack,STEP_CAP,GAS_CAP);
  identity(out,&t.creation);
  fprintf(out,"\",\"runtimeKeccak256\":\"");
  identity(out,&t.runtime);
  fprintf(out,"\",\"creation\":\"");
  hex(out,t.creation.code,t.creation.size);
  fprintf(out,"\",\"runtime\":\"");
  hex(out,t.runtime.code,t.runtime.size);
  fputs("\"}\n",out);
  return fflush(out) || ferror(out) ? 1 : 0;
}
