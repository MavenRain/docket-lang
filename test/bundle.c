/* Check the complete version 1 JSON output, including the last byte.
   Use the scanned pair for this instance as the expected code. */
#include "docket_evm.h"
#include "keccak.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void match(FILE *in, const char *s) {
  while (*s) {
    if (fgetc(in)!=(unsigned char)*s++) {
      fprintf(stderr,"S5 bundle mismatch at byte %ld\n",ftell(in));
      exit(1);
    }
  }
}

static void bytes(FILE *in, const unsigned char *p, size_t n) {
  char b[3];
  for (size_t i=0;i<n;++i) {
    snprintf(b,sizeof b,"%02x",(unsigned)p[i]);
    match(in,b);
  }
}

static void number(FILE *in, size_t x) {
  char b[32];
  snprintf(b,sizeof b,"%zu",x);
  match(in,b);
}

void check_bundle(const char *path, Profile p, const Target *t) {
  FILE *in=fopen(path,"rb");
  unsigned char h[32], instance[36]={0};
  Raw r;
  Diag d;
  ModelState s={0};
  diag_init(&d);
  if (!in || !realize(p,&s,0,&r,&d)) {
    fprintf(stderr,"Cannot check %s\n",path);
    exit(1);
  }
  instance[0]=p.types.key==D_WORD;
  instance[1]=p.types.value==D_WORD;
  instance[2]=p.types.item==D_WORD;
  instance[3]=1;
  instance[35]=(unsigned char)p.capacity;
  match(in,"{\"version\":1,\"target\":\"Docket-T1-offline\",\"instance\":\"");
  bytes(in,instance,sizeof instance);
  match(in,"\",\"capacity\":"); number(in,p.capacity);
  match(in,",\"initialRoot\":\""); bytes(in,r.root,48);
  match(in,"\",\"stateHash\":\"Keccak-384\",\"programHash\":\"Keccak-256/DKP\","
           "\"programs\":\"validated per call\",\"sorts\":\"");
  for (unsigned i=0;i<3;++i) number(in,instance[i]);
  match(in,"\",\"writers\":\"closed pending T6 of T4\",\"proofBytes\":0,\"writes\":0,"
           "\"slots\":");
  number(in,261+2*p.capacity);
  match(in,",\"treeBytes\":1536,\"nodes\":128,\"depth\":64,\"memoryBytes\":45056,\"stack\":");
  number(in,t->stack);
  match(in,",\"stepBound\":1800000,\"abi\":{\"version\":1,\"gasBound\":24000000,"
           "\"format\":\"selector4 root48 payload\",\"selectors\":{"
           "\"program\":\"444b0100\",\"get\":\"444b0101\",\"put\":\"444b0102\","
           "\"erase\":\"444b0103\",\"enq\":\"444b0104\",\"deq\":\"444b0105\","
           "\"peek\":\"444b0106\",\"size\":\"444b0107\"},"
           "\"results\":[\"Ok\",\"Occupied\",\"Full\"],"
           "\"refusalsFrom128\":[\"input\",\"store\",\"T6 required\",\"stale\",\"limit\"]},"
           "\"creationKeccak256\":\"");
  keccak256(t->creation.code,t->creation.size,h);
  bytes(in,h,32);
  match(in,"\",\"runtimeKeccak256\":\"");
  keccak256(t->runtime.code,t->runtime.size,h);
  bytes(in,h,32);
  match(in,"\",\"creation\":\""); bytes(in,t->creation.code,t->creation.size);
  match(in,"\",\"runtime\":\""); bytes(in,t->runtime.code,t->runtime.size);
  match(in,"\"}\n");
  if (fgetc(in)!=EOF || ferror(in) || fclose(in)) {
    fprintf(stderr,"Bad end of %s\n",path);
    exit(1);
  }
  printf("S5 bundle %s: %zu creation bytes, %zu runtime bytes\n",
         path,t->creation.size,t->runtime.size);
}
