/* Pin the exact bytes from T1, including its ABI, verifier policy and LF. */
#include "deploy.h"
#include "keccak.h"
#include <stdio.h>
int emit_bundle(FILE *, Profile, const char *);
static int write_id(Profile p,const char *sorts) {
  unsigned char b[PLAN_MAX+1], h[32];
  FILE *f=tmpfile();
  if (!f) return 1;
  int bad=emit_bundle(f,p,sorts) || fseek(f,0,SEEK_SET);
  size_t n=bad?0:fread(b,1,sizeof b,f);
  bad=bad || ferror(f) || !n || n==sizeof b;
  if (fclose(f) || bad) return 1;
  keccak256(b,n,h);
  putchar('{');
  for (unsigned i=0;i<32;i++) printf("%u,",h[i]);
  puts("},");
  return 0;
}
int main(void) {
  puts("const unsigned char bundle_id[1024][32] = {");
  for (unsigned k=0;k<8;k++) {
    char sorts[4]={k&4?'1':'0',k&2?'1':'0',k&1?'1':'0',0};
    for (unsigned c=1;c<=128;c++) {
      Profile p={{k&4?D_WORD:D_NAT,k&2?D_WORD:D_NAT,k&1?D_WORD:D_NAT,D_UNIT},1,c};
      if (write_id(p,sorts)) return 1;
    }
  }
  puts("};");
  return fflush(stdout) || ferror(stdout);
}
