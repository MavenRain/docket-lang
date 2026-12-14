/* Pin every read-only T1 runtime to its exact sort triple and capacity.
   Emit the two tables in the same order. Include the scanned command
   digest in the ES module so it can check the bytes before linking. */
#include "client.h"
#include "keccak.h"
#include <stdio.h>
#include <string.h>
static Target t;
static unsigned char module[262145];

static void list(const unsigned char *p, size_t n) {
  for (size_t j=0;j<n;j++) printf("%s%u",j?",":"",p[j]);
}

int main(int argc, char **argv) {
  unsigned char digest[32];
  if (argc!=1 && argc!=3) return 2;
  for (int i=1;i<argc;i++) {
    FILE *f=fopen(argv[i],"rb");
    if (!f) return 1;
    size_t n=fread(module,1,sizeof module,f);
    int bad=ferror(f);
    if (fclose(f) || bad || !n || n==sizeof module) return 1;
    keccak256(module,n,digest);
    printf("const %s = new Uint8Array([",i==1?"commandId":"deployId");
    list(digest,32);
    puts("])");
  }
  puts(argc==1?"const unsigned char runtime_id[1024][32] = {":"const runtimeId = new Uint8Array([");
  for (unsigned k=0;k<8;k++) for (unsigned c=1;c<=128;c++) {
    Profile p={{k&4?D_WORD:D_NAT,k&2?D_WORD:D_NAT,k&1?D_WORD:D_NAT,D_UNIT},1,c};
    if (!lower_target(p,0,&t)) return 1;
    keccak256(t.runtime.code,t.runtime.size,digest);
    if (argc==1) putchar('{');
    list(digest,32);
    puts(argc==1?"},":",");
  }
  puts(argc==1?"};":"])");
  return fflush(stdout) || ferror(stdout);
}
