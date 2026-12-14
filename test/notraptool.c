/* S6 profile of the Trustee integer Wasm scan. Run wasm-validate first.
   Walk actual section and instruction boundaries. No implicit imports. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned char bytes[262145], args[128], results[128], edge[128][128];
static unsigned signature[128], funcs, types, site, first, seen, memory;
static size_t pos, limit;
static unsigned stack_size=262144;
#define NEED(x) do { if (!(x)) { fprintf(stderr,"notraptool: byte %zu, line %d: %s\n",pos,__LINE__,#x); exit(1); } } while (0)
static unsigned byte(void) { NEED(pos<limit); return bytes[pos++]; }
static unsigned number(void) {
  unsigned n=0;
  for (unsigned i=0;i<=28;i+=7) {
    unsigned b=byte();
    NEED(i<28 || b<16);
    n|=(b&127)<<i;
    if (b<128) return n;
  }
  exit(1);
}
static size_t section(void) {
  unsigned n=number();
  NEED(n<=limit-pos);
  size_t old=limit;
  limit=pos+n;
  return old;
}
static int name(const char *s) {
  size_t old=section(), n=limit-pos;
  int ok=n==strlen(s) && !memcmp(bytes+pos,s,n);
  pos=limit;
  limit=old;
  return ok;
}
static void integer(unsigned b) { NEED(b==127 || b==126); }
static void imports(void) {
  NEED(number()==5);
  for (unsigned i=0;i<5;i++) {
    size_t save=pos;
    int local=name("docket_local_v1");
    if (!local) { pos=save; NEED(name("wasi_snapshot_preview1")); }
    save=pos;
    if (local && name("memory")) {
      NEED(!memory && byte()==2 && number()==1 && number()==8 && number()==8);
      memory=1;
      continue;
    }
    pos=save;
    static const char *names[]={"fd_read","fd_write","proc_exit","snapshot"};
    unsigned j=0;
    while (j<4 && !name(names[j])) { pos=save; j++; }
    NEED(j<4 && local==(j==3) && !(seen&(1u<<j)) && byte()==0);
    unsigned t=number();
    NEED(t<types && args[t]==(j==3?5:j==2?1:4) && results[t]==(j!=2));
    seen|=1u<<j;
  }
  NEED(memory && seen==15);
}

static int fits_access(unsigned op, unsigned offset) {
  /* Opcodes 0x28 to 0x3e. Zero excludes floating point. This checks
     the immediate offset. The caller still has to bound the address. */
  static const unsigned char width[]={
    4,8,0,0,1,1,2,2, 1,1,2,2,4,4,4,8, 0,0,1,2,1,2,4
  };
  if (op<40 || op>62) return 0;
  unsigned n=width[op-40];
  return n && offset<=524288u-n;
}

static void check_bounds(void) {
  NEED(fits_access(44,524287) && !fits_access(58,524288));
  NEED(fits_access(46,524286) && !fits_access(59,524287));
  NEED(fits_access(40,524284) && !fits_access(54,524285));
  NEED(fits_access(41,524280) && !fits_access(55,524281));
  NEED(!fits_access(42,0) && !fits_access(43,0) && !fits_access(56,0) && !fits_access(57,0));
}

static void body(unsigned f) {
  size_t old=section();
  unsigned groups=number(), locals=0, prev5=0, depth=1;
  while (groups--) {
    unsigned n=number();
    NEED(n<=512-locals);
    locals+=n;
    integer(byte());
  }
  while (pos<limit) {
    size_t at=pos;
    unsigned op=byte(), five=0;
    NEED(depth);
    if (op>=2 && op<=4) {
      unsigned t=byte();
      NEED(t==64 || t==126 || t==127);
      NEED(++depth<=256);
    } else if (op==11) depth--;
    else if (op==0x10) {
      unsigned n=number();
      NEED(n<funcs);
      edge[f][n]=1;
    } else if (op==14) {
      unsigned n=number();
      NEED(n<256);
      for (unsigned j=0;j<=n;j++) number();
    } else if (op==12 || op==13 || (op>=32 && op<=36)) number();
    else if (op>=40 && op<=62) {
      number();
      NEED(fits_access(op,number()));
    } else if (op==65 || op==66) {
      size_t start=pos;
      while (byte()&128) NEED(pos-start<10);
      five=op==65 && pos==start+1 && bytes[start]==5;
    } else if (op==0x6e || op==0x70) NEED(prev5);
    else NEED(op==1 || op==5 || op==15 || op==26 || op==27 ||
              (op>=0x45 && op<=0x5a) || (op>=0x67 && op<=0x6c) ||
              (op>=0x71 && op<=0x7e) || (op>=0x83 && op<=0x8a) ||
              op==0xa7 || op==0xac || op==0xad || (op>=0xc0 && op<=0xc4));
    if (!site && op==65) site=(unsigned)at;
    prev5=five;
  }
  NEED(!depth);
  limit=old;
}

static void scan(void) {
  NEED(limit>=8 && !memcmp(bytes,"\0asm\1\0\0\0",8));
  pos=8;
  unsigned last=0, mask=0;
  while (pos<limit) {
    unsigned id=byte();
    size_t old=section();
    if (!id) {
      NEED(name("target_features"));
      pos=limit;
      limit=old;
      continue;
    }
    NEED(id>last && id<=11);
    last=id;
    mask|=1u<<id;
    if (id==1) {
      types=number();
      NEED(types<=128);
      for (unsigned j=0;j<types;j++) {
        NEED(byte()==96);
        unsigned n=number();
        NEED(n<=64);
        args[j]=(unsigned char)n;
        while (n--) {
          unsigned b=byte();
          integer(b);
          if (b!=127) args[j]=255;
        }
        n=number();
        NEED(n<=1);
        if (n) {
          unsigned b=byte();
          integer(b);
          results[j]=b==127?1:255;
        }
      }
    } else if (id==2) imports();
    else if (id==3) {
      unsigned n=number();
      NEED(n && n<=124);
      funcs=4+n;
      for (unsigned i=4;i<funcs;i++) {
        signature[i]=number();
        NEED(signature[i]<types);
      }
    } else if (id==4) {
      NEED(number()==1 && byte()==112 && number()==1 && number()==1 && number()==1);
    } else if (id==6) {
      NEED(number()==1 && byte()==127 && byte()==1 && byte()==65 && number()==stack_size && byte()==11);
    } else if (id==7) {
      NEED(number()==2);
      unsigned exports=0;
      for (unsigned j=0;j<2;j++) {
        size_t save=pos;
        if (name("memory")) {
          NEED(byte()==2 && !number());
          exports|=1;
        } else {
          pos=save;
          NEED(name("_start") && !byte());
          first=number();
          NEED(first>=4 && first<funcs && !args[signature[first]] && !results[signature[first]]);
          exports|=2;
        }
      }
      NEED(exports==3);
    } else if (id==10) {
      NEED(funcs>=4 && number()==funcs-4);
      for (unsigned i=4;i<funcs;i++) body(i);
    } else if (id==11) {
      unsigned n=number(), end=stack_size;
      while (n--) {
        NEED(!number() && byte()==65);
        unsigned at=number();
        NEED(at>=end && at<=524288 && byte()==11);
        unsigned count=number();
        NEED(count<=524288-at && count<=limit-pos);
        pos+=count;
        end=at+count;
      }
    } else NEED(0);
    NEED(pos==limit);
    limit=old;
  }
  NEED((mask & ~16u)==(2+4+8+64+128+1024+2048) && site);
  for (unsigned k=4;k<funcs;k++) for (unsigned i=4;i<funcs;i++) if (edge[i][k])
    for (unsigned j=4;j<funcs;j++) edge[i][j]|=edge[k][j];
  for (unsigned i=4;i<funcs;i++) NEED(!edge[i][i]);
}

int main(int argc, char **argv) {
  if (argc==3 && !strcmp(argv[1],"--stark")) {
    stack_size=393216;
    argc--;
    argv++;
  }
  if (argc!=2) return 2;
  check_bounds();
  FILE *f=fopen(argv[1],"rb");
  if (!f) return 2;
  limit=fread(bytes,1,sizeof bytes,f);
  int bad=ferror(f);
  if (fclose(f) || bad || limit==sizeof bytes) return 2;
  scan();
  printf("notraptool: %zu bytes, %u bodies, fixed 8 pages, fd_read fd_write proc_exit snapshot memory, first constant %u\n",
         limit,funcs-4,site);
  return 0;
}
