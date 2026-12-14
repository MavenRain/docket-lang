/* Restricted source profile for the generated module. Node checks
   syntax first. Reject alternate spellings and dynamic source. */
#include <stdio.h>
#include <string.h>
#include <ctype.h>

static unsigned char source[262145];
static int scan(const unsigned char *s) {
  int depth=0, guard[128]={0}, pending=0, number=0, dot=0;
  while (*s) {
    if (*s>126 || (*s<32 && *s!='\n' && *s!='\t')) return 0;
    if (isspace(*s)) { s++; continue; }
    if (*s=='/' && s[1]=='/') {
      while (*s && *s!='\n') s++;
      continue;
    }
    if (*s=='/' || *s=='\\' || *s=='`' || *s=='\'') return 0;
    if (*s=='"') {
      s++;
      while (*s && *s!='"') {
        if (*s<32 || *s>126 || *s=='\\') return 0;
        s++;
      }
      if (!*s) return 0;
      s++;
    } else if (isalpha(*s) || *s=='_' || *s=='$') {
      const unsigned char *p=s++;
      while (isalnum(*s) || *s=='_' || *s=='$') s++;
#define IS(k) ((size_t)(s-p)==sizeof(k)-1 && !memcmp(p,k,sizeof(k)-1))
      if (IS("throw") || IS("eval") || IS("Function") || IS("import") ||
          IS("JSON") || IS("parseInt") || IS("parseFloat") || IS("BigInt") ||
          IS("decodeURI") || IS("decodeURIComponent") || IS("fetch") ||
          IS("require") || (dot && IS("parse"))) return 0;
      if (IS("try")) pending=1;
      if (IS("Number")) number=1;
      dot=0;
      continue;
    } else {
      if (number && *s!='.' && !guard[depth]) return 0;
      if (*s=='{') {
        if (depth>=127) return 0;
        guard[depth+1]=pending || guard[depth];
        depth++;
      }
      if (*s=='}' && --depth<0) return 0;
      dot=*s=='.';
      s++;
    }
    pending=number=0;
  }
  return !depth;
}

int main(int argc, char **argv) {
  if (argc!=2) return 2;
  FILE *f=fopen(argv[1],"rb");
  if (!f) return 2;
  size_t n=fread(source,1,sizeof source,f);
  int bad=ferror(f);
  if (fclose(f) || bad || n==0 || n==sizeof source || memchr(source,0,n)) return 2;
  if (!scan(source)) { fprintf(stderr,"esmtool: forbidden syntax\n"); return 1; }
  static const char *reject[]={"throw x","Number (x)","BigInt(x)","JSON.parse(x)",
    "parseInt(x)","eval(x)","import(x)","try {} catch {} Number(x)","\\u0074hrow"};
  for (unsigned j=0;j<sizeof reject/sizeof reject[0];j++)
    if (scan((const unsigned char *)reject[j])) return 1;
  printf("esmtool: %zu bytes, 9 negative controls\n",n);
  return 0;
}
