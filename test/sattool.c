/* PDF pages 1 to 8. Consume the exact common S6 vectors. */
#include "air.h"
#include "air_field.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int sat_check(const Air *, AirCall, const Statement *, const AirTrace *);
static Air a;
static AirTrace t;
static Statement s;
static AirByte cmd[COMMAND_MAX+1], fixture[FIXTURE_MAX], want[OUTPUT_MAX], got[OUTPUT_MAX];
static unsigned rows, valid, refused, writers, stops[3], seen[9], modes[2], flips;
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"S8 row %u line %d: %s\n",rows,__LINE__,#x); exit(1); } } while (0)
#define FAULT(x) do { (x)^=1; CHECK(!sat_check(&a,c,&s,&t)); (x)^=1; flips++; } while (0)

static void field_tests(void) {
  AirByte p[32]={8}, back[32];
  p[7]=17;
  p[31]=1;
  Fp x, one={{1}}, zero={{0}};
  CHECK(!fp_decode(&x,p));
  p[31]=2;
  CHECK(!fp_decode(&x,p));
  p[31]=0;
  CHECK(fp_decode(&x,p));
  fp_encode(back,x);
  CHECK(!memcmp(back,p,32));
  Fp z=fp_add(x,one), y=fp_mul(x,x), m=fp_sub(zero,one);
  CHECK(!memcmp(&z,&zero,32) && !memcmp(&y,&one,32) && !memcmp(&m,&x,32));
  Fp u={{0,0,1}}, v={{0,1}};
  y=fp_mul(v,v);
  CHECK(!memcmp(&u,&y,32));
  y=fp_sub(u,one);
  CHECK(y.w[0]==UINT64_MAX && y.w[1]==UINT64_MAX && !y.w[2] && !y.w[3]);
}

static size_t block(FILE *f, AirByte *b, size_t cap) {
  int i=getc(f);
  if (i==EOF) return 0;
  int j=getc(f);
  CHECK(j>=0);
  size_t n=256u*i+j;
  CHECK(n && n<=cap && fread(b,1,n,f)==n);
  return n;
}

static void controls(AirCall c, const AirCode *p, unsigned tag) {
  static unsigned statements, read, write, edge[2], stopped[3], args, terminal, used;
  if (!statements) {
    size_t at=0;
    const unsigned width[]={2,1,1,1,32,20,36,12,32,0,48,0,48};
    for (unsigned i=0;i<A_FIELDS;i++) {
      CHECK(at+4<=s.size && !s.bytes[at] && !s.bytes[at+1]);
      unsigned n=256*s.bytes[at+2]+s.bytes[at+3];
      CHECK(at+4+n<=s.size && (!width[i] || n==width[i]));
      FAULT(s.bytes[at+3]);
      if (n) { FAULT(s.bytes[at+3+n]); }
      at+=4+n;
    }
    CHECK(at==s.size);
    s.size--;
    CHECK(!sat_check(&a,c,&s,&t));
    s.size+=2;
    CHECK(!sat_check(&a,c,&s,&t));
    s.size--;
    FAULT(cmd[4]);
    FAULT(cmd[36]);
    FAULT(cmd[RECORD+4]);
    FAULT(t.tree[0][0][0]);
    FAULT(t.tree[0][512][5]);
    FAULT(t.tree[1][4][3]);
    FAULT(t.end[CELL+5*255+1]);
    FAULT(t.start[RANK+8*127+4]);
    FAULT(t.row[0][ACTIVE]);
    FAULT(t.row[0][PC]);
    FAULT(t.row[0][SELECTOR]);
    FAULT(t.row[0][COUNT]);
    Lane saved=t.start[S_COUNT];
    t.start[S_COUNT]=UINT64_MAX;
    CHECK(!sat_check(&a,c,&s,&t));
    t.start[S_COUNT]=saved;
    statements=1;
  }
  if (tag && !stopped[tag]) {
    FAULT(t.end[S_HEAD]);
    FAULT(t.end[RANK]);
    stopped[tag]=1;
  }
  if (!args && c.size>RECORD+FRAME) {
    FAULT(cmd[RECORD+FRAME]);
    args=1;
  }
  for (unsigned i=0;i<128;i++) {
    Lane *r=t.row[i];
    if (!r[ACTIVE]) {
      if (!used) { FAULT(r[ARG_A]); FAULT(r[ACTIVE]); used=1; }
      continue;
    }
    if (r[READ_TAG] && !read) {
      FAULT(r[READ_DATA]);
      FAULT(r[READ_TAG]);
      read=1;
    }
    if (r[WRITE_TAG] && !write) {
      FAULT(r[WRITE_DATA]);
      FAULT(r[WRITE_TAG]);
      write=1;
    }
    if (p->rom[i][OP]==A_CASE && !edge[r[A_TAG]]) {
      FAULT(r[NEXT]);
      FAULT(r[A_TAG]);
      edge[r[A_TAG]]=1;
    }
    if (r[NEXT]==128 && !terminal) {
      FAULT(r[RESULT_DATA]);
      FAULT(r[STOP]);
      FAULT(r[NEXT]);
      terminal=1;
    }
  }
  if (valid==6359) CHECK(read && write && edge[0] && edge[1] && stopped[1] && stopped[2] && args && terminal && used);
}

int main(void) {
  field_tests();
  CHECK(air_emit(&a));
  printf("S8 gates %u %u %u %u %u %u\n",a.initial.count,a.dispatch.count,
         a.step.count,a.final.count,a.tree.count,a.round.count);
  FILE *f=fopen("build/client.cases","rb");
  CHECK(f);
  size_t n;
  while ((n=block(f,cmd,sizeof cmd))!=0) {
    size_t m=block(f,fixture,sizeof fixture), k=block(f,want,sizeof want), z;
    CHECK(m && k);
    AirCall c={cmd,n};
    unsigned err=air_witness(c,fixture,m,&t,&s,got,&z);
    rows++;
    if (k==1) {
      CHECK(err==want[0] && !z && !s.size);
      refused++;
      continue;
    }
    CHECK(!err && k==z && !memcmp(got,want,k));
    AirCode p;
    CHECK(air_decode(c,&p) && !memcmp(p.program,want+4,32));
    CHECK(sat_check(&a,c,&s,&t));
    valid++;
    unsigned tag=want[39+want[37]];
    CHECK(tag<3);
    stops[tag]++;
    if (p.writer) {
      CHECK(want[37]==1 && want[38]==NO_T6);
      writers++;
    } else CHECK(!tag && !want[38]);
    modes[p.profile.bounded]|=1u<<(4*cmd[56]+2*cmd[57]+cmd[58]);
    for (unsigned i=0;i<128;i++) if (t.row[i][ACTIVE]) seen[p.rom[i][OP]]++;
    controls(c,&p,tag);
  }
  CHECK(feof(f) && !ferror(f) && !fclose(f));
  CHECK(rows==6730 && valid==6359 && refused==371 && writers==5963);
  CHECK(stops[1]==1124 && stops[2]==323 && modes[0]==255 && modes[1]==255);
  for (unsigned i=0;i<9;i++) CHECK(seen[i]);
  printf("S8 %u satisfied, %u refusals, %u writers closed, %u Occupied, %u Full, %u mutations rejected\n",
         valid,refused,writers,stops[1],stops[2],flips);
  air_release(&a);
  return 0;
}
