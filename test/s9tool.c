/* T4 comparisons. PDF pages 1 to 8. Only deterministic offline data. */
#include "stark.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#if defined(__APPLE__) || defined(__linux__)
#include <sys/resource.h>
#endif
typedef AirByte B;
static unsigned row, negative, closed;
#define CHECK(c) do { if (!(c)) { fprintf(stderr,"S9 row %u line %d failed %s\n",row,__LINE__,#c); exit(1); } } while (0)
static FILE *cases;
static long at, end, flip=-1;
static Air blocks;
static AirTrace trace;
static Statement s;
static Raw raw;
static B cmd[COMMAND_MAX+1], fixture[FIXTURE_MAX], observed[OUTPUT_MAX], client[OUTPUT_MAX], seed[48];
static AirCall call;
static unsigned ranks, cells;
static size_t output_size;
static long first_get, last_get;
static unsigned replays;
int sat_check(const Air *, AirCall, const Statement *, const AirTrace *);
int t4_read(B *data, unsigned n) {
  if (!n) return at==end;
  if (end-at<(long)n || fread(data,1,n,cases)!=n) return 0;
  if (flip>=at && flip-at<(long)n) data[flip-at]^=1;
  at+=n;
  return 1;
}
int t4_write(const B *b, unsigned n) { return fwrite(b,1,n,cases)==n; }
static void blob(const B *b, unsigned n) {
  CHECK(n<65536 && fputc(n>>8,cases)!=EOF && fputc(n&255,cases)!=EOF && t4_write(b,n));
}
static int verify(long start, long stop, long change) {
  CHECK(!fseek(cases,start,SEEK_SET));
  at=start;
  end=stop;
  flip=change;
  return t4_run(T4_VERIFY,call,&s,NULL,ranks,cells,NULL)==0;
}
/* A caller of the C interface can bypass the snapshot reader. No proof
   bytes may leave the prover for a noncanonical initial image. */
static void bad_input(void) {
  long pos=ftell(cases);
  Raw other=raw;
  other.cell[255].data.limb[3]=1;
  CHECK(t4_run(T4_FIXTURE,call,&s,&other,ranks,cells,seed)==T4_INVALID);
  other=raw;
  other.entry[127].key.limb[1]=1;
  CHECK(t4_run(T4_FIXTURE,call,&s,&other,ranks,cells,seed)==T4_INVALID);
  other=raw;
  other.root[0]^=1;
  CHECK(t4_run(T4_FIXTURE,call,&s,&other,ranks,cells,seed)==T4_INVALID);
  CHECK(t4_run(T4_FIXTURE,call,&s,&raw,129,0,seed)==T4_RANGE);
  CHECK(t4_run(T4_FIXTURE,call,&s,&raw,0,257,seed)==T4_RANGE);
  CHECK(t4_run(T4_VERIFY,call,&s,&raw,0,0,NULL)==T4_INVALID);
  CHECK(t4_run(T4_VERIFY,call,&s,NULL,0,0,seed)==T4_INVALID);
  CHECK(ftell(cases)==pos);
}
static void vectors(unsigned n, unsigned m, const B *want, unsigned expected) {
  row++;
  call=(AirCall){cmd,n};
  size_t length;
  CHECK(!air_witness(call,fixture,m,&trace,&s,observed,&length));
  CHECK(sat_check(&blocks,call,&s,&trace));
  CHECK(client_run(cmd,n,fixture,m,client)==length && !memcmp(client,observed,length));
  output_size=length;
  if (want) CHECK(length==expected && !memcmp(client,want,length));
  CHECK(t4_snapshot(call,fixture,m,&raw));
  AirCode code;
  CHECK(air_decode(call,&code));
  if (code.writer) {
    CHECK(client[37]==1 && client[38]==NO_T6);
    closed++;
  }
  CHECK(t4_run(T4_PROVE,call,&s,&raw,ranks,cells,NULL)==T4_ENTROPY);
  CHECK(t4_run(T4_FIXTURE,call,&s,&raw,ranks,cells,NULL)==T4_ENTROPY);
  for (unsigned i=0;i<48;i++) seed[i]=(B)(row+17*i);
  long before=ftell(cases);
  CHECK(before>=0 && t4_run(T4_PROVE,call,&s,&raw,ranks,cells,seed)==T4_ENTROPY);
  CHECK(ftell(cases)==before);
  if (row==1) bad_input();
  blob(cmd,n);
  blob(fixture,m);
  blob(s.bytes,(unsigned)s.size);
  blob(client,(unsigned)length);
  B shape[]={(B)ranks,(B)(cells>>8),(B)cells};
  CHECK(t4_write(shape,3) && t4_write(seed,48));
  CHECK(t4_write(seed,4));
  long start=ftell(cases);
  clock_t t=clock();
  unsigned err=t4_run(T4_FIXTURE,call,&s,&raw,ranks,cells,seed);
  if (err) fprintf(stderr,"prove refused %u\n",err);
  CHECK(!err);
  long stop=ftell(cases);
  CHECK(stop-start>T4_HEADER && stop-start<2147483647);
  unsigned size=(unsigned)(stop-start);
  B count[]={(B)(size>>24),(B)(size>>16),(B)(size>>8),(B)size};
  CHECK(!fseek(cases,start-4,SEEK_SET) && t4_write(count,4));
  clock_t v=clock();
  CHECK(verify(start,stop,-1));
  printf("T4 %u selector %u result %u size %u prove %.3f verify %.3f CPU s\n",
         row,cmd[127],client[39+client[37]],size,
         (double)(v-t)/CLOCKS_PER_SEC,(double)(clock()-v)/CLOCKS_PER_SEC);
  fflush(stdout);
  if (row==21) {
    first_get=start;
    last_get=stop;
  } else if (row>=22 && row<=26) {
    /* Both pairs passed the decoder and S8. Swap only the proof. */
    CHECK(!verify(first_get,last_get,-1));
    replays++;
  }
  if (row==1) {
    const unsigned bad[]={0,1,2,3,4,5,6,7,8,56,88,120,376,408,456,504,552,T4_HEADER};
    for (unsigned j=0;j<sizeof bad/sizeof bad[0];j++) {
      CHECK(!verify(start,stop,start+bad[j]));
      negative++;
    }
    CHECK(!verify(start,start,-1) && !verify(start,stop-1,-1) && !verify(start,stop+1,-1));
    unsigned pos=0;
    for (unsigned j=0;j<13;j++) {
      unsigned z=s.bytes[pos+2]*256+s.bytes[pos+3];
      unsigned b=pos+4+(z?z-1:0);
      s.bytes[b]^=1;
      CHECK(!verify(start,stop,-1));
      s.bytes[b]^=1;
      pos+=4+z;
      negative++;
    }
    CHECK(pos==s.size);
    cmd[128]^=1;
    CHECK(!verify(start,stop,-1));
    cmd[128]^=1;
    cmd[127]^=1;
    CHECK(!verify(start,stop,-1));
    cmd[127]^=1;
  }
  CHECK(!verify(start,stop,stop-1));
  s.bytes[s.size-1]^=1;
  CHECK(!verify(start,stop,-1));
  s.bytes[s.size-1]^=1;
  CHECK(!fseek(cases,stop,SEEK_SET));
  CHECK(client_run(cmd,n,fixture,m,client)==length && !memcmp(client,observed,length));
}
static unsigned chunk(FILE *f, B *b, unsigned cap) {
  int a=fgetc(f);
  if (a==EOF) return 0;
  int low=fgetc(f);
  CHECK(low>=0);
  unsigned n=a*256+low;
  CHECK(n && n<=cap && fread(b,1,n,f)==n);
  return n;
}
static void common(void) {
  FILE *f=fopen("build/client.cases","rb");
  CHECK(f);
  unsigned found=0,n;
  static B want[OUTPUT_MAX];
  while ((n=chunk(f,cmd,sizeof cmd))) {
    unsigned m=chunk(f,fixture,sizeof fixture), z=chunk(f,want,sizeof want);
    if (m!=180 || z<=1 || n<176 || cmd[127]!=1 || !cmd[59]) continue;
    unsigned i=4*cmd[56]+2*cmd[57]+cmd[58];
    if (found&(1u<<i)) continue;
    if (memcmp(fixture+172,"\0\0\0\0\0\0\0\0",8)) continue;
    vectors(n,m,want,z);
    found|=1u<<i;
  }
  CHECK(!ferror(f) && !fclose(f));
  CHECK(found==255);
}
/* Prefix builder. These tests operate on one ring with C=1 unless
   noted. Every program goes through the same public decoder. */
static unsigned next, m;
static Profile profile;
static void begin(unsigned cap, unsigned selector) {
  memset(cmd,0,sizeof cmd);
  memcpy(cmd,"DKC\1",4);
  cmd[35]=7;
  cmd[55]=42;
  Profile pr={{D_NAT,D_NAT,D_NAT,D_UNIT},!!cap,cap};
  profile=pr;
  instance_bytes(pr,cmd+56);
  if (cap) memcpy(cmd+92,runtime_id[cap-1],32);
  memcpy(cmd+124,"DK\1",3);
  cmd[127]=(B)selector;
  memset(&raw,0,sizeof raw);
  storage_root(pr,&raw,cmd+128);
  memcpy(fixture,cmd,124);
  memcpy(fixture+124,cmd+128,48);
  memset(fixture+172,0,8);
  m=180;
  next=177;
  ranks=cells=0;
}
static void length_at(unsigned pos) {
  unsigned len=next-pos-5;
  cmd[pos+3]=(B)(len>>8);
  cmd[pos+4]=(B)len;
}
static void literal(unsigned v) {
  cmd[next]=2;
  cmd[next+32]=(B)v;
  next+=33;
}
static void local(unsigned i) { cmd[next+4]=(B)i; next+=5; }
static unsigned request(unsigned op) {
  unsigned pos=next;
  cmd[next]=1;
  cmd[next+5]=(B)op;
  next+=6;
  return pos;
}
static void finish(unsigned id) {
  unsigned pos=next;
  next+=5;
  if (id==255) cmd[next++]=1;
  else local(id);
  length_at(pos);
}
static void repeated(unsigned start, unsigned busy) {
  begin(1,0);
  cmd[176]=D_OPT_NAT;
  unsigned push=0,put=0;
  if (start) { push=request(131); literal(0); }
  if (busy) { put=request(1); literal(7); literal(42); }
  unsigned pop=request(4), split=next;
  cmd[next]=2;
  next+=5;
  local(0);
  finish(0);
  unsigned lookup=request(0);
  literal(7);
  unsigned guarded=request(129);
  literal(7);
  local(1);
  unsigned erase=request(2);
  literal(7);
  finish(4);
  length_at(erase);
  length_at(guarded);
  length_at(lookup);
  length_at(split);
  length_at(pop);
  if (busy) length_at(put);
  if (start) length_at(push);
  vectors(next,m,NULL,0);
  CHECK(client[39+client[37]]==busy);
}
static void more(void) {
  for (unsigned op=3;op<=7;op++) if (op!=4) {
    begin(1,op);
    vectors(op==3?208:176,m,NULL,0);
  }
  repeated(0,0);
  repeated(1,0);
  repeated(1,1);
  begin(1,0);
  unsigned put=request(1);
  literal(0); literal(0);
  unsigned get=request(0);
  literal(0);
  unsigned a=request(131);
  literal(10);
  unsigned b=request(131);
  literal(20);
  finish(255);
  length_at(b); length_at(a); length_at(get); length_at(put);
  vectors(next,m,NULL,0);
  CHECK(client[39+client[37]]==2);
  begin(0,6);
  vectors(176,m,NULL,0);
  /* A private starting head at the wrap point. */
  begin(2,0);
  Profile pr={{D_NAT,D_NAT,D_NAT,D_UNIT},1,2};
  raw.head=1;
  storage_root(pr,&raw,cmd+128);
  memcpy(fixture+124,cmd+128,48);
  fixture[175]=1;
  a=request(131); literal(42);
  b=request(4);
  finish(255);
  length_at(b); length_at(a);
  vectors(next,m,NULL,0);
  begin(1,2);
  ranks=1;
  vectors(240,m,NULL,0);
  begin(1,4);
  cells=1;
  vectors(208,m,NULL,0);
}
/* Encode the expected image from the chosen bindings and cells.
   Use no client payload or trace fields as the expected value. */
static unsigned short_value(B *out, unsigned v) {
  out[0]=(B)(v>>8);
  out[1]=(B)v;
  return 2;
}
static unsigned map_bytes(B *out, const Raw *r) {
  for (unsigned i=0;i<r->used;i++) {
    word_store(out+64*i,r->entry[i].key);
    word_store(out+64*i+32,r->entry[i].value);
  }
  return 64*(unsigned)r->used;
}
static unsigned image_bytes(B *out, const Raw *r) {
  storage_root(profile,r,out);
  short_value(out+48,(unsigned)r->used);
  short_value(out+50,(unsigned)r->head);
  short_value(out+52,(unsigned)r->count);
  unsigned z=54+map_bytes(out+54,r), n=0;
  for (unsigned i=0;i<256;i++) if (r->cell[i].present) {
    out[z+2+33*n]=(B)i;
    word_store(out+z+3+33*n,r->cell[i].data);
    n++;
  }
  short_value(out+z,n);
  return z+2+33*n;
}
static void supply(void) {
  memcpy(fixture,cmd,RECORD);
  m=RECORD+image_bytes(fixture+RECORD,&raw);
  memcpy(cmd+128,fixture+RECORD,48);
}
static void writer_result(unsigned tag, int option, const U256 *item, const Raw *image) {
  static B expected[OUTPUT_MAX];
  unsigned z=0;
  expected[z++]=1;
  expected[z++]=NO_T6;
  expected[z++]=(B)(1+option+(item?32:0));
  expected[z++]=(B)tag;
  if (option) expected[z++]=!!item;
  if (item) {
    word_store(expected+z,*item);
    z+=32;
  }
  z+=image_bytes(expected+z,image);
  z+=short_value(expected+z,(unsigned)image->used);
  z+=map_bytes(expected+z,image);
  z+=short_value(expected+z,(unsigned)image->count);
  for (unsigned i=0;i<image->count;i++) {
    unsigned slot=(unsigned)image->head+i;
    if (profile.capacity) slot%=(unsigned)profile.capacity;
    word_store(expected+z,image->cell[slot].data);
    z+=32;
  }
  CHECK(output_size==37+z && !memcmp(expected,client+37,z));
}
static void paired_calls(void) {
  /* Change one argument, chain, address or current root. Finally
     express the same get as a program with its own identity. */
  for (unsigned i=0;i<6;i++) {
    begin(2,i==5?0:1);
    if (i==2) cmd[35]^=1;
    if (i==3) cmd[55]^=1;
    if (i==4) raw.head=1;
    supply();
    if (i==5) {
      cmd[176]=D_OPT_NAT;
      unsigned get=request(0);
      literal(7);
      finish(0);
      length_at(get);
      vectors(next,m,NULL,0);
    } else {
      cmd[207]=(B)(i==1?8:7);
      vectors(208,m,NULL,0);
    }
  }
}
static unsigned split_option(void) {
  unsigned split=next;
  cmd[next]=2;
  next+=5;
  local(0);
  return split;
}
static void unused_arm(void) {
  /* Only the other arm can write. An abort in it must still fail. */
  begin(1,0);
  unsigned get=request(0);
  literal(7);
  unsigned split=split_option();
  finish(255);
  unsigned erase=request(2);
  literal(7);
  finish(255);
  length_at(erase);
  length_at(split);
  length_at(get);
  vectors(next,m,NULL,0);
  writer_result(0,0,NULL,&raw);
  cmd[erase]=3;
  AirCode code;
  CHECK(!air_decode(call,&code));
  CHECK(client_run(cmd,next,fixture,m,client)==1 && client[0]==BAD_INPUT);
  CHECK(t4_run(T4_FIXTURE,call,&s,&raw,ranks,cells,seed)==T4_INVALID);
}
/* PDF page 7. Use the identity conversion. Return the original
   option and keep the binding on success. */
static void archive(unsigned present, unsigned busy) {
  begin(1,0);
  cmd[176]=D_OPT_NAT;
  if (present) {
    cells=1;
    ranks=busy?1:2;
    raw.count=raw.used=1;
    raw.cell[0].present=1;
    raw.cell[0].data.limb[0]=~0ULL;
    raw.cell[0].data.limb[1]=42;
    raw.cell[0].data.limb[3]=1ULL<<63;
    if (busy) raw.entry[0].key.limb[0]=7;
    else raw.entry[0].key.limb[3]=1;
    supply();
  }
  Raw wanted=raw;
  if (present && !busy) {
    wanted.used=2;
    wanted.entry[1]=raw.entry[0];
    memset(&wanted.entry[0],0,sizeof wanted.entry[0]);
    wanted.entry[0].key.limb[0]=7;
    wanted.entry[0].value=raw.cell[0].data;
    wanted.count=0;
    memset(&wanted.cell[0],0,sizeof wanted.cell[0]);
  }
  unsigned pop=request(4), split=split_option();
  finish(0);
  unsigned put=request(129);
  literal(7);
  local(0);
  finish(2);
  length_at(put);
  length_at(split);
  length_at(pop);
  vectors(next,m,NULL,0);
  writer_result(busy, !busy, present && !busy ? &raw.cell[0].data : NULL,&wanted);
  if (present) {
    Raw bad=raw;
    bad.cell[0].data.limb[1]++;
    CHECK(t4_run(T4_FIXTURE,call,&s,&bad,ranks,cells,seed)==T4_INVALID);
    CHECK(t4_run(T4_FIXTURE,call,&s,&raw,0,cells,seed)==T4_RANGE);
    CHECK(t4_run(T4_FIXTURE,call,&s,&raw,ranks,0,seed)==T4_RANGE);
  }
}
static void private_stops(void) {
  begin(1,0);
  raw.count=raw.cell[0].present=cells=1;
  supply();
  unsigned put=request(1);
  literal(7);
  literal(42);
  unsigned push=request(131);
  literal(5);
  finish(255);
  length_at(push);
  length_at(put);
  vectors(next,m,NULL,0);
  writer_result(2,0,NULL,&raw);
  /* Equal direct put of a present zero. */
  begin(1,2);
  raw.used=ranks=1;
  supply();
  vectors(240,m,NULL,0);
  writer_result(0,0,NULL,&raw);
}
static void arithmetic(void) {
  Fp a={{~0ULL,~0ULL,~0ULL,0x07ffffffffffffffULL}},b={{0}};
  for (unsigned i=0;i<32;i++) {
    b=fp_add(fp_add(a,b),a);
    Fp x=fp_mul(a,b),y=t4_product(a,b);
    CHECK(!memcmp(&x,&y,sizeof x));
    a=fp_add(x,b);
  }
}
/* O6, PDF pages 1, 4 to 8. All programs have the same record and
   resource bounds. Only the two optional transactions change the head.
   Keep these vectors separate from the S9 and S11 reference files. */
static void profile_cases(int writes) {
  const U256 item={{63,0,0,0}};
  for (unsigned key=17;key<=18;key++) {
    begin(2,0);
    cmd[176]=D_OPT_NAT;
    unsigned get=request(0); literal(key);
    unsigned erase=request(2); literal(key);
    finish(1);
    length_at(erase); length_at(get);
    vectors(next,m,NULL,0);
    writer_result(0,1,NULL,&raw);
  }
  /* Read a tentative insertion before removing it. */
  begin(2,0);
  cmd[176]=D_OPT_NAT;
  unsigned put=request(1); literal(17); literal(63);
  unsigned get=request(0); literal(17);
  unsigned erase=request(2); literal(17);
  finish(1);
  length_at(erase); length_at(get); length_at(put);
  vectors(next,m,NULL,0);
  writer_result(0,1,&item,&raw);

  /* Both components have tentative edits before either stop. */
  for (unsigned stop=1;stop<=2;stop++) {
    begin(2,0);
    put=request(1); literal(17); literal(63);
    unsigned push=request(131); literal(63);
    if (stop==1) {
      unsigned guard=request(129); literal(17); literal(9);
      finish(255); length_at(guard);
    } else {
      unsigned again=request(131); literal(63);
      unsigned extra=request(131); literal(9);
      finish(255); length_at(extra); length_at(again);
    }
    length_at(push); length_at(put);
    vectors(next,m,NULL,0);
    writer_result(stop,0,NULL,&raw);
  }
  /* This fixture takes the read arm. Its other arm can write. */
  begin(2,0);
  get=request(0); literal(18);
  unsigned split=split_option();
  finish(255);
  put=request(1); literal(19); literal(64);
  finish(255); length_at(put); length_at(split); length_at(get);
  vectors(next,m,NULL,0);
  writer_result(0,0,NULL,&raw);

  if (!writes) return;
  /* The abstract queue is empty after each transaction. The raw
     head moves to slot one, then wraps to zero on the next call. */
  for (unsigned head=0;head<2;head++) {
    begin(2,0);
    raw.head=head;
    supply();
    cmd[176]=D_OPT_NAT;
    unsigned push=request(131); literal(63+head);
    unsigned pop=request(4);
    finish(0); length_at(pop); length_at(push);
    vectors(next,m,NULL,0);
    Raw expected={0};
    expected.head=1-head;
    U256 value={{63+head,0,0,0}};
    writer_result(0,1,&value,&expected);
  }
}

int main(int argc, char **argv) {
  int writes=argc==2 && !strcmp(argv[1],"--profile-write");
  int fixed=writes || (argc==2 && !strcmp(argv[1],"--profile"));
  if (!fixed && argc!=1) return 2;
  arithmetic();
  CHECK(air_emit(&blocks));
  if (fixed) {
    const char *tmp=writes?"build/profile-write.cases.tmp":"build/profile.cases.tmp";
    const char *dest=writes?"build/profile-write.cases":"build/profile.cases";
    cases=fopen(tmp,"w+b");
    CHECK(cases);
    profile_cases(writes);
    CHECK(row==(writes?8u:6u) && closed==row);
    CHECK(!fclose(cases) && !rename(tmp,dest));
    air_release(&blocks);
    printf("O6 T4 proofs %u, writers closed %u, missing entropy refused\n",row,closed);
    return 0;
  }
  cases=fopen("build/stark.cases.tmp","w+b");
  CHECK(cases);
  common();
  more();
  paired_calls();
  unused_arm();
  archive(0,0);
  archive(1,0);
  archive(1,1);
  private_stops();
  CHECK(row==32 && closed==15 && replays==5);
  CHECK(!fclose(cases));
  CHECK(!rename("build/stark.cases.tmp","build/stark.cases"));
  air_release(&blocks);
  printf("S9 vectors %u, writers closed %u, changes %u\n",row,closed,negative);
  printf("S9 matched call and statement replays rejected %u\n",replays);
#if defined(__APPLE__) || defined(__linux__)
  struct rusage usage;
  CHECK(!getrusage(RUSAGE_SELF,&usage));
#if defined(__APPLE__)
  printf("S9 native peak RSS %ld bytes\n",usage.ru_maxrss);
#else
  printf("S9 native peak RSS %ld KiB\n",usage.ru_maxrss);
#endif
#endif
  return 0;
}
