/* PDF pages 1 to 8. Encode the independent S4/S5 results and T1
   observations for both clients. None of this code links into Wasm. */
#include "corpus.h"
#include "client.h"
#include "keccak.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"corpus at %d, row %u: %s\n",__LINE__,rows,#x); exit(1); } } while (0)
static FILE *file;
static unsigned rows, rings, linear, negatives, views, writers, occupied, full;
static unsigned char input[COMMAND_MAX+1], store[FIXTURE_MAX], want[OUTPUT_MAX], got[OUTPUT_MAX];

static void count(unsigned char **b, size_t n) {
  CHECK(n<65536);
  *(*b)++=(unsigned char)(n>>8);
  *(*b)++=(unsigned char)n;
}

static void scalar(unsigned char **b, U256 x) {
  word_store(*b,x);
  *b+=32;
}

static void image(unsigned char **b, const Raw *r) {
  memcpy(*b,r->root,48);
  *b+=48;
  count(b,r->used);
  count(b,r->head);
  count(b,r->count);
  for (size_t i=0;i<r->used;i++) {
    scalar(b,r->entry[i].key);
    scalar(b,r->entry[i].value);
  }
  unsigned n=0;
  for (unsigned i=0;i<256;i++) n+=r->cell[i].present!=0;
  count(b,n);
  for (unsigned i=0;i<256;i++) if (r->cell[i].present) {
    *(*b)++=(unsigned char)i;
    scalar(b,r->cell[i].data);
  }
}

static void reply(unsigned char **b, const Proposal *q, int external) {
  unsigned char *n=(*b)++;
  if (external && q->policy==NEED_T6) *(*b)++=130;
  else {
    *(*b)++=(unsigned char)q->stop;
    if (!q->stop) {
      Datum a=q->reply;
      if (a.type>=D_OPT_NAT) *(*b)++=(unsigned char)a.present;
      if (a.type==D_NAT || a.type==D_WORD || a.present) scalar(b,a.data);
    }
  }
  *n=(unsigned char)(*b-n-1);
}

static void block(const unsigned char *b, size_t n) {
  CHECK(n<65536 && putc((int)(n>>8),file)!=EOF && putc((int)(n&255),file)!=EOF);
  CHECK(fwrite(b,1,n,file)==n);
}

static void compare(size_t a, size_t b, size_t n) {
  CHECK(a<=sizeof input && b<=sizeof store && n<=sizeof want);
  unsigned char old[FIXTURE_MAX], request[COMMAND_MAX+1];
  memcpy(old,store,b);
  memcpy(request,input,a);
  size_t z=client_run(input,a,store,b,got);
  if (z!=n || memcmp(want,got,n)) {
    size_t i=0;
    while (i<n && i<z && want[i]==got[i]) i++;
    fprintf(stderr,"byte %zu want %zu (%u) got %zu (%u)\n",i,n,i<n?want[i]:0,z,i<z?got[i]:0);
    CHECK(0);
  }
  CHECK(!memcmp(old,store,b) && !memcmp(input,request,a));
  block(input,a);
  block(store,b);
  block(want,n);
  rows++;
}

void vector(Profile p, const unsigned char *call, size_t length, const Raw *r,
            const Proposal *q, const unsigned char *id, const Asm *runtime, unsigned why) {
  if (!file) {
    file=fopen("build/client.cases","wb");
    CHECK(file);
  }
  memset(input,0,124);
  memcpy(input,"DKC\1",4);
  input[35]=7;
  input[55]=42;
  instance_bytes(p,input+56);
  if (runtime) keccak256(runtime->code,runtime->size,input+92);
  CHECK(length<=sizeof input-124);
  memcpy(input+124,call,length);
  memcpy(store,input,124);
  unsigned char *b=store+124;
  image(&b,r);
  size_t a=length+124, k=(size_t)(b-store);
  if (why) {
    want[0]=(unsigned char)why;
    compare(a,k,1);
    negatives++;
    return;
  }
  if (runtime) rings++; else linear++;
  if (q->policy==NEED_T6) writers++; else views++;
  if (q->stop==D_OCCUPIED) occupied++;
  if (q->stop==D_FULL) full++;
  memcpy(want,"DKO\1",4);
  memcpy(want+4,id,32);
  want[36]=(unsigned char)p.types.result;
  unsigned char *w=want+37;
  reply(&w,q,1);
  reply(&w,q,0);
  image(&w,&q->after);
  ModelState state;
  Diag d;
  diag_init(&d);
  CHECK(abstract_state(p,&q->after,&state,&d));
  count(&w,state.count);
  for (size_t i=0;i<state.count;i++) {
    scalar(&w,state.map[i].key);
    scalar(&w,state.map[i].value);
  }
  count(&w,state.length);
  for (size_t i=0;i<state.length;i++) scalar(&w,state.queue[i]);
  compare(a,k,(size_t)(w-want));
  if (rings==1 && runtime) {
    want[0]=133;
    const unsigned offsets[]={0,3,35,55,56,57,58,59,60,91,92,123};
    for (unsigned i=0;i<sizeof offsets/sizeof offsets[0];i++) {
      store[offsets[i]]^=1;
      compare(a,k,1);
      store[offsets[i]]^=1;
    }
    input[123]^=1;
    store[123]^=1;
    compare(a,k,1);
    input[123]^=1;
    store[123]^=1;
    want[0]=129;
    store[171]^=1;
    compare(a,k,1);
    store[171]^=1;
    want[0]=k==180?134:129;
    compare(a,k-1,1);
    want[0]=129;
    store[k]=0;
    compare(a,k+1,1);
    store[172]=255;
    compare(a,k,1);
    store[172]=0;
    negatives+=17;
  }
}

void linear_vector(Profile p, const ModelCode *code, const Raw *r, const Proposal *q) {
  Frame f;
  Diag d;
  diag_init(&d);
  CHECK(wire_linear_fixture(p,code,r->root,&f,&d));
  unsigned char message[WIRE_MAX+8]={'D','K','P'}, digest[32];
  memcpy(message+3,f.b,4);
  memcpy(message+7,f.b+52,f.n-52);
  keccak256(message,f.n-45,digest);
  vector(p,f.b,f.n,r,q,digest,NULL,q?0:RESOURCE);
}

/* PDF pages 2 to 6. The host bounds are independent of Full.
   Include all spare cells, a present zero and the last linear head. */
static void linear_limits(void) {
  Profile p={{D_NAT,D_WORD,D_WORD,D_OPT_WORD},0,0};
  Raw r={.used=128,.head=128,.count=128};
  for (unsigned i=0;i<128;i++) {
    u256_from_u64(&r.entry[i].key,i);
    u256_from_u64(&r.entry[i].value,255-i);
  }
  for (unsigned i=0;i<256;i++) {
    r.cell[i].present=1;
    u256_from_u64(&r.cell[i].data,i^128u);
  }
  Diag d;
  diag_init(&d);
  ModelCode c;
  Proposal q;
  ModelState s;
  Decision expected;
  storage_root(p,&r,r.root);
  CHECK(abstract_state(p,&r,&s,&d));
  CHECK(model_direct(p,T_PEEK,NULL,0,&c,&d));
  CHECK(model_preflight(p,&c,&s,&expected,&d));
  CHECK(execute(p,&c,&r,r.root,&q,&d));
  CHECK(!q.stop && q.reply.present && expected.value.present &&
        !u256_cmp(&q.reply.data,&expected.value.data) && !memcmp(&q.after,&r,sizeof r));
  linear_vector(p,&c,&r,&q);
  r=(Raw){.head=255,.count=1};
  r.cell[255].present=1;
  storage_root(p,&r,r.root);
  CHECK(model_direct(p,T_DEQ,NULL,0,&c,&d));
  CHECK(execute(p,&c,&r,r.root,&q,&d));
  CHECK(!q.stop && q.reply.present && !q.after.cell[255].present &&
        q.after.head==256 && !q.after.count);
  linear_vector(p,&c,&r,&q);
  r=q.after;
  CHECK(model_direct(p,T_PEEK,NULL,0,&c,&d));
  CHECK(execute(p,&c,&r,r.root,&q,&d));
  CHECK(!q.stop && !q.reply.present && !memcmp(&q.after,&r,sizeof r));
  linear_vector(p,&c,&r,&q);
  p.types.result=D_UNIT;
  Datum item={.type=D_WORD};
  CHECK(model_direct(p,T_ENQ,&item,1,&c,&d));
  CHECK(!execute(p,&c,&r,r.root,&q,&d) && !strcmp(d.code,"MODEL_LIMIT"));
  linear_vector(p,&c,&r,NULL);
}

void finish_vectors(void) {
  linear_limits();
  CHECK(file && !ferror(file) && !fclose(file));
  CHECK(rings>=3171 && linear>=3188 && views>=396 && writers>=5963);
  CHECK(occupied>=1124 && full>=323 && negatives>=371);
  CHECK(rows==rings+linear+negatives);
  printf("S6: %u vectors, %u T1, %u linear, %u refused, %u views, %u writers, %u Occupied, %u Full\n",
         rows,rings,linear,negatives,views,writers,occupied,full);
}
