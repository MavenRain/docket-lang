/* Run the emitted bytes with an independent subset of the EVM.
   Inspect private memory only here. A writer has no public result. */
#include "docket_evm.h"
#include "keccak.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned runs, high, last, worst, reads, gated, stopped, compared;
#define TEST(e) do { if (!(e)) { fprintf(stderr,"EVM run %u pc %u line %d: %s\n",runs,last,__LINE__,#e); exit(1); } } while (0)
static struct {
  unsigned char mem[EXEC_MEMORY];
  U256 slots[CELLS+2*MODEL_LIMIT];
  size_t off, n;
  unsigned refused;
} vm;

static U256 small(size_t n) { U256 x; u256_from_u64(&x,n); return x; }
static size_t number(U256 x) {
  TEST(!x.limb[1] && !x.limb[2] && !x.limb[3]);
  return x.limb[0];
}

static U256 shift(U256 x, unsigned n, int left) {
  U256 z={{0}};
  if (n >= 256) return z;
  unsigned whole=n/64, bits=n%64;
  for (unsigned i=0;i<4-whole;++i) {
    unsigned j=i+whole;
    if (left) {
      z.limb[j] = x.limb[i] << bits;
      if (bits && i) z.limb[j] |= x.limb[i-1] >> (64-bits);
    } else {
      z.limb[i] = x.limb[j] >> bits;
      if (bits && j<3) z.limb[i] |= x.limb[j+1] << (64-bits);
    }
  }
  return z;
}

static size_t mem_at(U256 x, size_t n) {
  size_t i = number(x);
  TEST(n <= EXEC_MEMORY && i <= EXEC_MEMORY-n);
  return i;
}
static U256 data_at(const unsigned char *b, size_t n, size_t i) {
  unsigned char buf[32] = {0};
  if (i < n) memcpy(buf,b+i,n-i > 32 ? 32 : n-i);
  return word_load(buf);
}

static void run_bytes(const Asm *a, const unsigned char *input, size_t length, unsigned value) {
  ++runs;
  memset(vm.mem,0,sizeof vm.mem);
  vm.n=vm.off=0;
  const unsigned char *b=a->code;
  unsigned sp=0;
  U256 s[32];
  size_t pc=0;
  unsigned loads=0;
  for (unsigned step=1;step<=STEP_CAP;++step) {
    TEST(pc < a->size && sp < 31);
    last=(unsigned)pc;
    unsigned op=b[pc++];
    if (op >= 0x5f && op <= 0x7f) {
      unsigned n=op-0x5f;
      unsigned char t[32]={0};
      TEST(n <= a->size-pc);
      memcpy(t+32-n,b+pc,n);
      s[sp++]=word_load(t);
      pc+=n;
      continue;
    }
    /* Stack checks also run on the whole control graph before execution. */
    if (op == 0x5b) continue;
    if (op == 0x34 || op == 0x36) {
      s[sp++]=small(op == 0x34 ? value : length);
      continue;
    }
    TEST(sp);
    U256 x=s[--sp], z={{0}};
    if (op == 0x80) { s[sp++]=x; s[sp++]=x; continue; }
    if (op == 0x15) { s[sp++]=small(!u256_cmp(&x,&z)); continue; }
    if (op == 0x35) { s[sp++]=data_at(input,length,number(x)); continue; }
    if (op == 0x51) { s[sp++]=word_load(vm.mem+mem_at(x,32)); continue; }
    if (op == 0x54) {
      TEST(number(x) < CELLS+2*MODEL_LIMIT);
      s[sp++]=vm.slots[number(x)]; ++loads;
      continue;
    }
    if (op == 0x56 || op == 0x57) {
      TEST(op == 0x56 || sp);
      if (op == 0x56 || u256_cmp(&s[--sp],&z)) {
        pc=number(x);
        TEST(pc < a->size && b[pc] == 0x5b);
      }
      continue;
    }
    TEST(sp);
    U256 y=s[--sp];
    if (op == 0x52) { word_store(vm.mem+mem_at(x,32),y); continue; }
    if (op == 0x37 || op == 0x39) {
      TEST(sp);
      size_t n=number(s[--sp]), i=number(y), size=op == 0x37 ? length : a->size;
      TEST(i<=size && n<=size-i);
      memcpy(vm.mem+mem_at(x,n),(op == 0x37 ? input : b)+i,n);
      continue;
    }
    if (op == 0xf3 || op == 0xfd) {
      TEST(!sp);
      vm.n=number(y); vm.off=mem_at(x,vm.n); vm.refused=op == 0xfd;
      if (vm.refused && vm.n==1 && vm.mem[vm.off]==BAD_INPUT) TEST(!loads);
      if (step > high) high=step;
      if (loads > worst) worst=loads;
      return;
    }
    switch (op) {
    case 0x01: TEST(u256_add(&z,&x,&y)); break;
    case 0x02: TEST(u256_mul(&z,&x,&y)); break;
    case 0x03: TEST(u256_cmp(&x,&y)>=0 && u256_sub(&z,&x,&y)); break;
    case 0x10: z=small(u256_cmp(&x,&y)<0); break;
    case 0x11: z=small(u256_cmp(&x,&y)>0); break;
    case 0x14: z=small(!u256_cmp(&x,&y)); break;
    case 0x16: case 0x17: case 0x18:
      for (unsigned i=0;i<4;++i)
        z.limb[i]=op == 0x16 ? x.limb[i]&y.limb[i] : op == 0x17 ? x.limb[i]|y.limb[i] : x.limb[i]^y.limb[i];
      break;
    case 0x1b: case 0x1c: z=shift(y,(unsigned)number(x),op == 0x1b); break;
    case 0x20: {
      unsigned char h[32];
      keccak256(vm.mem+mem_at(x,number(y)),number(y),h);
      z=word_load(h); break;
    }
    default: TEST(0);
    }
    s[sp++]=z;
  }
  TEST(0);
}

static void run(const Asm *a, const Frame *f, unsigned value) {
  TEST(f->n <= sizeof f->b);
  run_bytes(a,f->b,f->n,value);
}

static Target target;
static Raw empty;
static Profile current;
#ifdef DOCKET_S6
#include "corpus.h"
static Raw supplied;
#endif

static void select_target(Profile p) {
  if (current.capacity == p.capacity && current.types.key == p.types.key &&
      current.types.item == p.types.item && current.types.value == p.types.value) return;
  TEST(lower_target(p,0,&target));
  current=p;
  ModelState s={0};
  Diag d;
  diag_init(&d);
  TEST(realize(p,&s,0,&empty,&d));
  Frame zero={0};
  run(&target.creation,&zero,0);
  TEST(!vm.refused && vm.n == target.runtime.size &&
       !memcmp(vm.mem+vm.off,target.runtime.code,vm.n));
  run(&target.creation,&zero,1);
  TEST(vm.refused && vm.n == 1 && vm.mem[vm.off] == BAD_INPUT);
}

static void snapshot(const Raw *r) {
#ifdef DOCKET_S6
  supplied=*r;
#endif
  vm.slots[0]=small(r->used);
  vm.slots[1]=small(r->head);
  vm.slots[2]=small(r->count);
  unsigned char x[64]={0};
  for (unsigned i=0;i<48;++i) x[i]=r->root[i]^empty.root[i];
  vm.slots[3]=word_load(x);
  vm.slots[4]=word_load(x+32);
  for (unsigned i=0;i<MODEL_LIMIT;++i) {
    vm.slots[KEYS+2*i]=r->entry[i].key;
    vm.slots[KEYS+2*i+1]=r->entry[i].value;
    vm.slots[CELLS+2*i]=small(r->cell[i].present);
    vm.slots[CELLS+2*i+1]=r->cell[i].data;
  }
}

static void word_at(unsigned pos, U256 want) {
  U256 got=word_load(vm.mem+pos);
  TEST(!u256_cmp(&got,&want));
}
static void reason(unsigned n) {
  TEST(vm.refused && vm.n==1 && vm.mem[vm.off]==n);
}

static void compare_frame(Profile p, const Frame *f, const Frame *canonical, const Raw *r, const Proposal *q) {
  snapshot(r);
  U256 old[CELLS+2*MODEL_LIMIT];
  memcpy(old,vm.slots,sizeof old);
  run(&target.runtime,f,0);
  TEST(!memcmp(old,vm.slots,sizeof old));
  if (q->policy == NEED_T6) {
    reason(NO_T6);
    ++gated;
    if (q->stop != D_OK) ++stopped;
  }
  else {
    ++reads;
    unsigned char reply[34]={0};
    unsigned n=1;
    if (q->reply.type >= D_OPT_NAT) reply[n++]=(unsigned char)q->reply.present;
    if (q->reply.type==D_NAT || q->reply.type==D_WORD || q->reply.present) {
      word_store(reply+n,q->reply.data);
      n+=32;
    }
    TEST(!vm.refused && vm.n==n && !memcmp(vm.mem+vm.off,reply,n));
  }
  unsigned char program[WIRE_MAX+8]={'D','K','P'}, digest[32];
  memcpy(program+3,f->b,4);
  memcpy(program+7,canonical->b+52,canonical->n-52);
  keccak256(program,canonical->n-45,digest);
  TEST(!memcmp(digest,vm.mem+WATCH_ID,32));
  word_at(WATCH_STOP,small(q->stop));
  word_at(WATCH_TYPE,small(q->reply.type));
  word_at(WATCH_TAG,small(q->reply.present));
  word_at(WATCH_DATA,q->reply.data);
  /* Check the entire memory proposal, including zero padding. The two
     root words still name the immutable start snapshot. Derive the
     proposed digest independently from the bytes of the EVM overlay. */
  Raw t={0};
  unsigned char *image=vm.mem+RAW_BASE;
  t.used=number(word_load(image));
  t.head=number(word_load(image+32));
  t.count=number(word_load(image+64));
  TEST(!memcmp(r->root,image+96,48));
  static const unsigned char pad[16]={0};
  TEST(!memcmp(pad,image+144,sizeof pad));
  for (unsigned i=0;i<MODEL_LIMIT;++i) {
    t.entry[i].key=word_load(image+32*(KEYS+2*i));
    t.entry[i].value=word_load(image+32*(KEYS+2*i+1));
    if (i<p.capacity) {
      t.cell[i].present=number(word_load(image+32*(CELLS+2*i)));
      t.cell[i].data=word_load(image+32*(CELLS+2*i+1));
    }
  }
  storage_root(p,&t,t.root);
  TEST(!memcmp(&t,&q->after,sizeof t));
#ifdef DOCKET_S6
  vector(p,f->b,f->n,r,q,digest,&target.runtime,vm.slots,0);
#endif
}

static void check_bytecode(Profile p, const ModelCode *c, const Raw *r, const Proposal *q) {
  Diag d;
  diag_init(&d);
  Frame f;
  select_target(p);
  TEST(wire_program(p,c,r->root,&f,&d));
  compare_frame(p,&f,&f,r,q);
}

void runtime_summary(void) {
  TEST(reads && gated && stopped && compared);
  printf("EVM: %u offline executions, peak %u instructions, %u slot reads\n",runs,high,worst);
  printf("EVM comparisons: %u S4 rings, %u views and %u writers overall, including %u stops\n",
         compared,reads,gated,stopped);
}

void compare_ring(Profile p, const ModelCode *c, const Raw *r, const Proposal *q) {
  check_bytecode(p,c,r,q);
  ++compared;
}

static void reject(const Frame *f, unsigned why) {
  run(&target.runtime,f,0);
  reason(why);
#ifdef DOCKET_S6
  /* The damaged physical words have a separate encoding in T1. */
  if (why==BAD_INPUT || why==RESOURCE ||
      (why==STALE && memcmp(f->b+4,supplied.root,48)))
    vector(current,f->b,f->n,&supplied,NULL,NULL,&target.runtime,NULL,why);
#endif
}

static void direct(Profile p, unsigned op, const Datum *args, size_t n, const Raw *r) {
  Diag d;
  diag_init(&d);
  Frame f, program;
  ModelCode c;
  Proposal q;
  TEST(model_direct(p,op,args,n,&c,&d));
  TEST(execute(p,&c,r,r->root,&q,&d));
  TEST(wire_program(p,&c,r->root,&program,&d));
  TEST(wire_direct(p,op,args,n,r->root,&f,&d));
  select_target(p);
  compare_frame(p,&f,&program,r,&q);
  --f.n; reject(&f,BAD_INPUT);
  f.n+=2; reject(&f,BAD_INPUT);
  --f.n; f.b[51]^=1; reject(&f,STALE);
}

/* Make complete T1 trees outside the one-byte S4 span limit. Each end
   points just after the node. No test below pads a short tree to fit. */
static void header(unsigned char *b, unsigned kind, size_t n) {
  TEST(n>=6 && n<=WIRE_MAX+1);
  b[0]=(unsigned char)kind;
  b[1]=b[2]=0;
  b[3]=(unsigned char)((n-5)>>8);
  b[4]=(unsigned char)(n-5);
}

/* These trees exceed the S4 prefix. All start empty. A valid tree
   returns unit or zero. One has a writer in an unused arm. Compare
   the entire observation, including the unchanged overlay. */
static void run_large(const unsigned char *input, size_t n, int bad, int writer) {
#ifdef DOCKET_S6
  Profile p=current;
  p.types.result=(DataType)input[52];
  if (!bad) {
    Frame f={.n=n};
    TEST(n<=sizeof f.b);
    memcpy(f.b,input,n);
    Proposal q={.after=supplied,.policy=writer?NEED_T6:READ_ONLY};
    q.reply.type=p.types.result;
    compare_frame(p,&f,&f,&supplied,&q);
    return;
  }
  vector(p,input,n,&supplied,NULL,NULL,&target.runtime,NULL,BAD_INPUT);
#else
  (void)bad;
  (void)writer;
#endif
  run_bytes(&target.runtime,input,n,0);
}

static void limit_call(const unsigned char *root, unsigned gets, unsigned sizes, int local,
                       unsigned index, size_t width, int bad) {
  unsigned char input[PREFIX+WIRE_MAX+1]={0x44,0x4b,1,0};
  TEST(width==39*gets+6*sizes+(local ? 10 : 6) && width<=WIRE_MAX+1);
  memcpy(input+4,root,48);
  input[52]=local ? D_NAT : D_UNIT;
  unsigned char *b=input+PREFIX, *end=b+width;
  for (unsigned i=0;i<gets;++i) {
    header(b,1,end-b);
    b[5]=T_GET-1;
    b[6]=2;
    b+=39;
  }
  for (unsigned i=0;i<sizes;++i) {
    header(b,1,end-b);
    b[5]=T_SIZE-1;
    b+=6;
  }
  header(b,0,end-b);
  if (local) b[9]=(unsigned char)index;
  else b[5]=1;
  run_large(input,PREFIX+width,bad,0);
  if (bad) reason(BAD_INPUT);
  else {
    TEST(!vm.refused && vm.n==(local ? 33u : 1u));
    for (size_t i=0;i<vm.n;++i) TEST(!vm.mem[vm.off+i]);
  }
}

/* The first peek is absent. Each none arm contains the next case.
   The final some arm must count even though it cannot run here. */
static void case_limit(const unsigned char *root, unsigned cases, unsigned extra) {
  Frame f={.n=PREFIX+6+16*cases+6+extra,.b={0x44,0x4b,1,0}};
  TEST(f.n<=sizeof f.b);
  memcpy(f.b+4,root,48);
  unsigned char *b=f.b+PREFIX, *end=f.b+f.n;
  header(b,1,end-b);
  b[5]=T_PEEK-1;
  b+=6;
  for (unsigned i=0;i<cases;++i) {
    header(b,2,end-b);
    b+=10;
    end-=6;
    header(end,0,6);
    end[5]=1;
    if (!i && extra) {
      end-=extra;
      header(end,1,extra+6);
      end[5]=extra==6 ? T_SIZE-1 : T_ERASE-1;
    }
  }
  TEST(end-b==6);
  header(b,0,6);
  b[5]=1;
  run_large(f.b,f.n,2*cases+2+(extra!=0)>NODE_MAX,extra==11);
  if (2*cases+2+(extra!=0)>NODE_MAX) reason(BAD_INPUT);
  else if (extra==11) {
    reason(NO_T6);
    f.b[f.n-7]=2; /* Only the payload and peek result are in scope. */
    reject(&f,BAD_INPUT);
  } else TEST(!vm.refused && vm.n==1 && !vm.mem[vm.off]);
}

static void map_bounds(Profile p) {
  ModelState s={.count=MODEL_LIMIT};
  for (unsigned i=0;i<MODEL_LIMIT;++i) {
    s.map[i].key=small(i+1);
    s.map[i].value=small(1000+i);
  }
  Raw r;
  Diag d;
  diag_init(&d);
  TEST(realize(p,&s,0,&r,&d));
  /* One present cell outside the live window must survive a map edit. */
  r.cell[1]=(Cell){1,small(6)};
  storage_root(p,&r,r.root);
  Datum args[2]={{D_NAT,0,small(MODEL_LIMIT)},{.type=D_NAT}};
  direct(p,T_GET,args,1,&r);
  p.types.result=D_UNIT;
  direct(p,T_PUT,args,2,&r);
  args[0].data=small(0);
  direct(p,T_ERASE,args,1,&r);
  Frame f;
  ModelCode c;
  Proposal q;
  TEST(model_direct(p,T_PUT,args,2,&c,&d));
  TEST(wire_program(p,&c,r.root,&f,&d));
  reject(&f,RESOURCE);
  TEST(wire_direct(p,T_PUT,args,2,r.root,&f,&d));
  reject(&f,RESOURCE);
  TEST(!execute(p,&c,&r,r.root,&q,&d));
  diag_init(&d);
  /* An erase frees exactly one rank. Exercise both maximum shifts. */
  args[0].data=small(1);
  direct(p,T_ERASE,args,1,&r);
  TEST(model_direct(p,T_ERASE,args,1,&c,&d));
  TEST(execute(p,&c,&r,r.root,&q,&d) && q.after.used==MODEL_LIMIT-1);
  args[0].data=small(0);
  direct(p,T_PUT,args,2,&q.after);
  snapshot(&r);
  vm.slots[KEYS+2]=vm.slots[KEYS];
  reject(&f,BAD_STORE);
  vm.slots[KEYS+2]=small(0);
  reject(&f,BAD_STORE);
  snapshot(&r);
  vm.slots[CELLS+1]=small(7);
  reject(&f,BAD_STORE);
  /* Both a valid tag and a zero payload can still give a live hole. */
  snapshot(&r);
  vm.slots[2]=small(2);
  reject(&f,BAD_STORE);
}

static void bounds(Profile p) {
  select_target(p);
  snapshot(&empty);
  limit_call(empty.root,0,64,1,63,394,0);
  limit_call(empty.root,0,64,1,64,394,1);
  limit_call(empty.root,0,65,1,63,400,1);
  limit_call(empty.root,38,8,0,0,1536,0);
  limit_call(empty.root,39,1,1,0,1537,1);
  case_limit(empty.root,63,0);
  case_limit(empty.root,63,6);
  case_limit(empty.root,62,11);
  map_bounds(p);
}

void target_examples(void) {
  Diag d;
  diag_init(&d);
  Profile p={{D_NAT,D_NAT,D_NAT,D_UNIT},1,2};
  Raw r;
  ModelState s={0};
  Datum args[2]={{.type=D_NAT},{.type=D_NAT}};
  for (unsigned mask=0;mask<8;++mask) {
    p.types.key = mask&1 ? D_WORD : D_NAT;
    p.types.value = mask&2 ? D_WORD : D_NAT;
    p.types.item = mask&4 ? D_WORD : D_NAT;
    TEST(realize(p,&s,0,&r,&d));
    for (unsigned op=1;op<=7;++op) {
      args[0].type=op==T_ENQ ? p.types.item : p.types.key;
      args[1].type=p.types.value;
      memset(&args[0].data,255,32);
      p.types.result=op==T_GET ? p.types.value+2 :
        op==T_DEQ || op==T_PEEK ? p.types.item+2 : op==T_SIZE ? D_NAT : D_UNIT;
      direct(p,op,args,op==T_PUT ? 2 : op<=T_ENQ ? 1 : 0,&r);
    }
  }
  p.types=(Instance){D_NAT,D_NAT,D_NAT,D_OPT_NAT};
  bounds(p);
  s.length=2;
  s.queue[1]=small(5);
  TEST(realize(p,&s,1,&r,&d));
  /* A direct full enqueue still needs T6. Its program form must use
     the capacity guard. The inverse change on peek is also invalid. */
  Profile push=p;
  push.types.result=D_UNIT;
  Datum item={.type=D_NAT};
  direct(push,T_ENQ,&item,1,&r);
  ModelCode c;
  Frame f;
  TEST(model_direct(push,T_ENQ,&item,1,&c,&d));
  TEST(wire_program(push,&c,r.root,&f,&d));
  f.b[PREFIX+5]^=128;
  reject(&f,BAD_INPUT);
  TEST(model_direct(p,T_PEEK,NULL,0,&c,&d));
  TEST(wire_program(p,&c,r.root,&f,&d));
  f.b[PREFIX+5]^=128;
  reject(&f,BAD_INPUT);
  TEST(model_archive(p,(Datum){.type=D_NAT},&c,&d));
  TEST(wire_program(p,&c,r.root,&f,&d));
  select_target(p);
  snapshot(&r);
  for (size_t i=0;i<f.n;++i) {
    Frame short_call=f;
    short_call.n=i;
    reject(&short_call,BAD_INPUT);
  }
  Frame bad=f;
  bad.b[0]^=1; reject(&bad,BAD_INPUT);
  bad=f; bad.b[52]=D_OPT_WORD; reject(&bad,BAD_INPUT);
  bad=f; bad.b[53]=9; reject(&bad,BAD_INPUT);
  bad=f; bad.b[54]=255; reject(&bad,BAD_INPUT);
  bad=f; bad.b[58]=9; reject(&bad,BAD_INPUT);
  bad=f; bad.b[bad.n-1]=127; reject(&bad,BAD_INPUT);
  bad=f; bad.n++; reject(&bad,BAD_INPUT);
  run(&target.runtime,&f,1); reason(BAD_INPUT);
  vm.slots[CELLS]=small(0); reject(&f,BAD_STORE);
  snapshot(&r); vm.slots[CELLS+2]=small(2); reject(&f,BAD_STORE);
  snapshot(&r); vm.slots[1]=small(2); reject(&f,BAD_STORE);
  snapshot(&r); vm.slots[2]=small(3); reject(&f,BAD_STORE);
  snapshot(&r); vm.slots[0]=small(MODEL_LIMIT+1); reject(&f,BAD_STORE);
  snapshot(&r); vm.slots[KEYS]=small(9); reject(&f,BAD_STORE);
  snapshot(&r); vm.slots[4].limb[0]=1; reject(&f,BAD_STORE);
  snapshot(&r); vm.slots[3].limb[3]^=1; reject(&f,STALE);
  /* Page 8. Carry the same physical proposal through the two-slot trace. */
  s.length=0;
  TEST(realize(p,&s,0,&r,&d));
  const unsigned ops[]={T_ENQ,T_ENQ,T_DEQ,T_ENQ,T_DEQ,T_DEQ};
  const unsigned values[]={10,20,10,30,20,30}, heads[]={0,0,1,1,0,1};
  for (unsigned i=0;i<6;++i) {
    Proposal q;
    unsigned enq=ops[i]==T_ENQ;
    p.types.result=enq ? D_UNIT : D_OPT_NAT;
    Datum item={D_NAT,0,small(values[i])};
    TEST(model_direct(p,ops[i],&item,enq,&c,&d));
    TEST(execute(p,&c,&r,r.root,&q,&d) && q.after.head==heads[i]);
    if (!enq) TEST(q.reply.present && q.reply.data.limb[0]==values[i]);
    check_bytecode(p,&c,&r,&q);
    direct(p,ops[i],&item,enq,&r);
    r=q.after;
  }
}
