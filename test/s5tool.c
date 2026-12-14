/* Reuse every accepted S4 fixture, including stops and writer policy. */
#include "storage.h"
#include "docket_evm.h"
void compare_ring(Profile, const ModelCode *, const Raw *, const Proposal *);
#ifdef DOCKET_S6
#include "corpus.h"
#endif
void runtime_summary(void);
void target_examples(void);
#include "keccak.h"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

static unsigned cases, checks;
#define TEST(e) do { ++checks; if (!(e)) { fprintf(stderr, "S5 line %d case %u: %s\n", __LINE__, cases, #e); exit(1); } } while (0)

static U256 num(size_t n) { U256 v; u256_from_u64(&v, n); return v; }
static int same(Datum a, Datum b) {
  return a.type == b.type && a.present == b.present && !u256_cmp(&a.data, &b.data);
}
void storage_summary(unsigned total) {
  TEST(cases == total && cases == 6278);
  runtime_summary();
#ifdef DOCKET_S6
  finish_vectors();
#endif
  printf("S5 storage: %u S4 comparisons, %u checks\n", cases, checks);
}

void storage_compare(Profile p, const ModelCode *c, const ModelState *s, const Decision *want) {
  Diag d;
  diag_init(&d);
  Raw r, old;
  size_t h = p.bounded ? p.capacity - 1 : 7;
  TEST(realize(p, s, h, &r, &d));
  old = r;
  ModelState a;
  TEST(abstract_state(p, &r, &a, &d) && model_equal(&a, s));
  Proposal q;
  TEST(execute(p, c, &r, r.root, &q, &d));
  TEST(!memcmp(&old, &r, sizeof r));
  TEST(q.policy == want->policy && q.stop == want->stop && same(q.reply, want->value));
  TEST(abstract_state(p, &q.after, &a, &d) && model_equal(&a, &want->state));
  if (q.stop != D_OK || q.policy == READ_ONLY) TEST(!memcmp(&q.after, &old, sizeof old));
  if (p.bounded && p.capacity > MODEL_LIMIT) {
    /* S4 also uses C=129 to separate its local limit from Full.
       Keep the original check and try this tree at the largest T1 ring. */
    static Target denied;
    TEST(!lower_target(p,0,&denied));
    p.capacity=MODEL_LIMIT;
    TEST(realize(p,s,MODEL_LIMIT-1,&r,&d));
    TEST(execute(p,c,&r,r.root,&q,&d));
    TEST(abstract_state(p,&q.after,&a,&d) && model_equal(&a,&want->state));
    TEST(q.stop==want->stop && same(q.reply,want->value));
  }
  if (p.bounded) compare_ring(p, c, &r, &q);
#ifdef DOCKET_S6
  else linear_vector(p,c,&r,&q);
#endif
  ++cases;
}

/* Construct the two occupied paths directly from the byte grammar.
   This oracle has no rank loop, word codec or in-place tree reduction. */
static void branch(unsigned level, unsigned pos, unsigned char *x, const unsigned char *y) {
  unsigned char b[101]={0x44,0x4e};
  b[2]=(unsigned char)level;
  b[3]=(unsigned char)(pos>>8);
  b[4]=(unsigned char)pos;
  memcpy(b+5,x,48);
  memcpy(b+53,y,48);
  keccak384(b,sizeof b,x);
}

static void roots(void) {
  Profile p={{D_WORD,D_NAT,D_WORD,D_OPT_NAT},1,2};
  ModelState s={.count=1,.length=1};
  Diag d;
  diag_init(&d);
  Raw r;
  TEST(realize(p,&s,0,&r,&d));
  unsigned char rank[69]={0x44,0x4c,0,0,1}, cell[37]={0x44,0x4c,1,0,1};
  unsigned char left[48], right[48], vacant[48], digest[48];
  keccak384(rank,sizeof rank,left);
  keccak384(cell,sizeof cell,right);
  keccak384((const unsigned char *)"DE",2,vacant);
  for (unsigned i=1;i<=8;++i) {
    branch(i,0,left,vacant);
    branch(i,256u>>i,right,vacant);
    branch(i,65535,vacant,vacant);
  }
  branch(9,0,left,right);
  unsigned char header[183]={0x44,0x53,1,1,0,1,1};
  header[38]=2;
  header[70]=header[134]=1;
  memcpy(header+135,left,48);
  keccak384(header,sizeof header,digest);
  TEST(!memcmp(r.root,digest,48));
  Datum key={.type=D_WORD};
  ModelCode c;
  Proposal q;
  TEST(model_direct(p,T_GET,&key,1,&c,&d));
  TEST(execute(p,&c,&r,digest,&q,&d) && q.reply.present);
  TEST(!memcmp(&r,&q.after,sizeof r));
  r.root[47]^=1;
  TEST(!execute(p,&c,&r,r.root,&q,&d) && !strcmp(d.code,"REFUSE_STORE"));
  r.root[47]^=1;
  r.entry[0].value=num(1);
  diag_init(&d);
  TEST(!execute(p,&c,&r,digest,&q,&d) && !strcmp(d.code,"REFUSE_STORE"));
  r.entry[0].value=num(0);
  p.capacity=1;
  diag_init(&d);
  TEST(!execute(p,&c,&r,digest,&q,&d) && !strcmp(d.code,"REFUSE_STORE"));
}

void storage_examples(void) {
  roots();
  target_examples();
  unsigned char hash[48];
  keccak384(NULL, 0, hash);
  static const unsigned char empty[48] = {
    0x2c,0x23,0x14,0x6a,0x63,0xa2,0x9a,0xcf,0x99,0xe7,0x3b,0x88,0xf8,0xc2,0x4e,0xaa,
    0x7d,0xc6,0x0a,0xa7,0x71,0x78,0x0c,0xcc,0x00,0x6a,0xfb,0xfa,0x8f,0xe2,0x47,0x9b,
    0x2d,0xd2,0xb2,0x13,0x62,0x33,0x74,0x41,0xac,0x12,0xb5,0x15,0x91,0x19,0x57,0xff
  };
  TEST(!memcmp(hash, empty, 48));
  Profile p = {{D_NAT,D_NAT,D_NAT,D_OPT_NAT},0,0};
  ModelState s = {.length=2};
  s.queue[0] = num(0);
  s.queue[1] = num(42);
  Raw r;
  Diag d;
  diag_init(&d);
  ModelCode c;
  TEST(model_archive(p, (Datum){.type=D_NAT}, &c, &d));
  TEST(realize(p, &s, 7, &r, &d));
  r.cell[3] = (Cell){1,{{88}}};
  storage_root(p, &r, r.root);
  Proposal q;
  TEST(execute(p, &c, &r, r.root, &q, &d));
  Raw t = r;
  t.used = 1;
  t.head = 8;
  t.count = 1;
  t.cell[7] = (Cell){0};
  storage_root(p, &t, t.root);
  TEST(q.stop == D_OK && q.reply.present && !memcmp(&t, &q.after, sizeof t));
  TEST(memcmp(t.root, r.root, 48));
  r.used = 1;
  storage_root(p, &r, r.root);
  TEST(execute(p, &c, &r, r.root, &q, &d) && q.stop == D_OCCUPIED);
  TEST(!memcmp(&r, &q.after, sizeof r));
  TEST(!execute(p, &c, &r, t.root, &q, &d) && !strcmp(d.code, "STALE_ROOT"));
  r.cell[8] = (Cell){0};
  storage_root(p, &r, r.root);
  diag_init(&d);
  TEST(!execute(p, &c, &r, r.root, &q, &d) && !strcmp(d.code, "REFUSE_STORE"));
}
