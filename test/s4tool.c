/* PDF pages 1 to 4, 7 and 8. Compare complete results on the S2 prefix. */
#include "model.h"
#ifdef DOCKET_S5
void storage_compare(Profile, const ModelCode *, const ModelState *, const Decision *);
void storage_examples(void);
void storage_summary(unsigned);
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned checks, comparisons;
static Diag diag;

static void expect(int ok, int line, const char *what) {
  ++checks;
  if (!ok) {
    fprintf(stderr, "S4 line %d failed: %s after %u comparisons\n", line, what, comparisons);
    diag_print(&diag, stderr);
    exit(1);
  }
}
#define CHECK(x) expect((x), __LINE__, #x)

static U256 number(unsigned x) {
  U256 v = {{0}};
  v.limb[0] = x;
  return v;
}

static Datum val(DataType t, unsigned x) { return (Datum){t, 0, number(x)}; }
static DataType opt(DataType t) { return t == D_NAT ? D_OPT_NAT : D_OPT_WORD; }
static Datum just(DataType t, unsigned x) { return (Datum){opt(t), 1, number(x)}; }
static Datum unit(void) { return val(D_UNIT, 0); }
static int same(Datum x, Datum y) {
  return x.type == y.type && x.present == y.present && !u256_cmp(&x.data, &y.data);
}
static Profile profile(unsigned triple, DataType result, unsigned cap) {
  return (Profile){{triple & 4 ? D_WORD : D_NAT, triple & 2 ? D_WORD : D_NAT,
                    triple & 1 ? D_WORD : D_NAT, result}, cap != 0, cap};
}
static ModelState line(unsigned a, unsigned b) {
  ModelState s = {0};
  s.queue[s.length++] = number(a);
  s.queue[s.length++] = number(b);
  return s;
}
static void put(ModelState *s, unsigned k, unsigned v) {
  CHECK(s->count < MODEL_LIMIT);
  s->map[s->count++] = (Binding){number(k), number(v)};
}

/* This comparison also checks the hidden tails of the input for edits.
   The oracle for state equality below does not call the model. */
static int equal_state(const ModelState *a, const ModelState *b) {
  if (a->count != b->count || a->length != b->length) return 0;
  for (size_t i = 0; i < a->count; ++i) {
    size_t j = 0;
    while (j < b->count && u256_cmp(&a->map[i].key, &b->map[j].key)) ++j;
    if (j == b->count || u256_cmp(&a->map[i].value, &b->map[j].value)) return 0;
    for (size_t k = 0; k < i; ++k)
      if (!u256_cmp(&a->map[k].key, &a->map[i].key)) return 0;
  }
  for (size_t i = 0; i < a->length; ++i)
    if (u256_cmp(&a->queue[i], &b->queue[i])) return 0;
  return 1;
}

static void compare(Profile p, const ModelCode *c, const ModelState *s,
                    Policy policy, Stop stop, Datum value, const ModelState *want) {
  ModelState old = *s;
  Reference ref;
  Decision result;
  diag_init(&diag);
  CHECK(model_policy(p, c, &diag) == policy);
  Datum read;
  if (policy == READ_ONLY) {
    CHECK(model_read(p, c, s, &read, &diag) && same(read, value));
  } else {
    CHECK(!model_read(p, c, s, &read, &diag));
    CHECK(!strcmp(diag.code, "REFUSE_PROOF"));
    diag_init(&diag);
  }
  CHECK(model_reference(p, c, s, &ref, &diag));
  CHECK(!memcmp(&old, s, sizeof old));
  CHECK(model_preflight(p, c, s, &result, &diag));
  CHECK(!memcmp(&old, s, sizeof old));
  CHECK(result.policy == policy && result.stop == stop);
  CHECK(same(result.value, value) && equal_state(&result.state, want));
  CHECK(ref.success == (stop == D_OK) && same(ref.value, value));
  CHECK(equal_state(&ref.state, want) && model_equal(&ref.state, &result.state));
  if (stop != D_OK) {
    CHECK(!memcmp(&old, &result.state, sizeof old));
    CHECK(!memcmp(&old, &ref.state, sizeof old));
  }
#ifdef DOCKET_S5
  storage_compare(p, c, s, &result);
#endif
  ++comparisons;
}

/* PDF page 1 and Q10. Test each direct primitive in every instance. */
static void direct(unsigned bits) {
  ModelState s = {0}, t = {0};
  ModelCode c;
  Profile p = profile(bits, D_UNIT, 0);
  Datum args[] = {val(p.types.key, 2), val(p.types.value, 0)};
  Datum item = val(p.types.item, 8);
  diag_init(&diag);
  CHECK(model_direct(p, T_PUT, args, 2, &c, &diag));
  put(&t, 2, 0);
  compare(p, &c, &s, NEED_T6, D_OK, unit(), &t);
  compare(p, &c, &t, NEED_T6, D_OK, unit(), &t);
  p.types.result = opt(p.types.value);
  CHECK(model_direct(p, T_GET, args, 1, &c, &diag));
  compare(p, &c, &s, READ_ONLY, D_OK, val(p.types.result, 0), &s);
  compare(p, &c, &t, READ_ONLY, D_OK, just(p.types.value, 0), &t);
  p.types.result = D_UNIT;
  CHECK(model_direct(p, T_ERASE, args, 1, &c, &diag));
  compare(p, &c, &s, NEED_T6, D_OK, unit(), &s);
  compare(p, &c, &t, NEED_T6, D_OK, unit(), &s);
  CHECK(model_direct(p, T_ENQ, &item, 1, &c, &diag));
  ModelState q = t;
  q.queue[q.length++] = item.data;
  compare(p, &c, &t, NEED_T6, D_OK, unit(), &q);
  p.types.result = D_NAT;
  CHECK(model_direct(p, T_SIZE, NULL, 0, &c, &diag));
  compare(p, &c, &q, READ_ONLY, D_OK, val(D_NAT, 1), &q);
  p.types.result = opt(p.types.item);
  CHECK(model_direct(p, T_PEEK, NULL, 0, &c, &diag));
  compare(p, &c, &q, READ_ONLY, D_OK, just(p.types.item, 8), &q);
  compare(p, &c, &s, READ_ONLY, D_OK, val(p.types.result, 0), &s);
  CHECK(model_direct(p, T_DEQ, NULL, 0, &c, &diag));
  compare(p, &c, &q, NEED_T6, D_OK, just(p.types.item, 8), &t);
  compare(p, &c, &s, NEED_T6, D_OK, val(p.types.result, 0), &s);
}

/* PDF page 7. Do not decide vacancy on an empty archive. */
static void archive_cases(unsigned bits) {
  Profile p = profile(bits, D_UNIT, 2);
  p.types.result = opt(p.types.item);
  ModelCode c;
  Datum k = val(p.types.key, 6);
  diag_init(&diag);
  if (p.types.item != p.types.value) {
    CHECK(!model_archive(p, k, &c, &diag));
    return;
  }
  CHECK(model_archive(p, k, &c, &diag));
  ModelState s = {0};
  put(&s, 6, 0);
  compare(p, &c, &s, NEED_T6, D_OK, val(p.types.result, 0), &s);
  s = line(4, 4);
  put(&s, 1, 5);
  ModelState t = s;
  t.length = 1;
  put(&t, 6, 4);
  compare(p, &c, &s, NEED_T6, D_OK, just(p.types.item, 4), &t);
  put(&s, 6, 0);
  compare(p, &c, &s, NEED_T6, D_OCCUPIED, unit(), &s);
}

/* Build a prefix from the end. A literal retains all 32 bytes. */
static void prefix(ModelCode *c, unsigned tag, const unsigned *args, size_t n) {
  size_t add = 2;
  for (size_t i = 0; i < n; ++i) add += args[i] < 129 ? 1 : 33;
  CHECK(add + c->size <= TREE_BYTES);
  memmove(c->bytes + add, c->bytes, c->size);
  c->size += add;
  memset(c->bytes, 0, add);
  c->bytes[0] = (unsigned char)c->size;
  c->bytes[1] = (unsigned char)tag;
  size_t pos = 2;
  for (size_t i = 0; i < n; ++i) {
    if (args[i] < 129) c->bytes[pos++] = (unsigned char)args[i];
    else {
      c->bytes[pos++] = 129;
      pos += 32;
      c->bytes[pos - 1] = (unsigned char)(args[i] - 129);
    }
  }
}
#define LIT(x) (129u + (x))
#define ZERO(c,op) prefix(&(c),op,NULL,0)
#define ONE(c,op,x) prefix(&(c),op,(unsigned[]){x},1)
#define TWO(c,op,x,y) prefix(&(c),op,(unsigned[]){x,y},2)

/* PDF pages 2, 4 and 7. A late stop drops the whole prefix. */
static void edits(void) {
  ModelState s = line(4, 5);
  put(&s, 2, 9);
  Profile p = profile(0, D_OPT_NAT, 0);
  ModelCode c;
  diag_init(&diag);
  CHECK(model_archive(p, val(D_NAT, 1), &c, &diag));
  ModelCode reserved = c;
  TWO(c, T_PUT, LIT(1), LIT(0));
  compare(p, &c, &s, NEED_T6, D_OCCUPIED, unit(), &s);
  c = reserved;
  ONE(c, T_ERASE, LIT(1));
  TWO(c, T_PUT, LIT(1), LIT(0));
  ModelState t = s;
  t.length = 1;
  t.queue[0] = number(5);
  put(&t, 1, 4);
  compare(p, &c, &s, NEED_T6, D_OK, just(D_NAT, 4), &t);

  c = (ModelCode){0};
  ONE(c, T_PURE, 0);
  ONE(c, T_GET, LIT(2));
  TWO(c, T_PUT, LIT(2), LIT(8));
  TWO(c, T_PUT, LIT(2), LIT(7));
  t = s;
  t.map[0].value = number(8);
  compare(p, &c, &s, NEED_T6, D_OK, just(D_NAT, 8), &t);
  c = (ModelCode){0};
  ONE(c, T_PURE, 0);
  ONE(c, T_GET, LIT(2));
  ONE(c, T_ERASE, LIT(2));
  TWO(c, T_PUT, LIT(2), LIT(3));
  t.count = 0;
  compare(p, &c, &s, NEED_T6, D_OK, val(D_OPT_NAT, 0), &t);

  /* Both key expressions denote 2 at this point. */
  c = (ModelCode){0};
  ONE(c, T_PURE, 0);
  ZERO(c, T_PEEK);
  TWO(c, T_PUT | TREE_CONDITION, 1, LIT(5));
  TWO(c, T_PUT, LIT(2), LIT(3));
  ZERO(c, T_SIZE);
  compare(p, &c, &s, NEED_T6, D_OCCUPIED, unit(), &s);
}

/* PDF pages 3, 4 and 8. Read private edits. Stop at the first failure. */
static void capacity(void) {
  ModelState s = line(9, 0);
  s.length = 1;
  Profile p = profile(0, D_OPT_NAT, 2);
  ModelCode c = {0};
  ONE(c, T_PURE, 0);
  ZERO(c, T_PEEK);
  ONE(c, T_ENQ | TREE_CONDITION, LIT(20));
  ONE(c, T_ENQ | TREE_CONDITION, LIT(10));
  TWO(c, T_PUT, LIT(1), LIT(3));
  compare(p, &c, &s, NEED_T6, D_FULL, unit(), &s);
  ZERO(c, T_DEQ);
  ModelState t = line(10, 20);
  put(&t, 1, 3);
  compare(p, &c, &s, NEED_T6, D_OK, just(D_NAT, 10), &t);
  c = (ModelCode){0};
  ONE(c, T_PURE, 0);
  ZERO(c, T_PEEK);
  ZERO(c, T_DEQ);
  ONE(c, T_ENQ | TREE_CONDITION, LIT(30));
  ZERO(c, T_DEQ);
  ModelState u = t;
  u.queue[0] = number(30);
  u.length = 1;
  compare(p, &c, &t, NEED_T6, D_OK, just(D_NAT, 30), &u);
  p.types.result = D_UNIT;
  Datum x = val(D_NAT, 7);
  CHECK(model_direct(p, T_ENQ, &x, 1, &c, &diag));
  compare(p, &c, &t, NEED_T6, D_FULL, unit(), &t);
  TWO(c, T_PUT | TREE_CONDITION, LIT(1), LIT(6));
  compare(p, &c, &t, NEED_T6, D_OCCUPIED, unit(), &t);
  ONE(c, T_ENQ | TREE_CONDITION, LIT(8));
  compare(p, &c, &t, NEED_T6, D_FULL, unit(), &t);
}

static void reject(Profile p, const ModelCode *c, const ModelState *s, const char *reason) {
  Decision d;
  ModelState old = *s;
  diag_init(&diag);
  CHECK(!model_preflight(p, c, s, &d, &diag));
  CHECK(!strcmp(diag.code, reason));
  CHECK(!memcmp(&old, s, sizeof old));
  CHECK(d.policy == DENIED && d.stop == D_OK && same(d.value, unit()));
}

static void negatives(void) {
  Profile p = profile(0, D_UNIT, 0);
  ModelState s = line(8, 5);
  put(&s, 3, 9);
  ModelCode c = {0};
  /* PDF page 4. Write, remove and then abort. */
  ZERO(c, T_ABORT);
  ZERO(c, T_DEQ);
  TWO(c, T_PUT, LIT(1), LIT(8));
  Reference ref;
  diag_init(&diag);
  CHECK(model_reference(p, &c, &s, &ref, &diag));
  CHECK(!ref.success && equal_state(&ref.state, &s));
  reject(p, &c, &s, "REFUSE_TRAP");
  CHECK(model_policy(p, &c, &diag) == DENIED);

  /* The unselected some arm can write or abort. */
  ModelState empty = {0};
  c = (ModelCode){13, {13,T_PEEK,11,T_CASE,0,3,T_PURE,128,5,T_DEQ,3,T_PURE,128}};
  compare(p, &c, &empty, NEED_T6, D_OK, unit(), &empty);
  ModelState t = s;
  t.length = 1;
  t.queue[0] = number(5);
  compare(p, &c, &s, NEED_T6, D_OK, unit(), &t);
  c = (ModelCode){10, {10,T_PEEK,8,T_CASE,0,3,T_PURE,128,2,T_ABORT}};
  reject(p, &c, &empty, "REFUSE_TRAP");
  c = (ModelCode){3, {3,T_PURE,0}};
  reject(p, &c, &s, "REFUSE_BINDER");
  c = (ModelCode){4, {3,T_PURE,128,0}};
  reject(p, &c, &s, "REFUSE_TRAP");
  c = (ModelCode){0};
  ONE(c, T_PURE, 128);
  ONE(c, T_ENQ, LIT(6));
  p = profile(0, D_UNIT, 2);
  reject(p, &c, &s, "REFUSE_TRAP");
  diag_init(&diag);
  CHECK(model_reference(p, &c, &s, &ref, &diag));
  CHECK(!ref.success && equal_state(&ref.state, &s));
  c = (ModelCode){3,{3,T_PURE,128}};
  p.capacity = 0;
  reject(p, &c, &empty, "REFUSE_INSTANCE");
  p.capacity = 1;
  reject(p, &c, &s, "REFUSE_STATE");
  p.capacity = 2;
  put(&s, 3, 1);
  reject(p, &c, &s, "REFUSE_STATE");
  Datum bad = just(D_NAT, 1);
  diag_init(&diag);
  CHECK(!model_direct(p, T_ENQ, &bad, 1, &c, &diag));
  diag_init(&diag);
  CHECK(!model_direct(p, T_ABORT, NULL, 0, &c, &diag));
}

/* PDF pages 2 and 3. Map order is private. FIFO order is observable. */
static void extensional(void) {
  ModelState a = line(1, 2), b = a;
  put(&a, 1, 4);
  put(&a, 2, 8);
  put(&b, 2, 8);
  put(&b, 1, 4);
  CHECK(model_equal(&a, &b));
  b.queue[1] = number(1);
  CHECK(!model_equal(&a, &b));
  b.queue[1] = number(2);
  b.map[0].value.limb[3] = 1;
  CHECK(!model_equal(&a, &b));
  b = a;
  b.length = 1;
  CHECK(!model_equal(&a, &b));

  /* Check every at up to and past the end with a removal program. */
  for (unsigned n = 0; n < 5; ++n) {
    ModelCode c = {0};
    ONE(c, T_PURE, 0);
    ZERO(c, T_PEEK);
    for (unsigned i = 0; i < n; ++i) ZERO(c, T_DEQ);
    b = a;
    b.length = n < 2 ? 2 - n : 0;
    if (n == 1) b.queue[0] = a.queue[1];
    compare(profile(0, D_OPT_NAT, 0), &c, &a, n ? NEED_T6 : READ_ONLY, D_OK,
            n < 2 ? just(D_NAT, n + 1) : val(D_OPT_NAT, 0), &b);
  }
  /* PDF page 4. Reorder independent edits and keep the dequeue reply. */
  ModelCode c = {0}, d = {0};
  ONE(c, T_PURE, 0);
  ZERO(c, T_DEQ);
  TWO(c, T_PUT, LIT(1), LIT(7));
  ONE(d, T_PURE, 1);
  TWO(d, T_PUT, LIT(1), LIT(7));
  ZERO(d, T_DEQ);
  b = a;
  b.map[0].value = number(7);
  b.length = 1;
  b.queue[0] = a.queue[1];
  Profile p = profile(0, D_OPT_NAT, 0);
  compare(p, &c, &a, NEED_T6, D_OK, just(D_NAT, 1), &b);
  compare(p, &d, &a, NEED_T6, D_OK, just(D_NAT, 1), &b);
}

/* PDF pages 1 to 4, 7 and 8. The small oracle uses one optional binding
   and a sequence of small integers. No prefix reader or API state edit
   in the model computes its expectations. */
enum { GET, WRITE, RESERVE, ERASE, PUSH, POP, LOOK, SIZE, ALPHABET };
static void triples(void) {
  for (unsigned seq = 0; seq < ALPHABET * ALPHABET * ALPHABET; ++seq) {
    unsigned ops[] = {seq / (ALPHABET * ALPHABET), (seq / ALPHABET) % ALPHABET, seq % ALPHABET};
    for (unsigned cap = 0; cap <= 2; cap += 2) {
      ModelCode c = {0};
      ONE(c, T_PURE, 0);
      Policy policy = READ_ONLY;
      DataType type = D_UNIT;
      for (int i = 2; i >= 0; --i) {
        unsigned op = ops[i];
        if (op == WRITE || op == RESERVE || op == ERASE || op == PUSH || op == POP)
          policy = NEED_T6;
        switch (op) {
        case GET: ONE(c, T_GET, LIT(1)); break;
        case WRITE: TWO(c, T_PUT, LIT(1), LIT(i)); break;
        case RESERVE: TWO(c, T_PUT | TREE_CONDITION, LIT(1), LIT(i)); break;
        case ERASE: ONE(c, T_ERASE, LIT(1)); break;
        case PUSH: ONE(c, T_ENQ | (cap ? TREE_CONDITION : 0), LIT(i)); break;
        case POP: ZERO(c, T_DEQ); break;
        case LOOK: ZERO(c, T_PEEK); break;
        case SIZE: ZERO(c, T_SIZE); break;
        }
      }
      if (ops[2] == GET || ops[2] == POP || ops[2] == LOOK) type = D_OPT_NAT;
      if (ops[2] == SIZE) type = D_NAT;
      for (unsigned seed = 0; seed < 6; ++seed) {
        unsigned has = seed / 3, v = 9, n = seed % 3, q[5] = {4, 4};
        ModelState s = line(4, 4);
        s.length = n;
        if (has) put(&s, 1, v);
        put(&s, 2, 5);
        Stop stop = D_OK;
        Datum reply = unit();
        for (unsigned i = 0; i < 3 && stop == D_OK; ++i) {
          reply = unit();
          switch (ops[i]) {
          case GET: reply = has ? just(D_NAT, v) : val(D_OPT_NAT, 0); break;
          case WRITE: has = 1; v = i; break;
          case RESERVE:
            if (has) stop = D_OCCUPIED;
            else { has = 1; v = i; }
            break;
          case ERASE: has = 0; break;
          case PUSH:
            if (cap && n == cap) stop = D_FULL;
            else q[n++] = i;
            break;
          case POP:
          case LOOK:
            reply = n ? just(D_NAT, q[0]) : val(D_OPT_NAT, 0);
            if (n && ops[i] == POP) {
              --n;
              for (unsigned j = 0; j < n; ++j) q[j] = q[j + 1];
            }
            break;
          case SIZE: reply = val(D_NAT, n); break;
          }
        }
        ModelState t = {0};
        put(&t, 2, 5);
        if (has) put(&t, 1, v);
        for (unsigned i = 0; i < n; ++i) t.queue[t.length++] = number(q[i]);
        compare(profile(0, type, cap), &c, &s, policy, stop, reply, stop == D_OK ? &t : &s);
      }
    }
  }
}

/* Check every limb and the boundary between public and host limits. */
static void limits(void) {
  Profile p = profile(7, D_UNIT, 0);
  ModelCode c;
  Datum args[2] = {val(D_WORD, 0), val(D_WORD, 0)};
  args[0].data.limb[3] = (uint64_t)1 << 63;
  for (unsigned i = 0; i < 4; ++i) args[1].data.limb[i] = UINT64_MAX;
  ModelState s = {0};
  put(&s, 0, 0);
  ModelState t = s;
  t.map[t.count++] = (Binding){args[0].data, args[1].data};
  diag_init(&diag);
  CHECK(model_direct(p, T_PUT, args, 2, &c, &diag));
  compare(p, &c, &s, NEED_T6, D_OK, unit(), &t);
  p.types.result = D_OPT_WORD;
  CHECK(model_direct(p, T_GET, args, 1, &c, &diag));
  Datum max = {D_OPT_WORD, 1, args[1].data};
  compare(p, &c, &t, READ_ONLY, D_OK, max, &t);
  s.queue[s.length++] = max.data;
  CHECK(model_archive(p, args[0], &c, &diag));
  compare(p, &c, &s, NEED_T6, D_OK, max, &t);

  p = profile(0, D_UNIT, 0);
  Datum item = val(D_NAT, 0);
  CHECK(model_direct(p, T_ENQ, &item, 1, &c, &diag));
  s.length = MODEL_LIMIT;
  reject(p, &c, &s, "MODEL_LIMIT");
  Reference ref;
  diag_init(&diag);
  CHECK(!model_reference(p, &c, &s, &ref, &diag));
  CHECK(!strcmp(diag.code, "MODEL_LIMIT"));
  p = profile(0, D_UNIT, MODEL_LIMIT);
  diag_init(&diag);
  CHECK(model_direct(p, T_ENQ, &item, 1, &c, &diag));
  compare(p, &c, &s, NEED_T6, D_FULL, unit(), &s);
  p.capacity++;
  reject(p, &c, &s, "MODEL_LIMIT");
  s = (ModelState){0};
  for (unsigned i = 0; i < MODEL_LIMIT; ++i) put(&s, i, i);
  c = (ModelCode){0};
  ONE(c, T_PURE, 128);
  TWO(c, T_PUT, LIT(MODEL_LIMIT), LIT(2));
  reject(p, &c, &s, "MODEL_LIMIT");
  ONE(c, T_ERASE, LIT(0));
  t = s;
  t.map[0] = (Binding){number(MODEL_LIMIT), number(2)};
  compare(p, &c, &s, NEED_T6, D_OK, unit(), &t);

  /* At depth 64 return the oldest size, across later pushes. */
  s = (ModelState){0};
  t = s;
  p.types.result = D_NAT;
  c = (ModelCode){0};
  ONE(c, T_PURE, 63);
  for (unsigned i = 0; i < 63; ++i) {
    ONE(c, T_ENQ | TREE_CONDITION, 62 - i);
    t.queue[t.length++] = number(0);
  }
  ZERO(c, T_SIZE);
  compare(p, &c, &s, NEED_T6, D_OK, val(D_NAT, 0), &t);
  ZERO(c, T_SIZE);
  reject(p, &c, &s, "REFUSE_TRAP");
}

int main(void) {
#ifdef DOCKET_S5
  storage_examples();
#endif
  for (unsigned i = 0; i < 8; ++i) {
    direct(i);
    archive_cases(i);
  }
  edits();
  capacity();
  negatives();
  extensional();
  limits();
  triples();
#ifdef DOCKET_S5
  storage_summary(comparisons);
#endif
  printf("S4: %u comparisons, %u checks passed\n", comparisons, checks);
  return 0;
}
