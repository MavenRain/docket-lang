/* PDF pages 5 to 8. The raw interpreter never calls either S4 run. */
#include "storage.h"
#include "model_internal.h"
#include <string.h>

static int scalar(DataType t) { return t == D_NAT || t == D_WORD; }
static int layout(Profile p, Diag *d) {
  if (!model_profile(p, d)) return 0;
  if (!scalar(p.types.key) || !scalar(p.types.value) || !scalar(p.types.item))
    return diag_fail(d, "REFUSE_INSTANCE", "storage", "Choose Nat or bytes32 for each sort.");
  if (p.capacity > RAW_CELLS) return model_limit(d);
  return 1;
}

static int damaged(Diag *d) {
  return diag_fail(d, "REFUSE_STORE", "storage", "Check the snapshot, tags, live cells and root.");
}

/* In a ring, offset is at most C. In the local linear model the
   caller checks the endpoint before each extension or advance. */
static size_t slot(Profile p, size_t head, size_t offset) {
  if (p.bounded && offset >= p.capacity - head) return offset - (p.capacity - head);
  return head + offset;
}

static size_t rank_of(const Raw *r, U256 k) {
  size_t i = 0;
  while (i < r->used && u256_cmp(&r->entry[i].key, &k) < 0) ++i;
  return i;
}

static void insert(Raw *r, size_t i, Binding b) {
  for (size_t j = r->used; j > i; --j) r->entry[j] = r->entry[j-1];
  r->entry[i] = b;
  ++r->used;
}

int realize(Profile p, const ModelState *s, size_t h, Raw *out, Diag *d) {
  if (!layout(p, d) || !model_input(p, s, d)) return 0;
  if (p.bounded ? h >= p.capacity : h > RAW_CELLS - s->length)
    return diag_fail(d, "REFUSE_HEAD", "storage", "Use a head in the local range.");
  Raw r = {.head=h,.count=s->length};
  for (size_t i = 0; i < s->count; ++i) insert(&r, rank_of(&r, s->map[i].key), s->map[i]);
  for (size_t i = 0; i < r.count; ++i) r.cell[slot(p,h,i)] = (Cell){1,s->queue[i]};
  storage_root(p, &r, r.root);
  *out = r;
  return 1;
}

static int valid(Profile p, const Raw *r, Diag *d) {
  if (!layout(p, d)) return 0;
  if (r->used > MODEL_LIMIT || r->count > MODEL_LIMIT ||
      (p.bounded ? r->head >= p.capacity || r->count > p.capacity :
                   r->head > RAW_CELLS - r->count)) return damaged(d);
  U256 zero = {{0}};
  for (size_t i = 1; i < r->used; ++i)
    if (u256_cmp(&r->entry[i-1].key, &r->entry[i].key) >= 0) return damaged(d);
  for (size_t i = r->used; i < MODEL_LIMIT; ++i)
    if (u256_cmp(&r->entry[i].key, &zero) || u256_cmp(&r->entry[i].value, &zero)) return damaged(d);
  for (size_t i = 0; i < RAW_CELLS; ++i) {
    Cell c = r->cell[i];
    if (c.present > 1 || (!c.present && u256_cmp(&c.data, &zero)) ||
        (c.present && p.bounded && i >= p.capacity)) return damaged(d);
  }
  for (size_t i = 0; i < r->count; ++i)
    if (!r->cell[slot(p,r->head,i)].present) return damaged(d);
  unsigned char digest[ROOT_BYTES];
  storage_root(p, r, digest);
  if (memcmp(digest, r->root, sizeof digest)) return damaged(d);
  return 1;
}

int abstract_state(Profile p, const Raw *r, ModelState *out, Diag *d) {
  if (!valid(p, r, d)) return 0;
  ModelState s = {.count=r->used,.length=r->count};
  memcpy(s.map, r->entry, r->used * sizeof(Binding));
  for (size_t i = 0; i < r->count; ++i) s.queue[i] = r->cell[slot(p,r->head,i)].data;
  *out = s;
  return 1;
}

/* Every expression has passed the width, scope and type checks. */
typedef struct {
  const unsigned char *pc;
  Datum env[TREE_DEPTH];
  unsigned depth;
} Machine;

static Datum value(Machine *m) {
  unsigned x = *m->pc++;
  if (x < 128) return m->env[m->depth-1-x];
  if (x == 128) return (Datum){0};
  U256 data = word_load(m->pc);
  m->pc += 32;
  return (Datum){x == 129 ? D_NAT : D_WORD,0,data};
}

static Datum option(DataType type, unsigned present, U256 x) {
  Datum result = {.type=type == D_NAT ? D_OPT_NAT : D_OPT_WORD,.present=present};
  if (present) result.data = x;
  return result;
}

/* A failed condition has no continuation. There is no external call
   or mutable store handle, including during a successful preflight. */
int execute(Profile p, const ModelCode *code, const Raw *start, const unsigned char *expected,
            Proposal *out, Diag *d) {
  Policy policy = model_policy(p, code, d);
  if (policy == DENIED || !valid(p, start, d)) return 0;
  if (!expected || memcmp(expected, start->root, ROOT_BYTES))
    return diag_fail(d, "STALE_ROOT", "storage", "Use the current root.");
  Raw r = *start;
  Machine m = {.pc=code->bytes};
  Stop stop = D_OK;
  while (m.pc < code->bytes + code->size) {
    unsigned tag = m.pc[1], op = tag & ~TREE_CONDITION;
    m.pc += 2;
    Datum y = {0};
    switch (op) {
    case T_PURE:
      storage_root(p, &r, r.root);
      *out = (Proposal){policy,D_OK,value(&m),r};
      return 1;
    case T_CASE:
      y = value(&m);
      if (!y.present) continue;
      m.pc += m.pc[0];
      y.type = y.type == D_OPT_NAT ? D_NAT : D_WORD;
      y.present = 0;
      break;
    case T_GET:
    case T_PUT:
    case T_ERASE: {
      U256 k = value(&m).data;
      size_t i = rank_of(&r, k);
      int hit = i < r.used && !u256_cmp(&r.entry[i].key, &k);
      if (op == T_GET) {
        y = option(p.types.value, hit, hit ? r.entry[i].value : k);
      } else if (op == T_ERASE) {
        if (hit) {
          for (size_t j = i+1; j < r.used; ++j) r.entry[j-1] = r.entry[j];
          r.entry[--r.used] = (Binding){0};
        }
      } else if (hit && (tag & TREE_CONDITION)) stop = D_OCCUPIED;
      else {
        U256 v = value(&m).data;
        if (hit) r.entry[i].value = v;
        else if (r.used == MODEL_LIMIT) return model_limit(d);
        else insert(&r, i, (Binding){k,v});
      }
      break;
    }
    case T_ENQ:
      if (p.bounded && r.count == p.capacity) stop = D_FULL;
      else {
        if (r.count == MODEL_LIMIT || (!p.bounded && r.head == RAW_CELLS-r.count))
          return model_limit(d);
        r.cell[slot(p,r.head,r.count)] = (Cell){1,value(&m).data};
        ++r.count;
      }
      break;
    case T_DEQ:
    case T_PEEK:
      y = option(p.types.item, r.count != 0, r.count ? r.cell[r.head].data : (U256){{0}});
      if (r.count && op == T_DEQ) {
        r.cell[r.head] = (Cell){0};
        r.head = slot(p,r.head,1);
        --r.count;
      }
      break;
    case T_SIZE:
      y.type = D_NAT;
      u256_from_u64(&y.data, r.count);
      break;
    default:
      return diag_fail(d, "REFUSE_TRAP", "storage", "Invalid operation.");
    }
    if (stop != D_OK) {
      *out = (Proposal){policy,stop,{0},*start};
      return 1;
    }
    if (m.depth == TREE_DEPTH) return model_limit(d);
    m.env[m.depth++] = y;
  }
  return diag_fail(d, "REFUSE_TRAP", "storage", "Missing return.");
}
