/* PDF pages 1 to 4, 7 and 8 with Q5. Check the whole selected path.
   The initial state remains read-only. No intermediate state can escape. */
#include "model_internal.h"

typedef struct {
  U256 key, value;
  unsigned put;
} Edit;

typedef struct {
  const ModelState *start;
  Edit edits[TREE_DEPTH];
  U256 added[TREE_DEPTH];
  size_t used, count, pushed, taken;
} Overlay;

static const U256 *read_key(const Overlay *o, const U256 *key) {
  /* The newest edit wins. An erase also hides a binding in the snapshot. */
  for (size_t i = o->used; i; --i) {
    const Edit *e = &o->edits[i - 1];
    if (!u256_cmp(&e->key, key)) return e->put ? &e->value : NULL;
  }
  for (size_t i = 0; i < o->start->count; ++i)
    if (!u256_cmp(key, &o->start->map[i].key)) return &o->start->map[i].value;
  return NULL;
}

/* The queue is the suffix after taken items of (initial ++ added). */
static size_t length(const Overlay *o) { return o->start->length + o->pushed - o->taken; }
static U256 item(const Overlay *o, size_t i) {
  size_t at = o->taken + i;
  return at < o->start->length ? o->start->queue[at] : o->added[at - o->start->length];
}

/* Form one complete candidate after pure. The earlier checks bound
   every intermediate size. Map order is private. */
static void collect(const Overlay *o, ModelState *s) {
  *s = *o->start;
  for (size_t n = 0; n < o->used; ++n) {
    const Edit *e = &o->edits[n];
    size_t i = 0;
    while (i < s->count && u256_cmp(&s->map[i].key, &e->key)) ++i;
    if (e->put) {
      if (i == s->count) ++s->count;
      s->map[i] = (Binding){e->key, e->value};
    } else if (i < s->count) {
      --s->count;
      s->map[i] = s->map[s->count];
      s->map[s->count] = (Binding){0};
    }
  }
  s->length = length(o);
  for (size_t i = 0; i < s->length; ++i) s->queue[i] = item(o, i);
  for (size_t i = s->length; i < o->start->length; ++i) s->queue[i] = (U256){{0}};
}

typedef struct {
  const unsigned char *pc;
  Datum env[TREE_DEPTH];
  unsigned depth;
} Cursor;

static Datum argument(Cursor *c) {
  unsigned tag = *c->pc++;
  if (tag < 128) return c->env[c->depth - 1 - tag];
  Datum v = {0};
  if (tag == 128) return v;
  v.type = tag == 130 ? D_WORD : D_NAT;
  for (unsigned i = 0; i < 32; ++i)
    v.data.limb[i / 8] |= (uint64_t)c->pc[31 - i] << (8 * (i % 8));
  c->pc += 32;
  return v;
}

static Datum optional(DataType t, const U256 *x) {
  Datum r = {0};
  r.type = t == D_NAT ? D_OPT_NAT : D_OPT_WORD;
  if (x) {
    r.data = *x;
    r.present = 1;
  }
  return r;
}

static int stopped(Decision *out, Policy policy, Stop why, const ModelState *s) {
  out->policy = policy;
  out->stop = why;
  out->state = *s;
  return 1;
}

int model_preflight(Profile p, const ModelCode *code, const ModelState *s, Decision *out, Diag *d) {
  *out = (Decision){0};
  Policy policy = model_policy(p, code, d);
  if (policy == DENIED || !model_input(p, s, d)) return 0;

  Overlay o = {.start = s, .count = s->count};
  Cursor c = {.pc = code->bytes};
  /* Validation checked the whole tree. Each selected child occupies
     a strict subspan. Every request adds one binder and at most one edit. */
  while (c.pc < code->bytes + code->size) {
    unsigned tag = c.pc[1], op = tag & ~TREE_CONDITION;
    c.pc += 2;
    Datum reply = {0};
    switch (op) {
    case T_PURE:
      out->value = argument(&c);
      collect(&o, &out->state);
      out->policy = policy;
      return 1;
    case T_CASE:
      reply = argument(&c);
      if (!reply.present) continue;
      c.pc += c.pc[0];
      reply.type = reply.type == D_OPT_NAT ? D_NAT : D_WORD;
      reply.present = 0;
      break;
    case T_GET: {
      Datum k = argument(&c);
      reply = optional(p.types.value, read_key(&o, &k.data));
      break;
    }
    case T_PUT:
    case T_ERASE: {
      Datum k = argument(&c);
      int present = read_key(&o, &k.data) != NULL;
      if (present && (tag & TREE_CONDITION)) return stopped(out, policy, D_OCCUPIED, s);
      Edit *e = &o.edits[o.used++];
      e->key = k.data;
      if (op == T_PUT) {
        if (!present && o.count == MODEL_LIMIT) return model_limit(d);
        if (!present) ++o.count;
        e->put = 1;
        e->value = argument(&c).data;
      } else if (present) --o.count;
      break;
    }
    case T_ENQ:
      if (p.bounded && length(&o) == p.capacity) return stopped(out, policy, D_FULL, s);
      if (length(&o) == MODEL_LIMIT) return model_limit(d);
      o.added[o.pushed++] = argument(&c).data;
      break;
    case T_PEEK:
    case T_DEQ:
      if (length(&o)) {
        U256 head = item(&o, 0);
        reply = optional(p.types.item, &head);
        if (op == T_DEQ) ++o.taken;
      } else reply = optional(p.types.item, NULL);
      break;
    case T_SIZE:
      reply.type = D_NAT;
      reply.data.limb[0] = length(&o);
      break;
    default:
      return diag_fail(d, "REFUSE_TRAP", "preflight", "Invalid request.");
    }
    c.env[c.depth++] = reply;
  }
  return diag_fail(d, "REFUSE_TRAP", "preflight", "Missing result.");
}
