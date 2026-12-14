/* PDF pages 1 to 4, 7 and 8. Interpret the tree on a private copy.
   This evaluator has no access to the preflight log or its evaluator. */
#include "model_internal.h"
#include <string.h>

typedef struct {
  Profile p;
  ModelState next;
  Datum reply[TREE_DEPTH];
  Datum value;
} Run;

typedef enum { FAILED, ABORTED, RETURNED } Outcome;

/* Resolve a checked expression. Push replies at the front so that
   substitution of the newest value is a direct array access. */
static Datum expression(const Run *r, const unsigned char **pc) {
  unsigned tag = *(*pc)++;
  if (tag < 128) return r->reply[tag];
  Datum x = {0};
  if (tag != 128) {
    x.type = tag == 129 ? D_NAT : D_WORD;
    for (unsigned i = 0; i < 32; ++i) {
      unsigned limb = 3 - i / 8;
      x.data.limb[limb] = (x.data.limb[limb] << 8) | *(*pc)++;
    }
  }
  return x;
}

static Datum answer(DataType type, const U256 *x) {
  Datum y = {0};
  y.type = type == D_WORD ? D_OPT_WORD : D_OPT_NAT;
  if (x) {
    y.present = 1;
    y.data = *x;
  }
  return y;
}

static Outcome run(Run *r, const unsigned char *pc, unsigned depth) {
  ModelState *s = &r->next;
  unsigned tag = pc[1], op = tag & ~TREE_CONDITION;
  pc += 2;
  Datum y = {0};
  switch (op) {
  case T_ABORT: return ABORTED;
  case T_PURE:
    r->value = expression(r, &pc);
    return RETURNED;
  case T_CASE:
    y = expression(r, &pc);
    if (!y.present) return run(r, pc, depth);
    pc += pc[0];
    y.type = y.type == D_OPT_NAT ? D_NAT : D_WORD;
    y.present = 0;
    break;
  case T_GET:
  case T_PUT:
  case T_ERASE: {
    U256 k = expression(r, &pc).data;
    size_t i = 0;
    while (i < s->count && u256_cmp(&s->map[i].key, &k)) ++i;
    if (op == T_GET) {
      y = answer(r->p.types.value, i < s->count ? &s->map[i].value : NULL);
    } else if (op == T_PUT) {
      if ((tag & TREE_CONDITION) && i < s->count) return ABORTED;
      if (i == s->count) {
        if (i == MODEL_LIMIT) return FAILED;
        ++s->count;
      }
      s->map[i] = (Binding){k, expression(r, &pc).data};
    } else if (i < s->count) {
      --s->count;
      memmove(&s->map[i], &s->map[i + 1], (s->count - i) * sizeof *s->map);
      s->map[s->count] = (Binding){0};
    }
    break;
  }
  case T_ENQ:
    if (r->p.bounded && s->length == r->p.capacity) return ABORTED;
    if (s->length == MODEL_LIMIT) return FAILED;
    s->queue[s->length++] = expression(r, &pc).data;
    break;
  case T_DEQ:
  case T_PEEK:
    y = answer(r->p.types.item, s->length ? s->queue : NULL);
    if (op == T_DEQ && s->length) {
      --s->length;
      memmove(s->queue, s->queue + 1, s->length * sizeof *s->queue);
      s->queue[s->length] = (U256){{0}};
    }
    break;
  case T_SIZE:
    y.type = D_NAT;
    y.data.limb[0] = s->length;
    break;
  default: return FAILED;
  }
  /* The prefix judgment bounds the active context and every child. */
  memmove(r->reply + 1, r->reply, depth * sizeof *r->reply);
  r->reply[0] = y;
  return run(r, pc, depth + 1);
}

int model_reference(Profile p, const ModelCode *c, const ModelState *s, Reference *out, Diag *d) {
  *out = (Reference){0};
  if (!model_profile(p, d) || !program_check_reference(c->bytes, c->size, p.types, d) ||
      !model_input(p, s, d)) return 0;
  Run r = {.p = p, .next = *s};
  Outcome z = run(&r, c->bytes, 0);
  if (z == FAILED) return model_limit(d);
  /* Finish once. The reply is absent on abort, including a late abort. */
  out->success = z == RETURNED;
  out->value = r.value;
  out->state = out->success ? r.next : *s;
  return 1;
}
