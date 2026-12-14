/* Common boundary of the two offline interpretations. */
#include "model_internal.h"
#include <string.h>

int model_profile(Profile p, Diag *d) {
  if (p.bounded > 1 || p.bounded != (p.capacity != 0))
    return diag_fail(d, "REFUSE_INSTANCE", "capacity", "Only a bounded queue has a positive capacity.");
  return 1;
}

int model_limit(Diag *d) {
  return diag_fail(d, "MODEL_LIMIT", "meaning", "The local model has space for 128 keys and 128 items.");
}

/* Each active key occurs once. The physical order has no meaning. */
static int canonical(const ModelState *s) {
  if (s->count > MODEL_LIMIT || s->length > MODEL_LIMIT) return 0;
  for (size_t i = 0; i < s->count; ++i)
    for (size_t j = 0; j < i; ++j)
      if (!u256_cmp(&s->map[i].key, &s->map[j].key)) return 0;
  return 1;
}

int model_input(Profile p, const ModelState *s, Diag *d) {
  if (!canonical(s) || (p.bounded && s->length > p.capacity))
    return diag_fail(d, "REFUSE_STATE", "meaning", "Check the key set and queue length.");
  return 1;
}

/* PDF pages 2 and 3. It suffices to test the union of the finite
   supports and the positions below the larger length. */
int model_equal(const ModelState *a, const ModelState *b) {
  if (!canonical(a) || !canonical(b) || a->count != b->count || a->length != b->length) return 0;
  for (size_t i = 0; i < a->count; ++i) {
    size_t j = 0;
    while (j < b->count && u256_cmp(&b->map[j].key, &a->map[i].key)) ++j;
    if (j == b->count || u256_cmp(&a->map[i].value, &b->map[j].value)) return 0;
  }
  for (size_t i = 0; i < a->length; ++i)
    if (u256_cmp(&a->queue[i], &b->queue[i])) return 0;
  return 1;
}

Policy model_policy(Profile p, const ModelCode *c, Diag *d) {
  TreeInfo info;
  if (!model_profile(p, d)) return DENIED;
  int ok = p.bounded ? program_check_bounded(c->bytes, c->size, p.types, &info, d)
                     : program_check(c->bytes, c->size, p.types, &info, d, "preflight");
  if (!ok) return DENIED;
  return info.writes ? NEED_T6 : READ_ONLY;
}

int model_read(Profile p, const ModelCode *c, const ModelState *s, Datum *out, Diag *d) {
  *out = (Datum){0};
  Policy policy = model_policy(p, c, d);
  if (policy == DENIED) return 0;
  if (policy == NEED_T6) return diag_fail(d, "REFUSE_PROOF", "preflight", "This entry requires T6.");
  Decision result;
  if (!model_preflight(p, c, s, &result, d)) return 0;
  *out = result.value;
  return 1;
}

/* A scalar literal occupies 33 bytes. Both builders below use at most
   two literals. Check the generated word before returning it. */
static int literal(ModelCode *c, Datum x, Diag *d) {
  if ((x.type != D_WORD && x.type != D_NAT) || x.present)
    return diag_fail(d, "REFUSE_BINDER", "literal", "Use one scalar argument.");
  c->bytes[c->size++] = x.type == D_NAT ? 129 : 130;
  for (unsigned i = 32; i > 0; --i)
    c->bytes[c->size++] = (unsigned char)(x.data.limb[(i - 1) / 8] >> (8 * ((i - 1) % 8)));
  return 1;
}

static int complete(Profile p, ModelCode *c, ModelCode *out, Diag *d) {
  c->bytes[0] = (unsigned char)c->size;
  if (model_policy(p, c, d) == DENIED) return 0;
  *out = *c;
  return 1;
}

/* PDF page 1. A single request returns its own reply at index zero. */
int model_direct(Profile p, unsigned op, const Datum *args, size_t n, ModelCode *out, Diag *d) {
  *out = (ModelCode){0};
  if (op < T_GET || op > T_SIZE || (n && !args) ||
      n != (op == T_PUT ? 2u : op == T_GET || op == T_ERASE || op == T_ENQ ? 1u : 0u))
    return diag_fail(d, "REFUSE_BINDER", "direct", "Check the request and argument count.");
  ModelCode c = {2, {0}};
  c.bytes[1] = (unsigned char)(op | (p.bounded && op == T_ENQ ? TREE_CONDITION : 0));
  for (size_t i = 0; i < n; ++i)
    if (!literal(&c, args[i], d)) return 0;
  c.bytes[c.size++] = 3;
  c.bytes[c.size++] = T_PURE;
  c.bytes[c.size++] = 0;
  return complete(p, &c, out, d);
}

/* PDF page 7. In the some arm, index zero names the item. After put
   the original option is at index two. A stop cannot enter pure. */
int model_archive(Profile p, Datum key, ModelCode *out, Diag *d) {
  *out = (ModelCode){0};
  ModelCode c = {10, {0,T_DEQ,0,T_CASE,0,3,T_PURE,0,0,T_PUT | TREE_CONDITION}};
  if (!literal(&c, key, d)) return 0;
  c.bytes[c.size++] = 0;
  c.bytes[c.size++] = 3;
  c.bytes[c.size++] = T_PURE;
  c.bytes[c.size++] = 2;
  c.bytes[2] = (unsigned char)(c.size - 2);
  c.bytes[8] = (unsigned char)(c.size - 8);
  return complete(p, &c, out, d);
}
