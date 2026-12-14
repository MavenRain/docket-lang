/* PDF pages 1 and 4. Check both arms before the first reply is consumed.
   The input is a prefix word. A child must end within its parent's span. */
#include "front/program.h"
#include <string.h>

typedef struct {
  const unsigned char *bytes;
  Instance types;
  TreeInfo info;
  Datum env[TREE_DEPTH];
  Diag *diag;
  const char *def;
  unsigned reference, bounded;
} Tree;

static int scalar(DataType t) { return t == D_NAT || t == D_WORD; }
static int optional(DataType t) { return t == D_OPT_NAT || t == D_OPT_WORD; }
static DataType option_of(DataType t) { return t == D_NAT ? D_OPT_NAT : D_OPT_WORD; }
static int writing(unsigned op) {
  return op == T_PUT || op == T_ERASE || op == T_ENQ || op == T_DEQ;
}

static int refuse(Tree *t, size_t at, const char *code, const char *reason) {
  return diag_fail(t->diag, code, t->def, "Byte %zu. %s", at, reason);
}

static int span_error(Tree *t, size_t at) {
  return refuse(t, at, "REFUSE_TRAP", "Invalid child span or incomplete case.");
}

/* Zero names the latest reply. A push leaves older slots unchanged.
   Literal 128 is unit. Tags 129 and 130 carry 32 bytes in big-endian order. */
static int read_arg(Tree *t, size_t *at, size_t end, unsigned depth, Datum *value) {
  if (*at >= end) return span_error(t, *at);
  unsigned tag = t->bytes[(*at)++];
  if (tag < 128) {
    if (tag >= depth) return refuse(t, *at - 1, "REFUSE_BINDER", "The reply index is unbound.");
    *value = t->env[depth - 1 - tag];
    return 1;
  }
  memset(value, 0, sizeof *value);
  if (tag == 128) return 1;
  if (tag != 129 && tag != 130) return refuse(t, *at - 1, "REFUSE_BINDER", "Unknown literal tag.");
  if (end - *at < 32) return span_error(t, *at);
  value->type = tag == 129 ? D_NAT : D_WORD;
  for (unsigned i = 0; i < 32; ++i) {
    unsigned limb = 3 - i / 8;
    value->data.limb[limb] = (value->data.limb[limb] << 8) | t->bytes[(*at)++];
  }
  return 1;
}

/* Each row fixes the argument count and the type of the next variable. */
static int request(Tree *t, unsigned op, unsigned depth, size_t *at, size_t end,
                   Datum *args, unsigned *count, DataType *reply) {
  DataType want[2] = {t->types.key, t->types.value};
  *reply = D_UNIT;
  *count = 0;
  switch (op) {
  case T_GET: *count = 1; *reply = option_of(t->types.value); break;
  case T_PUT: *count = 2; break;
  case T_ERASE: *count = 1; break;
  case T_ENQ: *count = 1; want[0] = t->types.item; break;
  case T_DEQ:
  case T_PEEK: *reply = option_of(t->types.item); break;
  case T_SIZE: *reply = D_NAT; break;
  default: return refuse(t, *at - 1, "REFUSE_BINDER", "Unknown request tag.");
  }
  for (unsigned i = 0; i < *count; ++i) {
    size_t start = *at;
    if (!read_arg(t, at, end, depth, &args[i])) return 0;
    if (args[i].type != want[i]) return refuse(t, start, "REFUSE_BINDER", "Wrong request argument type.");
  }
  return 1;
}

static int check_node(Tree *t, size_t at, size_t limit, unsigned depth, size_t *after) {
  if (at >= limit || t->bytes[at] < 2 || t->bytes[at] > limit - at) return span_error(t, at);
  size_t end = at + t->bytes[at];
  *after = end;
  unsigned tag = t->bytes[at + 1];
  unsigned op = tag & ~TREE_CONDITION;
  if ((tag & TREE_CONDITION) && op != T_PUT && op != T_ENQ)
    return refuse(t, at + 1, "REFUSE_BINDER", "A condition requires put or enqueue.");
  at += 2;
  t->info.nodes++;
  if (depth > t->info.depth) t->info.depth = depth;
  Datum args[2];
  if (op == T_ABORT) {
    if (!t->reference) return refuse(t, at - 1, "REFUSE_TRAP", "A continuation can abort.");
    return at == end ? 1 : span_error(t, at);
  }
  if (t->bounded && op == T_ENQ && !(tag & TREE_CONDITION))
    return refuse(t, at - 1, "REFUSE_TRAP", "A bounded enqueue must check capacity.");
  if (op == T_PURE) {
    if (!read_arg(t, &at, end, depth, args)) return 0;
    if (args[0].type != t->types.result) return refuse(t, at - 1, "REFUSE_BINDER", "Wrong result type.");
  } else {
    if (depth >= TREE_DEPTH) return refuse(t, at - 1, "REFUSE_TRAP", "The reply depth exceeds 64.");
    DataType y;
    if (op == T_CASE) {
      if (!read_arg(t, &at, end, depth, args)) return 0;
      if (!optional(args[0].type)) return refuse(t, at - 1, "REFUSE_BINDER", "Case needs an option.");
      y = args[0].type == D_OPT_NAT ? D_NAT : D_WORD;
      if (!check_node(t, at, end, depth, &at)) return 0;
    } else {
      unsigned count;
      if (!request(t, op, depth, &at, end, args, &count, &y)) return 0;
      t->info.writes |= writing(op);
    }
    t->env[depth].type = y;
    if (!check_node(t, at, end, depth + 1, &at)) return 0;
  }
  return at == end ? 1 : span_error(t, at);
}

static int validate(Tree *t, size_t n) {
  Instance i = t->types;
  if (!scalar(i.key) || !scalar(i.value) || !scalar(i.item) ||
      !(i.result == D_UNIT || scalar(i.result) || optional(i.result)))
    return refuse(t, 0, "REFUSE_BINDER", "Unsupported instance or result type.");
  size_t end;
  if (!t->bytes || !n || n > TREE_BYTES || t->bytes[0] != n) return span_error(t, 0);
  return check_node(t, 0, n, 0, &end);
}

int program_check(const unsigned char *bytes, size_t n, Instance types, TreeInfo *info, Diag *d, const char *def) {
  Tree t = {.bytes = bytes, .types = types, .diag = d, .def = def};
  *info = (TreeInfo){0};
  if (!validate(&t, n)) return 0;
  *info = t.info;
  return 1;
}

int program_check_bounded(const unsigned char *bytes, size_t n, Instance types, TreeInfo *info, Diag *d) {
  Tree t = {.bytes = bytes, .types = types, .diag = d, .def = "preflight", .bounded = 1};
  *info = (TreeInfo){0};
  if (!validate(&t, n)) return 0;
  *info = t.info;
  return 1;
}

int program_check_reference(const unsigned char *bytes, size_t n, Instance types, Diag *d) {
  Tree t = {.bytes = bytes, .types = types, .diag = d, .def = "reference", .reference = 1};
  return validate(&t, n);
}

static int canonical(Datum v) {
  if (v.present > 1 || (!optional(v.type) && v.present)) return 0;
  if (v.type == D_UNIT || (optional(v.type) && !v.present))
    return !(v.data.limb[0] | v.data.limb[1] | v.data.limb[2] | v.data.limb[3]);
  return 1;
}

static int equal_arg(Datum x, Datum y) {
  return x.type == y.type && x.present == y.present && u256_cmp(&x.data, &y.data) == 0;
}

/* Validate the entire word first. Fold one strict subspan per step.
   Only a complete success exposes the number of tentative edits. */
int program_replay(const unsigned char *bytes, size_t n, Instance types, const Reply *tape, size_t size,
                   Preview *out, Diag *d) {
  Tree t = {.bytes = bytes, .types = types, .diag = d, .def = "preflight"};
  Preview tmp = {0};
  *out = tmp;
  if (!validate(&t, n)) return 0;
  tmp.writer = t.info.writes;
  size_t at = 0;
  unsigned depth = 0;
  for (unsigned fuel = t.info.nodes; fuel; --fuel) {
    size_t end = at + bytes[at];
    unsigned tag = bytes[at + 1];
    unsigned op = tag & ~TREE_CONDITION;
    at += 2;
    Datum args[2];
    if (op == T_PURE) {
      if (!read_arg(&t, &at, end, depth, &tmp.value)) return 0;
      if (tmp.used != size) return refuse(&t, at, "REFUSE_REPLY", "Unused replies.");
      *out = tmp;
      return 1;
    }
    if (op == T_CASE) {
      if (!read_arg(&t, &at, end, depth, args)) return 0;
      if (args[0].present) {
        at += bytes[at];
        args[0].type = args[0].type == D_OPT_NAT ? D_NAT : D_WORD;
        args[0].present = 0;
        t.env[depth++] = args[0];
      }
      continue;
    }
    unsigned count;
    DataType type;
    if (!request(&t, op, depth, &at, end, args, &count, &type)) return 0;
    if (!tape || tmp.used >= size) return refuse(&t, at, "REFUSE_REPLY", "Missing reply.");
    const Reply *r = &tape[tmp.used++];
    if (r->op != op) return refuse(&t, at, "REFUSE_REPLY", "Wrong operation.");
    for (unsigned i = 0; i < count; ++i)
      if (!equal_arg(r->args[i], args[i])) return refuse(&t, at, "REFUSE_REPLY", "Wrong argument.");
    if (r->stop != D_OK) {
      Stop allowed = op == T_PUT ? D_OCCUPIED : D_FULL;
      if (!(tag & TREE_CONDITION) || r->stop != allowed || tmp.used != size ||
          r->value.type != D_UNIT || !canonical(r->value))
        return refuse(&t, at, "REFUSE_REPLY", "Invalid stop, payload or extra replies.");
      tmp.stop = r->stop;
      tmp.planned = 0;
      *out = tmp;
      return 1;
    }
    if (r->value.type != type || !canonical(r->value))
      return refuse(&t, at, "REFUSE_REPLY", "Wrong reply type or payload.");
    tmp.planned += writing(op);
    t.env[depth++] = r->value;
  }
  return span_error(&t, at);
}
