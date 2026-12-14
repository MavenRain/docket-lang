/* Resolve the source tree once. Keep binding slots outside the object key. */
#include <stdlib.h>
#include "db/store.h"
#include "keccak.h"

void digest(char out[DIGEST], const char *text) {
  unsigned char bytes[32];
  static const char hex[] = "0123456789abcdef";
  keccak256((const unsigned char *)text, strlen(text), bytes);
  for (int i = 0; i < 32; ++i) {
    out[2*i] = hex[bytes[i] >> 4];
    out[2*i+1] = hex[bytes[i] & 15];
  }
  out[64] = 0;
}

void append(Text *t, const char *p) {
  if (!p) return;
  size_t n = strlen(p);
  if (n > 16*BOOK_BYTES || t->n > 16*BOOK_BYTES - n) {
    problem(t->s, "DB_LIMIT", "A text view exceeds 16 MiB.");
    return;
  }
  if (t->n + n + 1 > t->cap) {
    size_t cap = t->cap ? t->cap : 128;
    while (cap < t->n + n + 1) cap *= 2;
    char *buf = arena_alloc(&t->s->arena, cap);
    if (!buf) {
      problem(t->s, "OOM", "Cannot allocate a text view.");
      return;
    }
    if (t->n) memcpy(buf, t->p, t->n);
    t->p = buf;
    t->cap = cap;
  }
  memcpy(t->p + t->n, p, n + 1);
  t->n += n;
}

void number(Text *t, uint64_t n) {
  char buf[32];
  snprintf(buf, sizeof buf, "%llu", (unsigned long long)n);
  append(t, buf);
}

void json_string(Text *t, const char *p) {
  append(t, "\"");
  for (; p && *p; ++p) {
    unsigned char ch = (unsigned char)*p;
    char tmp[8] = {0};
    if (ch < 32 || ch >= 127) snprintf(tmp, sizeof tmp, "\\u%04x", (unsigned)ch);
    else if (ch == '"' || ch == '\\') { tmp[0] = '\\'; tmp[1] = (char)ch; }
    else tmp[0] = (char)ch;
    append(t, tmp);
  }
  append(t, "\"");
}

Node *lookup(Store *s, const char *name, int slot) {
  for (int i = 0; i < s->size; ++i) {
    Node *n = &s->nodes[i];
    if (!strcmp(name, slot ? n->slot : n->name)) return n;
  }
  return NULL;
}

typedef struct Local {
  const char *name;
  const struct Local *next;
  unsigned level;
  char fresh[NAME_LIMIT + 2];
} Local;

typedef struct {
  Node *node;
  View mode;
  Text *out;
  int type, collect;
} Writer;

static void variable(Writer *w, const Local *l, const char *name) {
  Text *out = w->out;
  Store *s = out->s;
  unsigned index = 0;
  for (; l; l = l->next, ++index) {
    if (l->name && !strcmp(l->name, name)) {
      if (w->mode == HASH) { append(out, "$"); number(out, index); }
      else append(out, l->fresh);
      return;
    }
  }
  Node *node = w->node;
  Node *ref = lookup(s, name, !node->incoming);
  if (!ref) {
    append(out, name);
    return;
  }
  if (w->collect) {
    if (node->incoming && ref->incoming && ref->incoming >= node->incoming) {
      problem(s, "REF_FORWARD", "Use an earlier definition. Cycles and forward references are invalid.");
      return;
    }
    Edge *e = node->edges;
    while (e && e->to != ref) e = e->next;
    if (!e) {
      e = arena_alloc(&s->arena, sizeof *e);
      if (!e) { problem(s, "OOM", "Cannot allocate a reference."); return; }
      e->to = ref;
      e->next = node->edges;
      node->edges = e;
    }
    e->in_type |= w->type;
  }
  switch (w->mode) {
  case SLOT: append(out, ref->slot); break;
  case PUBLIC: append(out, ref->name); break;
  case HASH:
    append(out, "#");
    if (!ref->hash[0]) problem(s, "DB_CORRUPT", "A referenced hash is missing.");
    append(out, ref->hash);
    break;
  }
}

static void term(Writer *w, const Local *locals, const Term *t, unsigned depth) {
  Text *out = w->out;
  Store *s = out->s;
  if (s->diag.set) return;
  if (!t || depth > 800) { problem(s, "DB_LIMIT", "The syntax tree is too deep."); return; }
  switch (t->kind) {
  case TERM_VAR: variable(w, locals, t->name); break;
  case TERM_NAT: number(out, t->nat); break;
  case TERM_WORD: {
    char buf[96];
    word_text(t->nat, t->word, buf, sizeof buf);
    append(out, buf);
    break;
  }
  case TERM_UNIV: append(out, "(Type "); number(out, t->nat); append(out, ")"); break;
  case TERM_LAM: case TERM_PI: case TERM_SIGMA: {
    Local here = {.name=t->name, .next=locals, .level=locals ? locals->level+1 : 0};
    snprintf(here.fresh, sizeof here.fresh, "b%u", here.level);
    while (w->mode == PUBLIC && lookup(s, here.fresh, 0)) strcat(here.fresh, "'");
    const char *binder = w->mode == HASH ? "_" : here.fresh;
    append(out, t->kind == TERM_LAM ? "(fun " : "(");
    if (t->left) append(out, "(");
    append(out, binder);
    if (t->left) {
      append(out, " : ");
      term(w, locals, t->left, depth+1);
      append(out, ")");
    }
    append(out, t->kind == TERM_LAM ? " => " : t->kind == TERM_PI ? " -> " : " * ");
    term(w, &here, t->right, depth+1);
    append(out, ")");
    break;
  }
  case TERM_APP: case TERM_PAPP: case TERM_IMEET: case TERM_IJOIN: case TERM_BRANCH:
    if (t->kind != TERM_BRANCH) append(out, "(");
    term(w, locals, t->left, depth+1);
    append(out, t->kind == TERM_APP ? " " : t->kind == TERM_PAPP ? " @ " :
           t->kind == TERM_IMEET ? " /\\ " : t->kind == TERM_IJOIN ? " \\/ " : " -> ");
    term(w, locals, t->right, depth+1);
    if (t->kind != TERM_BRANCH) append(out, ")");
    break;
  case TERM_INEG:
    append(out, "(~");
    term(w, locals, t->left, depth+1);
    append(out, ")");
    break;
  case TERM_SYSTEM:
    append(out, "[");
    for (const Term *p = t; p && p->left; p = p->right) {
      if (p != t) append(out, ", ");
      term(w, locals, p->left, depth+1);
    }
    append(out, "]");
    break;
  }
}

static int write_decl(Writer *w) {
  Text *out = w->out;
  Node *n = w->node;
  const Decl *d = n->decl;
  append(out, "def ");
  if (d->role) { append(out, "["); append(out, d->role); append(out, "] "); }
  append(out, w->mode == PUBLIC ? n->name : w->mode == SLOT ? n->slot : "_");
  if (d->type) {
    append(out, " : ");
    w->type = 1;
    term(w, NULL, d->type, 0);
  }
  append(out, " := ");
  w->type = 0;
  term(w, NULL, d->body, 0);
  append(out, "\n");
  return !out->s->diag.set;
}

int render(Store *s, Node *n, View mode, Text *out) {
  out->s = s;
  Writer w = {.node=n, .mode=mode, .out=out};
  return write_decl(&w);
}

int resolve(Store *s, Node *n) {
  Text t = {.s=s};
  Writer w = {.node=n, .mode=SLOT, .out=&t, .collect=1};
  if (!write_decl(&w)) return 0;
  if (!n->incoming && strcmp(t.p, n->source))
    return problem(s, "DB_CORRUPT", "The live binding source is inconsistent.");
  n->source = t.p;
  return 1;
}

/* Version 1 uses the S3 kernel tag numbers. Counted children and a
   terminator make each node self-delimiting. Binder names are absent. */
static void core(Text *b, Machine *m, const Core *c, unsigned depth) {
  if (b->s->diag.set) return;
  if (!c) { append(b, "-"); return; }
  if (depth > 2000) { problem(b->s, "DB_LIMIT", "The type is too deep."); return; }
  append(b, "(");
  number(b, c->kind);
  append(b, ":");
  switch (c->kind) {
  case CORE_VAR: number(b, c->index); break;
  case CORE_GLOBAL: {
    if (c->index >= m->def_count) { problem(b->s, "DB_CORRUPT", "Invalid global."); break; }
    DefInfo *info = &m->defs[c->index];
    Node *n = info->origin == ORIGIN_PROGRAM ? lookup(b->s, info->name, 0) : NULL;
    if (n) { append(b, "#"); append(b, n->hash); }
    else append(b, info->name);
    break;
  }
  case CORE_NAT: case CORE_UNIV: number(b, c->nat); break;
  case CORE_WORD: {
    char tmp[96];
    word_text(c->nat, c->word, tmp, sizeof tmp);
    append(b, tmp);
    break;
  }
  case CORE_OP:
    number(b, c->op); append(b, "/"); number(b, c->inst);
    append(b, "/"); number(b, c->field);
    break;
  case CORE_LAM: case CORE_PI: case CORE_SIGMA: case CORE_APP: case CORE_PLAM:
  case CORE_PAPP: case CORE_PATHP: case CORE_INEG: case CORE_IMEET: case CORE_IJOIN:
    core(b, m, c->a, depth+1);
    core(b, m, c->b, depth+1);
    break;
  case CORE_IZERO: case CORE_IONE: break;
  }
  append(b, "["); number(b, c->argc); append(b, "]");
  for (uint32_t i = 0; i < c->argc; ++i) core(b, m, c->args[i], depth+1);
  append(b, ")");
}

const char *normal_type(Store *s, Machine *m, const Value *v) {
  Text b = {.s=s};
  const Core *quoted = quote_value(m, 0, v);
  if (!quoted || s->diag.set) { problem(s, "DB_TYPE", "Cannot quote the resolved type."); return NULL; }
  append(&b, "Docket/type/1\n");
  core(&b, m, quoted, 0);
  return s->diag.set ? NULL : b.p;
}

const char *object_tree(Store *s, Node *n, const char *kind, const char *normal) {
  Text b = {.s=s};
  append(&b, "Docket/def/1\n");
  append(&b, kind);
  append(&b, "\n");
  append(&b, normal);
  append(&b, "\n");
  return render(s, n, HASH, &b) ? b.p : NULL;
}
