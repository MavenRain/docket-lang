/* Expand the checked S4 prefixes into the length-delimited T1 grammar.
   A local byte gives at most five output bytes. Keep the bound explicit. */
#include "docket_evm.h"
#include <string.h>

static void big(unsigned char *b, unsigned x) {
  b[0] = (unsigned char)(x>>24);
  b[1] = (unsigned char)(x>>16);
  b[2] = (unsigned char)(x>>8);
  b[3] = (unsigned char)x;
}

static const unsigned char *expr(const unsigned char *p, Frame *f) {
  unsigned tag = *p++;
  if (tag < 128) {
    f->b[f->n++] = 0;
    big(f->b+f->n,tag);
    f->n += 4;
  } else {
    f->b[f->n++] = (unsigned char)(tag-127);
    if (tag != 128) {
      memcpy(f->b+f->n,p,32);
      f->n += 32;
      p += 32;
    }
  }
  return p;
}

static void tree(const unsigned char *p, Frame *f) {
  unsigned tag = p[1], op = tag & ~TREE_CONDITION;
  size_t at = f->n;
  p += 2;
  f->b[at] = op == T_PURE ? 0 : op == T_CASE ? 2 : 1;
  f->n += 5;
  if (op == T_PURE) expr(p,f);
  else if (op == T_CASE) {
    p = expr(p,f);
    tree(p,f);
    tree(p+*p,f);
  } else {
    f->b[f->n++] = (unsigned char)(tag-1);
    if (op <= T_ENQ) p = expr(p,f);
    if (op == T_PUT) p = expr(p,f);
    tree(p,f);
  }
  big(f->b+at+1,(unsigned)(f->n-at-5));
}

static int ring(Profile p, Diag *d) {
  if (!p.bounded || !p.capacity || p.capacity > MODEL_LIMIT)
    return diag_fail(d,"REFUSE_INSTANCE","T1","Use a ring with capacity 1 to 128.");
  return 1;
}

static int encode(Profile p, const ModelCode *c, const unsigned char *root, Frame *out, Diag *d) {
  if (!root || model_policy(p,c,d) == DENIED) return 0;
  if (c->size > WIRE_MAX/5) return diag_fail(d,"REFUSE_TRAP","T1","Check the program bound.");
  Frame f = {.n=PREFIX};
  big(f.b,SELECT);
  memcpy(f.b+4,root,48);
  f.b[52] = (unsigned char)p.types.result;
  tree(c->bytes,&f);
  *out = f;
  return 1;
}

int wire_program(Profile p, const ModelCode *c, const unsigned char *root, Frame *out, Diag *d) {
  return ring(p,d) && encode(p,c,root,out,d);
}

int wire_linear_fixture(Profile p, const ModelCode *c, const unsigned char *root, Frame *out, Diag *d) {
  return !p.bounded && encode(p,c,root,out,d);
}

int wire_direct(Profile p, unsigned op, const Datum *args, size_t n, const unsigned char *root,
                Frame *out, Diag *d) {
  ModelCode c;
  if (!root || !ring(p,d) || !model_direct(p,op,args,n,&c,d)) return 0;
  Frame f = {.n=FRAME+32*n};
  big(f.b,SELECT+op);
  memcpy(f.b+4,root,48);
  for (size_t i=0;i<n;++i) word_store(f.b+FRAME+32*i,args[i].data);
  *out = f;
  return 1;
}
