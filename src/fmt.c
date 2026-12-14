/* Print the checked syntax with the public codebase printer. */
#include <limits.h>
#include "agent.h"
#include "db/store.h"

typedef struct {
  const char *at, *end;
  int line;
} Comments;

/* Guest syntax has no strings. A comment extends from -- through the
   byte before LF. Move a comment inside a declaration to its next gap. */
static int comments(Comments *c, int before, Text *out) {
  while (c->at < c->end && c->line < before) {
    const char *end = memchr(c->at, '\n', (size_t)(c->end - c->at));
    if (!end) end = c->end;
    const char *p = c->at;
    while (end - p >= 2 && (p[0] != '-' || p[1] != '-')) p++;
    if (end - p >= 2) {
      const char *last = end;
      while (last > p && (last[-1] == ' ' || last[-1] == '\t' || last[-1] == '\r')) last--;
      size_t n = (size_t)(last - p);
      char *line = arena_alloc(&out->s->arena, n + 2);
      if (!line) return problem(out->s, "OOM", "Cannot copy this comment.");
      memcpy(line, p, n);
      line[n] = '\n';
      line[n+1] = 0;
      append(out, line);
      if (out->s->diag.set) return 0;
    }
    c->at = end == c->end ? end : end + 1;
    c->line++;
  }
  return 1;
}

static int layout(Store *s, const char *text, size_t len, const DeclList *decls) {
  Comments c = {text, text + len, 1};
  if (memchr(text, 0, len)) return problem(s, "FMT_INPUT", "Remove the NUL byte.");
  s->nodes = arena_alloc(&s->arena, DB_LIMIT * sizeof(Node));
  if (!s->nodes) return problem(s, "OOM", "Cannot allocate the name table.");
  for (size_t i = 0; i < decls->count; ++i) {
    const Decl *d = &decls->items[i];
    if (d->origin != ORIGIN_PROGRAM) continue;
    if (d->kind != DECL_DEF || !d->name || strlen(d->name) > NAME_LIMIT || s->size == DB_LIMIT)
      return problem(s, "FMT_LIMIT", "Use definitions within the codebase limits.");
    Node *n = &s->nodes[s->size++];
    n->name = d->name;
    n->decl = d;
    n->incoming = s->size;
  }
  /* Reserve all public names before choosing a fresh binder. */
  for (int i = 0; i < s->size; ++i) {
    Node *n = &s->nodes[i];
    if (!comments(&c, n->decl->line, &s->output) || !render(s, n, PUBLIC, &s->output)) return 0;
  }
  if (!comments(&c, INT_MAX, &s->output)) return 0;
  if (s->output.n > BOOK_BYTES) return problem(s, "FMT_LIMIT", "The result exceeds one input file.");
  /* Parentheses can increase parse depth. Never emit an unreadable view. */
  Machine machine = {0};
  DeclList check = {0};
  return front_load(&s->arena, "<formatted>", s->output.p ? s->output.p : "", s->output.n, &check, &s->diag)
      && check_program(&s->arena, &check, &machine, &s->diag, CHECK_GUEST);
}

int format_source(const char *path, const char *text, size_t len, const DeclList *decls, int compare) {
  Store s = {0};
  arena_init(&s.arena, DB_ARENA);
  diag_init(&s.diag);
  s.output.s = &s;
  int status = 0;
  if (!layout(&s, text, len, decls)) {
    diag_print(&s.diag, stderr);
    status = 1;
  } else if (compare) {
    if (len != s.output.n || (len && memcmp(text, s.output.p, len))) {
      fprintf(stderr, "langc: FMT_DIFF: %s: run langc fmt and review the result.\n", path);
      status = 1;
    }
  } else if (s.output.n && fwrite(s.output.p, 1, s.output.n, stdout) != s.output.n) status = 2;
  arena_release(&s.arena);
  return status;
}
