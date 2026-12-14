/* Keep the old graph until all checks of the replacement graph succeed. */
#include <stdlib.h>
#include "db/store.h"

static int corrupt(Store *s) {
  return problem(s, "DB_CORRUPT", "A checked object, reference or binding does not match its key.");
}

static void locate(Store *s, Node *n) {
  s->subject = n->name;
  s->line = n->decl ? n->decl->line : 0;
  s->column = n->decl ? n->decl->col : 0;
  if (!n->incoming && n->previous_line) {
    s->file = "code.lang";
    s->line = n->previous_line;
    s->column = 1;
  } else if (n->incoming) s->file = s->input_path;
}

static int guest_def(Store *s, const Decl *d) {
  if (d->kind != DECL_DEF || d->is_rec || d->is_law || d->is_event || d->is_state || d->is_sealed)
    return problem(s, "REFUSE_DATA", "Use a nonrecursive checked Docket definition.");
  if (!d->name || strlen(d->name) > NAME_LIMIT)
    return problem(s, "DB_LIMIT", "Use at most 63 bytes in a definition name.");
  return 1;
}

static int visit(Store *s, Node *n) {
  if (n->color == 2) return 1;
  if (n->color) {
    locate(s, n);
    return problem(s, "REF_CYCLE", "An edit introduces a dependency cycle.");
  }
  n->color = 1;
  for (Edge *e = n->edges; e; e = e->next) if (!visit(s, e->to)) return 0;
  n->color = 2;
  n->order = s->sorted;
  s->order[s->sorted++] = n;
  return 1;
}

static int by_name(const void *x, const void *y) {
  return strcmp((*(Node *const *)x)->name, (*(Node *const *)y)->name);
}

int arrange(Store *s) {
  Node *roots[DB_LIMIT];
  s->sorted = 0;
  for (int i = 0; i < s->size; ++i) {
    roots[i] = &s->nodes[i];
    roots[i]->color = 0;
  }
  qsort(roots, (size_t)s->size, sizeof *roots, by_name);
  for (int i = 0; i < s->size; ++i) if (!visit(s, roots[i])) return 0;
  return 1;
}

static int read_edges(Store *s, Node *n) {
  int need = 0;
  for (Edge *e = n->edges; e; e = e->next) {
    Edge *p = n->edges;
    while (p != e && strcmp(p->to->prior, e->to->prior)) p = p->next;
    if (p == e) ++need;
  }
  sqlite3_stmt *q = statement(s, "SELECT to_hash,in_type FROM refs WHERE from_hash=?1", n->prior);
  while (next_row(s, q)) {
    const char *hash = column(s, q, 0);
    int in_type = -1;
    for (Edge *e = n->edges; e; e = e->next)
      if (!strcmp(e->to->prior, hash) && e->in_type > in_type) in_type = e->in_type;
    if (in_type != sqlite3_column_int(q, 1)) corrupt(s);
    --need;
  }
  if (!finish(s, q) || need) return corrupt(s);
  if (n->stale) return 1;
  const char *trace = scalar(s, "SELECT coalesce(group_concat(to_hash,',' ORDER BY to_hash),'') "
     "FROM unfolds WHERE from_hash=?1 AND checker_hash=?2", n->prior, s->checker);
  return (trace && !strcmp(trace, n->old_trace)) || corrupt(s);
}

static Node *new_node(Store *s, const char *name) {
  if (s->size == DB_LIMIT) {
    problem(s, "DB_LIMIT", "Use at most 1024 active names.");
    return NULL;
  }
  Node *n = &s->nodes[s->size++];
  n->name = name;
  Text slot = {.s=s};
  append(&slot, "r");
  number(&slot, (uint64_t)s->size);
  n->slot = slot.p;
  return s->diag.set ? NULL : n;
}

int load_book(Store *s) {
  Text source = {.s=s};
  s->nodes = arena_alloc(&s->arena, DB_LIMIT * sizeof *s->nodes);
  s->order = arena_alloc(&s->arena, DB_LIMIT * sizeof *s->order);
  if (!s->nodes || !s->order) return problem(s, "OOM", "Cannot load the bindings.");
  sqlite3_stmt *q = statement(s,
    "SELECT n.name,n.slot,n.source,n.hash,d.kind,d.type_hash,d.tree,d.normal,d.display,"
    "c.checker_hash,c.trace,c.kind,c.verdict FROM names n LEFT JOIN defs d ON d.hash=n.hash "
    "LEFT JOIN checks c ON c.hash=n.hash ORDER BY length(n.slot),n.slot");
  while (next_row(s, q)) {
    Node *n = new_node(s, column(s, q, 0));
    if (!n) break;
    s->subject = n->name;
    if (strcmp(n->slot, column(s, q, 1)) || !*n->name || strlen(n->name)>NAME_LIMIT) { corrupt(s); break; }
    n->source = column(s, q, 2);
    n->prior = column(s, q, 3);
    n->old_kind = column(s, q, 4);
    n->old_type = column(s, q, 5);
    n->old_tree = column(s, q, 6);
    n->old_normal = column(s, q, 7);
    n->old_display = column(s, q, 8);
    n->stale = strcmp(column(s, q, 9), s->checker) != 0;
    n->old_trace = column(s, q, 10);
    if (strcmp(n->old_kind, column(s, q, 11)) || strcmp(column(s, q, 12), "pass")) { corrupt(s); break; }
    digest(n->hash, n->old_tree);
    digest(n->type, n->old_normal);
    if (strcmp(n->hash, n->prior) || strcmp(n->type, n->old_type)) { corrupt(s); break; }
    append(&source, n->source);
    if (source.n > BOOK_BYTES) { corrupt(s); break; }
  }
  if (!finish(s, q)) return 0;
  if (!s->size) return 1;
  DeclList book = {0};
  if (!front_load(&s->arena, "names", source.p, source.n, &book, &s->diag)) return 0;
  size_t first = book.count - (size_t)s->size;
  if (book.count < (size_t)s->size || (first && book.items[first-1].origin == ORIGIN_PROGRAM)) return corrupt(s);
  for (int i = 0; i < s->size; ++i) {
    Node *n = &s->nodes[i];
    n->decl = &book.items[first+i];
    locate(s, n);
    if (n->decl->origin != ORIGIN_PROGRAM || !guest_def(s, n->decl) || strcmp(n->slot, n->decl->name) ||
        !resolve(s, n)) return corrupt(s);
    const char *tree = object_tree(s, n, n->old_kind, n->old_normal);
    if (!tree || strcmp(tree, n->old_tree) || !read_edges(s, n)) return corrupt(s);
    n->prior_edges = n->edges;
  }
  if (!arrange(s)) return 0;
  for (int i = 0; i < s->size; ++i) s->order[i]->previous_line = i+1;
  return 1;
}

static int input(Store *s, const char *path) {
  s->subject = NULL;
  s->line = s->column = 0;
  s->file = s->input_path = path;
  char *buf = arena_alloc(&s->arena, BOOK_BYTES+1);
  if (!buf) return problem(s, "OOM", "Cannot read the input.");
  FILE *f = fopen(path, "rb");
  if (!f) return problem(s, "IO", "Cannot open the source file.");
  size_t n = fread(buf, 1, BOOK_BYTES+1, f);
  int bad = ferror(f);
  if (fclose(f) || bad) return problem(s, "IO", "Cannot read the source file.");
  if (n > BOOK_BYTES) return problem(s, "IO_SIZE", "Use at most 1 MiB of source.");
  DeclList decls = {0};
  if (!front_load(&s->arena, path, buf, n, &decls, &s->diag)) return 0;
  for (size_t i = 0; i < decls.count; ++i) {
    const Decl *d = &decls.items[i];
    if (d->origin != ORIGIN_PROGRAM) continue;
    s->subject = d->name;
    s->line = d->line;
    s->column = d->col;
    if (!guest_def(s, d)) return 0;
    Node *node = lookup(s, d->name, 0);
    if (!node) node = new_node(s, d->name);
    if (!node) return 0;
    if (node->incoming) return problem(s, "REFUSE_NAME", "The edit defines a name twice.");
    node->decl = d;
    node->incoming = ++s->count.parsed;
    node->edges = NULL;
  }
  if (!s->count.parsed) return problem(s, "DB_EMPTY", "Supply at least one definition.");
  size_t total = 0;
  for (int i = 0; i < s->size; ++i) {
    Node *node = &s->nodes[i];
    locate(s, node);
    if (node->incoming && !resolve(s, node)) return 0;
    total += strlen(node->source);
  }
  if (total > BOOK_BYTES) return problem(s, "DB_LIMIT", "The stored view exceeds 1 MiB.");
  return arrange(s);
}

/* The original graph determines the update obligation. An explicit
   replacement can remove an edge. It cannot hide a required update. */
static int require_updates(Store *s, Node *root) {
  if (root->shift) return 1;
  root->shift = 1;
  for (int i = 0; i < s->size; ++i) {
    Node *n = &s->nodes[i];
    for (Edge *e = n->prior_edges; e; e = e->next) if (e->to == root) {
      if (!n->incoming) {
        locate(s, n);
        return diag_fail(&s->diag, "TYPE_CHANGE", n->name,
          "The resolved type of %s changed. Include %s in this edit.", root->name, n->name);
      }
      if (!require_updates(s, n)) return 0;
    }
  }
  return 1;
}

static int prepare(void *ctx, const Decl *d, int *reuse) {
  Store *s = ctx;
  while (s->cursor < s->size && !s->order[s->cursor]->needed) ++s->cursor;
  if (s->cursor >= s->size) return corrupt(s);
  Node *n = s->order[s->cursor];
  locate(s, n);
  if (strcmp(n->name, d->name)) return corrupt(s);
  n->affected = n->incoming || n->stale;
  for (Edge *e = n->edges; e; e = e->next) {
    if (e->to->changed || e->to->stale || e->to->shift) {
      n->affected = 1;
      if (e->in_type || e->to->shift || e->to->stale ||
          (n->old_trace && e->to->prior && strstr(n->old_trace, e->to->prior))) n->replay = 1;
    }
  }
  *reuse = n->affected && !n->incoming && !n->stale && !n->replay &&
           !strcmp(n->old_kind, "term") && !*n->old_trace && n->edges &&
           !n->edges->in_type;
  for (Edge *e = n->edges; e; e = e->next)
    if (e->in_type) *reuse = 0;
  return 1;
}

static int trace_edges(Store *s, Node *n, Machine *m, const DefInfo *def) {
  const char *hashes[DB_LIMIT];
  int count = 0;
  for (const Unfold *u = def->unfolds; u; u = u->next) {
    Node *p = lookup(s, m->defs[u->index].name, 0);
    if (!p || p->order >= n->order) return corrupt(s);
    int i = 0;
    while (i < count && strcmp(hashes[i], p->hash) < 0) ++i;
    if (i < count && !strcmp(hashes[i], p->hash)) continue;
    if (count == DB_LIMIT) return corrupt(s);
    memmove(&hashes[i+1], &hashes[i], (size_t)(count-i) * sizeof *hashes);
    hashes[i] = p->hash;
    ++count;
  }
  Text out = {.s=s};
  for (int i = 0; i < count; ++i) {
    if (i) append(&out, ",");
    append(&out, hashes[i]);
  }
  n->trace = out.p ? out.p : "";
  return !s->diag.set;
}

static int accept(void *ctx, const Decl *d, Machine *m) {
  Store *s = ctx;
  Node *n = s->order[s->cursor++];
  DefInfo *def = &m->defs[m->def_count-1];
  n->law = def->type->kind == VAL_PATHP;
  n->kind = d->role ? d->role : n->law ? "proof" : def->type->kind == VAL_UNIV ? "type" : "term";
  n->normal = normal_type(s, m, def->type);
  if (!n->normal || !trace_edges(s, n, m, def)) return 0;
  digest(n->type, n->normal);
  n->tree = object_tree(s, n, n->kind, n->normal);
  if (!n->tree) return 0;
  digest(n->hash, n->tree);
  n->changed = !n->prior || strcmp(n->prior, n->hash);
  n->reused = def->reused;
  if (n->reused && strcmp(n->old_type, n->type)) return corrupt(s);
  if (n->prior && strcmp(n->old_type, n->type) && !require_updates(s, n)) return 0;
  if (!n->affected && n->changed) return corrupt(s);
  char buf[16384];
  if (!value_print(m, NULL, 0, def->type, buf, sizeof buf))
    return problem(s, "DB_LIMIT", "Cannot print the resolved type.");
  n->display = arena_strndup(&s->arena, buf, strlen(buf));
  if (!n->display) return problem(s, "OOM", "Cannot retain the type.");
  n->cost = EVAL_FUEL_STEPS - m->fuel;
  if (n->reused) ++s->count.reused;
  else if (n->affected) {
    ++s->count.typed;
    s->count.laws += n->law;
    s->count.rechecked += !n->incoming;
    s->count.tests += !strcmp(n->kind, "test");
    s->count.contracts += !strcmp(n->kind, "contract");
  } else ++s->count.imports;
  s->count.stale += n->stale;
  s->count.rehashed += n->changed && !n->incoming;
  return 1;
}

static int preflight(Store *s) {
  Text text = {.s=s};
  /* First mark replacements and their users. Then include the imports
     of those users. Do not elaborate disconnected components. */
  for (int i = 0; i < s->size; ++i) {
    Node *n = s->order[i];
    n->needed = n->incoming || n->stale;
    for (Edge *e = n->edges; e; e = e->next) n->needed |= e->to->needed;
  }
  for (int i = s->size-1; i >= 0; --i) {
    Node *n = s->order[i];
    if (n->needed)
      for (Edge *e = n->edges; e; e = e->next) e->to->needed = 1;
  }
  Text omitted = {.s=s};
  for (int i = 0; i < s->size; ++i) {
    Node *n = s->order[i];
    if (!render(s, n, PUBLIC, n->needed ? &text : &omitted)) return 0;
  }
  if (text.n + omitted.n > BOOK_BYTES) return problem(s, "DB_LIMIT", "The export exceeds 1 MiB.");
  DeclList checked = {0};
  Machine m = {0};
  if (!front_load(&s->arena, "code.lang", text.p, text.n, &checked, &s->diag)) return 0;
  CheckPlan plan = {s, prepare, accept};
  if (!check_planned(&s->arena, &checked, &m, &s->diag, CHECK_GUEST, &plan)) {
    Node *n = lookup(s, s->diag.def, 0);
    if (n) locate(s, n);
    return 0;
  }
  while (s->cursor < s->size && !s->order[s->cursor]->needed) ++s->cursor;
  return s->cursor == s->size || corrupt(s);
}

static int save_object(Store *s, Node *n) {
  locate(s, n);
  if (!execute(s, "INSERT INTO defs VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(hash) DO NOTHING",
               n->hash, n->kind, n->tree, n->type, n->normal, n->display)) return 0;
  if (!scalar(s, "SELECT 1 FROM defs WHERE hash=?1 AND tree=?2 AND kind=?3 AND type_hash=?4 AND normal=?5",
              n->hash, n->tree, n->kind, n->type, n->normal))
    return problem(s, "DB_COLLISION", "The object bytes do not match the stored digest.");
  for (Edge *e = n->edges; e; e = e->next) {
    if (!execute(s, "INSERT INTO refs VALUES(?1,?2,?3) ON CONFLICT(from_hash,to_hash) "
      "DO UPDATE SET in_type=max(in_type,excluded.in_type) WHERE in_type<excluded.in_type",
      n->hash, e->to->hash, e->in_type ? "1" : "0")) return 0;
  }
  for (const char *p = n->trace; *p; ) {
    char hash[DIGEST];
    memcpy(hash, p, 64);
    hash[64] = 0;
    if (!execute(s, "INSERT INTO unfolds VALUES(?1,?2,?3) ON CONFLICT DO NOTHING",
                 n->hash, hash, s->checker)) return 0;
    p += 64;
    if (*p) ++p;
  }
  char cost[32];
  snprintf(cost, sizeof cost, "%llu", (unsigned long long)n->cost);
  return execute(s, "INSERT INTO checks VALUES(?1,?2,?3,'pass',?4,?5) ON CONFLICT(hash) DO UPDATE SET "
       "checker_hash=excluded.checker_hash,kind=excluded.kind,cost=excluded.cost,trace=excluded.trace "
       "WHERE checker_hash!=excluded.checker_hash", n->hash, n->kind, s->checker, cost, n->trace) &&
    execute(s, "INSERT INTO names VALUES('program',?1,?2,?3,?4) ON CONFLICT(namespace,name) DO UPDATE SET "
       "hash=excluded.hash,source=excluded.source", n->name, n->slot, n->hash, n->source) &&
    log_change(s, n->prior ? n->name : NULL, n->name, n->prior, n->hash);
}

int add_file(Store *s, const char *path) {
  if (!load_book(s) || !input(s, path) || !preflight(s)) return 0;
  for (int i = 0; i < s->size; ++i) {
    Node *n = s->order[i];
    if (n->affected && !save_object(s, n)) return 0;
  }
  return 1;
}

int rename_def(Store *s, const char *old, const char *name) {
  s->subject = name;
  if (!*name || strlen(name) > NAME_LIMIT || !strcmp(old, name))
    return problem(s, "REFUSE_NAME", "Supply a different identifier with at most 63 bytes.");
  char buf[128];
  int len = snprintf(buf, sizeof buf, "def %s : Nat := 0\n", name);
  Machine m = {0};
  DeclList ds = {0};
  if (len < 0 || (size_t)len >= sizeof buf ||
      !front_load(&s->arena, "rename", buf, (size_t)len, &ds, &s->diag) || !ds.count ||
      !ds.items[ds.count-1].name || strcmp(ds.items[ds.count-1].name, name) ||
      !check_program(&s->arena, &ds, &m, &s->diag, CHECK_GUEST))
    return problem(s, "REFUSE_NAME", "Use a valid guest identifier.");
  if (scalar(s, "SELECT 1 FROM names WHERE namespace='program' AND name=?1", name))
    return problem(s, "REFUSE_NAME", "The new name already exists.");
  s->subject = old;
  const char *hash = scalar(s, "SELECT hash FROM names WHERE namespace='program' AND name=?1", old);
  if (!hash) return problem(s, "NAME_UNKNOWN", "The old name does not exist.");
  return execute(s, "UPDATE names SET name=?1 WHERE namespace='program' AND name=?2", name, old) &&
    log_change(s, old, name, hash, hash);
}
