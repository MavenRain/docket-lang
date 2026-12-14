/* JSON lines use the same snapshot for resolution and selection. */
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include "db/store.h"

static int rows(Store *s, sqlite3_stmt *q) {
  Text *out = &s->output;
  while (next_row(s, q)) {
    append(out, "{");
    for (int i = 0; i < sqlite3_column_count(q); ++i) {
      const char *key = sqlite3_column_name(q, i);
      if (!key) { problem(s, "OOM", "Cannot read the query columns."); break; }
      if (i) append(out, ",");
      json_string(out, key);
      append(out, ":");
      int type = sqlite3_column_type(q, i);
      if (type == SQLITE_NULL) append(out, "null");
      else if (type == SQLITE_INTEGER) append(out, column(s, q, i));
      else json_string(out, column(s, q, i));
    }
    append(out, "}\n");
  }
  return finish(s, q);
}

static const char *resolve_key(Store *s, const char *key) {
  const char *hash = scalar(s, "SELECT hash FROM names WHERE name=?1 AND namespace='program'", key);
  if (!hash && strlen(key) == 64) hash = scalar(s, "SELECT hash FROM defs WHERE hash=?1", key);
  if (!hash) problem(s, "NAME_UNKNOWN", "Use a live name or a stored hash.");
  return hash;
}

static int view_text(Store *s, Text *view) {
  if (!load_book(s)) return 0;
  for (int i = 0; i < s->size; ++i)
    if (!render(s, s->order[i], PUBLIC, view)) return 0;
  if (!view->n || view->n > BOOK_BYTES) return problem(s, "DB_LIMIT", "The view must fit one input file.");
  return 1;
}

/* Accept a type expression in the active context, a type digest or a
   definition digest. Match the normalized type, never a pretty prefix. */
static const char *signature(Store *s, const char *key) {
  if (strlen(key) == 64) {
    const char *type = scalar(s, "SELECT type_hash FROM defs WHERE hash=?1", key);
    return type ? type : key;
  }
  Text view = {.s=s};
  if (!view_text(s, &view)) return NULL;
  char probe[NAME_LIMIT+2] = "DocketSignature";
  while (lookup(s, probe, 0)) strcat(probe, "'");
  append(&view, "def ");
  append(&view, probe);
  append(&view, " := ");
  append(&view, key);
  append(&view, "\n");
  DeclList list = {0};
  Machine m = {0};
  if (s->diag.set || !front_load(&s->arena, "signature", view.p, view.n, &list, &s->diag) ||
      !check_program(&s->arena, &list, &m, &s->diag, CHECK_GUEST) || !m.def_count) return NULL;
  const DefInfo *d = &m.defs[m.def_count-1];
  if (strcmp(d->name, probe) || d->type->kind != VAL_UNIV) {
    problem(s, "TYPE_EXPECTED", "Supply one type expression.");
    return NULL;
  }
  const char *normal = normal_type(s, &m, def_value(&m, m.def_count-1));
  char *hash = arena_alloc(&s->arena, DIGEST);
  if (!normal || !hash) return NULL;
  digest(hash, normal);
  return hash;
}

int query(Store *s, int argc, char **argv) {
  const char *op = argv[0], *key = argc > 1 ? argv[1] : NULL;
  s->subject = key;
  if (argc > 2) return problem(s, "USAGE", "Supply at most one query argument.");
  if (!strcmp(op, "name"))
    return rows(s, statement(s, "SELECT name,hash FROM names WHERE namespace='program' "
                             "AND (?1 IS NULL OR name=?1) ORDER BY name", key));
  if (!strcmp(op, "history"))
    return rows(s, statement(s, "SELECT * FROM txlog WHERE ?1 IS NULL OR old_name=?1 OR new_name=?1 "
                             "OR old_hash=?1 OR new_hash=?1 OR tx=?1 ORDER BY id", key));
  if (!key) return problem(s, "USAGE", "Supply a name, a hash or a type.");
  if (!strcmp(op, "hash"))
    return rows(s, statement(s, "SELECT d.hash,d.kind,d.tree,d.type_hash,d.display AS type,n.name,"
      "c.checker_hash,c.verdict,c.cost,(c.checker_hash=?2) AS current FROM defs d "
      "JOIN checks c ON c.hash=d.hash LEFT JOIN names n ON n.hash=d.hash WHERE d.hash=?1 ORDER BY n.name",
      key, s->checker));
  if (!strcmp(op, "find-by-signature")) {
    const char *type = signature(s, key);
    return type && rows(s, statement(s, "SELECT n.name,n.hash,d.display AS type,d.type_hash FROM defs d "
      "JOIN names n ON n.hash=d.hash WHERE d.type_hash=?1 ORDER BY n.name", type));
  }
  const char *hash = resolve_key(s, key);
  if (!hash) return 0;
  if (!strcmp(op, "type"))
    return rows(s, statement(s, "SELECT hash,display AS type,type_hash FROM defs WHERE hash=?1", hash));
  if (!strcmp(op, "refs"))
    return rows(s, statement(s, "SELECT r.to_hash AS hash,n.name,r.in_type FROM refs r LEFT JOIN names n "
      "ON n.hash=r.to_hash WHERE r.from_hash=?1 ORDER BY n.name,r.to_hash", hash));
  if (!strcmp(op, "callers"))
    return rows(s, statement(s, "SELECT n.name,n.hash,r.in_type FROM refs r JOIN names n ON n.hash=r.from_hash "
      "WHERE r.to_hash=?1 ORDER BY n.name", hash));
  if (!strcmp(op, "dependents"))
    return rows(s, statement(s, "WITH RECURSIVE reach(h) AS (SELECT ?1 UNION SELECT r.from_hash "
      "FROM reach JOIN refs r ON r.to_hash=reach.h JOIN names n ON n.hash=r.from_hash) "
      "SELECT n.name,n.hash FROM reach JOIN names n ON n.hash=reach.h WHERE h!=?1 ORDER BY n.name", hash));
  return problem(s, "USAGE", "Unknown query.");
}

int export_book(Store *s, const char *dir) {
  Text view = {.s=s}, path = {.s=s};
  if (!view_text(s, &view)) return 0;
  append(&path, dir);
  append(&path, "/code.lang");
  if (s->diag.set) return 0;
  if (!*dir || (mkdir(dir, 0755) && errno != EEXIST))
    return problem(s, "IO", "Cannot create the export directory.");
  int fd = open(path.p, O_WRONLY | O_CREAT | O_EXCL, 0644);
  if (fd < 0) return problem(s, "IO", "Use an export directory without code.lang.");
  size_t pos = 0;
  while (pos < view.n) {
    ssize_t n = write(fd, view.p + pos, view.n - pos);
    if (n > 0) pos += (size_t)n;
    else if (n == 0 || errno != EINTR) break;
  }
  if (close(fd) || pos != view.n) {
    if (unlink(path.p)) return problem(s, "IO", "Cannot remove a partial export.");
    return problem(s, "IO", "Cannot write the full export.");
  }
  return 1;
}
