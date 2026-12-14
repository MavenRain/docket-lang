/* SQLite owns the rollback journal. Do not retry an ambiguous commit. */
#include <errno.h>
#include <stdarg.h>
#include <stdlib.h>
#include <sys/stat.h>
#include "db/store.h"

#define domain_source checker_source
#define domain_source_len checker_source_len
#include "checker.h"
#undef domain_source
#undef domain_source_len

/* Compare each statement with sqlite_schema, including constraints and indexes. */
static const char *const schema[] = {
  "CREATE TABLE defs(hash TEXT PRIMARY KEY CHECK(length(hash)=64),kind TEXT NOT NULL "
  "CHECK(kind IN('term','type','proof','test','contract')),tree TEXT NOT NULL,"
  "type_hash TEXT NOT NULL CHECK(length(type_hash)=64),normal TEXT NOT NULL,display TEXT NOT NULL) STRICT",
  "CREATE INDEX defs_type ON defs(type_hash)",
  "CREATE TABLE refs(from_hash TEXT NOT NULL REFERENCES defs(hash),to_hash TEXT NOT NULL REFERENCES defs(hash),"
  "in_type INTEGER NOT NULL CHECK(in_type IN(0,1)),PRIMARY KEY(from_hash,to_hash)) STRICT",
  "CREATE INDEX refs_to ON refs(to_hash,from_hash)",
  "CREATE TABLE unfolds(from_hash TEXT NOT NULL REFERENCES defs(hash),to_hash TEXT NOT NULL REFERENCES defs(hash),"
  "checker_hash TEXT NOT NULL,PRIMARY KEY(from_hash,to_hash,checker_hash)) STRICT",
  "CREATE INDEX unfolds_to ON unfolds(to_hash,from_hash)",
  "CREATE TABLE names(namespace TEXT NOT NULL CHECK(namespace='program'),name TEXT NOT NULL,"
  "slot TEXT NOT NULL UNIQUE,hash TEXT NOT NULL REFERENCES defs(hash),source TEXT NOT NULL,"
  "PRIMARY KEY(namespace,name)) STRICT",
  "CREATE INDEX names_hash ON names(hash)",
  "CREATE TABLE checks(hash TEXT PRIMARY KEY REFERENCES defs(hash),kind TEXT NOT NULL,checker_hash TEXT NOT NULL,"
  "verdict TEXT NOT NULL CHECK(verdict='pass'),cost INTEGER NOT NULL CHECK(cost>=0),trace TEXT NOT NULL) STRICT",
  "CREATE TABLE txlog(id INTEGER PRIMARY KEY,tx TEXT NOT NULL,verb TEXT NOT NULL,"
  "old_name TEXT,new_name TEXT NOT NULL,old_hash TEXT REFERENCES defs(hash),new_hash TEXT NOT NULL REFERENCES defs(hash),"
  "parsed INTEGER NOT NULL,typed INTEGER NOT NULL,laws INTEGER NOT NULL,reused INTEGER NOT NULL,"
  "rechecked INTEGER NOT NULL,tests INTEGER NOT NULL,contracts INTEGER NOT NULL,checker_hash TEXT NOT NULL) STRICT",
  "CREATE INDEX txlog_tx ON txlog(tx)"
};
#define SCHEMA_COUNT ((int)(sizeof schema / sizeof *schema))

int problem(Store *s, const char *code, const char *message) {
  return diag_fail(&s->diag, code, s->subject, "%s", message);
}

int database_error(Store *s, int rc) {
  const char *code = "DB_ERROR";
  switch (rc & 255) {
  case SQLITE_OK: return 1;
  case SQLITE_BUSY: case SQLITE_LOCKED: code = "DB_BUSY"; break;
  case SQLITE_FULL: code = "DB_FULL"; break;
  case SQLITE_NOTADB: case SQLITE_CORRUPT: case SQLITE_CONSTRAINT: code = "DB_CORRUPT"; break;
  case SQLITE_READONLY: case SQLITE_CANTOPEN: case SQLITE_IOERR: case SQLITE_PERM: code = "DB_IO"; break;
  case SQLITE_NOMEM: code = "OOM"; break;
  case SQLITE_TOOBIG: code = "DB_LIMIT"; break;
  }
  if (!s->sql_error) s->sql_error = rc;
  return diag_fail(&s->diag, code, s->subject, "SQLite %d. %s.", rc, sqlite3_errstr(rc));
}

int finish(Store *s, sqlite3_stmt *q) {
  int ok = database_error(s, sqlite3_finalize(q));
  return ok && !s->diag.set;
}

static sqlite3_stmt *bound(Store *s, const char *sql, va_list args) {
  sqlite3_stmt *q = NULL;
  if (s->diag.set) return NULL;
  int rc = sqlite3_prepare_v2(s->db, sql, -1, &q, NULL);
  if (rc == SQLITE_OK && q) {
    int n = sqlite3_bind_parameter_count(q);
    for (int i = 1; i <= n && rc == SQLITE_OK; ++i)
      rc = sqlite3_bind_text(q, i, va_arg(args, const char *), -1, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK) return q;
  }
  database_error(s, rc == SQLITE_OK ? SQLITE_ERROR : rc);
  finish(s, q);
  return NULL;
}

sqlite3_stmt *statement(Store *s, const char *sql, ...) {
  va_list args;
  va_start(args, sql);
  sqlite3_stmt *q = bound(s, sql, args);
  va_end(args);
  return q;
}

int next_row(Store *s, sqlite3_stmt *q) {
  if (!q || s->diag.set) return 0;
  int rc = sqlite3_step(q);
  if (rc != SQLITE_ROW && rc != SQLITE_DONE) database_error(s, rc);
  return rc == SQLITE_ROW;
}

int execute(Store *s, const char *sql, ...) {
  va_list args;
  va_start(args, sql);
  sqlite3_stmt *q = bound(s, sql, args);
  va_end(args);
  if (!q) return 0;
  while (next_row(s, q)) { }
  return finish(s, q);
}

const char *column(Store *s, sqlite3_stmt *q, int index) {
  const char *p = (const char *)sqlite3_column_text(q, index);
  if (!p) {
    problem(s, sqlite3_column_type(q, index) == SQLITE_NULL ? "DB_CORRUPT" : "OOM",
            "Cannot read the required column.");
    return "";
  }
  int n = sqlite3_column_bytes(q, index);
  if ((size_t)n != strlen(p)) {
    problem(s, "DB_CORRUPT", "A text column contains a zero byte.");
    return "";
  }
  const char *copy = arena_strndup(&s->arena, p, (size_t)n);
  if (!copy) problem(s, "OOM", "Cannot copy a text column.");
  return copy ? copy : "";
}

const char *scalar(Store *s, const char *sql, ...) {
  va_list args;
  va_start(args, sql);
  sqlite3_stmt *q = bound(s, sql, args);
  va_end(args);
  if (!q) return NULL;
  const char *value = next_row(s, q) ? column(s, q, 0) : NULL;
  if (value && next_row(s, q)) problem(s, "DB_CORRUPT", "Expected a single value.");
  return finish(s, q) ? value : NULL;
}

static int matches(Store *s, const char *sql, const char *expected) {
  const char *v = scalar(s, sql);
  return (v && !strcmp(v, expected)) || problem(s, "DB_SCHEMA", "The database format or version is incorrect.");
}

static int validate(Store *s, int create) {
  if (create && matches(s, "PRAGMA application_id", "0") &&
      matches(s, "PRAGMA user_version", "0") && matches(s, "SELECT count(*) FROM sqlite_schema", "0")) {
    for (int i = 0; i < SCHEMA_COUNT; ++i) if (!execute(s, schema[i])) return 0;
    if (!execute(s, "PRAGMA application_id=1146045268") || !execute(s, "PRAGMA user_version=1")) return 0;
  }
  if (!matches(s, "PRAGMA application_id", "1146045268") ||
      !matches(s, "PRAGMA user_version", "1") || !matches(s, "PRAGMA encoding", "UTF-8") ||
      !matches(s, "PRAGMA journal_mode", "delete")) return 0;
  sqlite3_stmt *q = statement(s, "SELECT sql FROM sqlite_schema WHERE sql IS NOT NULL ORDER BY rowid");
  int i = 0;
  while (next_row(s, q)) {
    if (i >= SCHEMA_COUNT || strcmp(column(s, q, 0), schema[i])) {
      problem(s, "DB_SCHEMA", "The schema differs from Docket version 1.");
      break;
    }
    ++i;
  }
  if (!finish(s, q) || i != SCHEMA_COUNT)
    return problem(s, "DB_SCHEMA", "The database schema is incomplete.");
  return 1;
}

static int start(Store *s, int create) {
  int flags = s->write ? SQLITE_OPEN_READWRITE : SQLITE_OPEN_READONLY;
  if (create) flags |= SQLITE_OPEN_CREATE;
  if (!database_error(s, sqlite3_open_v2(s->path, &s->db, flags | SQLITE_OPEN_PRIVATECACHE, NULL)) ||
      !database_error(s, sqlite3_extended_result_codes(s->db, 1)) ||
      !database_error(s, sqlite3_busy_timeout(s->db, 150)) ||
      !execute(s, "PRAGMA trusted_schema=OFF") ||
      !execute(s, "PRAGMA foreign_keys=ON") || !matches(s, "PRAGMA foreign_keys", "1") ||
      !execute(s, s->write ? "BEGIN IMMEDIATE" : "BEGIN")) return 0;
  return validate(s, create);
}

static int close_book(Store *s) {
  if (!s->db) return 1;
  int ok = 1;
  if (!sqlite3_get_autocommit(s->db))
    ok = database_error(s, sqlite3_exec(s->db, "ROLLBACK", NULL, NULL, NULL));
  int rc = sqlite3_close(s->db);
  if (rc == SQLITE_OK) s->db = NULL;
  return database_error(s, rc) && ok;
}

int log_change(Store *s, const char *old, const char *name, const char *prior, const char *hash) {
  Counts *c = &s->count;
  char sql[320];
  int n = snprintf(sql, sizeof sql,
    "INSERT INTO txlog VALUES(NULL,?1,?2,?3,?4,?5,?6,%d,%d,%d,%d,%d,%d,%d,?7)",
    c->parsed, c->typed, c->laws, c->reused, c->rechecked, c->tests, c->contracts);
  return n > 0 && (size_t)n < sizeof sql &&
    execute(s, sql, s->token, s->verb, old, name, prior, hash, s->checker);
}

static int commit_book(Store *s) {
  if (execute(s, "COMMIT")) return close_book(s);
  if (!s->write || !sqlite3_get_autocommit(s->db)) return 0;
  /* A lost acknowledgement must not cause a second edit. Check the
     transaction token in a fresh snapshot before reporting the result. */
  Diag fault = s->diag;
  int error = s->sql_error;
  if (!close_book(s)) return 0;
  diag_init(&s->diag);
  s->sql_error = 0;
  s->write = 0;
  if (start(s, 0)) {
    const char *seen = scalar(s, "SELECT 1 FROM txlog WHERE tx=?1 LIMIT 1", s->token);
    if (!s->diag.set && close_book(s)) {
      if (seen) return 1;
      s->diag = fault;
      s->sql_error = error;
      return 0;
    }
  }
  diag_init(&s->diag);
  return problem(s, "DB_UNCERTAIN", "Check the transaction in history before another edit.");
}

static void counts(FILE *out, const Counts *c) {
  fprintf(out, "\"counts\":{\"parsed\":%d,\"typed\":%d,\"laws_discharged\":%d,"
         "\"reused\":%d,\"rechecked\":%d,\"rehashed\":%d,\"imports\":%d,"
         "\"tests\":%d,\"contracts\":%d,\"stale\":%d}", c->parsed, c->typed, c->laws,
         c->reused, c->rechecked, c->rehashed, c->imports, c->tests, c->contracts, c->stale);
}

static int report(Store *s, int ok, FILE *out) {
  if (ok && !s->write && !strcmp(s->verb, "query")) {
    if (s->output.n && fwrite(s->output.p, 1, s->output.n, out) != s->output.n) return 1;
  } else {
    fprintf(out, "{\"ok\":%s,", ok ? "true" : "false");
    counts(out, &s->count);
    if (s->token) fprintf(out, ",\"transaction\":\"%s\"", s->token);
    if (!ok) {
      Text t = {.s = s};
      const char *name = s->diag.def[0] ? s->diag.def : "-";
      append(&t, ",\"diagnostic\":{\"code\":");
      json_string(&t, s->diag.code);
      append(&t, ",\"definition\":");
      json_string(&t, name);
      append(&t, ",\"file\":");
      json_string(&t, s->file ? s->file : s->path);
      append(&t, ",\"message\":");
      json_string(&t, s->diag.msg);
      append(&t, ",\"hint\":");
      json_string(&t, s->sql_error ? "Inspect the file and transaction history before another edit." :
        !strcmp(s->diag.code, "TYPE_CHANGE") ? "Include all affected definitions in dependency order." :
        "Check the indicated type, references and path endpoints. Use query type or query history.");
      if (t.p) fprintf(out, "%s,\"line\":%d,\"column\":%d,\"sqlite\":%d}", t.p, s->line, s->column, s->sql_error);
    }
    fputs("}\n", out);
  }
  return fflush(out) || ferror(out) || !ok;
}

int db_command(int argc, char **argv) {
  return db_command_to(argc, argv, stdout);
}

int db_command_to(int argc, char **argv, FILE *out) {
  Store s = {0};
  arena_init(&s.arena, DB_ARENA);
  s.output.s = &s;
  s.path = "docket.db";
  if (argc >= 4 && !strcmp(argv[1], "--db")) {
    s.path = argv[2];
    argv += 2;
    argc -= 2;
  } else if (argc >= 4 && !strcmp(argv[argc - 2], "--db")) {
    s.path = argv[argc - 1];
    argc -= 2;
  }
  s.verb = argc > 1 ? argv[1] : "";
  int add = !strcmp(s.verb, "add") && argc == 3;
  int rename = !strcmp(s.verb, "rename") && argc == 4;
  int ask = !strcmp(s.verb, "query") && argc >= 3;
  int export = !strcmp(s.verb, "export") && argc == 3;
  s.write = add || rename;
  int ok = 0;
  struct stat st;
  digest(s.checker, (const char *)checker_source);
  if ((!s.write && !ask && !export) || !*s.path || !strcmp(s.path, ":memory:"))
    problem(&s, "USAGE", "Use --db PATH with add FILE, rename OLD NEW, query or export DIR.");
  else {
    int fresh = add && (stat(s.path, &st) ? errno == ENOENT : st.st_size == 0);
    if (start(&s, fresh)) {
      if (s.write) s.token = scalar(&s, "SELECT lower(hex(randomblob(16)))");
      if (!s.diag.set && (!s.write || s.token)) {
        if (add) ok = add_file(&s, argv[2]);
        if (rename) ok = rename_def(&s, argv[2], argv[3]);
        if (ask) ok = query(&s, argc - 2, argv + 2);
        if (export) ok = export_book(&s, argv[2]);
      }
      ok = ok && !s.diag.set && commit_book(&s);
    }
    if (!close_book(&s)) ok = 0;
  }
  if (!ok && !s.diag.set) problem(&s, "DB_ERROR", "The operation did not complete.");
  int result = report(&s, ok, out);
  arena_release(&s.arena);
  return result;
}
