/* Exercise the public Docket driver. Each command opens its own database. */
#define _DARWIN_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char *mkdtemp(char *);

#define LANG "build/langc"
#define FIX "test/s3/"
#define CAP (2u << 20)
static char work[] = "build/s3-XXXXXX";
static char db[128], other[128], dir[128], second[128], view[160], again[160];
static char response[CAP], before[CAP];
static int checks, failures;

static void expect(int passed, const char *what) {
  ++checks;
  if (!passed) {
    fprintf(stderr, "S3 failure at %s\n", what);
    ++failures;
  }
}

static int run(int status, const char *const args[]) {
  int pipefd[2], code = 0;
  size_t n = 0;
  if (pipe(pipefd) != 0) exit(2);
  fflush(stdout);
  pid_t child = fork();
  if (child < 0) exit(2);
  if (child == 0) {
    close(pipefd[0]);
    if (dup2(pipefd[1], 1) < 0 || dup2(pipefd[1], 2) < 0) _exit(126);
    close(pipefd[1]);
    execv(LANG, (char *const *)args);
    _exit(127);
  }
  close(pipefd[1]);
  while (n < sizeof response - 1) {
    ssize_t len = read(pipefd[0], response + n, sizeof response - n - 1);
    if (len > 0) n += (size_t)len;
    else if (len == 0) break;
    else if (errno != EINTR) exit(2);
  }
  close(pipefd[0]);
  if (waitpid(child, &code, 0) != child) exit(2);
  response[n] = 0;
  for (int i = 0; args[i]; ++i) printf("%s ", args[i]);
  printf("[exit %d]\n%s", WIFEXITED(code) ? WEXITSTATUS(code) : -1, response);
  int ok = n < sizeof response - 1 && WIFEXITED(code) && WEXITSTATUS(code) == status;
  expect(ok, "command status");
  return ok;
}

#define RUN(status, ...) run(status, (const char *const[]){LANG, __VA_ARGS__, NULL})
#define DB(status, ...) RUN(status, "--db", db, __VA_ARGS__)
#define ADD(status, f) DB(status, "add", FIX f ".lang")
#define QUERY(...) DB(0, "query", __VA_ARGS__)

static void has(const char *part) {
  expect(strstr(response, part) != NULL, part);
}

static int content(const char *path, char *buf) {
  FILE *f = fopen(path, "rb");
  if (!f) return 0;
  size_t n = fread(buf, 1, CAP - 1, f);
  int ok = !ferror(f) && feof(f);
  buf[n] = 0;
  return !fclose(f) && ok;
}

static void snapshot(void) {
  QUERY("history");
  strcpy(before, response);
}

static void unchanged(void) {
  QUERY("history");
  expect(!strcmp(before, response), "a failed edit left no history");
}

static void hash_of(const char *name, char hash[65]) {
  QUERY("name", name);
  const char *p = strstr(response, "\"hash\":\"");
  if (!p || strspn(p + 8, "0123456789abcdef") != 64) {
    expect(0, "a 32-byte definition digest");
    hash[0] = 0;
  } else {
    memcpy(hash, p + 8, 64);
    hash[64] = 0;
  }
}

static void views(void) {
  DB(0, "export", dir);
  RUN(0, "check", "--json", view);
  RUN(0, "--db", other, "add", view);
  QUERY("name");
  strcpy(before, response);
  RUN(0, "--db", other, "query", "name");
  expect(!strcmp(response, before), "all names and identities round trip");
  RUN(0, "--db", other, "export", second);
  expect(content(view, before) && content(again, response) && !strcmp(before, response),
         "the second canonical view has the same bytes");
}

static sqlite3 *connect_db(const char *file, int flags) {
  sqlite3 *con = NULL;
  if (sqlite3_open_v2(file, &con, flags, NULL) != SQLITE_OK) exit(2);
  return con;
}

static void sql(sqlite3 *con, const char *cmd) {
  int rc = sqlite3_exec(con, cmd, NULL, NULL, NULL);
  if (rc != SQLITE_OK) {
    fprintf(stderr, "fixture SQL %s. %s\n", cmd, sqlite3_errmsg(con));
    exit(2);
  }
}

static int count(sqlite3 *con, const char *cmd) {
  sqlite3_stmt *q = NULL;
  if (sqlite3_prepare_v2(con, cmd, -1, &q, NULL) != SQLITE_OK || sqlite3_step(q) != SQLITE_ROW) exit(2);
  int n = sqlite3_column_int(q, 0);
  if (sqlite3_step(q) != SQLITE_DONE || sqlite3_finalize(q) != SQLITE_OK) exit(2);
  return n;
}

static void copy_db(void) {
  FILE *src = fopen(db, "rb");
  FILE *dst = fopen(other, "wb");
  if (!src || !dst) exit(2);
  char block[4096];
  size_t n;
  while ((n = fread(block, 1, sizeof block, src)))
    if (fwrite(block, 1, n, dst) != n) exit(2);
  if (ferror(src) || fclose(src) || fclose(dst)) exit(2);
}

static void storage(void) {
  sqlite3 *con = connect_db(db, SQLITE_OPEN_READWRITE);
  int objects = count(con, "SELECT count(*) FROM defs");
  int verdicts = count(con, "SELECT count(*) FROM checks");
  int history = count(con, "SELECT count(*) FROM txlog");
  expect(objects == 3 && verdicts == 3 && history == 3, "only the original objects survived");
  expect(!count(con, "SELECT count(*) FROM pragma_foreign_key_check"), "all references exist");
  expect(count(con, "SELECT count(*) FROM pragma_integrity_check WHERE integrity_check='ok'") == 1,
         "SQLite integrity");
  sql(con, "BEGIN");
  expect(count(con, "SELECT count(*) FROM names") == 3, "reader sees the complete prior snapshot");
  ADD(1, "copy");
  has("DB_BUSY");
  expect(count(con, "SELECT count(*) FROM names WHERE name='keep'") == 0 &&
         count(con, "SELECT count(*) FROM txlog") == history, "busy commit changes no rows");
  sql(con, "ROLLBACK");
  sql(con, "BEGIN IMMEDIATE");
  sql(con, "UPDATE names SET name='pending' WHERE name='item'");
  QUERY("name", "item");
  has("\"name\":\"item\"");
  QUERY("name", "pending");
  expect(!*response, "a reader cannot see tentative names");
  ADD(1, "copy");
  has("DB_BUSY");
  sql(con, "ROLLBACK");
  expect(count(con, "SELECT count(*) FROM defs") == objects &&
         count(con, "SELECT count(*) FROM checks") == verdicts, "a busy edit leaves no new objects");
  sql(con, "UPDATE checks SET checker_hash='old'");
  ADD(0, "copy");
  has("\"stale\":3");
  has("\"reused\":0");
  expect(!count(con, "SELECT count(*) FROM checks WHERE checker_hash='old'"), "refresh every stale verdict");
  expect(count(con, "SELECT count(*) FROM names") == 4 &&
         count(con, "SELECT count(*) FROM defs") == 3, "same tree shares its object");
  expect(sqlite3_close(con) == SQLITE_OK, "close before copy");
  copy_db();
  RUN(0, "--db", other, "query", "name", "keep");
  has("5da4d0bcfe14898b7bd62b7377fb4e2206e0b7e739ad67dcd474833de175d537");
  con = connect_db(other, SQLITE_OPEN_READWRITE);
  sql(con, "PRAGMA user_version=99");
  RUN(1, "--db", other, "query", "name");
  has("DB_SCHEMA");
  sql(con, "PRAGMA user_version=1");
  sql(con, "CREATE TABLE extra(x)");
  RUN(1, "--db", other, "add", FIX "copy.lang");
  has("DB_SCHEMA");
  sql(con, "DROP TABLE extra");
  sql(con, "UPDATE defs SET tree='incorrect' WHERE hash=(SELECT hash FROM names WHERE name='item')");
  RUN(1, "--db", other, "add", FIX "copy.lang");
  has("DB_CORRUPT");
  expect(sqlite3_close(con) == SQLITE_OK, "close the damaged copy");
  if (remove(other)) exit(2);
  RUN(1, "--db", other, "add", FIX "failed.lang");
  has("PATH_END");
  RUN(0, "--db", other, "add", FIX "seed.lang");
  if (remove(other)) exit(2);
}

static void cases(void) {
  char old[65], renamed[65], now[65], alias[65];
  RUN(0, "check", "--json", FIX "seed.lang");
  has("\"laws_discharged\":1");
  RUN(1, "check", "--json", FIX "failed.lang");
  has("PATH_END");
  RUN(1, "check", "--json", FIX "bad-convert.lang");
  has("PATH_END");
  RUN(0, "check", "--json", FIX "infer.lang");
  RUN(0, "check", "--json", FIX "roles.lang");
  if (!ADD(0, "seed")) return;
  has("\"typed\":3");
  has("\"laws_discharged\":1");
  snapshot();
  ADD(1, "change");
  has("PATH_END");
  has("\"definition\":\"lawRead\"");
  has("\"file\":\"code.lang\"");
  has("\"line\":3");
  unchanged();
  ADD(1, "fail-batch");
  has("lawWrong");
  unchanged();
  ADD(1, "cycle");
  unchanged();
  storage();
  QUERY("name", "draft");
  expect(!*response, "no draft");
  hash_of("lawRead", old);
  DB(0, "rename", "item", "b0");
  hash_of("lawRead", renamed);
  expect(!strcmp(old, renamed), "rename preserves the caller");
  DB(1, "rename", "b0", "Nat");
  DB(1, "rename", "b0", "readItem");
  QUERY("refs", "readItem");
  has("b0");
  QUERY("callers", "b0");
  has("readItem");
  QUERY("dependents", "b0");
  has("lawRead");
  QUERY("type", "readItem");
  has("Nat");
  QUERY("find-by-signature", "Nat");
  has("readItem");
  has("b0");
  QUERY("history", "item");
  has("rename");
  ADD(0, "convert");
  sqlite3 *audit = connect_db(db, SQLITE_OPEN_READONLY);
  expect(count(audit, "SELECT count(*) FROM unfolds u JOIN names a ON a.hash=u.from_hash "
      "JOIN names b ON b.hash=u.to_hash WHERE a.name='witnessValue' AND b.name='Witness'") == 1,
      "record the type conversion");
  expect(sqlite3_close(audit) == SQLITE_OK, "close the conversion reader");
  QUERY("refs", "sampleValue");
  has("Payload");
  snapshot();
  ADD(1, "replay");
  has("witnessValue");
  has("PATH_END");
  unchanged();
  ADD(0, "infer");
  snapshot();
  ADD(1, "shift");
  has("TYPE_CHANGE");
  unchanged();
  ADD(1, "partial");
  has("TYPE_CHANGE");
  unchanged();
  ADD(0, "shift-all");
  QUERY("type", "last");
  has("U256");
  ADD(0, "roles");
  hash_of("twice", old);
  ADD(0, "raise");
  has("\"reused\":2");
  has("\"typed\":4");
  has("\"imports\":0");
  has("\"laws_discharged\":1");
  has("\"tests\":1");
  has("\"contracts\":1");
  hash_of("twice", now);
  expect(strcmp(old, now) != 0, "transitive rehash");
  QUERY("hash", old);
  has(old);
  ADD(0, "aliases");
  hash_of("left", old);
  hash_of("right", alias);
  expect(!strcmp(old, alias), "alpha equivalence");
  hash_of("chooseFirst", now);
  expect(strcmp(old, now) != 0, "the bound index matters");
  ADD(0, "repoint");
  hash_of("useLeft", now);
  hash_of("useRight", old);
  expect(strcmp(old, now) != 0, "split equal names independently");
  RUN(1, "check", "--json", FIX "conversion-full.lang");
  has("visible");
  ADD(0, "conversion");
  snapshot();
  ADD(1, "conversion-edit");
  has("visible");
  unchanged();
  ADD(0, "function");
  ADD(0, "function-edit");
  has("\"reused\":2");
  has("\"laws_discharged\":1");
  QUERY("find-by-signature", "Nat -> Nat");
  has("viaFn");
  QUERY("find-by-signature", "(x : Nat) -> Nat");
  has("sourceFn");
  DB(0, "rename", "right", "b1");
  DB(0, "add", "test/s2/boundary.lang");
  DB(0, "add", "test/s2/word-views.lang");
  DB(0, "add", "test/s2/derived.lang");
  views();
}

int main(void) {
  if (!mkdtemp(work)) return 2;
  snprintf(db, sizeof db, "%s/docket.db", work);
  snprintf(other, sizeof other, "%s/copy.db", work);
  snprintf(dir, sizeof dir, "%s/first", work);
  snprintf(second, sizeof second, "%s/second", work);
  snprintf(view, sizeof view, "%s/code.lang", dir);
  snprintf(again, sizeof again, "%s/code.lang", second);
  cases();
  remove(view);
  remove(again);
  rmdir(dir);
  rmdir(second);
  remove(db);
  remove(other);
  expect(rmdir(work) == 0, "no remaining journal");
  printf("S3 checks %d, failures %d\n", checks, failures);
  return failures != 0;
}
