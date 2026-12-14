/* Inject one failure at the SQLite file boundary. Run the unchanged
   driver entry in this process. No fault switches enter build/langc. */
#define _DARWIN_C_SOURCE
#include <stdlib.h>
#include <unistd.h>
#define main docket_entry
#include "../src/main.c"
#undef main

extern char *mkdtemp(char *);
static int (*real_open)(sqlite3_vfs *, const char *, sqlite3_file *, int, int *);
static int (*real_delete)(sqlite3_vfs *, const char *, int);
static sqlite3_io_methods journal;
static int fail_write, lost_reply, fired;

static int reject_write(sqlite3_file *file, const void *data, int n, sqlite3_int64 offset) {
  (void)file;
  (void)data;
  (void)n;
  (void)offset;
  ++fired;
  return fail_write;
}

static int open_file(sqlite3_vfs *v, const char *path, sqlite3_file *f, int flags, int *out) {
  int rc = real_open(v, path, f, flags, out);
  if (rc == SQLITE_OK && fail_write && (flags & SQLITE_OPEN_MAIN_JOURNAL)) {
    journal = *f->pMethods;
    journal.xWrite = reject_write;
    f->pMethods = &journal;
  }
  return rc;
}

static int delete_file(sqlite3_vfs *v, const char *path, int sync_dir) {
  int rc = real_delete(v, path, sync_dir);
  if (lost_reply && rc == SQLITE_OK && strstr(path, "-journal")) {
    ++fired;
    lost_reply = 0;
    return SQLITE_IOERR_DELETE;
  }
  return rc;
}

static int snapshot(const char *path, int expected) {
  sqlite3 *db = NULL;
  sqlite3_stmt *q = NULL;
  const char *sql = "SELECT (SELECT count(*) FROM names),(SELECT count(*) FROM txlog),"
    "(SELECT count(*) FROM pragma_foreign_key_check),(SELECT count(*) FROM checks)";
  if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) return 0;
  int ok = sqlite3_prepare_v2(db, sql, -1, &q, NULL) == SQLITE_OK && sqlite3_step(q) == SQLITE_ROW &&
    sqlite3_column_int(q, 0) == expected && sqlite3_column_int(q, 1) == expected &&
    sqlite3_column_int(q, 2) == 0 && sqlite3_column_int(q, 3) == 3;
  int end = sqlite3_finalize(q);
  return sqlite3_close(db) == SQLITE_OK && end == SQLITE_OK && ok;
}

int main(void) {
  char temp[] = "build/fault-XXXXXX", path[128];
  if (!mkdtemp(temp)) return 2;
  snprintf(path, sizeof path, "%s/book.db", temp);
  char *args[] = {"langc", "--db", path, "add", "test/s3/seed.lang", NULL};
  sqlite3_vfs *v = sqlite3_vfs_find(NULL);
  if (!v) return 2;
  real_open = v->xOpen;
  real_delete = v->xDelete;
  v->xOpen = open_file;
  v->xDelete = delete_file;
  int ok = docket_entry(5, args) == 0 && snapshot(path, 3);
  args[4] = "test/s3/copy.lang";
  fail_write = SQLITE_FULL;
  ok &= docket_entry(5, args) == 1 && fired && snapshot(path, 3);
  fired = 0;
  fail_write = SQLITE_IOERR_WRITE;
  ok &= docket_entry(5, args) == 1 && fired && snapshot(path, 3);
  fired = fail_write = 0;
  lost_reply = 1;
  ok &= docket_entry(5, args) == 0 && fired == 1 && snapshot(path, 4);
  v->xOpen = real_open;
  v->xDelete = real_delete;
  if (remove(path) || rmdir(temp)) return 2;
  printf("S3 journal and recovery checks %s\n", ok ? "passed" : "failed");
  return !ok;
}
