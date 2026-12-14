/* The Docket driver has no target writer. */
#include <signal.h>
#include <stdio.h>
#include <string.h>

#include "agent.h"
#include "db/store.h"

static int read_source(Arena *arena, const char *path, char **out, size_t *len, Diag *diag) {
  FILE *file = fopen(path, "rb");
  if (file == NULL) return diag_fail(diag, "IO", NULL, "cannot open %s", path);
  char *buf = arena_alloc(arena, SOURCE_MAX_BYTES + 1);
  size_t count = buf == NULL ? 0 : fread(buf, 1, SOURCE_MAX_BYTES + 1, file);
  int read_error = ferror(file);
  if (fclose(file) != 0) read_error = 1;
  if (buf == NULL) return diag_fail(diag, "OOM", NULL, "no memory for %s", path);
  if (read_error) return diag_fail(diag, "IO", NULL, "cannot read %s", path);
  if (count > SOURCE_MAX_BYTES) return diag_fail(diag, "IO_SIZE", NULL, "%s is larger than %zu bytes", path, SOURCE_MAX_BYTES);
  *out = buf;
  *len = count;
  return 1;
}

int main(int argc, char **argv) {
  signal(SIGPIPE, SIG_IGN);
  if (argc == 2 && !strcmp(argv[1], "mcp")) return mcp_run("docket.db");
  if (argc == 4 && !strcmp(argv[1], "--db") && !strcmp(argv[3], "mcp"))
    return mcp_run(argv[2]);
  if (argc > 1 && (!strcmp(argv[1], "--db") || !strcmp(argv[1], "add") ||
      !strcmp(argv[1], "rename") || !strcmp(argv[1], "query") || !strcmp(argv[1], "export")))
    return db_command(argc, argv);
  int check = argc >= 3 && !strcmp(argv[1], "check");
  int json = check && argc == 4 && !strcmp(argv[2], "--json");
  int fmt = argc >= 3 && !strcmp(argv[1], "fmt");
  int compare = fmt && argc == 4 && !strcmp(argv[2], "--check");
  int eval = argc >= 4 && !strcmp(argv[1], "eval");
  if (!json && !compare && !eval &&
      !(argc == 3 && ((check && strcmp(argv[2], "--json")) || (fmt && strcmp(argv[2], "--check"))))) {
    fputs("usage: langc check [--json] PROG\n       langc fmt [--check] PROG\n"
          "       langc eval PROG NAME [ARGS...]\n"
          "       langc [--db PATH] add|rename|query|export|mcp ...\n", stderr);
    return 2;
  }
  const char *path = argv[2 + json + compare];
  Arena arena;
  Diag diag;
  Machine machine = {0};
  DeclList decls = {0};
  char *text = NULL;
  size_t len = 0;
  int status = 0;
  arena_init(&arena, ARENA_LIMIT_BYTES);
  diag_init(&diag);
  int loaded = read_source(&arena, path, &text, &len, &diag);
  if (json) status = check_json(stdout, path, text, len, loaded ? NULL : &diag);
  else if (!loaded) status = 2;
  else if (!front_load(&arena, path, text, len, &decls, &diag)) status = 1;
  else if (!check_program(&arena, &decls, &machine, &diag, CHECK_GUEST)) status = 1;
  else if (eval) status = eval_command(&machine, argv[3], argv + 4, argc - 4, stdout, stderr);
  else if (fmt) status = format_source(path, text, len, &decls, compare);
  if (!json && diag.set) diag_print(&diag, stderr);
  else if (!status && check && !json) puts("ok");
  arena_release(&arena);
  if (fflush(stdout) != 0 || ferror(stdout)) return 2;
  return status;
}
