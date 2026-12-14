/* Exercise the two public interfaces as separate local processes. */
#define _DARWIN_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char *mkdtemp(char *);

#define REQUIRE(x) do { if (!(x)) { fprintf(stderr, "S12 failed at line %d: %s\n", __LINE__, #x); exit(1); } } while (0)
#define RUN(code, ...) run(code, NULL, (char *[]){compiler, __VA_ARGS__, NULL})
#define QUERY(...) RUN(0, "--db", "work.db", "query", __VA_ARGS__)
static char root[PATH_MAX], compiler[PATH_MAX];
static char work[] = "/tmp/docket-s12-test-XXXXXX";
static int comparisons;

static char *read_all(FILE *in) {
  REQUIRE(fseek(in, 0, SEEK_END) == 0);
  long len = ftell(in);
  REQUIRE(len >= 0 && len < 8 * 1024 * 1024 && fseek(in, 0, SEEK_SET) == 0);
  char *s = malloc((size_t)len + 1);
  REQUIRE(s && fread(s, 1, (size_t)len, in) == (size_t)len && !ferror(in));
  s[len] = 0;
  REQUIRE(fclose(in) == 0);
  return s;
}

static char *file(const char *path) {
  FILE *in = fopen(path, "rb");
  REQUIRE(in);
  return read_all(in);
}

static void save(const char *path, const char *s) {
  FILE *f = fopen(path, "wb");
  REQUIRE(f && fputs(s, f) >= 0 && fclose(f) == 0);
}

static char *run(int expected, const char *input, char **args) {
  FILE *in = tmpfile(), *out = tmpfile();
  REQUIRE(in && out && fputs(input ? input : "", in) >= 0 && fseek(in, 0, SEEK_SET) == 0);
  pid_t child = fork();
  REQUIRE(child >= 0);
  if (!child) {
    if (dup2(fileno(in), 0) < 0 || dup2(fileno(out), 1) < 0 || dup2(fileno(out), 2) < 0) _exit(126);
    execv(compiler, args);
    _exit(127);
  }
  int status;
  pid_t done;
  do { done = waitpid(child, &status, 0); } while (done < 0 && errno == EINTR);
  REQUIRE(done == child && fclose(in) == 0);
  char *s = read_all(out);
  if (!WIFEXITED(status) || WEXITSTATUS(status) != expected) {
    fprintf(stderr, "Unexpected status %d for %s, expected %d. %.512s\n", status, args[1], expected, s);
    exit(1);
  }
  return s;
}

static char *server(const char *input) {
  return run(0, input, (char *[]){compiler, "--db", "work.db", "mcp", NULL});
}

/* Quote the printable ASCII and line breaks in these fixtures independently. */
static char *quote(const char *s) {
  char *result = malloc(2 * strlen(s) + 3);
  REQUIRE(result);
  char *p = result;
  *p++ = '"';
  for (; *s; ++s) {
    if (*s == '"' || *s == '\\' || *s == '\n') *p++ = '\\';
    *p++ = *s == '\n' ? 'n' : *s;
  }
  *p++ = '"';
  *p = 0;
  return result;
}

static void parity(const char *tool, const char *key, const char *arg, int error, char *cli) {
  char *value = quote(arg ? arg : ""), *data = quote(cli);
  size_t n = strlen(value) + strlen(data) + 512;
  char *request = malloc(n), *expected = malloc(n);
  REQUIRE(request && expected);
  snprintf(request, n, "{\"jsonrpc\":\"2.0\",\"id\":\"s12\",\"method\":\"tools/call\","
    "\"params\":{\"name\":\"%s\",\"arguments\":{%s%s%s%s}}}\n", tool,
    arg ? "\"" : "", arg ? key : "", arg ? "\":" : "", arg ? value : "");
  snprintf(expected, n, "{\"jsonrpc\":\"2.0\",\"id\":\"s12\",\"result\":{\"content\":["
    "{\"type\":\"text\",\"text\":%s}]%s}}\n", data, error ? ",\"isError\":true" : "");
  char *actual = server(request);
  if (strcmp(actual, expected)) fprintf(stderr, "Tool %s gave %.400s, expected %.400s\n", tool, actual, expected);
  REQUIRE(!strcmp(actual, expected));
  comparisons++;
  free(actual); free(expected); free(request); free(data); free(value); free(cli);
}

static void counts(const char *s, int parsed, int typed, int laws) {
  char needle[160];
  snprintf(needle, sizeof needle, "\"counts\":{\"parsed\":%d,\"typed\":%d,\"laws_discharged\":%d", parsed, typed, laws);
  if (!strstr(s, needle)) fprintf(stderr, "Expected %s in %.512s\n", needle, s);
  REQUIRE(strstr(s, needle));
}

static void example(const char *name, int parsed, int laws) {
  char path[PATH_MAX];
  REQUIRE(snprintf(path, sizeof path, "%s/%s.lang", root, name) < (int)sizeof path);
  char *source = file(path);
  save("<mcp>", source);
  char *result = RUN(0, "check", "--json", "<mcp>");
  counts(result, parsed, parsed, laws);
  REQUIRE(strstr(result, "\"ok\":true") && strstr(result, "\"diagnostic\":null"));
  parity("check", "source", source, 0, result);
  char *formatted = RUN(0, "fmt", "<mcp>");
  REQUIRE(strstr(formatted, "-- PDF page") && formatted[strlen(formatted)-1] == '\n');
  save("canonical.lang", formatted);
  char *again = RUN(0, "fmt", "canonical.lang");
  REQUIRE(!strcmp(formatted, again));
  free(again);
  again = RUN(0, "fmt", "--check", "canonical.lang");
  REQUIRE(!*again);
  free(again);
  result = RUN(0, "check", "--json", "canonical.lang");
  counts(result, parsed, parsed, laws);
  free(result);
  free(RUN(0, "--db", "work.db", "add", "<mcp>"));
  free(RUN(0, "--db", "copy.db", "add", "canonical.lang"));
  char *left = QUERY("name"), *right = RUN(0, "--db", "copy.db", "query", "name");
  REQUIRE(*left && !strcmp(left, right));
  free(left); free(right); free(formatted); free(source);
}

static void queries(void) {
  char *row = QUERY("name", "archive");
  char *hit = strstr(row, "\"hash\":\"");
  REQUIRE(hit && strlen(hit + 8) >= 65 && hit[72] == '"');
  char hash[65];
  memcpy(hash, hit + 8, 64);
  hash[64] = 0;
  parity("name", "name", "archive", 0, row);
  parity("name", "name", NULL, 0, QUERY("name"));
  parity("name", "name", "absent", 0, QUERY("name", "absent"));
  parity("hash", "hash", hash, 0, QUERY("hash", hash));
  parity("refs", "target", hash, 0, QUERY("refs", hash));
  parity("dependents", "target", "items", 0, QUERY("dependents", "items"));
  parity("history", "key", NULL, 0, QUERY("history"));
  parity("history", "key", hash, 0, QUERY("history", hash));
  row = QUERY("callers", "archive");
  REQUIRE(strstr(row, "lawCollision"));
  parity("callers", "target", "archive", 0, row);
  row = QUERY("type", "archive");
  REQUIRE(strstr(row, "\"type\":") && strstr(row, "\"type_hash\":"));
  parity("type", "target", "archive", 0, row);
  const char *sig = "ArchiveState -> ArchiveResult";
  row = QUERY("find-by-signature", (char *)sig);
  REQUIRE(strstr(row, "archive"));
  parity("find-by-signature", "signature", sig, 0, row);
  parity("type", "target", "unknown", 1, RUN(1, "--db", "work.db", "query", "type", "unknown"));
  free(RUN(0, "--db", "work.db", "rename", "b0", "b1"));
  parity("history", "key", "b0", 0, QUERY("history", "b0"));
  free(RUN(0, "--db", "work.db", "export", "exported"));
  free(RUN(0, "fmt", "--check", "exported/code.lang"));
  free(RUN(0, "--db", "fresh.db", "add", "exported/code.lang"));
  row = QUERY("name");
  char *again = RUN(0, "--db", "fresh.db", "query", "name");
  REQUIRE(!strcmp(row, again));
  free(row); free(again);
}

static void faults(void) {
  char path[PATH_MAX];
  REQUIRE(snprintf(path, sizeof path, "%s/test/s12/bad-collision.lang", root) < (int)sizeof path);
  char *source = file(path);
  save("<mcp>", source);
  char *result = RUN(1, "check", "--json", "<mcp>");
  counts(result, 3, 2, 1);
  REQUIRE(strstr(result, "\"definition\":\"lawBadCollision\",\"line\":4,\"column\":1") &&
          strstr(result, "endpoints") && strstr(result, "\"ok\":false"));
  parity("check", "source", source, 1, result);
  free(source);
  const char *parse = "def firstRow := 1\ndef secondRow : Nat := )\n";
  save("<mcp>", parse);
  result = RUN(1, "check", "--json", "<mcp>");
  counts(result, 1, 0, 0);
  REQUIRE(strstr(result, "\"line\":2,\"column\":24") && strstr(result, "syntax"));
  parity("check", "source", parse, 1, result);
  const char *missing = "def useIt := gone\n";
  save("<mcp>", missing);
  result = RUN(1, "check", "--json", "<mcp>");
  REQUIRE(strstr(result, "NAME_UNKNOWN") && strstr(result, "query name"));
  parity("check", "source", missing, 1, result);
  /* A later declaration with the same name must not move the first fault. */
  const char *repeated = "def repeated := gone\ndef repeated := 0\n";
  save("<mcp>", repeated);
  result = RUN(1, "check", "--json", "<mcp>");
  counts(result, 2, 0, 0);
  REQUIRE(strstr(result, "NAME_UNKNOWN") &&
          strstr(result, "\"definition\":\"repeated\",\"line\":1,\"column\":1"));
  parity("check", "source", repeated, 1, result);
  const char *duplicate = "def x := 0\ndef x := 1\ndef x := 2\n";
  save("<mcp>", duplicate);
  result = RUN(1, "check", "--json", "<mcp>");
  counts(result, 3, 1, 0);
  REQUIRE(strstr(result, "\"definition\":\"x\",\"line\":2,\"column\":1"));
  parity("check", "source", duplicate, 1, result);
  /* Preserve a valid UTF-8 path in both fields. Keep JSON valid on bad bytes. */
  result = RUN(2, "check", "--json", "caf\xc3\xa9.lang");
  REQUIRE(strstr(result, "\"file\":\"caf\xc3\xa9.lang\"") &&
          strstr(result, "cannot open caf\xc3\xa9.lang"));
  free(result);
  result = RUN(2, "check", "--json", "short\xc3");
  REQUIRE(strstr(result, "\"file\":\"short\\u00c3\""));
  free(result);
  result = RUN(2, "check", "--json", "missing.lang");
  counts(result, 0, 0, 0);
  REQUIRE(strstr(result, "\"code\":\"IO\"") && strstr(result, "path"));
  free(result);
  const char *abort = "def stop : Nat := abort\n";
  save("<mcp>", abort);
  result = RUN(1, "check", "--json", "<mcp>");
  REQUIRE(strstr(result, "REFUSE_TRAP") && strstr(result, "preflight"));
  parity("check", "source", abort, 1, result);
  save("layout.lang", "-- title\r\ndef a := 1 -- retain me\n\ndef b:=a\n");
  result = RUN(1, "fmt", "--check", "layout.lang");
  REQUIRE(strstr(result, "FMT_DIFF"));
  free(result);
  result = RUN(0, "fmt", "layout.lang");
  REQUIRE(!strcmp(result, "-- title\ndef a := 1\n-- retain me\ndef b := a\n"));
  free(result);
  save("layout.lang", "def x := )\n");
  result = RUN(1, "fmt", "layout.lang");
  REQUIRE(strstr(result, "PARSE") && !strstr(result, "def x"));
  free(result);
}

#define RPC "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":"
#define TOOL RPC "\"tools/call\",\"params\":{\"name\":\"type\",\"arguments\":"
static void protocol(void) {
  char *s = server(RPC "\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\","
    "\"capabilities\":{},\"clientInfo\":{\"name\":\"test\",\"version\":\"1\"}}}\n"
    "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n"
    RPC "\"tools/list\"}\r\n" RPC "\"ping\"}\n");
  REQUIRE(strstr(s, "\"protocolVersion\":\"2025-06-18\"") && strstr(s, "\"capabilities\":{\"tools\":{}}") &&
          strstr(s, "\"name\":\"find-by-signature\"") && !strstr(s, "\"name\":\"add\"") &&
          strstr(s, "\"result\":{}") && !strstr(s, "\"error\""));
  int tools = 0, lines = 0;
  for (char *p = s; *p; ++p) {
    if (*p == '\n') lines++;
    if (!strncmp(p, "\"inputSchema\":", 14)) tools++;
  }
  REQUIRE(lines == 3 && tools == 9);
  free(s);
  const char *bad[] = {
    "{\n", "[]\n", RPC "\"other\"}\n", RPC "\"initialize\"}\n",
    TOOL "{}}}\n", TOOL "{\"target\":4}}}\n", TOOL "{\"target\":\"a\",\"x\":\"b\"}}}\n",
    TOOL "{\"target\":\"archive\\u0000x\"}}}\n", TOOL "{\"target\":\"archive\",\"target\":\"b\"}}}\n",
    RPC "\"tools/call\",\"params\":{\"name\":\"add\",\"arguments\":{}}}\n"
  };
  /* The decoder rejects duplicate keys before JSON-RPC dispatch. */
  const char *codes[] = {"-32700","-32600","-32601","-32602","-32602","-32602","-32602","-32602","-32700","-32602"};
  for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
    s = server(bad[i]);
    if (!strstr(s, codes[i])) fprintf(stderr, "Case %zu gave %s", i, s);
    REQUIRE(strstr(s, codes[i]) && !strstr(s, "\"result\""));
    free(s);
  }
  size_t limit = 4194304;
  char *longline = malloc(limit + 128);
  REQUIRE(longline);
  memset(longline, 'x', limit + 1);
  strcpy(longline + limit + 1, "\n" RPC "\"ping\"}\n");
  s = server(longline);
  REQUIRE(strstr(s, "\"error\"") && strstr(s, "\"result\":{}"));
  free(longline); free(s);
}

int main(void) {
  REQUIRE(getcwd(root, sizeof root) && mkdtemp(work));
  REQUIRE(snprintf(compiler, sizeof compiler, "%s/build/langc", root) < (int)sizeof compiler);
  REQUIRE(chdir(work) == 0);
  save("layout.lang", "def x:=1\n");
  char *text = RUN(0, "fmt", "layout.lang");
  REQUIRE(!strcmp(text, "def x := 1\n"));
  free(text);
  example("examples/s12/archive", 7, 3);
  example("examples/s12/bounded", 6, 2);
  example("examples/s12/proof", 11, 2);
  example("examples/s12/views", 4, 2);
  example("test/s12/binders", 4, 1);
  queries();
  faults();
  protocol();
  const char *files[] = {"work.db", "copy.db", "fresh.db", "exported/code.lang", "<mcp>", "canonical.lang", "layout.lang"};
  for (size_t i = 0; i < sizeof files / sizeof files[0]; i++) REQUIRE(unlink(files[i]) == 0);
  REQUIRE(rmdir("exported") == 0 && chdir(root) == 0 && rmdir(work) == 0);
  printf("PASS S12: 4 examples, 9 laws, shadowed binders, export, counts, hints, %d CLI/MCP comparisons, invalid frames and recovery\n", comparisons);
  return 0;
}
