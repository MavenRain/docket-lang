/* Run the real driver. A usage error cannot satisfy a refusal test. */
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

typedef struct {
  const char *file, *code, *detail;
} Case;

#define BAD(file, code, detail) {"test/s2/bad-" file ".lang", code, detail}
static const Case cases[] = {
  BAD("abort", "REFUSE_TRAP", "abort"),
  BAD("binder", "REFUSE_BINDER", "unbound"),
  BAD("reply", "REFUSE_BINDER", "result"),
  BAD("operand", "REFUSE_BINDER", "argument"),
  BAD("span", "REFUSE_TRAP", "span"),
  BAD("shared", "REFUSE_TRAP", "The expanded word exceeds the bound of 65535 nodes."),
  BAD("wide-pair", "REFUSE_TRAP", "The expanded word exceeds the bound of 65535 nodes."),
  BAD("wide-body", "REFUSE_TRAP", "The expanded word exceeds the bound of 65535 nodes."),
  BAD("budget", "REFUSE_TRAP", "The combined fold work exceeds the bound of 1048576."),
  BAD("step-work", "REFUSE_TRAP", "The combined fold work exceeds the bound of 1048576."),
  BAD("count", "REFUSE_TRAP", "The fold count must reduce to a Nat from 0 through 1024. Found 1025."),
  BAD("tree-byte", "REFUSE_TRAP", "bytes"),
  BAD("tree-open", "REFUSE_TRAP", "closed"),
  BAD("tree-type", "REFUSE_BINDER", "program type"),
  BAD("hidden-abort", "REFUSE_TRAP", "abort"),
  BAD("boundary", "PATH_END", "the path at i1 is 2, but the type needs 3"),
  BAD("dependent", "PATH_END", "the path at i1 is 3, but the type needs 4"),
  BAD("scope", "NAME_UNKNOWN", "unknown name i"),
  BAD("compose", "SYSTEM_OVERLAP", "agree"),
  BAD("transport", "TYPE_MISMATCH", "Nat"),
  BAD("claim", "PATH_END", "the path at i1 is 2, but the type needs 3"),
  BAD("commute", "PATH_END", "fmMul Nat (fmEta Nat 2) (fmEta Nat 1)"),
  BAD("trunc", "TYPE_MISMATCH", "fold needs a last argument"),
  BAD("trunc-method", "PATH_END", "i1"),
  BAD("prop", "PATH_END", "i1"),
  BAD("trunc-projection", "REFUSE_CELL", "projection"),
  BAD("overlap", "SYSTEM_OVERLAP", "agree"),
  BAD("bottom", "HCOMP_CAP", "the base of hcomp"),
  BAD("axiom", "REFUSE_AXIOM", "proof"),
  BAD("universe", "TYPE_UNIVERSE", "Type"),
  BAD("forward", "REFUSE_REC", "later"),
  BAD("duplicate", "REFUSE_NAME", "same"),
  BAD("reserved", "REFUSE_NAME", "Nat"),
  BAD("family", "REFUSE_DATA", "family"),
  BAD("square", "PATH_END", "the path at i1 is 1, but the type needs 2"),
  BAD("evidence", "REFUSE_TRAP", "The supplied term has type Option (AddFits 18446744073709551615 1)."),
  BAD("event", "REFUSE_KIT", "event"),
  BAD("state", "REFUSE_KIT", "state"),
  BAD("fin", "REFUSE_TRAP", "below"),
  BAD("nonzero", "REFUSE_TRAP", "NonZero"),
  BAD("other-proof", "REFUSE_TRAP", "AddFits"),
  BAD("late-abort", "REFUSE_TRAP", "abort"),
  BAD("fold-limit", "REFUSE_TRAP", "fold"),
  BAD("fold-open", "REFUSE_TRAP", "fold"),
  BAD("succ", "LEX_NAT_RANGE", "2^64 - 1"),
  BAD("word-succ", "LEX_HEX", "1 to 64 hex digits"),
  BAD("fold-next", "REFUSE_TRAP", "1024"),
  BAD("step", "TYPE_MISMATCH", "Nat"),
  BAD("rec", "REFUSE_REC", "def rec"),
  BAD("observe", "REFUSE_REC", "self"),
  BAD("unguarded", "REFUSE_REC", "observe"),
  BAD("case", "TYPE_ARITY", "either"),
  BAD("list", "REFUSE_CELL", "FreeMon"),
  BAD("word-fold", "TYPE_MISMATCH", "fold needs"),
  BAD("position", "REFUSE_TRAP", "Option"),
  BAD("element", "REFUSE_CELL", "set"),
  BAD("index", "REFUSE_TRAP", "index"),
  BAD("overflow", "REFUSE_TRAP", "natAdd"),
  BAD("equal-overflow", "REFUSE_TRAP", "sum"),
  BAD("fits", "REFUSE_TRAP", "sum"),
  BAD("mul", "REFUSE_TRAP", "product"),
  BAD("word-mul", "REFUSE_TRAP", "product"),
  BAD("word-add", "REFUSE_TRAP", "sum"),
  BAD("nat-div", "REFUSE_TRAP", "NonZero Nat"),
  BAD("div", "REFUSE_TRAP", "NonZero U256"),
  BAD("crash", "REFUSE_TRAP", "NonZero U256"),
  BAD("init", "REFUSE_TRAP", "NonZero U256"),
  BAD("view", "REFUSE_TRAP", "u256AddFits"),
  BAD("call", "REFUSE_TRAP", "u256AddFits")
};

static int invoke(char **args, char *buf, size_t cap) {
  int out[2], status;
  if (pipe(out) != 0) return -1;
  pid_t pid = fork();
  if (pid == 0) {
    close(out[0]);
    if (dup2(out[1], STDOUT_FILENO) < 0) _exit(126);
    if (dup2(out[1], STDERR_FILENO) < 0) _exit(126);
    close(out[1]);
    execv(args[0], args);
    _exit(127);
  }
  close(out[1]);
  size_t n = 0;
  int error = pid < 0;
  while (!error && n < cap - 1) {
    ssize_t got = read(out[0], buf + n, cap - 1 - n);
    if (got > 0) n += (size_t)got;
    else if (got == 0) break;
    else if (errno != EINTR) error = 1;
  }
  close(out[0]);
  buf[n] = 0;
  if (pid < 0) return -1;
  while (waitpid(pid, &status, 0) < 0) if (errno != EINTR) return -1;
  if (error || n == cap - 1 || !WIFEXITED(status)) return -1;
  return WEXITSTATUS(status);
}

#define MAX_W "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffu"
#define DEC_W "115792089237316195423570985008687907853269984665640564039457584007913129639935u"
typedef struct { char *file, *name, *x, *y, *expected; int status; } Eval;
#define ARITH "test/s2/arithmetic.lang"
#define RUN "test/s2/regressions.lang"
static const Eval evals[] = {
  {"test/s2/entry.lang", "tagged", "0", "0u", "some 0u", 0},
  {"test/s2/entry.lang", "tagged", "1", "0xcu", "some 12u", 0},
  {"test/s2/entry.lang", "tagged", "2", "0u", "Refused", 0},
  {"test/s2/entry.lang", "tagged", "2", "0xgu", "'0xgu' is not a U256", 2},
  {"test/s2/entry.lang", "tagged", "1", "7", "'7' is not a U256", 2},
  {"test/s2/entry.lang", "tagged", "1", NULL, "takes 2 arguments", 2},
  {"test/s2/trunc.lang", "hidden", NULL, NULL, "EVAL_ENTRY", 1},
  {"test/s2/trunc.lang", "hiddenField", NULL, NULL, "EVAL_ENTRY", 1},
  {"test/s2/trunc.lang", "publicField", NULL, NULL, "3", 0},
  {ARITH, "safeAdd", "2", "3", "some 5", 0},
  {ARITH, "safeAdd", "18446744073709551615", "1", "none", 0},
  {ARITH, "safeMul", "4294967296", "4294967296", "none", 0},
  {ARITH, "safeMul", "18446744073709551615", "1", "some 18446744073709551615", 0},
  {RUN, "addTrap", "1", NULL, "none", 0},
  {RUN, "addTrap", "0", NULL, "some 1", 0},
  {RUN, "mulTrap", "2", NULL, "none", 0},
  {RUN, "mulTrap", "1", NULL, "some 1", 0},
  {RUN, "halfTrap", "1", NULL, "none", 0},
  {RUN, "halfTrap", "0", NULL, "some 1", 0},
  {RUN, "divTrap", "0", NULL, "none", 0},
  {RUN, "divTrap", "2", NULL, "some 1", 0},
  {RUN, "init", NULL, NULL, "0u", 0},
  {RUN, "deposit", "0u", "5u", "some 5u", 0},
  {RUN, "deposit", "5u", MAX_W, "none", 0},
  {RUN, "over", "0u", NULL, "some " DEC_W, 0},
  {RUN, "over", "25u", NULL, "none", 0},
  {RUN, "crash", "0", NULL, "none", 0},
  {ARITH, "safeAdd", "18446744073709551616", "0", "EVAL_ARGS", 2},
  {RUN, "over", "0x10000000000000000000000000000000000000000000000000000000000000000u", NULL, "EVAL_ARGS", 2},
  {RUN, "over", "0x00000000000000000000000000000000000000000000000000000000000000000u", NULL, "EVAL_ARGS", 2},
  {RUN, "over", "-1u", NULL, "EVAL_ARGS", 2},
  {"test/s2/bad-init.lang", "init", NULL, NULL, "REFUSE_TRAP", 1},
  {"test/s2/bad-crash.lang", "crash", NULL, NULL, "REFUSE_TRAP", 1}
};

static int eval_rows(void) {
  int failed = 0;
  for (size_t i = 0; i < sizeof evals / sizeof evals[0]; ++i) {
    const Eval *r = &evals[i];
    char *args[] = {"build/langc", "eval", r->file, r->name, r->x, r->y, NULL};
    char got[8192] = {0};
    int status = invoke(args, got, sizeof got);
    size_t n = strlen(got);
    if (n && got[n - 1] == '\n') got[n - 1] = 0;
    int pass = status == r->status && (status ? strstr(got, r->expected) != NULL : !strcmp(got, r->expected));
    printf("%s eval %s %s %s exit %d %s\n", pass ? "PASS" : "FAIL", r->name,
           r->x ? r->x : "", r->y ? r->y : "", status, got);
    failed += !pass;
  }
  printf("Evaluator checks %zu, failures %d\n", sizeof evals / sizeof evals[0], failed);
  return failed;
}

int main(int argc, char **argv) {
  static const Case model_cases[] = {
    {"test/s4/premature.lang", "PATH_END", "pair 8 (fmUnit Nat)"},
    {"test/s4/exemption.lang", "PATH_END", "pair 2 flagYes"}
  };
  static const Case storage_case = {"test/s5/bad-restore.lang", "PATH_END", "pair none 8"};
  static const Case client_case = {"test/s6/bad-public.lang", "PATH_END", "pair 130 7"};
  static const Case deploy_case = {"test/s7/bad-retry.lang", "PATH_END", "pair 11 (pair 42u 0)"};
  static const Case air_case = {"test/s8/bad-stop.lang", "PATH_END", "pair 1 (pair 7 10)"};
  static const Case stark_case = {"test/s9/bad-release.lang", "PATH_END", "pair 130 130"};
  static const Case evm_case = {"test/s10/bad-write.lang", "PATH_END", "pair (pair 130 7) (pair 139 7)"};
  static const Case ligero_case = {"test/s11/bad-route.lang", "PATH_END", "pair 139 23"};
  int ligero = argc > 1 && !strcmp(argv[1], "--s11");
  int evm = ligero || (argc > 1 && !strcmp(argv[1], "--s10"));
  int stark = evm || (argc > 1 && !strcmp(argv[1], "--s9"));
  int air = stark || (argc > 1 && !strcmp(argv[1], "--s8"));
  int deploy = air || (argc > 1 && !strcmp(argv[1], "--s7"));
  int client = deploy || (argc > 1 && !strcmp(argv[1], "--s6"));
  int storage = client || (argc > 1 && !strcmp(argv[1], "--s5"));
  int model = storage || (argc > 1 && !strcmp(argv[1], "--s4"));
  const Case *rows = ligero ? &ligero_case : evm ? &evm_case : stark ? &stark_case : air ? &air_case : deploy ? &deploy_case : client ? &client_case : storage ? &storage_case : model ? model_cases : cases;
  size_t total = storage ? 1 : model ? sizeof model_cases / sizeof model_cases[0] : sizeof cases / sizeof cases[0];
  int failures = 0;
  size_t tested = 0;
  for (int i = 1 + model; i < argc; ++i) {
    const Case *c = NULL;
    for (size_t j = 0; j < total; ++j)
      if (!strcmp(argv[i], rows[j].file)) c = &rows[j];
    char *args[] = {"build/langc", "check", "--json", argv[i], NULL};
    char got[8192] = {0};
    int status = invoke(args, got, sizeof got);
    int pass;
    if (c) {
      char code[128];
      snprintf(code, sizeof code, "\"code\":\"%s\"", c->code);
      const char *message = strstr(got, "\"message\":\"");
      const char *end = message ? strstr(message, "\",\"hint\":\"") : NULL;
      const char *detail = message ? strstr(message + 11, c->detail) : NULL;
      pass = status == 1 && strstr(got, "\"ok\":false") && strstr(got, code)
          && detail && end && detail < end && strstr(got, "\"definition\":\"");
      if (!strcmp(c->file, "test/s2/bad-wide-body.lang"))
        pass = pass && strstr(got, "\"definition\":\"deferred\"");
      if (!strcmp(c->file, "test/s2/bad-wide-pair.lang"))
        pass = pass && strstr(got, "\"definition\":\"hiddenPair\"");
      if (!strcmp(c->file, "test/s2/bad-step-work.lang"))
        pass = pass && strstr(got, "\"definition\":\"deferredWork\"");
      if (model)
        pass = pass && strstr(got, ligero ? "\"definition\":\"lawBadRoute\"" :
                                    evm ? "\"definition\":\"lawBadWrite\"" :
                                    stark ? "\"definition\":\"lawBadRelease\"" :
                                    air ? "\"definition\":\"lawBadStop\"" :
                                    deploy ? "\"definition\":\"lawBadRetry\"" :
                                    client ? "\"definition\":\"lawBadPublic\"" :
                                    storage ? "\"definition\":\"lawBadRestore\"" :
                                    c == &model_cases[0] ? "\"definition\":\"lawUndo\"" :
                                                        "\"definition\":\"lawExempt\"");
      tested++;
    } else {
      unsigned parsed, typed, laws;
      const char *counts = strstr(got, "\"counts\":");
      pass = !strstr(argv[i], "/bad-") && status == 0 && strstr(got, "\"ok\":true")
          && strstr(got, "\"diagnostic\":null") && counts
          && sscanf(counts, "\"counts\":{\"parsed\":%u,\"typed\":%u,\"laws_discharged\":%u", &parsed, &typed, &laws) == 3
          && parsed == typed && laws > 0 && laws <= typed;
      if (ligero)
        pass = pass && laws == (!strcmp(argv[i], "test/s11/retained.lang") ? 1u : 11u);
      else if (evm)
        pass = pass && laws == (!strcmp(argv[i], "test/s10/profile.lang") ? 3u : 10u);
      else if (stark)
        pass = pass && laws == 10u;
      else if (air)
        pass = pass && laws == 9u;
      else if (deploy)
        pass = pass && laws == 15u;
      else if (client)
        pass = pass && laws == (!strcmp(argv[i], "test/s6/recorded.lang") ? 3u : 8u);
      else if (storage)
        pass = pass && laws == (!strcmp(argv[i], "domain/storage.lang") ? 12u : 7u);
      else if (model)
        pass = pass && laws == (!strcmp(argv[i], "domain/meaning.lang") ? 31u : 2u);
    }
    printf("%s %s exit %d %s", pass ? "PASS" : "FAIL", argv[i], status, got);
    if (!*got || got[strlen(got) - 1] != '\n') putchar('\n');
    if (!pass) failures++;
  }
  if (tested != total) failures++;
  printf("S%d checks %d, negative cases %zu, failures %d\n", ligero ? 11 : evm ? 10 : stark ? 9 : air ? 8 : deploy ? 7 : client ? 6 : storage ? 5 : model ? 4 : 2, argc - 1 - model, tested, failures);
  return (failures + (model ? 0 : eval_rows())) != 0;
}
