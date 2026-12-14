/* A guest cannot install a signature. Test the signature judgment directly. */
#include <stdio.h>
#include <string.h>
#include "front/check.h"
#include "front/parser.h"

typedef struct {
  const char *name, *text, *code;
} Row;

#define CELL(name, text) {name, text, "REFUSE_CELL"}
#define OBS "cofamily Meter (A : Type 0) := startMeter (reading : A) (later : Meter A)\n"
#define TERM "family Term (A : Type 0) := leaf (item : A) | "
static const Row rows[] = {
  {"point", TERM "both (lhs rhs : Term A)", NULL},
  {"two parameters", "family Either (A B : Type 0) := left (a : A) | right (b : B)", NULL},
  {"closed label", TERM "node (tag : Nat) (branch : Term A)", NULL},
  {"one label", "cofamily X (A : Type 0) := step (one : A) (next : Unit -> X A)", NULL},
  {"edge", "family Bar := start | end | edge (i : I) [ ~i -> start, i -> end ]", NULL},
  {"guarded", OBS
    "def readings : Meter Nat := startMeter Nat Nat (fun (n : Nat) => n) (fun (n : Nat) => natSub n 1) 5\n"
    "def lawObserve : Path (Prod Nat Nat) (pair (reading Nat readings) (reading Nat (later Nat readings))) (pair 5 4) := refl", NULL},
  CELL("missing", "family Void (A : Type 0) := empty"),
  CELL("duplicate", TERM "other (item2 : A)"),
  CELL("path as generator", "family G (A : Type 0) := start | edge (a : A) (i : I) [ ~i -> start, i -> start ]"),
  {"resource", "family Limit := item (indexN : Fin (fold (fun (x : Nat) => x) 3 1025))", "REFUSE_TRAP"},
  CELL("raw cons", "family Raw (A : Type 0) := nilR | consR (x : A) (xs : Raw A)"),
  CELL("extra data", "family X (A : Type 0) := tagged (a : A) (b : Nat)"),
  CELL("negative", TERM "bad (use : Term A -> Nat)"),
  CELL("function field", TERM "bad (body : Nat -> Term A)"),
  CELL("function alias", "def Fn : Type 0 -> Type 0 := fun (X : Type 0) => Nat -> X\n"
        TERM "bad (body : Fn (Term A))"),
  CELL("nested", TERM "bad (child : Option (Term A))"),
  CELL("parameter", TERM "bad (child : Term Nat)"),
  CELL("swapped", "family Two (A B : Type 0) := left (x : A) | right (y : B) | bad (c : Two B A)"),
  CELL("index", "family Indexed : Type 0 -> Type 0 := here : Indexed Nat"),
  CELL("mixed", "family Mixed (A : Type 0) (n : Nat) := one (x : A)"),
  CELL("universe", TERM "bad (payloadType : Type 0)"),
  CELL("universe without parameters", "family Large := wrapType (payloadType : Type 0)"),
  CELL("aliased universe", "def U : Type 1 := Type 0\nfamily Large := wrapType (payloadType : U)"),
  CELL("closed arrow without parameters", "family Act := action (act : Nat -> Nat)"),
  CELL("closed arrow in product", TERM "bad (action : Prod Nat (Nat -> Nat))"),
  CELL("overloaded tag", TERM "bad (action : Prod A A)"),
  CELL("nonuniform result", TERM "bad : Term Nat"),
  CELL("wrong sort", TERM "bad (arg : Term 0)"),
  CELL("underapplication", TERM "bad (arg : Term)"),
  CELL("dual boundary", "cofamily X (A : Type 0) := step (one : A) (next : X A) [ i1 -> one ]"),
  CELL("closed function", TERM "bad (action : Nat -> Nat)"),
  CELL("arity", TERM "bad (child : Term A A)"),
  CELL("bad face", "family Bar := start | end | edge (i : I) [ ~i -> start, i -> 0 ]"),
  CELL("missing face", "family Bar := start | edge (i : I) [ ~i -> start ]"),
  CELL("crossing", "family Bar := start | end | square (i : I) (j : I) "
       "[ ~i -> start, i -> start, ~j -> end, j -> end ]"),
  CELL("dual missing", "cofamily X (A : Type 0) := step (next : X A)"),
  CELL("dual twice", "cofamily X (A : Type 0) := step (one : A) (two : A) (next : X A)"),
  CELL("dual parameter", "cofamily X (A : Type 0) := step (one : A) (next : X Nat)"),
  CELL("dual function", "cofamily X (A : Type 0) := step (one : A) (next : Nat -> X A)"),
  CELL("dual negative", "cofamily X (A : Type 0) := step (one : A) (next : X A -> A)"),
  {"self observation", OBS "def loop : Meter Nat := later Nat loop", "REFUSE_REC"}
};

int main(void) {
  int failures = 0;
  size_t count = sizeof rows / sizeof rows[0];
  for (size_t i = 0; i < count; ++i) {
    Arena arena;
    Diag d;
    Machine m;
    DeclList decls = {0};
    TokenList toks;
    const Row *r = &rows[i];
    arena_init(&arena, (size_t)1 << 26);
    diag_init(&d);
    int parsed = lex_source(&arena, r->name, r->text, strlen(r->text), &toks, &d)
        && parse_source(&arena, r->name, ORIGIN_DOMAIN, &toks, &decls, &d);
    int ok = parsed && check_program(&arena, &decls, &m, &d, CHECK_GUEST);
    int pass = parsed && (r->code ? !ok && d.set && !strcmp(d.code, r->code) : ok && !d.set);
    printf("%s %s %s %s\n", pass ? "PASS" : "FAIL", r->name, d.set ? d.code : "accepted", d.set ? d.msg : "");
    failures += !pass;
    arena_release(&arena);
  }
  printf("Cell checks %zu, failures %d\n", count, failures);
  return failures != 0;
}
