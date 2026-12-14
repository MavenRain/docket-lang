/* The local Docket codebase. All operations use one connection and one thread. */
#ifndef DOCKET_STORE_H
#define DOCKET_STORE_H
#include <sqlite3.h>
#include <stdint.h>
#include <string.h>
#include "front/check.h"
#include "front/front.h"

#define DB_LIMIT 1024
#define DIGEST 65
#define BOOK_BYTES (1u << 20)
#define NAME_LIMIT 63
#define DB_ARENA ((size_t)1 << 30)

typedef struct Node Node;
typedef struct Store Store;
typedef struct {
  Store *s;
  char *p;
  size_t n, cap;
} Text;

typedef struct Edge {
  struct Edge *next;
  Node *to;
  int in_type;
} Edge;

struct Node {
  const char *name, *slot, *source, *prior, *old_kind, *old_type, *old_tree;
  const char *old_normal, *old_display, *old_trace;
  const Decl *decl;
  int incoming, order, stale, color, changed, affected, shift, replay, needed;
  Edge *edges, *prior_edges;
  const char *kind, *tree, *normal, *display, *trace;
  char hash[DIGEST], type[DIGEST];
  int reused, law, previous_line;
  uint64_t cost;
};

typedef struct {
  int parsed, typed, laws, reused, rechecked, tests, contracts, rehashed, stale, imports;
} Counts;

struct Store {
  Arena arena;
  Diag diag;
  sqlite3 *db;
  const char *path, *verb, *subject, *file, *input_path, *token;
  char checker[DIGEST];
  int line, column, sql_error, write;
  Counts count;
  Node *nodes, **order;
  int size, sorted, cursor;
  Text output;
};

typedef enum { SLOT, HASH, PUBLIC } View;
int problem(Store *, const char *, const char *);
int database_error(Store *, int);
int execute(Store *, const char *, ...);
sqlite3_stmt *statement(Store *, const char *, ...);
int next_row(Store *, sqlite3_stmt *);
int finish(Store *, sqlite3_stmt *);
const char *column(Store *, sqlite3_stmt *, int);
const char *scalar(Store *, const char *, ...);
int log_change(Store *, const char *, const char *, const char *, const char *);
void digest(char out[DIGEST], const char *);
void append(Text *, const char *);
void number(Text *, uint64_t);
void json_string(Text *, const char *);
Node *lookup(Store *, const char *, int);
int render(Store *, Node *, View, Text *);
int resolve(Store *, Node *);
const char *normal_type(Store *, Machine *, const Value *);
const char *object_tree(Store *, Node *, const char *, const char *);
int load_book(Store *);
int arrange(Store *);
int add_file(Store *, const char *);
int rename_def(Store *, const char *, const char *);
int query(Store *, int, char **);
int export_book(Store *, const char *);
int db_command(int argc, char **argv);
int db_command_to(int, char **, FILE *);
#endif
