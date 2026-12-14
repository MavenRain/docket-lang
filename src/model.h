/* Offline models for PDF pages 1 to 4, 7 and 8. No store or proof writer. */
#ifndef DOCKET_MODEL_H
#define DOCKET_MODEL_H

#include "front/program.h"

/* This is a host limit, independent of the public queue capacity. */
#define MODEL_LIMIT 128u

typedef struct {
  Instance types;
  unsigned bounded;
  size_t capacity;
} Profile;

typedef struct {
  size_t size;
  unsigned char bytes[TREE_BYTES];
} ModelCode;

typedef struct { U256 key, value; } Binding;
typedef struct {
  size_t count, length;
  Binding map[MODEL_LIMIT];
  U256 queue[MODEL_LIMIT];
} ModelState;

typedef enum { DENIED, READ_ONLY, NEED_T6 } Policy;
typedef struct {
  unsigned success;
  Datum value;
  ModelState state;
} Reference;
typedef struct {
  Policy policy;
  Stop stop;
  Datum value;
  ModelState state;
} Decision;

/* On a boundary refusal return zero. Discard the output in that case.
   Reference failure and a stopped preflight are complete results.
   Only success carries a reply. The other cases clear the Datum.
   Use separate input and output objects. */
int model_equal(const ModelState *, const ModelState *);
int model_reference(Profile, const ModelCode *, const ModelState *, Reference *, Diag *);
int model_preflight(Profile, const ModelCode *, const ModelState *, Decision *, Diag *);

/* A direct request and identity archive produce ordinary checked code.
   The result type in the profile must agree with the operation. */
int model_direct(Profile, unsigned, const Datum *, size_t, ModelCode *, Diag *);
int model_archive(Profile, Datum, ModelCode *, Diag *);
Policy model_policy(Profile, const ModelCode *, Diag *);
/* Q10. The only proof-free entry recomputes the static classification. */
int model_read(Profile, const ModelCode *, const ModelState *, Datum *, Diag *);

#endif
