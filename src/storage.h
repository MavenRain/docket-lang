/* PDF pages 5 to 8. A snapshot and a private proposal. No publication. */
#ifndef DOCKET_STORAGE_H
#define DOCKET_STORAGE_H
#include "model.h"

enum { ROOT_BYTES = 48, RAW_CELLS = 256, INSTANCE_BYTES = 36 };
typedef struct { uint64_t present; U256 data; } Cell;
typedef struct {
  size_t used, head, count;
  Binding entry[MODEL_LIMIT];
  Cell cell[RAW_CELLS];
  unsigned char root[ROOT_BYTES];
} Raw;
typedef struct {
  Policy policy;
  Stop stop;
  Datum reply;
  Raw after;
} Proposal;

void word_store(unsigned char *, U256);
U256 word_load(const unsigned char *);
void instance_bytes(Profile, unsigned char *);
void storage_root(Profile, const Raw *, unsigned char *);
int realize(Profile, const ModelState *, size_t, Raw *, Diag *);
int abstract_state(Profile, const Raw *, ModelState *, Diag *);
/* Offline only. Require disjoint input and output. Check the return code
   before reading a proposal. Never return one to a writer as a verdict. */
int execute(Profile, const ModelCode *, const Raw *, const unsigned char *, Proposal *, Diag *);
#endif
