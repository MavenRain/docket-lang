/* S5 offline interpreter. The only runtime has no SSTORE. */
#ifndef DOCKET_TARGET_H
#define DOCKET_TARGET_H
#include "storage.h"
#include "asm.h"

enum {
  FRAME = 52, PREFIX = 53, WIRE_MAX = 1536, NODE_MAX = 128,
  SELECT = 0x444b0100, BAD_INPUT = 128, BAD_STORE, NO_T6, STALE, RESOURCE,
  BAD_PROOF = 139,
  SCAN_T1 = 0, SCAN_INIT = 1, SCAN_T6 = 2, SCAN_T1_VERIFIED = 3,
  RAW_BASE = 24576, KEYS = 5, CELLS = KEYS+2*MODEL_LIMIT,
  EXEC_MEMORY = 45056, GAS_CAP = 24000000, STEP_CAP = 1800000,
  WATCH_STOP = 32, WATCH_ID = 64, WATCH_TYPE = 96, WATCH_TAG = 128, WATCH_DATA = 160
};
typedef struct { size_t n; unsigned char b[PREFIX+WIRE_MAX]; } Frame;
typedef struct { Asm runtime, creation; size_t init; unsigned stack; } Target;
int wire_program(Profile, const ModelCode *, const unsigned char *, Frame *, Diag *);
/* Client comparison only. Never pass a linear fixture to T1. */
int wire_linear_fixture(Profile, const ModelCode *, const unsigned char *, Frame *, Diag *);
int wire_direct(Profile, unsigned, const Datum *, size_t, const unsigned char *, Frame *, Diag *);
int scan_code(const unsigned char *, size_t, int, unsigned *);
int scan_verified_t1(const unsigned char *, size_t, const unsigned char [20], unsigned *);
int lower_target(Profile, int, Target *);
int lower_t6(Profile, Target *);
int lower_t1_verified(Profile, const unsigned char [20], Target *);
int t6_bench_code(unsigned, Asm *);
#endif
