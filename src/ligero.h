/* T7 is a local experiment. No function in this API can authorize a write. */
#ifndef DOCKET_LIGERO_H
#define DOCKET_LIGERO_H
#include "air.h"

enum {
  T7_OK=0, T7_INVALID=139, T7_ENTROPY, T7_MEMORY, T7_RANGE,
  T7_FIXTURE=1, T7_PRODUCTION=2, T7_SEED=48,
  T7_K=8, T7_N=32, T7_BAND=1024, T7_PREFIX=80
};
typedef struct { unsigned ranks, cells, queries; } T7Shape;
typedef struct { AirByte *data; size_t size; } T7Proof;
/* The caller supplies disjoint storage and retains this log across
   attempts in one session. Refuse a replay or a full log. */
typedef struct { AirByte (*ids)[48]; size_t count, capacity; } T7Log;
typedef struct {
  unsigned gates, sums, equalities, rows;
  size_t workspace;
} T7Stats;

/* The verifier needs only the exact call, expected frame, public shape
   and proof. These synchronous functions share a workspace. No reentry.
   The caller owns a successful proof buffer and must free it. */
int t7_frame(AirCall, const AirCode *, const Lane *, const Lane *,
             const AirByte *, Statement *);
unsigned t7_prove(unsigned mode, AirCall, const Statement *, const Raw *,
                  T7Shape, const AirByte *seed, size_t, T7Proof *, T7Stats *);
unsigned t7_verify(AirCall, const Statement *, T7Shape,
                   const AirByte *, size_t, T7Log *, T7Stats *);
#endif
