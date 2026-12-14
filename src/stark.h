/* S9, offline T4. No path in this API returns a proposal. */
#ifndef DOCKET_STARK_H
#define DOCKET_STARK_H
#include "air.h"
#include "air_field.h"

enum {
  T4_OK=0, T4_INVALID=139, T4_ENTROPY, T4_STREAM, T4_RANGE,
  T4_VERIFY=0, T4_FIXTURE=1, T4_PROVE=2,
  T4_DOMAIN=8, T4_HEADER=8+48+64+32*T4_DOMAIN+32+4*48
};
/* Private synchronous streams. Transfer exactly n bytes or fail.
   For n=0 a read succeeds only at EOF. No reentry. */
int t4_read(AirByte *, unsigned);
int t4_write(const AirByte *, unsigned);
/* Pass an independently expected statement and current call. The prover
   also needs an already checked private image. Never supply it to verify.
   ranks and cells are public padding bounds on both boundary images.
   There is no approved source for real masks in the offline build. */
unsigned t4_run(unsigned mode, AirCall, const Statement *, const Raw *,
                unsigned ranks, unsigned cells, const AirByte *fixture_seed);
/* Check a complete local snapshot before proving. */
int t4_snapshot(AirCall, const AirByte *, size_t, Raw *);
Fp t4_product(Fp, Fp);
#endif
