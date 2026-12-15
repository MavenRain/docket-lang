/* S6. Only local data. The output envelope is a dry run, never a receipt. */
#ifndef DOCKET_CLIENT_H
#define DOCKET_CLIENT_H
#include "docket_evm.h"
enum {
  RECORD = 124, COMMAND_MAX = RECORD+PREFIX+WIRE_MAX,
  FIXTURE_MIN = RECORD+56, FIXTURE_MAX = FIXTURE_MIN+64*128+33*256,
  OUTPUT_MAX = 29100,
  BAD_RECORD = 133, BAD_SERVICE, BAD_SPAN, UNAVAILABLE, READ_ERROR, WRITE_ERROR
};
extern const unsigned char runtime_id[1024][32];
#ifndef __wasm__
/* Native hosts must use the same record and runtime table as the guest. */
int client_ring_profile(const unsigned char *, size_t, Profile *);
#endif
/* Call with separate input, fixture and OUTPUT_MAX byte output buffers.
   Supply their exact lengths. No pointer is retained. */
size_t client_run(const unsigned char *, size_t, const unsigned char *, size_t, unsigned char *);
#endif
