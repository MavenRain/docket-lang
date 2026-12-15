/* Native input to the local snapshot service. No transport or keys. */
#ifndef DOCKET_RECORDED_H
#define DOCKET_RECORDED_H
#include "client.h"

typedef struct {
  size_t index;
  unsigned char block[32], word[32];
} RecordedSlot;

typedef struct {
  unsigned char chain[32], address[20], code_block[32];
  const unsigned char *code;
  size_t code_size;
  const RecordedSlot *slots;
  size_t count;
} RecordedT1;

/* Supply an independent record and block hash. The host associates each
   decoded reply with its request and provides the exact buffer extents.
   Use disjoint input, output and length storage. A nonzero return leaves
   both outputs intact. Success supplies only a private S6 snapshot. */
unsigned recorded_snapshot(const unsigned char *record, size_t n, const unsigned char block[32],
                           const RecordedT1 *reads, unsigned char *out, size_t capacity, size_t *written);
#endif
