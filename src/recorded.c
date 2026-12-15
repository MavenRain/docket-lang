/* PDF pages 5 and 8. Reconstruct one bounded T1 image from captured
   physical words. Check all words, including those outside the queue. */
#include "recorded.h"
#include "keccak.h"
#include <string.h>

typedef unsigned char Byte;

static int clear(const Byte *p, size_t n) {
  for (size_t i=0;i<n;i++) if (p[i]) return 0;
  return 1;
}

unsigned recorded_snapshot(const Byte *record, size_t n, const Byte block[32],
                           const RecordedT1 *reads, Byte *out, size_t capacity, size_t *written) {
  if (!reads || !reads->code || !reads->slots) return UNAVAILABLE;
  Profile p;
  if (!client_ring_profile(record,n,&p) || !block || clear(block,32) ||
      memcmp(record+4,reads->chain,32) || memcmp(record+36,reads->address,20) ||
      !reads->code_size || reads->code_size>ASM_RUNTIME_MAX) return BAD_RECORD;
  Byte digest[32];
  keccak256(reads->code,reads->code_size,digest);
  if (memcmp(record+92,digest,32)) return BAD_RECORD;
  const RecordedSlot *s=reads->slots;
  if (memcmp(block,reads->code_block,32) || reads->count!=CELLS+2*p.capacity) return BAD_SERVICE;
  for (size_t i=0;i<reads->count;i++)
    if (s[i].index!=i || memcmp(block,s[i].block,32)) return BAD_SERVICE;

  Raw raw={0};
  for (size_t i=0;i<3;i++) if (!clear(s[i].word,31)) return BAD_STORE;
  if (!clear(s[4].word+16,16)) return BAD_STORE;
  /* The physical root is masked with the root of the empty instance. */
  Byte mask[ROOT_BYTES];
  storage_root(p,&raw,mask);
  for (size_t i=0;i<ROOT_BYTES;i++) raw.root[i]=mask[i]^s[3+i/32].word[i%32];
  raw.used=s[0].word[31];
  raw.head=s[1].word[31];
  raw.count=s[2].word[31];
  for (size_t i=0;i<MODEL_LIMIT;i++) {
    raw.entry[i].key=word_load(s[KEYS+2*i].word);
    raw.entry[i].value=word_load(s[KEYS+2*i+1].word);
  }
  size_t present=0;
  for (size_t i=0;i<p.capacity;i++) {
    const Byte *flag=s[CELLS+2*i].word;
    if (!clear(flag,31) || flag[31]>1) return BAD_STORE;
    raw.cell[i]=(Cell){flag[31],word_load(s[CELLS+2*i+1].word)};
    present+=flag[31];
  }
  ModelState state;
  Diag diag;
  diag_init(&diag);
  if (!abstract_state(p,&raw,&state,&diag)) return BAD_STORE;
  /* At most 128 ranks and 128 present cells. Commit both outputs only
     after all checks, including the size of the final sparse image. */
  size_t size=FIXTURE_MIN+64*raw.used+33*present;
  if (!out || !written || capacity<size) return BAD_SPAN;
  memcpy(out,record,RECORD);
  Byte *q=out+RECORD;
  memcpy(q,raw.root,ROOT_BYTES);
  q+=ROOT_BYTES;
  for (size_t i=0;i<3;i++,q+=2) memcpy(q,s[i].word+30,2);
  for (size_t i=0;i<2*raw.used;i++,q+=32) memcpy(q,s[KEYS+i].word,32);
  *q++=0;
  *q++=(Byte)present;
  for (size_t i=0;i<p.capacity;i++) if (raw.cell[i].present) {
    *q++=(Byte)i;
    memcpy(q,s[CELLS+2*i+1].word,32);
    q+=32;
  }
  *written=size;
  return 0;
}
