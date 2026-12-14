/* Canonical tree for the finite S5 profile. See docs/STORAGE.md. */
#include "storage.h"
#include "keccak.h"
#include <string.h>

void word_store(unsigned char *p, U256 x) {
  for (unsigned i = 0; i < 32; ++i)
    p[31-i] = (unsigned char)(x.limb[i/8] >> (8*(i%8)));
}

U256 word_load(const unsigned char *p) {
  U256 x = {{0}};
  for (unsigned i = 0; i < 32; ++i)
    x.limb[i/8] |= (uint64_t)p[31-i] << (8*(i%8));
  return x;
}

static void number(unsigned char *p, size_t x) {
  U256 v;
  u256_from_u64(&v, x);
  word_store(p, v);
}

void instance_bytes(Profile p, unsigned char *out) {
  out[0] = p.types.key == D_WORD;
  out[1] = p.types.value == D_WORD;
  out[2] = p.types.item == D_WORD;
  out[3] = (unsigned char)p.bounded;
  number(out+4, p.capacity);
}

/* A zero subtree has one fixed digest for its height. The parent
   fixes its position. A leaf at rank i below used contains key i.
   Empty ranks, padding and vacant cells occupy different positions. */
typedef unsigned char Hash[ROOT_BYTES];
static void node(unsigned depth, unsigned pos, const Hash l, const Hash r, Hash out) {
  unsigned char b[101] = {'D','N',(unsigned char)depth,(unsigned char)(pos >> 8),(unsigned char)pos};
  memcpy(b+5, l, 48);
  memcpy(b+53, r, 48);
  keccak384(b, sizeof b, out);
}

void storage_root(Profile p, const Raw *r, unsigned char *out) {
  Hash tree[512], empty;
  unsigned char active[512] = {0};
  unsigned char leaf[69] = {'D','L',0};
  for (unsigned i = 0; i < MODEL_LIMIT; ++i) {
    if (i >= r->used) break;
    leaf[3] = (unsigned char)i;
    leaf[4] = 1;
    word_store(leaf+5, r->entry[i].key);
    word_store(leaf+37, r->entry[i].value);
    active[i] = 1;
    keccak384(leaf, sizeof leaf, tree[i]);
  }
  leaf[2] = 1;
  for (unsigned i = 0; i < RAW_CELLS; ++i) {
    if (!r->cell[i].present) continue;
    leaf[3] = (unsigned char)i;
    word_store(leaf+5, r->cell[i].data);
    leaf[4] = 1;
    active[256+i] = 1;
    keccak384(leaf, 37, tree[256+i]);
  }
  keccak384((const unsigned char *)"DE", 2, empty);
  for (unsigned n = 512, level = 1; n > 1; n >>= 1, ++level) {
    for (unsigned j = 0; j < n/2; ++j) {
      unsigned k = j*2;
      if (active[k] || active[k+1]) {
        node(level, j, active[k] ? tree[k] : empty, active[k+1] ? tree[k+1] : empty, tree[j]);
        active[j] = 1;
      } else active[j] = 0;
    }
    node(level, 65535, empty, empty, empty);
  }
  unsigned char header[183] = {'D','S',1};
  instance_bytes(p, header+3);
  number(header+39, r->used);
  number(header+71, r->head);
  number(header+103, r->count);
  memcpy(header+135, active[0] ? tree[0] : empty, 48);
  keccak384(header, sizeof header, out);
}
