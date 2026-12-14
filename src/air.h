/* S8, PDF pages 1 to 8. Offline advice only. There is no write API. */
#ifndef DOCKET_AIR_H
#define DOCKET_AIR_H
#include "client.h"

typedef unsigned char AirByte;
typedef uint64_t Lane;
typedef uint32_t Ref;
enum {
  A_CASE=8, A_HALT=128, A_FIELDS=13, A_PUBLIC=2048,
  /* Public ROM from the checked prefix decoder. */
  OP=0, GUARD, RIGHT, LOCAL_A, LOCAL_B, LIT_A, LIT_B=LIT_A+4, ROM_SIZE=LIT_B+4
};
enum {
  ACTIVE, PC, NEXT, STOP, SELECTOR, A_TAG=SELECTOR+9, ARG_A, ARG_B=ARG_A+4,
  READ_TAG=ARG_B+4, READ_DATA, WRITE_TAG=READ_DATA+4, WRITE_DATA,
  RESULT_TAG=WRITE_DATA+4, RESULT_DATA, USED=RESULT_DATA+4, HEAD, COUNT, ROW_SIZE
};
enum {
  S_USED, S_HEAD, S_COUNT, RANK, CELL=RANK+8*128, IMAGE=CELL+5*256,
  IP=IMAGE, DEPTH, ENV, REASON=ENV+5*64, ANSWER, STATE=ANSWER+5,
  ROM=STATE, STEP_NO=ROM+ROM_SIZE, CAP, ROW, STEP_IN=ROW+ROW_SIZE
};
typedef Lane Digest[6];
typedef struct {
  Lane row[128][ROW_SIZE];
  Lane start[IMAGE], end[IMAGE];
  /* Heap order, with node 1 at offset 0. Both sides of every path. */
  Digest tree[2][1023];
} AirTrace;
typedef struct {
  Lane rom[128][ROM_SIZE];
  Profile profile;
  unsigned writer, type;
  AirByte program[32];
} AirCode;
typedef struct { size_t size; AirByte bytes[A_PUBLIC]; } Statement;
typedef struct {
  const AirByte *command;
  size_t size;
} AirCall;

/* Revalidate the exact public inputs at each use. No caller-supplied ROM. */
int air_decode(AirCall, AirCode *);
unsigned air_witness(AirCall, const AirByte *, size_t, AirTrace *, Statement *,
                     AirByte *, size_t *);
int air_frame(AirCall, const AirCode *, const Lane *, const Lane *,
              const AirByte *, Statement *);
void air_paths(const Raw *, Digest *);
void air_flatten(const Raw *, Lane *);

/* Fixed block AIR. A packed lane denotes 64 Boolean field columns.
   References below inputs denote boundary or carry columns. Other
   references denote the auxiliary column for a gate in source order. */
typedef enum {
  CONST64, XOR64, AND64, NOT64, ROL64, REVERSE_BYTES, EQ64, LT64,
  PLUS64, MINUS64, MUX64, REQUIRE_EQ, FIELD_SUM, FIELD_PRODUCT,
  SPONGE, DIGEST_WORD
} GateKind;
typedef struct { unsigned op; Ref a,b,c; Lane k; } Gate;
typedef struct {
  Gate *gate;
  Ref *out;
  Ref inputs, count, limit, outputs;
  int failed;
} Block;
typedef struct {
  Block initial, dispatch, step, final, tree, round;
} Air;
enum { TREE_DIGEST=IMAGE, INSTANCE=IMAGE+6*1023, TREE_IN=INSTANCE+5, FINAL_IN=STATE+IMAGE*2 };
int air_emit(Air *);
void air_release(Air *);
int air_tree_block(Block *);
int air_round_block(Block *);
Ref air_gate(Block *, unsigned, Ref, Ref, Ref, Lane);
Ref air_const(Block *, Lane);
Ref air_mux(Block *, Ref, Ref, Ref);
void air_require(Block *, Ref, Ref);
#endif
