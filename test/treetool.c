/* PDF page 4. Replies in this fixture describe one private preflight. */
#include "front/program.h"
#include <stdio.h>
#include <string.h>

static const Instance NATS = {D_NAT, D_NAT, D_NAT, D_NAT};
static const unsigned char ARCH[] = {
  17, T_SIZE, 15, T_DEQ, 13, T_CASE, 0, 3, T_PURE, 1,
  7, T_PUT, 2, 0, 3, T_PURE, 1
};
static unsigned checks, failed;

static void test(const char *name, int ok, const Diag *diag) {
  checks++;
  if (!ok) {
    ++failed;
    printf("FAIL %s %s\n", name, diag->set ? diag->msg : "unexpected acceptance or result");
  }
}

static Datum number(unsigned n) {
  Datum x = {0};
  x.type = D_NAT;
  x.data.limb[0] = n;
  return x;
}

static Datum item(unsigned n) {
  Datum x = number(n);
  x.type = D_OPT_NAT;
  x.present = 1;
  return x;
}

int main(void) {
  Diag d;
  TreeInfo info;
  Preview out;
  Reply tape[3] = {0};
  tape[0].op = T_SIZE;
  tape[0].value = number(6);
  tape[1].op = T_DEQ;
  tape[1].value = item(17);
  tape[2].op = T_PUT;
  tape[2].args[0] = number(6);
  tape[2].args[1] = number(17);
  tape[2].value.type = D_UNIT;
  diag_init(&d);
  test("all branches", program_check(ARCH, sizeof ARCH, NATS, &info, &d, "tree") &&
       info.nodes == 6 && info.writes && info.depth == 4, &d);
  test("actual reply under new binders", program_replay(ARCH, sizeof ARCH, NATS, tape, 3, &out, &d) &&
       out.stop == D_OK && out.value.type == D_NAT && out.value.data.limb[0] == 17 &&
       out.used == 3 && out.planned == 2, &d);
  tape[1].value = item(0);
  tape[1].value.present = 0;
  test("empty reply", program_replay(ARCH, sizeof ARCH, NATS, tape, 2, &out, &d) &&
       out.value.data.limb[0] == 6 && out.used == 2 && out.writer, &d);
  tape[1].value = item(17);
  tape[2].args[1] = number(6);
  diag_init(&d);
  test("capture", !program_replay(ARCH, sizeof ARCH, NATS, tape, 3, &out, &d) &&
       d.set && !strcmp(d.code, "REFUSE_REPLY") && out.planned == 0, &d);
  tape[2].args[1] = number(17);
  diag_init(&d);
  test("short tape", !program_replay(ARCH, sizeof ARCH, NATS, tape, 2, &out, &d) && !out.planned, &d);
  tape[1].value = number(17);
  diag_init(&d);
  test("reply type", !program_replay(ARCH, sizeof ARCH, NATS, tape, 3, &out, &d) && !out.planned, &d);
  tape[1].value = item(17);
  /* PDF pages 4, 7 and 8. Check both reasons after a tentative edit.
     Bit 7 marks the condition on the existing edit. */
  unsigned char guarded[sizeof ARCH];
  memcpy(guarded, ARCH, sizeof ARCH);
  guarded[11] |= 128;
  const unsigned char bounded[] = {10,T_SIZE,8,T_DEQ,6,128|T_ENQ,1,3,T_PURE,2};
  diag_init(&d);
  tape[2].stop = D_OCCUPIED;
  test("discard on collision", program_replay(guarded, sizeof guarded, NATS, tape, 3, &out, &d) &&
       out.stop == D_OCCUPIED && out.writer && out.used == 3 && !out.planned, &d);
  diag_init(&d);
  test("plain put cannot stop", !program_replay(ARCH, sizeof ARCH, NATS, tape, 3, &out, &d) &&
       d.set && !strcmp(d.code, "REFUSE_REPLY") && !out.planned, &d);
  tape[2].stop = D_FULL;
  diag_init(&d);
  test("put cannot be full", !program_replay(guarded, sizeof guarded, NATS, tape, 3, &out, &d) &&
       d.set && !strcmp(d.code, "REFUSE_REPLY") && !out.planned, &d);
  tape[2].op = T_ENQ;
  tape[2].args[1] = (Datum){0};
  diag_init(&d);
  test("discard on capacity", program_replay(bounded, sizeof bounded, NATS, tape, 3, &out, &d) &&
       out.stop == D_FULL && out.writer && out.used == 3 && !out.planned, &d);
  tape[2].value = number(7);
  diag_init(&d);
  test("stop has no payload", !program_replay(bounded, sizeof bounded, NATS, tape, 3, &out, &d) &&
       d.set && !strcmp(d.code, "REFUSE_REPLY") && !out.used, &d);
  tape[2].value = (Datum){0};
  tape[2].stop = D_OCCUPIED;
  diag_init(&d);
  test("enqueue cannot collide", !program_replay(bounded, sizeof bounded, NATS, tape, 3, &out, &d) &&
       d.set && !strcmp(d.code, "REFUSE_REPLY") && !out.planned, &d);
  tape[0].stop = D_FULL;
  tape[0].value = (Datum){0};
  diag_init(&d);
  test("read cannot stop", !program_replay(ARCH, sizeof ARCH, NATS, tape, 1, &out, &d) &&
       d.set && !strcmp(d.code, "REFUSE_REPLY") && !out.planned, &d);
  const unsigned char bad[] = {10, T_PEEK, 8, T_CASE, 0, 3, T_PURE, 128, 2, T_ABORT};
  Instance unit = {D_NAT, D_NAT, D_NAT, D_UNIT};
  const unsigned char thenWrite[] = {14,T_PEEK,12,T_CASE,0,3,T_PURE,128,6,T_ENQ,0,3,T_PURE,128};
  const unsigned char elseWrite[] = {16,T_SIZE,14,T_PEEK,12,T_CASE,0,6,T_ERASE,1,3,T_PURE,128,3,T_PURE,128};
  Reply reads[2] = {0};
  reads[0].op = T_PEEK;
  reads[0].value.type = D_OPT_NAT;
  diag_init(&d);
  test("write in unused some", program_replay(thenWrite, sizeof thenWrite, unit, reads, 1, &out, &d) &&
       out.writer && !out.planned && out.used == 1, &d);
  reads[0].op = T_SIZE;
  reads[0].value = number(2);
  reads[1].op = T_PEEK;
  reads[1].value = item(1);
  diag_init(&d);
  test("write in unused none", program_replay(elseWrite, sizeof elseWrite, unit, reads, 2, &out, &d) &&
       out.writer && !out.planned && out.used == 2, &d);
  diag_init(&d);
  test("unused arm", !program_replay(bad, sizeof bad, unit, NULL, 0, &out, &d) &&
       d.set && !strcmp(d.code, "REFUSE_TRAP") && !out.used, &d);
  const unsigned char other[] = {14,T_SIZE,12,T_GET,0,9,T_ERASE,1,6,T_ENQ,2,3,T_PURE,128};
  diag_init(&d);
  test("remaining signatures", program_check(other, sizeof other, unit, &info, &d, "tree") &&
       info.writes && info.nodes == 5, &d);
  for (size_t i = 0; i < sizeof ARCH; ++i) {
    diag_init(&d);
    test("truncated", !program_check(ARCH, i, NATS, &info, &d, "tree") && d.set, &d);
  }
  unsigned char deep[133] = {0};
  for (unsigned i = 0; i < 65; ++i) {
    deep[2*i] = (unsigned char)(sizeof deep - 2*i);
    deep[2*i + 1] = T_SIZE;
  }
  deep[130] = 3;
  deep[131] = T_PURE;
  diag_init(&d);
  test("depth limit", !program_check(deep, sizeof deep, NATS, &info, &d, "tree") && d.set, &d);
  diag_init(&d);
  test("at limit", program_check(deep + 2, sizeof deep - 2, NATS, &info, &d, "tree") &&
       info.depth == 64 && !info.writes, &d);
  printf("Tree checks %u, failures %u\n", checks, failed);
  return failed != 0;
}
