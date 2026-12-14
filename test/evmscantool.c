/* Test the emitted bytes. Creation has a decoded prefix and a separately
   checked runtime data span. Refuse every instruction outside the profile. */
#include "docket_evm.h"
#include "keccak.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
void check_bundle(const char *, Profile, const Target *);
#define REQUIRE(x) do { if (!(x)) { fprintf(stderr,"EVM scan failed at %d\n",__LINE__); return 1; } } while (0)
int main(int argc, char **argv) {
  REQUIRE(argc==1 || argc==3);
  static Target t;
  Profile p = {{D_NAT,D_NAT,D_NAT,D_UNIT},0,0};
  REQUIRE(!lower_target(p,0,&t));
  p.bounded = 1;
  REQUIRE(!lower_target(p,0,&t));
  p.capacity = MODEL_LIMIT+1;
  REQUIRE(!lower_target(p,0,&t));
  unsigned peak = 0, total = 0;
  size_t largest = 0;
  for (unsigned mask = 0; mask < 8; ++mask) {
    p.types.key = mask & 1 ? D_WORD : D_NAT;
    p.types.value = mask & 2 ? D_WORD : D_NAT;
    p.types.item = mask & 4 ? D_WORD : D_NAT;
    for (unsigned i = 0; i < 3; ++i) {
      p.capacity = i == 2 ? MODEL_LIMIT : i + 1;
      REQUIRE(!lower_target(p,1,&t));
      REQUIRE(lower_target(p,0,&t));
      REQUIRE(t.creation.size == t.init + t.runtime.size);
      REQUIRE(!memcmp(t.creation.code+t.init,t.runtime.code,t.runtime.size));
      REQUIRE(scan_code(t.creation.code,t.init,1,&peak));
      REQUIRE(scan_code(t.runtime.code,t.runtime.size,0,&peak));
      REQUIRE(t.stack <= 1024);
      if (argc==3 && mask==0 && p.capacity==2) check_bundle(argv[1],p,&t);
      if (argc==3 && mask==5 && p.capacity==128) check_bundle(argv[2],p,&t);
      if (largest < t.runtime.size) largest = t.runtime.size;
      ++total;
    }
  }
  /* Keep both exits and all stack heights valid. A wrong refusal byte
     must fail even if the final memory slice still has length one. */
  unsigned reasons = 0, selectors = 0;
  unsigned char trap[32];
  keccak256((const unsigned char *)"Trap()",6,trap);
  for (size_t i=0;i+5<t.runtime.size;) {
    unsigned char *b=t.runtime.code+i;
    if (b[0]==0x63 && !memcmp(b+1,"\x44\x4b\x01",3) && b[4]<8) {
      unsigned char saved[4];
      memcpy(saved,b+1,4);
      selectors|=1u<<b[4];
      memcpy(b+1,trap,4);
      REQUIRE(!scan_code(t.runtime.code,t.runtime.size,0,&peak));
      memcpy(b+1,"\x4e\x48\x7b\x71",4);
      REQUIRE(!scan_code(t.runtime.code,t.runtime.size,0,&peak));
      memcpy(b+1,saved,4);
    }
    if (b[0]==0x60 && b[1]>=BAD_INPUT && b[1]<=RESOURCE &&
        b[2]==0x61 && b[5]==0x56) {
      unsigned char saved=b[1];
      reasons |= 1u << (saved-BAD_INPUT);
      b[1]=BAD_INPUT-1;
      REQUIRE(!scan_code(t.runtime.code,t.runtime.size,0,&peak));
      b[1]=RESOURCE+1;
      REQUIRE(!scan_code(t.runtime.code,t.runtime.size,0,&peak));
      b[1]=saved;
    }
    i+=1+(b[0]>=0x60 && b[0]<=0x7f ? b[0]-0x5f : 0);
  }
  REQUIRE(selectors==255 && reasons==31 && scan_code(t.runtime.code,t.runtime.size,0,&peak));
  unsigned loader=0;
  for (size_t i=0;i+1<t.init;) {
    unsigned char *b=t.creation.code+i;
    if (b[0]==0x60 && b[1]==BAD_INPUT) {
      ++loader;
      b[1]=NO_T6;
      REQUIRE(!scan_code(t.creation.code,t.init,1,&peak));
      b[1]=BAD_INPUT;
    }
    i+=1+(b[0]>=0x60 && b[0]<=0x7f ? b[0]-0x5f : 0);
  }
  REQUIRE(loader==1 && scan_code(t.creation.code,t.init,1,&peak));
  /* Change the first instruction only. Do not depend on missing exits
     or padding to reject a forbidden instruction. */
  unsigned char first=t.runtime.code[0];
  const unsigned char forbidden[]={0xfe,0x0c,0x55,0x56,0xf1,0xfd,0x39};
  for (unsigned i=0;i<sizeof forbidden;++i) {
    t.runtime.code[0]=forbidden[i];
    REQUIRE(!scan_code(t.runtime.code,t.runtime.size,0,&peak));
  }
  t.runtime.code[0]=first;
  REQUIRE(scan_code(t.runtime.code,t.runtime.size,0,&peak));
  const unsigned char bad[][8] = {
    {0xfe}, {0x0c}, {0x55}, {0x56}, {0x60,1,0x56}, {0x61,0,1,0x56},
    {0x7f}, {0x50}, {0xfd}, {0x63,0x4e,0x48,0x7b,0x71,0x60,0,0xfd}
  };
  for (unsigned i=0;i<sizeof bad/sizeof bad[0];++i) REQUIRE(!scan_code(bad[i],8,0,&peak));
  printf("EVM scan: %u creation and runtime pairs, largest runtime %zu bytes, stack %u. "
         "No INVALID, undefined opcode, Panic, Trap, SSTORE or external call.\n",total,largest,peak);

  /* S10 scan: standalone T6 verifier and write-capable verified T1. */
  static Target t6, t1v;
  unsigned char ver[20] = {0};
  unsigned char zero_ver[20] = {0};
  ver[19] = 0x56;
  ver[0] = 0xd6;
  Profile badp = {{D_NAT,D_NAT,D_NAT,D_UNIT},0,0};
  REQUIRE(!lower_t6(badp,&t6));
  REQUIRE(!lower_t1_verified(badp,ver,&t1v));
  badp.bounded = 1;
  REQUIRE(!lower_t6(badp,&t6));
  REQUIRE(!lower_t1_verified(badp,ver,&t1v));
  badp.capacity = 1;
  REQUIRE(!lower_t1_verified(badp,zero_ver,&t1v));
  badp.capacity = MODEL_LIMIT + 1;
  REQUIRE(!lower_t6(badp,&t6));
  REQUIRE(!lower_t1_verified(badp,ver,&t1v));

  unsigned t6_peak = 0, t1v_peak = 0, s10_total = 0;
  size_t t6_largest = 0, t1v_largest = 0;
  for (unsigned mask = 0; mask < 8; ++mask) {
    p.types.key = mask & 1 ? D_WORD : D_NAT;
    p.types.value = mask & 2 ? D_WORD : D_NAT;
    p.types.item = mask & 4 ? D_WORD : D_NAT;
    for (unsigned i = 0; i < 3; ++i) {
      p.capacity = i == 2 ? MODEL_LIMIT : i + 1;
      REQUIRE(lower_t6(p,&t6));
      REQUIRE(t6.creation.size == t6.init + t6.runtime.size);
      REQUIRE(!memcmp(t6.creation.code+t6.init,t6.runtime.code,t6.runtime.size));
      REQUIRE(t6.runtime.size <= ASM_RUNTIME_MAX);
      REQUIRE(scan_code(t6.creation.code,t6.init,SCAN_INIT,&t6_peak));
      REQUIRE(scan_code(t6.runtime.code,t6.runtime.size,SCAN_T6,&t6_peak));
      REQUIRE(!scan_code(t6.runtime.code,t6.runtime.size,SCAN_T1,&t6_peak));
      REQUIRE(t6.stack <= 1024);
      if (t6_largest < t6.runtime.size) t6_largest = t6.runtime.size;

      REQUIRE(lower_t1_verified(p,ver,&t1v));
      REQUIRE(t1v.creation.size == t1v.init + t1v.runtime.size);
      REQUIRE(!memcmp(t1v.creation.code+t1v.init,t1v.runtime.code,t1v.runtime.size));
      REQUIRE(t1v.runtime.size <= ASM_RUNTIME_MAX);
      REQUIRE(scan_code(t1v.creation.code,t1v.init,SCAN_INIT,&t1v_peak));
      REQUIRE(scan_verified_t1(t1v.runtime.code,t1v.runtime.size,ver,&t1v_peak));
      REQUIRE(!scan_code(t1v.runtime.code,t1v.runtime.size,SCAN_T1,&t1v_peak));
      REQUIRE(!scan_code(t1v.runtime.code,t1v.runtime.size,SCAN_T6,&t1v_peak));
      REQUIRE(!scan_code(t1v.runtime.code,t1v.runtime.size,SCAN_T1_VERIFIED,&t1v_peak));
      REQUIRE(!scan_verified_t1(t1v.runtime.code,t1v.runtime.size,zero_ver,&t1v_peak));
      ver[19] ^= 1;
      REQUIRE(!scan_verified_t1(t1v.runtime.code,t1v.runtime.size,ver,&t1v_peak));
      ver[19] ^= 1;
      REQUIRE(t1v.stack <= 1024);
      if (t1v_largest < t1v.runtime.size) t1v_largest = t1v.runtime.size;
      ++s10_total;
    }
  }
  /* Negative controls on T6 runtime: forbid SLOAD, SSTORE, CALL, STATICCALL, CODECOPY,
     INVALID, CALLER, ORIGIN, and any second SHA3 (0x20). */
  unsigned char t6_first = t6.runtime.code[0];
  const unsigned char t6_forbid[] = {0xfe, 0x0c, 0x54, 0x55, 0xf1, 0xf4, 0xfa, 0x39, 0x32, 0x33, 0x20};
  for (unsigned i = 0; i < sizeof t6_forbid; ++i) {
    t6.runtime.code[0] = t6_forbid[i];
    REQUIRE(!scan_code(t6.runtime.code,t6.runtime.size,SCAN_T6,&t6_peak));
  }
  t6.runtime.code[0] = t6_first;
  REQUIRE(scan_code(t6.runtime.code,t6.runtime.size,SCAN_T6,&t6_peak));

  /* Negative controls on verified T1 runtime: forbid unverified SSTORE, wrong STATICCALL,
     CALL/DELEGATECALL, CALLER/ORIGIN, altered verifier address, bypassed WATCH_STOP gate. */
  unsigned char t1v_first = t1v.runtime.code[0];
  const unsigned char t1v_forbid[] = {0xfe, 0x0c, 0x55, 0xf1, 0xf4, 0x39, 0x32, 0x33};
  for (unsigned i = 0; i < sizeof t1v_forbid; ++i) {
    t1v.runtime.code[0] = t1v_forbid[i];
    REQUIRE(!scan_verified_t1(t1v.runtime.code,t1v.runtime.size,ver,&t1v_peak));
  }
  t1v.runtime.code[0] = t1v_first;
  /* Find STATICCALL and mutate: opcode -> CALL, verifier byte, ISZERO gate, WATCH_STOP check. */
  size_t sc_pos = 0, sstore_pos = 0;
  for (size_t i = 0; i < t1v.runtime.size;) {
    unsigned char op = t1v.runtime.code[i];
    if (op == 0xfa) sc_pos = i;
    if (op == 0x55) sstore_pos = i;
    i += 1 + (op >= 0x60 && op <= 0x7f ? op - 0x5f : 0);
  }
  REQUIRE(sc_pos > 39 && sstore_pos > sc_pos);
  t1v.runtime.code[sc_pos] = 0xf1;
  REQUIRE(!scan_verified_t1(t1v.runtime.code,t1v.runtime.size,ver,&t1v_peak));
  t1v.runtime.code[sc_pos] = 0xfa;
  t1v.runtime.code[sc_pos - 2] ^= 1; /* pinned verifier mismatch */
  REQUIRE(!scan_verified_t1(t1v.runtime.code,t1v.runtime.size,ver,&t1v_peak));
  t1v.runtime.code[sc_pos - 2] ^= 1;
  t1v.runtime.code[sc_pos + 1] = 0x5b; /* break ISZERO after STATICCALL */
  REQUIRE(!scan_verified_t1(t1v.runtime.code,t1v.runtime.size,ver,&t1v_peak));
  t1v.runtime.code[sc_pos + 1] = 0x15;
  t1v.runtime.code[sc_pos + 31] ^= 1; /* corrupt WATCH_STOP offset before SSTORE */
  REQUIRE(!scan_verified_t1(t1v.runtime.code,t1v.runtime.size,ver,&t1v_peak));
  t1v.runtime.code[sc_pos + 31] ^= 1;
  /* Replace first CALLVALUE JUMPI target with a JUMPDEST inside SSTORE loop? Patch a
     PUSH2 jump right before SSTORE to test unverified entry into SSTORE block. */
  size_t w_loop_jd = 0;
  for (size_t i = sc_pos; i < sstore_pos;) {
    unsigned char op = t1v.runtime.code[i];
    if (op == 0x5b) { w_loop_jd = i; break; }
    i += 1 + (op >= 0x60 && op <= 0x7f ? op - 0x5f : 0);
  }
  REQUIRE(w_loop_jd > sc_pos);
  /* Redirect the very first JUMPI (CALLVALUE -> bad) to w_loop_jd (unverified jump to SSTORE!). */
  REQUIRE(t1v.runtime.code[1] == 0x61 && t1v.runtime.code[4] == 0x57);
  unsigned char saved_hi = t1v.runtime.code[2], saved_lo = t1v.runtime.code[3];
  t1v.runtime.code[2] = (unsigned char)(w_loop_jd >> 8);
  t1v.runtime.code[3] = (unsigned char)(w_loop_jd & 0xff);
  REQUIRE(!scan_verified_t1(t1v.runtime.code,t1v.runtime.size,ver,&t1v_peak));
  t1v.runtime.code[2] = saved_hi;
  t1v.runtime.code[3] = saved_lo;
  REQUIRE(scan_verified_t1(t1v.runtime.code,t1v.runtime.size,ver,&t1v_peak));
  printf("S10 EVM scan: %u T6 pairs (largest %zu bytes, stack %u) and %u verified T1 pairs "
         "(largest %zu bytes, stack %u). Zero unverified SSTORE or forbidden opcode.\n",
         s10_total, t6_largest, t6_peak, s10_total, t1v_largest, t1v_peak);
  return 0;
}
