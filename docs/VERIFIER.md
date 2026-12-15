# S10 EVM verifier and mandatory call checks

This guide specifies the S10 offline EVM verifier (`T6`) for `T4` proofs
and the write-capable verified `T1` ring contract. It follows Q1, Q3,
Q4, Q5, Q10 and [SPEC section 7](../SPEC.md#t4-t6-and-t7-the-state-transition).
All checks stay local and offline.

The [laws](../test/s10/verifier.lang) check ten paths covering Q10
mandatory writer proof gating, read-only proof handling, the verified
commit gate, route and version checks, canonical prime field decoding,
`archive` and `Full` stop verification, absence of caller authority,
static `SSTORE` dominance and EVM gas budget honesty (PDF pages 1 to 8).
The negative control [bad-write.lang](../test/s10/bad-write.lang) fails
at `lawBadWrite` with `PATH_END`.

## Standalone T6 EVM verifier

[src/t6.c](../src/t6.c), [src/t6_keccak.inc](../src/t6_keccak.inc) and
[src/t6_air.inc](../src/t6_air.inc) emit a standalone EVM verifier per
bounded ring profile (`K`, `V`, `A` in `{Nat, Word}`, capacity `1` to
`128`) in TinyCC C99.

The T6 call input concatenates five fields:

| Offset | Field |
| --- | --- |
| 0 | Two-byte big-endian `call_len` (52 to 1589) |
| 2 | `base_call` (`DK`, version 1, selector, 48-byte start root, args) |
| `2 + call_len` | Two-byte big-endian `stmt_len` (1 to 2048) |
| `4 + call_len` | 13-field framed public statement |
| `4 + call_len + stmt_len` | T4 proof bytes (at least 600 bytes) |

T6 checks `CALLVALUE == 0` (refusal `128`), parses and validates
`base_call` into the 128-row public ROM, computes the 32-byte `DKP`
program identity using a single EVM `SHA3` (`0x20`) matching S5, and
checks all 13 public statement fields in exact order (route `4`,
interpreter version `1`, constraint version `1`, 32-byte `chain_id`,
20-byte `contract_address`, 36-byte compile-time instance bytes, 12-byte
resource profile, `DKP`, exact argument bytes, 48-byte `start_root`,
canonical tagged reply and 48-byte `end_root`, requiring `end_root ==
start_root` on any stop).

All proof hashing uses pure Keccak-384 (`Keccak-f[1600]`, rate 104
bytes, delimited suffix `0x01`) implemented directly in EVM bytecode.
T6 never uses EVM `KECCAK256` for transcript or state commitments. All
field elements decode as canonical 32-byte big-endian integers strictly
below `p = 2^251 + 17 * 2^192 + 1`. Modular addition and multiplication
use native EVM `ADDMOD` (`0x08`) and `MULMOD` (`0x09`). T6 derives the
order-8 evaluation domain `3^((p-1)/8)` with 249 squarings, checks
`w^8 == 1` and `w^4 == p - 1`, samples `alpha`, `beta` (both nonzero),
`gamma` and query index `q`, checks all four opposite FRI fold pairs by
cross-multiplication, streams the full S9 AIR transition verifier
(including `initial_image`, `map_op`, `queue_op`, `execute_rows`,
512-leaf `root_of` stack reduction and 24-round AIR `sponge`), checks
blinding columns `U` and `D`, requires exact EOF with zero trailing
bytes, checks the three-sibling Keccak-384 Merkle path, and checks the
batch and quotient identities.

On acceptance T6 returns one byte `0x01`. On any refusal T6 reverts
with one byte `128` (`BAD_INPUT` on nonzero value) or `139`
(`BAD_PROOF` on every proof, field, statement, route, version, FRI,
opening or length failure). T6 executes zero `SLOAD`, zero `SSTORE`
and zero external calls.

## Write-capable verified T1 contract

[src/target.c](../src/target.c) keeps `lower_target(p, 0, out)`
unchanged as the S5 read-only ring emitter so S5, S6, S7, S8 and S9
artifacts stay byte-identical. `lower_t1_verified(p, verifier, out)`
emits a write-capable ring contract pinned at compile time to a nonzero
20-byte `T6` verifier address.

Verified T1 accepts two input shapes:

- Proof-free view calls: `base_call` only. Direct `get`, `peek`, `size`
  and programs proved read-only execute locally with zero `STATICCALL`
  and zero `SSTORE`.
- Verified calls: `base_call || reply_len(1) || proposed_reply ||
  proposed_end_root(48) || proof`. Required for every possible writer
  (direct `put`, `erase`, `enq`, `deq`, empty `deq`, erase of an absent
  key, equal writes, unused writer arms, no-ops, `Occupied` stops and
  `Full` stops). Also accepted and verified on read-only calls if a
  caller supplies a proof suffix.

Execution order enforces Q5 and Q10 before any storage write:

1. Reject nonzero `CALLVALUE` (`128`) before any `SLOAD`.
2. Run Pass 1 Q5 admission over `base_call` before framing any proof
   suffix. Aborting programs always revert `128` with zero `SLOAD`s,
   even if a proof suffix is attached.
3. Check the current stored 48-byte root against `base_call[4..51]`.
   Any mismatch reverts `131` (`STALE`) before `STATICCALL` or `SSTORE`.
4. Run Pass 2 local preflight in memory only. Compute `WATCH_STOP`,
   tagged reply, tentative end root and `EFFECT` flag (nonzero iff any
   storage slot changed).
5. If `WRITE_CAPABLE == 1` and no proof suffix is present, revert `130`
   (`NO_T6`) with zero `STATICCALL` and zero `SSTORE`.
6. If a proof suffix is present (required for writers, optional for
   views), check that `proposed_reply` matches the preflight reply and
   `proposed_end_root` matches the tentative end root (equal to start
   root on any stop or no-op). Assemble the exact 13-field public
   statement using EVM `CHAINID` (`0x46`) and `ADDRESS` (`0x30`), call
   the compile-time pinned `PUSH20 verifier` via `STATICCALL` (`0xfa`),
   and require `ret == 1`, `RETURNDATASIZE == 1` and returned byte
   `0x01`. Any mismatch or verifier failure reverts `139` (`BAD_PROOF`)
   with zero `SSTORE`.
7. Only after T6 acceptance, if `WATCH_STOP == 0` and `EFFECT != 0`,
   commit changed storage slots (`USED`, `HEAD`, `COUNT`, `ROOT`, keys,
   values, cells) via `SSTORE`. `Occupied` and `Full` stops, read-only
   calls and no-op writes execute zero `SSTORE`s and preserve the exact
   initial state. Neither T6 nor verified T1 reads `CALLER` or `ORIGIN`;
   a valid proof grants no caller authority.

## Extended EVM bytecode scanner

[src/scan.c](../src/scan.c) and [test/evmscantool.c](../test/evmscantool.c)
decode and verify four bytecode modes: `SCAN_T1` (S5 read-only T1),
`SCAN_INIT` (creation loaders), `SCAN_T6` (standalone T6 verifier) and
`SCAN_T1_VERIFIED` (`scan_verified_t1` with an explicit nonzero 20-byte
verifier address).

- Every jump in all four modes must use a static `PUSH2` target pointing
  to a valid `JUMPDEST`. Stack depth is tracked across all reachable
  paths and bounded below 1024.
- `SCAN_T6` forbids `SLOAD`, `SSTORE`, `CALL`, `STATICCALL`,
  `DELEGATECALL`, `CALLER`, `ORIGIN`, `CODECOPY`, `DIV`, `MOD`,
  `INVALID` and any undefined opcode. It permits at most one `SHA3`
  opcode (for `DKP`) and allows only refusal bytes `128` and `139`.
- `scan_verified_t1` forbids `CALL`, `DELEGATECALL`, `CALLER`, `ORIGIN`,
  `CODECOPY`, `DIV`, `MOD`, `INVALID` and any undefined opcode. It
  requires an exact pinned `PUSH20 verifier` `STATICCALL` followed by
  return-status, return-size and return-byte (`0x01`) checks and the
  `WATCH_STOP`/`EFFECT` gate. A monotone must-dominate CFG dataflow
  analysis (`gate` lattice `0 < 1 < 2`, meet `min`) proves that every
  `SSTORE` instruction is reachable only with `gate == 2` (verified T6
  acceptance plus non-stop commit check). Allowed refusal bytes are
  `128`, `129`, `130`, `131`, `132` and `139`.

## Measured sizes, stack depths and EVM gas

Bytecode measurements across all 24 bounded ring profiles (8 sort
triples times capacities 1, 2 and 128; EIP-170 runtime limit is 24,576
bytes):

| Target | Pairs | Largest runtime | Headroom | Max stack |
| --- | --- | --- | --- | --- |
| Read-only T1 (S5) | 24 | 4,062 B | 20,514 B | 3 |
| Standalone T6 verifier | 24 | 23,070 B | 1,506 B | 5 |
| Write-capable verified T1 | 24 | 5,581 B | 18,995 B | 6 |

Component microbenchmarks emitted directly from [src/t6.c](../src/t6.c)
and executed on the offline EVM in [test/s10tool.c](../test/s10tool.c)
(Yellow Paper / EIP-2929 / EIP-2028 gas schedule, outputs verified byte
for byte against C `keccak384()` and S9 prime field arithmetic):

| Component | Code size | Stack | Steps | Exec gas |
| --- | --- | --- | --- | --- |
| Pure Keccak-384, 0 B (1 block) | 1,689 B | 4 | 73,671 | 227,305 |
| Pure Keccak-384, 2 B `"DE"` (1 block) | 1,689 B | 4 | 73,835 | 228,123 |
| Pure Keccak-384, 103 B (1 block) | 1,689 B | 4 | 82,117 | 254,506 |
| Pure Keccak-384, 104 B (2 blocks) | 1,689 B | 4 | 153,483 | 473,551 |
| Pure Keccak-384, 183 B `DS` (2 blocks) | 1,689 B | 4 | 159,961 | 494,185 |
| Pure Keccak-384 marginal +1 block | 1,689 B | 4 | +71,366 | +219,045 |
| Field ops + order-8 `domain()` | 352 B | 2 | 10,594 | 36,670 |
| 4-pair FRI fold (field checks) | 230 B | 4 | 364 | 2,060 |

Single field primitives cost 8 gas (`ADDMOD`), 8 gas (`MULMOD`), 20 gas
(`sub_fp`), and 9 gas (canonical `< p` check).

The 32 S9 vectors come from `build/stark.cases`. The default run
executes 23 ring cases and rejects the linear case. It counts the
actual proof bytes in eight larger cases at 4 gas per zero byte and
16 per other byte. These charges range from 154,480,900 gas in
row 18 to 3,398,925,696 gas in row 29. They exclude the rest of
the call and all execution. The test estimates the leaf hash cost
separately. The `--row18` run executes one of those eight. The
last row of the table gives estimates for the other seven. Use
30 million gas as a local comparison budget. The tests do not
measure a live block limit.

| S9 vector class | Proof size | T6 steps | T6 total gas | T1+T6 total gas | Peak mem | `SSTORE` | Fits 30M gas? |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Rows 1 to 13, 21 to 24, 26 to 28 (20 bounded 696 B vectors) | 696 B | 2.25M to 2.95M | 7.32M to 9.50M | 7.98M to 10.16M | 190,880 B | 0 | Yes |
| Row 16 (`Full` stop, 109 opening fields) | 4,088 B | 4,881,843 | 15,277,021 | 15,936,667 | 190,880 B | 0 | Yes |
| Row 14 (multi-op `Ok`, 603 opening fields) | 19,896 B | 17,740,431 | 55,470,370 | 56,154,512 | 190,880 B | 0 | No (1.85x) |
| Row 15 (`Occupied` stop, 2,251 opening fields) | 72,632 B | 58,202,546 | 180,982,457 | 181,683,825 | 190,880 B | 0 | No (6.03x) |
| Row 17 (linear mode, `cap=0`) | 696 B | rejected | rejected (`139`) | n/a | n/a | 0 | Ring rejects linear |
| Row 18 (`head=1 -> 0`, 1 `DS` sponge, 303,449 fields; `--row18`) | 9,710,968 B | 7,578,932,998 | 23,562,710,558 | 23,746,760,144 | 260,096 B | 3 | No (785x) |
| Rows 19, 20, 25, 29 to 32 (nonempty Keccak-384 trees) | 19.4 MB to 213.7 MB | >15B | >41B to >453B | >41B to >453B | >260 KB | n/a | No (1,370x to 15,100x+) |

## One interpreter for new programs

Run `make -j1 check-profile` for rows 1 to 6 below. Run
`make -j1 check-profile-write` for the same six rows and two
changes to local storage. The second command uses an optimized
host EVM and takes longer. Both commands keep the original S9
vectors in a separate file.

Use one capacity-two ring with Nat keys, values and items. Use one
record, one set of bounds and one resource profile. The EVM test
emits and scans the verified T1 and its pinned T6 before it opens
the file of programs. Neither emitter receives a program. Check
the independent AIR constraints and compare the TinyCC and Wasm
proofs byte for byte. Require a distinct identity for each program.
The first two have equal start and end roots, results and proof
lengths. Swap just their proofs in both directions. Require refusal
in C, Wasm, T6 and the verified T1. No slot can change on refusal.

All programs can write. Without a proof each must return 130.
With a valid T4 proof each must call T6 once, even on a stop or
when the selected branch only reads. Rows 4 and 5 must discard
both the tentative map change and the queue change. Carry the
accepted slots from one call to the next. Check the start image
before each call and every slot after it.

| Row | Program and result | Proof bytes | T6 gas | T1 with T6 gas | Stores |
| --- | --- | ---: | ---: | ---: | ---: |
| 1 | Get and erase 17, return None | 696 | 8,065,979 | 8,732,609 | 0 |
| 2 | Get and erase 18, return None | 696 | 7,821,533 | 8,488,151 | 0 |
| 3 | Put, get and erase 17, return Some 63 | 36,216 | 93,809,722 | 94,499,067 | 0 |
| 4 | Put, enqueue and try a guarded put, Occupied | 19,416 | 52,378,822 | 53,047,784 | 0 |
| 5 | Put and try three enqueues, Full | 8,248 | 26,565,659 | 27,231,724 | 0 |
| 6 | Get 18, skip the put branch, return unit | 696 | 8,324,785 | 8,992,201 | 0 |
| 7 | Enqueue and dequeue 63, head moves to 1 | 9,618,744 | 23,340,288,196 | 23,520,961,261 | 3 |
| 8 | Enqueue and dequeue 64, head wraps to 0 | 9,711,032 | 23,564,422,030 | 23,748,479,684 | 3 |

T6 gas is the cost of a standalone call. The T1 column already
includes T6. Use that column to compare with 30 million gas.
Only rows 1, 2, 5 and 6 fit. Rows 7 and 8 each end with an empty
abstract queue. Each changes the head and both root words. Row 8
starts with the slots from row 7 and restores all the original slots.
The separate [T7 test](LIGERO.md#retained-receipts) uses rows 1
to 6. T7 cannot release a writer result.

Count the proof data separately. Check the SHA-256 of each proof
against `build/profile-write.vectors.jsonl` before counting zero
bytes. There are 74,199 in row 7 and 74,867 in row 8. At 4 gas
per zero and 16 per other byte, the proof data alone costs
153,009,516 and 154,478,108 gas. The rest of the standalone T6
input adds 4732 gas in each case. Both data charges already
exceed the comparison budget before execution.

## Honest EVM limits and security accounting

1. **Gas and calldata limits on large S9 proofs.** S9 uses a
   one-trace-point wide-row STARK where every private wire and every bit
   of every live Keccak-384 permutation in `root_of` becomes a 32-byte
   opening column. Even though the complete T6 EVM verifier fits inside
   the 24,576-byte EIP-170 code limit (largest 23,070 bytes, max stack
   5), the 9.7 MB Row 18 proof exceeds the local budget.
   The offline machine executes three verified `SSTORE` instructions
   for that row (`HEAD` and `ROOT`). No chain state changes.
   Row 14 (19.9 KB, 55.5M gas) and Row 15 (72.6 KB, 181.0M gas) already
   exceed 30M gas without any `root_of` tree. The program in profile
   row 7 uses a smaller proof than S9 row 18. Even if all 9,618,744
   bytes were zero, the proof alone would cost 38,474,976 gas.
   These examples give no minimum size for all programs. A change
   to EVM execution cost alone cannot bring these proofs within
   budget. A new format must reduce the data sent to the verifier.
2. **Honest security accounting.** Verifying the S9 one-query test
   protocol in EVM does not establish the 128-bit quantum security goal.
   A single random query over an order-8 domain has high soundness error
   and allows cheap Fiat-Shamir grinding. The [interactive error
   bound](STARK.md#limits-of-the-argument) includes a 7/8 term. It
   assumes independent challenges. It gives no quantum random
   oracle bound. The masking argument covers one opening. Two
   distinct points determine a degree-one column, so additional
   openings also need a new hiding argument. S9 has no approved
   production entropy source. The production prover refuses even
   a valid fixture seed. Deterministic tests give no secrecy.
   No live production write or deployment is authorized by S10.
3. **Host boundary and remaining scope.** `build/docket.wasm`,
   `build/docket-deploy.wasm` and `build/docket.mjs` are byte-identical
   to S9, keeping the version 1 five-import, eight-page WASI boundary
   intact. The separate [T7 route](LIGERO.md) has its own decoder.
   The [S13 offline check](ROLLOUT.md) cannot replace T6.
