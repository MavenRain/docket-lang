# Validation

## O5 and O6 offline checks

Start with the private S14 commit `8f3001f` and the O5 and O6
changes. Use a fresh source copy for `make -j1 check`. The full
gate now includes the recorded reads in `check-client` and six
programs in `check-profile`. Run `make -j1 check-browser` and
`make -j1 check-profile-write` separately.

For each new file, run `build/langc check --json FILE`. The first
checks failed with `NAME_UNKNOWN` before the model definitions were
present. The last column gives the final number of paths. The
paths check the models. Compare the implementations separately.

| File | Initial failing laws | Paths |
| --- | --- | ---: |
| [Recorded reads](../test/s6/recorded.lang) | `lawReadSet`, then `lawCellWord` | 3 |
| [Program binding and gas](../test/s10/profile.lang) | `lawProgramBinding`, then `lawDataCost` | 3 |
| [Retained receipts](../test/s11/retained.lang) | `lawRetained` | 1 |

**O5.** The native [snapshot adapter](CLIENT.md#recorded-t1-storage)
matched 3171 ring images from the local EVM and two maximum images.
All 283 refusals preserved the output bytes and length. Node
23.10.0 and headless Google Chrome 159.0.8154.58 agreed with the
C vectors on 3171 ring cases, 3188 linear cases and 371 refusals.
The 6359 complete cases include 396 views and 5963 possible writers.
Each possible writer returned public code 130. The private results
include 1124 Occupied and 323 Full stops. Both hosts also matched
250 deployment vectors with 20 successful synthetic replays across
the two network IDs. No live endpoint was used.
The ES module, both Wasm commands and both vector files still
match the S14 hashes.

**O6.** The [program checks](VERIFIER.md#one-interpreter-for-new-programs)
used a single T1 and T6 pair per run. All eight programs passed in
the long run. All eight missing proofs and both swapped proofs
failed. Both storage changes made three stores each. The last
change restored all the original slots. Four cases met the local
gas budget. None of those four changed storage. The short file
matches the first 72592 bytes of the long file. Compare SHA-256
after generation.

| File | SHA-256 |
| --- | --- |
| `build/profile.cases` | `f87d366848233af50a6bab264e6ab8f64e08f0d28f590d25dbc4637900f6391e` |
| `build/profile-write.cases` | `da565357a6fd5432def49e43ca1a37349321607fe0761e9fa52bfc36ca6af0ed` |

The original 32 T4 cases still match the 621357686-byte S14 file.
The default EVM run reads every proof byte in the eight large cases.
The [gas report](VERIFIER.md#measured-sizes-stack-depths-and-evm-gas)
separates the data charge from the hash estimate. As a negative
control, supply only the first 40960 bytes of the seventh profile
record to the default reader in a separate test directory. The
reader stopped on the short input before it reported a data charge.

The [separate T7 check](LIGERO.md#retained-receipts) kept six
receipts and rejected six short inputs, both proof swaps and a
replay of the first proof. T1 and T6 refused T7 on all six programs.
AddressSanitizer and UndefinedBehaviorSanitizer passed for the
native S6 corpus and the short T4, T6 and T7 program checks.
The [security limits](STARK.md#limits-of-the-argument) still apply.

## S14 final review

Use a new directory. Start with the S1 seed below. Include all
modified and untracked source files. Check the complete file list
and hashes before the build. Exclude the old `build/` directory.
Run `make -j1 check` from the copy. Run one gate at a time. Allow
hours for the large proofs. The sibling work directory holds the
S14 manifests, logs, comparisons and review. It is outside the source.

| Targets in the full gate | Checks to compare |
| --- | --- |
| `check-front`, `check-db` | Check the path endpoints and refusals. Check the database after failed edits, a rename, export and reopen. |
| `check-model`, `check-storage` | Compare 6278 transactions with the reference. Check both storage projections, rollback, duplicates, wrap and a stored zero. Scan 24 read-only ring pairs. |
| `check-client`, `check-deploy` | Compare 6730 client cases and 250 plan or replay cases. Check local Adiri and Sepolia output bytes. |
| `check-air`, `check-stark` | Check 6359 witnesses and 371 refusals. Compare 32 T4 proofs in C and Wasm, including all eight large proofs. |
| `check-evm-verifier` | Verify 23 ring vectors with T6 and the verified T1. Reject one linear case. Report the cost of eight large cases. Block 15 missing proofs. |
| `check-ligero` | Compare 32 pairs. Check 269 refusals and 23 EVM cases. Retain the separate T7 log during the session. |
| `check-agent`, `check-discovery` | Compare 24 CLI and MCP replies. Check five discovery laws, nine tools, two versions and 59 offline responses. |
| `check-kit` | Run the sample regressions separately. Keep the expected sample traps. |

The PDF uses abort and a single final rollback. Q5 rejects executable
abort. A late `Occupied` or `Full` discards all tentative edits.
An empty dequeue succeeds. Q10 still requires T6 verification of T4
for every possible writer. Include direct calls, unused writer arms,
stops and unchanged states. Only a proven view can omit the proof.
Neither a private proposal, a T7 receipt nor a 200 response can
release a writer result.

Use [the EVM table](VERIFIER.md#measured-sizes-stack-depths-and-evm-gas)
to distinguish execution from a cost estimate. Of 23 ring cases in the
default run, 21 fit the local 30 million gas budget. Rows 14 and 15
execute above it. The separate `s10tool --row18` run exercises three
local writes. The [S13 command](ROLLOUT.md) accepts 24 T4 fixtures
within 131072 proof bytes, including the linear case. Its byte limit
is independent of the EVM budget. The [S11 checks](LIGERO.md) use
their own protocol. See [the remaining limits](STATUS.md#known-limits).

The dated sections below record earlier runs. Use their counts,
identities and vector bytes for comparison. Times, temporary paths
and memory use can change. Separate Agda, sanitizer and probe results
apply only to the runs that report them.

## S13 private discovery, 2026-12-14 UTC

Run `make check-discovery`. It shares the S9 corpus with the other
proof tests. The first check gave NAME_UNKNOWN at lawQuote before
the service definition. The [five paths](../test/s13/verify.lang)
now check eight definitions. Each path combines the status, quote,
receipt, proof run, verdict and write flag under one hypothesis.
The model takes a verdict as input. The [C tests](../test/s13tool.c)
run the [native verifier command](../src/verify.c) separately.

- Check nine tools in both protocol versions against the registry
  draft. Match OpenAPI limits and replies. Check the human link,
  disabled payment and unknown totals. No public schema check ran.
- Check 59 offline responses. Accept all 24 S9 vectors within
  131072 proof bytes. Omit the eight larger proofs from this command
  only. Keep the full S9 to S11 gates. Reject an altered command,
  statement, proof or route, a short read and surplus bytes.
- Decode the 402 header. Compare the whole body and the price, asset,
  network and terms with [the fixtures](ROLLOUT.md). Change ten
  receipt fields. Require a fresh quote and no verdict. A matching
  test receipt permits both 200 and 422. No response permits a write.

The tests use TinyCC C99 and Clang syntax checks. They establish
local behavior only. Keep the S9 security and S10 gas limits.
The four S12 source lessons remain in the gate. Lesson five in the
skill uses the separate S13 operation.

## S12 local tools, 2026-12-14 UTC

The initial checks gave NAME_UNKNOWN for archive, putPush, inspect
and view. The previous driver rejected fmt and mcp. Run
`make check-agent`. Check nine paths in four examples, a shadowed
binder, a rejected collision law, two format passes, all object
identities and a renamed export in a fresh database. The C test
compares 24 CLI and MCP replies. It checks faults, optional
selectors, a notification, duplicate keys and recovery after an
oversized frame. The syntax test requires the completed prefix
count and the position of the bad token. The tests also check UTF-8
paths and the first fault when a name occurs more than once.
See [the comparison](TOKENS.md)
for the separate Python and Rust checks. Keep the Q5 and Q10 gates.

## S11 offline Ligero, 2026-12-14 UTC

Use `make check-ligero`. See [the protocol](LIGERO.md) for limits.
The first checks failed with NAME_UNKNOWN at lawRoutes and then
lawOnce before their definitions. All 11 paths now pass.
lawBadRoute fails with PATH_END. The C test regenerates T4 bytes
and checks both proofs for the same statement except the route.
It compares complete client output and checks 32 S9 vectors, eight
sort triples, seven direct selectors, 11 programs, 15 closed writers,
archive, unused arms, two Occupied and two Full stops. It checks
269 refusals plus replay, masks and bounds. Actual T6 and verified
T1 reject cross-route input in 23 ring cases with no storage change.
Clang ASan and UBSan passed the 24 small cases.

TinyCC samples below give bytes and prover and verifier CPU seconds.
Workspace counts static proof state and explicit scratch allocations.
Exclude stack, code, fixture buffers and proof bytes. T4 streams
through a 20,168-byte workspace. T7 holds its proof in memory too.

| Row | T4 bytes / prove / verify | T7 bytes / prove / verify | T7 workspace |
| --- | --- | --- | --- |
| 1 | 696 / 0.004402 / 0.002113 | 3792 / 0.006393 / 0.002458 | 32136 |
| 32 | 116494456 / 228.848371 / 17.003074 | 119226832 / 442.611067 / 55.364729 | 294604120 |

One opening on row 1 used 3328 bytes and 0.006512 / 0.003099 s.
Two openings increase mask degree, response size and view bytes.
The sample times vary. Neither setting supports production use.

## S10 EVM verifier and mandatory call checks, 2026-12-13 UTC

Use `make check-evm-verifier` or the full gate. See
[VERIFIER.md](VERIFIER.md) for the T6 and verified-T1 ABI, scanner
proof, gas tables and limits. Before implementation,
[verifier.lang](../test/s10/verifier.lang) failed at `lawQ10` with
`NAME_UNKNOWN` for `t1Step`. All ten paths now pass (`parsed: 20,
typed: 20, laws_discharged: 10`). The negative control
[bad-write.lang](../test/s10/bad-write.lang) gives `PATH_END` at
`lawBadWrite` (`pair (pair 130 7) (pair 139 7)` vs `pair (pair 1 7)
(pair 0 8)`). `build/s2tool --s10` checks that exact law count and
diagnostic separately from S9.

- `build/evmscantool` checks 24 read-only T1 pairs (largest 4,062 bytes,
  stack 3), 24 standalone T6 pairs (largest 23,070 bytes against the
  24,576-byte EIP-170 limit, stack 5) and 24 write-capable verified T1
  pairs (largest 5,581 bytes, stack 6). Negative scanner controls reject
  `SLOAD`, `SSTORE`, `CALL`, `STATICCALL`, `DELEGATECALL`, `CALLER`,
  `ORIGIN`, `CODECOPY`, `INVALID` and any second `SHA3` in T6, plus
  unverified `SSTORE` jumps, mutated pinned verifier addresses, `CALL`
  substitutions, broken return gates and `CALLER`/`ORIGIN` in verified
  T1.
- Standalone EVM microbenchmarks emitted from `src/t6.c` verify pure
  Keccak-384 byte for byte against C `keccak384()` (1,689 bytes, stack
  4: 0 B 73,671 steps / 227,305 gas; 2 B `"DE"` 73,835 / 228,123; 103 B
  82,117 / 254,506; 104 B 153,483 / 473,551; 183 B `DS` 159,961 /
  494,185; +1 block 219,045 gas), prime field `ADDMOD`/`MULMOD`/`sub_fp`
  plus 249-step order-8 `domain()` and noncanonical `p` rejection (352
  bytes, stack 2: 10,594 steps / 36,670 gas), and 4-pair FRI fold
  cross-multiplication plus negative control (230 bytes, stack 4: 364
  steps / 2,060 gas).
- Direct Q10 and Q5 checks verify missing-proof refusal `130` and
  malformed/wrong-route (`T7`) refusal `139` with zero `SSTORE` across
  direct `put` (equal and fresh writes), `erase` (present and absent),
  `enq` (room and full), and `deq` (nonempty), proof-free read-only
  `get`/`peek`/`size` with zero `STATICCALL`/`SSTORE`, Q5 aborting
  programs reverting `128` before `SLOAD` with or without a proof
  suffix, stale-root refusal `131`, nonzero `CALLVALUE` refusal `128`
  on creation and runtime (even with a valid proof), and faulty T6
  return shapes (`0` bytes, `2` bytes, `0x00`) reverting `139` with
  zero `SSTORE`.
- Default TinyCC `build/s10tool` verifies 23/32 S9 `build/stark.cases`
  vectors (`696 B` to `72,632 B`) on both standalone T6 and end-to-end
  verified T1->T6 (matching S9 C verifier verdicts), rejects Row 17
  linear mode with `139`, rejects 89 T6 negatives (18 proof offsets,
  noncanonical `p`/`p+1`, all 13 statement fields, selector, start
  root, truncated/trailing, nonzero value, per-vector tail/root flips),
  159 T1 negatives (tampered proof, wrong EVM `CHAINID`, wrong EVM
  `ADDRESS`, mismatched reply/end root, stale root, faulty verifier,
  aborting programs), 15 Q10 missing-proof blocks and 4 cross-call
  replays, and reports measured gas limits for all 8 oversized rows
  (9.7 MB to 213.7 MB).
- Clang `-O2` `s10tool --row18` additionally verifies the 9,710,968-byte
  nonempty Row 18 vector (`head=1 -> 0`, 1 `DS` sponge, 303,449 opening
  fields) end to end: 7,578,932,998 T6 steps, 23,562,710,558 T6 total
  gas (23,408,204,114 exec, 154,485,444 calldata, 153,416 mem, peakMem
  260,096 B, stack 5), 23,746,760,144 T1+T6 total gas with 3 real
  verified `SSTORE`s (`HEAD` and `ROOT` slots), and 6 Row 18 negative
  controls reverting with zero `SSTORE` (24/32 verified, 165 T1
  negatives, 16 Q10 blocks).
- Clang `-O1 -g -fsanitize=address,undefined` passed both `evmscantool`
  and `s10tool` with zero diagnostics. `build/docket.wasm`,
  `build/docket-deploy.wasm`, `build/docket.mjs` and `build/bundles.c`
  are byte-identical to S9 (five imports, fixed eight pages).
- Honest limits: 696 B vectors (7.32M to 9.50M T6 gas, 7.98M to 10.16M
  T1+T6 gas) and 4,088 B Row 16 (15.28M / 15.94M gas) fit the local
  30 million gas budget. Row 14 (19.9 KB, 55.5M gas), Row 15 (72.6 KB,
  181.0M gas), Row 18 (9.7 MB, 23.56B gas) and Rows 19, 20, 25, 29 to
  32 (19.4 MB to 213.7 MB, 310M to 3.42B calldata gas alone and >40B to
  >450B leaf Keccak-384 gas) exceed that budget.
  Verifying S9's one-query test protocol does not establish 128-bit
  quantum security or permit live production writes.

## S9 offline T4 prover and verifier, 2026-12-13 UTC

Use `make check-stark` or the full gate. See [STARK.md](STARK.md)
for the equations, transcript and security limits. The first law
checks lacked `openLine`. Later extensions lacked `archiveAt` and
`checkedInput` before implementation. All ten paths in
[stark.lang](../test/s9/stark.lang) now pass. The negative control
[bad-release.lang](../test/s9/bad-release.lang) gives `PATH_END` at
`lawBadRelease`. `build/s2tool --s9` checks that exact law count
and diagnostic separately from S8.

- TinyCC and the client Wasm prove and verify the same 32 offline
  vectors byte for byte. Every vector also matches the version 1
  client output and an independent S8 witness. Verification in Wasm
  uses zero snapshot calls. All 15 possible writers return public
  refusal 130, including direct calls, unused arms, no-ops and
  stops. No local proof releases a private writer proposal.
- The 32 vectors cover all eight sort triples from
  `build/client.cases`, all seven requests, direct wrappers versus
  an equivalent program with distinct `DKP` identities, both
  continuation arms, empty and nonempty `archive`, present zero,
  absent values, wrap, no change, repeated access, unused writer
  arms and both stops (`Occupied` and `Full`) on empty and private
  nonempty states.
- Native checks reject 31 byte changes on row 1 (header, route,
  version, bounds, root, quotient, batch, fold constant, salt,
  siblings, opening word, all 13 statement fields, selector and
  start root) plus per-vector proof-tail and statement flips. Native
  checks reject five and Node checks reject ten cross-call proof
  replays between distinct valid calls and statements (changed key,
  chain ID, address, start root and wrapper versus program).
- Node and C checks also reject empty, truncated and trailing proofs
  and statements, noncanonical field elements at or above `p`, bad
  range bounds (142), missing or oversized seeds and production
  mode 2 (140), proof stream read and write errors (139, 141),
  noncanonical unused C input lanes, mutated snapshots and an abort
  inserted into an unused arm.
- Proof sizes range from 696 bytes (empty boundary images) to
  213,665,208 bytes (vector 29, nonempty `archive` with `ranks=2`,
  `cells=1` and two Keccak-384 trees). The complete `build/stark.cases`
  stream is 621,357,686 bytes and `build/stark.vectors.jsonl` records
  all 32 vector digests.
- Native TinyCC prove CPU time ranges from 0.004 to 421.709 s and
  verify CPU time from 0.001 to 32.594 s, with peak RSS 7,602,176
  bytes. Node Wasm prove wall time ranges from 1 to 146,806 ms and
  verify wall time from 0 to 9,279 ms (total Node duration 428.5 s),
  with peak RSS 79,920 KiB.
- `build/docket.wasm` is 174,179 bytes with 119 bodies, fixed eight
  pages (393,216 stack bytes inside 524,288 bytes) and the same five
  imports. `build/docket.mjs` is 133,281 bytes and passes `esmtool`,
  all 6,730 client vectors and all nine deploy tests.
- Clang with address and undefined behavior checks passed all 32
  vectors with zero errors, peak RSS 22,593,536 bytes and the exact
  same `stark.cases` SHA-256 as TinyCC.
- This is an offline test protocol with one random query, high
  error, cheap Fiat-Shamir grinding and deterministic test seeds
  only. S9 has no production entropy source or quantum proof.
  S10 and S11 add separate offline tests for T6 and T7.
  The 128-bit quantum goal is unmet.
  Neither these tests nor the prime nor the digest size establish a
  security level.

## S8 transition AIR, 2026-12-13 UTC

Use `make check-air` or the full gate. See [AIR.md](AIR.md) for
the relation and limits. The first check lacked readRank. All nine
paths now pass. The false rollback gives PATH_END at lawBadStop.
The runner checks the S8 count and definition separately from S7.

TinyCC checked 6359 witnesses and 371 refusals against the complete
client corpus. Compare every reply, raw image and abstract state.
Check all eight triples in each mode. All 5963 possible writers
gave public refusal 130, including 1124 Occupied and 323 Full.
The evaluator rejected 56 separate changes, including a read,
write, reply, branch, sibling, root, public field and padding.
Check the prime boundary and field identities separately. These
tests give no proof, verifier, security level or deployment evidence.

## S7 offline deployment plans, 2026-12-13 UTC

Run `make check-deploy`. See [the command and fixtures](DEPLOY.md).
The first check lacked reserveCost. The review checks first lacked
showQuote and wasiExit. All 15 paths now pass. The false retry gives
PATH_END at lawBadRetry. The [laws](../test/s7/deploy.lang) check
the model. The gate tests the implementation separately.

- Compare 250 TinyCC results with the complete Wasm output. Check
  both networks and all eight ring sort triples. Check the plan pin,
  fee limits, all three overflow cases, setup costs, balance after
  a claim, expired waits, changed nonce, receipt failures, code,
  empty image and verifier. Use BigInt for an independent cost check.
- Run both Wasmtime plans. Compare each byte with the C result and
  with the JS adapter on the JSON Lines file. Nine Node tests check
  the imports, record bytes, CREATE and unsigned type 2 RLP, bounds
  and failures. Exercise 67 replies, 12 waits and three polls. A
  missing reply cannot cause a second submission.
- Run `build/docket-deploy.wasm` with a [local JS host](../test/deploy.test.mjs)
  and a funded plan. Compare the full output with the C result.
  Then make `fd_write` return an error or report success with one
  byte missing. In each case require one write, no retry and WASI
  exit 1. Discard partial output. The JS adapter uses diagnostic
  138 for output failure. These host checks are outside the contract
  model (PDF page 7).
- The original quote exposed incomplete amounts. The first creation
  fixture sent value to a loader that rejects it. A substituted hash
  passed when both replies agreed. Check each refusal. Require a
  nonzero process exit and retain each full diagnostic. Wasmtime
  refused process status 128. The guest now returns status 1 with
  byte 128 for bad input.
- The 125387-byte guest has 30 bodies, eight fixed pages and five
  imports. The scan first refused division by ten in the ID encoder.
  Keep that check. The 133284-byte ES module passed nine negative
  controls. Clang address and undefined behavior checks passed for
  the native vectors and both table generators. The generated bytes
  matched TinyCC. No test supplied a key, live service or T6 proof.

## S6 offline clients, 2026-12-13 UTC

Run `make check-client`. See [CLIENT.md](CLIENT.md). The driver first
lacked inspectRun. Eight paths now pass. The false public result gives
PATH_END at lawBadPublic. TinyCC checks 6,730 complete vectors. These
include 3,171 T1 comparisons, 3,188 linear fixtures and 371 refusals.
Of the valid calls, 396 are views and 5,963 require verification.
The latter include 1,124 Occupied and 323 Full. Compare both clients
with the full expected bytes. Check the typed JS fields and view
separately for each vector. Retain the S4 and S5 gates.

Check both generated artifacts before use. Run the WASI command
under the local Node adapter. Test malformed records, the root,
limits, stale calls, option tags, both statuses from the extension,
unknown status, bad counts, changed failure buffers, short reads,
WASI errors and a partial write. Reject changed imports and a trap
instruction. The first comparison exposed a 179-byte response.
All hosts now apply the service bound before the snapshot decoder.
The address check first accepted 2^32 as zero. Test each argument
before conversion. The scan first allowed a two-byte store at the
last byte. Test the last valid offset and the next offset for each
access width. Check both sides of the 1536-byte tree limit and
all 29095 bytes of the largest result. Check a present zero at
linear cell 255, the empty head 256 and resource refusal 132.
These tests give no evidence of live access or browser execution.

## S5 storage and T1, 2026-12-13 UTC

Run `make check-storage`. The [storage notes](STORAGE.md) give
the argument and limits. The first full gate after the emitter
failed in the kit. The Docket header used a kit name. It now has
its own name, docket_evm.h. The kit header matches the seed. The
next `make check` passed (W/s5/.kanon-exec/run-R57tMz). W is
the sibling docket-lang-work directory.

- The real driver first lacked Run and lift. It now checks 12 paths
  in domain/storage.lang. The entry test first lacked admit. Its
  first five paths pass. The driver then lacked refusal and fitsT1
  in turn. It now checks seven entry paths. The false rollback gives
  PATH_END at lawBadRestore for head 8 instead of 7. The gate checks
  that diagnostic.
- The raw interpreter passed 6,278 S4 comparisons and 39,509 checks
  in the storage gate (run-ZzSU7A). The original S4 checks still
  total 95,416. Of the comparisons, 3,093 also use EVM ring code.
  Keep the local C=129 fixture. Require target refusal and repeat its
  accepted programs with C=128. Linear tests run in C only.
- The test machine first lacked a seven-bit shift. It then exposed
  reversed operands in the emitted root padding check. The fixed
  bytecode passed the comparisons. The scanner checked 24 creation
  and runtime pairs. Largest runtime 4062 bytes, peak stack 3.
  There is no SSTORE. A writer always lacks a verified result.
  The local harness reads private memory and derives the candidate
  root in C. These checks give no verifier or deployment evidence.
- The scan accepted a wrong reason on an otherwise valid exit
  (run-w24mHc). It now checks decoded instructions, the loader reason,
  all five runtime reasons and each jump to the common refusal.
  Change each reason and each selector in a valid pair to test
  rejection. Check both complete JSON bundles against the scanned
  pairs for 000 at capacity 2 and 101 at capacity 128.
- Check the last valid byte count, node count, binder depth, local
  index and map rank. Check one past each limit. Check a writer in
  an unused arm, a direct full enqueue, both map shifts, invalid
  guards and malformed storage. Build two occupied tree branches
  separately. Compare all 48 digest bytes. Change the digest, payload
  or capacity and require the C model to refuse the snapshot.
- The machine ran 3,567 times including loader and rejection tests.
  It compared 187 views and 2,980 writers, including 875 stops.
  Each of these writers gave refusal 130. The most instructions in
  one run were 75,587. The most slot reads were 1,034. See the
  [bounds](STORAGE.md#bounds-for-the-emitted-profile) for the argument.
- Clang address and undefined behavior checks passed the storage
  comparisons (run-z4ckGe), scan and bundles (run-gh6hgZ), and
  emitter (run-SPaWhh). The emitter refused capacity 129 and the
  decimal 01. See the S5 progress record for the final full gate.

## S4 offline gate

On 2026-12-13 UTC, `make check` passed. It keeps the S2, S3 and
sample gates below. Use `make check-model` for S4. See the
[proofs and local limits](MEANING.md). The S4 progress record gives
the run IDs under `docket-lang-work/s4/`.

- The driver checked 89 definitions and 31 paths in
  [meaning.lang](../domain/meaning.lang). It checked five definitions
  and two paths in [policy.lang](../test/s4/policy.lang). The two
  negative controls gave `PATH_END` at `lawUndo` and `lawExempt`.
  A usage or syntax error fails the gate.
- TinyCC ran 6,278 complete comparisons and 95,416 checks. The
  Clang syntax check passed. A separate Clang run with address and
  undefined behavior checks passed the same cases.
- Of the comparisons, 6,144 use all triples from eight requests
  (the seven operations and guarded put), six start states and two
  queue profiles. A small independent calculation gives the expected
  reply, first stop and state. Other cases include all eight type
  combinations, map order, equal keys, stored zero, repeated edits,
  removal probes, duplicate items and archive. Check a late collision
  and full enqueue after earlier edits. Keep the entire start state.
- A hidden abort, bad binder, bad span, missing capacity guard or
  invalid initial state cannot give a program result. The host limit
  stays separate from `Full`. The proof-free entry rejects all possible
  writers before it reads the state. There is no T6 verifier in S4.

## S3 offline gate

On 2026-12-13 UTC, `make check` passed on the S1 host. See the
[format, commands and limits](CODEBASE.md). The complete captures are
in `docket-lang-work/s3/`. The S3 progress record gives the run IDs.

- The driver test checks 155 assertions. It uses the Docket executable
  for each command. It checks a stale endpoint, a conversion in an
  ordinary term, rehash counts, a changed inferred type, stale verdicts,
  distinct bindings for equal objects, a rename and all eight queries.
  Export and reimport preserve the hashes and text. The corpus includes
  shadowing, interval application, ordered words and type conversions.
- The reader holds an old snapshot during a failed commit. A competing
  writer also blocks a second edit. A new process opens a single-file
  copy. A changed version, schema or tree must fail. A failed first
  edit must allow a later good edit.
- A separate C test injects full and I/O errors on journal writes and
  loses a reply after journal removal. It checks the committed counts
  on reopen. This is a file interface test. It does not simulate all
  power failures or establish portability to a different host.
- The S2 counts and the separate sample gate below still pass.

## S2 offline gate

On 2026-12-13 UTC, `make -C /Users/oobi/Documents/docket-lang check`
exited 0. The complete streams are under `docket-lang-work/s2/`.
The S2 progress record identifies the run directories. TinyCC built
the driver and tests. The C syntax checks used warnings as errors.

| Check | Result |
|---|---|
| Driver, `check --json` | 85 cases, including 69 expected refusals. The runner checks the exit code, diagnostic code and text within the message. |
| Evaluator | 33 cases. These include mixed scalar arguments, maximum words, option tags and hidden witnesses. |
| Cell and dual signatures | 41 cases. The host checks the signature after parsing. A parse error fails the case. |
| Prefix and reply fixture | 36 cases. These include an older reply below new binders, both unused arms, the depth limit, malformed spans and both valid and invalid stops. |

Use `make check-front` to repeat these checks. The first boundary
law and its false endpoint are in `test/s2/boundary.lang` and
`test/s2/bad-boundary.lang`. The latter gives `PATH_END` at i1.
The seed lacked the JSON flag and the path syntax. Those failures
gave no evidence about the endpoint judgment.

The original sample runs separately with `make check-kit`. Its
historical trap expectations remain in force only in that test.
The S2 tests use the same inputs for Nat addition and multiplication,
word addition, multiplication, the half-word case and division.
They check explicit option results for the valid and invalid branches.
Initialization, deposit, the overflowing view and the zero divisor
in a call have separate guest cases. A false equality between two
overflowing sums must fail. See `test/s2tool.c` for the input table.

The [kernel notes](KERNEL.md) distinguish the checked laws from the
mathematical arguments. The host limits can cause a refusal. These
checks establish no target cost, storage, network or proof result.

## S1 record

S1 was checked on 2026-12-12 in Los Angeles (2026-12-13 UTC).
The host was Darwin 25.4.0 arm64 with TinyCC 0.9.28rc mob@0fb54300,
Apple Clang 21.0.0 and GNU Make 3.81. The seed on main is
`fefc9a96045edf3515a5a65955cfdb3c3c73ff30`. Its tree is
`6afb9d7081596563a15f53a3286191cca63d48aa`. The S1 records below
are relative to the separate `docket-lang-work/s1/` directory.

### Sample kit

At S1 the command below ran only the sample. The complete S1 output
is in `seed-gate.log`.

```text
make -C /Users/oobi/Documents/docket-lang check
```

The gate exited 0. It covered the following sample cases.

| Check | Observed result |
|---|---|
| Syntax, examples and refusals | C syntax checks passed. 19 examples, 13 parse refusals and 57 check refusals passed. |
| Evaluation and runs | 55 evaluations, 5 runs and 10 run refusals passed. |
| Assembly, build and dispatch | 8 assembler checks, 3 builds, 11 lowering refusals, 28 build checks and 20 dispatch checks passed. |
| EVM and comparisons | 43 EVM steps, 13 mock rows and 15 differential rows passed. |
| Regressions | Review, domain, run fuel, build output, lowering, 24 emission cases and EVM hashing passed. |

The sample tests include expected trap behavior. They give no totality
or security result for Docket. No Docket target is in this gate.

### Reference and S1 checks

- `RULINGS.md` records the four S0 choices, ten S1 decisions and
  two follow-ups. See [PLAN section 10](PLAN.md#10-s1-rulings).
- `reference/README.md` maps the eight PDF pages to declarations.
  Agda 2.9.0 checked fresh copies of both modules with
  `--no-libraries --safe --cubical --warning=error Circular.agda`.
  Exit 0. See `reference/reference.log`. The model includes abort.
  The Q5 executable refinement still needs a proof.
- `runner/README.md` gives the errand-lang logging checks, exit codes,
  format and a failed negative control. The final runner passed
  `build/langc check --json` and `build/langc fmt --check`.
- `sqlite/README.md` and logs 01 to 10 give the C test and inputs.
  Trustee's SQLite 3.54.1 compiled with
  `-DSQLITE_THREADSAFE=0 -DSQLITE_OMIT_LOAD_EXTENSION -DSQLITE_DQS=0`
  and `-DSQLITE_DEFAULT_MEMSTATUS=0 -DSQLITE_DISABLE_INTRINSIC`.
  The test checked each code. The application and schema versions
  became 1 and 2. A foreign key violation gave 787. Rollback retained
  the committed edit. A competing writer gave 5 and could start after
  release. Both closed files had the same hash. A new process opened
  the copy alone and checked integrity. One thread ran both connections.
  This test does not cover crash recovery or the S3 schema.
- `wasm/README.md` and logs 01 to 18 give the modules, signatures
  and commands. WABT 1.0.39 showed no imports for a minimal kit build.
  Both Node v23.10.0 runners returned 5 for 2 plus 3. Leaf's separate
  signer mode takes `env.commit`. S1 never ran that mode.
  Wasmtime 48.0.1 ran the WASI Preview 1 test with a synthetic local
  extension. Missing memory blocked linking (exit 1). The valid fixture
  exited 0. It checked length, range, overlap and unavailable data.
  Two faulty extensions exited 22 and 13 as expected. The guest had
  no network or key imports.
- `chain/README.md` and `chain/search.jsonl` give the dated source
  checks and search log. [PLAN section 6](PLAN.md#6-deployment-and-funding-t2)
  lists the documented candidates. Official Adiri guides give different
  RPC names. The active Sepolia work parameters and permission for
  automated use remain unconfirmed. S1 contacted no chain or faucet.

## What remains

Use [SPEC section 9](../SPEC.md#9-open-items) as the list of gaps.
Retain the gate for the bounded profiles. The tests do not establish
totality on every host, a production gas bound, 128-bit quantum
soundness or zero knowledge. Keep live actions outside the gate. See
[status](STATUS.md#known-limits) for approval requirements.
