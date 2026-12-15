# docket-lang status

## O5 and O6 offline checks

- **O5.** The [native adapter](CLIENT.md#recorded-t1-storage) reconstructs
  S6 snapshots from physical T1 words. The [browser check](CLIENT.md#local-browser-check)
  compares all 6730 client and 250 deployment cases in local Chrome.
  Production transport, endpoint identity, permission and funding
  eligibility remain open. Keep automatic funding off.
- **O6.** [Eight new programs](VERIFIER.md#one-interpreter-for-new-programs)
  use one verified T1 and one T6. Both local storage changes cost
  more than 23 billion gas each. Neither fits the 30 million gas
  comparison budget. [T7](LIGERO.md#retained-receipts) stays separate.
  The test proofs have no production entropy, zero knowledge guarantee
  or 128-bit quantum soundness argument.

See [the validation record](VALIDATION.md#o5-and-o6-offline-checks).
The [open items](../SPEC.md#9-open-items) still apply. No live
operation is enabled.

## S14 final review

Use [the offline gate and reference checks](VALIDATION.md#s14-final-review).
The Docket driver checks source and manages the local database.
The target tests use separate tools. The S5 ring, S6 clients and
S7 plans keep all writers closed. Only the separate S10 test ring
can apply an update in the local EVM. It requires T6 verification of
T4 for every possible writer. The S11 and S13 tools cannot replace it.

The [open items](../SPEC.md#9-open-items) still apply. The tests
give no live result, production security level or authority to act.
Keep the repository and discovery drafts private.

## Earlier slices

S13, 2026-12-14 UTC. The [registry draft](../server.json),
[OpenAPI file](../openapi.json) and [funding data](../funding.json)
are local. The [rollout guide](ROLLOUT.md) gives the offline T4
command and cost limits. A simulated receipt can give a refusal.
No agent payment, submission, deployment or campaign took place.
Live totals are unknown.

S12, 2026-12-14 UTC. [Four examples](../SKILL.md) pass nine laws.
The [local tools](MCP.md) share the CLI queries and checker.
See [the measurements](TOKENS.md).

S11, 2026-12-14 UTC. [T7](LIGERO.md) checks the same transition
with a separate offline Ligero-style protocol. Use `make check-ligero`.
Only T6 of T4 can release a writer result. The local replay log
lasts for one session. Neither route has production entropy or a
proved quantum security level. No live write is authorized.

S10, 2026-12-13 UTC. Offline [T6 EVM verifier](VERIFIER.md) verifies T4
proofs in TinyCC C99 and gates write-capable T1 storage writes under Q5
and Q10. Use `make check-evm-verifier`. All 24 bounded ring T6 runtimes
fit the 24,576-byte EIP-170 limit (largest 23,070 bytes, stack 5). Large
S9 wide-row proofs (19.9 KB to 213.7 MB) exceed the local 30 million
gas budget. S9's one-query test protocol does not establish 128-bit quantum
security or permit live production writes.

S9, 2026-12-13 UTC. Offline [T4](STARK.md) proves and verifies the
S8 state transition in TinyCC C99 and client Wasm. Use
`make check-stark`. All possible writers remain closed. One random
query has high error and no production entropy source exists.

S8, 2026-12-13 UTC. The [offline AIR](AIR.md) checks private traces
against the public call and both commitments. Use `make check-air`.

S7, 2026-12-13 UTC. [T2](DEPLOY.md) checks local Adiri and Sepolia
plans and replays. See [validation](VALIDATION.md).

S6, 2026-12-13 UTC. [WASI and JS](CLIENT.md) check one local snapshot.

S5, 2026-12-13 UTC. The Docket front end, codebase, transaction models,
storage, offline T1 and separate TinyCC EVM sample passed `make check`.
See [validation](VALIDATION.md) for
the test counts, the S1 Agda model and the separate S1 probes.
The [specification](../SPEC.md) and [ten rulings](PLAN.md#10-s1-rulings)
define the requirements.

## What works

- The signed-off S0 seed contains the design, eight-page PDF, compiler
  kit, sample domain and offline tests. The kit checks and evaluates
  sample definitions and emits and tests sample EVM bytecode.
- The S1 work directory contains the user decision record, dated public
  network evidence, a TinyCC SQLite test and a WASI import test.
  The two reference Agda modules checked together in safe cubical mode.
- At S1 only the sample ran. S2 adds `build/langc check --json FILE`
  and `build/langc eval FILE NAME` with optional scalar arguments.
  The checker tests path endpoints, systems, cell signatures, guarded
  observations, arithmetic evidence and bounded folds. It refuses
  possible aborts. See [the proofs and limits](KERNEL.md).
- The finite tree check includes both arms. A private reply fixture
  tests binding, stopped preflight and discard of tentative edits.
- The [S4 models](MEANING.md) compute all seven replies, the three
  archive results and both stop reasons from the state. Use
  `make check-model`. Only the PDF run can abort. Preflight returns
  a complete candidate or the start state. It does not write a store.
- Use `make check-storage` for the [S5 checks](STORAGE.md). The C model
  checks both layouts. Only the ring has EVM code. It can return a view.
  Every possible writer still needs T6 verification of T4. The runtime
  has no storage write. The test machine can inspect a private proposal.
- Use `make check-deploy` to check both networks, the cost of each
  payer's obligations and the synthetic receipt. The guest validates
  the whole T1 bundle. Only explicit replay can give a fixture record.
- Use `make check-air` for the [S8 AIR](AIR.md). The evaluator checks
  private traces, padding, stops and both Keccak-384 trees against
  the 13-field public statement independently of T4.
- Use `make check-stark` for [S9 offline T4](STARK.md). TinyCC C99
  and the client Wasm prove and verify the same 32 offline vectors
  byte for byte. Verification requires no snapshot. The guest keeps
  the version 1 command, five imports and eight fixed pages. No local
  proof releases a private writer proposal.
- Use `make check-evm-verifier` for [S10 offline T6](VERIFIER.md).
  TinyCC C99 emits standalone T6 verifiers (largest 23,070 bytes,
  stack 5) and write-capable verified T1 ring contracts (largest 5,581
  bytes, stack 6) pinned to a nonzero T6 address. The extended EVM
  scanner proves every `SSTORE` is dominated by pinned `STATICCALL`
  acceptance and non-stop commit checks. Pure Keccak-384, prime field
  `ADDMOD`/`MULMOD`, FRI fold and full T4 verification match S9 C
  verdicts on the offline EVM runtime while keeping S5 to S9 Wasm and
  JS outputs byte-identical.

## Local codebase

Use the [S3 commands](CODEBASE.md) to add checked Docket definitions,
change a name, query the eight views or export canonical text. The
driver checks a new result type and all affected laws in one edit.
The database contains no contract state.

## Known limits

The sample evaluator can still trap. The original former notes predate
the sample EVM lowering. The kit capability file is a template. Use
the gate for the sample and SPEC section 9 for the gaps.

S5 builds an [offline T1 ring](STORAGE.md) with a checked interpreter.
S9 adds an offline test STARK with FRI, one random query and
deterministic test seeds only. S10 adds the offline [T6 EVM verifier
and verified T1](VERIFIER.md) for T4. Two of the 23 ring cases in the
default EVM run exceed the local 30 million gas budget.
Eight larger cases exceed it for call data alone. The separate row 18
test shows a change to local storage at high cost. No test measures a
live block limit. One query gives high error and
permits cheap Fiat-Shamir grinding. There is no production entropy
source. The live client and live deployment adapter
remain planned. The quantum goal is 128 bits. It is unmet. No security
level or quantum zero-knowledge proof is established. The proof scope
is the state transition. Client command decoding, call encoding, chain
signatures and consensus are outside it.

The probes use one SQLite thread and a synthetic WASI extension.
No live endpoint or faucet has been tested. No automatic funding
route has documented permission for this machine. Check operator
permission. Ask before each faucet use and any proof of work.
Get separate approval for each live request, signature, submission,
deployment, payment, listing, publication or campaign. No such
approval follows from a test or from the design decisions.

## Boundaries and next work

`src/front/` checks and evaluates guest terms with `domain/kernel.lang`.
Use `make check-front` for this part. `make check-kit` uses the sample
driver and front end in `test/kit/` with `domain/domain.lang`.
Only the sample uses `src/lower.c` and `src/evm.c`. Both use `src/asm.c`.
Do not expose kit state, token transfers or raw target code as guest
operations. The S5 cost argument applies only to its offline profile.

Q5 requires preflight of the entire transaction before any write.
S10 enforces Q10 and Q5 on offline verified T1 contracts. No live
production write or deployment can proceed until an approved soundness
parameter set, a production entropy source and a succinct proof format
fitting EVM gas limits replace the S9 one-query wide-row test protocol.
