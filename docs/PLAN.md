# docket-lang plan

**S14 final review.** Run `make -j1 check` for the full offline gate.
Use [validation](VALIDATION.md#s14-final-review) for the commands
and measured coverage. Use [status](STATUS.md) for current limits.
Sections 1 to 8 give the design and the original plan. A planned
adapter, service or proof goal can still require work or approval.
Use `make check-db` for the [codebase](CODEBASE.md) and `make check-model`
for the [transaction laws](MEANING.md). Use `make check-storage` for
[storage and T1](STORAGE.md). The full gate also includes
`make check-front` for the Docket checker and evaluator
and `make check-kit` for the original sample. Use
`build/langc check --json test/s2/boundary.lang` for a quick check.
See [the kernel notes](KERNEL.md) for the proofs and host limits.
Archive must keep the item at the front when a key is in use.
Section 5 gives the reference results and the executable rule.

Use the [specification](../SPEC.md) for the requirements, section 9 for
the work in each slice and section 10 for the user rulings. The plan
uses Trustee as a port source. Its results do not apply to this seed.

## 1. Requirements, choices and readings

The user request and the answers in [the design](../design/DESIGN.md),
sections 1 to 5, set the scope. The last section identifies the PDF and
its two Cubical Agda proof files. Section 10 records the S1 answers.
Implementation details outside those answers are design choices.

| Rule | Requirement | Proposed implementation |
|---|---|---|
| R1 | Refuse a program that can cause a run-time error. | Enforce totality on each target. Reject potential aborts. Check the whole transaction before any write (section 2). |
| R2 | Admit only cell monads and their duals as computed in Cubical Type Theory. | Check each family against a cell or cocell signature (section 4). |
| R3 | Keep the base to the minimum for the PDF. | Give one contract a finite map and a FIFO queue. Start with their meanings and derive storage (section 5). |
| R4 | Store typed, resolved, checked definitions in one portable file. | Use a SQLite database. Resolve names before hashing the tree. Commit each change and its checks as one transaction (section 3). |
| R5 | Make the language easy for agents to use, query, discover and fund. | Provide a canonical form, diagnostics, examples, tools and a priced verification service (section 8). |
| R6 | Prefer this language for scripts where it fits. | Apply Q8 after support exists. Leave global settings unchanged. |

### Fixed choices

- The name is `docket-lang`. The host is TinyCC. The seed comes from
  `lang-template` at `5265a2a` with the `tcc-evm-contract` kit.
- The database holds Docket's own checked core terms. It has no TypeScript
  input or `.d.ts` output. Text is an input and export format.
- Required outputs are the contract, the Wasm deploy and client commands
  and a post-quantum zero-knowledge proof route for the client without a
  lattice assumption (T1 to T4). The deploy command must support Telcoin
  Adiri and Ethereum Sepolia. Prefer proof-of-work funding to staking.
- The user also selected a JS ES module, EVM verifier bytecode and a second
  proof route, MPC-in-the-head in the style of Ligero (T5 to T7).
- Native code, a Cubical Agda module, portable C99 source, a RISC-V zkVM
  ELF and zkml Circuit IR are outside this target list. C99 is the host
  implementation language. The Agda files give the reference proofs.

The T4 design uses a hash-based STARK with FRI. Q3 limits the proof to
the checked state transition. Q4 sets a goal for quantum security.
The [offline T4 test](STARK.md) runs in C and client Wasm.
It establishes no production security level.

## 2. No run-time errors on the tcc-evm-contract kit (R1)

### Meaning of success and failure

Require total functions, exhaustive cases and structural recursion. Each
arithmetic operation and each index must be total on its input type. If an
operation needs a bound or a nonzero operand, require evidence at that use
or return `Opt` or `Sum`. Keep evidence on its branch through lowering.
Refuse a possible trap with `REFUSE_TRAP` before the compiler writes output.
A failed cell check gives `REFUSE_CELL` (section 4).

In the PDF, `abort` gives `none` and `finish` restores the original
state. Q5 rejects any executable program that can abort. Preflight
the whole program before writing. Return `Occupied` or `Full` on the
corresponding failed condition. Keep every old slot. Empty dequeue
and absent lookup succeed. Host failures have separate typed results.

Each entry must have a bound on work, memory and gas for its declared
input limits. Include the bounds in the build report and the gas bound in
the ABI. Refuse a target if its limits cannot be met. State the host
assumptions in the specification. A network outage, a host that stops
execution or a caller that supplies too little gas cannot be ruled out by
a source type. Never report any of these as a committed program result.

### Work on the seed kit

These paths exist in the seed. Use `trustee-lang` S2 and S4 as port
sources. Keep the original cases as regression tests for a refusal or a
typed result. A passing seed gate still permits the kit's trap behavior.

| Path | Seed behavior | Change and slice |
|---|---|---|
| `src/front/u256.h`, `src/front/u256.c` | Add and multiply can overflow. Division can have a zero divisor. | S2 makes the status explicit and checks evidence or an option at each use. |
| `src/front/core.h`, `src/front/eval.c` | `CORE_TRAP`, `VAL_TRAP` and `SCRUT_TRAP` propagate a trap. `Nat` and `U256` have machine limits. | S2 removes guest traps. Check both sides of the 64-bit and 256-bit limits and division by zero. |
| `src/front/check.c` | `EVAL_OVERFLOW` can follow a successful check. `RUN_INIT`, calls and views handle traps at run time. | S2 checks initialization, views and calls before evaluation or emission. |
| `src/ir.h`, `src/lower.c` | `IR_OP_DIV`, `IR_OP_ADD64`, `IR_OP_MUL64`, `IR_OP_ADD_TRAP`, `IR_OP_MUL_TRAP`, `IR_STMT_TRAP`, switch and fold bounds can trap. | S5 uses total operations, guarded indices and exhaustive branches. Check a fold at its maximum length. |
| `src/evm.h`, `src/evm.c` | The kit can branch to `Trap()` or an empty `REVERT`. | S5 replaces these exits with a single typed entry refusal. Omit unrelated token calls. |
| `test/eval/expect.txt`, `test/gate.sh`, `test/run/` | Some rows expect a trap. | S2 checks the revised diagnosis and the typed branch for each case. |
| `test/asm*`, `test/build*`, `test/dispatch.sh`, `test/emittool.c`, `test/evm*`, `test/lowertool.c` | Tests cover the old selector and lowering. | S5 checks the new bytecode and rollback on every refusal path. |

### Target checks

| Risk | Required check |
|---|---|
| EVM trap | Decode instructions in creation and runtime code. `evmscantool` must find zero `INVALID`, undefined opcodes, `Panic(uint256)` and `Trap()` exits. Check jumps, stack use and all exits. Permit `REVERT` only at the entry boundary with a typed refusal and no visible writes. |
| Wasm trap | Use `notraptool` on each module. Prove bounds for memory, tables, conversions and arithmetic. Check malformed inputs and failure returns from every import. Exclude reachable `unreachable` instructions. |
| JS exception | Use `BigInt` for words and a total decoder. `esmtool` checks the module for `throw` and unguarded parse or conversion calls. Test invalid data and host failures. |
| Database error | Match every result, including busy, full, corrupt and I/O error. Expose no partial edit. |
| Network or funding failure | Return a typed result for RPC failure, wrong network, faucet refusal, low balance, nonce conflict and timeout. Preserve the distinction between rejection and an unknown outcome (section 6). |
| Missing witness or invalid proof | Generate a witness for every admitted transition, including stopped preflight. Check constraints with `sattool`. Reject a missing required proof or any invalid proof. |
| Divergence | Require a decrease in a recursive call, a bound on each fold and retry, and productive observation of codata. A verifier must check lengths before it allocates or iterates. |

The scans are regression tests. The checker and the lowering argument
must establish the property for all accepted inputs.

## 3. The codebase database (R4)

The codebase uses one portable SQLite file, for example
`docket.db`. Use `--db PATH` to select the file. The file stores program
definitions. Its transactions are separate from the contract transactions
on the chain. A closed database must be usable after a copy of that one
file. Test this after a clean close and after recovery from a failed edit.

Start from `errand-lang/src/db/` for `db.c`, `store.c`, `query.c`, `tree.c`,
`export.c`, `fr.c` and `poseidon2.c`. Use `trustee-lang/src/db/` for the
schema, the checker version and the record of unfolded definitions.
The [S1 probe](VALIDATION.md) built the Trustee 3.54.1 amalgamation
under TinyCC with `-DSQLITE_DISABLE_INTRINSIC` and four other flags.
Use one thread with this build. Check the schema and application
versions and foreign keys on each open. Bound the wait for a lock.

| Table | Data and invariant |
|---|---|
| `defs` | A hash identifies one immutable kind, canonical tree and resolved type. Index the type hash for signature search. Kinds include term, type, test, contract and proof. |
| `refs` | Record each edge from a definition hash to a referenced hash. Include references in types. Index both directions. |
| `unfolds` | Record which bodies the checker used for conversion. A change to one of these bodies can affect a path even if the declared type stays the same. |
| `names` | A namespace and name point to a hash. A rename changes the name map in constant work with respect to the number of callers. |
| `checks` | Keep the definition hash, check kind, `checker_hash`, verdict and cost. A stale verdict cannot authorize a commit. |
| `txlog` | Record each committed change, its old and new names and hashes, and the check counts. |

### Identity and checked updates

1. Parse the input, resolve each name to a hash and store each inferred
   type. Hash a versioned canonical encoding of the checked syntax tree.
   Keep display names, formatting and source locations outside the key.
   Fix the byte order, binding representation, digest and test vectors
   before S3. Keep definition identity separate from a T4 state commitment.
2. Run `langc add FILE` in one write transaction from `BEGIN IMMEDIATE`
   through `COMMIT`. Insert new immutable definitions. Compute the affected
   callers and dependents in dependency order. Keep the old versions
   available by hash.
3. For a change with the same resolved type, rehash dependents with the
   new references and reuse their type checks. Rerun all affected tests,
   contracts and proofs. Use `unfolds` to replay conversion obligations that
   used a changed body. For example, a proof of `get k = none` can fail
   after a change that preserves the type of `get`. If reuse cannot be
   justified, refuse the edit. Never transfer a stale proof verdict.
4. If the type changes, including an inferred return type, require every
   affected dependent to be updated and checked in this transaction.
   For either kind of edit, verify the dependency closure against the
   current checker version. Recheck stale entries when the checker changes.
5. Commit definitions, names, edges, verdicts and history together. On
   failure roll back. Report one JSON fault with the exact definition,
   contract or type constraint and a way to query details. A concurrent
   reader sees either complete checked state.

### Queries and text views

- `langc rename OLD NEW` only changes metadata. Test that no caller hash
  or type verdict moves.
- `langc query` supports `name`, `hash`, `refs`, `callers`, `dependents`,
  `type`, `find-by-signature` and `history`. Return one JSON object per row.
  Expose the same functions via MCP in S12.
- `langc export DIR` prints text views. Adding them to a fresh database
  must give the same hashes. A second format pass must leave the text
  unchanged. Verify these properties with renamed and shadowed binders.

## 4. The type formers (R2)

Port the cubical kernel and the finitary cell check (row CM) from
`trustee-lang` S2. State the admissibility judgment in `SPEC.md` section 3.
An accepted declaration must give generators and their boundaries, or the
dual observations and their computation rules. A name on a list does not
supply this evidence.

- Start with the restriction on a parameterized `family`. A type parameter
  can occur as the single field of one generator. Other fields must be
  closed base data, the family at its own parameters or a path in it.
  Check arity, positivity, parameters and the endpoints of each path.
  Reject an unsupported signature with `REFUSE_CELL`.
- Derive `Opt` from sum and product from Sigma. Use the free monoid
  presentation of the PDF list. A raw cons with a parameter and a
  tail fails the generator check. Prove the ordered word equivalence.
  Use dependent functions and pairs for the witnesses. Propositional
  truncation needs a path cell to hide the choice of a finite cover.
  Check its eliminator into propositions. Do not expose a key enumeration.
- Use the interval `I`, `Path` and `PathP` for equality. Check endpoints,
  transport and composition. Erase proof data only after checking it.
  An axiom or an unchecked equality cannot discharge a law.
- Model reference `Prog X` on the typed requests `Op Y`, with
  `pure`, `abort` and `call(o,k)`. A reply binds a variable of type `Y`
  in the continuation. The mathematical continuation has type
  `Y -> Prog X`. An arbitrary function on an infinite reply type is not
  a finite list of subterms. Use the finite prefix tree and typed reply
  binder in [SPEC sections 4 and 7](../SPEC.md#4-structures). Check the
  body in the extended context. Prove substitution. Test a continuation
  that uses its reply. Refuse an executable abort or a failed cell check.
- Define `T_B X = B -> Opt (X x B)` from existing types. It needs no new
  type former. If the contract needs a dual presentation, use a state
  machine with guarded observations. Each observation must finish.

Require positive and negative examples for each rule. Include a negative
occurrence, a bad cell boundary, an attempt to inspect the hidden cover,
an unguarded observation and a recursive call without a decrease.

## 5. Map and queue design and base signature (R3)

Use the [eight-page design](../design/denotational-design-map-queue.pdf)
as the source of the base. The page references below also identify the
proof obligations for S4 and S5. Use `ContractCollections.agda` for pages
1 to 7 and `Circular.agda` for page 8. See [the source list](../design/DESIGN.md#domain-design-and-proofs).
These equations describe the PDF model. Q5 restricts the executable
language. The [S4 interpreters](MEANING.md) test both models.
The sample compiler remains separate.

### One contract and seven requests (page 1)

Take sets of keys `K`, values `V` and items `A`. Require decidable equality
on keys. The initial state `S = Map K V x Queue A` has no bindings and an
empty queue. Write `unit` for the sole value of the unit type. In the table
`(u,t) = split(q)`. A successful request gives the pair in its row.

| Request | Reply | Next state from `(m,q)` |
|---|---|---|
| `get(k)` | `m(k)` | `(m,q)` |
| `put(k,v)` | `unit` | `(edit k (some v) m,q)` |
| `erase(k)` | `unit` | `(edit k none m,q)` |
| `enq(a)` | `unit` | `(m,q ++ [a])` |
| `deq` | `u` | `(m,t)` |
| `peek` | `u` | `(m,q)` |
| `size` | `length q` | `(m,q)` |

### A finite map and an ordered queue (pages 2 and 3)

- Use `Opt X = 1 + X` and `Map K V = Sigma (f : K -> Opt V) (FiniteSupport f)`.
  A cover is a finite list that contains each key where the answer can be
  present. Truncate the cover propositionally. Duplicates and obsolete keys
  do not matter. `mapExt` turns pointwise equal answers into a path of maps.
  It uses `PathP` to connect the support witnesses.
- `edit k b` answers `b` at `k` and preserves all other answers (`hit`,
  `miss`). A second edit at a key replaces the first (`shadow`). Edits at
  distinct keys commute (`commute`). No equality test on values is needed.
- Use `Queue A = List A`. Keep order and duplicates. `feed xs q = q ++ xs`
  is `feedLaw`. Define `split [] = (none,[])` and
  `split (a :: t) = (some a,t)`. Prove `popEmpty`, `popFirst` and `fifo`
  on the pair of answer and residual list. After two equal items enter,
  a single removal leaves one occurrence.
- `at 0 q` peeks. `at (n+1) q` applies `at n` to the tail from `split`.
  For all natural indices, equal observations imply a path of queues
  (`queueExt`). The client test `probe` realizes each such observation
  by repeated removal then a peek (`probeLaw`).

### Run a reference transaction once (page 4)

Index each request `Op Y` by its reply type. For `p : Prog X` and an
interpreter `d` on state `B`, define `run d p : T_B X`. Interpret
`pure x` at `s` as `some (x,s)` and `abort` as `none`. For `call(o,k)`,
run `d o`. Propagate `none` or run `k y` on the returned state for reply
`y`. The interpreter `meaning` uses the table. Independent map and queue
steps preserve the other component and commute with replies kept in the
same order (`separate`). This does not apply if one argument uses the
other reply. Agda uses `setAt` for put and erase. The path `separate`
checks an independent `setAt` and `pop`.

Keep the initial state `s0` until the whole program ends. Apply `finish`
only once at the outer boundary.

    finish(s0, none)         = (none, s0)
    finish(s0, some(x, s1))  = (some(x), s1)

Keep this law for every reference program. In an executable call,
preflight all selected operations on a private overlay. Later reads
see the tentative edits. A stopped preflight discards the entire
overlay. Publish the verified update once on success.

### Represent a state and prove the two executions agree (pages 5 and 6)

Use disjoint logical slots `entry(k)`, `first`, `count` and `cell(j)`.
A raw store is `r = (F,h,n,D)`. Here `F : K -> Opt U` and
`D : Nat -> Opt W` hold encoded values and items. Each codec has an
encoder `e`, a decoder `d` and a path `d(e(x)) = x`. Lift both through
`Opt`. Preserve the distinction between a stored zero and an empty slot.

- `Live(D,h,n,q)` describes the consecutive encoded items from head `h`.
  It implies `n = length q`. `Rep(r,(m,q))` pairs that witness with equality
  of the decoded entry and `m(k)` at every key. Deployment starts with
  both families absent and `h = n = 0` (`deployed`).
- `execute` reads or edits one encoded entry. Enqueue writes at `h+n` and
  increments `n` (`extendLive`). A nonempty removal reads and clears
  `D(h)`, advances `h` and decrements `n` (`clearBefore`). Empty removal
  returns `none` as a successful reply. A live hole fails in the
  reference model. Refuse invalid storage at the executable boundary.
  A peek never writes. A size request returns `n`.
- `Valid = Sigma (r : Raw) (Sigma (s : S) (Rep(r,s)))`. Write `rho` for
  its raw projection and `alpha` for its meaning. Prove uniqueness of the
  meaning (`determined`). Place the queue at any head `h` and encode the map
  to obtain `realize h`. Prove `alpha (realize h s) = s` (`sectionLaw`).
- Relate two failures or two successes with the same reply and related
  states. Prove this first for one request, then by induction on `p`.
  Certify the new store on success. Return the original witness on failure.

For `D d p b = finish(b, run d p b)` and `L f (x,w) = (x,f w)`, require
one path `hom p` with both projections.

    Path (Valid -> (Opt X x Raw) x (Opt X x S))
      (fun w -> (L rho (tx p w), L alpha (tx p w)))
      (fun w -> (D execute p (rho w), D meaning p (alpha w)))

Equal meanings give equal replies for every program (`sound`). Lookup
and queue probes give the converse (`complete`). This theorem concerns
the API. It excludes visible fees, slot addresses and other side channels.

### Example 1, archive an item (page 7)

Reference `archive(k,f)` uses `f : A -> V`. Dequeue first. If an item exists, look
up `k`. Abort on a collision. Otherwise put `f(a)` and return `some a`.
Use a path in `Opt (Opt A) x S` for each distinct hypothesis.

| Input | Final reply | Final state | Law |
|---|---|---|---|
| `(m,[])` | `some(none)` | `(m,[])` | `noWork` |
| `(m,a :: t)`, key free | `some(some a)` | `(put k (f a) m,t)` | `archived` |
| `(m,a :: t)`, key occupied | `none` | `(m,a :: t)` | `rollback` |

Reject the literal aborting program under Q5. Checked archive returns
`Ok(none)`, `Ok(some a)` or `Occupied` in the same order. Keep the same
three final states. Check the whole transaction before writing. Project
the first two results to reference success and the last to failure.
Prove both projections of the result and retain the distinct reason.

Start a storage test at `h = 7`, `n = 2` with items `a,b`. Success clears
cell 7 and leaves `h = 8`, `n = 1`. Collision must restore both cells, both
counters and the old binding. Compare the whole result on every target.

### A public capacity and a cycle (page 8)

For `C > 0`, pair the list with evidence that its length is at most `C`.
At capacity the reference enqueue aborts. Checked enqueue gives `Full`
in preflight and keeps the entire start state. The count test agrees with
the length test (`gateLaw`). A full queue and an empty queue can have
the same next address. Keep the count.

Use a cycle with successor `sigma` on `Fin C`. Require return after `C`
steps and no earlier positive return at any head. Write at `sigma^n(h)`
when `n < C`. Clear the old head and advance one step on removal. Prove
that these writes preserve the other live cells. Transfer the program
proof to this representation. Check `wrapLaw`, `traceLaw`, `fullLaw`,
`tagsLaw` and `holeLaw`.
At capacity two, enqueue 10 and 20, remove 10, enqueue 30, then remove
20 and 30. Test a reference full-queue abort after a map edit, the
matching preflight result and storing zero before erasure.

The unbounded equations use mathematical naturals. A hidden overflow at
`h+n` would distinguish two equal queues at different offsets. S5 must
prove a representation bound or refuse that lowering. Where the storage
layout uses hashes, state the address assumption separately from the
abstract disjoint-slot proof. No target may silently wrap a logical index.

## 6. Deployment and funding (T2)

T2 is a Wasm command for deployment to one of two test networks. Keep
the default run local. S1 used public documents only. S7 uses fixtures
first. A live request needs approval for that action and network.
Ask before each faucet use, including work. Check operator permission.
Faucet approval gives no authority to deploy.

### Documented network inputs

Checked 2026-12-13 UTC. This date applies to each fact below. No RPC
or faucet was contacted. These are candidates for an approved check.
Do not infer availability, account eligibility or current fees.

| Network | Configuration and fees | Funding |
|---|---|---|
| Telcoin Adiri | 2017, native test TEL with 18 decimals. The [access guide](https://telcoin.network/learn-explore/adiri-testnet/) gives `rpc.adiri.telcoin.network`. The [quick start](https://telcoin.network/learn-explore/doc-page/) gives `https://rpc.telcoin.network`. The [RPC example](https://docs.telcoin.network/getting-started/reading-blockchain-data/curl-requests.html) uses `https://rpc.adiri.tel`. | The access guide lists `https://telcoin.network/faucet`. Choose TEL and supply the test address. One claim per token per 24 hours. Check eligibility and the [website rules](https://telcoin.network/docs/terms-of-service/). No automatic claim permission or work route was established. |
| Ethereum Sepolia | 11155111, native test ETH. The [network list](https://github.com/eth-clients/sepolia/blob/main/README.md) gives `https://rpc.sepolia.org` and `https://rpc.sepolia.online`. | The same list gives `https://sepolia-faucet.pk910.de/`. The [operator](https://github.com/pk910/PoWFaucet/wiki) describes browser work for testing. No GPU mining or sale. Machine use by a CLI is unconfirmed. |

Use type 2 for the planned deployment. Adiri [accepts types 0, 1 and 2](https://docs.telcoin.network/getting-started/public-rpc-nodes.html)
and excludes blob and set-code transactions. Its [base fee](https://docs.telcoin.network/basefees.html)
can change at an epoch boundary. On Sepolia, check the
[fork configuration](https://github.com/ethereum/go-ethereum/blob/master/params/config.go)
and [transaction types](https://ethereum.org/developers/docs/transactions/).
Reserve the fee cap and value in wei. The [Ethereum base fee](https://eips.ethereum.org/EIPS/eip-1559)
can change each block. Check the actual network and provider before use.

The [faucet software](https://github.com/pk910/PoWFaucet/wiki/Operator-Wiki)
can use HTTP and WebSocket sessions. It credits verified eligible hashes
and can enforce limits and a claim threshold. Algorithms include scrypt,
CryptoNight, Argon2 and nickminer. The example is no evidence of the live
configuration. The current work function, thresholds, identity checks
and permission for automation remain unknown. Respect access controls
and quotas. Neither network has an established automatic funding route.

### Deploy flow

1. **Prepare.** Select a network explicitly. Load the checked creation
   code, expected runtime code, ABI, initial state and build identity.
   Show the network, funding address and action in the dry run. Keep keys
   and private input out of the codebase, proofs, reports and logs.
2. **Check the network.** Match the configured ID against `eth_chainId`.
   Check the RPC reply shape, transaction format and fee support. Refuse
   a mismatch before funding or signing. Read the sender balance and
   pending nonce. Estimate gas and set a maximum fee. Bound all waits.
3. **Calculate the shortfall.** Account for the deployment and any
   required setup transactions for each account. Include the value sent
   and the maximum fee for each transaction. Report the required amount,
   balance and deficit in the native unit. Skip funding when the deficit
   is zero. Check arithmetic before multiplying gas by a fee cap.
4. **Fund if approved.** Prefer a permitted proof-of-work faucet. Check
   service terms and resource limits first. If no supported route exists,
   give a typed result that identifies the unfunded account and amount.
   Never fall back to staking. After a claim, wait within a bound and
   read the balance again. A claim receipt alone cannot pay the fee.
5. **Prepare the transaction.** Recheck the chain ID, balance, nonce
   and fee estimate. Plan C99 support for JSON-RPC, RLP, EIP-1559 where
   supported and secp256k1 ECDSA with RFC 6979. Test encodings and
   signatures with independent vectors. Keep signing behind a narrow
   interface. A dry run never signs or broadcasts.
6. **Submit once with approval.** Save the transaction hash. Check the
   receipt status, contract address, deployed code and empty initial map
   and queue. Return the network, address, code identity and transaction
   hash to the client. If submission may have succeeded, report an
   unknown outcome and reconcile by hash before another submission.

### Host and tests

Use WASI with explicit extensions (Q2). The two Node runners in
`leaf-lang/test/run-wasm.mjs` and `lang-template/hosts/tcc-wasm/test/run-wasm.mjs`
served as comparisons. The S1 fixture used Wasmtime with a fixed page
and a local snapshot import. See [SPEC section 8](../SPEC.md#8-host-and-target)
for lengths, ownership and errors. Give a dry run no live services.

Use recorded or synthetic replies for success, bad chain ID, invalid
encoding, denied funding, low balance, nonce conflict, an expired wait,
a failed receipt and a code mismatch. Check zero extra requests when an
account has funds and zero duplicate broadcasts after a timeout. The
standard gate must run without credentials, mining, payments or a network.

## 7. Targets (T1 to T7)

Use one checked program and a common reference evaluation. Keep a manifest
of the program hash, ABI, types, bounds, codecs, target and version so that
the client, the contract and the proof refer to the same program. The table
lists planned artifacts. It does not define new seed command flags.

| ID | Output | Source and acceptance test |
|---|---|---|
| T1 | Creation and runtime EVM bytecode with an ABI for one state contract | Extend `tcc-evm-contract` and the S4 EVM checks in `trustee-lang`. Compare calls with both PDF interpreters. |
| T2 | Wasm deploy CLI | Use the host probe, network checks and funding flow in section 6. Check the deployment record with an offline RPC fixture. |
| T3 | Wasm client CLI | Dry-run `meaning` on a supplied state. Run a checked program against the deployed contract. Compare the reply and state with T1. |
| T4 | Non-lattice proof of the checked state transition with a post-quantum zero-knowledge goal | Emit an algebraic intermediate representation (AIR). Build a STARK prover and verifier in TinyCC C99 and include both in the client Wasm. |
| T5 | JS ES module for Node and browsers | Port the `tcc-js` kit and the S5 ES module checks in `trustee-lang`. Compare encoded outputs with T1 and T3. |
| T6 | EVM verifier bytecode for T4 | Compare the on-chain verdict with the C verifier for valid, invalid and malformed proofs. Measure gas. Enforce Q10. |
| T7 | A second proof route, MPC-in-the-head (Ligero style) | Use the same statement and independent protocol tests. Require a hash-based design without a lattice assumption. |

S5 to S9 can test the interpreter and deployment with offline fixtures.
Do not enable a live write path before the required T6 verifier passes.
Keep its relation fixed for new programs in the same instance and
resource profile. Check two different programs with one verifier.

### Entry and client protocol (T1 to T3, T5)

T1 uses a checked on-chain interpreter (Q1). Validate each finite program
against the deployed instance, type rules and bounds. Use one transaction
for all its requests. Give each direct request a wrapper that runs the
same checks. Require the same proof for a direct and an interpreted write.
Never implement archive as separate RPC writes. Distinguish invalid input,
successful empty replies and the two preflight results in the ABI.

For each instance of `K,V,A`, specify a total codec, canonical bytes,
presence tags and a storage address scheme. Validate lengths and tags
before a read or write. Reject a bad payload without a state change. Make
the chosen capacity and any input bounds visible. Compare equal queues
at different head positions. The choice of head must not change a reply.

The client checks the deployment record and network before use. Keep a
local evaluator for disconnected work. Use a fixed snapshot for a dry run.
If the state changes before submission, return a typed conflict where the
call needs the old commitment. Never turn a dry run into a live call by
default.

### Proof statement and scope (T4, T6, T7)

Q3 covers the state transition of the checked program. Bind the version,
proof route, program, network, contract, instance, capacity, bounds,
typed inputs, authenticated start root, tagged reply and end root.
Use Keccak-384 for state commitments. The [specification](../SPEC.md)
uses public arguments and replies. Hide witness paths, masks and trace.
Bind the roots to the current state and the actual proposed update.
Client parsing and call encoding remain outside the proof.

1. Constrain the complete state transition. Include all seven requests,
   continuation choices, tentative reads and writes, commitment paths,
   reply tags and the final update or preservation of state. Bind
   untouched slots. A stopped preflight requires equal roots.
   An empty success still has its own tag. Equal replies can give
   different new states. Check the end root against the exact writes.
2. Define the AIR and its trace bounds, padding, range checks and boundary
   conditions. Check the trace with an independent constraint evaluator.
   Port field operations, hashes and constraint tests where applicable
   from Trustee where they apply. See `src/base/field.c`, `src/keccak.c`,
   `src/air.c`, `src/plonkish.c` and `test/sattool.c`. The selected prime,
   Keccak-384, complete prover and verifier need new work.
3. For T4, use a hash commitment, a blinded trace, a transcript with
   separate domains and a FRI low-degree test. Specify the randomness
   source, masking and all openings. Justify zero knowledge and soundness
   for the chosen parameters, including the quantum attack model and the
   cost of the hash assumptions. Use the STARK prime in Q4. Check
   the field, extension needs, query count and combined error budget.
   The 128-bit quantum goal is unproved.
4. T6 must verify T4 for each possible writer, including direct put,
   erase, enq and deq. Include stopped preflight, no change and every
   nonwriting branch. Do not exempt a claimed abort. Q5 still rejects
   aborting programs. Only proved read-only calls may omit a proof.
   Reject an invalid proof, version, program, statement or stale root
   before a write. Do not return a stopped writer's preflight result
   before verifying its proof. Check size and gas limits.
5. For T7, specify the Ligero-style encoding, commitments, challenges,
   openings and masking independently. Test both routes on the same runs.
   Reject a proof from the other route. Never select a weaker route
   automatically after verification fails.

The post-quantum claim is a requirement on the proof system. It does not
cover secp256k1 transaction signatures. Specify which external inputs
the proof authenticates and what the verifier must trust. Proof of a
client computation alone cannot certify an RPC service, a faucet or the
finality of a chain. A public reply or storage write remains public.

## 8. Agent tools, discovery and scripting (R5 and R6)

Section 4 of the [request](../design/DESIGN.md) describes the work for
agents. Use a small task as the first measure. An agent should be able to
find `archive`, read its type, check its collision law and identify the
first failing constraint without loading the full codebase.

| Item | Planned location and check | Slice |
|---|---|---|
| When to use the language | Drafts in `README.md` and `AGENTS.md`. Replace projected commands with tested examples when available. | S0, S12 |
| Query without a file scan | Expose section 3 queries through `langc query` and MCP. Check identical rows. | S3, S12 |
| One canonical form per operation | Port `errand-lang/src/fmt.c` for `langc fmt`. Test a fixed point and an unchanged definition hash. | S12 |
| Short diagnostics | Port `src/check_json.c` and `docs/CHECK-JSON.md` from `errand-lang`. `langc check --json` gives a fault, location, fix hint and counts for `parsed`, `typed` and `laws_discharged`. | S12 |
| A TinyCC MCP server | Port `errand-lang/src/mcp.c`, `src/mcp_proto.c` and `docs/MCP.md`. Test `langc mcp` over stdio with valid and invalid requests. | S12 |
| A short Skill | Give `SKILL.md` a name and description in frontmatter and 3 to 5 examples in order of difficulty. Start with `archive`, then use a bounded queue and a proof check. | S12 |
| Token costs | In `docs/TOKENS.md`, compare the same successful tasks and observations with Python and Rust. Record the tokenizer, inputs, retries, counts and validation. | S12 |
| Discovery | Prepare an MCP registry entry, an OpenAPI document and a sample 402 response with the price, asset, network and terms. Test discovery locally. | S13 |
| Paid verification | Offer a specific check such as verification of a client proof. Give a quote of $0.01 to $0.20 per use, or state the higher cost of heavier work. Test local x402 fixtures before any live payment. | S13 |
| Sponsorship | Provide `.github/FUNDING.yml`, `funding.json`, `llms.txt` and, where applicable, `.well-known/ai-donate.json`. Link verified funding options from the agent guide. | S13 |
| Milestones | Describe a bounded formalization, its proof artifact, checks and escrow terms for AgentFund or a similar service. Record traffic and payment totals before a larger campaign. | S13 |

Use `pontoon-lang/openapi.yaml`, `src/serve/x402.c` and `docs/SERVE.md`
as service references. Compare `covenant-lang/funding.json` and
`src/serve_cfg.c` for funding configuration. Keep human sponsorship
through GitHub Sponsors, Open Collective or Patreon primary. Add only
verified destinations. State how the tool reduces the work to check a
program. Explain which costs the funding covers.

Record the rollout in `docs/ROLLOUT.md`. Start with the metadata, then
one useful MCP or x402 verification tool, a short Skill, discovery listings
and a measurement of actual use. Publication, registry submissions,
deployments, payments and campaigns need separate user approval. Keep the
seed repository private.

Once supported, prefer Docket for scripts that fit keyed state, FIFO
or atomic rollback. Use errand-lang elsewhere. Do not expand the base
for scripting. Global settings remain unchanged.

## 9. Slices

S0 is the signed-off seed. S1 documents the design. S2 checks the
guest language. S3 checks the local codebase. S4 compares both
transaction models. S5 checks [storage and T1](STORAGE.md). Record
each result in `docs/STATUS.md` and `docs/VALIDATION.md` as the work lands.
For a new behavior, state its law and a failing case first. Keep `Path` on
the outside. Combine observations under the same hypotheses in a product.
Keep independent laws and different hypotheses separate.

| Slice | Deliverable | Evidence required to close the slice |
|---|---|---|
| S0 | TinyCC EVM kit, request, PDF, plan and draft guides | `make check` passes on the kit. The scan excludes only the verbatim design. Check the seed tree and private remote. |
| S1 | User rulings, `SPEC.md` and host probes | Record all ten answers. Cite the network and funding sources with dates. Reproduce the TinyCC SQLite test and inspect the Wasm imports. Record gaps. |
| S2 | Cubical kernel and R1 and R2 checks | Check paths and boundaries. Reject a partial case, unsafe arithmetic, bad recursion and an inadmissible cell. Preserve all seed regressions with the expected new outcomes. |
| S3 | The single-file codebase | Test a rename, a rehash without a type check, a changed conversion, a shifted inferred type, a failed proof and a stale checker. Check atomic reads, export, reopen and all eight queries. |
| S4 | The base, `meaning` and `archive` (pages 1 to 4 and 7) | Check map and queue extensionality, all seven requests, independent operations, duplicates and all three archive paths. |
| S5 | Representation, `execute`, `hom` and EVM lowering (pages 5, 6 and 8) | Prove the storage laws. Run the EVM scan. Compare both projections, wraparound, full rollback, zero and absence, invalid inputs and storage holes. |
| S6 | Wasm client, ES module and differential tests | Run one corpus through the evaluator, EVM, Wasm and JS. Match the complete result. Check the import list, `notraptool` and `esmtool`. |
| S7 | Wasm deploy CLI and funding | Test both networks with offline fixtures and the failures in section 6. Keep any approved live deployment separate from the repeatable gate. |
| S8 | AIR for the state transition | Check a witness for each branch with `sattool`. Change a read, write, reply, root or continuation and require rejection. |
| S9 | STARK prover and verifier in C and client Wasm | Verify on both hosts. Reject malformed, truncated and altered proofs. Record test vectors, proof sizes, memory, soundness and zero-knowledge arguments. |
| S10 | EVM verifier | Match the S9 verdicts. Reject a stale state or wrong call before any write. Check gas, code size and the policy from Q10. |
| S11 | Ligero-style route | Compare statements and replies with S9. Test malformed transcripts, altered openings and cross-protocol rejection. Document parameters and proof costs. |
| S12 | Agent tools and examples | Check formatting, JSON counts and hints, MCP parity with the CLI, 3 to 5 examples and a measured token comparison. |
| S13 | Discovery and payment materials | Validate local listings, funding metadata, price and 402 fixtures, a verification endpoint and the rollout record. Separate prepared assets from published ones. |
| S14 | Final review | Rebuild from a clean checkout. Reproduce all gates and reference vectors. Reconcile the specification, commands, known limits, validation and outstanding approvals. |

Keep a common set of positive and negative fixtures from S4 onward.
For each execution compare the reply tag and value, the final abstract
state and, where available, the full storage update. For each refusal
check that the old state remains visible. For each proof mutate the
statement as well as the proof bytes. Test a rejected input even if
a target usually receives only compiler output.

## 10. S1 rulings

The user gave these answers on 2026-12-12 in Los Angeles
(2026-12-13 UTC). The date applies to every ID below. Section 1
retains the four S0 answers. See [SPEC section 9](../SPEC.md#9-open-items)
for items that still require evidence.

| ID | User ruling |
|---|---|
| Q1 | Use a checked on-chain interpreter. It accepts new programs without redeployment. Account for code validation and gas. |
| Q2 | Run both Wasm commands under WASI with explicit host extensions. Other runtimes need adapters. |
| Q3a | Prove only the state transition. Bind the program, version, chain, contract, instance, capacity, authenticated start root, tagged reply and final root. Client decoding and call encoding are outside the proof. The proof cannot certify network truth, key custody or inclusion. |
| Q3b | Use Keccak-384 for state commitments. Allow for the extra cost on the EVM. |
| Q4a | Use a larger prime field. In the follow-up the user selected the STARK prime `2^251 + 17 * 2^192 + 1`. It needs new field code. |
| Q4b | Target 128 bits against quantum attackers, including malicious provers with quantum hash queries. Require zero knowledge against quantum verifiers. No level has been established. |
| Q5 | Reject programs that can abort. The follow-up requires explicit `Occupied` and `Full` results from preflight of the entire transaction before any write. A failed condition preserves all earlier state. Keep PDF abort and rollback as reference laws. |
| Q6 | Support both the unbounded FIFO meaning and the public-capacity variant. Check finite target limits separately. |
| Q7 | Choose `Nat` or `bytes32` independently for K, V and A. Support all eight triples. Wire naturals range from 0 through 2^256 - 1. Opaque values have 32 bytes. Archive requires A = V or a checked conversion. |
| Q8 | Once supported, prefer Docket for scripts that fit keyed state, FIFO or atomic rollback. Use errand-lang elsewhere. No global edit. S1 uses errand-lang. |
| Q9 | Ask before each future faucet use from this machine, including any proof of work. Prefer permitted proof of work to staking. The service must permit the use. This gives no authority to act now. |
| Q10 | Require T6 verification of T4 for every program and direct primitive that can write, including abort and no-op cases. Only proven read-only entries may omit proof. |
