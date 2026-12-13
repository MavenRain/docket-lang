# docket-lang plan

**S0 seed.** Only the TinyCC EVM kit runs today. The first Docket example
will move a queue item to a free key. If the key is in use, the item must
stay at the front of the queue. Section 5 gives the exact results.

Use section 9 to check the work for each slice. Resolve the ten questions
in section 10 during S1, then write the specification. The plan follows
the structure of `trustee-lang/docs/PLAN.md`. Its later slice results do
not apply to this seed.

## 1. Requirements, choices and readings

The user request and the answers in [the design](../design/DESIGN.md),
sections 1 to 5, set the scope. The last section identifies the PDF and
its two Cubical Agda proof files. A *reading* below is a proposal for the
specification. Section 10 lists the decisions that need a user answer.

| Rule | Requirement | Proposed implementation |
|---|---|---|
| R1 | Refuse a program that can cause a run-time error. | Check totality and preserve it through each target. Separate a typed abort from a trap (section 2). |
| R2 | Admit only cell monads and their duals as computed in Cubical Type Theory. | Check each family against a cell or cocell signature (section 4). |
| R3 | Keep the base to the minimum for the PDF. | Give one contract a finite map and a FIFO queue. Start with their meanings and derive storage (section 5). |
| R4 | Store typed, resolved, checked definitions in one portable file. | Use a SQLite database. Resolve names before hashing the tree. Commit each change and its checks as one transaction (section 3). |
| R5 | Make the language easy for agents to use, query, discover and fund. | Provide a canonical form, diagnostics, examples, tools and a priced verification service (section 8). |
| R6 | Prefer this language for scripts where it fits. | Use it for keyed state, work in FIFO order and atomic changes. Keep the base of R3. Leave the current scripting rules in force until Q8. |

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

The proposed T4 route is a hash-based STARK with FRI. The user chose the
proof requirement. The statement, hash, field and security level still need
rulings. Sections 6 and 7 state the boundary of this claim.

## 2. No run-time errors on the tcc-evm-contract kit (R1)

### Meaning of success and failure

Require total functions, exhaustive cases and structural recursion. Each
arithmetic operation and each index must be total on its input type. If an
operation needs a bound or a nonzero operand, require evidence at that use
or return `Opt` or `Sum`. Keep evidence on its branch through lowering.
Refuse a possible trap with `REFUSE_TRAP` before the compiler writes output.
A failed cell check gives `REFUSE_CELL` (section 4).

In the proposed reading (Q5), `abort` computes `none` in the result type
of a transaction. Only `finish` decides which state to keep. A dequeue of
an empty queue succeeds. A read of an absent key also succeeds. A failed
request to a host has a separate typed result. Test all three cases.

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
| Missing witness or invalid proof | Generate a witness for every admitted execution, including abort. Check the constraints with `sattool`. A malformed or invalid proof gives a typed rejection. |
| Divergence | Require a decrease in a recursive call, a bound on each fold and retry, and productive observation of codata. A verifier must check lengths before it allocates or iterates. |

The scans are regression tests. The checker and the lowering argument
must establish the property for all accepted inputs.

## 3. The codebase database (R4)

The proposed codebase is one portable SQLite file, for example
`docket.db`. Use `--db PATH` to select the file. The file stores program
definitions. Its transactions are separate from the contract transactions
on the chain. A closed database must be usable after a copy of that one
file. Test this after a clean close and after recovery from a failed edit.

Start from `errand-lang/src/db/` for `db.c`, `store.c`, `query.c`, `tree.c`,
`export.c`, `fr.c` and `poseidon2.c`. Use `trustee-lang/src/db/` for the
schema, the checker version and the record of unfolded definitions.
The S1 probe builds the `trustee-lang/vendor/sqlite` amalgamation (3.54.1)
under TinyCC with `-DSQLITE_DISABLE_INTRINSIC`. Check the schema version
and foreign keys on each open. Bound the wait for a lock.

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
- Give the constructions for `Opt`, `List`, product and `Sum`. Use dependent
  functions and pairs for the families in section 5. Propositional
  truncation needs a path cell to hide the choice of a finite cover.
  Check its eliminator into propositions. Do not expose a key enumeration.
- Use the interval `I`, `Path` and `PathP` for equality. Check endpoints,
  transport and composition. Erase proof data only after checking it.
  An axiom or an unchecked equality cannot discharge a law.
- Model `Prog X` as the free program on the typed requests `Op Y`, with
  `pure`, `abort` and `call(o,k)`. A reply binds a variable of type `Y`
  in the continuation. The mathematical continuation has type
  `Y -> Prog X`. An arbitrary function on an infinite reply type is not
  a finite list of subterms. In S1, specify how a finite binder and its
  checked body meet CM, or give a derived encoding. S2 must reject any
  encoding that fails the judgment. Test a continuation that uses its reply.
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
These equations describe the proposed semantics. They are not seed syntax.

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

### Run a transaction once (page 4)

Index each request `Op Y` by its reply type. For `p : Prog X` and an
interpreter `d` on state `B`, define `run d p : T_B X`. Interpret
`pure x` at `s` as `some (x,s)` and `abort` as `none`. For `call(o,k)`,
run `d o`. Propagate `none` or run `k y` on the returned state for reply
`y`. The interpreter `meaning` uses the table. Independent map and queue
steps preserve the other component and commute with replies kept in the
same order (`separate`). This does not apply if one argument uses the
other reply.

Keep the initial state `s0` until the whole program ends. Apply `finish`
only once at the outer boundary.

    finish(s0, none)         = (none, s0)
    finish(s0, some(x, s1))  = (some(x), s1)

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
  returns `none` as a successful reply. A hole at a nonempty head aborts.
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

`archive(k,f)` uses `f : A -> V`. Dequeue first. If an item exists, look
up `k`. Abort on a collision. Otherwise put `f(a)` and return `some a`.
Use a path in `Opt (Opt A) x S` for each distinct hypothesis.

| Input | Final reply | Final state | Law |
|---|---|---|---|
| `(m,[])` | `some(none)` | `(m,[])` | `noWork` |
| `(m,a :: t)`, key free | `some(some a)` | `(put k (f a) m,t)` | `archived` |
| `(m,a :: t)`, key occupied | `none` | `(m,a :: t)` | `rollback` |

Start a storage test at `h = 7`, `n = 2` with items `a,b`. Success clears
cell 7 and leaves `h = 8`, `n = 1`. Collision must restore both cells, both
counters and the old binding. Compare the whole result on every target.

### A public capacity and a cycle (page 8)

For `C > 0`, pair the list with evidence that its length is at most `C`.
An enqueue at capacity aborts the transaction. The count test agrees with
the length test (`gateLaw`). A full queue and an empty queue can have
the same next address. Keep the count.

Use a cycle with successor `sigma` on `Fin C`. Require return after `C`
steps and no earlier positive return at any head. Write at `sigma^n(h)`
when `n < C`. Clear the old head and advance one step on removal. Prove
that these writes preserve the other live cells. Transfer the program
proof to this representation. Check `wrapLaw`, `fullLaw` and `tagsLaw`.
At capacity two, enqueue 10 and 20, remove 10, enqueue 30, then remove
20 and 30. Also test a full-queue abort and storing zero before erasure.

The unbounded equations use mathematical naturals. A hidden overflow at
`h+n` would distinguish two equal queues at different offsets. S5 must
prove a representation bound or refuse that lowering. Where the storage
layout uses hashes, state the address assumption separately from the
abstract disjoint-slot proof. No target may silently wrap a logical index.

## 6. Deployment and funding (T2)

T2 is a Wasm command for deployment to one of two test networks. Keep
the default run local. S0 does not contact a chain or a faucet. S1 checks
the public documentation. S7 uses fixtures first. A live request needs
user approval for the action and network. A faucet approval alone gives
no approval to deploy.

### Network inputs for the S1 probe

These are leads from the design survey. Verify each value, URL, protocol
and restriction from a current primary source. Record the source, date
and result, including unavailable services. Do not ship a guessed default.

| Network | Candidate chain ID | RPC and funding to verify |
|---|---|---|
| Telcoin Adiri | `2017` | Check `https://rpc.adiri.tel`, the Telcoin faucet, its asset and access rules. Check for a permitted proof-of-work route. |
| Ethereum Sepolia | `11155111` | Find an RPC endpoint and check the pk910 proof-of-work faucet, its protocol, work function and machine-use terms. |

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

Use Q2 to choose the host for both Wasm commands. The first candidate is
a Node runner with a fixed set of imports. Compare the runners in
`leaf-lang/test/run-wasm.mjs` and `lang-template/hosts/tcc-wasm/test/run-wasm.mjs`.
Specify the data layout, bounds, result codes and owner of each buffer.
Keep the program semantics in checked code. Give a local run only the
imports it needs.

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
| T4 | Post-quantum zero-knowledge proof for a complete checked client run | Emit an algebraic intermediate representation (AIR). Build the proposed STARK prover and verifier in TinyCC C99 and include both in the client Wasm. |
| T5 | JS ES module for Node and browsers | Port the `tcc-js` kit and the S5 ES module checks in `trustee-lang`. Compare encoded outputs with T1 and T3. |
| T6 | EVM verifier bytecode for T4 | Compare the on-chain verdict with the C verifier for valid, invalid and malformed proofs. Measure gas. Resolve the call policy in Q10. |
| T7 | A second proof route, MPC-in-the-head (Ligero style) | Use the same statement and independent protocol tests. Require a hash-based design without a lattice assumption. |

### Entry and client protocol (T1 to T3, T5)

The proposed ABI has one entry for each exported checked `Prog` definition
and entries for the seven requests (Q1). One program must execute in one
transaction. It cannot use a series of separate RPC writes to implement
`archive`. A late abort must undo the earlier dequeue. Lower a typed abort
to a boundary result with the same rollback semantics. Distinguish invalid
calldata from an abort and from a successful empty reply in the ABI.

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

Q3 proposes a statement about the checked program `p`. Given its public
inputs and a start commitment `r`, the client execution produced the
tagged reply `x` and the final commitment `r'`. Specify the exact
public and private bytes in S1. Bind the program hash, protocol version,
chain, contract, instance, capacity and input commitment. Authenticate
the start root against the selected state. Bind the end root to the
actual update. A proof about two arbitrary roots cannot authorize a call.

1. Constrain the whole checked computation. Include decoding, all seven
   requests, continuation choices, map and queue reads and writes, the
   commitment paths, reply encoding and the final commit or rollback.
   Tie unchanged storage to the same root updates. On abort require
   `r' = r`. An empty success still has its own reply tag.
2. Define the AIR and its trace bounds, padding, range checks and boundary
   conditions. Check the trace with an independent constraint evaluator.
   Port field operations, hashes and constraint tests where applicable
   from `trustee-lang/src/base/field.c`, `src/keccak.c`, `src/air.c`,
   `src/plonkish.c` and `test/sattool.c`. These are references for parts
   of the work. The complete prover and verifier are new work.
3. For T4, use a hash commitment, a blinded trace, a transcript with
   separate domains and a FRI low-degree test. Specify the randomness
   source, masking and all openings. Justify zero knowledge and soundness
   for the chosen parameters, including the quantum attack model and the
   cost of the hash assumptions. Keccak-256 and Goldilocks are candidates
   (Q3 and Q4). Check the extension field, query count and error budget
   before making a claim in bits.
4. For T6, bind verification to this call and the current state. Q10
   must cover every entry that can write, including the primitives.
   Reject the wrong proof, version, program, statement or stale root
   before a write. Check size and gas limits. State which calls, if any,
   can omit a proof.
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

For scripting, use Q8 to decide when a checked Docket program should take
priority. A keyed work list with atomic rollback fits the domain. Keep
other automation outside the base. The seed changes no global rules.

## 9. Slices

Only S0 belongs to this seed. The other rows describe work to do. Record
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
| S8 | AIR for the whole client transaction | Check a witness for each branch with `sattool`. Change a read, write, reply, root or continuation and require rejection. |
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

## 10. Open questions for S1

These are draft choices. Ask the user in S1 and record the answers
before treating any proposal as a ruling. Keep Q3 and Q4 explicit about
both parts of each answer.

| ID | Decision | Choices to present |
|---|---|---|
| Q1 | How does T1 execute a checked program? | One entry per exported `Prog` plus the seven primitive entries (proposed), or a checked on-chain interpreter. Both must commit once. |
| Q2 | What hosts the T2 and T3 Wasm commands? | A Node runner with fixed imports (proposed), or WASI with specified extensions. |
| Q3 | What does the T4 proof bind, and which hash commits to the state? | Bind program, inputs, start root, tagged reply and end root with Keccak-256 (proposed). Offer SHA-256 or a revised statement. Identify any public data that must stay private. |
| Q4 | Which field and security target in bits apply to T4? | Start with Goldilocks and a suitable extension (proposed) or specify another field. Ask for a bit target and attack model. Field width alone gives no such target. |
| Q5 | Does the checker admit `abort`? | Admit it as a typed outcome with whole-transaction rollback (proposed), or refuse programs that can abort. Record how the latter choice affects pages 4, 7 and 8. |
| Q6 | Which queues belong in the base? | Both the unbounded meaning and the public capacity variant (proposed), only the unbounded queue, or only the bounded queue. |
| Q7 | Which instances of `K,V,A` must run? | `Nat` and `bytes32` (proposed), either one alone, or a specified set for each parameter. Define the target bounds and codecs. |
| Q8 | When should Docket take priority over errand-lang in `CLAUDE.md`? | Only for the R6 cases once supported, keep the current default, or give a different scope. Record the ruling separately from any edit to global instructions. |
| Q9 | May the deploy command use faucets from this machine? | Stay offline, ask before each use, or allow a specified test network and service within stated limits. A policy answer does not initiate a request. |
| Q10 | When must the contract check a T6 proof? | Require a proof for each call, or make proof checks opt-in. Define which entries the policy covers and test direct primitive calls. |
