# docket-lang specification

**S14 final review.** This document specifies Docket. The guest
checker and evaluator run with the [S2 limits](docs/KERNEL.md#host-limits).
The sample TinyCC EVM kit runs separately for regression tests.
The [plan](docs/PLAN.md#10-s1-rulings) records the user decisions.
The [validation notes](docs/VALIDATION.md) identify the checks that ran.
Sections 1 to 8 include requirements for future use. The [review](docs/VALIDATION.md#s14-final-review)
identifies the offline profiles. Section 9 lists the remaining obligations.

## 1. Purpose

One contract owns a finite map and a first-in, first-out queue. A program
can use both in one transaction. A client can archive the front item at
a free key. If the key is in use, the item must stay at the front.

The host is TinyCC C99. The compiler must check the terms, laws, resource
bounds and target representation before it writes an artifact. It must
refuse a program that can trap or abort. It must check the output against
the same requirements. Section 7 specifies seven targets.

Use only the core types and operations needed for the
[design](design/DESIGN.md) and its [eight-page PDF](design/denotational-design-map-queue.pdf).
The PDF gives the mathematical model. Q5 restricts executable programs.
The host, codebase, protocol and proof tools do not add guest operations.

## 2. Programs

Text is an input and export format. A source file contains ordered
definitions of this form.

```text
def NAME : TYPE := TERM
```

Use `def NAME := TERM` when the checker can infer the type. After
`def`, an optional `[test]` or `[contract]` marks a definition for a
fresh check on each affected edit. Neither mark adds an operation.
See the [codebase format and limits](docs/CODEBASE.md).

A law is a definition with an outer `Path`. Check both endpoints. Use
one path over a product for related observations under the same
hypotheses. Keep laws with distinct premises separate. A proof by
`refl` requires judgmentally equal endpoints.

An instance fixes K, V, A, the key decision, codecs, queue mode and
public capacity when applicable. Check these before the first program
that uses them. The contract starts with the empty map and queue.
The instance is part of the build manifest. Guest text cannot supply
initial raw slots, a verifier or a replacement interpreter.

### Admission

- Resolve each name to an earlier definition, a checked import by hash
  or a core name. Refuse duplicates, reserved names, unresolved and
  forward references, cycles and shadowing of core names at top level.
- Refuse guest `family`, `axiom`, `def rec`, kit `state` and `event`
  declarations. Refuse foreign code, target fragments, arbitrary calls,
  token transfers and other kit effects. The compiler owns the ABI.
- Check universes, types, indices, cases and cell boundaries. Refuse
  missing cases, unsafe proof elimination, unguarded observation, general
  recursion and a fold without a finite bound for the target.
- Require a total operation at every use. For a divisor, index,
  subtraction, conversion, shift, addition or product, prove the needed
  range or handle every case of a total option or sum. Keep the evidence
  on the branch that uses it. Never substitute machine wrap for Nat.
- Reject a reachable `abort`, including a hidden one in a continuation.
  If the checker cannot exclude it, reject the program. The executable
  instruction set has no abort instruction. Only the reference model
  in sections 5 and 6 has one.
- Reject an unproved bound on steps, nesting, memory, stack, storage
  accesses, output, witness size or gas. Check initialization, reads,
  preflight and writes. Report the offending term and bound. Do not
  emit a partial target. Use `REFUSE_CELL` for a bad cell signature
  and `REFUSE_TRAP` for a possible trap.

`Occupied` and `Full` are terminal preflight results. Neither is an
exception. Bad input, corrupt storage, a stale root and a host failure
have distinct boundary results. None authorizes a write. A power loss,
a stopped host or insufficient external gas cannot count as success.

### The codebase

Use one portable SQLite file of Docket's own checked terms. There is
no TypeScript input or declaration output. A codebase edit and a chain
transaction have different state and different commit points.

1. At each open, check the file format, schema and application version.
   Enable and read back foreign keys before a transaction. Reject an
   unknown version. Use bounded lock waits. With the S1 build, use
   SQLite from one thread. Use rollback journaling and a clean close
   before copying the file. A write can need a temporary journal.
2. Hash a versioned, unambiguous encoding of the resolved, typed syntax
   tree. Include kind, inferred types, binder indices, literal values
   and the hash of each referenced definition, including type references.
   Exclude display names, locations and formatting. Check the stored
   bytes on a hash match. Refuse a mismatch. Never change a definition
   at an existing hash.
3. Keep `defs`, `refs`, `unfolds`, `names`, `checks` and `txlog`.
   Record the checker identity with each verdict. A rename changes
   metadata only. Its work is independent of the caller count. Keep old
   definitions available by hash.
4. Use one write transaction from `BEGIN IMMEDIATE` through `COMMIT`.
   Resolve and check the new terms. Compute the affected closure over
   references, types and bodies used in conversion. Process dependencies
   first. Repoint the names and rehash the affected references.
5. For the same resolved type, reuse valid dependent type checks without
   repeating them. Replay affected conversion obligations. Refuse reuse
   if the evidence no longer applies. Rerun affected tests, contracts
   and proofs even when the type stays the same.
6. For a changed type, including an inferred result, require updates and
   fresh checks for every affected dependent in this edit. A stale
   checker identity invalidates reuse. Recheck before acceptance.
7. Commit new objects, edges, names, checks and history together. Roll
   back on any failure. A reader sees the complete old or new codebase.
   Check all database and close results. Distinguish busy, full, corrupt
   and I/O errors. Recover and verify an uncertain commit before retry.

Report the exact definition, contract or constraint, location and fix
hint in JSON. Give counts for parsed and typed definitions and discharged
laws. Support queries by name, hash, references, callers, dependents,
type, matching signature and history. A canonical export must format to
itself and restore the same identities in a new file.

## 3. Type formers

Use the [former numbers](formers/FORMERS.md) to identify obligations.
The [kit notes](formers/tcc-evm-contract.md) describe its front end.
They do not certify Docket lowering. All rows below need Docket checks.

| Former | Use and required check | Gap |
|---|---|---|
| F1 to F3 | Product as constant Sigma, sum by injections, option as unit plus a value | O1 |
| F4 | Ordered finite words by the free monoid presentation below | O1 |
| F5 to F8 | Only the derived structures in section 4 | O1 |
| F9 to F11 | Pi and Sigma for functions, indexed witnesses and pairs | O1 |
| F12 and F13 | Cubical paths, dependent paths, congruence and transport | O1 |
| F14 and F15 | Stratified universes and checked indexed families, with no universe as a payload | O1, O3 |

### Cell judgment

Accept an introduced type constructor only with a checked finitary cell
monad presentation or its dual. Check the signature in its parameter
context before its eliminator. A name or a positive occurrence alone
does not establish this judgment.

- For each type parameter require exactly one point generator with
  that parameter as its only field. Other fields must be closed base
  data, a strictly positive recursive instance at unchanged parameters
  or a path in such an instance. Check the arity, universe, index and
  type of each field and result. Refuse negative and nested uses that
  do not meet this rule.
- For each higher cell check its interval variables and all faces in
  the extended context. Check each endpoint and agreement on every
  intersection. A dependent eliminator must supply matching methods
  for points and higher cells. Check its computation and substitution
  rules. Do not erase a face obligation.
- For the dual require typed observations, compatible boundaries and
  guarded production of the next state. Give a finite observation
  bound. Reject a self-observation before a guard. The contract can
  be observed one total step at a time.
- Use the cubical kernel for Pi, Sigma, universes, interval `I`,
  `Path`, `PathP`, abstraction, application, transport and composition.
  These structural rules do not authorize a new guest family. Check
  scope and endpoints before erasing a proof. No axiom, unchecked
  equality or witness inspection can discharge a law.

Unit has one point. Nat has zero and successor. Use a fixed product of
bits for an opaque word. Sum has one injection per parameter. Derive
`Opt X` from sum. Derive products from Sigma. The truncation `Tr P` has
a point for each input and a path between any two points. Eliminate it
only into a proposition with a checked proof of that property.

`List A` in the PDF denotes the free monoid on the set A. Use a
singleton generator, empty word, binary concatenation, unit and
associativity paths and a cell that makes the carrier a set. A raw
constructor with both A and a recursive tail fails the generator rule.
Derive cons by concatenating a singleton on the left. Show that flatten
and the fold back to words are inverse by induction and the monoid
laws. Show that length, lookup by position and split respect the paths.
No permutation or duplicate removal law is allowed.

## 4. Structures

- Use return, map and bind on option and the derived error sum.
  On words, map acts on each generator and bind concatenates the
  resulting words. Use substitution for bind on program syntax.
  Derive the state action from a function, option and product.
- Use structural folds on Nat, finite words and finite program trees.
  Check decrease, the step type and all path methods. Derive a
  bounded unfold by a fold on a supplied observation count. Do not
  introduce an unrestricted stream or general recursion.
- Derive filter on words by sending a generator to itself or the empty
  word, then concatenating. A filter on option keeps a matching value
  or returns absence. Neither adds a contract request.

### Finite continuations

The reference type `Y -> Prog X` describes the meaning of a continuation.
Never store an arbitrary function or enumerate Y. Use a finite syntax
tree with a typing judgment `G |- p : X`. G is the ordered list of
typed local binders. A call checks its arguments in G, determines Y
from the operation, and checks one body in G extended by Y. Index 0
denotes that reply. Larger indices refer to older binders.

Encode the tree as a length-delimited prefix word with a checked parser.
Use closed tags, indices and literal bytes. Each child occupies a
strictly smaller span inside its parent.
Derive the typed subset by pairing this data with evidence of the
judgment. No recursive field has function type. Use weakening and
capture-free substitution under each binder. For example, the body of
a dequeue can split its option reply and pass the item to a later put.

Check the body once for a variable of type Y. At execution bind the
actual reply in the environment and visit a strict subtree. Include
each case arm in the static effect and cost checks. Bound expression
folds separately. Require the substitution and evaluation laws that
relate this encoding to the reference continuation. Refuse an unbound
index, wrong reply type, unbounded fold, cycle or unsupported signature.

## 5. Core types

The page numbers refer to the [PDF](design/denotational-design-map-queue.pdf).
[The design](design/DESIGN.md#domain-design-and-proofs) gives both Agda
paths. Pages 1 to 7 use `ContractCollections.agda`. Page 8 uses
`Circular.agda`. The equations below are specification notation.

| Type | Meaning and derivation | PDF |
|---|---|---|
| K, V, A | Sets of keys, values and items. Supply a decision of equality on K. No test of equality on V is needed for edits. | 1, 2 |
| `Opt X` | `1 + X`, with tags `none` and `some x`. The only value of 1 is `unit`. | 1 |
| `Cover f` | A finite word of keys and, for each k, evidence of membership or a path from f(k) to none. | 2 |
| `FiniteSupport f` | `Tr (Cover f)`. Duplicates and obsolete keys in a cover give no observable order or enumeration. | 2 |
| `Map K V` | `Sigma (f : K -> Opt V) (FiniteSupport f)`. Lookup is the first projection applied to k. | 1, 2 |
| `Queue A`, S | `List A` in removal order, with multiplicity. S is the product of the map and queue. | 1, 3 |
| `Op Y` | A closed request tag with checked arguments and the reply index Y from section 6. | 1, 4 |
| `Prog X` | Reference syntax with return, abort and dependent call. Section 4 gives the finite executable subset, subject to Q5. | 4 |
| `Outcome B X`, `T_B X` | `Opt (X x B)` and `B -> Outcome B X`. The Agda name for the latter is `Action`. | 4 |
| `Codec X U` | An encoder e, a decoder d on well-formed U and a path `d(e(x)) = x` for each x. Lift both through option. | 5 |
| Raw | `(F,h,n,D)` with `F : K -> Opt U`, head and count in Nat, and `D : Nat -> Opt W`. U and W encode V and A. | 5 |
| Live, Rep | A finite witness of the live queue segment, and its product with pointwise entry agreement. See below. | 5 |
| Valid | `Sigma (r : Raw) (Sigma (s : S) (Rep(r,s)))`. Project raw storage with rho (Agda `forget`) and meaning with alpha. | 6 |
| `QueueC A` | The pair of a word and a proof that its length is at most the public C, with C positive. | 8 |
| `Fin C`, Cycle | A natural below C, and a decidable address set with start, successor and the period and freshness laws of section 6. | 8 |

Use a finite fold for live evidence. At zero count the word must be
empty. At successor count the word must be `a :: t`, the decoded cell
at h must be `some a`, and the tail must be live at the next head and
the predecessor count. Thus n equals the length. In `Rep(r,(m,q))`
also require the decoded F(k) to equal m(k) for every key. A hole in
the live segment cannot have this witness. No choice of cover, abstract
state or proof witness needs a storage slot.

## 6. Core operations

### Requests and laws (PDF pages 1 to 3)

A request has type `Op Y`. The table gives its arguments, Y, reply
and next meaning on success. Write `(u,t) = split(q)`.

| Request | Y | Reply | Next state from (m,q) | Agda request |
|---|---|---|---|---|
| `get(k : K)` | `Opt V` | m(k) | (m,q) | get |
| `put(k : K,v : V)` | 1 | unit | (edit k (some v) m,q) | setAt with just |
| `erase(k : K)` | 1 | unit | (edit k none m,q) | setAt with nothing |
| `enq(a : A)` | 1 | unit | (m,q ++ [a]) | push |
| `deq` | `Opt A` | u | (m,t) | pop |
| `peek` | `Opt A` | u | (m,q) | look |
| `size` | Nat | length q | (m,q) | size |

The initial lookup is constant absence. Its cover and the initial queue
are empty. `edit : K -> Opt V -> Map K V -> Map K V` replaces exactly
one answer. Extend the old cover by the key and truncate. Prove
`Edits.hit`, `miss`, last-write `shadow` and `commute` at distinct keys.
Pointwise paths and `propLine` on truncated support give `mapExt` by
a dependent path. Evaluation gives the converse.

`split : Queue A -> Opt A x Queue A` returns `(none,[])` on empty
and `(some a,t)` on `a :: t`. Check `popEmpty`, `popFirst` on a singleton
and `fifo` after appending to a nonempty word. Include equal items.
`feed : List A -> Queue A -> Queue A` enqueues a batch left to right.
Prove `feed xs q = q ++ xs` by the right unit and associativity paths
(`feedLaw`). `at : Nat -> Queue A -> Opt A` peeks at zero and recurs
on the residual queue at a successor. Equality at all indices implies
a path of words (`queueExt`). The program `probe n` removes n times,
then peeks (`probeLaw`).

### Reference transaction (PDF page 4)

For a request interpreter `d : (Y : Set) -> Op Y -> T_B Y`, use
`run d : Prog X -> T_B X`. The interpreter `meaning` wraps each
successful row in `some`. Independent edits of the two components
commute when replies keep their order. Agda `separate` proves this for
`setAt` and `pop`. Do not commute operations if one needs the other's reply.

```text
run d (pure x) s     = some (x,s)
run d abort s        = none
run d (call o k) s   = bind (d o s) k'
k' y s1              = run d (k y) s1
bind none k'         = none
bind (some (y,s1)) k' = k' y s1
finish s0 none           = (none,s0)
finish s0 (some (x,s1))  = (some x,s1)
```

Apply `finish : B -> Outcome B X -> Opt X x B` once to the whole run.
A late abort restores every earlier change to both components. A
successful empty removal has reply `some(none)`. An abort has reply
`none`. This distinction also applies if the final states are equal.

### Storage and the two projections (PDF pages 5 and 6)

Use disjoint logical addresses for entry(k), first, count and cell(j).
Deployment sets h and n to zero and both slot families to absence
(`deployed`). The interpreter `execute` reads a decoded entry or writes
the lifted encoding of its new answer. It leaves other slots unchanged.
Enqueue writes at h+n and increments n. Nonempty removal reads D(h),
clears it, increments h and decrements n. Peek reads without writing.
Size reads n. Empty removal succeeds without a write. A live hole
gives failure in the model and an invalid-store refusal at the boundary.

In the linear model, slots outside [h,h+n) cannot affect queue replies.
Prove `Window.extendLive` at the first unused address and `clearBefore`
before the new segment. Use `scanLaw` and `mapExt` for uniqueness
(`determined`). Encode entries and lay out the word at any natural h.
This gives `realize h : S -> Valid` with `alpha (realize h s) = s`
(`sectionLaw`).

Lift Rep to `Agree Rep`. Relate two failures, or successes with the
same reply and related next states. Prove the primitive `square`,
then `correct` by induction on the program. Apply the continuation
to the same reply. Use `certify` to return a new Valid on success, or
the original witness on failure. This gives `tx p : Valid -> Opt X x Valid`.

Let `D d p b = finish b (run d p b)` and `L f (x,w) = (x,f w)`.
Require the one outer path of functions in `Design.Contract.hom`.

```text
hom p : Path (Valid -> (Opt X x Raw) x (Opt X x S))
  (fun w -> (L rho (tx p w), L alpha (tx p w)))
  (fun w -> (D execute p (rho w), D meaning p (alpha w)))
```

The first projection fixes the actual raw result, including the reply.
The second fixes the abstract reply and new meaning. For valid stores,
equal meanings imply equal replies to all reference programs (`sound`).
The converse uses every lookup and every finite queue probe (`complete`).
This result excludes gas, traces, roots, raw slots and fees. A fixed
target budget can restrict the probes. Prove the needed result for that
target before applying the converse.

### Archive (PDF page 7)

The reference program `archive : K -> (A -> V) -> Prog (Opt A)`
dequeues first. If it gets a, it reads k. At a free key it stores f(a).
At an occupied key it aborts. Keep three paths in `Opt (Opt A) x S`
because the hypotheses differ.

| Input | Reference reply and final state | Law | Executable response |
|---|---|---|---|
| (m,[]) for any k | (some(none),(m,[])) | `noWork` | Ok(none) |
| (m,a :: t), m(k) = none | (some(some a),(put k (f a) m,t)) | `archived` | Ok(some a) |
| (m,a :: t), m(k) = some v | (none,(m,a :: t)) | `rollback` | Occupied |

At h=7 and n=2 with items a,b, success clears cell 7, sets h=8
and n=1 and keeps b. Collision preserves both cells, counters and
the old binding. Use identity only when A = V. Otherwise require
an explicit total checked f within the representation bounds.

### Bounded queue (PDF page 8)

Take C > 0, h in a cycle and 0 <= n <= C. For every h require
`sigma^C(h) = h` and `sigma^i(h) != h` for 0 < i < C. With cyclic
successor on Fin C, compute the slot by mathematical (h+i) mod C.
Use checked subtraction at the wrap point or a wider intermediate.
Never rely on a machine overflow. Use sigma in the live witness.
The count distinguishes an empty queue from a full cycle.

Only enqueue if n < C. Write at `sigma^n(h)`. An earlier offset would
give a shorter period. Clear a removed head before advancing it. The
tail cannot revisit that head. Use `Ring.countLaw`, `appendSlot`,
`clear`, `gateLaw`, `square` and `correct` for the relation between
`perform` and `bounded`. On a full enqueue both reference runs fail.
Use capacity two to check removal order 10,20,30 after wrap. Check the
intermediate slots, rollback of an earlier map write on the third push,
stored zero versus absence and a hole versus empty. These are
`Example.wrapLaw`, `traceLaw`, `fullLaw`, `tagsLaw` and `holeLaw`.

### Executable refinement (Q5 and Q6, PDF pages 4, 7 and 8)

The literal aborting archive and over-capacity reference program cannot
compile. Define checked archive and bounded enqueue as derived operations.
They add no primitive. Preflight the entire selected path against one
snapshot. Keep a private overlay of tentative changes. Each later read
must see earlier tentative writes. An empty archive succeeds before a
key test. A collision ends preflight with `Occupied`. Lack of queue
space ends it with `Full`. Neither result has a continuation. Discard
the entire overlay. No earlier write, log or callback may escape.

For a possible writer, require T6 verification of T4 before a public
result, including a stop. For a verified `Ok x`, apply the complete
checked update once. For `Occupied`
or `Full`, keep the original raw store and root. Prove a refinement
that maps `Ok x` to `some x` and either stopped case to `none` for
these reference operations. Compare both projections of the result.
Also prove the separate reason tags before this projection. Do not
map a storage fault, bad proof or malformed input to a reference abort.

## 7. Target and instance encoding

Use one versioned manifest. Bind the checked program, instance,
operations, codecs, proof policy, resource bounds, ABI and target
identities. Reject unknown versions. The general wire rules below
come from S1. Use the profile guides for the supported subsets and
the [test vectors](docs/VALIDATION.md#s14-final-review) for comparisons.

### Instances and canonical bytes

Choose K, V and A independently. Test all eight triples under both queue
modes. Fix one triple and mode per deployment. Use big-endian unsigned
integers for the following wire data. WASI memory uses its own layout.

| Item | Encoding and check |
|---|---|
| Nat | Exactly 32 bytes for 0 through 2^256 - 1. Prove intermediate and output bounds. The mathematical type has no maximum. |
| bytes32 | Exactly 32 opaque bytes. Preserve zeros and order. Never infer the type from the payload. |
| Instance | Three bytes in K,V,A order, 0 for Nat and 1 for bytes32. Then mode 0 and a zero word for linear, or mode 1 and a positive Nat word for C. |
| Unit, option | Unit has no payload. Option has one byte 0 for absence, or 1 followed by the present value. Recurse for nested options. |
| Products and sums | Concatenate components in declaration order. Prefix a sum with its one-byte injection index. Use the checked type for decoding. |
| Finite word | Four-byte item count followed by exactly those encodings. Check count, remaining space and declared size limit first. |
| Request | One byte 0 through 6 in section 6 table order, followed by its arguments. No unused argument. |
| Program result | One byte 0 and the typed Ok payload, 1 alone for Occupied, 2 alone for Full. Reserve other values. Classify boundary errors separately. |
| Commitments | Keccak-384 gives 48 bytes. Retain every byte in memory, statement and storage. |
| Field element | A canonical 32-byte integer strictly below the prime. Refuse larger values. Never reduce untrusted wire bytes silently. |

Require a round trip in both directions on canonical inputs. Refuse
missing, spare or trailing bytes, unknown tags, out-of-range indices
and noncanonical padding. Test absent, present zero, maximum and
one past each limit. Erase paths, bounds and support witnesses only
after checking. Keep run-time checks on external data. Never erase a
branch, tag, verifier input or storage check with its proof.

### T1. One checked EVM interpreter

See [the S5 offline profile](docs/STORAGE.md) for the byte grammar,
proofs, limits, root calculation and scan. Only the ring has EVM
code. S5 refuses every possible writer. The separate [S10 ring](docs/VERIFIER.md)
requires T6 verification of T4 before any public writer result.
It runs in the offline test machine. The S7 plans use the S5 bundle.

Emit creation and runtime bytecode, the ABI and manifest. Accept one
program per call through a checked interpreter. Use direct wrappers for
the seven requests. Translate each wrapper to the canonical single call
with a return continuation. Use the same validation and proof policy.
No new deployment is needed for a new admissible program in the same
instance and resource profile.

Use a length-delimited prefix word for the tree in section 4. Each node
has a one-byte kind and a four-byte payload length. Use fixed arity per
kind. A return contains an expression. A request contains its tag,
typed argument expressions and one reply body. A case contains its
scrutinee and each arm once in tag order. Encode a local by a four-byte
index. Use closed tags for the checked expression language. Expand
derived operations to checked nodes with explicit preflight conditions.
No jump to caller bytes, arbitrary code pointer or untyped closure is valid.

Recompute the program identity and validate length, arity, scope, typing,
effects and bounds on chain. Use a finite stack and a decreasing count of
remaining bytes and nodes. Reject unknown or extra data before execution.
Compute the union of possible writes through every arm. Never trust a
caller's read-only bit. Evaluate the selected path once in a private
overlay. Bind the actual preflight reply and proposed new root to T6.
Allow no persistent writes before all required checks pass. Refuse a
write-capable deployment without its required verifier.

- Use separate logical addresses for entries, cells, counters and
  commitment nodes. Encode the key or index and namespace separately.
  Keep presence separate from payload. Clear a removed live cell.
  Preserve every untouched address. Use a canonical empty encoding.
- Record physical slot and proof costs in the manifest. If addresses
  use hashes, require distinct locations for all simultaneous slots,
  including metadata. Check for aliasing or state the collision
  assumption and its scope. The abstract sum of addresses cannot prove
  this property of the EVM.
- For linear indices require uniform bounds on the whole admitted
  history, including all h+n writes and head advances. A hidden limit
  on h can distinguish equal queues. Refuse that target if the bound
  cannot be proved. Keep the unbounded meaning. Never turn it into
  a bounded deployment silently.
- In a ring require C, h, n and the next offset to fit their codecs.
  Keep n <= C and h < C across every transition. A public capacity
  is a semantic limit. Gas, proof and memory limits are separate.

### T2, T3 and T5. Deploy, client and ES module

Use `make check-deploy` for [the S7 offline profile](docs/DEPLOY.md).
Require an exact version 1 T1 ring bundle. The loader rejects nonzero
creation value. Setup lines reserve costs only. Check the whole quote
before reporting balances or deficits. Keep an incomplete sum out
of the report. Check both quotes before a successful plan or replay.
Only explicit replay can return a synthetic record. Bind its test
hash to the full input digest and expected CREATE address. Require
the matching receipt, runtime, both absent slot families, zero head
and count, initial root and closed writer policy (PDF pages 5 and 8).
No T6 verifier, signature or live operation is available in S7.

See [the S6 client profile](docs/CLIENT.md) for T3 and T5 offline.
The full gate includes `make check-client`. It checks the native
adapter with recorded T1 words. Use `make check-browser` for a local
browser run of the client and deployment vectors. No live adapter is enabled.

T2 is a WASI deployment command for Adiri or Sepolia. Default to
a local plan. Select an explicit network for any future live action.
Check creation code, expected runtime, ABI, verifier, initial state and
manifest. Verify the network ID, transaction and fee support, balance,
pending nonce and gas estimate. Bound every retry and wait.

For each payer reserve the sum of value plus gas limit times fee cap
for deployment and setup. Check arithmetic and pending obligations.
Report the positive difference from the spendable balance. Skip funding
at zero. Ask before every faucet use and any work. Verify service
permission and resource limits first. Prefer permitted proof of work.
Do not substitute staking. With no permitted route, report the account,
asset and deficit. Recheck the balance after any funding.

Recheck the call and fees before separately authorized signing and
submission. Submit once. Reconcile an unknown result by transaction hash.
Check the receipt, address, runtime code, empty state and verifier.
Return a deployment record that binds those facts and the network.

T3 is a WASI client. Validate the record and snapshot before use. A dry
run evaluates the checked program locally. A live call uses the same
bytes and one atomic invocation. Return a conflict for a stale required
root. T5 exports the checked client as a JS ES module for Node and
browsers. Use BigInt for numeric words and explicit byte arrays for
opaque values. Match the reference result and encoded bytes on all hosts.

### T4, T6 and T7. The state transition

**Public statement.** In order, bind the protocol and proof route,
interpreter and constraint versions, chain ID, contract address, instance
and capacity, resource profile, program identity, typed arguments,
authenticated start root, tagged result and end root. Use a 32-byte
chain ID and 20-byte address. Frame each field with its four-byte byte
length and canonical payload. Bind the program identity to the exact
validated tree. Give each direct wrapper its own program identity.
Use distinct fixed domains for program, state, leaf, node and transcript.
Keep the codebase object hash separate.

For S1 take the arguments and returned value as public. Use the full
argument bytes in the statement. The private witness contains the
execution trace, authenticated paths, intermediate values and masks.
A public call, result or visible slot remains public. Do not claim
secrecy for data that a verifier can read elsewhere.

Use Keccak-384 with Keccak-f[1600], rate 832, capacity 768 and the
pure Keccak delimited suffix 0x01. SHA3-384 uses 0x06. The EVM
KECCAK256 instruction cannot supply this digest. Commit to the instance,
head, count and addressed raw entries and cells including presence.
Authenticate absence. Bind position, kind, level and child order in
the commitment tree. Fix empty nodes and padding before use.
Derive the start root from the authenticated snapshot. Chain every
read and tentative update to that root, including repeated access to
one key. Constrain sibling hashes on each path so unrelated state
cannot change. Derive the end root from exactly the accepted writes.
Require equal roots on stopped preflight and whenever the committed
raw state is unchanged. Equal replies alone imply no such equality.
For example, two puts can return unit and store different values.

**Q3 scope.** Prove execution of the checked state transition on typed
inputs, including branch selection, all seven requests, guards, replies,
read-after-write behavior and the final change or preservation of state.
Exclude client command parsing, call encoding, RPC, fee estimates, key
custody, transaction signatures, inclusion and finality. Check the bridge
between the actual call and the public statement separately at T1 and
T6. This scope does not prove the whole CLI.

- **T4.** Emit an algebraic intermediate representation (AIR) with
  bounded trace length, range and boundary constraints, selector checks,
  padding and a terminal condition. Bind the instruction at each step
  to the validated program. Use a fixed interpreter relation per
  instance and resource profile. New programs within that profile
  must work with the same verifier. Use the prime
  `p = 2^251 + 17 * 2^192 + 1`. Design a hash-based STARK with FRI,
  fresh hiding randomness, trace masking and a domain-separated
  transcript. Implement the prover and verifier in TinyCC C99 and
  include them in the client Wasm. Check witnesses independently.
- **T6.** Emit an EVM verifier for T4 (see [the S10 guide](docs/VERIFIER.md)).
  Require a valid proof on every write-capable program and on direct
  put, erase, enq and deq. Include empty deq, erase of an absent key,
  equal writes, stopped preflight and every nonwriting branch of a
  possible writer. An abort claim never waives verification. Q5 still
  rejects aborting code. Direct get, peek, size and programs proved
  read-only may omit the proof. Check any proof supplied. Reject
  malformed, wrong-route, missing required, stale or invalid proofs
  before a write. Check the actual current root and match the proposed
  reply and end root. A possible writer must pass verification even
  before returning a stopped preflight result. Publish only the
  verified change. A proof does not grant caller authority.
- **T7.** Use the [offline S11 protocol](docs/LIGERO.md). Bind route 7
  and every other field in the same order. Require the exact public
  dimensions, both algebraic checks, the degree check, authenticated
  column openings and an unused receipt in the retained session log.
  Use a separate Ligero-style MPC-in-the-head protocol for
  the same transition. Specify its encoding, hiding, commitments,
  challenges, openings and tests independently. Separate its domain
  and proof decoder. T6 accepts only T4. Never switch routes after
  rejection.

The target is 128 bits against quantum attackers for T4. Include
malicious provers with quantum hash queries. Require zero knowledge
against quantum verifiers. Neither route may rely on lattice security.
Justify the model, reductions, field and extension choices, randomness,
masking, query count, composition losses, hash assumptions and total
error before claiming a level. A prime size and a digest size supply
no such proof. Do not transfer an argument for T4 to T7. Chain
signatures and the security of the ledger are external assumptions.

## 8. Host and target

The seed uses the TinyCC EVM contract kit from `lang-template` at
`5265a2aad2a258bb0819714ec7e71cebdb663e59`. The seed has no Docket
capability certificate. [The kit probe](probe/CAPABILITY.md) is a
template. See [the measured limits](docs/VALIDATION.md) for S1.

Use `make check` for the full offline gate. It runs `make check-front`,
`make check-db`, `make check-model`, `make check-storage`,
`make check-client`, `make check-deploy`, `make check-air`,
`make check-stark`, `make check-evm-verifier`, `make check-profile`, `make check-ligero`,
`make check-agent` and `make check-discovery` for Docket. See [format](docs/CODEBASE.md),
[check reports](docs/CHECK-JSON.md) and [MCP](docs/MCP.md).
The full gate runs `make check-kit` for the isolated sample.
Run `make check-browser` and `make check-profile-write` separately.
The Docket driver accepts `check FILE`, `check --json FILE` and `eval FILE NAME`
with optional scalar arguments. It embeds `domain/kernel.lang` and
does not link target writers. The [kernel notes](docs/KERNEL.md)
give the word and substitution arguments and the local refusal rules.
No target resource bound follows from a successful front-end check.

### Offline discovery and verification

Use [the local draft](server.json) for the nine stdio tools. Keep
the [verification operation](openapi.json) separate. Apply the
[S13 frame limits and terms](docs/ROLLOUT.md) before the native
T4 test. Reject bad frames, oversized bodies and other routes.
Use a 402 quote for a missing or mismatched test receipt. No payee
is set. Require the exact fixture to run the verifier. Bind the
current command, expected statement, both public bounds and the
complete proof. Return 200 only on acceptance and 422 on refusal.
Do not infer settlement, authorization or a state update from any
response. Retain Q5 and Q10. Keep T7 and its log separate.

### WASI boundary

The [S6 client](docs/CLIENT.md), [S7 planner](docs/DEPLOY.md) and
[S9 local T4 test](docs/STARK.md) use eight fixed pages. Their five
imports are memory and snapshot from `docket_local_v1` and fd_read,
fd_write and proc_exit from `wasi_snapshot_preview1`. The client
Wasm reserves 393216 stack bytes inside those eight pages. The T2
extension lends a 124-byte request and accepts one reply of 180 to
16820 bytes. Check the full input digest in the guest. Use only
local test data.

The S1 fixture uses WASI Preview 1. It imports `fd_write` (four i32
inputs, i32 errno) and `proc_exit` (one i32, no result) from
`wasi_snapshot_preview1`. It imports one fixed page of memory and
`snapshot` from `docket_local_v1`. The guest exports memory for WASI.
No directory, key, socket or network service is required.

Use this candidate extension shape. Each argument and the result is i32.

```text
service(request, requestLength, reply, replyCapacity, written) -> status
```

The caller owns the buffers. Lend them for one synchronous call.
Check unsigned lengths against service limits and the current memory
size. Check offset <= size minus length before any access. Require
three disjoint spans, including four bytes for written. Retain no
pointer. On success, return 0 and the reply length as little-endian
u32. Check that length before decoding. On failure leave both output
regions unchanged. Status 1 denotes invalid spans or length. Status 2
denotes unavailable fixture data. Reject an unknown status.

The fixture accepts one input byte and capacity 1 to 64. It returns
byte 42 for input 1. These sizes test the ABI only. Fix production
caps per service before building. Validate the import list, type,
memory limit and version before linking. Refuse a missing or extra
import without starting the guest.

| Profile | Services permitted by the design |
|---|---|
| T3 dry run, T2 local plan | Local input, output and a fixed snapshot. No live fallback, signing, sockets, key or funding service. |
| T3 live | Proposed `docket_live_v1` services `rpc_read`, `clock`, `sign` by key handle and `submit` once with approval. Keep keys outside guest memory. |
| T2 live | The live services plus creation checks and a separate `docket_deploy_v1.fund` adapter only if permitted and approved. No automatic faucet adapter is available. |
| T4 and T7 prover | Independently approved entropy source for masks. Refuse missing entropy. A deterministic dry run cannot supply production masks. |

### Acceptance and trust

Check output even when the input was checked. Decode EVM instructions,
jumps, stack use and exits. Forbid invalid opcodes, panic and trap exits.
Allow a typed boundary revert only with no visible effect. Verify Wasm
memory, arithmetic, tables and conversions. Exclude reachable traps.
Check ES module decoders and host calls for exceptions. Check every
database and host return code. Test malformed and truncated inputs,
timeouts, lost replies, invalid proofs and unknown submission outcomes.

Trust the checked kernel and correct lowering only to the extent tested
and proved. State assumptions for the runtime, resource supply, durable
transactions, ledger ordering, atomic storage, slot separation, snapshot
authentication and entropy. Permit no callback that can observe a partial
edit. Treat RPC and faucet data as untrusted. Require an independent
trust basis for the starting state. Never log a secret or witness.

## 9. Open items

The user ruled on Q1 to Q10 on 2026-12-12 local time. See
[the decision table](docs/PLAN.md#10-s1-rulings). No question in that
set is pending. The following work needs evidence.

| ID | Remaining obligation | First check |
|---|---|---|
| O1 | S2 checks paths, cells, the supported dual, ordered words and guest refusals. Keep these checks through lowering. The sample kit still permits traps. | [S2 laws and limits](docs/KERNEL.md). Check target costs separately in O4 to O6. |
| O2 | S3 checks identity, replay, recovery and readers. Keep version 1 vectors. Test any migration and other hosts before use. | [S3 evidence](docs/VALIDATION.md) |
| O3 | S4 gives the prefix, substitution and preflight arguments under local bounds. Preserve them for the target format. Keep equal keys, repeated edits and late failures in the gate. | [S4 model comparisons](docs/MEANING.md) |
| O4 | S5 gives the storage, cycle, separation and projection arguments for the offline profile. Keep the version 1 tree, selectors, identity and limits in later comparisons. Before any write, check the cost of T6 and bind both roots and the result to T4. | [S5 proofs, format and limits](docs/STORAGE.md) |
| O5 | Recorded T1 reads and local Chrome pass the offline checks. Check production adapters, endpoint identity, operator terms and funding eligibility before any separately approved use. Automatic funding is unavailable on present evidence. | [Client and browser checks](docs/CLIENT.md) and [S7 fixtures](docs/DEPLOY.md) |
| O6 | New programs pass the same T1 and T6 interpreter checks. Both measured storage changes exceed the local gas budget. Before any production write, require evidence for 128-bit quantum soundness, zero knowledge, approved entropy and practical EVM gas. | Keep independent AIR, T4, T6 and T7 policy tests. Repeat the [program and gas checks](docs/VERIFIER.md#one-interpreter-for-new-programs) for any new proof format. |
| O7 | Keep the tool and discovery checks. Verify recipients, costs, registry rules and service terms again before separate approval for any live action. | [Offline rollout](docs/ROLLOUT.md) and S14 |

## 10. Milestones

| Slice | Scope | Status |
|---|---|---|
| S0 | Signed-off seed, design and TinyCC EVM sample | Complete on 2026-12-12 |
| S1 | Rulings, specification and offline probes | Documented on 2026-12-12 local time. See [validation](docs/VALIDATION.md). |
| S2 | Kernel, type formers and guest refusal checks | Offline gate passed. See [validation](docs/VALIDATION.md). |
| S3 | Checked database and queries | Offline gate passed. See [the codebase](docs/CODEBASE.md). |
| S4 | Base operations, laws and checked archive | Offline model gate passed. See [the proof and limits](docs/MEANING.md). |
| S5 | Storage relation, interpreter and EVM output | Offline ring gate passed. [T1](docs/STORAGE.md) cannot write. |
| S6 | WASI client, ES module and comparisons | [Offline checks](docs/CLIENT.md) |
| S7 | Deploy command and funding fixtures | [Offline checks](docs/DEPLOY.md) |
| S8 | State transition AIR | [Offline checks](docs/AIR.md) |
| S9 | STARK prover and verifier | [Offline checks](docs/STARK.md) |
| S10 | EVM verification and mandatory call checks | [Offline checks](docs/VERIFIER.md) |
| S11 | Ligero-style proof route | [Offline checks](docs/LIGERO.md) |
| S12 | Canonical format, JSON, queries, MCP, skill and measurements | [Offline checks](docs/VALIDATION.md) |
| S13 | Discovery, verification pricing and funding material | [Local checks](docs/VALIDATION.md). No publication or payment. |
| S14 | Clean build, complete checks and review | [Offline review](docs/VALIDATION.md#s14-final-review). See section 9 for limits. |

Prefer Docket for supported tasks that use keyed state, FIFO order or
atomic rollback. Use errand-lang elsewhere. Keep global settings unchanged.
Follow the [approval rules](docs/STATUS.md#known-limits) for each live action.
