# S4 transaction meaning

Use `make check-model`. It checks the [Docket laws](../domain/meaning.lang),
the [policy paths](../test/s4/policy.lang), two negative controls and
the [C comparisons](../test/s4tool.c). Use `make check` for the full gate.
The [model API](../src/model.h) accepts values in memory. It has no
persistent store, target code, proof verifier or network operation.

The page numbers refer to the [design PDF](../design/denotational-design-map-queue.pdf).
The general arguments below are written proofs. S1 checked the source
proofs in `ContractCollections.agda` and `Circular.agda`. Docket checks
its own paths. The C tests compare implementations on finite inputs.
None of these checks verifies generated code for a target.

## Map and queue

On page 2, a cover of f contains every key at which f can be present.
A position in the word gives a prefix, the key and a suffix. Conversely,
flatten that decomposition to obtain a position. Thus `Member` suffices
for the finite cover. See [the word proof](KERNEL.md#ordered-words).
The empty word covers the constant absent answer. To edit at k, add k
to the front of the old cover. At an equal key use that first position.
At any other key shift an old position by one or keep its old absence
path. Truncate the result. The target support is a proposition, so this
construction descends through truncation. It also works for erasure.

A pointwise path gives a path of functions by interval abstraction.
The cover type varies along it. In `supportLine`, transport the first
witness along the partial line up to i. At zero it stays fixed. At one
use the squash path from the transported proof to the second proof.
Composition fills the two faces. Pair the function with this line to
get `lawMapExt`. Evaluation at each key gives the converse. Cover order,
obsolete positions and duplicate positions cannot affect an answer.

For each key x, equality with k selects the new option. Inequality
selects the old answer. This proves hit and miss. For two edits at k
the same decision selects the last option or the original answer.
For edits at distinct k and j, split x into k, j and all other keys.
Both orders give the same answer in each case. Apply map extensionality
for shadow and commute. No comparison of values is needed for an edit.
The Docket request equations use the answer projection. The cover
argument supplies finite support for each such edit from a finite map.

The C map lists the active bindings once each. It rejects duplicate
active keys. Erasure removes a binding. A swap with the last binding
preserves every other answer. For equal counts, an equal match for
each key in the first map exhausts the second by uniqueness. Outside
the two supports both maps give absence. These facts justify the map
test in `model_equal`. It uses equality of values to compare states.

On page 3, flatten a word in order. Empty splits into absence and the
empty word. A nonempty word splits into its first item and its tail.
Appending one singleton to empty gives that item and an empty tail.
Appending to a nonempty word keeps the head and appends to the tail.
This also proves the result for two equal items. Induct on a batch of
items. At zero use right unit. At a successor append one singleton,
apply the hypothesis to the rest, then use associativity. Thus the
result of successive pushes is the old word followed by the batch.

For queue extensionality, assume equal observations at all positions.
Induct on the first sequence. At empty the other must be empty since
position zero is absent. At a head, position zero forces a head on the
other side with the same item. Apply the hypothesis to the tails using
the observations at successor positions. Prefix the equal heads.
Transfer the equality back to words by the inverse laws in the kernel
notes. Applying each observation gives the converse. The C comparison
therefore needs only the lengths and all items below the common length.
Different lengths already disagree at the shorter length. The path
`lawQueueExtTwo` checks reconstruction for two arbitrary items on each
side. For `probe n`, zero means peek. A successor removes once and
uses the induction hypothesis on the tail. Removal from empty still
succeeds. Thus the final reply is the observation at n. The final
word omits the first n items, or is empty if there were fewer.

## Requests and continuations

Use the seven rows in [SPEC section 6](../SPEC.md#6-core-operations)
for pages 1 and 4. Get, peek and size preserve both components. Put
and erase replace one answer and leave the queue fixed. Enqueue and
dequeue use only the queue and leave all answers fixed. Thus an
independent map step and queue step see the same inputs in either
order. Each result component is the result of its own step. Pair the
two replies in the original order. This proves separation. It does
not permit a step to move before the reply that supplies its argument.

The [prefix judgment](../src/front/program.c) checks both arms and
requires a whole root span. A leaf consumes exactly its tag and value,
or only the tag for reference abort, after the length byte. Literal
width and request arity fix the start of each child. The first child
of a case determines the start of the second. The end checks exclude
a suffix or overlap. Thus decoding is unique by induction on span.
Conversely, encode well-typed children first. Prefix each node by its
length, tag and operands. The same induction proves that validation
recovers its type and children when all sizes, indices and depths fit.
An option value can come from a binder. It has no literal encoding.

Use the [substitution proof](KERNEL.md#reply-binders-and-substitution).
For a context of length d, relate reference slot i to preflight slot
d - 1 - i. At a literal both decoders give the same scalar by the
big-endian byte weights. At a variable the relation gives its value.
Push a reply at the front in the reference and at the end in preflight.
Index zero now gives the reply. At i + 1 both give the previous i.
This is the lifted substitution under a call or a some arm. The none
arm does not extend the context. Both select the same subterm. Induct
on the strict child span to obtain the continuation law for each
successful request. A stop has no continuation. Neither evaluator
stores a function or enumerates a reply type.

## Whole-transaction refinement

Take a checked input and one valid start state s. Use a separate output
object. Keep the inputs fixed during the call. The [reference](../src/reference.c)
interprets a guarded put as a lookup followed by abort on presence or
put on absence. A bounded enqueue aborts at capacity. It runs on a
private copy. Apply finish once, at the outer boundary. Literal abort
is also available in this judgment. It cannot pass the executable
judgment, even in an arm the current input does not select.

The [preflight](../src/preflight.c) keeps the following invariant
before each selected node.

1. The newest edit at k gives the current answer, including absence.
   With no such edit, use s at k. The count is the size of this support.
2. Drop the first `taken` items from the initial queue followed by all
   pushes. The remaining sequence is the current queue. Its length is
   the original length plus pushes minus removals.
3. Those two components equal the current private reference state.
   Both contexts supply equal values. The start state has not changed.

Initially the logs and context are empty. Use induction on the
remaining tree, with arbitrary related contexts and states. Get reads
the answer in item 1. A put on absence increments the count. A
replacement preserves it. An erase decrements it only on presence.
Appending this edit overrides exactly one answer. A guarded put on
presence stops with `Occupied` before appending. This test includes
every prior edit at the same key, however the key was computed.

Size uses item 2. Peek and dequeue read the first remaining item, if
any, from the old word or the pushes. Only nonempty dequeue increases
`taken`. Thus subtraction is safe. A push at public capacity stops
with `Full` before appending. Every bounded enqueue must have the
guard. Otherwise append at the end. No other step changes the sequence.
The continuation argument above applies on each success. A case
preserves the state and uses the corresponding arm.

At pure, replay the map edits in order once into the candidate. By
induction on the edits, this produces precisely the answers in item 1.
Copy the suffix in item 2. The candidate and reply therefore equal
the reference success. Only this branch calls `collect`. On either
stop discard the entire log. No tentative edit, reply or callback
escapes. Finish in the reference restores s after its matching abort.
Thus projecting `Ok x` to `some x` and each stop to `none` gives
the same reply and final state. The two tests above determine the
reason of the first stop before projection. Rejection and host limits
are outside this result. Preflight returns a proposal only. There is
no operation here that publishes even a successful proposal.

On page 7, empty dequeue returns a successful empty option before
any key test. With a head a, a free key accepts f(a) and leaves the
tail. An occupied key stops and restores the initial queue and map.
The Docket paths `lawFreeView` and `lawBusyView` vary the decomposition
of the queue and the lookup along their supplied paths for arbitrary
old answers, remaining word and checked Nat function f. The C builder
uses identity only when the types agree. The some arm has the item
at zero. After put, index two recovers the original option. On page
8, apply the push argument above even after earlier changes to both
components. The physical cycle is outside S4.

## Policy and limits

A direct primitive builds a single call and returns its reply. The
checker takes the union of possible writes over both arms and every
continuation. By structural induction a term with no such bit can
execute only reads, case and return. The proof-free entry `model_read`
checks this classification before it examines the state. Put, erase,
enqueue and dequeue require T6 even on a predicted stop, empty removal,
absent erase, identical replacement or unchanged result. Q10 requires
T6 verification of T4 for any such entry. The S4 entry has no verifier.
It refuses all possible writers. See [S10](VERIFIER.md) for the separate
verified ring. A diagnostic or rejected program cannot authorize a write.

The C model uses the S2 limits of 255 bytes and 64 binders. Each
request extends the context, so each log needs at most 64 entries.
The host permits 128 active keys and 128 items at each step. It checks
the public limit first. A host limit gives `MODEL_LIMIT`. It cannot
give a reference abort or a public stop. Zero capacity is invalid for
a bounded profile. Unbounded mode uses zero in the unused field.
Each key, value and item uses 256 bits and a separate sort. The local
C builder has no conversion between sorts. Guest Nat still has the
[S2 limits](KERNEL.md#host-limits). These are local comparisons only.
Raw storage, target limits, gas and proof verification remain open.
