# S2 kernel and proof boundaries

Use `make check-front` for the Docket driver and its tests. The driver
loads [the kernel](../domain/kernel.lang) before each guest file. It
checks a declaration before it adds the name to the available definitions.
It has no target writer. See [validation](VALIDATION.md) for the complete
gate and [SPEC sections 3 and 4](../SPEC.md#3-type-formers) for the rules.

## Types and paths

For PDF pages 1 and 4, `Opt A` is `Sum Unit A`. The two cases are
`inl unit` and `inr a`. The kit has specialized terms `none` and
`some a` of type `Option A`. The maps `toOpt` and `fromOpt` exchange
the corresponding cases. Each composite gives the original constructor
and argument. These cases exhaust both types since Unit has one point.
Similarly, `Product A B` is `Sigma (x : A) B`. The second type is
constant in x. The maps `toProduct` and `fromProduct` preserve the two
components of `pair` and `pack`. Induction on the pair gives the two
identities. [The conversion laws](../test/s2/derived.lang) check both
composites on the constructors for arbitrary small types.

The checker compares both ends of a path in their respective types.
A line can depend on the interval variable. In a system, each branch
must have the required type on its face and agree with the other
branches on intersections. Composition also checks the base. A free
interval name cannot stand for an endpoint. A proof by `refl` requires
conversion. Failed evaluations do not give equal values.

For PDF page 2, `Trunc1 A` has a point for each a and a line from each
point to each other point. To define `truncRec A B p f`, supply
`p : (x y : B) -> Path B x y` and `f : A -> B`. The point method is
f. The line method takes **arbitrary** x and y in B to `p x y`.
Its two faces are x and y. Returning x on the entire interval fails
at the other end. The underlying fold requires this method even for
a constant map. There is no guest projection from the truncation. The
driver also refuses to print a normal form that contains its witness.
This prevents inspection through that command. Source files are public
inputs to the checker. Truncation gives no confidentiality guarantee.

The trusted signature check tests the generators, normalized field
types, uniform recursion, path fields, results and faces. A raw cons
with a parameter and a recursive field fails the single field rule.
For the supported dual, require one observation of the parameter and
guard the next state. A step can be direct or have a Unit label.
The tests install signatures through the host checker. Guests cannot
install a family or a dual. The current kernel does not provide a
general contract observation or a new program family.

## Ordered words

These arguments apply to a set A and finite words on A (PDF pages 2
and 3). Write e for `fmUnit`, [a] for `fmEta` and x * y for `fmMul`.
Use the two unit paths, the associativity path and the set cell in
`FreeMon A`. The cell identifies parallel paths. It does not identify
arbitrary words. Define cons by [a] * t.

### Finite sequences

Let S be the set of finite sequences of elements of A. Its empty
sequence is []. Write ++ for concatenation. Define F from words to S
by sending e to [], [a] to the one element sequence and * to ++.
The left unit follows from the definition of ++. Induction on the first
sequence gives the right unit and associativity. For the induction step,
prefix the same element to both sides of the induction hypothesis.
These paths supply the three methods of the word fold. Since S is a
set, each pair of paths with the same ends agrees. This supplies the
square method.

Define G([]) = e and G(a :: s) = [a] * G(s). First prove
G(s ++ t) = G(s) * G(t) by induction on s. At [] use the inverse
left unit. At a :: s use the induction hypothesis under [a] * and
then inverse associativity. Now check both composites.

1. F(G([])) = []. At a :: s the result is a :: F(G(s)). Apply the
   induction hypothesis to the tail. Thus F after G is the identity.
2. By word induction, G(F(e)) = e and G(F([a])) = [a] * e = [a]
   by the right unit. At x * y use the concatenation lemma and the two
   induction hypotheses. The goal at each word is a path in a set.
   It is a proposition. Thus the proofs agree after transport along
   the unit and associativity paths, and the square has compatible
   faces. This supplies the higher cases. G after F is the identity.

### The implementation with a tail

Write D(w) for `flatten A w`. The checked fold uses the set of
functions from words to words. This is a set by pointwise application
of the set cell, as in `tailsSet`. The monoid operation is composition
with the identity function as unit. Both units and associativity hold
by application. The three [computation laws](../test/s2/words.lang)
give D(e)(t) = t, D([a])(t) = [a] * t and
D(x * y)(t) = D(x)(D(y)(t)).

For every t, D(w)(t) = w * t. Induct on w with t arbitrary.
Use the inverse left unit at e and reflexivity at [a]. For a product,
apply the first hypothesis to D(y)(t), then the second under x *.
Inverse associativity gives (x * y) * t. The path goals are propositions
as above. In particular `rebuild A (flatten A w)` = D(w)(e) = w * e = w.
Also D(w)(t) = G(F(w)) * t by the sequence proof.

Conversely take f in the image of D. Choose w with f = D(w).
Then D(f(e)) = D(D(w)(e)) = D(w) = f by the previous identity.
This is a path of functions, hence independent of the choice since
the function space is a set. If image membership is truncated, eliminate
it into that proposition. No claim is made about functions outside
the image. For example, when A has an element, the constant empty
function cannot have the form t mapped to w * t.

### Observations

Length counts entries of F(w). Lookup at n returns the entry at
position n, starting at zero, or absence if n is at least the length.
Split at n returns G of the first n entries and G of the remainder.
It returns absence only if n exceeds the length. This split at a
position differs from removal of the first item in SPEC section 6.

Each unit inserts an empty segment. Associativity changes only the
grouping of three consecutive segments. The sequence proof therefore
gives identical lengths, entries and cuts on both sides. The result
types are sets. For lookup the driver restricts the element type to
Nat, U256, Unit, Flag or Fin. For split the components are words, which
have the set cell. Parallel paths in each result type agree, so each
observation respects the square. There is no exchange or deletion of
duplicate occurrences.

The evaluator walks the segments in order. It can use the same order
inside a unit or associativity line. A neutral word or an open square
can block reduction. Keep the operation until substitution selects a
face. In particular the evaluator cannot choose one of two open paths
by position in the signature. [The view laws](../test/s2/word-views.lang)
include both ends of a cut, repeated entries and a square with variable
paths. The compiler checks these laws and the fold methods. The general
induction arguments above are mathematical proofs in this document.

## Reply binders and substitution

For PDF pages 1 and 4, [the prefix checker](../src/front/program.c)
checks a finite syntax tree. Each span includes its own size and tag.
Tags 0 through 9 mean pure, get, put, erase, enq, deq, peek, size,
case and abort. Refuse abort in any arm. Bit 7 of a request tag can
require a free key for put or space for enq. Other requests cannot
have this bit. An argument below 128 denotes a binder. Literal 128
is unit. Literals 129 and 130 each take 32 bytes in big-endian order
for a natural and an opaque value respectively. This format is local
to S2. The program, result type and successful judgment determine the
typed input. The host repeats validation before a reply can be used.

Write G,Y for a context extended by its newest binder. A substitution
from G into H assigns to each index in G a value expression of the
declared type in H. Here are the preservation and evaluation arguments
for the supported syntax.

1. Weakening under a fresh binder increments each free index by one.
   It preserves literals. The old slot for i at depth d is d - 1 - i.
   At depth d + 1 the slot for i + 1 is the same. Thus the type and
   value are unchanged. Under a local binder keep its index zero and
   apply weakening only to the old context.
2. Lift a substitution under Y by mapping zero to zero and i + 1 to
   the weakened image of i. This preserves all types by step 1. For an
   environment in H, evaluate each image to obtain an environment in G.
   Evaluation of a substituted literal or index in the first environment
   equals evaluation of the original expression in the second. After
   extension by y the lifted substitution gives the second environment
   extended by that same y, by the zero and successor cases.
3. Induct on the tree. Pure uses the expression equality. In a call,
   substitution preserves the arguments and hence the request and its
   reply type Y. On a successful reply y, apply the hypothesis to the
   body under the lifted substitution. A stop has no body to evaluate.
   For a case the scrutinee has the same tag and payload. Use the
   original substitution for the none arm. Lift it by the payload
   type for the some arm. Both arms must check at the same result type.
   Thus typing, the selected requests and the result agree. Each
   recursive use has a strictly smaller span.

In particular binding a reply is substitution of its value for zero
with the older indices shifted down. The environment implements this
without rewriting bytes or enumerating replies. Option replies can be
values in this argument even though there is no option literal tag.
Substitution is on typed syntax with values. Any export of a new prefix
must check its spans, literal forms and limits again.

The static node count includes both arms. The write flag is the union
of all possible edits, including deq and erase even when they do
nothing. A private tape supplies the expected requests, answers and
condition outcomes. Only a conditional put can stop with `Occupied`.
Only a bounded enqueue can stop with `Full`. A stop has no payload or
later reply. It discards the complete tentative edit count. No operation
here writes state. The [S4 model](MEANING.md) checks the actual
conditions and the private overlay against a separate PDF run. Only
the reference judgment admits an abort. The guest check still rejects it.

## Host limits

The guest file limit is 1 MiB. The driver sets a 1 GiB arena limit.
The checker and evaluator have depth limits of 2000. Evaluation uses
20000000 fuel units during checking and a fresh allowance for an entry.
Entries have up to 32 scalar arguments. Nat has 64 bits here. U256
has 256 bits. A prefix has at most 255 bytes and 64 active binders.
Its natural literals use 256 bits independently of host Nat.

A numeric fold count must reduce during checking to a number from
0 through 1024. The checker records the work in the syntax, including
earlier definitions, and charges the step at each iteration. It also
counts actual numeric iterations during checking of each definition
and during entry evaluation. Each limit is 1048576. A word can have
at most 65535 expanded constructor nodes. Count a shared subtree at
each use. Traversal has its own limit of 65535 visits. A depth, fuel
or allocation limit can apply first.

Checking opens closures on fresh variables and checks the resulting
normal forms. It cannot predict all work after substitution. A neutral
operation can require further checks on an actual argument. A host
refusal gives no guest result. These limits do not establish bounds on
gas, storage, proof size or any target. Require those bounds before
target emission. Q10 also requires T6 verification for every possible
writer, including a direct primitive. There is no write-capable Docket
deployment.
