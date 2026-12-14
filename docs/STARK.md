# S9 offline T4

This is a test protocol. Do not accept it for a write. One random
query has high error. A party that tries many commitments can select
a favorable query. There is no production entropy source. No proof
of quantum soundness or quantum zero knowledge is available.

Use `make check-stark`. The native test builds synthetic calls and
reads the common S6 corpus. It checks the complete client result and
an S8 witness with the independent evaluator. Neither T4 algorithm
calls that evaluator. The [JS test](../test/stark.test.mjs) uses
the same C prover and verifier in the client Wasm. The offline proof
stream can be large. Keep all fixtures local. Never log real states,
seeds or intermediate values.

## Public boundary and relation

See [AIR](AIR.md) and [SPEC section 7](../SPEC.md). The verifier
takes the exact current call and expected 13-field statement. Decode
both, recover the typed answer, and require byte equality after
air_frame. Use the actual wrapper selector in DKP. The caller must
authenticate the current record, root and proposed public result
independently. No proof certifies an RPC, encoding, key, signature,
transaction, receipt or chain. Verification requires no snapshot.

There is one interpreter for all programs. The [constraint builder](../src/stark_air.inc)
uses the public ROM. It specializes the S8 blocks by substitution.
There is no prover input for the instruction, active set, mask
locations, gate count or final selector. Each product that cannot be
computed by a linear expression has a fresh witness column. Require
a bit b by b*b=b. Use y+a(x-y) for selection, including bit products
and XOR. Check equality by subtraction. A width w subtraction gives
w bits of difference and a borrow bit. Recompose and require
x+2^w*borrow=difference+y+carry. This selects the unsigned order
because the entire integer range is smaller than p. Use four such
steps for key order. Counters and addresses use ten bits.

The prover and verifier agree on public padding bounds R and C for
rank and cell prefixes. Here C is a proof dimension, distinct from
queue capacity. They are in 0 to 128 and 0 to 256 respectively.
Use the full bounds to cover any S8 image. A smaller public bound
discloses a restriction on possible images. Fix bounds independently
of secrets. Enforce absence outside these prefixes on both selected
images. Internal work can go outside either prefix. Use the complete
working array and all reachable ranks. Each public put can extend
the initial rank bound by one up to 128. No other operation can do so.

- Check the initial prefix order, absent data, counters and every
  live cell. Use the exact empty image when the public root equals
  its independently computed commitment. This optimization assumes
  binding of the tree. For an empty end require all lanes zero.
- Propagate a bit from instruction zero along the selected forward
  edges. Each child has one parent. The decoder determines its depth
  and absolute binder indices. Keep every earlier binder and write
  the new slot only on a selected edge. Thus the selected operation
  and arguments are the S8 one-hot choice and input row. Inactive
  rows have zero advice by substitution and leave all carry intact.
  Require one termination and no edge into padding or past the end.
- Read the unique hit before shifting a suffix. Save the previous
  old rank for a right shift. A left shift reads the next old rank.
  A queue request reads or changes its selected index only. Subtract
  the public capacity once on wrap. Enforce resource limits separately
  from the first failed guard. A return selects its tag and data.
  A stop has no successor. Check its reason, select the entire start
  image by construction and require equal roots.
- The [tree code](../src/stark_tree.inc) reduces all 512 leaves using
  a stack. For each absent subtree use the correct empty hash for
  that level. At each other node select the hash of its addressed
  children or the empty hash by a constrained live bit. Check all
  private input limbs by bit decomposition. Apply the S8 Keccak
  equations in place, including both DS blocks. All digest lanes
  contribute to the next node or the final public comparison. This
  binds untouched siblings, presence, key order, count and head.
  A tentative image never reaches storage. These are the operations
  on PDF pages 1 to 8 with Q5 admission. Keep reference abort separate.

## Polynomial protocol

All field bytes are canonical 32-byte big-endian integers below
p = 2^251 + 17 times 2^192 + 1. Reject larger encodings. Use base
field arithmetic and radix 2^32 Montgomery reduction internally.
The evaluation domain consists of powers 0 through 7 of
3^((p-1)/8). Check order eight. No extension is needed for the
domain or the quadratic identities. An extension alone cannot
repair the small query count.

Use one trace point at X=0 and a wide row. Give each private wire
a separate degree-one column W=v+mX. Public constants have slope
zero. Seal all columns together at each domain point. The last two
columns U and D have random intercepts and slopes. The proof opens
one entire masked row. It has linear size in the circuit width.

After the Merkle root derive independent field challenges alpha
and beta. Combine constraint residuals in order by Horner evaluation
at alpha, starting with zero. Add X U(X). All products have degree
at most two. A satisfied row has zero constant coefficient. Send
the two coefficients of its quotient by X in increasing order.
At the query x require the residual plus x U(x) to equal x times
the claimed quotient evaluated at x.

Batch all columns in order by Horner evaluation at beta, with D
last. Send all eight batch evaluations as a binding first FRI
message. Draw gamma. Fold each opposite pair B(x), B(-x) to

    (B(x)+B(-x))/2 + gamma (B(x)-B(-x))/(2x).

Send the final constant. Check the same value for every pair by
cross multiplication. This single fold tests degree at most one.
Draw the opening index after this value. Compare the opened row
batch with the committed batch at that point. Check the authentication
path, the quotient equation and exact EOF. The verifier streams
the row and accumulates both evaluations as it emits the equations.

## Wire bytes and domains

The [protocol](../src/stark_fri.inc) uses the following concatenation.
All integers are big-endian. Omit no leading zeros.

| Offset | Bytes |
| --- | --- |
| 0 | 44 4b 04 01 01 in hex, one byte R, two bytes C |
| 8 | 48-byte trace Merkle root |
| 56 | Two quotient coefficients |
| 120 | Eight batch evaluations |
| 376 | Fold constant |
| 408 | 48-byte salt for the selected leaf |
| 456 | Three 48-byte siblings, from the leaf up |
| 600 | One field per private column, then U and D |

Use pure Keccak-384. Write H(t,i,data) for hashing ASCII DKT4,
byte 1, byte t, four-byte i and data. Concatenate the indicated
fixed-width fields. The context is H(1,statement size,header bytes
0 to 7 followed by the full statement). The fixture key is
H(2,0,context followed by 48 seed bytes). Salt j is H(10,j,key).
Hash leaf j with H(4,j,context followed by salt and fields).
Number the root 1, its children 2 and 3 and leaves 8 to 15. Hash
each parent i with H(5,i,left followed by right).

For sample(t,h,id), use H(t,i,h followed by the eight-byte id).
Take the first 32 bytes, clear the high nibble and reject values
at least p. Try i from 0 to 255 then fail. Draw masks with t=3,
h=key and successive ids from zero. Draw the two extra intercepts
immediately before their slopes. Keep this order across all passes.
The base is H(6,0,context followed by root). Use sample(6,base,1)
and sample(7,base,2) for alpha and beta. Reject zero for either.
Use H(8,0,base followed by bytes 56 through 375) as f. Use
sample(8,f,0) for gamma. Select the low three bits of the first
byte of H(9,0,f followed by the final constant).

## Host boundary

Keep the version 1 command, five imports and eight fixed pages. The
client Wasm reserves 393216 stack bytes inside 524288 memory bytes.
For the separate T4 fixture test supply exactly ASCII DKT, byte 1
and one mode byte on stdin. Read the expected command and statement
from local fd 3, each with a two-byte length. Append one byte R and
two bytes C. For mode 0 append the proof. For mode 1 append the
48-byte test seed and supply the matching private snapshot through
the existing service. Mode 1 writes only a proof to local fd 4.
Mode 2 refuses production use even with test bytes. Never reuse a
deterministic seed for real data. Independent approval and a fresh
source are necessary before any production use. The C fixture API
also rejects noncanonical unused lanes, bad ranges and mismatched
roots before writing proof bytes. Discard partial output on error.
The one status byte on stdout gives 0 on local success, 139 for
invalid proof input, 140 for unavailable entropy, 141 for a proof
write failure or 142 for a bad range. Keep client diagnostics for
other host errors. A successful local status gives no writer result.
[T6](VERIFIER.md) must verify T4 for each possible writer. The client
Wasm contains neither T6 nor [T7](LIGERO.md). Use the separate offline
tests for these routes. Never use T7 to release a writer result.

## Limits of the argument

Suppose the hash binds the committed rows and the challenges are
independent uniform coins. For actual degree-one columns and one
false trace constraint among L residuals, cancellation at zero
costs at most (L-1)/(p-1) by the polynomial root bound. Otherwise
a false degree-two identity can pass on at most two of eight points.
A batch of M columns outside the linear code can cancel a fixed
nonzero parity check with probability at most (M-1)/(p-1). For a
nonlinear batch, agreement of all FRI folds requires a particular
gamma or is impossible. A dishonest linear batch can differ from
the actual batch on only one symbol. One query can miss that symbol
with probability 7/8. Even an honest low-degree test does not make
this a small error. A conservative interactive error bound uses 7/8
plus the two cancellation terms, 1/p and hash failures, capped at
one. This is no bound for an adversary that can retry Fiat-Shamir
messages. Grinding is cheap. Treat all fixture proofs as untrusted.

For a fixed nonzero opening, uniform independent slopes hide the
wire values. Given that opening, the remaining free intercept of U
masks the one free quotient coefficient. D masks the remaining free
coefficient of the batch. The fold adds no independent observation.
This calculation presumes fresh private randomness and hiding of
unopened commitments. It gives no simulator for the adaptive hash
transcript. Deterministic test seeds provide no secrecy. Public
bounds, calls, outputs and observable costs remain visible.

Binding needs collision and second-preimage resistance for the
state and transcript hashes and the program identity. The mask
generator needs pseudorandomness. A quantum prover can query a hash
in superposition and search for favorable transcripts. No quantum
random oracle extraction, query loss or combined noninteractive
error bound has been proved here. A quantum verifier requires a
simulation argument with quantum side information and oracle access.
There is none here. The 128-bit quantum goal is unmet. Neither the
prime nor the digests nor finite tests establish a security level.
