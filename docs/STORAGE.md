# S5 storage and EVM checks

Use `make check-storage`. Use `make check` to include the front end,
codebase, S4 comparisons and sample kit. Run `build/docket-evm 010 2`
to write an offline JSON bundle to standard output. The three bits
select K, V and A. Zero means Nat. One means bytes32. The last
argument is the public ring capacity in decimal, from 1 to 128.
The bundle contains creation and runtime hex, their Keccak-256
digests, the ABI, instance, empty root and limits. Check the exit
status before use. There is no submission command.

The ABI lists all three result tags. Only Ok can leave the runtime
as a result in this profile. A writer has no proof field and cannot
return any of the three. A refusal is a one-byte revert. In particular,
an enqueue on a full ring needs T6 even though its private result is
Full. A proof-free view can fail the input or snapshot checks.

[The guest laws](../domain/storage.lang) check the certification
argument for arbitrary types, the codec and uniqueness steps, and
small storage computations. [The entry laws](../test/s5/entry.lang)
check the two stops and the policy. The proofs by induction below
are written proofs. See the [S4 proof](MEANING.md) for finite support,
word equality, continuations and preflight. The tests compare finite
runs. The checker does not prove the C implementation or EVM semantics.

## Representation (PDF pages 5 and 8)

Take a codec with d(e(x)) = x. On absence, both lifts return absence.
On presence, apply some to the given path. This proves the lifted
round trip, including a zero payload. For the selected sorts store
the 32 bytes in order. The byte at offset 31-i is the coefficient of
256^i in the unsigned value. Splitting each limb into eight such
bytes and joining at disjoint bit positions are inverse in each
direction. All bit patterns are valid. The instance fixes the sort.

For a head h, put j(i) = h+i in the linear model. On a cycle put
j(i) = sigma^i(h). Define scan of zero cells to give the empty word.
For a successor count, require a present head. Decode it, scan one
fewer at the next head and prefix the result. A hole fails the scan.
Induct on the count. At zero, Live requires the empty word. At a
successor its head equation supplies exactly the decoded first
element. Apply the hypothesis to its tail witness. Thus scan succeeds
with the represented word and n is its length. Conversely a successful
scan constructs Live by the same cases. This proves scanLaw, sizeLaw
and countLaw. Pair Live with pointwise entry agreement to obtain Rep.

Two representations of the same raw store have equal answers at
each key by the decoded entry. Apply map extensionality. Their queue
words both equal the scan. Reverse the first path and compose with
the second as in lawDetermined. Pair the paths. The length bound on
a bounded word is a proposition. This gives determined. Conversely
encode each answer, put the encoded ith item at j(i) and set n to
the length. Use absence elsewhere. The positions are distinct by
the argument below. Induction on the word with arbitrary head and
the lifted round trip give Live and entry agreement. Pair the raw
store with the input state and this witness. Projection to the state
is the identity (sectionLaw). In particular the zero head, zero count
and absent slot families represent the empty pair (deployed).

For linear storage, h+n is greater than h+i for each i<n. Thus the
new end write preserves the old Live equations and adds the last
equation by round trip (extendLive). After removal, all tail indices
are greater than h. Clearing h preserves their equations (clearBefore).
In a ring take h<C and positive C. For i at most C return h+i if
i<C-h, else i-(C-h). Each result is in range. This equals addition
modulo C without overflowing. At C the result is h. A positive
smaller i cannot give h in either branch. If j(i) = j(k) with
i<k<C, the cycle returns to j(i) after k-i steps, a contradiction.
Thus j(n) is fresh for n<C (appendSlot). For n<=C none of the tail
offsets returns to the head (clear). The count equation gives
n<C exactly when the word has space (gateLaw). Use the same argument
for every new head. The empty case needs no head read.

## Execute and the two projections (PDF pages 5 to 8)

Fix related states. Get returns the common answer. At the key of
a put or erase the lifted round trip gives the new answer. At
every other key the old path applies. These operations preserve
the entire queue representation. Size returns the common length.
Empty peek and removal both succeed with absence and unchanged
state. Otherwise the head path gives the same item. Peek preserves
all slots. Removal clears that cell and moves the head once. The
tail witness follows from clearBefore or clear. Enqueue at room uses
extendLive or appendSlot. At capacity both reference runs fail by
gateLaw. All queue cases keep every entry. This proves square for
execute and meaning, and for perform and bounded.

Let Agree relate two failures or two successes with one common
reply and related successor states. Induct on the finite program
with arbitrary related inputs. Pure pairs its value with the old
states. Reference abort gives two failures. In a call apply square.
A failure stops both runs. A success supplies the same argument and
a new related pair to the induction hypothesis. A case takes the
same arm and extends both environments by the same payload if
present. This proves correct. No literal abort passes admission.

For Valid = Sigma r (Sigma s (Rep r s)), write rho and alpha for
the raw and abstract projections. On failure certify returns absence
and the original witness. On success it pairs the common reply in
some with the new witness. On each branch apply finish at the two
original inputs along the two outcome paths. These paths start at
the projected certified pair and end at the two actual finished
runs. Abstract over w and the interval. This is the single path
`lawHom` with the preceding correct proof as its argument. In the
notation of [SPEC](../SPEC.md#6-core-operations) the endpoints are

    w -> (L rho (tx p w), L alpha (tx p w))
    w -> (D execute p (rho w), D meaning p (alpha w)).

Thus equal meanings imply equal replies by application of the
abstract interpreter. Conversely equality of replies for every
reference program gives all map answers by get and all word
observations by probe. Apply map and queue extensionality. This
converse requires all finite probes. It excludes gas, roots,
addresses and fees. No such converse is claimed for a bounded ABI.

For Q5 use one private copy. Initially it represents the snapshot.
By square each selected successful request preserves the relation
to the private abstract state in S4. Reads include every previous
edit. A guarded put sees presence on both sides or on neither.
A bounded push sees the same length on both sides. Thus the first
failed test is the same, with reason Occupied for presence or Full
for capacity. Give it no continuation. Return the entire original
store and root. On success derive the proposal only at pure.
Project Ok to some and each stop to none. This recovers the two
finished runs above, including rollback of all earlier changes.
Invalid input, a hole, a stale root and a resource refusal are
outside Agree. None supplies a result or a write.

In particular archive first removes. Empty returns Ok(none) before
any key test. On presence of a and absence at k it returns Ok(some a)
and stores f(a). At h=7 and n=2 the next head is 8, count is 1 and
cell 7 is vacant. On collision the reference fails and preflight
returns Occupied. Both keep the old binding, both cells, both
counters and all unrelated addresses. The identity builder requires
matching sorts. Preserve this restriction until a total conversion
has been checked.

## Local storage and commitment

The [raw interpreter](../src/storage.c) permits 128 active keys and
128 live items. The local linear fixture has 256 cells and requires
h+n <= 256. It refuses an extension past this endpoint. The abstract
linear proof uses naturals. Repeated push and removal can advance
the head without bound even at length one. T1 refuses linear mode.
The C fixture also accepts rings through 256 to test the separate
host limit. T1 fixes C from 1 through 128.

Number EVM words from zero. Slots 0 to 2 hold used, head and count.
Slots 3 and 4 hold the 48 root bytes with 16 zero pad bytes. XOR
them with the padded empty root for physical storage. This makes
creation require no write. From 5 use two words per entry rank for
key and value. Exactly the first used ranks are present, sorted by
strictly increasing unsigned key. Clear all remaining ranks. From
261 use two words per cell for presence (0 or 1) and payload. Require
zero on absence. The last address is 260+2C. These ranges do not
overlap. No address hash is needed. Search stops at the first key
at least k or at used. Thus absence is distinct from key or value
zero. Shift a suffix right from its end for insertion and left from
its start for removal. Each copy reads an unmodified source. This
preserves the order and values of every other binding. No insertion
at 128 is possible until an erase frees a rank. A resource refusal
is separate from Full. Outside the live window a present cell can
affect the raw root. It cannot affect a reply.

[The tree](../src/commitment.c) uses pure Keccak-384, suffix 01 hex,
rate 104 bytes. Use ASCII domain bytes. All numbers are big-endian.
Use 512 leaves. Ranks 0 to 127 start at leaf zero. Reserve 128 to
255 as empty. Cells start at 256. For a present leaf hash DL,
one byte kind (0 rank or 1 cell), one byte index within the family,
byte 1 and the payload (key and value, or item). Each scalar is
32 bytes. Hash DE for an empty leaf. At heights 1 to 9 hash DN,
one byte height, two bytes of position at that height and the two
full digests in left to right order. For an all-empty subtree use
position 65535. Its parent fixes the side. The root hashes DS,
byte 1, the 36 instance bytes of SPEC section 7, used, head and
count as 32-byte words and the top digest. Position and child order
commit to the entire sorted support and all holes. Equal encodings
give equal digests. Binding unequal encodings requires collision
resistance. No internal node needs an EVM slot in this profile.

C recomputes the whole start tree and checks the supplied root.
It computes the proposed tree after success. The runtime checks the
stored root against the requested root and checks the layout. It
assumes authenticated contract storage. Only empty storage is
reachable from this creation code. Nonempty tests supply fixtures.
The test machine inspects private memory to compare slots and derive
the proposed digest in C. T1 does not recompute the tree on chain.
Keep every writer closed. T6 must verify T4 against the actual
snapshot, program, result and candidate root before a writer can
return even a stop. No proof format or paid service is enabled.

## T1 version 1

Use the selector 444b0100 hex for a program. Add 1 to 7 for get,
put, erase, enq, deq, peek and size in that order. Append the
required 48-byte root. For a direct call append only the scalar
arguments from SPEC. The wrapper builds one request with a return
of local zero. For a program append a result byte (unit, Nat,
bytes32, optional Nat or optional bytes32 numbered from zero) and
one tree. Reject spare bytes, value transfers and unknown tags.
There is no proof field. An appended proof fails framing.

Each node starts with a kind byte and four bytes of payload length.
Kind 0 contains the return expression. Kind 1 contains a request
byte, arguments and a body. Number requests from zero here. Bit 7
requires absence for put and is mandatory for ring enqueue. Reject
it elsewhere. Kind 2 contains an option expression, the none arm
and the some arm. Local expression 0 has a four-byte index. Unit 1
has no payload. Nat 2 and bytes32 3 have 32 bytes each. The first
pass checks every span against its parent end. At a case the first
length sets the split. Save the old end, depth and payload type.
On return restore this prefix and bind the payload for the other
arm. Later bindings never change a lower index in the array.
Every return must have the declared type. This gives a unique parse
by induction on spans. The encoder uses those same lengths and
arities, so parsing after encoding and encoding after parsing retain
each admitted tree. For S4 input a byte expands to at most five.
The reverse statement for the local format requires its own bounds.

Take the union of effects during the first pass. Validate storage
then repeat on the selected path. A binder uses slot depth-1-index
after the range test. By the substitution proof in KERNEL.md this
implements application to the actual reply. Empty and present
options have different tags. The ring sum is at most 255. Subtract
C once if needed. At either stop reload the original slots into
memory. Compute Keccak-256 of DKP, selector, result byte and tree
as the program identity. Use the four bytes of the actual selector.
For a wrapper use the result type and tree of its expanded call.
The selector distinguishes it from the same tree in a program call.
The starting root is a separate input. Keep the instance and version
with this identity. Read-only success returns byte 0 and its
canonical payload. Stop tags 1 and 2 stay private. Revert with one
byte 128 for input, 129 for storage, 130 for required T6, 131 for
a stale root and 132 for a resource limit. No instruction can
publish an edit, log or call. Proof and witness budgets are zero.

### Bounds for the emitted profile

Allow 1536 tree bytes, 128 nodes and 64 binders. Each child consumes
a fresh header. Each saved arm is used once. Each pass visits at
most 128 nodes plus one rejected header. The selected path contains
at most 64 requests. The stack scan checks every edge and join.
Memory below 4096 holds temporaries and the tree. The 96-byte binder
and pending records start at 4096 and 11264. Even 128 pending
records end by 23552. The image starts at 24576 and ends by 41120.
The 45056-byte allowance includes temporary word reads. Length
arithmetic fits 34 bits before rejection. Check each index first.

For a conservative instruction budget, cut the emitted blocks at
loop back edges. Allow 1600 instructions per visited node for
dispatch, arguments, case, environment and fixed request work.
For each selected request allow 129 iterations each of search and
shift at 60 instructions each. Allow two copies of 517 slots at
32 each and three checks of 128 records at 96 each. The remaining
frame, hashing and exit blocks use fewer than 10000. This gives
less than 1800000 instructions. At 10 gas per ordinary instruction
plus 2100 per slot read even on the second copy, memory expansion
through 1408 words, one hash through 1544 bytes, copies and call
data, 24000000 gas covers a call under the kit gas schedule. The
loader copies at most 24576 bytes. Its execution, input and code
deposit also fit this allowance. These bounds assume the stated
cost schedule and sufficient external gas. They are separate from
network policy and future proof costs. The scan and subset machine
are local checks. No node or live network was used.
