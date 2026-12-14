# S8 offline transition checks

Use `make check-air`. This builds the common client fixtures and checks
the [laws](../test/s8/air.lang). TinyCC builds the native
[constraint evaluator](../test/sat.c). No command emits a proof.
The private comparison envelope and all trace columns must stay local.
The public entry for any possible writer still gives 130. This applies
to direct wrappers, unused arms, stops and unchanged images. Only T6
verification of T4 can permit a writer result.

## Public boundary

Use the validated version 1 [call and record](CLIENT.md). Reject a bad
record, shape, type, guard or bound before evaluation. Apply the
[decoder](../src/client.c) again to the public command at each check.
It expands a direct call and hashes DKP, its actual selector, result
sort and expanded tree with Keccak-256. Thus the wrapper and the
equivalent program have separate identities. Check all branches and
derive the effect union. Treat the decoded instructions as public
boundary values. The decoder and the connection to the actual call
are trusted here. There is no witness instruction table.

[Frame](../src/air_input.c) each of these fields with a four-byte
big-endian byte length. Use SPEC section 7 in this order.

1. ASCII DK, byte 4 for T4, byte 1 for the interpreter and byte 1 for
   the constraints are four separate fields.
2. Use the 32-byte chain ID, 20-byte address and 36-byte instance
   including its capacity word.
3. Use the resource profile bytes 01 06 00 80 40 80 80 01 00 02 00 80
   in hex. These give version, tree bytes (two bytes), nodes, depth,
   ranks, live items, cells (two bytes), leaves (two bytes) and rows.
4. Use the 32-byte program ID and the complete typed arguments. The
   latter are the direct payload, possibly empty, or the result sort
   and full tree including all literals. Use all bytes after the root.
5. Use the 48-byte start root, tagged result and 48-byte end root.
   Include the option byte for an optional success. Stops have one
   byte only. Reject any different length or byte.

## Relation

[air_emit](../src/air.c) builds six reusable gate arrays without seeing
a call. Fix the instance and capacity at the boundary. Use the same
blocks across all calls. Each gate has a fresh auxiliary column in
source order. Impose output minus expression equal to zero. REQUIRE_EQ
imposes equality. Constants and permutations are fixed wires. A block
output connects to the corresponding input of the next block. The
evaluator computes the unique auxiliary values in order.

Use the field with modulus 2^251 + 17 times 2^192 + 1. Decode a field
element only below the modulus. A packed lane represents 64 separate
bits in increasing weight order. Require b(b-1)=0 for each bit.
Byte and word inputs supply exactly their bits. An integer flag has
all higher bits zero. Use xy for AND, 1-x for NOT, x+y-2xy for XOR
and y+c(x-y) to choose x over y with bit c. EQ multiplies all
bit equalities. For LT start at zero. From low to high replace the
decision by the right bit at each differing bit. Add with sum bit
x XOR y XOR carry and next carry xy + carry times (x XOR y).
Subtract by complement and initial carry one. Keep 64 bits.
The evaluator packs these polynomials into machine operations.
FIELD_SUM and FIELD_PRODUCT use the [prime arithmetic](../src/air_field.c)
on recomposed small integers. Require high limbs zero on return.
Splitting into auxiliary gates bounds individual products at degree two.

- Check the whole initial layout. Require sorted active ranks, cleared
  vacancies, valid counters and a present cell at every live offset.
  Compare with [storage](STORAGE.md) for the slot equations on PDF
  pages 5 and 8. All accepted counter sums fit ten bits. A negative
  offset on the linear side is masked out before use.
- Start with zero IP, depth, registers and reply. Scan all 128 nodes
  in prefix order. At row i require active = (IP equals i). Multiply
  step constraints by active. For inactive rows require zero advice
  and identity carry. This also covers skipped arms and all padding.
  Forward edges always increase IP. Require IP 128 at the end. Only
  return or the first failed guard can select that value.
- Check one opcode selector, both arguments, their literal or bound
  source and each new reply. A call binds once. A present case
  binds its payload and selects the right child. Absence selects
  the next row without binding. Prefix slots retain their values.
  This implements the application on PDF page 4.
- The sorted prefix has at most one hit. The first rank at or above
  the argument determines the shifted suffix. Each new rank selects
  its old source or the inserted pair. Check presence separately.
  A queue edit selects one cell by the count and head. Subtract C
  once at wrap. Keep all other addresses, including unused cells.
  These equations preserve the map and FIFO laws on PDF pages 1
  to 3. A later read uses this entire tentative image. A resource
  refusal cannot produce a stop witness.
- At return select the tentative image. On Occupied or Full select
  every initial lane, including the counters. This gives the two
  projections and archive rollback on PDF pages 4 to 8. Bind the
  terminal answer and both roots by public byte equality.

Use [the tree block](../src/air_hash.c) twice. All 1023 digests per
tree are private. Bind each to its leaf or its two ordered children
using DE, DL, DN and DS exactly as in S5. For an empty subtree
select the fixed digest for its level. For a live hash expand SPONGE
to one or two 104-byte blocks, suffix 01 and final bit 80 hex.
Start with zero lanes. XOR in each block and apply the emitted
round 24 times with the Keccak round constants. An inactive sponge
has zero output. The data for each node thus determines every
sibling on every path. Induction on the selected rows connects
the authenticated start to every read and exact edit. The final
image fixes the second tree even when replies coincide.

These are local checks. They assume the correct public decoder,
trusted start root, collision resistance and sufficient host resources.
The six arrays reserve at most 182360 gates plus output indices.
The trace has 128 advice rows, two complete images and two trees.
The evaluator uses one static workspace. There is no concurrency,
proof serialization, masking, transcript, verifier or security claim.
Linear fixtures stay local. The T1 limits and five WASI imports
are unchanged.
