# S11 offline Ligero route

Use `make check-ligero` for T7. The full `make check` includes this
gate. Use [the C API](../src/ligero.h) only on public test fixtures.
It has no production entropy source. It cannot authorize a write.
The 128-bit quantum goal is unmet.

## Retained receipts

Run `make -j1 check-profile`. The last step invokes
`build/s11tool --ligero --profile` on the [six short programs](VERIFIER.md#one-interpreter-for-new-programs).
It makes independent T7 fixture proofs with two queries. Keep one
log with space for seven receipts. Before each success, check that
a truncated proof leaves the entire log unchanged. After six
successes, replay the first proof with its original call and
statement. The verifier must refuse it with space still available.

In separate empty logs, swap the first two proofs in both directions.
This checks the program binding without a prior receipt. The local
EVM rejects all six valid T7 proofs in T6 and in the verified T1.
These attempts must make no stores. A successful T7 check never
authorizes a retry on another route.

## What the proof covers

Bind the exact [13 fields](AIR.md#public-boundary) in SPEC section 7.
Only field 2 (counting from one) changes from byte 4 to byte 7.
The [decoder](../src/ligero.c) takes the current call, expected statement
and public shape. It decodes the full typed answer, checks stop roots,
rebuilds the frame and compares all bytes. The start root and current
call must come from a trusted source. A direct wrapper and an equivalent
program retain distinct DKP identities. The existing public DKP codec
uses Keccak-256. Use only pure Keccak-384 for state and proof hashes.
There is no EVM hash opcode in the proof or lattice assumption.

The [wiring](../src/ligero_wire.inc) instantiates the same [interpreter
equations](../src/stark_air.inc) and [tree equations](../src/stark_tree.inc)
as S9. It also shares the S8 prime arithmetic and bit operations.
It never reads a T4 challenge, commitment, proof or FRI result.
Count gates from the public ROM with no private image. Recreate the
same wiring from the ROM in the verifier. The prover checks its raw
image, recomputes the root and checks all equalities. The verifier
takes no image. Both use the same public rank and cell prefix limits
on the boundary images. Their maxima are 128 and 256. Smaller limits
disclose information. See [the common constraints](STARK.md#public-boundary-and-relation)
for the empty-root substitution, bit decompositions, raw image checks,
branch selection and two full trees.

PDF pages 1 to 6 give the map, FIFO, seven requests and both projections.
Page 7 moves the front item to a free key in one transaction. An empty
removal succeeds. Reference abort restores the old state. Under Q5,
reject aborting code at admission. A failed guard gives Occupied or
Full and selects every old lane, even after a tentative edit (pages
4, 7 and 8). Q10 still requires T6 of T4 for each possible writer.
Include unused arms, direct requests, no change and stopped preflight.
No automatic route change is permitted. Client encoding, RPC truth,
signatures, caller authority, inclusion and finality are outside T7.

## Rows and checks

Work over p = 2^251 + 17 times 2^192 + 1. Use big-endian integers.
Require 32 bytes and a value below p for each transmitted field element.
Use K = 8 data nodes at 0 through 7, q = 1 or 2, d = K + q - 1 and
N = 32 parties. Each row polynomial has degree at most d. Set its next
q values to independent random masks. Evaluate it at 10 through 41
by forward differences. These evaluations form a Reed-Solomon word
of rate (d+1)/N and distance N-d. Each column is a virtual party's
view. Local products double the degree. Open q distinct views only.

Pack successive gates into groups of eight. For each group commit
four rows A, X, Y and W, in that order. Require A(X-Y)+Y=W at every
data node. For a selection wire A, X and Y to the three inputs. Use
A=X=W and Y=0 for a bit. Use A=X=0 and Y=W for a free input. Wire
padded inputs to zero. Thus the product also fixes each padded W.
Use output W in later affine expressions.

Let G be the group count. Weight the three input differences (row
entry minus source expression) at each gate by successive powers of
alpha, starting at exponent zero. Include padding. Continue at 24G
with the explicit left-minus-right equalities. Traverse additions
and subtractions in reverse order to collect coefficients of W and
a constant c. Interpolate each row's eight weights as a polynomial
lambda of degree below K. No weight comes from the proof.

Let Z(T) be the product of T-i for i from 0 through 7. Append five
independently masked rows M, H, U, V and D. Choose random data for
each. Set the last data value of M to the negative sum of its first
seven values. Use the following responses.

1. Combine all R = 4G + 5 rows in order by Horner evaluation at rho.
   D comes last. Send this code check with degree at most d.
2. Sum each gate row times its lambda. Add delta times M and Z times H.
   Send this linear check with degree at most d+K. Its eight data
   values must sum to -c.
3. Combine the G residuals A(X-Y)+Y-W in order by Horner evaluation
   at beta. Add Z times (U + T^(q-1) V). Send this quadratic check
   with degree at most 2d. All eight data values must be zero.

Send each polynomial as values from node zero through its degree
bound. The [verifier](../src/ligero_rs.inc) checks these data conditions,
authenticates the opened columns, recomputes all three expressions
at every selected point and compares them with the extrapolated
responses. It rejects a surplus byte as well as a short proof.

## Encoding and Fiat-Shamir order

All offsets start at zero. Derive dimensions before allocation.
Limit gates to 7,000,000, affine sums to 20,000,000 and explicit
equalities to 1,000,000. Reject excess work. This offline profile
cannot prove every possible full-size image or program.

| Offset | Bytes |
| --- | --- |
| 0 | ASCII DK, route 7, version bytes 1 1 1, K, N, q, d, ranks, two-byte cells, three zero bytes |
| 16 | Gate, affine sum, row and equality counts, four bytes each |
| 32 | 48-byte matrix root |
| 80 | Code, linear and quadratic responses, 4d + K + 3 field elements in all |
| Next | One directory per band of up to 1024 consecutive rows. Each has 32 column digests in order. |
| Last | For each selected column in draw order, its 48-byte salt and R field elements in row order |

Write H(t,i,data) for pure Keccak-384 of ASCII DKT7, byte 1, byte t,
four-byte i and data. Use rate 104 bytes and suffix 01 hex. Concatenate
the listed parts. Number rows, columns and bands from zero.

- Set context C to H(1,statement length,first 32 header bytes and
  full statement). The fixture key is H(2,0,C and 48 seed bytes).
  Salt j is H(4,j,key).
- To sample a field with tag t, digest h and eight-byte counter a,
  take the first 32 bytes of H(t,i,h and a). Clear the high nibble.
  Try i from 0 to 255 until the result is below p. Fail on exhaustion.
  Use tag 3 and the key for masks. Start the counter at zero. Draw the
  q masks for each gate row in order. For each extra row draw its free
  data before its q masks. Use the same order on every prover pass.
- For band b and column j commit H(5,32b+j,C, salt j and the column
  slice). Commit each row band with H(6,b,C and its directory).
  Commit the entire matrix with H(7,band count,C and all band hashes).
  Recompute this root and all opened slices.
- Set h to H(8,0,C and root). Sample alpha, beta, rho and delta with
  tags 9 to 12 respectively, digest h and counter zero. Reject zero.
  After all responses use H(13,q,h and the exact response bytes).
  Take the low five bits of each byte in order. Skip duplicates until
  q columns are selected. Fail if the digest runs out.
- Retain a caller-owned log across checks in one session. After all
  checks accept, record H(14,0,C and root) once. Refuse a duplicate,
  missing log or full log. Never record a failure. Use disjoint
  buffers and serialize calls. Starting a new log loses this replay
  history. The 13 fields have no transaction nonce. A new commitment
  for the same call can still verify. There is no global replay
  protection, durable state or permission to submit a transaction.

## What the test parameters establish

Assume binding commitments and independent uniform interactive coins.
Let L = 24G plus the number of explicit equalities. For code rows, a
false wiring sum cancels with probability at most (L-1)/(p-1) by
the polynomial root bound. A nonzero sum of M costs at most 1/(p-1)
because delta is independent. A false product at one data position
cancels with probability at most (G-1)/(p-1). Otherwise a false
response differs at all but at most 2d points. The chance of missing
all differences is at most choose(2d,q)/choose(N,q).

If a row lies outside the code, apply a fixed nonzero parity check
witnessing that fact to the row combination. Cancellation costs at
most (R-1)/(p-1). Otherwise its distance from the claimed response
can be as small as one. The chance of missing that error is at most
choose(N-1,q)/choose(N,q). Thus a conservative interactive bound is
the larger sampling term plus (L+G+R-2)/(p-1) and hash failures,
capped at one. The larger term alone is 31/32 or 30/32. Distance
between codewords cannot replace distance to an arbitrary word.

At fixed opened points, interpolation makes the q views of each row
uniform given its data under fresh independent masks. Conditional on
these openings, D hides the remaining code coefficients. M can mask
any zero-sum data vector. After interpolation, ZH covers the remaining
linear multiples of Z that vanish at the openings. For the quadratic
check factor out Z and the q opening factors. The remaining degree
is at most d-1. The two free rows after factoring the openings span
degrees 0 through K-1 and q-1 through K+q-2. This covers that range.
These statements assume hiding unopened hashes and a private random
source. Calls, public bounds, replies, sizes and timing remain visible.

Deterministic fixture seeds provide no secrecy. Production mode
always refuses. The hash assumptions include binding the state and
program and pseudorandom mask expansion. A prover can retry the
noninteractive transcript cheaply. There is no bound here for
Fiat-Shamir retries, quantum hash queries or composition losses.
There is no simulator for adaptive quantum verifiers with side
information. Neither 128-bit quantum security nor zero knowledge is
established. See [validation](VALIDATION.md) for measured costs.
