# S7 offline deployment plans

Run these commands from the checkout. Use the [client tools](CLIENT.md)
and Wasmtime. The first command builds the guest and both local hosts.
The other commands each read one plan and write one JSON line.

```text
make check-deploy
wasmtime run --preload docket_local_v1=build/adiri.wat build/docket-deploy.wasm < build/adiri.plan
wasmtime run --preload docket_local_v1=build/sepolia.wat build/docket-deploy.wasm < build/sepolia.plan
```

Keep the host and plan for the same network together. The host has
passive test data. It cannot contact an RPC service or faucet. The
guest cannot do work for a faucet, sign, send funds or deploy code.
Never put keys or private data in these files.

Both examples give `Plan`, one payer, zero deficit and zero funding
checks. The gas limit is 6000000. The cap is 3 wei per gas. The
balance is 18000004 wei with 4 wei pending. This leaves exactly
18000000 wei. The amounts and fee estimates are test data.

## Plan bytes

Use ASCII and LF. Select `adiri` (2017, test TEL) or `sepolia`
(11155111, test ETH). Use `plan` for a local check. Only `replay`
can return a synthetic record. There is no live mode.

```text
adiri plan
0x6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0 0x5b8d80 0x3 0x1 0x0

```

After the empty line append the entire [T1 bundle](STORAGE.md),
including the final LF. The examples use `build/docket-evm 000 1`.
The guest selects one of 1024 Keccak-256 digests by the three sort
bits and capacity 1 to 128. It checks the exact JSON bytes before
use. This pins the creation and runtime code, ABI, empty root,
instance, limits and closed writer policy. Linear mode has no T1.

Give one to four cost lines. Separate fields with one space. Give
the nonzero 20-byte payer, gas limit, fee cap, priority fee and
value in order. Use a lower-case `0x` prefix and lower-case hex.
Use exact widths for byte strings. Give quantities as 1 to 64 digits
with no leading zero except `0x0`. Use wei for value and wei per gas
for fees. The first line is creation. Its value must be zero because
the T1 loader rejects value. Each later line only reserves setup
costs. No setup line can call T1 or change the initial image.

Group payers in order of first use. Add value plus gas limit times
cap for each line. Reject overflow at each 256-bit operation. Subtract
pending obligations from balance, then spendable funds from the sum.
Use zero for each negative difference. Skip funding at zero deficit.

## Local JSON Lines

Use `build/adiri.jsonl` or `build/sepolia.jsonl` to inspect the exact
host reply. In the [ES module](CLIENT.md), call `loadDeploy(binary)`
with the scanned guest. On code 0 call `run(plan, fixture)` on the
returned object. Supply Uint8Array bytes for all three inputs. Check
the returned code and bytes. The JSON Lines file is the fixture.
The Wasmtime host stores the same bytes in its passive data segment.

Use one exact envelope per result. Start at ID 0. Increase the decimal
ID by one. Keep the order, quotes and LF. Add no spaces or extra data.
For example, these are the first two lines of the Adiri fixture.

```jsonl
{"jsonrpc":"2.0","id":0,"result":"0xed5838b8a52d01a1200103e87f94689e8a67ba7f78136ef6f701a00aee462e07"}
{"jsonrpc":"2.0","id":1,"result":"0x7e1"}
```

1. Give the 32-byte Keccak-256 of all input bytes. Use
   `planDigest(plan)` to get this digest. A change of mode changes it.
2. Give a quote. Supply the chain ID, type `0x2` and base fee. For
   each distinct payer give balance, pending amount and pending nonce.
   Then give one gas estimate per line in input order. Quote all hex
   strings. Keep estimates and limits in 21000 to 24000000. Each
   estimate must fit its limit. The positive cap must cover the base
   fee plus priority. The nonce plus the payer's line count must fit
   64 bits. These checks do not determine the actual gas cost.
3. With a deficit, a plan stops at `Unfunded`. In replay give one
   `"denied"` or `"claimed"` for each deficient payer in order.
   After a claim give at most three observations. Use JSON `null`
   to wait. On a balance give the pending amount next. A claim alone
   gives no credit. Stop on denial, timeout or insufficient funds.
4. Repeat the whole quote. Keep each nonce unchanged. Check costs
   and funds again. A successful plan ends here. The guest computes
   the CREATE address from the last 20 bytes of Keccak-256 of the
   RLP list of payer and nonce. It hashes byte 02 and the RLP list
   of chain, nonce, priority, cap, gas limit, empty destination,
   zero value, creation bytes and empty access list for `unsignedDigest`.
5. For replay only, give the synthetic transaction hash. Hash the
   four bytes 444b4601 hex, the plan digest and the 20-byte CREATE
   address together with Keccak-256. Give `"seen"`, `"lost"` or
   `"rejected"` once. After seen or lost, give at most three receipt
   observations. Use `null` to wait. Use this exact object shape
   for a receipt. Replace H and A with 64 and 40 hex digits.

```text
{"transactionHash":"0xH","status":"0x1","contractAddress":"0xA"}
```

6. Require the saved hash, success and expected address. Status
   `"0x0"` means failure. A null address cannot pass. Give the
   runtime bytes, the 56-byte empty image and verifier quantity
   `"0x0"`. Use hex strings. Check the runtime digest. The image
   contains the 48-byte initial root and eight zero bytes for used
   ranks, head, count and present cells. Both slot families must be
   absent, even outside the live window (PDF pages 5 and 8).

## Read the result

Exit 0 gives `Plan` (code 0) or `FixtureRecord` (code 1). Only the
latter has `record`. Its `client` field is the [124-byte S6 record](CLIENT.md).
It binds the chain, address, instance and runtime. Keep the fixture
flag, plan digest, transaction hash, build digest, initial root,
null verifier and zero writes with it. No signature, inclusion,
network fact, proof or permission follows from this record.

| Exit | JSON result in code order |
|---|---|
| 2 to 5 | RpcError, WrongChain, UnsupportedFee, Unfunded |
| 6 to 10 | FundingDenied, LowBalance, NonceConflict, Overflow, WaitExpired |
| 11 to 14 | Unknown, HashMismatch, FailedReceipt, WrongAddress |
| 15 to 19 | CodeMismatch, NotEmpty, WrongVerifier, Rejected, CreationValue |

Use `payers` and the zero-based payer indices in `obligations`.
Amounts have decimal strings in wei and in the native unit with
18 fractional digits. An incomplete cost sum has no required amount.
If `quoteComplete` is false, there is no balance, pending amount,
nonce, spendable amount, deficit or estimate. A refusal can stop at
the first failure. Unknown retains the saved hash. Never resubmit.

Exit 1 indicates a boundary or output failure. A complete one-byte
diagnostic gives 128 for input, 133 for bundle, 134 for service,
135 for spans, 136 for unavailable data or 137 for read failure.
Discard partial output. The JS adapter returns the diagnostic code
or 138 for output failure. It returns 0 for both successful reports.

## Bounds and trust

Use the five [S6 imports](CLIENT.md) and eight fixed pages. Read at
most 24577 bytes to detect input over 24576. Lend the first 124 bytes
as a request. The host supplies one fixed reply of 180 to 16820 bytes.
The guest checks the full plan digest. A successful path consumes all
lines. At most 67 fit the protocol. Allow one digest, two quotes of
19 lines each, four claims of five lines each, one hash, one response,
three polls and three final checks. Code buffers hold 4608 bytes each.
The guest writes once into the 29100-byte output allowance.

Trust the build, the host's memory access and the fixture source.
The digest detects inconsistent bytes. A fixture author can compute
all digests. For the writer and proof limits see [T1](STORAGE.md)
and [SPEC section 7](../SPEC.md#7-target-and-instance-encoding).
Fees and fixture checks are outside the PDF page 7 theorem.
