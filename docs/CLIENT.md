# S6 offline client

Use `make check-client` or `make check`. Supply TinyCC, Clang with
wasm32 and wasm-ld, wasm-validate and Node. Set WASM_CC if the LLVM
path differs. Keep build/docket.mjs and build/docket.wasm together.
The host builds the runtime digest table from the 1,024 scanned
[T1 profiles](STORAGE.md). It pins the scanned command digest in
the ES module. The module uses standard JS and WebAssembly APIs.

Supply Uint8Array inputs. For example, read the two binary inputs
locally. In a Node or browser module use the following calls.

```js
import {dryRun, view, loadCommand} from "./build/docket.mjs"
const local = dryRun(input, fixture)
const publicOnly = view(input, fixture)
const command = loadCommand(wasmBytes)
if (command.code === 0) {
  const result = command.run(input, fixture)
}
```

Check code before use. Zero from dryRun or command.run means that
bytes contains the local comparison envelope. Only dryRun also
decodes the proposal. Inspect proposal.tag for the private outcome.
Use view for the public verdict alone. After successful validation
and local evaluation it returns 130 for a possible writer, even for
a stop or no change. A resource refusal is a boundary error (132).
No command sends data or publishes a change. In linear mode dryRun
and view set localOnly on a complete result. No linear T1 exists.
Trust the local build, the program,
the expected record and the source of the snapshot independently.
Matching bytes cannot prove network truth or inclusion.

## Version 1

Use big-endian fields. The 124-byte record starts with hex 444b4301,
a nonzero 32-byte chain ID and nonzero 20-byte contract address.
Append the 36 instance bytes in SPEC section 7 and the 32-byte
Keccak-256 of the T1 runtime. Use zeros for this digest only for a
local linear fixture. This record identifies the offline profile.
It gives no evidence of deployment.

Append one exact T1 call to the expected record for stdin. Use
request(record,root,op,...args) for request numbers 0 through 6 or
program(record,root,type,tree) for a checked tree. Both return code
and bytes. Use BigInt for Nat and 32 bytes for opaque data.
encodeWord and decodeWord use sort 0 or 1. Null indicates bad input.

The snapshot service supplies the record again and a raw image.
Start with the 48-byte root. Append used, head and count as two
bytes each. Append used pairs of 32-byte key and value in strict
key order. Append a two-byte presence count. For each present cell
in strict index order append one index byte and 32 data bytes.
Omitted ranks and cells are vacant and clear. Include every present
cell outside the live interval. Reject a hole, spare byte, duplicate,
bad limit or changed digest. Check the call root separately.

The dry run emits hex 444b4f01, the 32-byte DKP identity, result
type, public bytes and local reply, then the proposed raw image.
Prefix each reply with its one-byte length. Use the T1 tags and
typed payloads. Append the abstract map and queue, each with a
two-byte count and its complete entries or items in order.
Use the original image at both stops. Boundary errors give one byte
alone. Keep T1 codes 128 to 132. Use 133 for record, 134 for service,
135 for spans, 136 for unavailable data and 137 for input failure.
Exit 138 on output failure. Discard all output on a failed exit.

## Bounds and trust

The command imports eight fixed pages and snapshot from docket_local_v1.
It exports memory and _start. The only other imports are WASI Preview 1
fd_read, fd_write and proc_exit. Use the synchronous five-i32 service
of SPEC section 8. Check three disjoint spans by subtraction. The
request is the 124-byte selector record. Supply a fixed local response
of 180 to 16820 bytes. Write its length as little-endian u32.
Check each argument as an integer before use. Reject an offset that
would wrap to a valid address. Status 1 means bad spans or lengths.
Status 2 means no fixture fits the request. Both leave the reply and
length regions intact. Reject a successful reply outside the size
limits with code 134. Trust the adapter to respect the spans. Allow
no reentry. Each successful read advances
or ends input. Read at most 1714 bytes to detect excess. Write once.

The parser checks the 1536-byte bound before copying. Every header
consumes five bytes before any child. Visit at most 128 nodes.
A pending arm saves the unchanged prefix. Extend only below depth
64. Resolve each index below the current depth. Both arms contribute
effects. Thus execution follows only checked forward edges, with
at most 64 requests. Apply the [substitution argument](KERNEL.md)
and [storage induction](STORAGE.md) to this order. Reads see all
earlier edits on the copy. Only a successful return selects that
copy. A first stop selects the whole original image and retains its
reason. Never turn a resource refusal into Full.

Map shifts stay within 128 ranks. A live index is below 256.
A ring uses subtraction at wrap. A linear extension checks the
endpoint first. Each hash tree uses 512 leaves and nine reductions.
The raw maximum is 16696 bytes and the abstract maximum is 12292.
The envelope adds at most 107. A linear peek with 128 keys, 128
live items, all 256 cells present and two complete option replies
uses 29095 of the 29100 output bytes. The command has no
allocator. Reserve 262144 stack bytes for the two raw images, node
and binder arrays, 512 digests and scalar temporaries. Static data
fits above the stack in eight pages. Require sufficient engine stack
and host memory. The scan checks the call graph, fixed memory, data
segments, import signatures and integer instructions. Check that
each memory offset plus its access width fits in eight pages. This
static check still needs the bounds above for the variable part
of the address. Only unsigned
division or remainder immediately after constant five is allowed.
No indirect call or reachable trap opcode is needed. The JS scan
checks the restricted source form. Public decoders guard host calls.
The scans and finite comparisons do not prove the compiler, runtime,
host isolation, cryptographic strength or browser portability.

## Recorded T1 storage

Run `make -j1 check-client`. The native adapter in
[`recorded.h`](../src/recorded.h) accepts decoded physical words.
Give `recorded_snapshot` an independent version 1 ring record and
a nonzero 32-byte block hash. Supply the chain ID, address, runtime
bytes and exactly `261 + 2 * capacity` consecutive slots from index
zero. Each slot and the code must refer to this block. The host must
pair each reply with its request and supply the exact buffer lengths.
Keep the input, output and length buffers separate.

The adapter checks the runtime digest against the record and the
same table of 1024 runtimes that the client uses. It removes the
empty root mask, checks the word padding and reconstructs the map
and ring. It checks the complete image against its root, including
vacant ranks and cells outside the live queue. A present zero stays
present. Only then can it return a private snapshot of up to 12596
bytes. On error it leaves the output and the length unchanged.

| Code | Cause |
| --- | --- |
| 129 | Invalid storage image or commitment |
| 133 | Invalid record, block pin, chain, address or runtime |
| 134 | Mixed blocks or missing, extra or unordered slots |
| 135 | Missing output, missing length or short output buffer |
| 136 | Missing read set, code or slot array |

Pass the snapshot to the S6 client. It checks the requested root
separately and can still reject a stale call (131). The adapter has
no transport. A consistent recording cannot authenticate a provider,
prove inclusion or show that the block is current.

## Local browser check

Run `make -j1 check-browser` with Chrome or Chromium installed.
Set `DOCKET_BROWSER` to the executable path to change the default
(Google Chrome on macOS and `chromium` elsewhere). This target
runs the client and deployment checks first. It then opens a local
page with a temporary profile. The page embeds the built ES module,
both Wasm commands and both sets of vectors. It permits no connection
from the page. No server, key or browser extension is needed.

Node and the browser use the [same independent checks](../test/client-corpus.mjs).
Compare the public reply, private proposal, typed result and full
state with the C vectors. Require code 130 for each possible writer.
Check all seven direct operations and the 256-bit word limits.
Reject overlapping spans, addresses that wrap and short snapshots.
Check that a valid snapshot still works after a refusal. Reject a
changed or swapped command and check all five imports. Compare every S7
plan or replay byte and require a closed synthetic record on replay
success. The test reports the browser version and input hashes.
This run covers one browser build and synthetic network data.
