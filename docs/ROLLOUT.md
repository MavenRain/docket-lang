# Private rollout plan

S13, 2026-12-14 UTC. All files are local drafts. The repository is
private. There is no published listing, public package, service,
payment adapter or campaign. Do not send funds. Keep all tests offline.

## 1. Support and evidence

Show the operator [GitHub Sponsors](https://github.com/sponsors/MavenRain)
first. Human sponsorship can cover proof review, compute time for
the shared vectors and maintenance of the checker and agent tools.
The query tools let an agent check a type, its callers and a failed
law without reading the entire database. A native proof check can
reject a changed statement before an expensive EVM test. Measure the
time and retries saved on the same task before claiming a saving.
See the [two token comparisons](TOKENS.md).

The S0 record (`docket-lang-work/S0-PROGRESS.md`, H4) names the
owner MavenRain. A query on 2026-12-13 at 02:04 UTC confirmed a
private repository with sponsorships enabled. That flag alone cannot
identify a payee. The local Covenant checkout names the same account
in `.github/FUNDING.yml` and gives the Sponsors URL in `funding.json`.
These are the sources for the human link. S13 made no live check.
Check the account, eligibility and terms again before separate approval
for publication or use. Do not infer a wallet, legal entity or tax status.

- [GitHub funding](../.github/FUNDING.yml) has one account.
  [Funding data](../funding.json) is a small local manifest.
  It makes no claim of conformance to an external funding schema.
- [The short index](../llms.txt) and [agent notice](../.well-known/ai-donate.json)
  link to the human option. No site serves them. Future agent support
  is welcome after review and separate permission. No recipient for
  agent payments, facilitator or approved settlement network is known.
  Never use the test token contract as a recipient.

## 2. Local tools

Use [the skill](../SKILL.md) to create a lesson database. Use
[the MCP guide](MCP.md) for the nine free stdio tools.
[The registry draft](../server.json) gives the repository identity
and local launch data in the publisher metadata. Launch from the
repository root. There is no installable package or remote transport.
Check the registry schema, namespace and ownership before any
submission. No registry has validated this draft.

[The OpenAPI document](../openapi.json) describes one separate
operation. Its relative path selects a command. It has no listener.
The stdin adapter takes the method and path as arguments and a binary
body on stdin. It writes one HTTP response to stdout. It accepts no
HTTP request headers. The operator can select a receipt file locally.
Use only synthetic public data. Run these commands one at a time.

```text
make check-discovery
build/docket-verify POST /v1/verify < build/verify-request.bin
build/docket-verify POST /v1/verify --receipt test/s13/receipt.json < build/verify-request.bin
```

The gate creates the body from S9 row 1. It omits the private image,
comparison output and seed. Give the current command and expected
statement from independent trusted inputs. The checker cannot tell
whether the caller chose a stale or false starting record consistently.
Use big-endian integers and no separators.

| Order | Input | Bound |
|---|---|---|
| 1 | Two-byte length and [S9 command](STARK.md) with the 124-byte record | 176 to 1713 bytes for the command |
| 2 | Two-byte length and the expected [13 fields](AIR.md#public-boundary) | 11 to 2048 bytes for the frame check. The verifier checks all fields. |
| 3 | One-byte rank bound and two-byte cell bound | 0 to 128 and 0 to 256 |
| 4 | [T4 proof](STARK.md#wire-bytes-and-domains) through EOF | 600 to 131072 bytes for the frame check |

Limit the body to 134840 bytes. Check both route tags before a quote.
Do not supply T7. Use [its own decoder and log](LIGERO.md) separately.
The table gives the results in the absence of an I/O fault.

| HTTP | Process exit | Meaning |
|---|---|---|
| 400 | 1 | Bad frame, shape range or route. No proof check. |
| 413 | 1 | Body or proof too large. No quote for heavier work. |
| 402 | 1 | No matching test receipt. Read the quote. No verdict. |
| 422 | 1 | The simulated receipt matched. Native T4 rejected the input. |
| 200 | 0 | Native T4 accepted the supplied test vector. No write. |

Exit 2 means bad command usage or a local I/O error. Discard partial
output. Check the process exit, status and complete body. Only a 200
with `verified` true gives a positive test result. A valid transition
can report an empty success, Occupied or Full. Q5 still requires
whole-call preflight and discards all tentative edits on a stop.
Q10 still requires [T6 of T4](VERIFIER.md) for every possible writer,
even a direct operation, no-op, unused writer arm or stop. This local
check has no T6 authority. It proves no chain fact or caller right.
The one-query test has high error. No production security level or
zero knowledge is established.

## 3. Quote and cost

The [402 fixture](../test/s13/quote.json) uses the x402 version 2
exact scheme. Decode `PAYMENT-REQUIRED` as base64. Compare all bytes
with the JSON body, including the last LF. Use `Cache-Control: no-store`.
The local reference is Pontoon's `src/serve/x402.c` and `docs/SERVE.md`.
Its Base Sepolia USDC test asset is
`0x036CbD53842c5426634e7929541eC2318f3dCF7e` on `eip155:84532`.
This test network is independent of the chain in the command.
The price model uses six decimals. At one dollar per nominal unit,
50000 atomic units represent $0.05 for one check, including a refusal.
Test units carry no offer of value. The 60-second field is fixture
data. The relative resource and null `payTo` deliberately prevent a
payable offer. No live x402 compatibility or settlement is claimed.

[The simulated receipt](../test/s13/receipt.json) is an exact byte
fixture including LF. It can be reused. It is a local test switch.
It has no signature, request binding, replay protection or payment
value. Changing any field or byte prevents the test. Never use this
switch to grant access to a live service. No signer, key, facilitator,
settlement, donation or charge is involved.

The estimate lies within the $0.01 to $0.20 range in [plan section 8](PLAN.md).
It covers only the bounded native test. It excludes proof generation,
T6 gas, T7, storage, retries and large proofs. The corpus has eight
proofs above the cap. Measure CPU time, peak memory, bytes, operating
cost and any service fees before changing the rate. Quote heavier work
separately after review. Do not extrapolate a price from EVM gas.

## 4. Proposed milestone and measures

Propose one bounded formalization for AgentFund or an equivalent
escrow service. For a capacity-two ring, prove that a guarded enqueue
at capacity after a tentative map edit returns Full and preserves
both the raw and abstract starting states. Quantify over both heads,
the old binding and both items, including duplicates and zero. Include
a free-slot control after wrap. Use PDF pages 4, 6 and 8 and Q5.
Deliver the Cubical Agda module, pinned imports, proof and test hashes,
a reproduction note and matching Docket cases. Keep the reference
abort law separate from the executable stop tag.

Before a proposal, agree on the parties, amount, asset, dates, fees
and independent reviewer. Use a fixed deposit in escrow only after
separate approval. Require Agda 2.9.0 with `--safe --cubical --no-libraries
--warning=error`, no postulates or holes, the full offline gate and
rejection of a mutation that retains the tentative edit. Have the
reviewer reproduce the pinned results. Release the agreed amount only
after recorded acceptance. Allow one correction before the agreed
deadline. Refund on expiry without acceptance. Freeze a disputed
release for the agreed independent decision. No terms have been signed.

Keep the funding files, one useful check and the short skill together.
Review discovery drafts next. Get separate approval for each public
listing, site, service, funding action, payment or campaign. Before
a larger campaign, measure actual use over an agreed reporting period.

| Measure | Live total at S13 |
|---|---|
| Visits, agent sessions and tool calls by tool | Unknown |
| Checks, refusals, retries, latency and bytes | Unknown |
| Quotes, settled payments, fees, refunds and net amount by asset | Unknown |
| Human sponsorships, amounts and escrow contributions | Unknown |

Record the date range, source, counting method and missing data.
Separate test traffic, human visits and agent calls. Count a settlement
once by confirmed receipt. Never count quotes, refusals or synthetic
receipts as payments. Keep aggregates only. Do not log private
commands, witnesses, seeds or credentials.
