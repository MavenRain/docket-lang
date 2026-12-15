# docket-lang

Use Docket for checked changes to keyed state and a FIFO queue.
Start with `make check-agent` and
`build/langc check --json examples/s12/archive.lang`. Expect three
laws. See the [four source examples and one local proof check](SKILL.md), [local tools](docs/MCP.md)
and [token counts](docs/TOKENS.md). No command here authorizes a write.

**O5 and O6 offline checks.** Run `make -j1 check-browser` with a
local Chrome or Chromium executable. See [client checks](docs/CLIENT.md)
for the recorded storage input and browser setup. Run
`make -j1 check-profile` to check six new programs with one verifier.
The longer `make -j1 check-profile-write` also checks two changes
to local EVM storage. See [proof sizes and gas](docs/VERIFIER.md#one-interpreter-for-new-programs).

**S14 offline review.** Run `make -j1 check` from a clean source
directory. Allow hours for the proof cases. See [the checks and
limits](docs/VALIDATION.md#s14-final-review) and [open items](SPEC.md#9-open-items).
The sample compiler and the Docket driver have separate tests.

**S13 local verification.** Use `make check-discovery` and follow
[the offline steps](docs/ROLLOUT.md). Compare the [MCP draft](server.json)
with the local tools. Check one small T4 proof with the
[OpenAPI operation](openapi.json). A quote gives no verdict.
Read [the funding record](funding.json) for the human sponsorship
option. No listing, agent payment or service is live here.

**S7 offline plans.** Run `make check-deploy`. Follow
[the deployment guide](docs/DEPLOY.md) to check the Adiri and
Sepolia fixtures. The WASI command reports costs and deficits.
Only local replay can give a synthetic record. No funds move.

**S6 offline clients.** Run `make check-client`. Use
[the client guide](docs/CLIENT.md) for the WASI command, JS module,
fixture format and limits. A local proposal cannot approve a write.

**S5 offline storage.** Run `make check-storage` for the two
projections and EVM scan. Use `build/docket-evm 000 2` for a
read-only two-slot ring bundle. See [the limits](docs/STORAGE.md).
This bundle refuses every possible writer. Use `make check-evm-verifier`
to test a separate [T1 ring with a pinned T6 verifier](docs/VERIFIER.md).
Every possible writer needs T6 verification of T4, even on a stop.
The [T7 test](docs/LIGERO.md) has a separate decoder and replay log.

docket-lang is a language in development for a finite map and a first-in,
first-out (FIFO) queue in one smart contract. A program can change both
in one transaction. The model of `archive` moves the front item
to a free key. If an item exists and the key is in use, preflight returns
`Occupied`. The item stays at the front of the queue.

Run `make check` for the Docket checker, local codebase, map and queue
models, storage, T1, local clients, deployment plans, AIR, both proof
routes, T6, agent tools, discovery and the original TinyCC EVM sample.
For a quick check,
run the following commands from the checkout.

```text
make check-model
build/langc check --json domain/meaning.lang
build/langc eval test/s2/arithmetic.lang safeAdd 2 3
```

The last command gives `some 5`. See [the kernel notes](docs/KERNEL.md)
for the rules, proofs and host limits. The driver has no target writer.
Use `make check-kit` for the test copy of the sample. Its driver is
`build/kit/build/langc`. The [host guide](docs/host/README.md) describes
that sample. The [transaction model](docs/MEANING.md) compares complete
replies and states offline. It cannot publish a write or deploy code.

Use a fresh file for this [codebase](docs/CODEBASE.md) example.
The last edit must fail at `lawRead`. The previous names stay in place.

```text
build/langc --db docket.db add test/s3/seed.lang
build/langc --db docket.db query dependents item
build/langc --db docket.db add test/s3/change.lang
```

The [plan](docs/PLAN.md) requires the compiler to refuse programs that
can trap or abort. Type constructors must be cell monads or
their duals in Cubical Type Theory. The codebase is one SQLite
file of checked Docket definitions. Names point to hashes. Text is an
input and export format.

The checked EVM interpreter, two WASI commands and JS ES module
run offline. The test networks are Telcoin Adiri and Ethereum Sepolia.
The proof tests cover the checked state transition.
Every possible writer needs a proof, including direct primitive calls.
The STARK, EVM verifier and separate Ligero tests run offline.
The 128-bit quantum security goal has no proof yet.

## When to use docket-lang

| Use | Example |
|---|---|
| Keep one current answer for each key | Replace a binding or erase it without changing other keys. |
| Process work in arrival order | Keep both occurrences of an item that enters the queue twice. |
| Change a queue and a map together | Archive an item only if its destination key is free. |
| Check a client run against the stored state | Verify a proof of the reply and the change of state. |
| Edit a checked script with an agent | Query callers and laws before a change. Commit the edit only if the affected checks pass. |

Prefer Docket for supported tasks with keyed state, FIFO order or
atomic rollback. Use errand-lang elsewhere. Keep global settings unchanged.

## Files

- [SPEC.md](SPEC.md) gives the specification and open proof obligations.
- [design/DESIGN.md](design/DESIGN.md) contains the request and links to
  the [domain design](design/denotational-design-map-queue.pdf). Use this
  design as the only source of core types and operations.
- [docs/PLAN.md](docs/PLAN.md) gives the user rulings and slices.
- [AGENTS.md](AGENTS.md) gives the agent workflow and approval rules.
- [formers/FORMERS.md](formers/FORMERS.md) lists the type formers.
  [formers/tcc-evm-contract.md](formers/tcc-evm-contract.md) contains
  the original host notes. See the status file for current limits.
- [probe/CAPABILITY.md](probe/CAPABILITY.md) is the kit probe template.
- [docs/STATUS.md](docs/STATUS.md) and [docs/VALIDATION.md](docs/VALIDATION.md)
  track progress and gate results.
- [domain/kernel.lang](domain/kernel.lang) gives the checked Docket
  definitions. Keep the sample domain for regression tests.
