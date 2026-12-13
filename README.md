# docket-lang

docket-lang is a language in development for a finite map and a first-in,
first-out (FIFO) queue in one smart contract. A program can change both
in one transaction. For example, `archive` removes the front item and
stores it at a free key. If the key is in use, the contract restores the
item to the front of the queue.

**S0 seed.** Only the `tcc-evm-contract` kit from `lang-template` runs
today. The kit uses TinyCC and a sample domain. Run `make check` to build
and test it. Then try `build/langc check examples/contract.lang`.
See the [host guide](docs/host/README.md) for the kit commands.

The [plan](docs/PLAN.md) requires the compiler to refuse programs that
can cause a run-time error. Type constructors must be cell monads or
their duals in Cubical Type Theory. The proposed codebase is one SQLite
file of checked Docket definitions. Names point to hashes. Text is an
input and export format.

Planned targets include EVM contract bytecode, Wasm commands to deploy
and use the contract on Telcoin Adiri or Ethereum Sepolia, and a JS ES
module. The client needs a post-quantum zero-knowledge proof route
without a lattice assumption. The plan proposes a STARK, an EVM verifier
and a second route in the style of Ligero.

## When to use docket-lang (DRAFT)

| Planned use | Example |
|---|---|
| Keep one current answer for each key | Replace a binding or erase it without changing other keys. |
| Process work in arrival order | Keep both occurrences of an item that enters the queue twice. |
| Change a queue and a map together | Archive an item only if its destination key is free. |
| Check a client run against the stored state | Verify a proof of the reply and the change of state. |
| Edit a checked script with an agent | Query callers and laws before a change. Commit the edit only if the affected checks pass. |

The proposed scripting scope is work that needs these operations. The
seed leaves current scripting preferences in place.

## Files

- [SPEC.md](SPEC.md) is the specification template for S1.
- [design/DESIGN.md](design/DESIGN.md) contains the request and links to
  the [domain design](design/denotational-design-map-queue.pdf). Use this
  design as the only source of core types and operations.
- [docs/PLAN.md](docs/PLAN.md) gives the choices, slices and open questions.
- [AGENTS.md](AGENTS.md) is the draft agent guide.
- [formers/FORMERS.md](formers/FORMERS.md) lists the type formers.
  [formers/tcc-evm-contract.md](formers/tcc-evm-contract.md) gives their
  status on this host.
- [probe/CAPABILITY.md](probe/CAPABILITY.md) describes the host probe.
- [docs/STATUS.md](docs/STATUS.md) and [docs/VALIDATION.md](docs/VALIDATION.md)
  track progress and gate results.
- [docs/host/README.md](docs/host/README.md) explains how to build and
  test the host kit and replace the sample domain in `domain/`.
