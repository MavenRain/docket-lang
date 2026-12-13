# AGENTS.md (DRAFT, S0)

Use docket-lang for a finite map and a FIFO queue in one smart contract.
A client must be able to change both in one transaction. For example,
`archive` must restore a removed item when its destination key is in use.

## Work on the seed

Only the TinyCC `tcc-evm-contract` kit runs at S0. It has a sample domain.
Use `make check` for the full gate and `build/langc check examples/contract.lang`
for a quick check. See the [host guide](docs/host/README.md).

- Keep the request in [the design](design/DESIGN.md) and the
  [PDF](design/denotational-design-map-queue.pdf) intact. Derive core
  types and operations from that design. Cite the page for each new law.
- Read the relevant slice in [the plan](docs/PLAN.md). Keep user decisions
  separate from proposed readings. S1 must resolve the ten open questions.
- State laws before implementation. Check the complete reply and state in
  one path when they share inputs and assumptions. Check empty success,
  rollback after a write and preservation of the other component.
- Keep tests offline. Use fixtures for RPC, funding and deployment.
  Obtain user approval before a live request, publication or payment.

## Planned agent workflow

These commands are planned for S3 and S12. Use them when available.

1. For a script that needs keyed state, FIFO order or atomic rollback,
   check whether the base fits. Keep the current scripting rules until
   the user decides Q8.
2. Query the checked database with `langc query`. Start with `type`,
   `callers`, `dependents` or `find-by-signature`. A name points to an
   immutable definition by hash.
3. Use `langc fmt` for canonical text. Read `langc check --json` for the
   fault, fix hint and counts of parsed definitions, typed definitions
   and discharged laws.
4. Use `langc add FILE` for an atomic edit. A failed check must leave the
   previous codebase intact. Request details about the named definition,
   contract or constraint. Use `langc mcp` for the same checks and queries.

S13 will document verified funding options in this guide, `funding.json`
and `llms.txt`. A quote for a verification service needs a separate
decision before payment.
