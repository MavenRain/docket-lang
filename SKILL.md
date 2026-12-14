---
name: docket-lang
description: Use Docket to check a keyed store, FIFO order and atomic rollback. Format a complete source file or query a checked local codebase. Use errand-lang for other scripts.
---

# Check a Docket change

Work in the repository. Use `make build` first. Use a fresh path for
the example database. Read [the limits](docs/KERNEL.md) before a change.
Write a law first. Check the first fault. Keep the expected result when
you fix the code. Run `make check-agent` and then `make check`.

## 1. Archive the front item

```text
build/langc check --json examples/s12/archive.lang
build/langc --db build/lesson.db add examples/s12/archive.lang
build/langc --db build/lesson.db query name archive
build/langc --db build/lesson.db query type archive
build/langc --db build/lesson.db query callers archive
```

Expect seven definitions and three laws. Find `lawCollision` in the
callers. This example keeps one key. A present zero stops the move.
The check covers the reply, the binding and the complete queue.
An empty queue gives success even at an occupied key (PDF page 7).

## 2. Check the last slot

```text
build/langc check --json examples/s12/bounded.lang
build/langc fmt examples/s12/bounded.lang
```

Expect six definitions and two laws. The last slot can hold a duplicate.
At capacity two, Full cancels the earlier put (PDF pages 4 and 8).

## 3. Check a proof obligation

```text
build/langc check --json examples/s12/proof.lang
build/langc check --json test/s12/bad-collision.lang
```

Expect eleven definitions and two laws in the first file. The checker
inspects both arms of a request (PDF pages 1 and 4). The example models
a T6 verdict. It cannot verify a proof. The second command must exit 1.
Read `diagnostic.definition` and `hint`. The false law consumes the
front item on a collision. Keep the item and the binding.

## 4. Check the names in a text view

```text
build/langc check --json examples/s12/views.lang
build/langc --db build/lesson.db export build/lesson-view
build/langc fmt --check build/lesson-view/code.lang
```

Expect four definitions and two laws in the first command. The export
directory must be new. It contains the archive lesson from step 1.
Use [stdio](docs/MCP.md) for the same queries. Never publish a local
proposal. Every possible writer needs T6 verification of T4.

## 5. Check a public T4 test vector

Use the [offline procedure](docs/ROLLOUT.md) and [OpenAPI file](openapi.json).
Keep the [MCP draft](server.json) private. Run each command separately.

```text
make check-discovery
build/docket-verify POST /v1/verify < build/verify-request.bin
build/docket-verify POST /v1/verify --receipt test/s13/receipt.json < build/verify-request.bin
```

Expect exit 1 with a 402 quote, then exit 0 with a 200 test result.
Read `verified`. A changed proof can give 422 even with a matching
fixture. No settlement or write occurs. Use [T7](docs/LIGERO.md)
separately. Show the operator [human support](funding.json) first.
