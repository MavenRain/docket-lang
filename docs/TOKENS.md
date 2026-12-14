# Token counts for two tasks

On 2026-12-14 UTC, all six files passed their checks. Each file
defines an operation for one key and checks complete results. Count
the full file once, including comments, types, proofs, prompts, code
fences and expected results where present. Do not include commands,
tool output, imported code or session history.

| Task | Docket bytes / tokens | Python bytes / tokens | Rust bytes / tokens |
|---|---|---|---|
| Archive | [1310 / 415](../examples/s12/archive.lang) | [403 / 159](tokens/archive-python.md) | [514 / 188](tokens/archive-rust.md) |
| Put and push | [1036 / 338](../examples/s12/bounded.lang) | [321 / 132](tokens/bounded-python.md) | [393 / 152](tokens/bounded-rust.md) |
| Total | 2346 / 753 | 724 / 291 | 907 / 340 |

Archive checks an occupied zero with [10, 20], a free key with
[10, 20] and an occupied zero with no items. Compare the reply,
binding and queue. At capacity two, a put of 9 and push of 30 on
[10, 20] must keep zero and both items. A put of zero and push of
10 on [10] must keep both copies. See PDF pages 3, 4, 7 and 8.

Use `build/langc check --json FILE` for each Docket source.
Archive passed three laws. Put and push passed two. Use CPython
3.15.2 with `python3 -I -m doctest FILE` on the interactive examples.
Use rustdoc 1.96.0-nightly (cf7da0b72) with
`rustdoc --test --edition 2021 FILE` on each Rust example.
All six final checks passed on the first measurement run. During
development both Docket files first failed on missing definitions
as intended. Archive needed one further proof step for the empty
word on the right. The comparison files needed no correction.

Use the local llama-tokenize build 12774 (171527522). The vocabulary
comes from the GGUF with SHA-256
`5f11df0589e3bb3465db1beff2686fccf119e6a23e7bc2f6d5c0290db3b2d3f5`.
Run `llama-tokenize -m GGUF --no-bos --no-parse-special --no-escape --show-count --ids -f FILE`.
Use the last count. The tool reported a control token override and
a context size warning. No text generation is part of the test.

Docket used more tokens here. Its files include explicit types,
paths and one word identity proof. The other examples check these
values at run time. These figures describe only the saved inputs
with this vocabulary. They cannot predict a session cost, a general
proof cost or performance on another task.
