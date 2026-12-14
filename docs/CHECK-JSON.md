# Check a source file

Run `build/langc check --json examples/s12/archive.lang`.

```json
{"ok":true,"file":"examples/s12/archive.lang","counts":{"parsed":7,"typed":7,"laws_discharged":3},"diagnostic":null}
```

Read one object on stdout. Exit 0 means success. Exit 1 means a
source fault. Exit 2 means an input, output or usage fault. Usage
and failed output can give no object. A missing file gives `IO`
with zero counts. The input limit is 1 MiB.

Count only guest definitions. The lexer reads the complete file
before parsing. A lexical fault gives zero counts. The parser counts
complete declaration blocks before a syntax fault. Only a complete
parse can start the type check. Count each accepted definition and
each outer path once. Kernel definitions do not count.

Run `build/langc check --json test/s12/bad-collision.lang`.
Expect exit 1. Three definitions parse, two pass and one law passes.
Read `diagnostic.code` (`PATH_END`), `definition` (`lawBadCollision`),
`line` (4), `column` (1), `message` and `hint`. Locations start at
one. A syntax fault can give the token position. A type fault gives
the declaration start. Zero means no position. Check the first fault
before the next edit. A later declaration with the same name does
not change the position of the first fault. The report keeps UTF-8
file names. If a path has invalid bytes, the printer escapes each
non-ASCII byte in that path. Use [query history](CODEBASE.md) for a previous
edit. A source check cannot replace preflight or proof verification.
