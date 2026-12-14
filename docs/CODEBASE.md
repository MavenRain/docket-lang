# Docket codebase version 1

## Format a complete file

Use `build/langc fmt FILE` to check a complete guest file and print
canonical text. Keep stdout separate from the source. The driver
checks the result before output. Use `build/langc fmt --check FILE`
to compare bytes. An exact match gives exit 0 and no text. A layout
difference gives exit 1 with `FMT_DIFF`. The codebase limits below
apply. Use export for a file that needs stored imports.

The printer uses the public export syntax. Keep declaration order,
role marks and literal sorts. Use fresh names by binder depth.
Print one declaration per line with LF. Keep comments in order.
Move a comment inside a declaration to the gap after it. Remove
trailing spaces and blank lines. A database export omits comments.
See [check reports](CHECK-JSON.md) and [stdio queries](MCP.md).

## Commands

Use `build/langc --db PATH` with one of the commands below. The default
path is `docket.db`. The path must name a local file. The driver accepts
checked Docket definitions only. There is no TypeScript input or
declaration output. No command sends a transaction to a chain.

| Command | Result |
|---|---|
| `add FILE` | Check all changes in one transaction. Create a new file if necessary. |
| `rename OLD NEW` | Change one binding and add one history row. |
| `export DIR` | Write the current definitions to a new `DIR/code.lang`. |
| `query name [NAME]` | Show the selected binding or all current bindings. |
| `query hash HASH` | Show an immutable object, its current names and the checker record. |
| `query refs KEY` | Show direct references. A value of 1 in `in_type` indicates a type reference. |
| `query callers KEY` | Show current direct users. |
| `query dependents KEY` | Show all current direct and indirect users. |
| `query type KEY` | Show the resolved type and its hash. |
| `query find-by-signature TYPE` | Match a Docket type expression, a type hash or a definition hash. Quote an expression with spaces. |
| `query history [KEY]` | Show changes in order. Select by old or new name, hash or transaction ID. |

Use a name or a full lowercase hash for KEY. Queries give one JSON
object per row. A name query can give no rows. Graph queries use object
identity. They can show more than one name for the same object.
An edit keeps each use of a name separate. For example, if two names
point to 3, a change of one name to 4 affects only uses of that name.
A rename does not visit callers. It must preserve their hashes and checks.

## Admission and replay

Use `def name : Type 0 := Nat` or `def count := 3`. Supply a type if
inference cannot give one. Use `def [test]` or `def [contract]` to mark
a check. These marks require a fresh kernel check on an affected edit.
They give no target capability. An outer path always counts as a law.
The host checks the term and forces its value under the S2 limits.
It does not assign a truth value to an arbitrary data term. State the
expected result with a path.

1. Take the write lock with `BEGIN IMMEDIATE`. Check the schema.
   Resolve imports to the current checked hashes. Put each replacement
   before its use in the input file. Reject cycles and duplicate names.
2. Check the stored tree against the object key and its binding slots.
   Compare the direct edges and the record of bodies used in conversion.
   Keep the previous graph for the type change check.
3. Visit dependencies before their users. Include uses in types. Include
   the imports of affected terms. Do not elaborate disconnected terms
   with current checks. A stale checker requires a fresh check.
4. For a simple forwarding term with unchanged input types and no
   conversion reads, substitute the new globals. Build the core again
   from syntax. The linker handles variables, numbers, words, simple
   typed functions, applications, pairs and options. Repeat the law
   restriction, fold work and value checks. If a type refers to another
   definition, a conversion used a body, or the linker lacks a rule,
   replay elaboration. A failed check stops the edit. Never reuse an
   affected test, contract or path. A changed resolved type requires
   explicit replacements for every previous direct and indirect user.
5. Insert immutable objects. Compare the bytes on any hash match. Keep
   previous objects by hash. Commit the objects, edges, checks, names
   and log together. All rows of the edit have one transaction ID.

The checker ID covers the front end, database code, local hash code,
driver, kernel and build rules. It uses Keccak-256 on the ordered
SHA-256 file list in `build/checker.inputs`. The check cost counts
kernel fuel units. The JSON counts distinguish input declarations,
fresh checks, repeated checks, imported definitions, reused verdicts,
rehashes, stale records, tests, contracts and discharged laws. A
failure gives one diagnostic. For an existing user, see its line in
the previous export. For a new definition, see the input file.
A syntax error can have zero coordinates. Use `query history` after
an uncertain write. Do not repeat the edit until the result is known.

## Identity

The key is Keccak-256 of the ASCII tree in `defs.tree`. This local
digest is independent of the T4 commitment. Use LF after each of
the following fields, including the last field.

1. `Docket/def/1`
2. The kind, one of `term`, `type`, `proof`, `test` and `contract`.
3. The resolved type. This field starts with `Docket/type/1` and LF.
   The rest is the core tree in [tree.c](../src/db/tree.c). Its own
   digest includes the prefix and excludes the final LF. Version 1
   fixes the S3 kernel tag numbers and operation indices. Numbers use
   unsigned decimal, most significant digit first. Parentheses delimit
   nodes. Brackets give argument counts. A minus sign denotes an absent
   child. Binder names are absent.
4. The canonical declaration. Replace the top name and binder names
   with `_`. Use `$` and a zero-based de Bruijn index for a bound use.
   Use `#` and 64 lowercase hex digits for a checked reference in a
   body or type. Preserve literal sorts. Print a U256 with suffix `u`.

The bytes for `def item : Nat := 3` are below. The last line ends in LF.

```text
Docket/def/1
term
Docket/type/1
(9:0/0/0[0])
def _ : Nat := 3
```

The type digest is
`1333685b86c3bc34d4ddc8773fa824fb9c0f64166e7ebd92307012b78d35aadc`.
The object digest is
`5da4d0bcfe14898b7bd62b7377fb4e2206e0b7e739ad67dcd474833de175d537`.
The binding source uses fixed slots. The export restores current names
and chooses fresh binders. It excludes old history. Add the export to
a fresh file to restore the live identities.

## File and limits

The [local SQLite archive](../vendor/sqlite/source.tar.gz) contains
unchanged sqlite3.c and sqlite3.h from Trustee commit
`d175d20badc820fa9a00bfe4eaa9e5ef08905d44`. The build checks the archive
and each input. Use one thread with SQLite 3.54.1. Enable and verify
foreign keys before the transaction. Check the UTF-8 format, application
ID 1146045268, user version 1, schema and DELETE journal mode on open.
Reject another version. There is no in-place migration. Use the original
driver to export and the new driver to check a fresh file. Keep the
original until the new checks pass.

Allow 150 ms for a lock. A writer can need a temporary rollback journal.
Copy only the database after all connections close. If the acknowledgement
of a commit fails, check the transaction ID in a new snapshot when the
transaction has ended. Busy, full, damaged and I/O failures have different
codes. An initial refusal can leave an empty file. A later add can use it.

Use up to 1024 names of at most 63 bytes. Keep the input, internal source
and export within 1 MiB each. The syntax depth limit is 800. The display
buffer for one type has 16384 bytes. One text result has a 16 MiB limit.
The S2 limits also apply. The file is a local compiler database. Hashes
detect mismatches. They do not authenticate a file from an unknown source.
