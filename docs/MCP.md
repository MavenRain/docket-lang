# Local Docket tools

Check [the registry draft](../server.json) with `make check-discovery`.
The local launch fields are in the publisher metadata. The check
compares the two protocol versions and all nine tool schemas with
the stdio replies. All nine tools are free. Use the separate
[offline T4 command](ROLLOUT.md) for a proof test. No tool accepts
a payment or releases a contract result.

Run `build/langc --db build/lesson.db mcp` after the first
[lesson](../SKILL.md). The default file is `docket.db`. Only the
operator selects the file. Each query opens one read snapshot and
closes it. A check takes source text and needs no database. No tool
edits the database, runs a target or calls a service.

## 1. Start

Use JSON-RPC 2.0 on standard input and output. Send one UTF-8 object
per line. Use LF. A CR before LF is valid. Flush each request. Use
an integer or string ID. Send these lines in order. Wait for the
initial reply before the notification.

```jsonl
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"lesson","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list"}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"type","arguments":{"target":"archive"}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"check","arguments":{"source":"def lawZero : Path Nat 0 0 := refl"}}}
```

The server also accepts version 2025-06-18. For other versions it
offers 2025-11-25. Stop if you cannot use the reply version.
The server has no session state. It accepts `ping`. Notifications
give no reply. Close the input to stop the server.

## 2. Arguments and output

| Tool | String field in `arguments` |
|---|---|
| `name` | Optional `name` |
| `hash` | `hash` |
| `refs`, `callers`, `dependents`, `type` | `target`, a name or hash |
| `history` | Optional `key`, a name, hash or transaction ID |
| `find-by-signature` | `signature`, a type expression, type hash or definition hash |
| `check` | `source`, a complete Docket file |

Omit an optional selector to get all rows. Do not supply an extra
field in `arguments`. Read `result.content[0].text`. Decode the JSON
string once. It contains the [CLI rows](CODEBASE.md) in order with
each final LF. Zero rows give an empty string. For `check`, read the
[JSON report](CHECK-JSON.md) with file name `<mcp>`. A tool fault
sets `result.isError` to true and keeps the diagnostic text.

## 3. Limits

Keep a line within 4 MiB and a source within 1 MiB. The encoded reply
limit is 40 MiB. The database text limit is 16 MiB. Reject a NUL in
an argument. Invalid JSON, duplicate keys and invalid UTF-8 give
-32700. An invalid request gives -32600, an unknown method -32601
and invalid parameters -32602. Never use a partial reply. Check for
an error after each request. The next line starts a new request.

The transport and JSON reader come from the local errand-lang
`src/mcp_proto.{c,h}` and `src/front/json.{c,h}`. Their source
comments use the original slice numbers. Docket supplies the tool
table, limits, optional selectors, query and check functions.
