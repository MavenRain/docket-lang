/* Local stdio only. The client cannot select a file or a write command. */
#define _DARWIN_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#include <stdlib.h>
#include "agent.h"
#include "db/store.h"
#include "mcp_proto.h"

extern FILE *open_memstream(char **, size_t *);

static int tool_call(void *ctx, int tool, const char *arg, size_t len, McpText *reply) {
  static const char *const forms[MCP_TOOL_COUNT] = {
    "name", "hash", "refs", "dependents", "history", "callers", "type", "find-by-signature", NULL
  };
  char *buf = NULL;
  size_t size = 0;
  FILE *stream = open_memstream(&buf, &size);
  if (!stream) {
    reply->oom = 1;
    return 1;
  }
  int status;
  if (tool == MCP_TOOL_CHECK) {
    status = check_json(stream, "<mcp>", arg, len, NULL);
  } else {
    char *args[] = {"langc", "--db", ctx, "query", (char *)forms[tool], (char *)arg, NULL};
    status = db_command_to(arg ? 6 : 5, args, stream);
  }
  int failed = ferror(stream);
  if (fclose(stream) != 0 || failed) reply->oom = 1;
  else if (size) mcp_text_put(reply, buf, size);
  free(buf);
  return status;
}

int mcp_run(const char *path) {
  if (!*path || !strcmp(path, ":memory:")) {
    fputs("Use --db with a local Docket file.\n", stderr);
    return 2;
  }
  McpServer server;
  McpConfig config = {tool_call, (void *)path, "1.0.0"};
  mcp_server_init(&server, &config);
  int result = mcp_serve(&server, stdin, stdout);
  mcp_server_free(&server);
  return result;
}
