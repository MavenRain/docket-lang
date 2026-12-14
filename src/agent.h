#ifndef DOCKET_AGENT_H
#define DOCKET_AGENT_H
#include "front/check.h"
#include "front/front.h"

#define ARENA_LIMIT_BYTES ((size_t)1 << 30)
int check_json(FILE *, const char *, const char *, size_t, const Diag *);
int format_source(const char *, const char *, size_t, const DeclList *, int);
int mcp_run(const char *);
#endif
