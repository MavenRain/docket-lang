/* Only declarations for the shared headers and unused formatting code.
   A reachable stdio call fails at link time. */
#ifndef DOCKET_NO_STDIO
#define DOCKET_NO_STDIO
#include <stddef.h>
typedef struct UnavailableFile FILE;
int snprintf(char *, size_t, const char *, ...);
#endif
