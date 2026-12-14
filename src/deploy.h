/* Offline deployment plans. Use distinct input, fixture and output buffers. */
#ifndef DOCKET_DEPLOY_H
#define DOCKET_DEPLOY_H
#include "client.h"
enum { PLAN_MAX=24576, ACTIONS=4, CODE_LIMIT=4608 };
extern const unsigned char bundle_id[1024][32];
typedef struct { unsigned length, status; } DeployResult;
DeployResult deploy_run(const unsigned char *, size_t, const unsigned char *, size_t,
                        unsigned char [OUTPUT_MAX]);
#endif
