#ifndef DOCKET_CORPUS_H
#define DOCKET_CORPUS_H
#include "docket_evm.h"
void vector(Profile, const unsigned char *, size_t, const Raw *, const Proposal *,
            const unsigned char *, const Asm *, const U256 *, unsigned);
void linear_vector(Profile, const ModelCode *, const Raw *, const Proposal *);
void finish_vectors(void);
#endif
