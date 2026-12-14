#ifndef DOCKET_AIR_FIELD_H
#define DOCKET_AIR_FIELD_H
#include <stdint.h>
/* Four little-endian limbs. Arithmetic takes canonical inputs. */
typedef struct { uint64_t w[4]; } Fp;
int fp_decode(Fp *, const unsigned char *);
void fp_encode(unsigned char *, Fp);
Fp fp_add(Fp, Fp);
Fp fp_sub(Fp, Fp);
Fp fp_mul(Fp, Fp);
#endif
