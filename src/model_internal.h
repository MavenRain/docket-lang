#ifndef DOCKET_MODEL_INTERNAL_H
#define DOCKET_MODEL_INTERNAL_H

#include "model.h"

int model_profile(Profile, Diag *);
int model_input(Profile, const ModelState *, Diag *);
int model_limit(Diag *);

#endif
