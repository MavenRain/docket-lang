/* Finite syntax for the reply judgment. This is an internal test format.
   It does not define a target encoding. */
#ifndef DOCKET_FRONT_PROGRAM_H
#define DOCKET_FRONT_PROGRAM_H

#include "front/base.h"
#include "front/u256.h"

#define TREE_BYTES 255u
#define TREE_DEPTH 64u

enum { T_PURE, T_GET, T_PUT, T_ERASE, T_ENQ, T_DEQ, T_PEEK, T_SIZE, T_CASE, T_ABORT };
/* A condition on put requires a free key. A condition on enqueue
   requires space. The fixture supplies the result of the condition. */
#define TREE_CONDITION 128u
typedef enum { D_UNIT, D_NAT, D_WORD, D_OPT_NAT, D_OPT_WORD } DataType;
typedef enum { D_OK, D_OCCUPIED, D_FULL } Stop;
typedef struct { DataType key, value, item, result; } Instance;
typedef struct { DataType type; unsigned present; U256 data; } Datum;
typedef struct { unsigned nodes, depth, writes; } TreeInfo;

/* A fixture supplies the expected arguments and a private reply. A stop
   occurs before a guarded edit. This interface cannot publish an edit. */
typedef struct { unsigned op; Datum args[2], value; Stop stop; } Reply;
typedef struct { Datum value; Stop stop; size_t used, planned; unsigned writer; } Preview;

int program_check(const unsigned char *, size_t, Instance, TreeInfo *, Diag *, const char *);
/* S4 checks bounded enqueue even in unselected arms. Only the separate
   PDF judgment can admit abort. It gives no executable verdict. */
int program_check_bounded(const unsigned char *, size_t, Instance, TreeInfo *, Diag *);
int program_check_reference(const unsigned char *, size_t, Instance, Diag *);
int program_replay(const unsigned char *, size_t, Instance, const Reply *, size_t, Preview *, Diag *);

#endif
