/* WASI Preview 1. One bounded input stream, one borrowed snapshot,
   one write. No environment, directory, clock, entropy or network. */
#include "client.h"
#ifdef DOCKET_DEPLOY
#include "deploy.h"
#define INPUT_LIMIT PLAN_MAX
#else
#define INPUT_LIMIT COMMAND_MAX
#endif
#include <string.h>
#define IMPORT(mod,name) __attribute__((import_module(mod), import_name(name)))
#define WASI "wasi_snapshot_preview1"
typedef unsigned char Byte;
typedef struct { Byte *p; unsigned n; } Io;
IMPORT(WASI,"fd_read") int input(int, const Io *, unsigned, unsigned *);
IMPORT(WASI,"fd_write") int output(int, const Io *, unsigned, unsigned *);
IMPORT(WASI,"proc_exit") void finish(unsigned);
IMPORT("docket_local_v1","snapshot")
int borrow(const Byte *, unsigned, Byte *, unsigned, unsigned *);
static Byte cmd[INPUT_LIMIT+1], fixture[FIXTURE_MAX], result[OUTPUT_MAX];

void *memcpy(void *d, const void *s, size_t n) {
  Byte *a=d;
  const Byte *b=s;
  for (size_t i=0;i<n;i++) a[i]=b[i];
  return d;
}
void *memset(void *d, int k, size_t n) {
  Byte *a=d;
  for (size_t i=0;i<n;i++) a[i]=(Byte)k;
  return d;
}
int memcmp(const void *x, const void *y, size_t n) {
  const Byte *a=x, *b=y;
  for (size_t i=0;i<n;i++) if (a[i]!=b[i]) return (int)a[i]-b[i];
  return 0;
}

static unsigned refuse(unsigned n) {
  result[0]=(Byte)n;
  return 1;
}

#ifdef DOCKET_STARK
#include "stark.h"
/* Separate, local fixture interface. Standard input is DKT, 1, mode.
   The caller lends fd 3 for the request and fd 4 for a proof only. */
static unsigned at, have;
static Byte stream[4096];
int t4_read(Byte *b, unsigned n) {
  for (;;) {
    if (at==have) {
      Io v={stream,sizeof stream};
      at=0;
      have=~0u;
      if (input(3,&v,1,&have) || have>sizeof stream) return 0;
      if (!have) return !n;
    }
    if (!n) return 0;
    unsigned size=have-at;
    if (size>n) size=n;
    memcpy(b,stream+at,size);
    b+=size;
    at+=size;
    n-=size;
    if (!n) return 1;
  }
}
int t4_write(const Byte *b, unsigned n) {
  Io v={(Byte *)b,n};
  unsigned sent=~0u;
  return !output(4,&v,1,&sent) && sent==n;
}
static int length(unsigned *n, unsigned limit) {
  Byte size[2];
  if (!t4_read(size,2)) return 0;
  *n=size[0]*256+size[1];
  return *n && *n<=limit;
}
static unsigned local_proof(unsigned mode) {
  unsigned n,z;
  Statement s;
  Raw raw;
  Byte shape[3],seed[48];
  at=have=0;
  if (mode==T4_PROVE) return T4_ENTROPY;
  if (mode>T4_FIXTURE || !length(&n,COMMAND_MAX) || !t4_read(cmd,n) ||
      !length(&z,A_PUBLIC) || !t4_read(s.bytes,z) || !t4_read(shape,3)) return T4_INVALID;
  s.size=z;
  AirCall call={cmd,n};
  if (mode) {
    unsigned m=~0u;
    Byte key[RECORD];
    if (n<RECORD || !t4_read(seed,48) || !t4_read(NULL,0)) return T4_ENTROPY;
    memcpy(key,cmd,RECORD);
    if (borrow(key,RECORD,fixture,sizeof fixture,&m) || memcmp(key,cmd,RECORD) ||
        !t4_snapshot(call,fixture,m,&raw)) return BAD_SERVICE;
  }
  return t4_run(mode,call,&s,mode?&raw:NULL,shape[0],shape[1]*256+shape[2],mode?seed:NULL);
}
#endif

static unsigned command(unsigned *exit_status) {
  *exit_status=0;
  unsigned n=0;
  for (;;) {
    if (n==sizeof cmd) return refuse(BAD_INPUT);
    unsigned available=sizeof cmd-n, got=~0u;
    Io v={cmd+n,available};
    if (input(0,&v,1,&got) || got>available) return refuse(READ_ERROR);
    if (!got) break;
    n+=got;
  }
#ifdef DOCKET_STARK
  if (n==5 && !memcmp(cmd,"DKT\1",4)) return refuse(local_proof(cmd[4]));
#endif
  if (n<RECORD) return refuse(BAD_INPUT);
  Byte key[RECORD];
  memcpy(key,cmd,RECORD);
  unsigned m=~0u;
  memset(fixture,0xa5,sizeof fixture);
  int status=borrow(key,RECORD,fixture,sizeof fixture,&m);
  if (memcmp(key,cmd,RECORD)) return refuse(BAD_SERVICE);
  if (status) {
    if (m!=~0u) return refuse(BAD_SERVICE);
    for (size_t i=0;i<sizeof fixture;i++) if (fixture[i]!=0xa5) return refuse(BAD_SERVICE);
    return refuse(status==1?BAD_SPAN:status==2?UNAVAILABLE:BAD_SERVICE);
  }
  if (m<FIXTURE_MIN || m>FIXTURE_MAX) return refuse(BAD_SERVICE);
#ifdef DOCKET_DEPLOY
  DeployResult plan=deploy_run(cmd,n,fixture,m,result);
  *exit_status=plan.status;
  return plan.length;
#else
  return client_run(cmd,n,fixture,m,result);
#endif
}

__attribute__((export_name("_start"))) void start(void) {
  unsigned status, n=command(&status), sent=~0u;
  Io v={result,n};
#ifdef DOCKET_DEPLOY
  /* Wasmtime needs a status below 126. Retain the full boundary byte. */
  if (output(1,&v,1,&sent) || sent!=n || n==1) finish(1);
  else if (status) finish(status);
#else
  if (output(1,&v,1,&sent) || sent!=n) finish(WRITE_ERROR);
#endif
}
