/* Shared public decoder. Keep the native S8 witness independent of T4. */
#include "air.h"

static void scalar_lanes(Lane *x, U256 v) {
  for (unsigned j=0;j<4;j++) x[j]=v.limb[j];
}

static int load_call(AirCall call, Profile *p, Program *prog) {
  if (!call.command || call.size<RECORD || call.size>COMMAND_MAX ||
      !record(call.command,p)) return 0;
  return decode(*p,call.command+RECORD,call.size-RECORD,prog);
}

int air_decode(AirCall call, AirCode *out) {
  Program prog={0};
  Profile p;
  if (!load_call(call,&p,&prog)) return 0;
  memset(out,0,sizeof *out);
  out->profile=p;
  out->writer=prog.writer;
  out->type=prog.result;
  memcpy(out->program,prog.id,32);
  for (unsigned i=0;i<prog.used;i++) {
    const Node *v=&prog.nodes[i];
    Lane *z=out->rom[i];
    z[OP]=v->kind==2?A_CASE:v->op;
    z[GUARD]=v->guard;
    z[RIGHT]=v->right;
    z[LOCAL_A]=v->a.present;
    z[LOCAL_B]=v->b.present;
    scalar_lanes(z+LIT_A,v->a.data);
    scalar_lanes(z+LIT_B,v->b.data);
  }
  /* Invalid opcode in the unused suffix. */
  for (unsigned i=prog.used;i<128;i++) out->rom[i][OP]=9;
  return 1;
}

#ifdef DOCKET_STARK
#include "stark.h"
int t4_snapshot(AirCall call, const Byte *fixture, size_t n, Raw *raw) {
  Profile p;
  if (!call.command || call.size<RECORD+FRAME || call.size>COMMAND_MAX ||
      !fixture || n<FIXTURE_MIN || n>FIXTURE_MAX || !raw ||
      !record(call.command,&p) || memcmp(call.command,fixture,RECORD)) return 0;
  memset(raw,0,sizeof *raw);
  return snapshot(p,(Reader){fixture+RECORD,n-RECORD},raw) &&
         !memcmp(raw->root,call.command+RECORD+4,48);
}
#endif

#ifdef DOCKET_AIR
static void witness_read(Profile p, const Raw *r, unsigned op, U256 x, Lane *z) {
  if (op>=T_GET && op<=T_ERASE) {
    for (size_t i=0;i<r->used;i++) if (!u256_cmp(&x,&r->entry[i].key)) {
      z[READ_TAG]=1;
      scalar_lanes(z+READ_DATA,r->entry[i].value);
      break;
    }
  } else if ((op==T_DEQ || op==T_PEEK) && r->count) {
    z[READ_TAG]=1;
    scalar_lanes(z+READ_DATA,r->cell[r->head].data);
  } else if (op==T_ENQ && r->count<128 && (!p.bounded || r->count<p.capacity)
             && (p.bounded || r->head+r->count<256)) {
    Cell c=r->cell[slot(p,r->head,r->count)];
    z[READ_TAG]=c.present;
    scalar_lanes(z+READ_DATA,c.data);
  }
}

static unsigned trace_run(Profile p, const Program *prog, Raw *r, AirTrace *t, Datum *result) {
  Datum env[TREE_DEPTH];
  unsigned pc=0, depth=0;
  while (pc<prog->used) {
    const Node *v=&prog->nodes[pc];
    Lane *z=t->row[pc];
    unsigned op=v->kind==2?A_CASE:v->op;
    z[ACTIVE]=1;
    z[PC]=pc++;
    z[SELECTOR+op]=1;
    Datum x=value(v->a,env), y=value(v->b,env), d={0};
    z[A_TAG]=x.present;
    scalar_lanes(z+ARG_A,x.data);
    scalar_lanes(z+ARG_B,y.data);
    witness_read(p,r,op,x.data,z);
    unsigned tag=0;
    if (!op) {
      d=x;
      *result=x;
      storage_root(p,r,r->root);
      pc=A_HALT;
    } else if (op==A_CASE) {
      if (x.present) {
        d=x;
        d.present=0;
        d.type=x.type==D_OPT_NAT?D_NAT:D_WORD;
        pc=v->right;
      }
    } else {
      tag=step(p,r,v,env,&d);
      if (tag>=BAD_INPUT) return tag;
      if (tag) pc=A_HALT;
      else if (op==T_PUT || op==T_ENQ) {
        z[WRITE_TAG]=1;
        scalar_lanes(z+WRITE_DATA,op==T_PUT?y.data:x.data);
      }
    }
    z[STOP]=tag;
    z[NEXT]=pc;
    z[RESULT_TAG]=d.present;
    scalar_lanes(z+RESULT_DATA,d.data);
    z[USED]=r->used;
    z[HEAD]=r->head;
    z[COUNT]=r->count;
    if (!op || tag) return tag;
    if (op!=A_CASE || x.present) {
      if (depth>=TREE_DEPTH) return BAD_INPUT;
      env[depth++]=d;
    }
  }
  return BAD_INPUT;
}

unsigned air_witness(AirCall call, const Byte *fixture, size_t m, AirTrace *t,
                     Statement *s, Byte *envelope, size_t *length) {
  Profile p;
  Program prog={0};
  Raw start={0};
  *length=0;
  s->size=0;
  if (!call.command || call.size<RECORD || call.size>COMMAND_MAX) return BAD_INPUT;
  if (!fixture || m<FIXTURE_MIN || m>FIXTURE_MAX) return BAD_SERVICE;
  if (!record(call.command,&p) || memcmp(call.command,fixture,RECORD)) return BAD_RECORD;
  if (!decode(p,call.command+RECORD,call.size-RECORD,&prog)) return BAD_INPUT;
  if (!snapshot(p,(Reader){fixture+RECORD,m-RECORD},&start)) return BAD_STORE;
  if (memcmp(start.root,call.command+RECORD+4,48)) return STALE;
  memset(t,0,sizeof *t);
  Raw draft=start;
  Datum d={0};
  unsigned tag=trace_run(p,&prog,&draft,t,&d);
  if (tag>=BAD_INPUT) return tag;
  const Raw *after=tag?&start:&draft;
  air_flatten(&start,t->start);
  air_flatten(after,t->end);
  air_paths(&start,t->tree[0]);
  air_paths(after,t->tree[1]);
  AirCode code;
  Lane reply[6]={0};
  reply[0]=tag;
  reply[1]=d.present;
  scalar_lanes(reply+2,d.data);
  if (!air_decode(call,&code) || !air_frame(call,&code,reply,reply+1,after->root,s)) return BAD_INPUT;
  *length=observe(p,&prog,tag,d,after,envelope);
  return 0;
}
#endif
