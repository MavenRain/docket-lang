/* Offline client for the S5 byte grammar. PDF pages 1, 4 to 8.
   First check all continuations, then run one path on a private image.
   The only output is the complete scoped observation or a refusal. */
#include "client.h"
#include "keccak.h"
#include <string.h>

typedef unsigned char Byte;
typedef struct { const Byte *p; size_t n; } Reader;
typedef struct { unsigned kind, op, guard, right; Datum a, b; } Node;
typedef struct { unsigned end, depth, node; DataType payload; } Arm;
typedef struct {
  Node nodes[NODE_MAX];
  unsigned used, writer;
  DataType result;
  Byte id[32];
} Program;

static unsigned wide(const Byte *p) {
  return ((unsigned)p[0]<<24) | ((unsigned)p[1]<<16) | ((unsigned)p[2]<<8) | p[3];
}

static const Byte *take(Reader *r, size_t n) {
  if (n>r->n) return NULL;
  const Byte *p=r->p;
  r->p+=n;
  r->n-=n;
  return p;
}

static int zero(const Byte *p, size_t n) {
  for (size_t i=0;i<n;i++) if (p[i]) return 0;
  return 1;
}

static int record(const Byte *p, Profile *out) {
  if (memcmp(p,"DKC\1",4) || zero(p+4,32) || zero(p+36,20)) return 0;
  p+=56;
  if (p[0]>1 || p[1]>1 || p[2]>1 || p[3]>1 || !zero(p+4,31)) return 0;
  unsigned c=p[35], i=4*p[0]+2*p[1]+p[2];
  if (p[3]) {
    if (!c || c>128 || memcmp(p+36,runtime_id[128*i+c-1],32)) return 0;
  } else if (c || !zero(p+36,32)) return 0;
  *out=(Profile){{p[0]+1,p[1]+1,p[2]+1,D_UNIT},p[3],c};
  return 1;
}

#ifndef __wasm__
int client_ring_profile(const Byte *bytes, size_t n, Profile *out) {
  Profile p;
  if (!bytes || !out || n!=RECORD || !record(bytes,&p) || !p.bounded) return 0;
  *out=p;
  return 1;
}
#endif

static size_t slot(Profile p, size_t h, size_t i) {
  if (p.bounded && i>=p.capacity-h) return i-(p.capacity-h);
  return h+i;
}

static size_t short_at(const Byte *p) { return 256u*p[0]+p[1]; }

static int snapshot(Profile p, Reader s, Raw *r) {
  const Byte *h=take(&s,54);
  if (!h) return 0;
  r->used=short_at(h+48);
  r->head=short_at(h+50);
  r->count=short_at(h+52);
  if (r->used>128 || r->count>128 ||
      (p.bounded ? r->head>=p.capacity || r->count>p.capacity :
                   r->head>256-r->count)) return 0;
  for (size_t i=0;i<r->used;i++) {
    const Byte *x=take(&s,64);
    if (!x || (i && memcmp(x-64,x,32)>=0)) return 0;
    r->entry[i]=(Binding){word_load(x),word_load(x+32)};
  }
  const Byte *n=take(&s,2);
  if (!n || short_at(n)>256 || s.n!=33*short_at(n)) return 0;
  for (size_t i=0;i<short_at(n);i++) {
    const Byte *x=take(&s,33);
    if (!x || (i && x[-33]>=x[0]) || (p.bounded && x[0]>=p.capacity)) return 0;
    r->cell[x[0]]=(Cell){1,word_load(x+1)};
  }
  for (size_t i=0;i<r->count;i++)
    if (!r->cell[slot(p,r->head,i)].present) return 0;
  storage_root(p,r,r->root);
  return !memcmp(r->root,h,48);
}

/* Use present as slot+1 only in a checked expression. The result
   of evaluating it is an ordinary datum with an option tag. */
static int expression(Reader *s, const DataType *types, unsigned depth, Datum *d) {
  const Byte *tag=take(s,1);
  if (!tag || *tag>3) return 0;
  if (!*tag) {
    const Byte *v=take(s,4);
    if (!v || wide(v)>=depth) return 0;
    d->present=depth-wide(v);
    d->type=types[d->present-1];
  } else {
    d->type=(DataType)(*tag-1);
    if (d->type!=D_UNIT) {
      const Byte *v=take(s,32);
      if (!v) return 0;
      d->data=word_load(v);
    }
  }
  return 1;
}

static DataType answer(Profile p, unsigned op) {
  if (op==T_GET) return p.types.value==D_NAT?D_OPT_NAT:D_OPT_WORD;
  if (op==T_PEEK || op==T_DEQ) return p.types.item==D_NAT?D_OPT_NAT:D_OPT_WORD;
  return op==T_SIZE?D_NAT:D_UNIT;
}

/* A pending arm saves only the enclosing prefix. Inner extensions
   never overwrite it. A node occupies a strictly positive span. */
static int check(Profile p, const Byte *tree, unsigned size, Program *prog) {
  DataType types[TREE_DEPTH];
  Arm arms[NODE_MAX];
  unsigned depth=0, pending=0, end=size, at=0;
  while (at<end && prog->used<NODE_MAX) {
    if (end-at<5) return 0;
    unsigned z=wide(tree+at+1);
    if (z!=end-at-5) return 0;
    Reader s={tree+at+5,z};
    unsigned index=prog->used++;
    Node *v=&prog->nodes[index];
    v->kind=tree[at];
    if (v->kind==0) {
      if (!expression(&s,types,depth,&v->a) || s.n || v->a.type!=prog->result) return 0;
      if (!pending) return end==size;
      Arm a=arms[--pending];
      at=end;
      end=a.end;
      depth=a.depth;
      types[depth++]=a.payload;
      prog->nodes[a.node].right=prog->used;
    } else if (v->kind==1) {
      const Byte *op=take(&s,1);
      if (!op || (*op&127)>6 || depth>=TREE_DEPTH) return 0;
      v->op=(*op&127)+1;
      v->guard=*op>>7;
      if (v->guard && v->op!=T_PUT && v->op!=T_ENQ) return 0;
      if (p.bounded && v->op==T_ENQ && !v->guard) return 0;
      if (v->op<=T_ENQ && (!expression(&s,types,depth,&v->a) ||
          v->a.type!=(v->op==T_ENQ?p.types.item:p.types.key))) return 0;
      if (v->op==T_PUT && (!expression(&s,types,depth,&v->b) || v->b.type!=p.types.value)) return 0;
      if (v->op>=T_PUT && v->op<=T_DEQ) prog->writer=1;
      types[depth++]=answer(p,v->op);
      at=end-(unsigned)s.n;
    } else if (v->kind==2) {
      if (!expression(&s,types,depth,&v->a) || v->a.type<D_OPT_NAT ||
          depth>=TREE_DEPTH || s.n<10 || wide(s.p+1)>s.n-10) return 0;
      arms[pending++]=(Arm){end,depth,index,v->a.type==D_OPT_NAT?D_NAT:D_WORD};
      at=end-(unsigned)s.n;
      end=at+5+wide(s.p+1);
    } else return 0;
  }
  return 0;
}

static int decode(Profile p, const Byte *f, size_t n, Program *prog) {
  if (n<FRAME || n>PREFIX+WIRE_MAX || memcmp(f,"DK\1",3) || f[3]>7) return 0;
  Byte msg[WIRE_MAX+8]={'D','K','P'};
  memcpy(msg+3,f,4);
  unsigned op=f[3], z;
  if (!op) {
    if (n<=PREFIX || f[52]>D_OPT_WORD) return 0;
    z=(unsigned)(n-PREFIX);
    memcpy(msg+7,f+52,z+1);
  } else {
    unsigned args=op==T_PUT?2:op<=T_ENQ?1:0;
    if (n!=FRAME+32*args) return 0;
    msg[7]=(Byte)answer(p,op);
    Byte *b=msg+8;
    z=16+33*args;
    b[0]=1;
    b[4]=(Byte)(z-5);
    b[5]=(Byte)(op-1+(p.bounded && op==T_ENQ?128:0));
    for (unsigned i=0;i<args;i++) {
      b[6+33*i]=(Byte)(1+(i?p.types.value:op==T_ENQ?p.types.item:p.types.key));
      memcpy(b+7+33*i,f+FRAME+32*i,32);
    }
    b[z-6]=5;
  }
  prog->result=(DataType)msg[7];
  if (!check(p,msg+8,z,prog)) return 0;
  keccak256(msg,z+8,prog->id);
  return 1;
}

static Datum value(Datum e, const Datum *env) {
  return e.present?env[e.present-1]:e;
}

static unsigned step(Profile p, Raw *r, const Node *v, const Datum *env, Datum *d) {
  unsigned op=v->op;
  d->type=answer(p,op);
  if (op<=T_ERASE) {
    U256 key=value(v->a,env).data;
    size_t i=0;
    while (i<r->used && u256_cmp(&r->entry[i].key,&key)<0) i++;
    int hit=i<r->used && !u256_cmp(&r->entry[i].key,&key);
    if (op==T_GET) {
      if (hit) {
        d->present=1;
        d->data=r->entry[i].value;
      }
    } else if (op==T_PUT) {
      if (v->guard && hit) return D_OCCUPIED;
      if (!hit) {
        if (r->used==MODEL_LIMIT) return RESOURCE;
        for (size_t j=r->used;j>i;j--) r->entry[j]=r->entry[j-1];
        r->used++;
      }
      r->entry[i]=(Binding){key,value(v->b,env).data};
    } else if (hit) {
      for (size_t j=i+1;j<r->used;j++) r->entry[j-1]=r->entry[j];
      r->entry[--r->used]=(Binding){0};
    }
  } else if (op==T_ENQ) {
    if (p.bounded && r->count==p.capacity) return D_FULL;
    if (r->count==MODEL_LIMIT || (!p.bounded && r->head+r->count==RAW_CELLS)) return RESOURCE;
    r->cell[slot(p,r->head,r->count)]=(Cell){1,value(v->a,env).data};
    r->count++;
  } else if (op==T_SIZE) u256_from_u64(&d->data,r->count);
  else if (r->count) {
    d->present=1;
    d->data=r->cell[r->head].data;
    if (op==T_DEQ) {
      r->cell[r->head]=(Cell){0};
      r->head=slot(p,r->head,1);
      r->count--;
    }
  }
  return 0;
}

static unsigned run(Profile p, const Program *prog, Raw *r, Datum *out) {
  Datum env[TREE_DEPTH];
  unsigned pc=0, depth=0;
  while (pc<prog->used) {
    const Node *v=&prog->nodes[pc++];
    if (!v->kind) {
      *out=value(v->a,env);
      storage_root(p,r,r->root);
      return D_OK;
    }
    Datum y={0};
    if (v->kind==2) {
      y=value(v->a,env);
      if (!y.present) continue;
      pc=v->right;
      y.present=0;
      y.type=y.type==D_OPT_NAT?D_NAT:D_WORD;
    } else {
      unsigned status=step(p,r,v,env,&y);
      if (status) return status;
    }
    if (depth>=TREE_DEPTH) return BAD_INPUT;
    env[depth++]=y;
  }
  return BAD_INPUT;
}

static Byte *payload(Byte *b, unsigned tag, Datum d) {
  Byte *start=b++;
  *b++=(Byte)tag;
  if (tag==D_OK) {
    if (d.type>=D_OPT_NAT) *b++=(Byte)d.present;
    if (d.present || d.type==D_NAT || d.type==D_WORD) {
      word_store(b,d.data);
      b+=32;
    }
  }
  *start=(Byte)(b-start-1);
  return b;
}

static Byte *put16(Byte *b, size_t z) {
  b[0]=(Byte)(z>>8);
  b[1]=(Byte)z;
  return b+2;
}

static Byte *entries(Byte *b, const Raw *r) {
  for (size_t i=0;i<r->used;i++,b+=64) {
    word_store(b,r->entry[i].key);
    word_store(b+32,r->entry[i].value);
  }
  return b;
}

/* The raw section includes all present cells, even outside the word.
   Only a successful local preflight can select the tentative copy. */
static size_t observe(Profile p, const Program *prog, unsigned tag, Datum d, const Raw *r, Byte *out) {
  memcpy(out,"DKO\1",4);
  memcpy(out+4,prog->id,32);
  out[36]=(Byte)prog->result;
  Byte *b=payload(out+37,prog->writer?NO_T6:tag,d);
  b=payload(b,tag,d);
  memcpy(b,r->root,48);
  b=put16(b+48,r->used);
  b=put16(b,r->head);
  b=entries(put16(b,r->count),r);
  Byte *length=b;
  b+=2;
  unsigned n=0;
  for (unsigned i=0;i<RAW_CELLS;i++) if (r->cell[i].present) {
    *b++=(Byte)i;
    word_store(b,r->cell[i].data);
    b+=32;
    n++;
  }
  put16(length,n);
  b=entries(put16(b,r->used),r);
  b=put16(b,r->count);
  for (size_t i=0;i<r->count;i++,b+=32) word_store(b,r->cell[slot(p,r->head,i)].data);
  return (size_t)(b-out);
}

size_t client_run(const Byte *cmd, size_t n, const Byte *fixture, size_t m, Byte *out) {
  Profile p;
  Program prog={0};
  Raw start={0};
  if (n<RECORD || n>COMMAND_MAX) return out[0]=BAD_INPUT,1;
  if (m<FIXTURE_MIN || m>FIXTURE_MAX) return out[0]=BAD_SERVICE,1;
  if (!record(cmd,&p) || memcmp(cmd,fixture,RECORD))
    return out[0]=BAD_RECORD,1;
  if (!decode(p,cmd+RECORD,n-RECORD,&prog)) return out[0]=BAD_INPUT,1;
  if (!snapshot(p,(Reader){fixture+RECORD,m-RECORD},&start)) return out[0]=BAD_STORE,1;
  if (memcmp(start.root,cmd+RECORD+4,48)) return out[0]=STALE,1;
  Raw draft=start;
  Datum d={0};
  unsigned tag=run(p,&prog,&draft,&d);
  if (tag>=BAD_INPUT) return out[0]=(Byte)tag,1;
  return observe(p,&prog,tag,d,tag==D_OK?&draft:&start,out);
}

#if defined(DOCKET_AIR) || defined(DOCKET_STARK)
/* The offline witness uses the same private steps as the client. */
#include "air_witness.inc"
#endif
