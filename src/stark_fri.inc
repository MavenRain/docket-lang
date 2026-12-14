/* DK4 version 1. The verifier consumes only expected public data
   and one bounded stream. Reject a suffix even after a valid opening. */
static int statement(AirCall call, const Statement *s) {
  if (!s || s->size>A_PUBLIC || !air_decode(call,&p.pub)) return 0;
  unsigned pos=0, n=0;
  const B *field=NULL;
  for (unsigned i=0;i<13;i++) {
    if (s->size-pos<4) return 0;
    const B *b=s->bytes+pos;
    if (b[0] || b[1]) return 0;
    n=256*b[2]+b[3];
    pos+=4;
    if (n>s->size-pos) return 0;
    field=s->bytes+pos;
    pos+=n;
    if (i==11) {
      if (!n || field[0]>2) return 0;
      p.reply[0]=field[0];
      unsigned at=1;
      if (!field[0]) {
        if (p.pub.type>=D_OPT_NAT) {
          if (n<2 || field[1]>1) return 0;
          p.reply[1]=field[at++];
        }
        if (p.pub.type==D_WORD || p.pub.type==D_NAT || p.reply[1]) {
          if (n-at!=32) return 0;
          U256 x=word_load(field+at);
          memcpy(p.reply+2,x.limb,32);
          at+=32;
        }
      }
      if (at!=n) return 0;
    }
  }
  if (n!=48 || pos!=s->size) return 0;
  memcpy(p.end,field,48);
  memcpy(p.start,call.command+RECORD+4,48);
  memcpy(p.instance,call.command+56,36);
  if (p.reply[0] && memcmp(p.start,p.end,48)) return 0;
  Statement check;
  if (!air_frame(call,&p.pub,p.reply,p.reply+1,p.end,&check) ||
      check.size!=s->size || memcmp(check.bytes,s->bytes,s->size)) return 0;
  Raw empty={0};
  B root[48];
  storage_root(p.pub.profile,&empty,root);
  p.fresh=!memcmp(root,p.start,48);
  p.empty_end=!memcmp(root,p.end,48);
  return 1;
}
static int domain(void) {
  field_init();
  /* omega = 3^((p-1)/8). Check the exact order locally. */
  Fp a=small(3), w=one;
  for (unsigned i=0;i<=248;i++) {
    if (i==248 || i==193 || i==189) w=mul(w,a);
    a=mul(a,a);
  }
  a=one;
  for (unsigned i=0;i<N;i++) {
    p.domain[i]=a;
    p.point[i]=scaled(a);
    a=mul(a,w);
  }
  return same(a,one) && same(p.domain[N/2],sub(zero,one));
}
static Hash parent(unsigned i, Hash l, Hash r) { return digest(NODE,i,&l,r.b,48); }
static void begin_leaf(unsigned i, Hash salt) {
  p.leaf[i]=hash_start(LEAF,i);
  k384_update(&p.leaf[i],p.ctx.b,48);
  k384_update(&p.leaf[i],salt.b,48);
}
/* Independent blinding lines. U hides the quotient coefficients,
   D hides the two coefficients of the FRI batch. */
static void run_pass(unsigned pass, const Raw *r) {
  p.pass=pass;
  p.serial=0;
  p.b0=p.b1=p.c1=p.c2=zero;
  transition(r);
  Fp u0=pass==VERIFY?zero:random_field();
  Fp u1=column(u0);
  Fp d0=pass==VERIFY?zero:random_field();
  column(d0);
  if (pass==COMPOSE) {
    p.c1=add(p.c1,u0);
    p.c2=add(p.c2,u1);
  }
  if (pass==VERIFY) p.c1=add(p.c1,mont(u1,p.point[p.q]));
}
static int decode_at(Fp *out, const B *b) {
  if (fp_decode(out,b)) return 1;
  reject();
  return 0;
}
static unsigned protocol(unsigned mode, const Statement *s, const Raw *r, const B *seed) {
  int verify=mode==T4_VERIFY;
  B h[T4_HEADER]={'D','K',4,1,1,(B)p.ranks,(B)(p.cells>>8),(B)p.cells};
  K384 ctx=hash_start(CONTEXT,(unsigned)s->size);
  k384_update(&ctx,h,8);
  k384_update(&ctx,s->bytes,s->size);
  p.ctx=finish_hash(&ctx);
  Hash tree[2*N], salt;
  if (verify) {
    B first[8];
    if (!t4_read(first,8) || memcmp(h,first,8) || !t4_read(h+8,sizeof h-8)) return T4_INVALID;
  } else {
    p.key=digest(SEED,0,&p.ctx,seed,48);
    for (unsigned i=0;i<N;i++) begin_leaf(i,digest(SALT,i,&p.key,NULL,0));
    run_pass(SEAL,r);
    if (p.error) return p.error;
    for (unsigned i=0;i<N;i++) tree[N+i]=finish_hash(&p.leaf[i]);
    for (unsigned j=N-1;j;j--) tree[j]=parent(j,tree[2*j],tree[2*j+1]);
    memcpy(h+8,tree[1].b,48);
  }
  Hash base=digest(COMBINE,0,&p.ctx,h+8,48);
  p.alpha=scaled(sample(COMBINE,base,1));
  p.beta=scaled(sample(BATCH,base,2));
  if (same(p.alpha,zero) || same(p.beta,zero)) return T4_INVALID;
  Fp u,v,b[N];
  if (!verify) {
    run_pass(COMPOSE,r);
    if (p.error) return p.error;
    fp_encode(h+56,p.c1);
    fp_encode(h+88,p.c2);
    for (unsigned i=0;i<N;i++)
      fp_encode(h+120+32*i,add(p.b0,mont(p.b1,p.point[i])));
  }
  if (!decode_at(&u,h+56) || !decode_at(&v,h+88)) return T4_INVALID;
  for (unsigned i=0;i<N;i++) if (!decode_at(&b[i],h+120+32*i)) return T4_INVALID;
  /* All eight batch symbols are committed in full. Fold opposite
     points to one constant. Cross multiply to avoid division. */
  enum { LAST=120+32*N, PATH=LAST+32 };
  Hash fs=digest(FOLD,0,&base,h+56,LAST-56);
  Fp gamma=sample(FOLD,fs,0), last;
  if (!verify) fp_encode(h+LAST,add(p.b0,mul(gamma,p.b1)));
  if (!decode_at(&last,h+LAST)) return T4_INVALID;
  for (unsigned i=0;i<N/2;i++) {
    Fp a=b[i], d=b[i+N/2];
    Fp l=mont(sub(add(last,last),add(a,d)),p.point[i]);
    if (!same(l,mul(gamma,sub(a,d)))) return T4_INVALID;
  }
  Hash coins=digest(QUERY,0,&fs,h+LAST,32);
  p.q=coins.b[0]&(N-1);
  unsigned node=N+p.q;
  if (!verify) {
    salt=digest(SALT,p.q,&p.key,NULL,0);
    memcpy(h+PATH,salt.b,48);
    for (unsigned j=1;j<=3;j++,node>>=1) memcpy(h+PATH+48*j,tree[node^1].b,48);
    if (!t4_write(h,sizeof h)) return T4_STREAM;
    run_pass(OPEN,r);
    flush();
    return p.error;
  }
  memcpy(salt.b,h+PATH,48);
  begin_leaf(p.q,salt);
  run_pass(VERIFY,NULL);
  if (p.error || !t4_read(NULL,0)) return T4_INVALID;
  Hash path=finish_hash(&p.leaf[p.q]);
  for (unsigned j=1;j<=3;j++,node>>=1) {
    Hash sib;
    memcpy(sib.b,h+PATH+48*j,48);
    path=(node&1)?parent(node>>1,sib,path):parent(node>>1,path,sib);
  }
  Fp expect=mont(add(u,mont(v,p.point[p.q])),p.point[p.q]);
  if (memcmp(path.b,h+8,48) || !same(p.b0,b[p.q]) || !same(p.c1,expect)) reject();
  return p.error;
}
/* The C fixture API also accepts a Raw from a local caller. Check all
   lanes before substituting constants for the public padding. The
   equations still bind the private image to the public start root. */
static int canonical_input(const Raw *r) {
  unsigned cap=(unsigned)p.pub.profile.capacity;
  if (r->count>128 || (cap ? r->head>=cap || r->count>cap :
      r->head>256-r->count) || memcmp(r->root,p.start,48)) return 0;
  for (unsigned i=(unsigned)r->used;i<128;i++)
    for (unsigned j=0;j<4;j++)
      if (r->entry[i].key.limb[j] || r->entry[i].value.limb[j]) return 0;
  for (unsigned i=0;i<256;i++) {
    if (r->cell[i].present) {
      if (r->cell[i].present!=1 || (cap && i>=cap)) return 0;
    } else for (unsigned j=0;j<4;j++) if (r->cell[i].data.limb[j]) return 0;
  }
  B root[48];
  storage_root(p.pub.profile,r,root);
  return !memcmp(root,p.start,48);
}
unsigned t4_run(unsigned mode, AirCall call, const Statement *s, const Raw *r,
                unsigned ranks, unsigned cells, const B *seed) {
  if (mode==T4_PROVE || (mode==T4_FIXTURE && !seed)) return T4_ENTROPY;
  if (mode>T4_FIXTURE || (mode==T4_FIXTURE)!=!!r || (!mode && seed)) return T4_INVALID;
  if (ranks>128 || cells>256) return T4_RANGE;
  memset(&p,0,sizeof p);
  p.ranks=ranks;
  p.cells=cells;
  if (!statement(call,s) || !domain()) return T4_INVALID;
  if (r) {
    if (r->used>ranks || (p.fresh && (r->used || r->count || r->head))) return T4_RANGE;
    for (unsigned i=p.fresh?0:cells;i<256;i++) if (r->cell[i].present) return T4_RANGE;
    if (!canonical_input(r)) return T4_INVALID;
  }
  unsigned status=protocol(mode,s,r,seed);
  memset(&p,0,sizeof p);
  return status;
}
