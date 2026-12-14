/* Specialize the public ROM of air.c. Inline single-use advice
   expressions. Retain fresh columns for products and every bit.
   PDF pages 1 to 8. Never branch on a private value to emit a gate. */
typedef struct { V tag, data[4]; } Value;
static Value unit(void) {
  Value v;
  v.tag=k(0);
  for (unsigned j=0;j<4;j++) v.data[j]=k(0);
  return v;
}
static Value select_value(V test, Value x, Value y) {
  Value v;
  v.tag=choose(test,x.tag,y.tag);
  for (unsigned j=0;j<4;j++) v.data[j]=choose(test,x.data[j],y.data[j]);
  return v;
}
/* Compute x-y-in = d-2^width*out. The operands fit width bits.
   The equality is in Fp, even when the packed low word wraps. */
static V borrow_bit(V x, V y, V in, unsigned width, V *eq) {
  if (x.fixed && y.fixed && in.fixed) {
    if (eq) *eq=k(x.v==y.v);
    return k(x.v<y.v || (x.v==y.v && in.v));
  }
  Lane diff=x.v-y.v-in.v;
  V out=bit(x.v<y.v || (x.v==y.v && in.v)), d=k(0), borrow=out;
  V all=k(1);
  for (unsigned i=width;i;i--) {
    V t=bit((diff>>(i-1))&1);
    d=plus(plus(d,d),t);
    borrow=plus(borrow,borrow);
    if (eq) all=both(all,inv(t));
  }
  equal(plus(x,borrow),plus(plus(d,y),in));
  if (eq) *eq=all;
  return out;
}
static V lt(V a, V b) { return borrow_bit(a,b,k(0),10,NULL); }
static V match(V a, V b) {
  V eq;
  borrow_bit(a,b,k(0),10,&eq);
  return eq;
}
static V before_word(const V *a, const V *b) {
  V borrow=k(0);
  for (unsigned j=0;j<4;j++) borrow=borrow_bit(a[j],b[j],borrow,64,NULL);
  return borrow;
}
static void vacant(V used, const V *data, unsigned n) {
  for (unsigned j=0;j<n;j++) {
    V v=choose(used,k(0),data[j]);
    equal(v,k(0));
  }
}
static V counter(Lane x) {
  if (p.fresh) return k(0);
  V v=private_word(x), bits[10];
  return unpack(v,bits,10);
}
static V cycle(V at, unsigned cap) {
  if (!cap) return at;
  V inside=lt(at,k(cap));
  /* The discarded alternative may be negative. Express the
     selected subtraction as at minus a nonnegative multiple. */
  V remove=choose(inside,k(0),k(cap));
  return minus(at,remove);
}
static void initial_image(Image *a, const Raw *r, unsigned cap) {
  V used[128];
  a->used=counter(r?r->used:0);
  a->head=counter(r?r->head:0);
  a->count=counter(r?r->count:0);
  equal(lt(a->used,k(p.ranks+1)),k(1));
  equal(lt(a->count,k(129)),k(1));
  equal(lt(a->head,k(cap?cap:257)),k(1));
  if (cap) equal(lt(a->count,k(cap+1)),k(1));
  else equal(lt(plus(a->head,a->count),k(257)),k(1));
  for (unsigned i=0;i<128;i++) {
    V *v=a->rank[i];
    unsigned enabled=!p.fresh && i<p.ranks;
    used[i]=enabled?lt(k(i),a->used):k(0);
    for (unsigned j=0;j<8;j++) {
      Lane x=r?(j<4?r->entry[i].key.limb[j]:r->entry[i].value.limb[j-4]):0;
      v[j]=enabled?private_word(x):k(0);
    }
    if (!enabled) continue;
    vacant(used[i],v,8);
    if (i) {
      V ordered=before_word(a->rank[i-1],v);
      equal(both(used[i],inv(ordered)),k(0));
    }
  }
  for (unsigned i=0;i<256;i++) {
    V *v=a->cell[i];
    unsigned enabled=!p.fresh && i<p.cells && (!cap || i<cap);
    v[0]=enabled?bit(r?r->cell[i].present:0):k(0);
    for (unsigned j=0;j<4;j++) v[j+1]=enabled?private_word(r?r->cell[i].data.limb[j]:0):k(0);
    if (enabled) vacant(v[0],v+1,4);
    if (!cap || i<cap) {
      V below=lt(k(i),a->head);
      V base=choose(below,k(i+(cap?cap:256)),k(i));
      V live=lt(minus(base,a->head),a->count);
      if (!cap) live=both(inv(below),live);
      equal(both(live,inv(v[0])),k(0));
    }
  }
  if (!p.fresh) root_of(a,used,p.start);
}
/* Old reads precede every edit. Scan right shifts from the old
   previous rank. A left shift can still use the next rank in place. */
static V map_op(Image *a, unsigned op, unsigned guard, V on, Value x, Value y,
                Value *reply, unsigned limit) {
  V less[128], hit=k(0);
  for (unsigned i=0;i<limit;i++) {
    V *v=a->rank[i];
    V valid=lt(k(i),a->used);
    V before=before_word(v,x.data);
    less[i]=both(valid,before);
    V after=before_word(x.data,v);
    V same_key=both(inv(before),inv(after));
    V found=both(valid,same_key);
    hit=either(hit,found);
    if (op==T_GET) for (unsigned j=0;j<4;j++)
      reply->data[j]=choose(found,v[4+j],reply->data[j]);
  }
  if (op==T_GET) {
    reply->tag=hit;
    return k(0);
  }
  V stop=guard?both(on,hit):k(0);
  V put=op==T_PUT?minus(on,stop):k(0);
  V ins=both(put,inv(hit)), del=op==T_ERASE?both(on,hit):k(0);
  V full=match(a->used,k(128));
  equal(both(full,ins),k(0));
  a->used=minus(plus(a->used,ins),del);
  V prev[8];
  for (unsigned j=0;j<8;j++) prev[j]=k(0);
  for (unsigned i=0;i<limit;i++) {
    V suffix=inv(less[i]);
    V first=both(suffix,i?less[i-1]:k(1));
    V edit=both(put,first);
    V right=both(ins,suffix), left=both(del,suffix);
    for (unsigned j=0;j<8;j++) {
      V here=a->rank[i][j];
      V shifted=choose(left,i+1<limit?a->rank[i+1][j]:k(0),here);
      shifted=choose(right,prev[j],shifted);
      a->rank[i][j]=choose(edit,j<4?x.data[j]:y.data[j-4],shifted);
      prev[j]=here;
    }
  }
  return stop;
}
static V queue_op(Image *a, unsigned cap, unsigned op, V on, Value x, Value *reply) {
  if (op==T_SIZE) {
    reply->data[0]=a->count;
    return k(0);
  }
  V nonempty=lt(k(0),a->count);
  V read=op==T_ENQ?k(0):both(on,nonempty);
  V pop=op==T_DEQ?read:k(0);
  V at=a->head, push=k(0), stop=k(0);
  if (op==T_ENQ) {
    if (cap) stop=both(on,match(a->count,k(cap)));
    push=minus(on,stop);
    at=cycle(plus(a->head,a->count),cap);
    V ok=lt(a->count,k(128));
    equal(both(push,inv(ok)),k(0));
    ok=lt(at,k(256));
    equal(both(push,inv(ok)),k(0));
  } else reply->tag=read;
  V found=k(0);
  for (unsigned i=0;i<(cap?cap:256);i++) {
    V *v=a->cell[i];
    V take=match(k(i),at);
    V get=both(take,read), clear=both(take,pop), write=both(take,push);
    found=choose(take,v[0],found);
    V old=choose(clear,k(0),v[0]);
    v[0]=choose(write,k(1),old);
    for (unsigned j=0;j<4;j++) {
      reply->data[j]=choose(get,v[j+1],reply->data[j]);
      old=choose(clear,k(0),v[j+1]);
      v[j+1]=choose(write,x.data[j],old);
    }
  }
  equal(both(read,inv(found)),k(0));
  a->count=minus(plus(a->count,push),pop);
  a->head=cycle(plus(a->head,pop),cap);
  return stop;
}
static Value operand(const Lane *rom, unsigned i, const Value *env) {
  unsigned local=(unsigned)rom[LOCAL_A+i];
  if (local) return env[local-1];
  Value x=unit();
  for (unsigned j=0;j<4;j++) x.data[j]=k(rom[LIT_A+4*i+j]);
  return x;
}
static void execute_rows(Image *a, unsigned cap) {
  V active[129], finished=k(0), reason=k(0);
  Value env[64], answer=unit();
  unsigned depth[129]={0}, limit=p.fresh?0:p.ranks;
  for (unsigned i=0;i<129;i++) active[i]=k(0);
  for (unsigned i=0;i<64;i++) env[i]=unit();
  active[0]=bit(1);
  equal(active[0],k(1));
  for (unsigned i=0;i<128 && !p.error;i++) {
    const Lane *rom=p.pub.rom[i];
    unsigned op=(unsigned)rom[OP], d=depth[i];
    V on=active[i];
    if (op>A_CASE) {
      equal(on,k(0));
      continue;
    }
    Value x=operand(rom,0,env), y=operand(rom,1,env), reply=unit();
    if (!op) {
      answer=select_value(on,x,answer);
      finished=plus(finished,on);
      continue;
    }
    if (d>=64) { reject(); break; }
    V bind=on;
    if (op==A_CASE) {
      unsigned right=(unsigned)rom[RIGHT];
      if (right<=i+1 || right>=128) { reject(); break; }
      bind=both(on,x.tag);
      active[i+1]=minus(on,bind);
      active[right]=bind;
      depth[i+1]=d;
      depth[right]=d+1;
      reply=x;
      reply.tag=k(0);
    } else {
      V stop;
      if (op<=T_ERASE) {
        if (op==T_PUT && limit<128) limit++;
        stop=map_op(a,op,(unsigned)rom[GUARD],on,x,y,&reply,limit);
      } else stop=queue_op(a,cap,op,on,x,&reply);
      reason=plus(reason,op==T_ENQ?plus(stop,stop):stop);
      finished=plus(finished,stop);
      bind=minus(on,stop);
      active[i+1]=bind;
      depth[i+1]=d+1;
    }
    env[d]=select_value(bind,reply,env[d]);
  }
  equal(active[128],k(0));
  equal(finished,k(1));
  equal(reason,k(p.reply[0]));
  equal(answer.tag,k(p.reply[1]));
  for (unsigned j=0;j<4;j++) equal(answer.data[j],k(p.reply[j+2]));
}
static void transition(const Raw *r) {
  unsigned cap=(unsigned)p.pub.profile.capacity;
  Image work;
  Image *a=&work;
  initial_image(a,r,cap);
  if (p.error) return;
  execute_rows(a,cap);
  /* A public stop selects the exact start image by construction.
     Its root has already been constrained. No tentative lane survives. */
  if (p.error || p.reply[0]) return;
  V present[128];
  unsigned ranks=p.empty_end?0:p.ranks, cells=p.empty_end?0:p.cells;
  equal(lt(a->used,k(ranks+1)),k(1));
  for (unsigned i=0;i<128;i++) {
    present[i]=i<ranks?lt(k(i),a->used):k(0);
    if (i>=ranks) vacant(k(0),a->rank[i],8);
  }
  for (unsigned i=cells;i<256;i++) {
    vacant(k(0),a->cell[i],5);
    a->cell[i][0]=k(0);
  }
  if (p.empty_end) {
    equal(a->head,k(0));
    equal(a->count,k(0));
  } else root_of(a,present,p.end);
}
