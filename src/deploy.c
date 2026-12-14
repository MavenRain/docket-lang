/* T2. One immutable transcript. No live services or signing interface.
   The command checks a complete T1 bundle before it reads any quote. */
#include "deploy.h"
#include "keccak.h"
#include "front/u256.h"
#include <string.h>
typedef unsigned char Byte;
typedef struct { const Byte *p; size_t n; unsigned id; } Input;
typedef struct { Byte *p; unsigned n, cap; int bad; } Output;
typedef struct {
  Byte address[20];
  U256 required, balance, pending, available, deficit, nonce;
  unsigned uses;
} Payer;
typedef struct {
  unsigned payer;
  U256 gas, cap, tip, value, estimate;
} Action;
typedef struct {
  unsigned chain, replay, count, accounts, checks, waits, polls, has_hash;
  unsigned priced, quoted;
  Payer payer[ACTIONS];
  Action tx[ACTIONS];
  Byte key[32], build[32], instance[36], initial[48], runtime[32];
  Byte creation[CODE_LIMIT], contract[20], txid[32], intent[32];
  unsigned creation_size;
} Plan;
enum {
  READY, REPLAYED, RPC, CHAIN, FEES, UNFUNDED, FUND_DENIED, LOW, NONCE, OVERFLOW,
  EXPIRED, UNKNOWN, HASH_MISMATCH, FAILED, ADDRESS, CODE, STATE, VERIFIER, REJECTED,
  CREATION_VALUE
};
static const char *const reason[]={
  "Plan","FixtureRecord","RpcError","WrongChain","UnsupportedFee","Unfunded",
  "FundingDenied","LowBalance","NonceConflict","Overflow","WaitExpired",
  "Unknown","HashMismatch","FailedReceipt","WrongAddress","CodeMismatch",
  "NotEmpty","WrongVerifier","Rejected","CreationValue"
};
static int take(Input *in,const char *s) {
  size_t n=0;
  while (s[n]) {
    if (n==in->n || in->p[n]!=(Byte)s[n]) return 0;
    n++;
  }
  in->p+=n;
  in->n-=n;
  return 1;
}
static int nibble(Byte b) {
  return b>='0' && b<='9'?b-'0':b>='a' && b<='f'?b-'a'+10:-1;
}
static int bytes(Input *in,Byte *dst,size_t count) {
  if (count>in->n/2) return 0;
  for (size_t i=0;i<count;i++) {
    int hi=nibble(in->p[2*i]), lo=nibble(in->p[2*i+1]);
    if (hi<0 || lo<0) return 0;
    dst[i]=(Byte)(16*hi+lo);
  }
  in->p+=2*count;
  in->n-=2*count;
  return 1;
}
static int nonzero(const Byte *p,unsigned n) {
  for (unsigned i=0;i<n;i++) if (p[i]) return 1;
  return 0;
}
static int quantity(Input *in,U256 *out) {
  if (!take(in,"0x")) return 0;
  unsigned n=0;
  u256_from_u64(out,0);
  while (in->n && nibble(*in->p)>=0) {
    if (++n>64 || !u256_scale_add(out,16,(unsigned)nibble(*in->p))) return 0;
    in->p++;
    in->n--;
  }
  return n && (n==1 || in->p[-(int)n]!='0');
}
static int small(const U256 *x,uint64_t max) {
  return !(x->limb[1]|x->limb[2]|x->limb[3]) && x->limb[0]<=max;
}
static void big(Byte *p,const U256 *x) {
  for (unsigned i=0;i<32;i++) p[31-i]=(Byte)(x->limb[i/8]>>(8*(i%8)));
}
static void put(Output *o,const void *p,unsigned n) {
  if (n>o->cap-o->n) o->bad=1;
  else {
    memcpy(o->p+o->n,p,n);
    o->n+=n;
  }
}
static void octet(Output *o,Byte b) { put(o,&b,1); }

/* Search only the bounded T1 byte string. The profile selects the pin.
   All fields after the digest check come from that exact pinned string. */
static int field(Input *in,const char *s) {
  while (in->n) {
    if (take(in,s)) return 1;
    in->p++;
    in->n--;
  }
  return 0;
}
static int bundle(Plan *p,Input data) {
  Input in=data;
  Byte *a=p->instance;
  if (!field(&in,"\"instance\":\"") || !bytes(&in,a,36) ||
      a[0]>1 || a[1]>1 || a[2]>1 || a[3]!=1 || nonzero(a+4,31) ||
      !a[35] || a[35]>128) return 0;
  unsigned slot=128*(4*a[0]+2*a[1]+a[2])+a[35]-1;
  keccak256(data.p,data.n,p->build);
  if (memcmp(p->build,bundle_id[slot],32) ||
      !field(&in,"\"initialRoot\":\"") || !bytes(&in,p->initial,48) ||
      !field(&in,"\"writers\":\"closed pending T6 of T4\",\"proofBytes\":0,\"writes\":0,") ||
      !field(&in,"\"runtimeKeccak256\":\"") || !bytes(&in,p->runtime,32) ||
      !field(&in,"\"creation\":\"")) return 0;
  while (in.n && *in.p!='"') {
    if (p->creation_size==CODE_LIMIT || !bytes(&in,p->creation+p->creation_size,1)) return 0;
    p->creation_size++;
  }
  return in.n && p->creation_size;
}
static int parse(Plan *p,Input in) {
  if (take(&in,"adiri ")) p->chain=2017;
  else if (take(&in,"sepolia ")) p->chain=11155111;
  else return BAD_INPUT;
  if (take(&in,"replay\n")) p->replay=1;
  else if (!take(&in,"plan\n")) return BAD_INPUT;
  while (!take(&in,"\n")) {
    Byte key[20];
    if (p->count==ACTIONS || !take(&in,"0x") || !bytes(&in,key,20) || !nonzero(key,20))
      return BAD_INPUT;
    Action *t=&p->tx[p->count++];
    if (!take(&in," ") || !quantity(&in,&t->gas) || !take(&in," ") || !quantity(&in,&t->cap) ||
        !take(&in," ") || !quantity(&in,&t->tip) || !take(&in," ") || !quantity(&in,&t->value) ||
        !take(&in,"\n")) return BAD_INPUT;
    unsigned k=0;
    while (k<p->accounts && memcmp(key,p->payer[k].address,20)) k++;
    if (k==p->accounts) {
      memcpy(p->payer[k].address,key,20);
      p->accounts++;
    }
    t->payer=k;
    p->payer[k].uses++;
  }
  if (!p->count) return BAD_INPUT;
  return bundle(p,in)?READY:BAD_RECORD;
}

/* Reserve the full cap. Setup lines are obligations only. They cannot
   invoke any T1 operation or change the required initial image. */
static int costs(Plan *p) {
  /* The T1 creation prefix checks CALLVALUE before CODECOPY. */
  if (!small(&p->tx[0].value,0)) return CREATION_VALUE;
  for (unsigned i=0;i<p->count;i++) {
    Action *t=&p->tx[i];
    Payer *a=&p->payer[t->payer];
    U256 cost,total;
    if (!small(&t->gas,GAS_CAP) || t->gas.limb[0]<21000 || small(&t->cap,0) ||
        u256_cmp(&t->tip,&t->cap)>0) return FEES;
    if (!u256_mul(&cost,&t->gas,&t->cap) || !u256_add(&cost,&cost,&t->value) ||
        !u256_add(&total,&a->required,&cost)) return OVERFLOW;
    a->required=total;
  }
  p->priced=1;
  return READY;
}

/* Fixed JSON-RPC success envelope, decimal IDs in order. A response
   outside this grammar is an RPC error. No permissive JSON conversion. */
static int begin(Input *in) {
  char id[4]={0};
  unsigned i=in->id++;
  if (i>99 || !take(in,"{\"jsonrpc\":\"2.0\",\"id\":")) return 0;
  unsigned j=0;
  if (i>=10) {
    /* For 0..99 the excess over i/10 is less than 0.06.
       The fraction of i/10 is at most 0.9, so the floor agrees. */
    unsigned tens=(i*103u)>>10;
    i-=10*tens;
    id[j++]='0'+tens;
  }
  id[j]='0'+i;
  return take(in,id) && take(in,",\"result\":");
}
static int end(Input *in) { return take(in,"}\n"); }
static int value(Input *in,U256 *x) {
  return begin(in) && take(in,"\"") && quantity(in,x) && take(in,"\"") && end(in);
}
static int fixed(Input *in,Byte *v,unsigned n) {
  return begin(in) && take(in,"\"0x") && bytes(in,v,n) && take(in,"\"") && end(in);
}
static void account(Payer *a) {
  u256_sub(&a->available,&a->balance,&a->pending);
  u256_sub(&a->deficit,&a->required,&a->available);
}
static int quote(Plan *p,Input *in,int second) {
  U256 chain,type,base,nonce,estimate;
  p->quoted=0;
  if (!value(in,&chain)) return RPC;
  if (!small(&chain,p->chain) || chain.limb[0]!=p->chain) return CHAIN;
  if (!value(in,&type) || !value(in,&base)) return RPC;
  if (!small(&type,2) || type.limb[0]!=2) return FEES;
  int low=0;
  for (unsigned i=0;i<p->accounts;i++) {
    Payer *a=&p->payer[i];
    if (!value(in,&a->balance) || !value(in,&a->pending) || !value(in,&nonce)) return RPC;
    if (!small(&nonce,UINT64_MAX-a->uses) || (second && u256_cmp(&nonce,&a->nonce))) return NONCE;
    a->nonce=nonce;
    account(a);
    if (!small(&a->deficit,0)) low=1;
  }
  for (unsigned i=0;i<p->count;i++) {
    Action *t=&p->tx[i];
    U256 minfee;
    if (!value(in,&estimate)) return RPC;
    if (!small(&estimate,GAS_CAP) || estimate.limb[0]<21000 || u256_cmp(&estimate,&t->gas)>0 ||
        !u256_add(&minfee,&base,&t->tip) || u256_cmp(&minfee,&t->cap)>0) return FEES;
    t->estimate=estimate;
  }
  p->quoted=1;
  return low?(second?LOW:UNFUNDED):READY;
}

/* At most one synthetic claim per deficient payer and three waits.
   Consume a fresh balance and pending amount even after a claim. */
static int funding(Plan *p,Input *in) {
  for (unsigned i=0;i<p->accounts;i++) {
    Payer *a=&p->payer[i];
    if (small(&a->deficit,0)) continue;
    p->checks++;
    if (!begin(in)) return RPC;
    if (take(in,"\"denied\"")) return end(in)?FUND_DENIED:RPC;
    if (!take(in,"\"claimed\"") || !end(in)) return RPC;
    for (unsigned j=0;j<3;j++) {
      p->waits++;
      if (!begin(in)) return RPC;
      if (take(in,"null")) {
        if (!end(in)) return RPC;
        if (j==2) return EXPIRED;
      } else {
        p->quoted=0;
        if (!take(in,"\"") || !quantity(in,&a->balance) || !take(in,"\"") || !end(in) ||
            !value(in,&a->pending)) return RPC;
        account(a);
        p->quoted=1;
        if (!small(&a->deficit,0)) return LOW;
        break;
      }
    }
  }
  return READY;
}

/* RLP for the expected CREATE address and the unsigned type 2 intent.
   Nonce is at most eight bytes. Long lengths here fit in two bytes. */
static void length(Output *o,unsigned tag,unsigned n) {
  if (n<56) octet(o,tag+n);
  else {
    octet(o,tag+55+(n>255?2:1));
    if (n>255) octet(o,n>>8);
    octet(o,n);
  }
}
static void number(Output *o,const U256 *x) {
  Byte a[32];
  unsigned i=0;
  big(a,x);
  while (i<32 && !a[i]) i++;
  if (i!=31 || a[31]>127) length(o,128,32-i);
  put(o,a+i,32-i);
}
static int intent(Plan *p) {
  Byte msg[CODE_LIMIT+256], payload[CODE_LIMIT+240], h[32];
  Output list={payload,0,sizeof payload,0}, frame={msg,0,sizeof msg,0};
  Payer *a=&p->payer[0];
  Action *t=&p->tx[0];
  U256 chain;
  u256_from_u64(&chain,p->chain);
  octet(&list,148);
  put(&list,a->address,20);
  number(&list,&a->nonce);
  length(&frame,192,list.n);
  put(&frame,payload,list.n);
  if (list.bad || frame.bad) return BAD_INPUT;
  keccak256(msg,frame.n,h);
  memcpy(p->contract,h+12,20);
  if (!nonzero(p->contract,20)) return ADDRESS;
  list.n=frame.n=0;
  number(&list,&chain);
  number(&list,&a->nonce);
  number(&list,&t->tip);
  number(&list,&t->cap);
  number(&list,&t->gas);
  octet(&list,128);
  number(&list,&t->value);
  length(&list,128,p->creation_size);
  put(&list,p->creation,p->creation_size);
  octet(&list,192);
  octet(&frame,2);
  length(&frame,192,list.n);
  put(&frame,payload,list.n);
  if (list.bad || frame.bad) return BAD_INPUT;
  keccak256(msg,frame.n,p->intent);
  return READY;
}

/* Bind the synthetic ID to all plan bytes and to the address derived
   from the payer and nonce. No signed transaction exists. */
static int receipt(Plan *p,Input *in) {
  Byte h[32], address[20], runtime[CODE_LIMIT], image[56];
  Byte data[56]={'D','K','F',1};
  memcpy(data+4,p->key,32);
  memcpy(data+36,p->contract,20);
  keccak256(data,sizeof data,h);
  if (!fixed(in,p->txid,32) || !nonzero(p->txid,32)) return RPC;
  if (memcmp(h,p->txid,32)) return HASH_MISMATCH;
  p->has_hash=1;
  if (!begin(in)) return UNKNOWN;
  if (take(in,"\"rejected\"")) return end(in)?REJECTED:UNKNOWN;
  if ((!take(in,"\"seen\"") && !take(in,"\"lost\"")) || !end(in)) return UNKNOWN;
  for (unsigned i=0;i<3;i++) {
    p->polls++;
    if (!begin(in)) return UNKNOWN;
    if (take(in,"null")) {
      if (!end(in)) return UNKNOWN;
      continue;
    }
    U256 status;
    if (!take(in,"{\"transactionHash\":\"0x") || !bytes(in,h,32) ||
        !take(in,"\",\"status\":\"") || !quantity(in,&status) || !small(&status,1) ||
        !take(in,"\",\"contractAddress\":")) return UNKNOWN;
    int absent=take(in,"null");
    if (!absent && (!take(in,"\"0x") || !bytes(in,address,20) || !take(in,"\""))) return UNKNOWN;
    if (!take(in,"}") || !end(in)) return UNKNOWN;
    if (memcmp(p->txid,h,32)) return HASH_MISMATCH;
    if (small(&status,0)) return FAILED;
    if (absent || memcmp(address,p->contract,20)) return ADDRESS;
    if (!begin(in) || !take(in,"\"0x")) return RPC;
    unsigned n=0;
    while (in->n && *in->p!='"') {
      if (n==CODE_LIMIT || !bytes(in,runtime+n,1)) return CODE;
      n++;
    }
    if (!take(in,"\"") || !end(in)) return RPC;
    keccak256(runtime,n,h);
    if (!n || memcmp(h,p->runtime,32)) return CODE;
    /* Empty S6 raw image. No entries or cells, even outside the window. */
    if (!fixed(in,image,56) || memcmp(image,p->initial,48) || nonzero(image+48,8)) return STATE;
    U256 verifier;
    if (!value(in,&verifier) || !small(&verifier,0)) return VERIFIER;
    return in->n?RPC:REPLAYED;
  }
  return UNKNOWN;
}

static int run(Plan *p,Input *in) {
  Byte key[32];
  if (!fixed(in,key,32) || memcmp(key,p->key,32)) return RPC;
  int rc=quote(p,in,0);
  if (rc==UNFUNDED && p->replay) rc=funding(p,in);
  if (rc) return rc;
  rc=quote(p,in,1);
  if (rc) return rc;
  rc=intent(p);
  if (rc) return rc;
  if (!p->replay) return in->n?RPC:READY;
  return receipt(p,in);
}

static void text(Output *o,const char *s) {
  while (*s) octet(o,*s++);
}
static void hex(Output *o,const Byte *p,unsigned n) {
  static const char digits[]="0123456789abcdef";
  text(o,"\"0x");
  for (unsigned i=0;i<n;i++) {
    octet(o,digits[p[i]>>4]);
    octet(o,digits[p[i]&15]);
  }
  octet(o,'"');
}
/* At most 78 digits. Double in base ten and insert the next bit. */
static void decimal(Output *o,const U256 *x,int unit) {
  Byte d[78]={0};
  for (int i=255;i>=0;i--) {
    unsigned carry=(x->limb[i/64]>>(i%64))&1;
    for (unsigned j=0;j<78;j++) {
      unsigned v=2*d[j]+carry;
      carry=v>=10;
      d[j]=v-10*carry;
    }
  }
  int i=77;
  while (i>unit && d[i]==0) i--;
  octet(o,'"');
  for (;i>=0;i--) {
    octet(o,'0'+d[i]);
    if (unit && i==unit) octet(o,'.');
  }
  octet(o,'"');
}
static void count(Output *o,unsigned n) {
  if (n>=10) { octet(o,'1'); n-=10; }
  octet(o,'0'+n);
}
static void amount(Output *o,const char *name,const U256 *x) {
  text(o,",\"");
  text(o,name);
  text(o,"Wei\":");
  decimal(o,x,0);
  text(o,",\"");
  text(o,name);
  text(o,"\":");
  decimal(o,x,18);
}
static void record(Output *o,Plan *p) {
  Byte b[RECORD]={'D','K','C',1};
  U256 chain;
  u256_from_u64(&chain,p->chain);
  big(b+4,&chain);
  memcpy(b+36,p->contract,20);
  memcpy(b+56,p->instance,36);
  memcpy(b+92,p->runtime,32);
  text(o,",\"record\":{\"fixture\":true,\"client\":");
  hex(o,b,sizeof b);
  text(o,",\"transactionHash\":");
  hex(o,p->txid,32);
  text(o,",\"planDigest\":");
  hex(o,p->key,32);
  text(o,",\"build\":");
  hex(o,p->build,32);
  text(o,",\"initialRoot\":");
  hex(o,p->initial,48);
  text(o,",\"verifier\":null,\"writes\":0}");
}
static size_t report(Plan *p,unsigned rc,Byte *out) {
  Output o={out,0,OUTPUT_MAX,0};
  text(&o,"{\"offline\":true,\"broadcasts\":0,\"signatures\":0,\"code\":");
  count(&o,rc);
  text(&o,",\"result\":\"");
  text(&o,reason[rc]);
  text(&o,p->replay?"\",\"action\":\"replay\"":"\",\"action\":\"plan\"");
  text(&o,p->chain==2017?",\"network\":\"adiri\",\"chainId\":2017,\"asset\":\"TEL\"":
                         ",\"network\":\"sepolia\",\"chainId\":11155111,\"asset\":\"ETH\"");
  text(&o,",\"type\":2,\"build\":");
  hex(&o,p->build,32);
  text(&o,",\"fundingChecks\":");
  count(&o,p->checks);
  text(&o,",\"waits\":");
  count(&o,p->waits);
  text(&o,",\"polls\":");
  count(&o,p->polls);
  if (p->has_hash) {
    text(&o,",\"transactionHash\":");
    hex(&o,p->txid,32);
  }
  if (rc==READY || p->has_hash) {
    text(&o,",\"expectedAddress\":");
    hex(&o,p->contract,20);
    text(&o,",\"unsignedDigest\":");
    hex(&o,p->intent,32);
  }
  text(&o,p->quoted?",\"quoteComplete\":true":",\"quoteComplete\":false");
  text(&o,",\"payers\":[");
  for (unsigned i=0;i<p->accounts;i++) {
    Payer *a=&p->payer[i];
    if (i) octet(&o,',');
    text(&o,"{\"address\":");
    hex(&o,a->address,20);
    if (p->priced) amount(&o,"required",&a->required);
    if (p->quoted) {
      amount(&o,"balance",&a->balance);
      amount(&o,"pending",&a->pending);
      amount(&o,"spendable",&a->available);
      amount(&o,"deficit",&a->deficit);
      text(&o,",\"pendingNonce\":");
      decimal(&o,&a->nonce,0);
    }
    octet(&o,'}');
  }
  text(&o,"],\"obligations\":[");
  for (unsigned i=0;i<p->count;i++) {
    Action *t=&p->tx[i];
    if (i) octet(&o,',');
    text(&o,i?"{\"kind\":\"setup\",\"payer\":" : "{\"kind\":\"create\",\"payer\":");
    count(&o,t->payer);
    text(&o,",\"gasLimit\":");
    decimal(&o,&t->gas,0);
    if (p->quoted) {
      text(&o,",\"estimate\":");
      decimal(&o,&t->estimate,0);
    }
    amount(&o,"feeCap",&t->cap);
    amount(&o,"priority",&t->tip);
    amount(&o,"value",&t->value);
    octet(&o,'}');
  }
  octet(&o,']');
  if (rc==REPLAYED) record(&o,p);
  text(&o,"}\n");
  if (o.bad) { out[0]=BAD_INPUT; return 1; }
  return o.n;
}
static DeployResult boundary(Byte *out,unsigned code) {
  out[0]=(Byte)code;
  return (DeployResult){1,code};
}
DeployResult deploy_run(const Byte *cmd,size_t n,const Byte *data,size_t m,Byte out[OUTPUT_MAX]) {
  Plan p;
  memset(&p,0,sizeof p);
  if (!cmd || n>PLAN_MAX || n<RECORD) return boundary(out,BAD_INPUT);
  if (!data || m<FIXTURE_MIN || m>FIXTURE_MAX) return boundary(out,BAD_SERVICE);
  Input in={cmd,n,0}, fixture={data,m,0};
  int rc=parse(&p,in);
  if (rc) return boundary(out,rc);
  keccak256(cmd,n,p.key);
  rc=costs(&p);
  if (!rc) rc=run(&p,&fixture);
  if (rc>=128) return boundary(out,rc);
  unsigned length=report(&p,rc,out);
  unsigned status=length==1?out[0]:rc==READY || rc==REPLAYED?0:rc;
  return (DeployResult){length,status};
}
