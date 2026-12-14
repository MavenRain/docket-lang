/* Replay the same input through TinyCC and the WASI command. */
#include "deploy.h"
#include "keccak.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"failed line %d case %u: %s\n",__LINE__,which,#x); exit(1); } } while (0)
#define ALICE "0x6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0"
#define BOB   "0x0000000000000000000000000000000000000002"
#define ADDRESS "0xcd234a471b72ba2f1ccf0a70fcaba648a5eecd8d"
#define HASH "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
#define MAX "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
#define DEPLOY ALICE " 0x5b8d80 0x3 0x1 0x0\n"
#define SETUP ALICE " 0x5208 0x4 0x1 0x2\n" BOB " 0x5208 0x3 0x1 0x1\n"
#define EXTRA "0x0000000000000000000000000000000000000003 0x5208 0x3 0x1 0x1\n"
#define LAST  "0x0000000000000000000000000000000000000004 0x5208 0x3 0x1 0x1\n"
#define FOUR DEPLOY BOB " 0x5208 0x3 0x1 0x1\n" EXTRA LAST
static char command[PLAN_MAX+2], fixture[FIXTURE_MAX+2], out[OUTPUT_MAX+1], hex[16385];
static unsigned which, id, n, m;
static FILE *vectors;
static const char *network;
static void encode(const unsigned char *p, unsigned len) {
  CHECK(len<=8192);
  for (unsigned i=0;i<len;i++) CHECK(snprintf(hex+2*i,3,"%02x",p[i])==2);
}
static void reply(const char *s) {
  int size=snprintf(fixture+m,sizeof fixture-m,"{\"jsonrpc\":\"2.0\",\"id\":%u,\"result\":%s}\n",id++,s);
  CHECK(size>0 && (unsigned)size<sizeof fixture-m);
  m+=size;
}
static void q(const char *s) {
  char buf[10000];
  int size=snprintf(buf,sizeof buf,"\"%s\"",s);
  CHECK(size>0 && (unsigned)size<sizeof buf);
  reply(buf);
}
static void start(const char *profile, const char *mode, const char *actions) {
  unsigned char hash[32];
  int size=snprintf(command,sizeof command,"%s %s\n%s\n",network,mode,actions);
  CHECK(size>0 && (unsigned)size<sizeof command);
  FILE *f=fopen(profile,"rb");
  CHECK(f);
  n=size+fread(command+size,1,sizeof command-size,f);
  CHECK(n<sizeof command && !ferror(f) && !fclose(f));
  command[n]=0;
  keccak256((unsigned char *)command,n,hash);
  encode(hash,32);
  char key[67]="0x";
  memcpy(key+2,hex,65);
  m=id=0;
  q(key);
}
static void quote(const char *chain,const char *balance,const char *nonce,int setup) {
  q(chain);
  q("0x2");
  q("0x2");
  q(balance);
  q("0x4");
  q(nonce);
  if (setup) { q("0xf619"); q("0x0"); q("0x2"); }
  q("0x500000");
  if (setup) { q("0x5208"); q("0x5208"); }
}
static void save(const char *p,unsigned len) {
  CHECK(fprintf(vectors,"%u\n",len)>0 && fwrite(p,1,len,vectors)==len);
}
static void expect(int code) {
  DeployResult result=deploy_run((unsigned char *)command,n,(unsigned char *)fixture,m,(unsigned char *)out);
  unsigned len=result.length;
  CHECK(result.status==(unsigned)(code<=1?0:code));
  CHECK(len && len<=OUTPUT_MAX);
  out[len]=0;
  if (code>=128) CHECK(len==1 && (unsigned char)out[0]==code);
  else {
    char want[32];
    int size=snprintf(want,sizeof want,"\"code\":%d,",code);
    CHECK(size>0 && (unsigned)size<sizeof want);
    if (!strstr(out,want)) fprintf(stderr,"got %.150s\n",out);
    CHECK(strstr(out,want) && strstr(out,"\"offline\":true") && strstr(out,"\"broadcasts\":0"));
    CHECK((strstr(out,"\"record\":")!=NULL)==(code==1));
  }
  save(command,n);
  save(fixture,m);
  save(out,len);
  which++;
}
static char saved[67]="0x";
static void observation(int swapped) {
  unsigned char preimage[56]={'D','K','F',1}, h[32];
  keccak256((unsigned char *)command,n,preimage+4);
  for (unsigned i=0;i<20;i++) {
    unsigned x;
    CHECK(sscanf(&ADDRESS[2+2*i],"%2x",&x)==1);
    preimage[36+i]=(unsigned char)x;
  }
  keccak256(preimage,sizeof preimage,h);
  encode(h,32);
  memcpy(saved+2,hex,65);
  q(swapped?HASH:saved);
}
static void receipt(int fault) {
  char buf[9000];
  observation(fault==9);
  q(fault==1?"lost":"seen");
  if (fault==1) { reply("null"); reply("null"); reply("null"); return; }
  int length=snprintf(buf,sizeof buf,"{\"transactionHash\":\"%s\",\"status\":\"0x%d\",\"contractAddress\":\"%s\"}",
    fault==2?MAX:fault==9?HASH:saved,fault==3?0:1,fault==4?BOB:ADDRESS);
  CHECK(length>0 && (unsigned)length<sizeof buf);
  reply(buf);
  const char *r=strstr(command,"\"runtime\":\"");
  CHECK(r);
  r+=11;
  size_t size=strcspn(r,"\"");
  CHECK(size && size+3<sizeof buf);
  memcpy(buf,"0x",2);
  memcpy(buf+2,r,size);
  buf[size+2]=0;
  if (fault==5) buf[9]=buf[9]=='1'?'0':'1';
  q(buf);
  r=strstr(command,"\"initialRoot\":\"");
  CHECK(r);
  memcpy(buf+2,r+15,96);
  memcpy(buf+98,"0000000000000000",17);
  if (fault==6) buf[97]='a'==buf[97]?'b':'a';
  if (fault==7) buf[113]='1';
  q(buf);
  q(fault==8?"0x1":"0x0");
}
static FILE *example(const char *suffix) {
  char path[80];
  int size=snprintf(path,sizeof path,"build/%s.%s",network,suffix);
  CHECK(size>0 && (unsigned)size<sizeof path);
  FILE *f=fopen(path,"wb");
  CHECK(f);
  return f;
}
/* Wasmtime host for one fixed public fixture. Passive data does not
   occupy the guest stack or change a buffer on a failed call. */
static void host(void) {
  FILE *f=example("plan");
  CHECK(fwrite(command,1,n,f)==n && !fclose(f));
  f=example("jsonl");
  CHECK(fwrite(fixture,1,m,f)==m && !fclose(f));
  f=example("expected");
  CHECK(fputs(out,f)>=0 && !fclose(f));
  f=example("wat");
  CHECK(fputs("(module (memory (export \"memory\") 8 8)\n(data $reply \"",f)>=0);
  for (unsigned i=0;i<m;i++) CHECK(fprintf(f,"\\%02x",(unsigned char)fixture[i])==3);
  CHECK(fprintf(f,"\")\n"
    "(func $apart (param i32 i32 i32 i32) (result i32)\n"
    " local.get 0 local.get 1 i32.add local.get 2 i32.le_u\n"
    " local.get 2 local.get 3 i32.add local.get 0 i32.le_u i32.or)\n"
    "(func (export \"snapshot\") (param i32 i32 i32 i32 i32) (result i32)\n"
    " local.get 1 i32.const 124 i32.ne\n"
    " local.get 3 i32.const 180 i32.lt_u i32.or\n"
    " local.get 3 i32.const 16820 i32.gt_u i32.or\n"
    " local.get 0 i32.const 524164 i32.gt_u i32.or\n"
    " local.get 4 i32.const 524284 i32.gt_u i32.or\n"
    " local.get 2 i32.const 524288 local.get 3 i32.sub i32.gt_u i32.or\n"
    " if i32.const 1 return end\n"
    " local.get 0 local.get 1 local.get 2 local.get 3 call $apart\n"
    " local.get 0 local.get 1 local.get 4 i32.const 4 call $apart i32.and\n"
    " local.get 2 local.get 3 local.get 4 i32.const 4 call $apart i32.and\n"
    " i32.eqz if i32.const 1 return end\n"
    " local.get 3 i32.const %u i32.lt_u if i32.const 2 return end\n"
    " local.get 2 i32.const 0 i32.const %u memory.init $reply\n"
    " local.get 4 i32.const %u i32.store i32.const 0))\n",m,m,m)>0);
  CHECK(!ferror(f) && !fclose(f));
}
static void four_quote(const char *chain,int funded) {
  q(chain); q("0x2"); q("0x2");
  for (unsigned i=0;i<4;i++) {
    q(funded?MAX:"0x0"); q("0x7"); q("0x0");
  }
  q("0x500000");
  for (unsigned i=1;i<4;i++) q("0x5208");
}
static void limits(const char *file,const char *chain,const char *full) {
  start(file,"replay",FOUR);
  four_quote(chain,0);
  for (unsigned i=0;i<4;i++) {
    q("claimed"); reply("null"); reply("null"); q(MAX); q("0x7");
  }
  four_quote(chain,1);
  receipt(0);
  CHECK(id==65);
  expect(1);
  CHECK(strstr(out,"\"fundingChecks\":4,\"waits\":12,\"polls\":1"));
  start(file,"plan",FOUR LAST);
  four_quote(chain,1);
  expect(128);
  start(file,"replay",DEPLOY);
  quote(chain,"0x0","0x0",0);
  q("claimed"); q(full);
  expect(2);
  CHECK(!strstr(out,"\"balanceWei\"") && !strstr(out,"\"deficitWei\""));
  start(file,"plan",DEPLOY);
  quote(chain,full,"0x0",0);
  quote(chain,full,"0x0",0);
  unsigned size=m;
  m=FIXTURE_MIN-1;
  expect(134);
  m=FIXTURE_MIN;
  expect(2);
  memset(fixture+size,' ',sizeof fixture-size);
  m=FIXTURE_MAX;
  expect(2);
  DeployResult large=deploy_run((unsigned char *)command,n,(unsigned char *)fixture,
                                FIXTURE_MAX+1,(unsigned char *)out);
  CHECK(large.length==1 && large.status==134 && (unsigned char)out[0]==134);
  m=size;
  memset(command+n,' ',sizeof command-n);
  n=PLAN_MAX;
  expect(133);
  n=PLAN_MAX+1;
  expect(128);
}
static void failures(const char *file,const char *chain,const char *full) {
  const char *wrong=strcmp(chain,"0x7e1")?"0x7e1":"0xaa36a7";
  start(file,"plan",DEPLOY);
  quote(wrong,full,"0x0",0);
  expect(3);
  CHECK(!strstr(out,"\"balanceWei\"") && !strstr(out,"\"deficitWei\"") &&
        !strstr(out,"\"estimate\"") && !strstr(out,"\"pendingNonce\""));
  start(file,"plan",DEPLOY);
  quote(chain,full,"0x0",0);
  q(chain); q("0x2"); q("0x2"); q("0x9"); q("0x0"); q("0x0");
  expect(2);
  CHECK(!strstr(out,"\"balanceWei\"") && !strstr(out,"\"deficitWei\""));
  start(file,"plan",ALICE " 0x5b8d80 0x3 0x1 0x7\n");
  quote(chain,full,"0x0",0);
  quote(chain,full,"0x0",0);
  expect(19);
  CHECK(!strstr(out,"\"requiredWei\"") && !strstr(out,"\"unsignedDigest\""));
  start(file,"plan",DEPLOY);
  quote(chain,"0x01","0x0",0);
  expect(2);
  start(file,"plan",DEPLOY);
  quote(chain,full,"0x0",0);
  quote(wrong,full,"0x0",0);
  expect(3);
  start(file,"plan",DEPLOY);
  quote(chain,full,"0x0",0);
  quote(chain,full,"0x1",0);
  expect(8);
  start(file,"plan",DEPLOY);
  quote(chain,full,"0x0",0);
  quote(chain,"0x112a883","0x0",0);
  expect(7);
  CHECK(strstr(out,"\"deficitWei\":\"1\""));
  start(file,"plan",DEPLOY);
  quote(chain,full,"0x0",0);
  q(chain); q("0x2"); q("0x3"); q(full); q("0x0"); q("0x0"); q("0x500000");
  expect(4);
  start(file,"plan",DEPLOY);
  q(chain); q("0x1"); q("0x2");
  expect(4);
  start(file,"plan",DEPLOY);
  quote(chain,full,"0xffffffffffffffff",0);
  expect(8);
  start(file,"plan",DEPLOY);
  quote(chain,full,"0x0",0);
  command[n-1]=' ';
  expect(133);
  start(file,"plan",DEPLOY);
  quote(chain,full,"0x0",0);
  fixture[39]=fixture[39]=='1'?'0':'1';
  expect(2);
  start(file,"plan",ALICE " 0x5b8d80 " MAX " 0x1 0x0\n");
  quote(chain,full,"0x0",0);
  expect(9);
  start(file,"plan",DEPLOY ALICE " 0x5b8d80 0x3 0x1 " MAX "\n");
  quote(chain,full,"0x0",0);
  expect(9);
  start(file,"plan",DEPLOY ALICE " 0x5208 0x4 0x1 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0000\n");
  quote(chain,full,"0x0",0);
  expect(9);
  for (unsigned j=0;j<5;j++) {
    start(file,"replay",DEPLOY);
    quote(chain,"0x112a883","0x0",0);
    q(j?"claimed":"denied");
    if (j==1) { reply("null"); reply("null"); reply("null"); }
    if (j>=2) { reply("null"); q(j==2?"0x7":full); q("0x4"); }
    if (j>=3) {
      quote(chain,full,"0x0",0);
      if (j==3) { observation(0); q("rejected"); }
      else receipt(0);
    }
    int result[]={6,10,7,18,1};
    expect(result[j]);
    CHECK(strstr(out,"\"fundingChecks\":1"));
    if (j==1) CHECK(strstr(out,"\"waits\":3"));
  }
  start(file,"plan",DEPLOY SETUP);
  quote(chain,MAX,"0x0",1);
  quote(chain,MAX,"0x0",1);
  expect(0);
  CHECK(strstr(out,"\"fundingChecks\":0") && strstr(out,"\"requiredWei\":\"63001\""));
}
int main(void) {
  vectors=fopen("build/deploy.vectors","wb");
  CHECK(vectors);
  for (unsigned k=0;k<8;k++) {
    char file[64];
    int size=snprintf(file,sizeof file,"build/plan-%u.json",k);
    CHECK(size>0 && (unsigned)size<sizeof file);
    for (unsigned j=0;j<2;j++) {
      network=j?"sepolia":"adiri";
      const char *chain=j?"0xaa36a7":"0x7e1";
      const char *full="0x112a884"; /* 18000000 plus 4 pending. */
      if (!k) {
        failures(file,chain,full);
        limits(file,chain,full);
      }
      start(file,"plan",DEPLOY);
      quote(chain,full,"0x0",0);
      quote(chain,full,"0x0",0);
      expect(0);
      if (!k) host();
      CHECK(strstr(out,"\"deficitWei\":\"0\"") && strstr(out,"\"requiredWei\":\"18000000\""));
      CHECK(strstr(out,"\"fundingChecks\":0") && strstr(out,ADDRESS));
      start(file,"plan",DEPLOY SETUP);
      quote(chain,"0x0","0x0",1);
      expect(5);
      CHECK(strstr(out,BOB) && strstr(out,"\"deficitWei\":\"18084002\""));
      for (int f=0;f<=9;f++) {
        int codes[]={1,11,12,13,14,15,16,16,17,12};
        start(file,"replay",DEPLOY);
        quote(chain,full,"0x0",0);
        quote(chain,full,"0x0",0);
        receipt(f);
        expect(codes[f]);
        if (f==1) CHECK(strstr(out,saved) && strstr(out,"\"polls\":3"));
      }
    }
  }
  CHECK(!fclose(vectors));
  printf("S7 %u offline vectors\n",which);
  return 0;
}
