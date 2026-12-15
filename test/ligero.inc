/* Share the S10 machine, frame builders and exact S9 corpus reader.
   Use the real T6 bytecode for all three combinations of route labels. */
#include "ligero.h"
size_t t4_workspace(void);
static unsigned rejected, cross, closed, full, occupied, sorts, direct, programs;
static unsigned check7(AirCall c,const Statement *s,T7Shape z,const B *b,size_t n) {
  B id[1][48];
  T7Log fresh={id,0,1};
  unsigned code=t7_verify(c,s,z,b,n,&fresh,NULL);
  CHECK(fresh.count==(code==T7_OK));
  return code;
}
static void invalid7(AirCall c,const Statement *s,T7Shape z,const B *b,size_t n) {
  CHECK(check7(c,s,z,b,n)==T7_INVALID);
  rejected++;
}
static void cross_evm(AirCall c,const Raw *raw,const Statement *s4,
                      const Statement *s7,T7Proof pr,const B *four,size_t n4,int fixed) {
  Profile profile=profile_from_cmd(c.command);
  static Target t6,t1;
  B address[20]={0xd6},padded[32]={0};
  address[19]=0x56;
  if (!fixed || g_row==1)
    CHECK(lower_t6(profile,&t6) && lower_t1_verified(profile,address,&t1));
  Evm evm;
  memset(&evm,0,sizeof evm);
  evm.chain_id=word_load(c.command+4);
  memcpy(padded+12,c.command+36,20);
  evm.self_addr=word_load(padded);
  memcpy(padded+12,address,20);
  evm.verifier_addr=word_load(padded);
  evm.t6_code=&t6.runtime;
  const B *base=c.command+RECORD;
  size_t length=c.size-RECORD;
  B *input=malloc(pr.size+n4+4096);
  CHECK(input);
  for (unsigned i=0;i<3;i++) {
    const Statement *s=i==1?s4:s7;
    size_t n=build_t6_input(input,base,length,s->bytes,s->size,
                            i==2?four:pr.data,i==2?n4:pr.size);
    evm_run(&evm,&t6.runtime,input,n,0);
    CHECK(evm.reverted && evm.ret_len==1 && evm.ret_buf[0]==BAD_PROOF &&
          !evm.sstores && !evm.staticcalls);
  }
  const B *reply,*end;
  size_t rlen;
  extract_stmt_tail(s7->bytes,s7->size,&reply,&rlen,&end);
  size_t n=build_t1v_input(input,base,length,reply,rlen,end,pr.data,pr.size);
  Raw empty={0};
  storage_root(profile,&empty,empty.root);
  load_slots(&evm,raw,&empty);
  evm_run(&evm,&t1.runtime,input,n,0);
  CHECK(evm.reverted && evm.ret_len==1 && evm.ret_buf[0]==BAD_PROOF &&
        !evm.sstores && evm.staticcalls==1);
  check_slots_match(&evm,profile,raw,&empty);
  cross++;
  free(input);
}
static void negatives(AirCall c,Statement s,T7Shape z,T7Proof proof,
                      const Raw *r,const B *seed) {
  B *b=proof.data;
  size_t n=proof.size;
  unsigned d=b[9], linear=T7_PREFIX+32*(d+1), quad=linear+32*(d+T7_K+1);
  unsigned dir=quad+32*(2*d+1), opening=dir+48*T7_N;
  CHECK(n>opening+96);
  size_t flip[]={0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,19,23,27,31,
                 32,79,T7_PREFIX+31,linear+31,linear+32*T7_K+31,quad+31,
                 quad+32*T7_K+31,dir,dir+47,opening-1,opening,
                 opening+48+31,n-1};
  for (size_t i=0;i<sizeof flip/sizeof flip[0];i++) {
    size_t off=flip[i];
    b[off]^=1;
    invalid7(c,&s,z,b,n);
    b[off]^=1;
  }
  /* The modulus itself must fail in every field region. */
  unsigned offsets[]={T7_PREFIX,linear,quad,opening+48};
  B prime[32]={8},old[32];
  prime[7]=17;
  prime[31]=1;
  Fp decoded;
  CHECK(!fp_decode(&decoded,prime));
  prime[31]=0;
  CHECK(fp_decode(&decoded,prime));
  prime[31]=1;
  for (unsigned i=0;i<4;i++) {
    B *at=b+offsets[i];
    memcpy(old,at,32);
    memcpy(at,prime,32);
    invalid7(c,&s,z,b,n);
    memcpy(at,old,32);
  }
  size_t cuts[]={0,1,31,79,linear-1,quad-1,dir,opening,n-1};
  for (size_t i=0;i<sizeof cuts/sizeof cuts[0];i++) invalid7(c,&s,z,b,cuts[i]);
  B *extra=malloc(n+1);
  CHECK(extra);
  memcpy(extra,b,n);
  extra[n]=0;
  invalid7(c,&s,z,extra,n+1);
  free(extra);
  size_t pos=0;
  for (unsigned i=0;i<A_FIELDS;i++) {
    CHECK(pos+4<=s.size);
    size_t bytes=s.bytes[pos+2]*256u+s.bytes[pos+3];
    s.bytes[pos]^=1;
    invalid7(c,&s,z,b,n);
    s.bytes[pos]^=1;
    pos+=4;
    CHECK(pos+bytes<=s.size);
    if (bytes) {
      s.bytes[pos+bytes-1]^=1;
      invalid7(c,&s,z,b,n);
      s.bytes[pos+bytes-1]^=1;
    }
    pos+=bytes;
  }
  CHECK(pos==s.size);
  s.size--;
  invalid7(c,&s,z,b,n);
  s.size+=2;
  s.bytes[s.size-1]=0;
  invalid7(c,&s,z,b,n);
  s.size--;
  T7Proof tmp;
  CHECK(t7_prove(T7_PRODUCTION,c,&s,r,z,seed,48,&tmp,NULL)==T7_ENTROPY && !tmp.data);
  CHECK(t7_prove(T7_FIXTURE,c,&s,r,z,NULL,48,&tmp,NULL)==T7_ENTROPY && !tmp.data);
  CHECK(t7_prove(T7_FIXTURE,c,&s,r,z,seed,47,&tmp,NULL)==T7_ENTROPY && !tmp.size);
  CHECK(t7_prove(T7_FIXTURE,c,&s,r,z,seed,49,&tmp,NULL)==T7_ENTROPY && !tmp.size);
  Raw bad=*r;
  bad.root[47]^=1;
  CHECK(t7_prove(T7_FIXTURE,c,&s,&bad,z,seed,48,&tmp,NULL)==T7_INVALID && !tmp.data);
  bad=*r;
  bad.entry[127].value.limb[0]=1;
  CHECK(t7_prove(T7_FIXTURE,c,&s,&bad,z,seed,48,&tmp,NULL)==T7_INVALID && !tmp.data);
  CHECK(t7_prove(T7_FIXTURE,c,&s,r,z,seed,48,&tmp,NULL)==0);
  CHECK(tmp.size==n && !memcmp(b,tmp.data,n));
  free(tmp.data);
  B other[48];
  memcpy(other,seed,48);
  other[0]^=1;
  CHECK(!t7_prove(T7_FIXTURE,c,&s,r,z,other,48,&tmp,NULL));
  CHECK(tmp.size==n && memcmp(tmp.data+32,b+32,48) &&
        !check7(c,&s,z,tmp.data,n));
  free(tmp.data);
  T7Shape wrong=z;
  wrong.queries=3;
  CHECK(check7(c,&s,wrong,b,n)==T7_RANGE);
  wrong.queries=0;
  CHECK(check7(c,&s,wrong,b,n)==T7_RANGE);
  wrong=z;
  wrong.cells=257;
  CHECK(check7(c,&s,wrong,b,n)==T7_RANGE);
  wrong=z;
  wrong.ranks=129;
  CHECK(check7(c,&s,wrong,b,n)==T7_RANGE);
  CHECK(!check7(c,&s,z,b,n));
}
static double seconds(clock_t a,clock_t b) {
  CHECK(a!=(clock_t)-1 && b!=(clock_t)-1 && b>=a);
  return (double)(b-a)/CLOCKS_PER_SEC;
}
static int ligero_cases(int argc,char **argv) {
  int quick=argc==1 && !strcmp(argv[0],"--small");
  int fixed=argc==1 && !strcmp(argv[0],"--profile");
  if (argc && !quick && !fixed) return 2;
  printf("S11 T4 workspace %zu\n",t4_workspace());
  FILE *f=fopen(fixed?"build/profile.cases":"build/stark.cases","rb");
  CHECK(f);
  static B cmd[COMMAND_MAX],fixture[FIXTURE_MAX],expected[OUTPUT_MAX],result[OUTPUT_MAX];
  /* Keep space for a seventh receipt. A full log must not hide a replay. */
  B receipts[7][48]={{0}},before[sizeof receipts],first_cmd[COMMAND_MAX];
  T7Log session={receipts,0,7};
  T7Proof saved={0};
  Statement first_s={0};
  AirCall first={first_cmd,0};
  Statement s4,s7;
  size_t n;
  unsigned passed=0;
  while ((n=read_chunk(f,cmd,sizeof cmd))!=0) {
    g_row++;
    size_t m=read_chunk(f,fixture,sizeof fixture);
    s4.size=read_chunk(f,s4.bytes,A_PUBLIC);
    size_t length=read_chunk(f,expected,sizeof expected);
    B dims[3],seed[48];
    CHECK(fread(dims,1,3,f)==3 && fread(seed,1,48,f)==48);
    size_t n4=read_u32(f);
    CHECK(n4>=T4_HEADER && n4<=256u*1024*1024);
    if (quick && n4>100000) {
      CHECK(!fseek(f,(long)n4,SEEK_CUR));
      continue;
    }
    B *four=malloc(n4);
    CHECK(four && fread(four,1,n4,f)==n4);
    AirCall c={cmd,n};
    AirCode code;
    Raw r;
    CHECK(air_decode(c,&code) && t4_snapshot(c,fixture,m,&r));
    CHECK(client_run(cmd,n,fixture,m,result)==length && !memcmp(result,expected,length));
    if (code.writer) { CHECK(result[37]==1 && result[38]==NO_T6); closed++; }
    sorts|=1u<<(4*cmd[56]+2*cmd[57]+cmd[58]);
    if (cmd[RECORD+3]) direct|=1u<<(cmd[RECORD+3]-1);
    else programs++;
    const B *reply,*end;
    size_t rlen;
    extract_stmt_tail(s4.bytes,s4.size,&reply,&rlen,&end);
    CHECK(rlen && s4.bytes[10]==4);
    occupied+=reply[0]==1;
    full+=reply[0]==2;
    s7=s4;
    s7.bytes[10]=7;
    T7Shape z={dims[0],256u*dims[1]+dims[2],2};
    if (fixed) {
      CHECK(g_row<=6 && code.writer && code.profile.bounded && code.profile.capacity==2 &&
            !z.ranks && !z.cells && !cmd[RECORD+3] && !cmd[56] && !cmd[57] && !cmd[58]);
      if (g_row==1) {
        memcpy(first_cmd,cmd,n);
        first.size=n;
        first_s=s7;
      } else CHECK(!memcmp(first_cmd,cmd,RECORD));
    }
    g_s9_buf=four;
    g_s9_pos=0;
    g_s9_end=n4;
    clock_t a=clock();
    CHECK(!t4_run(T4_FIXTURE,c,&s4,&r,z.ranks,z.cells,seed) && g_s9_pos==n4);
    clock_t b=clock();
    CHECK(!s9_verify_mem(cmd,n,s4.bytes,s4.size,four,n4,z.ranks,z.cells));
    clock_t d=clock();
    invalid7(c,&s7,z,four,n4);
    invalid7(c,&s4,z,four,n4);
    T7Proof pr;
    T7Stats ps,vs;
    clock_t start=clock();
    CHECK(!t7_prove(T7_FIXTURE,c,&s7,&r,z,seed,48,&pr,&ps));
    clock_t e=clock(),verify_start=e;
    B ids[2][48];
    T7Log local={ids,0,2};
    T7Log *log=fixed?&session:&local;
    if (fixed) {
      memcpy(before,receipts,sizeof before);
      CHECK(t7_verify(c,&s7,z,pr.data,pr.size-1,log,NULL)==T7_INVALID &&
            log->count==g_row-1 && !memcmp(before,receipts,sizeof before));
      if (g_row==2) {
        CHECK(saved.size==pr.size && first.size==n && memcmp(first_cmd,cmd,n));
        /* Isolate proof binding from replay protection. */
        invalid7(first,&first_s,z,pr.data,pr.size);
        invalid7(c,&s7,z,saved.data,saved.size);
      }
      verify_start=clock();
    }
    CHECK(!t7_verify(c,&s7,z,pr.data,pr.size,log,&vs) && log->count==(fixed?g_row:1));
    clock_t h=clock();
    if (fixed) CHECK(!memcmp(before,receipts,(g_row-1)*48));
    CHECK(ps.workspace==vs.workspace && ps.rows==vs.rows && ps.gates==vs.gates);
    CHECK(s9_verify_mem(cmd,n,s4.bytes,s4.size,pr.data,pr.size,z.ranks,z.cells)==T4_INVALID);
    invalid7(c,&s4,z,pr.data,pr.size);
    invalid7(c,&s7,z,pr.data,pr.size-1);
    /* Change the proposed final state or the call context. */
    Statement changed=s7;
    changed.bytes[changed.size-1]^=1;
    invalid7(c,&changed,z,pr.data,pr.size);
    cmd[35]^=1;
    invalid7(c,&s7,z,pr.data,pr.size);
    cmd[35]^=1;
    if (n4<=100000 && code.profile.bounded) cross_evm(c,&r,&s4,&s7,pr,four,n4,fixed);
    if (g_row==1) {
      negatives(c,s7,z,pr,&r,seed);
      CHECK(t7_verify(c,&s7,z,pr.data,pr.size,log,NULL)==T7_INVALID && log->count==1);
      T7Log full_log={log->ids,1,1};
      CHECK(t7_verify(c,&s7,z,pr.data,pr.size,&full_log,NULL)==T7_INVALID && full_log.count==1);
      CHECK(t7_verify(c,&s7,z,pr.data,pr.size,NULL,NULL)==T7_INVALID);
    }
    printf("S11 %u t4 %zu %.6f %.6f t7 %zu %.6f %.6f workspace %zu rows %u gates %u\n",
           g_row,n4,seconds(a,b),seconds(b,d),pr.size,seconds(start,e),seconds(verify_start,h),
           ps.workspace,ps.rows,ps.gates);
    if (g_row==14 || g_row==1) {
      z.queries=1;
      invalid7(c,&s7,z,pr.data,pr.size);
      T7Proof one;
      clock_t begin=clock();
      CHECK(!t7_prove(T7_FIXTURE,c,&s7,&r,z,seed,48,&one,NULL));
      clock_t middle=clock();
      CHECK(!check7(c,&s7,z,one.data,one.size) && one.size<pr.size);
      printf("S11 q1 %u %zu %.6f %.6f\n",g_row,one.size,seconds(begin,middle),
             seconds(middle,clock()));
      free(one.data);
    }
    CHECK(!fflush(stdout));
    if (fixed && g_row==1) saved=pr;
    else free(pr.data);
    free(four);
    g_s9_buf=NULL;
    passed++;
  }
  CHECK(feof(f) && !ferror(f) && !fclose(f));
  if (fixed) {
    CHECK(g_row==6 && passed==6 && closed==6 && programs==6 && cross==6 &&
          sorts==1 && !direct && occupied==1 && full==1 && session.count==6);
    T7Shape z={0,0,2};
    memcpy(before,receipts,sizeof before);
    CHECK(t7_verify(first,&first_s,z,saved.data,saved.size,&session,NULL)==T7_INVALID &&
          session.count==6 && !memcmp(before,receipts,sizeof before));
    free(saved.data);
    printf("O6 T7 retained 6 receipts, 6 bad attempts and 2 proof swaps refused, "
           "first replay refused with space left, 6 T6 and T1 route checks\n");
    return 0;
  }
  printf("S11 %u/32 writers %u sorts %u direct %u programs %u Occupied %u Full %u refusals %u EVM %u\n",
         passed,closed,sorts,direct,programs,occupied,full,rejected,cross);
  CHECK(g_row==32 && cross==23 && occupied && full && programs);
  if (quick) CHECK(passed==24);
  else CHECK(passed==32 && closed==15 && sorts==255 && direct==127);
  return 0;
}
