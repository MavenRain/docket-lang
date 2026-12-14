/* Check the private listings against the two executables. Use public test data only. */
#define _DARWIN_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include "json.h"
#include "mcp_proto.h"
#include "stark.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "S13 line %d failed: %s\n", __LINE__, #x); exit(1); } } while (0)
#define ROUTE "/v1/verify"
#define ACCOUNT "https://github.com/sponsors/MavenRain"
#define REPO "https://github.com/MavenRain/docket-lang"
#define QUOTE "test/s13/quote.json"
#define RECEIPT "test/s13/receipt.json"
#define EXE "build/docket-verify"
enum { MAX_PROOF = 131072, MAX_BODY = COMMAND_MAX + A_PUBLIC + 7 + MAX_PROOF };
static const char *terms = "One native T4 test up to 131072 proof bytes, including refusals. No settlement or write.";
static const char *asset = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";
static const char *net = "eip155:84532";
static unsigned runs, accepted;
static char text[262144], scratch[65536], output[65536];
static size_t used;

static char *copy(const char *s, size_t n) {
  CHECK(n < sizeof text - used && !memchr(s, 0, n));
  char *r = text + used;
  memcpy(r, s, n);
  r[n] = 0;
  used += n + 1;
  return r;
}

static char *load(FILE *f) {
  char buf[65536];
  CHECK(f);
  size_t n = fread(buf, 1, sizeof buf, f);
  CHECK(n < sizeof buf && !ferror(f) && fclose(f) == 0);
  return copy(buf, n);
}

static char *file(const char *path) { return load(fopen(path, "rb")); }

/* Keep the fixture tree small. Reject duplicate names and embedded NUL. */
typedef struct J J;
struct J { char tag; const char *key, *value; J *first, *last, *next; size_t count; };
static J pool[4096];
static unsigned count;

static J *node(char tag, const char *value) {
  CHECK(count < sizeof pool / sizeof *pool);
  J *j = pool + count++;
  *j = (J){tag, NULL, value, NULL, NULL, NULL, 0};
  return j;
}

static void *nil(void *c) { (void)c; return node('0', "null"); }
static void *boolean(void *c, int b) { (void)c; return node('b', b ? "true" : "false"); }
static void *number(void *c, const char *v, size_t n) { (void)c; return node('n', copy(v,n)); }
static void *string(void *c, const char *v, size_t n) { (void)c; return node('s', copy(v,n)); }
static void *array(void *c) { (void)c; return node('[', NULL); }
static void *object(void *c) { (void)c; return node('{', NULL); }
static void *end(void *c, void *j) { (void)c; return j; }
static void *append(void *c, void *parent, void *item) {
  J *p = parent;
  (void)c;
  if (p->last) p->last->next = item;
  else p->first = item;
  p->last = item;
  p->count++;
  return parent;
}

static J *lookup(J *p, const char *k) {
  CHECK(p && p->tag == '{');
  for (J *j = p->first; j; j = j->next) if (!strcmp(j->key, k)) return j;
  return NULL;
}
static void *key(void *c, void *parent, const char *v, size_t n, int *dup) {
  (void)c;
  char *k = copy(v, n);
  *dup = lookup(parent, k) != NULL;
  return k;
}
static void *put(void *c, void *parent, void *k, void *item) {
  ((J *)item)->key = k;
  return append(c, parent, item);
}
static J *parse(const char *s) {
  JsonSink sink = {NULL,nil,boolean,number,number,string,array,append,end,object,key,put,end};
  JsonError err;
  size_t n = strlen(s);
  CHECK(n < sizeof scratch && json_utf8_valid(s,n));
  J *j = json_parse(s,n,scratch,&sink,&err);
  CHECK(j && j->tag == '{');
  return j;
}
static J *get(J *p, const char *k) {
  J *j = lookup(p,k);
  if (!j) fprintf(stderr, "Missing key %s\n", k);
  CHECK(j);
  return j;
}
static J *list(J *p, const char *k, size_t n) {
  J *v = get(p,k);
  CHECK(v->tag == '[' && v->count == n);
  return v->first;
}
static void is(J *j, char tag, const char *value) {
  CHECK(j && j->tag == tag && j->value && !strcmp(j->value, value));
}
#define STR(j,k,s) is(get(j,k),'s',s)
#define BOOL(j,k,b) is(get(j,k),'b',(b) ? "true" : "false")
static void num(J *j, const char *k, size_t n) {
  char buf[32];
  CHECK(snprintf(buf,sizeof buf,"%zu",n) > 0);
  is(get(j,k),'n',buf);
}

static char *run(char **args, const void *data, size_t size, int code) {
  FILE *in = tmpfile(), *out = tmpfile();
  CHECK(in && out && fwrite(data,1,size,in) == size && !fseek(in,0,SEEK_SET));
  pid_t pid = fork();
  CHECK(pid >= 0);
  if (!pid) {
    if (dup2(fileno(in),0) < 0 || dup2(fileno(out),1) < 0) _exit(126);
    execv(args[0],args);
    _exit(127);
  }
  int status;
  pid_t got;
  do { got = waitpid(pid,&status,0); } while (got < 0 && errno == EINTR);
  CHECK(got == pid && !fclose(in) && !fseek(out,0,SEEK_SET));
  size_t n = fread(output,1,sizeof output,out);
  CHECK(n < sizeof output && !memchr(output,0,n) && !ferror(out) && !fclose(out));
  output[n] = 0;
  if (!WIFEXITED(status) || WEXITSTATUS(status) != code)
    fprintf(stderr,"Expected exit %d, got status %d for %s. %.160s\n",code,status,args[0],output);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == code);
  return output;
}

static void discovery(void) {
  J *entry = parse(file("server.json"));
  STR(entry,"name","io.github.MavenRain/docket-lang");
  STR(get(entry,"repository"),"url",REPO);
  J *m = get(get(entry,"_meta"),"io.modelcontextprotocol.registry/publisher-provided");
  STR(m,"status","private-draft");
  STR(m,"transport","stdio");
  STR(m,"command","build/langc");
  STR(m,"argumentType","string");
  BOOL(m,"additionalProperties",0);
  J *a = list(m,"args",3);
  is(a,'s',"--db");
  is(a->next,'s',"build/lesson.db");
  is(a->next->next,'s',"mcp");
  J *limits = get(m,"limitsBytes");
  num(limits,"line",MCP_LINE_MAX);
  num(limits,"reply",MCP_RESPONSE_MAX);
  num(limits,"source",1048576);
  num(limits,"databaseText",16777216);
  J *versions = list(m,"protocols",2);
  is(versions,'s',"2025-11-25");
  is(versions->next,'s',"2025-06-18");
  for (J *v = versions; v; v = v->next) {
    char request[512];
    int n = snprintf(request,sizeof request,
      "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"%s\","
      "\"capabilities\":{},\"clientInfo\":{\"name\":\"local\",\"version\":\"1\"}}}\n"
      "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n"
      "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n", v->value);
    CHECK(n > 0 && (size_t)n < sizeof request);
    char *s = run((char *[]){"build/langc","--db","build/lesson.db","mcp",NULL},request,(size_t)n,0);
    char *next = strchr(s,'\n');
    CHECK(next);
    *next++ = 0;
    J *init = get(parse(s),"result"), *info = get(init,"serverInfo");
    STR(init,"protocolVersion",v->value);
    STR(m,"serverName",get(info,"name")->value);
    STR(entry,"version",get(info,"version")->value);
    J *tool = list(get(parse(next),"result"),"tools",MCP_TOOL_COUNT);
    for (J *t = list(m,"tools",MCP_TOOL_COUNT); t; t = t->next, tool = tool->next) {
      STR(t,"name",get(tool,"name")->value);
      J *schema = get(tool,"inputSchema"), *props = get(schema,"properties");
      STR(schema,"type","object");
      BOOL(schema,"additionalProperties",0);
      CHECK(props->count == 1 && props->first->key);
      const char *arg = props->first->key;
      STR(t,"argument",arg);
      STR(props->first,"type","string");
      J *required = get(schema,"required");
      CHECK(required->tag == '[' && required->count <= 1);
      BOOL(t,"required",required->count);
      if (required->count) is(required->first,'s',arg);
    }
  }
}

static J *responses;
static char *quoted, *simulated;
static void metadata(void) {
  J *api = parse(file("openapi.json"));
  STR(api,"openapi","3.0.3");
  is(get(list(api,"servers",1),"url"),'s',"/");
  J *paths = get(api,"paths"), *path = get(paths,ROUTE);
  CHECK(paths->count == 1 && path->count == 1);
  J *post = get(path,"post"), *body = get(post,"requestBody");
  STR(post,"operationId","verifyT4");
  BOOL(post,"x-offline",1);
  STR(post,"x-quote-fixture",QUOTE);
  STR(post,"x-receipt-fixture",RECEIPT);
  BOOL(body,"required",1);
  J *schema = get(get(get(body,"content"),"application/octet-stream"),"schema");
  STR(schema,"format","binary");
  num(schema,"maxLength",MAX_BODY);
  J *limits = get(schema,"x-byte-limits"), *shape = get(schema,"x-shape-max");
  num(limits,"commandMin",RECORD+FRAME);
  num(limits,"commandMax",COMMAND_MAX);
  num(limits,"statementMin",11);
  num(limits,"statementMax",A_PUBLIC);
  num(limits,"proofMin",T4_HEADER);
  num(limits,"proofMax",MAX_PROOF);
  num(shape,"ranks",128);
  num(shape,"cells",256);
  responses = get(post,"responses");
  CHECK(responses->count == 5);
  J *pay = get(responses,"402");
  CHECK(get(get(pay,"headers"),"PAYMENT-REQUIRED"));
  STR(get(get(get(get(pay,"content"),"application/json"),"examples"),"quote"),"externalValue",QUOTE);
  J *price = get(post,"x-price");
  STR(price,"usd","0.05");
  num(price,"decimals",6);
  STR(price,"asset",asset);
  STR(price,"symbol","USDC");
  STR(price,"network",net);
  STR(price,"amount","50000");
  STR(price,"terms",terms);
  STR(price,"scheme","exact");
  BOOL(price,"payable",0);
  quoted = file(QUOTE);
  simulated = file(RECEIPT);
  for (int i = 0; i < 2; i++) {
    J *j = parse(i ? simulated : quoted);
    STR(j,"kind",i ? "simulated-receipt" : "quote");
    num(j,"x402Version",2);
    if (i) { BOOL(j,"settled",0); }
    else { BOOL(j,"payable",0); BOOL(j,"offline",1); }
    J *r = get(j,"resource"), *offer = list(j,"accepts",1);
    STR(r,"url",ROUTE);
    STR(r,"description",terms);
    STR(offer,"scheme","exact");
    STR(offer,"network",net);
    STR(offer,"amount","50000");
    STR(offer,"asset",asset);
    STR(get(offer,"extra"),"name","USDC");
    is(get(offer,"payTo"),'0',"null");
    num(offer,"maxTimeoutSeconds",60);
  }
  CHECK(!strcmp(file(".github/FUNDING.yml"),"github: [MavenRain]\n"));
  J *fund = parse(file("funding.json")), *primary = get(fund,"primary");
  STR(fund,"repository",REPO);
  STR(fund,"status","private-draft");
  STR(primary,"kind","human");
  STR(primary,"channel","GitHub Sponsors");
  STR(primary,"account","MavenRain");
  STR(primary,"url",ACCOUNT);
  BOOL(get(fund,"agentPayments"),"enabled",0);
  STR(get(fund,"agentPayments"),"quote",QUOTE);
  J *totals = get(fund,"totals");
  CHECK(totals->count == 4);
  for (J *j = totals->first; j; j = j->next) is(j,'0',"null");
  J *notice = parse(file(".well-known/ai-donate.json"));
  STR(notice,"humanSponsorship",ACCOUNT);
  BOOL(notice,"agentPaymentsEnabled",0);
  STR(notice,"manifest","../funding.json");
  const char *links[] = {ACCOUNT,"server.json","openapi.json","funding.json",
                         "docs/ROLLOUT.md",".well-known/ai-donate.json"};
  const char *guides[] = {file("AGENTS.md"),file("llms.txt")};
  for (size_t i = 0; i < 2; i++)
    for (size_t j = 0; j < sizeof links / sizeof *links; j++) CHECK(strstr(guides[i],links[j]));
}

/* Decode the header independently and compare every byte with the quote. */
static void payment_header(const char *p) {
  const char *alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  unsigned bits = 0, pending = 0, pad = 0;
  size_t n = 0;
  while (*p && *p != '\r') {
    if (*p == '=') { pad++; p++; continue; }
    const char *d = strchr(alphabet,*p++);
    CHECK(!pad && d);
    bits = bits * 64 + (unsigned)(d-alphabet);
    pending += 6;
    if (pending >= 8) {
      pending -= 8;
      CHECK(n < strlen(quoted) && ((bits >> pending) & 255u) == (unsigned char)quoted[n]);
      n++;
    }
  }
  CHECK(!strncmp(p,"\r\n\r\n",4) && n == strlen(quoted));
  CHECK(pad == (3 - n % 3) % 3 && pending == pad * 2 && !(bits & ((1u << pending)-1)));
}

static unsigned char request[MAX_BODY + 1];
static void check(size_t n, const char *receipt, int code) {
  char *args[] = {EXE,"POST",ROUTE,receipt ? "--receipt" : NULL,(char *)receipt,NULL};
  char *r = run(args,request,n,code == 200 ? 0 : 1);
  char *split = strstr(r,"\r\n\r\n");
  CHECK(split);
  const char *content = split + 4;
  char header[256], keycode[12];
  const char *reason = code == 200 ? "OK" : code == 400 ? "Bad Request" :
    code == 402 ? "Payment Required" : code == 413 ? "Content Too Large" : "Unprocessable Content";
  int len = snprintf(header,sizeof header,"HTTP/1.1 %d %s\r\nContent-Type: application/json\r\n"
                     "Cache-Control: no-store\r\nContent-Length: %zu\r\n",code,reason,strlen(content));
  CHECK(len > 0 && (size_t)len < sizeof header && !strncmp(r,header,(size_t)len));
  CHECK(snprintf(keycode,sizeof keycode,"%d",code) > 0);
  J *status = get(responses,keycode);
  if (code == 402) {
    CHECK(!strcmp(content,quoted) && !strncmp(r+len,"PAYMENT-REQUIRED: ",18));
    payment_header(r+len+18);
  } else {
    CHECK(r + len + 2 == content);
    size_t save = used;
    unsigned pos = count;
    J *example = get(get(get(status,"content"),"application/json"),"example");
    J *j = parse(content);
    CHECK(example->count == j->count);
    for (J *a = example->first; a; a = a->next) is(get(j,a->key),a->tag,a->value);
    BOOL(j,"write",0);
    if (code == 200 || code == 422) {
      STR(j,"kind","T4-test");
      STR(j,"receipt","simulated");
      BOOL(j,"verified",code == 200);
      BOOL(j,"settled",0);
    } else is(get(j,"verified"),'0',"null");
    used = save;
    count = pos;
  }
  runs++;
}

static void flip(size_t n, size_t i, unsigned mask, int code) {
  CHECK(i < n);
  request[i] ^= mask;
  check(n,RECEIPT,code);
  request[i] ^= mask;
}

static void wrong_receipts(size_t n) {
  char path[] = "/tmp/docket-s13-fixture-XXXXXX";
  int fd = mkstemp(path);
  CHECK(fd >= 0 && !close(fd));
  const char *changes[] = {"50000",asset,net,"USDC","exact","60,",terms,ROUTE,"simulated-receipt","false"};
  for (size_t i = 0; i < sizeof changes / sizeof *changes; i++) {
    char *p = strstr(simulated,changes[i]);
    CHECK(p);
    char c = *p;
    *p = c == '5' ? '6' : 'x';
    FILE *f = fopen(path,"wb");
    CHECK(f && fputs(simulated,f) >= 0 && !fclose(f));
    *p = c;
    check(n,path,402);
  }
  CHECK(!unlink(path));
}

static unsigned be(FILE *f, unsigned width) {
  unsigned v = 0;
  for (unsigned i = 0; i < width; i++) {
    int c = fgetc(f);
    CHECK(c != EOF);
    v = 256 * v + (unsigned)c;
  }
  return v;
}

static size_t chunk(FILE *f, size_t at, size_t max) {
  unsigned n = be(f,2);
  CHECK(n && n <= max && at + 2 + n <= MAX_BODY);
  request[at] = (unsigned char)(n >> 8);
  request[at+1] = (unsigned char)n;
  CHECK(fread(request+at+2,1,n,f) == n);
  return at + 2 + n;
}
static void skip(FILE *f, size_t n) { CHECK(n && !fseek(f,(long)n,SEEK_CUR)); }

static void controls(size_t s, size_t shape, size_t proof, size_t n) {
  FILE *out = fopen("build/verify-request.bin","wb");
  CHECK(out && fwrite(request,1,n,out) == n && !fclose(out));
  check(n,NULL,402);
  check(n,QUOTE,402);
  wrong_receipts(n);
  check(0,NULL,400);
  check(1,RECEIPT,400);
  check(s-1,RECEIPT,400);
  check(shape+2,RECEIPT,400);
  check(proof+T4_HEADER-1,RECEIPT,400);
  flip(n,0,128,400);
  flip(n,s-2,128,400);
  flip(n,shape,255,400);
  flip(n,shape+1,2,400);
  flip(n,s+10,3,400);
  flip(n,proof+2,3,400);
  flip(n,2+RECORD+4,1,422);
  flip(n,s+25,1,422);
  flip(n,shape-1,1,422);
  flip(n,proof+3,1,422);
  flip(n,proof+8,1,422);
  flip(n,n-1,1,422);
  check(n-1,RECEIPT,422);
  check(n+1,RECEIPT,422);
  check(proof+MAX_PROOF,RECEIPT,422);
  check(proof+MAX_PROOF+1,RECEIPT,413);
  check(sizeof request,RECEIPT,413);
  check(n,RECEIPT,200);
}

static void public_cases(void) {
  FILE *f = fopen("build/stark.cases","rb");
  CHECK(f);
  for (unsigned row = 1; row <= 32; row++) {
    size_t cmd = chunk(f,0,COMMAND_MAX);
    skip(f,be(f,2)); /* private fixture */
    size_t shape = chunk(f,cmd,A_PUBLIC);
    skip(f,be(f,2)); /* private comparison */
    CHECK(fread(request+shape,1,3,f) == 3);
    skip(f,48); /* test seed */
    unsigned length = be(f,4);
    if (length > MAX_PROOF) { skip(f,length); continue; }
    size_t proof = shape+3, n = proof+length;
    CHECK(fread(request+proof,1,length,f) == length);
    check(n,RECEIPT,200);
    accepted++;
    if (row == 1) controls(cmd+2,shape,proof,n);
  }
  CHECK(fgetc(f) == EOF && !ferror(f) && !fclose(f));
  CHECK(accepted == 24);
}

int main(void) {
  discovery();
  metadata();
  public_cases();
  printf("PASS S13: 9 MCP tools, 2 versions, OpenAPI, funding, quote, simulated receipt, "
         "%u T4 vectors, %u offline responses\n",accepted,runs);
  return 0;
}
