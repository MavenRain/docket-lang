/* S13. One offline POST on stdin. No socket, signer, funds or state. */
#include "stark.h"
#include <stdio.h>
#include <string.h>

#define RESOURCE "/v1/verify"
#define TERMS "One native T4 test up to 131072 proof bytes, including refusals. No settlement or write."
#define OFFER "{\"scheme\":\"exact\",\"network\":\"eip155:84532\",\"amount\":\"50000\"," \
  "\"asset\":\"0x036CbD53842c5426634e7929541eC2318f3dCF7e\",\"payTo\":null," \
  "\"maxTimeoutSeconds\":60,\"extra\":{\"name\":\"USDC\",\"version\":\"2\"}}"
#define POLICY "\"x402Version\":2,\"resource\":{\"url\":\"" RESOURCE "\",\"description\":\"" TERMS \
  "\",\"mimeType\":\"application/json\"},\"accepts\":[" OFFER "]"
static const char quote[] = "{\"kind\":\"quote\",\"offline\":true,\"payable\":false," POLICY "}\n";
static const char receipt[] = "{\"kind\":\"simulated-receipt\",\"settled\":false," POLICY "}\n";

enum { PROOF_LIMIT = 131072, BODY_LIMIT = 7 + COMMAND_MAX + A_PUBLIC + PROOF_LIMIT };
static AirByte body[BODY_LIMIT + 1];
static const AirByte *proof;
static size_t left;

int t4_read(AirByte *out, unsigned n) {
  if (!n) return left == 0;
  if (n > left) return 0;
  memcpy(out, proof, n);
  proof += n;
  left -= n;
  return 1;
}

int t4_write(const AirByte *in, unsigned n) {
  (void)in;
  (void)n;
  return 0;
}

/* Accept only the complete canonical fixture. Treat it as a test switch. */
static int simulate(const char *file) {
  char bytes[sizeof receipt];
  FILE *f = fopen(file, "rb");
  if (!f) return -1;
  size_t n = fread(bytes, 1, sizeof bytes, f);
  int error = ferror(f);
  if (fclose(f) || error) return -1;
  return n == sizeof receipt - 1 && !memcmp(bytes, receipt, n);
}

static void required(void) {
  static const char alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const unsigned char *p = (const unsigned char *)quote;
  size_t n = sizeof quote - 1;
  fputs("PAYMENT-REQUIRED: ", stdout);
  for (size_t i = 0; i < n; i += 3) {
    unsigned u = (unsigned)p[i] << 16;
    if (i + 1 < n) u |= (unsigned)p[i + 1] << 8;
    if (i + 2 < n) u |= p[i + 2];
    putchar(alphabet[u >> 18]);
    putchar(alphabet[(u >> 12) & 63]);
    putchar(i + 1 < n ? alphabet[(u >> 6) & 63] : '=');
    putchar(i + 2 < n ? alphabet[u & 63] : '=');
  }
  fputs("\r\n", stdout);
}

static int respond(unsigned code, const char *reason, const char *json) {
  printf("HTTP/1.1 %u %s\r\nContent-Type: application/json\r\n"
         "Cache-Control: no-store\r\nContent-Length: %zu\r\n", code, reason, strlen(json));
  if (code == 402) required();
  fputs("\r\n", stdout);
  fputs(json, stdout);
  if (fflush(stdout) || ferror(stdout)) return 2;
  return code == 200 ? 0 : 1;
}

static unsigned u16(const AirByte *p) {
  return (unsigned)p[0] * 256 + p[1];
}

static int bad(void) {
  return respond(400, "Bad Request", "{\"kind\":\"bad-frame\",\"verified\":null,\"write\":false}\n");
}

static int large(void) {
  return respond(413, "Content Too Large", "{\"kind\":\"too-large\",\"verified\":null,\"write\":false}\n");
}

int main(int argc, char **argv) {
  if ((argc != 3 && argc != 5) || strcmp(argv[1], "POST") || strcmp(argv[2], RESOURCE) ||
      (argc == 5 && strcmp(argv[3], "--receipt"))) {
    fputs("Use docket-verify POST /v1/verify [--receipt FILE] < BODY\n", stderr);
    return 2;
  }
  size_t n = fread(body, 1, sizeof body, stdin);
  if (ferror(stdin)) return 2;
  if (n > BODY_LIMIT) return large();
  if (n < 2) return bad();
  AirCall call = {body + 2, u16(body)};
  if (call.size < RECORD + FRAME || call.size > COMMAND_MAX || n < call.size + 4) return bad();
  Statement s;
  s.size = u16(body + 2 + call.size);
  size_t at = 4 + call.size;
  if (s.size < 11 || s.size > A_PUBLIC || n < at + s.size + 3) return bad();
  memcpy(s.bytes, body + at, s.size);
  at += s.size;
  unsigned ranks = body[at], cells = u16(body + at + 1);
  at += 3;
  left = n - at;
  proof = body + at;
  if (left > PROOF_LIMIT) return large();
  /* Refuse a different statement or proof route before the quote. */
  if (ranks > 128 || cells > 256 || left < T4_HEADER ||
      memcmp(s.bytes, "\0\0\0\2DK\0\0\0\1\4", 11) ||
      memcmp(proof, "DK\4", 3)) return bad();
  int fixture = argc == 5 ? simulate(argv[4]) : 0;
  if (fixture < 0) {
    fputs("Cannot read the local receipt fixture.\n", stderr);
    return 2;
  }
  if (!fixture) return respond(402, "Payment Required", quote);
  /* The native checker binds the complete command, statement and shape.
     It has no T6 authority and no T7 decoder or fallback. */
  if (t4_run(T4_VERIFY, call, &s, NULL, ranks, cells, NULL) != T4_OK)
    return respond(422, "Unprocessable Content",
      "{\"kind\":\"T4-test\",\"receipt\":\"simulated\",\"settled\":false,\"verified\":false,\"write\":false}\n");
  return respond(200, "OK",
    "{\"kind\":\"T4-test\",\"receipt\":\"simulated\",\"settled\":false,\"verified\":true,\"write\":false}\n");
}
