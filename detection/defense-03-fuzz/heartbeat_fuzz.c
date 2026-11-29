/* heartbeat_fuzz.c — a tiny fuzzer that finds the Heartbleed over-read
 * (CVE-2014-0160) automatically, without being told where the bug is.
 *
 * It generates random heartbeat records and feeds each to the same vulnerable
 * parser as defense-02. Built with AddressSanitizer, the first generated record
 * that claims more payload than it carries makes the parser read past the
 * request buffer and ASan aborts — so the fuzzer "crashes" on a real bug it
 * discovered on its own.
 *
 * This is a deliberately minimal, dependency-free fuzzer. Production practice
 * uses coverage-guided fuzzers (libFuzzer, AFL++) that explore far deeper; that
 * is exactly how OSS-Fuzz finds memory bugs in OpenSSL and its peers today.
 *
 * Build and run under AddressSanitizer:
 *     cc -fsanitize=address -g heartbeat_fuzz.c -o fuzz && ./fuzz
 *     ==ERROR: AddressSanitizer: heap-buffer-overflow ... READ of size ...
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>   /* ntohs */

/* Same bug as defense-02: payload_len is trusted, never checked against the
 * bytes actually received, so a lying record over-reads the request buffer. */
static void process_heartbeat(const unsigned char *req, size_t req_len) {
  if (req_len < 3) return;
  unsigned short payload_len;
  memcpy(&payload_len, req + 1, 2);
  payload_len = ntohs(payload_len);
  unsigned char *resp = malloc(payload_len ? payload_len : 1);
  memcpy(resp, req + 3, payload_len);    /* over-reads req when it lies */
  free(resp);
}

int main(void) {
  srand((unsigned)time(NULL) ^ (unsigned)getpid());
  for (long i = 1; i <= 1000000L; i++) {
    size_t n = 3 + (size_t)(rand() % 8);           /* a short record */
    unsigned char *buf = malloc(n);
    for (size_t j = 0; j < n; j++)
      buf[j] = (unsigned char)(rand() & 0xff);
    /* bias the 2-byte length field toward large values so a record that claims
     * far more than it carries — the Heartbleed shape — shows up quickly */
    if (rand() % 2) { buf[1] = 0xff; buf[2] = 0xff; }
    process_heartbeat(buf, n);                      /* ASan aborts here on a hit */
    free(buf);
    if (i % 100000 == 0)
      fprintf(stderr, "[fuzz] %ld inputs, no crash yet\n", i);
  }
  printf("no crash found\n");
  return 0;
}
