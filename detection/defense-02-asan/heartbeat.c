/* heartbeat.c — a minimal reconstruction of the Heartbleed bug (CVE-2014-0160)
 * for build-time detection with AddressSanitizer.
 *
 * It mirrors OpenSSL 1.0.1f's tls1_process_heartbeat: the 2-byte payload length
 * comes straight from the attacker's request and is used as the copy length,
 * WITHOUT checking it against the number of bytes actually received. So a
 * request that claims 65535 bytes of payload but carries only one makes the
 * server copy ~64 KB of adjacent heap into the response — the over-read.
 *
 * Build and run under AddressSanitizer to catch it:
 *     cc -fsanitize=address -g heartbeat.c -o hb && ./hb
 *     ==ERROR: AddressSanitizer: heap-buffer-overflow ... READ of size 65535
 *
 * The fix (1.0.1g) is one bounds check — see process_heartbeat().
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>   /* ntohs */

/* Handle one heartbeat request: [ type(1) | payload_len(2) | payload... ].
 * Returns a malloc'd response of payload_len bytes (caller frees). */
static unsigned char *process_heartbeat(const unsigned char *req, size_t req_len,
                                        size_t *resp_len) {
  unsigned char type = req[0];
  unsigned short payload_len;
  memcpy(&payload_len, req + 1, 2);
  payload_len = ntohs(payload_len);        /* <-- ATTACKER-controlled length */

  /* THE BUG: payload_len is never checked against req_len. The 1.0.1g fix is:
   *     if (1 + 2 + payload_len + 16 > req_len) return NULL;
   * Uncomment it and AddressSanitizer stays quiet. */
  /* if (1 + 2 + (size_t)payload_len + 16 > req_len) return NULL; */

  unsigned char *resp = malloc(payload_len ? payload_len : 1);
  memcpy(resp, req + 3, payload_len);      /* over-reads past req when lying */
  *resp_len = payload_len;
  (void)type;
  return resp;
}

int main(void) {
  /* The Heartbleed request: type = 1, claimed length = 0xFFFF, but only one
   * byte of real payload. Allocated exactly 4 bytes so the over-read is real. */
  size_t req_len = 1 + 2 + 1;
  unsigned char *req = malloc(req_len);
  req[0] = 0x01;
  req[1] = 0xFF; req[2] = 0xFF;            /* claims 65535 bytes of payload */
  req[3] = 'X';                            /* ...but sends only one */

  size_t resp_len = 0;
  unsigned char *resp = process_heartbeat(req, req_len, &resp_len);

  printf("server echoed %zu bytes back\n", resp_len);
  free(resp);
  free(req);
  return 0;
}
