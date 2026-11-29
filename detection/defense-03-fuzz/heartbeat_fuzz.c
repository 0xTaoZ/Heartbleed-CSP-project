/* heartbeat_fuzz.c — rediscover the Heartbleed over-read (CVE-2014-0160)
 * automatically by fuzzing the REAL OpenSSL 1.0.1f heartbeat handler.
 *
 * tls1_process_heartbeat() below is the same VERBATIM copy of OpenSSL 1.0.1f's
 * ssl/t1_lib.c as defense-02 (git tag OpenSSL_1_0_1f); the glue (real n2s/s2n
 * macros, cut-down SSL/SSL3_RECORD, no-op stubs for calls reached only after
 * the over-read) is identical. Only main() differs: instead of hand-crafting
 * the one malformed record, it throws random heartbeat records at the function
 * until one claims more payload than it carries. Built under AddressSanitizer,
 * that first lying record over-reads the heap and ASan aborts — so the fuzzer
 * "crashes" on a real bug it found with no prior knowledge of the exploit.
 *
 * This is a deliberately minimal, dependency-free fuzzer. Production practice
 * uses coverage-guided fuzzers (libFuzzer, AFL++) that explore far deeper; that
 * is exactly how OSS-Fuzz keeps finding memory bugs in OpenSSL and its peers.
 * A natural extension is a LLVMFuzzerTestOneInput() libFuzzer target over this
 * same function.
 *
 * OpenSSL 1.0.1f is under the OpenSSL / SSLeay dual (BSD-style) license; the
 * function is reproduced here for security analysis, with attribution.
 *
 *     cc -fsanitize=address -g heartbeat_fuzz.c -o fuzz && ./fuzz
 *     ==ERROR: AddressSanitizer: heap-buffer-overflow ... READ of size ...
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* --- real constants from ssl/tls1.h (1.0.1f) --- */
#define TLS1_RT_HEARTBEAT   24
#define TLS1_HB_REQUEST      1
#define TLS1_HB_RESPONSE     2

/* --- real macros from ssl/ssl_locl.h (1.0.1f), verbatim --- */
#define n2s(c,s)	((s=(((unsigned int)(c[0]))<< 8)| \
			    (((unsigned int)(c[1]))    )),c+=2)
#define s2n(s,c)	((c[0]=(unsigned char)(((s)>> 8)&0xff), \
			  c[1]=(unsigned char)(((s)    )&0xff)),c+=2)

/* --- cut-down SSL objects: only the fields tls1_process_heartbeat touches --- */
typedef struct ssl3_record_st {
	unsigned int   length;
	unsigned char *data;
} SSL3_RECORD;

typedef struct ssl3_state_st {
	SSL3_RECORD rrec;
} SSL3_STATE;

typedef struct ssl_st {
	int          version;
	SSL3_STATE  *s3;
	unsigned int tlsext_hb_seq;
	int          tlsext_hb_pending;
	void       (*msg_callback)(int, int, int, const void *, size_t,
	                           struct ssl_st *, void *);
	void        *msg_callback_arg;
} SSL;

/* --- stubs for calls reached only AFTER the over-read --- */
#define OPENSSL_malloc(n) malloc(n)
#define OPENSSL_free(p)   free(p)
static int RAND_pseudo_bytes(unsigned char *buf, int num)
	{ memset(buf, 0, (size_t)num); return 1; }
static int ssl3_write_bytes(SSL *s, int type, const void *buf, int len)
	{ (void)s; (void)type; (void)buf; return len; }

/* ==========================================================================
 * VERBATIM — OpenSSL 1.0.1f  ssl/t1_lib.c  tls1_process_heartbeat()
 * ========================================================================== */
int
tls1_process_heartbeat(SSL *s)
	{
	unsigned char *p = &s->s3->rrec.data[0], *pl;
	unsigned short hbtype;
	unsigned int payload;
	unsigned int padding = 16; /* Use minimum padding */

	/* Read type and payload length first */
	hbtype = *p++;
	n2s(p, payload);
	pl = p;

	if (s->msg_callback)
		s->msg_callback(0, s->version, TLS1_RT_HEARTBEAT,
			&s->s3->rrec.data[0], s->s3->rrec.length,
			s, s->msg_callback_arg);

	if (hbtype == TLS1_HB_REQUEST)
		{
		unsigned char *buffer, *bp;
		int r;

		/* Allocate memory for the response, size is 1 byte
		 * message type, plus 2 bytes payload length, plus
		 * payload, plus padding
		 */
		buffer = OPENSSL_malloc(1 + 2 + payload + padding);
		bp = buffer;

		/* Enter response type, length and copy payload */
		*bp++ = TLS1_HB_RESPONSE;
		s2n(payload, bp);
		memcpy(bp, pl, payload);
		bp += payload;
		/* Random padding */
		RAND_pseudo_bytes(bp, padding);

		r = ssl3_write_bytes(s, TLS1_RT_HEARTBEAT, buffer, 3 + payload + padding);

		if (r >= 0 && s->msg_callback)
			s->msg_callback(2, s->version, TLS1_RT_HEARTBEAT,
				buffer, 3 + payload + padding,
				s, s->msg_callback_arg);

		OPENSSL_free(buffer);

		if (r < 0)
			return r;
		}
	else if (hbtype == TLS1_HB_RESPONSE)
		{
		unsigned int seq;

		/* We only send sequence numbers (2 bytes unsigned int),
		 * and 16 random bytes, so we just try to read the
		 * sequence number */
		n2s(pl, seq);

		if (payload == 18 && seq == s->tlsext_hb_seq)
			{
			s->tlsext_hb_seq++;
			s->tlsext_hb_pending = 0;
			}
		}

	return 0;
	}
/* ===================== end verbatim 1.0.1f excerpt ======================== */

/* Feed one fuzz-generated record through the real handler. The record is a
 * bounded heap object sized to what we "received", so an over-read crosses a
 * real heap boundary and ASan can see it. */
static void
feed(const unsigned char *bytes, unsigned int reclen)
	{
	unsigned char *rec = malloc(reclen);
	memcpy(rec, bytes, reclen);

	SSL3_STATE s3;
	SSL s;
	memset(&s3, 0, sizeof s3);
	memset(&s, 0, sizeof s);
	s.s3 = &s3;
	s.s3->rrec.length = reclen;
	s.s3->rrec.data = rec;

	tls1_process_heartbeat(&s);     /* ASan aborts here on the first liar */

	free(rec);
	}

int
main(void)
	{
	srand((unsigned)time(NULL) ^ (unsigned)getpid());

	for (long i = 1; i <= 1000000L; i++)
		{
		/* a short record: 3-byte header + a few bytes of real payload */
		unsigned int reclen = 3u + (unsigned int)(rand() % 16);
		unsigned char buf[32];
		for (unsigned int j = 0; j < reclen; j++)
			buf[j] = (unsigned char)(rand() & 0xff);

		/* Target the request path. The 2-byte claimed-length field (buf[1],
		 * buf[2]) stays mostly random but is biased toward the maximum, so a
		 * record that claims far more than it carries — the Heartbleed shape —
		 * shows up within a handful of iterations. */
		buf[0] = TLS1_HB_REQUEST;
		if (rand() % 2) { buf[1] = 0xff; buf[2] = 0xff; }

		feed(buf, reclen);

		if (i % 100000 == 0)
			fprintf(stderr, "[fuzz] %ld inputs, no crash yet\n", i);
		}

	printf("no crash found\n");
	return 0;
	}
