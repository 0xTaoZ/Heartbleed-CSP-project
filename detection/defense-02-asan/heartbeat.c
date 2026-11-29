/* heartbeat.c — the REAL OpenSSL 1.0.1f heartbeat handler, compiled under
 * AddressSanitizer so a build-time tool catches CVE-2014-0160 for us.
 *
 * tls1_process_heartbeat() below is copied VERBATIM from OpenSSL 1.0.1f,
 * ssl/t1_lib.c (git tag OpenSSL_1_0_1f — the last release before the fix).
 * Only the surrounding glue is ours, and none of it touches the vulnerable
 * path:
 *   - the real n2s/s2n macros from ssl/ssl_locl.h,
 *   - a cut-down SSL / SSL3_RECORD carrying only the fields the function reads
 *     (same names as ssl/ssl.h and ssl/ssl3.h), and
 *   - no-op stubs for the calls reached only AFTER the over-read
 *     (RAND_pseudo_bytes, ssl3_write_bytes) — ASan aborts at the memcpy before
 *     any of them run.
 * You can diff the function against the OpenSSL_1_0_1f tag to confirm it is the
 * shipped code, not a paraphrase.
 *
 * OpenSSL 1.0.1f is under the OpenSSL / SSLeay dual (BSD-style) license; this
 * function is reproduced here for security analysis, with attribution.
 *
 * The bug: `payload` is taken from the attacker's 2-byte length field and used
 * as the memcpy length with NO check against the bytes actually received
 * (s->s3->rrec.length), so the copy reads past the record into adjacent heap.
 * The 1.0.1g fix is the bounds check shown at the bottom of this file.
 *
 *     cc -fsanitize=address -g heartbeat.c -o hb && ./hb
 *     ==ERROR: AddressSanitizer: heap-buffer-overflow ... READ of size 65535
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* --- real constants from ssl/tls1.h (1.0.1f) --- */
#define TLS1_RT_HEARTBEAT   24
#define TLS1_HB_REQUEST      1
#define TLS1_HB_RESPONSE     2

/* --- real macros from ssl/ssl_locl.h (1.0.1f), verbatim --- */
#define n2s(c,s)	((s=(((unsigned int)(c[0]))<< 8)| \
			    (((unsigned int)(c[1]))    )),c+=2)
#define s2n(s,c)	((c[0]=(unsigned char)(((s)>> 8)&0xff), \
			  c[1]=(unsigned char)(((s)    )&0xff)),c+=2)

/* --- cut-down SSL objects: only the fields tls1_process_heartbeat touches,
 *     same names/layout as ssl/ssl.h and ssl/ssl3.h in 1.0.1f --- */
typedef struct ssl3_record_st {
	unsigned int   length;   /* bytes actually received in this record */
	unsigned char *data;     /* the record bytes (a real heap object here) */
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

/* --- stubs for calls reached only AFTER the over-read (ASan aborts at the
 *     memcpy, so these never execute). Kept so the verbatim body compiles. --- */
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

/*
 * The 1.0.1g fix (ssl/t1_lib.c) discards the lying record before any copy:
 *
 *     // silently discard per RFC 6520 sec. 4
 *     if (1 + 2 + 16 > s->s3->rrec.length)
 *         return 0;
 *     hbtype = *p++;
 *     n2s(p, payload);
 *     if (1 + 2 + payload + 16 > s->s3->rrec.length)
 *         return 0;              // payload claims more than we received
 *     pl = p;
 *
 * With that check in place the memcpy can never over-read and ASan stays quiet.
 */

int
main(void)
	{
	/* The exact malformed heartbeat the attacker sends: a REQUEST whose 2-byte
	 * length field claims 0xFFFF (65535) bytes of payload, but only one real
	 * payload byte follows. We heap-allocate the record to its TRUE received
	 * size and set rrec.length to match — just like the server's read buffer —
	 * so copying 65535 bytes runs off the end of a real heap object and ASan
	 * reports a genuine heap-buffer-overflow READ. */
	unsigned char wire[] = { TLS1_HB_REQUEST, 0xFF, 0xFF, 'X' };
	unsigned int  reclen = (unsigned int)sizeof(wire);

	SSL3_STATE s3;
	SSL s;
	memset(&s3, 0, sizeof s3);
	memset(&s, 0, sizeof s);
	s.s3 = &s3;
	s.s3->rrec.length = reclen;
	s.s3->rrec.data = malloc(reclen);          /* a real, bounded heap object */
	memcpy(s.s3->rrec.data, wire, reclen);

	printf("Heartbeat claims payload=0x%02x%02x but carried %u byte(s); "
	       "calling tls1_process_heartbeat()...\n",
	       wire[1], wire[2], reclen - 3);

	tls1_process_heartbeat(&s);                /* ASan aborts at the memcpy */

	printf("No over-read reported — was ASan (-fsanitize=address) enabled?\n");
	free(s.s3->rrec.data);
	return 0;
	}
