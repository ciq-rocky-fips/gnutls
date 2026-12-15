/*
 * Copyright (C) 2026 CIQ, Inc.
 *
 * Author: Jeremy Allison
 *
 * This file is part of GnuTLS.
 *
 * GnuTLS is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * GnuTLS is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "utils.h"
#include "cert-common.h"
#include "eagain-common.h"

/* This program checks the pure (non-hybrid) ML-KEM key exchange groups
 * MLKEM768 and MLKEM1024 in TLS 1.3 (draft-ietf-tls-mlkem):
 *
 *  - a handshake with each group, including the key share in the
 *    ClientHello (codepoint 0x0201 / 0x0202 with the length of the
 *    ML-KEM encapsulation key) and the session description;
 *  - that the pure groups follow the configured group order, with
 *    client and with server precedence, and with FFDHE groups;
 *  - HelloRetryRequest into and away from a pure ML-KEM group;
 *  - that TLS 1.2 neither uses nor advertises them, nor the hybrid
 *    ML-KEM groups, and that a DTLS ClientHello does not list them
 *    even when TLS 1.3 is also enabled, unless only KEM based groups
 *    are enabled;
 *  - that a handshake without a common group fails as expected;
 *  - session resumption (PSK with (EC)DHE key exchange) with a pure
 *    ML-KEM group;
 *  - malformed or mismatched key shares: a ServerHello selecting a
 *    group for which the client sent no key share (e.g., MLKEM768 when
 *    only X25519-MLKEM768 was sent), ML-KEM ciphertexts and
 *    encapsulation keys of the wrong length, and an encapsulation key
 *    failing the FIPS 203 modulus check;
 *  - in FIPS mode, that the key exchange is reported as approved.
 *
 * The handshake loop is open coded instead of using HANDSHAKE_EXPECT()
 * from eagain-common.h, because the failure cases stop at different
 * points on the two sides.
 */

const char *side = "";

static void tls_log_func(int level, const char *str)
{
	fprintf(stderr, "%s|<%d>| %s", side, level, str);
}

#define TLS13 "NORMAL:-VERS-ALL:+VERS-TLS1.3:-GROUP-ALL"
#define TLS12 "NORMAL:-VERS-ALL:+VERS-TLS1.2:-GROUP-ALL"
#define TLS12_13 "NORMAL:-VERS-ALL:+VERS-TLS1.3:+VERS-TLS1.2:-GROUP-ALL"

#define MLKEM768_TLS_ID 0x0201
#define MLKEM1024_TLS_ID 0x0202
#define X25519_MLKEM768_TLS_ID 0x11EC
#define X25519_TLS_ID 0x001D
#define SECP256R1_TLS_ID 0x0017
#define FFDHE2048_TLS_ID 0x0100

#define MLKEM768_PUB 1184
#define MLKEM768_CT 1088
#define MLKEM1024_PUB 1568
#define X25519_SIZE 32

#define EXT_SUPPORTED_GROUPS 0x000a
#define EXT_KEY_SHARE 0x0033

static gnutls_fips140_context_t fips_context;

static bool hrr_seen;
static gnutls_datum_t client_hello;

/* Only one hook function can be set per session, so a single hook for
 * all handshake messages records the HelloRetryRequest and the first
 * ClientHello. */
static int client_hook(gnutls_session_t session, unsigned int htype,
		       unsigned post, unsigned int incoming,
		       const gnutls_datum_t *msg)
{
	if (htype == GNUTLS_HANDSHAKE_HELLO_RETRY_REQUEST)
		hrr_seen = true;

	/* keep the first ClientHello */
	if (htype == GNUTLS_HANDSHAKE_CLIENT_HELLO &&
	    client_hello.data == NULL) {
		client_hello.data = gnutls_malloc(msg->size);
		assert(client_hello.data != NULL);
		memcpy(client_hello.data, msg->data, msg->size);
		client_hello.size = msg->size;
	}
	return 0;
}

/* Finds extension @type in the ClientHello body @ch (without the
 * handshake header); returns its data or NULL. */
static bool ch_dtls; /* the ClientHello is a DTLS one (with a cookie) */

static const uint8_t *ch_find_ext(const gnutls_datum_t *ch, unsigned type,
				  size_t *ext_size)
{
	const uint8_t *p = ch->data, *end = ch->data + ch->size;
	size_t len;

	/* legacy_version, random */
	if (end - p < 2 + 32 + 1)
		return NULL;
	p += 2 + 32;
	/* legacy_session_id */
	len = *p++;
	if ((size_t)(end - p) < len + 2)
		return NULL;
	p += len;
	/* DTLS: cookie */
	if (ch_dtls) {
		len = *p++;
		if ((size_t)(end - p) < len + 2)
			return NULL;
		p += len;
	}
	/* cipher_suites */
	len = (p[0] << 8) | p[1];
	p += 2;
	if ((size_t)(end - p) < len + 1)
		return NULL;
	p += len;
	/* legacy_compression_methods */
	len = *p++;
	if ((size_t)(end - p) < len + 2)
		return NULL;
	p += len;
	/* extensions */
	len = (p[0] << 8) | p[1];
	p += 2;
	if ((size_t)(end - p) < len)
		return NULL;
	end = p + len;
	while (end - p >= 4) {
		unsigned etype = (p[0] << 8) | p[1];
		size_t elen = (p[2] << 8) | p[3];

		p += 4;
		if ((size_t)(end - p) < elen)
			return NULL;
		if (etype == type) {
			*ext_size = elen;
			return p;
		}
		p += elen;
	}
	return NULL;
}

/* Checks that the ClientHello key_share extension contains exactly the
 * entries in @tls_ids / @sizes (0-terminated), in that order. */
static void check_ch_key_shares(const char *name, const unsigned *tls_ids,
				const unsigned *sizes)
{
	const uint8_t *p;
	size_t size, vlen, i = 0;

	p = ch_find_ext(&client_hello, EXT_KEY_SHARE, &size);
	if (p == NULL || size < 2)
		fail("%s: no key_share extension in ClientHello\n", name);
	vlen = (p[0] << 8) | p[1];
	p += 2;
	if (vlen != size - 2)
		fail("%s: malformed key_share extension\n", name);
	while (vlen >= 4) {
		unsigned gid = (p[0] << 8) | p[1];
		size_t klen = (p[2] << 8) | p[3];

		if (tls_ids[i] == 0 || gid != tls_ids[i] || klen != sizes[i])
			fail("%s: key share %u is 0x%04x with %u bytes\n", name,
			     (unsigned)i, gid, (unsigned)klen);
		if (vlen < 4 + klen)
			fail("%s: malformed key share\n", name);
		p += 4 + klen;
		vlen -= 4 + klen;
		i++;
	}
	if (tls_ids[i] != 0)
		fail("%s: missing key share for 0x%04x\n", name, tls_ids[i]);
}

/* Checks that the ClientHello supported_groups extension lists exactly
 * @tls_ids (0-terminated), in that order. */
static void check_ch_groups(const char *name, const unsigned *tls_ids)
{
	const uint8_t *p;
	size_t size, n, i;

	p = ch_find_ext(&client_hello, EXT_SUPPORTED_GROUPS, &size);
	if (p == NULL || size < 2)
		fail("%s: no supported_groups extension in ClientHello\n",
		     name);
	n = ((p[0] << 8) | p[1]) / 2;
	p += 2;
	for (i = 0; i < n; i++) {
		unsigned gid = (p[2 * i] << 8) | p[2 * i + 1];

		if (tls_ids[i] == 0 || gid != tls_ids[i])
			fail("%s: supported group %u is 0x%04x, expected 0x%04x\n",
			     name, (unsigned)i, gid, tls_ids[i]);
	}
	if (tls_ids[i] != 0)
		fail("%s: supported group 0x%04x missing\n", name, tls_ids[i]);
}

/* Rewriting of a key share entry in the first ClientHello sent by the
 * client or the first ServerHello sent by the server, to emulate a
 * misbehaving peer. The entry for group @from is changed to group @to,
 * keeping @keep bytes of its key exchange data starting at @offset,
 * followed by @extra bytes of 0x42. With @corrupt_first, the first
 * 12-bit coefficient of the (ML-KEM encapsulation key) data is set to
 * 0xFFF, which is not reduced modulo q = 3329. */
struct rewrite_st {
	unsigned htype; /* 1 = ClientHello, 2 = ServerHello, 0 = none */
	/* with htype 2: rewrite the selected group of a HelloRetryRequest
	 * (whose key_share only contains the group) from @from to @to */
	bool hrr;
	unsigned from, to;
	size_t offset, keep, extra;
	bool corrupt_first;
};

static struct rewrite_st rewrite;
static bool rewritten;

static void put16(uint8_t *p, size_t v)
{
	p[0] = v >> 8;
	p[1] = v;
}

static size_t get16(const uint8_t *p)
{
	return (p[0] << 8) | p[1];
}

/* Rewrites the key share entry in the handshake record @in of @size
 * bytes into @out; returns the new size, or 0 if nothing matched. */
static size_t rewrite_record(const uint8_t *in, size_t size, uint8_t *out,
			     size_t out_size)
{
	size_t pos, len, ext_start, ext_end, hs_len, ks_pos, ks_len;
	size_t entry_pos, entry_len, delta, new_len;

	/* record header: handshake, single handshake message */
	if (size < 5 + 4 || in[0] != 0x16 || in[5] != rewrite.htype ||
	    get16(&in[3]) != size - 5)
		return 0;
	hs_len = (in[6] << 16) | (in[7] << 8) | in[8];
	if (hs_len != size - 9)
		return 0;

	/* skip to the extensions */
	pos = 9 + 2 + 32;
	len = in[pos];
	pos += 1 + len;
	if (rewrite.htype == 1) {
		len = get16(&in[pos]);
		pos += 2 + len;
		len = in[pos];
		pos += 1 + len;
	} else {
		pos += 2 + 1; /* cipher_suite, compression_method */
	}
	ext_start = pos + 2;
	ext_end = ext_start + get16(&in[pos]);
	if (ext_end != size)
		return 0;

	/* find the key_share extension */
	for (pos = ext_start; pos + 4 <= ext_end;
	     pos += 4 + get16(&in[pos + 2])) {
		if (get16(&in[pos]) == EXT_KEY_SHARE)
			break;
	}
	if (pos + 4 > ext_end)
		return 0;
	ks_pos = pos;
	ks_len = get16(&in[pos + 2]);

	if (rewrite.hrr) {
		if (rewrite.htype != 2 || ks_len != 2 ||
		    get16(&in[ks_pos + 4]) != rewrite.from)
			return 0;
		assert(size <= out_size);
		memcpy(out, in, size);
		put16(&out[ks_pos + 4], rewrite.to);
		return size;
	}

	/* find the entry for rewrite.from */
	entry_pos = ks_pos + 4 + (rewrite.htype == 1 ? 2 : 0);
	while (entry_pos + 4 <= ks_pos + 4 + ks_len &&
	       get16(&in[entry_pos]) != rewrite.from)
		entry_pos += 4 + get16(&in[entry_pos + 2]);
	if (entry_pos + 4 > ks_pos + 4 + ks_len)
		return 0;
	entry_len = get16(&in[entry_pos + 2]);
	assert(rewrite.offset + rewrite.keep <= entry_len);

	new_len = rewrite.keep + rewrite.extra;
	delta = entry_len - new_len; /* modulo arithmetic, see below */
	assert(size - entry_len + new_len <= out_size);

	/* copy up to the entry, then the new entry, then the rest */
	memcpy(out, in, entry_pos);
	put16(&out[entry_pos], rewrite.to);
	put16(&out[entry_pos + 2], new_len);
	memcpy(&out[entry_pos + 4], &in[entry_pos + 4 + rewrite.offset],
	       rewrite.keep);
	memset(&out[entry_pos + 4 + rewrite.keep], 0x42, rewrite.extra);
	if (rewrite.corrupt_first) {
		out[entry_pos + 4] = 0xff;
		out[entry_pos + 5] |= 0x0f;
	}
	memcpy(&out[entry_pos + 4 + new_len], &in[entry_pos + 4 + entry_len],
	       size - (entry_pos + 4 + entry_len));

	/* fix up the lengths (all shrink or grow by the same amount) */
#define FIX16(off) put16(&out[off], get16(&in[off]) - delta)
	FIX16(3); /* record */
	hs_len -= delta;
	out[6] = hs_len >> 16;
	out[7] = hs_len >> 8;
	out[8] = hs_len;
	FIX16(ext_start - 2); /* extensions */
	FIX16(ks_pos + 2); /* key_share extension */
	if (rewrite.htype == 1)
		FIX16(ks_pos + 4); /* client_shares */
#undef FIX16

	return size - delta;
}

static ssize_t rewrite_push(gnutls_transport_ptr_t tr, const void *data,
			    size_t len,
			    ssize_t (*push)(gnutls_transport_ptr_t,
					    const void *, size_t))
{
	static uint8_t buf[16384 + 4096];
	size_t new_size;

	if (rewritten || rewrite.htype == 0)
		return push(tr, data, len);

	new_size = rewrite_record(data, len, buf, sizeof(buf));
	if (new_size == 0)
		return push(tr, data, len);

	rewritten = true;
	if (push(tr, buf, new_size) != (ssize_t)new_size)
		return -1;
	return len;
}

static ssize_t client_rewrite_push(gnutls_transport_ptr_t tr,
				   const void *data, size_t len)
{
	if (rewrite.htype == 1)
		return rewrite_push(tr, data, len, client_push);
	return client_push(tr, data, len);
}

static ssize_t server_rewrite_push(gnutls_transport_ptr_t tr,
				   const void *data, size_t len)
{
	if (rewrite.htype == 2)
		return rewrite_push(tr, data, len, server_push);
	return server_push(tr, data, len);
}

struct test_st {
	const char *name;
	const char *cprio;
	const char *sprio;
	unsigned client_flags;
	/* expected negotiated group; NULL if the handshake must fail */
	const char *group;
	/* expected errors if the handshake must fail */
	int client_err, server_err;
	bool hrr;
	/* expected key shares and supported groups in the first
	 * ClientHello, 0-terminated, if non-empty */
	unsigned ks_tls_ids[4];
	unsigned ks_sizes[4];
	unsigned groups[8];
	/* expected substring of the session description, if non-NULL */
	const char *desc;
	struct rewrite_st rewrite;
};

static void init_session(gnutls_session_t *session, unsigned flags,
			 gnutls_certificate_credentials_t cred,
			 const char *prio)
{
	assert(gnutls_init(session, flags) >= 0);
	gnutls_credentials_set(*session, GNUTLS_CRD_CERTIFICATE, cred);
	assert(gnutls_priority_set_direct(*session, prio, 0) >= 0);
	if (flags & GNUTLS_SERVER) {
		gnutls_transport_set_push_function(*session,
						   server_rewrite_push);
		gnutls_transport_set_pull_function(*session, server_pull);
	} else {
		gnutls_transport_set_push_function(*session,
						   client_rewrite_push);
		gnutls_transport_set_pull_function(*session, client_pull);
		gnutls_handshake_set_hook_function(*session,
						   GNUTLS_HANDSHAKE_ANY,
						   GNUTLS_HOOK_POST,
						   client_hook);
	}
	gnutls_transport_set_ptr(*session, *session);
}

static void handshake(gnutls_session_t client, gnutls_session_t server,
		      int *cret, int *sret)
{
	unsigned i;

	*cret = *sret = GNUTLS_E_AGAIN;
	for (i = 0; i < 100 && (*cret != 0 || *sret != 0); i++) {
		if (*cret == GNUTLS_E_AGAIN) {
			side = "client";
			*cret = gnutls_handshake(client);
		} else if (*cret < 0)
			break;
		if (*sret == GNUTLS_E_AGAIN) {
			side = "server";
			*sret = gnutls_handshake(server);
		} else if (*sret < 0)
			break;
	}
	side = "";
}

static void check_desc(const char *name, gnutls_session_t session,
		       const char *expected)
{
	char *desc = gnutls_session_get_desc(session);

	if (desc == NULL || strstr(desc, expected) == NULL)
		fail("%s: unexpected description %s\n", name,
		     desc ? desc : "(null)");
	gnutls_free(desc);
}

static void reset(void)
{
	ch_dtls = false;
	hrr_seen = false;
	rewritten = false;
	memset(&rewrite, 0, sizeof(rewrite));
	gnutls_free(client_hello.data);
	client_hello.size = 0;
}

static void try(const struct test_st *test)
{
	gnutls_certificate_credentials_t scred, ccred;
	gnutls_session_t server, client;
	int sret, cret;

	success("Running %s\n", test->name);

	reset();
	rewrite = test->rewrite;

	assert(gnutls_certificate_allocate_credentials(&scred) >= 0);
	assert(gnutls_certificate_set_x509_key_mem(
		       scred, &server_ca3_localhost_cert, &server_ca3_key,
		       GNUTLS_X509_FMT_PEM) >= 0);

	assert(gnutls_certificate_allocate_credentials(&ccred) >= 0);
	assert(gnutls_certificate_set_x509_trust_mem(ccred, &ca3_cert,
						     GNUTLS_X509_FMT_PEM) >= 0);

	init_session(&server, GNUTLS_SERVER, scred, test->sprio);
	init_session(&client, GNUTLS_CLIENT | test->client_flags, ccred,
		     test->cprio);

	fips_push_context(fips_context);

	handshake(client, server, &cret, &sret);

	if (test->rewrite.htype && !rewritten)
		fail("%s: the handshake message was not rewritten\n",
		     test->name);

	if (test->ks_tls_ids[0])
		check_ch_key_shares(test->name, test->ks_tls_ids,
				    test->ks_sizes);
	if (test->groups[0])
		check_ch_groups(test->name, test->groups);

	if (test->group == NULL) {
		if (cret != test->client_err || sret != test->server_err)
			fail("%s: unexpected result: client %d (%s), server %d (%s)\n",
			     test->name, cret, gnutls_strerror(cret), sret,
			     gnutls_strerror(sret));
		/* nothing to check for the service indicator */
		if (gnutls_fips140_mode_enabled())
			assert(gnutls_fips140_pop_context() >= 0);
		goto cleanup;
	}

	if (cret != 0 || sret != 0)
		fail("%s: handshake failed: client %s, server %s\n",
		     test->name, gnutls_strerror(cret), gnutls_strerror(sret));

	fips_pop_context(fips_context, GNUTLS_FIPS140_OP_APPROVED);

	if (gnutls_group_get(client) != gnutls_group_get_id(test->group) ||
	    gnutls_group_get(server) != gnutls_group_get_id(test->group))
		fail("%s: negotiated group is %s, expected %s\n", test->name,
		     gnutls_group_get_name(gnutls_group_get(client)),
		     test->group);

	if (hrr_seen != test->hrr)
		fail("%s: HelloRetryRequest %s\n", test->name,
		     hrr_seen ? "received unexpectedly" : "not received");

	if (test->desc) {
		check_desc(test->name, client, test->desc);
		check_desc(test->name, server, test->desc);
	}

	gnutls_bye(client, GNUTLS_SHUT_WR);
	gnutls_bye(server, GNUTLS_SHUT_WR);

cleanup:
	gnutls_deinit(server);
	gnutls_deinit(client);
	gnutls_certificate_free_credentials(scred);
	gnutls_certificate_free_credentials(ccred);

	reset_buffers();
}

/* Resumption with a pure ML-KEM group: the second handshake uses the
 * session ticket (PSK) together with an MLKEM768 key exchange
 * (psk_dhe_ke). */
static void try_resumption(void)
{
	const char *prio = TLS13 ":+GROUP-MLKEM768";
	gnutls_certificate_credentials_t scred, ccred;
	gnutls_session_t server, client;
	gnutls_datum_t skey, sdata = { NULL, 0 };
	char buf[16];
	int sret, cret, round;

	success("Running resumption with MLKEM768\n");

	reset();

	assert(gnutls_session_ticket_key_generate(&skey) >= 0);
	assert(gnutls_certificate_allocate_credentials(&scred) >= 0);
	assert(gnutls_certificate_set_x509_key_mem(
		       scred, &server_ca3_localhost_cert, &server_ca3_key,
		       GNUTLS_X509_FMT_PEM) >= 0);
	assert(gnutls_certificate_allocate_credentials(&ccred) >= 0);
	assert(gnutls_certificate_set_x509_trust_mem(ccred, &ca3_cert,
						     GNUTLS_X509_FMT_PEM) >= 0);

	for (round = 0; round < 2; round++) {
		init_session(&server, GNUTLS_SERVER, scred, prio);
		assert(gnutls_session_ticket_enable_server(server, &skey) >=
		       0);
		init_session(&client, GNUTLS_CLIENT, ccred, prio);
		if (round == 1)
			assert(gnutls_session_set_data(client, sdata.data,
						       sdata.size) >= 0);

		fips_push_context(fips_context);
		handshake(client, server, &cret, &sret);
		if (cret != 0 || sret != 0)
			fail("resumption: handshake %d failed: client %s, server %s\n",
			     round, gnutls_strerror(cret),
			     gnutls_strerror(sret));
		fips_pop_context(fips_context, GNUTLS_FIPS140_OP_APPROVED);

		if (gnutls_group_get(client) !=
		    gnutls_group_get_id("MLKEM768"))
			fail("resumption: handshake %d negotiated %s\n", round,
			     gnutls_group_get_name(gnutls_group_get(client)));

		if (round == 0) {
			/* receive the session ticket */
			side = "client";
			cret = gnutls_record_recv(client, buf, sizeof(buf));
			side = "";
			if (cret != GNUTLS_E_AGAIN)
				fail("resumption: unexpected record_recv result %d\n",
				     cret);
			assert(gnutls_session_get_data2(client, &sdata) >= 0);
			check_desc("resumption", client,
				   ")-(KEM-MLKEM768)-(");
		} else {
			if (!gnutls_session_is_resumed(client) ||
			    !gnutls_session_is_resumed(server))
				fail("resumption: session was not resumed\n");
			/* the PSK key exchange used MLKEM768 on both
			 * sides (checked for the client above) */
			if (gnutls_group_get(server) !=
			    gnutls_group_get_id("MLKEM768"))
				fail("resumption: server negotiated %s\n",
				     gnutls_group_get_name(
					     gnutls_group_get(server)));
			/* The "(KEM-PSK-<group>)" description cannot be
			 * checked: gnutls_session_get_desc() does not
			 * report the key exchange of a resumed session at
			 * all, as HSK_PSK_SELECTED is cleared when the
			 * handshake completes (the same for ECDHE). */
		}

		gnutls_bye(client, GNUTLS_SHUT_WR);
		gnutls_bye(server, GNUTLS_SHUT_WR);
		gnutls_deinit(server);
		gnutls_deinit(client);
		reset_buffers();
	}

	gnutls_free(sdata.data);
	gnutls_free(skey.data);
	gnutls_certificate_free_credentials(scred);
	gnutls_certificate_free_credentials(ccred);
}

/* Checks the supported_groups extension of the first ClientHello sent
 * by a client with @prio and session @flags (e.g., GNUTLS_DATAGRAM).
 * Only the client's first flight is needed. */
static void try_client_hello(const char *name, unsigned flags,
			     const char *prio, const unsigned *groups)
{
	gnutls_certificate_credentials_t ccred;
	gnutls_session_t client;
	int ret;

	success("Running %s\n", name);

	reset();
	ch_dtls = (flags & GNUTLS_DATAGRAM) != 0;

	assert(gnutls_certificate_allocate_credentials(&ccred) >= 0);
	init_session(&client, GNUTLS_CLIENT | GNUTLS_NONBLOCK | flags, ccred,
		     prio);
	gnutls_transport_set_pull_timeout_function(client,
						   client_pull_timeout_func);

	side = "client";
	ret = gnutls_handshake(client);
	side = "";
	if (ret != GNUTLS_E_AGAIN)
		fail("%s: unexpected handshake result %d\n", name, ret);
	if (client_hello.data == NULL)
		fail("%s: no ClientHello sent\n", name);

	check_ch_groups(name, groups);

	gnutls_deinit(client);
	gnutls_certificate_free_credentials(ccred);
	reset_buffers();
}

static void try_client_hellos(void)
{
	static const unsigned secp256r1[] = { SECP256R1_TLS_ID, 0 };
	static const unsigned hybrid[] = { X25519_MLKEM768_TLS_ID, 0 };

	/* DTLS cannot use the KEM based (hybrid and pure) groups, as
	 * there is no DTLS 1.3. With priorities that enable TLS 1.3
	 * together with DTLS 1.2 (as the system wide crypto policies
	 * do), a DTLS ClientHello must not list them. */
	try_client_hello("DTLS ClientHello with TLS 1.3 also enabled",
			 GNUTLS_DATAGRAM,
			 "NORMAL:-VERS-ALL:+VERS-TLS1.3:+VERS-TLS1.2:"
			 "+VERS-DTLS1.2:-GROUP-ALL:+GROUP-X25519-MLKEM768:"
			 "+GROUP-MLKEM768:+GROUP-SECP256R1",
			 secp256r1);

	/* If only KEM based groups are enabled, they are still sent,
	 * as without the extension the server would assume any (EC)DHE
	 * group and the handshake would fail. */
	try_client_hello("TLS 1.2 ClientHello with only a hybrid group", 0,
			 TLS12 ":+GROUP-X25519-MLKEM768", hybrid);
	try_client_hello("DTLS ClientHello with only a hybrid group",
			 GNUTLS_DATAGRAM,
			 "NORMAL:-VERS-ALL:+VERS-TLS1.3:+VERS-DTLS1.2:"
			 "-GROUP-ALL:+GROUP-X25519-MLKEM768",
			 hybrid);
}

static const struct test_st tests[] = {
	{ .name = "MLKEM768",
	  .cprio = TLS13 ":+GROUP-MLKEM768",
	  .sprio = TLS13 ":+GROUP-MLKEM768",
	  .group = "MLKEM768",
	  .ks_tls_ids = { MLKEM768_TLS_ID },
	  .ks_sizes = { MLKEM768_PUB },
	  .groups = { MLKEM768_TLS_ID },
	  .desc = ")-(KEM-MLKEM768)-(" },
	{ .name = "MLKEM1024",
	  .cprio = TLS13 ":+GROUP-MLKEM1024",
	  .sprio = TLS13 ":+GROUP-MLKEM1024",
	  .group = "MLKEM1024",
	  .ks_tls_ids = { MLKEM1024_TLS_ID },
	  .ks_sizes = { MLKEM1024_PUB },
	  .groups = { MLKEM1024_TLS_ID },
	  .desc = ")-(KEM-MLKEM1024)-(" },
	/* the pure ML-KEM groups follow the configured group order */
	{ .name = "SECP256R1 configured before MLKEM768",
	  .cprio = TLS13 ":+GROUP-SECP256R1:+GROUP-MLKEM768",
	  .sprio = TLS13 ":+GROUP-SECP256R1:+GROUP-MLKEM768",
	  .group = "SECP256R1",
	  .ks_tls_ids = { SECP256R1_TLS_ID, MLKEM768_TLS_ID },
	  .ks_sizes = { 65, MLKEM768_PUB },
	  .groups = { SECP256R1_TLS_ID, MLKEM768_TLS_ID } },
	{ .name = "MLKEM768 configured before SECP256R1",
	  .cprio = TLS13 ":+GROUP-MLKEM768:+GROUP-SECP256R1",
	  .sprio = TLS13 ":+GROUP-MLKEM768:+GROUP-SECP256R1",
	  .group = "MLKEM768",
	  .ks_tls_ids = { MLKEM768_TLS_ID, SECP256R1_TLS_ID },
	  .ks_sizes = { MLKEM768_PUB, 65 },
	  .groups = { MLKEM768_TLS_ID, SECP256R1_TLS_ID } },
	{ .name = "MLKEM1024 configured before X25519-MLKEM768",
	  .cprio = TLS13 ":+GROUP-MLKEM1024:+GROUP-X25519-MLKEM768",
	  .sprio = TLS13 ":+GROUP-MLKEM1024:+GROUP-X25519-MLKEM768",
	  .group = "MLKEM1024",
	  .groups = { MLKEM1024_TLS_ID, X25519_MLKEM768_TLS_ID } },
	/* server precedence: the server's order decides */
	{ .name = "server precedence for MLKEM768",
	  .cprio = TLS13 ":+GROUP-SECP256R1:+GROUP-MLKEM768",
	  .sprio = TLS13
	  ":+GROUP-MLKEM768:+GROUP-SECP256R1:%SERVER_PRECEDENCE",
	  .group = "MLKEM768" },
	{ .name = "server precedence for SECP256R1",
	  .cprio = TLS13 ":+GROUP-MLKEM768:+GROUP-SECP256R1",
	  .sprio = TLS13
	  ":+GROUP-SECP256R1:+GROUP-MLKEM768:%SERVER_PRECEDENCE",
	  .group = "SECP256R1" },
	/* with FFDHE: TLS 1.3 only, the configured order is kept */
	{ .name = "FFDHE2048:MLKEM768:SECP256R1, TLS 1.3",
	  .cprio = TLS13 ":+GROUP-FFDHE2048:+GROUP-MLKEM768:+GROUP-SECP256R1",
	  .sprio = TLS13 ":+GROUP-FFDHE2048:+GROUP-MLKEM768:+GROUP-SECP256R1",
	  .group = "FFDHE2048",
	  .groups = { FFDHE2048_TLS_ID, MLKEM768_TLS_ID, SECP256R1_TLS_ID } },
	/* with TLS 1.2 key exchanges enabled, the EC groups are placed
	 * ahead of the FFDHE groups; MLKEM768 is then not placed ahead of
	 * FFDHE2048, which is configured before it (see add_kem()) */
	{ .name = "FFDHE2048:MLKEM768:SECP256R1, TLS 1.2 and 1.3",
	  .cprio = TLS12_13
	  ":+GROUP-FFDHE2048:+GROUP-MLKEM768:+GROUP-SECP256R1",
	  .sprio = TLS12_13
	  ":+GROUP-FFDHE2048:+GROUP-MLKEM768:+GROUP-SECP256R1",
	  .group = "SECP256R1",
	  .groups = { SECP256R1_TLS_ID, FFDHE2048_TLS_ID, MLKEM768_TLS_ID } },
	/* HelloRetryRequest: the client sends a single key share for its
	 * first group */
	{ .name = "HelloRetryRequest from SECP256R1 to MLKEM1024",
	  .cprio = TLS13 ":+GROUP-SECP256R1:+GROUP-MLKEM1024",
	  .sprio = TLS13 ":+GROUP-MLKEM1024",
	  .client_flags = GNUTLS_KEY_SHARE_TOP,
	  .group = "MLKEM1024",
	  .hrr = true },
	{ .name = "HelloRetryRequest from MLKEM768 to MLKEM1024",
	  .cprio = TLS13 ":+GROUP-MLKEM768:+GROUP-MLKEM1024",
	  .sprio = TLS13 ":+GROUP-MLKEM1024",
	  .client_flags = GNUTLS_KEY_SHARE_TOP,
	  .group = "MLKEM1024",
	  .hrr = true },
	{ .name = "HelloRetryRequest from MLKEM768 to SECP256R1",
	  .cprio = TLS13 ":+GROUP-MLKEM768:+GROUP-SECP256R1",
	  .sprio = TLS13 ":+GROUP-SECP256R1",
	  .client_flags = GNUTLS_KEY_SHARE_TOP,
	  .group = "SECP256R1",
	  .hrr = true },
	/* TLS 1.2 neither uses nor advertises the pure ML-KEM groups */
	{ .name = "TLS 1.2 ignores MLKEM768",
	  .cprio = TLS12 ":+GROUP-MLKEM768:+GROUP-SECP256R1",
	  .sprio = TLS12 ":+GROUP-MLKEM768:+GROUP-SECP256R1",
	  .group = "SECP256R1",
	  .groups = { SECP256R1_TLS_ID } },
	/* nor the hybrid groups */
	{ .name = "TLS 1.2 does not advertise the hybrid groups",
	  .cprio = TLS12
	  ":+GROUP-X25519-MLKEM768:+GROUP-SECP256R1-MLKEM768:+GROUP-SECP256R1",
	  .sprio = TLS12
	  ":+GROUP-X25519-MLKEM768:+GROUP-SECP256R1-MLKEM768:+GROUP-SECP256R1",
	  .group = "SECP256R1",
	  .groups = { SECP256R1_TLS_ID } },
	/* no common group */
	{ .name = "no common group",
	  .cprio = TLS13 ":+GROUP-MLKEM768",
	  .sprio = TLS13 ":+GROUP-SECP256R1",
	  .client_err = GNUTLS_E_AGAIN,
	  .server_err = GNUTLS_E_NO_COMMON_KEY_SHARE },
	/* misbehaving server: selects a group for which the client sent
	 * no key share, reusing a component of the hybrid key share */
	{ .name = "ServerHello selects MLKEM768, only X25519-MLKEM768 sent",
	  .cprio = TLS13 ":+GROUP-X25519-MLKEM768:+GROUP-MLKEM768",
	  .sprio = TLS13 ":+GROUP-X25519-MLKEM768",
	  .client_err = GNUTLS_E_RECEIVED_ILLEGAL_PARAMETER,
	  .server_err = GNUTLS_E_AGAIN,
	  .ks_tls_ids = { X25519_MLKEM768_TLS_ID },
	  .ks_sizes = { MLKEM768_PUB + X25519_SIZE },
	  .rewrite = { .htype = 2,
		       .from = X25519_MLKEM768_TLS_ID,
		       .to = MLKEM768_TLS_ID,
		       .offset = 0,
		       .keep = MLKEM768_CT } },
	{ .name = "ServerHello selects X25519, only X25519-MLKEM768 sent",
	  .cprio = TLS13 ":+GROUP-X25519-MLKEM768:+GROUP-X25519",
	  .sprio = TLS13 ":+GROUP-X25519-MLKEM768",
	  .client_err = GNUTLS_E_RECEIVED_ILLEGAL_PARAMETER,
	  .server_err = GNUTLS_E_AGAIN,
	  .ks_tls_ids = { X25519_MLKEM768_TLS_ID },
	  .ks_sizes = { MLKEM768_PUB + X25519_SIZE },
	  .rewrite = { .htype = 2,
		       .from = X25519_MLKEM768_TLS_ID,
		       .to = X25519_TLS_ID,
		       .offset = MLKEM768_CT,
		       .keep = X25519_SIZE } },
	/* misbehaving server: HelloRetryRequest for a group for which the
	 * client already sent a key share (RFC 8446 4.1.4) */
	{ .name = "HelloRetryRequest for a group already sent",
	  .cprio = TLS13 ":+GROUP-SECP256R1:+GROUP-MLKEM1024",
	  .sprio = TLS13 ":+GROUP-MLKEM1024",
	  .client_flags = GNUTLS_KEY_SHARE_TOP,
	  .client_err = GNUTLS_E_RECEIVED_ILLEGAL_PARAMETER,
	  .server_err = GNUTLS_E_AGAIN,
	  .ks_tls_ids = { SECP256R1_TLS_ID },
	  .ks_sizes = { 65 },
	  .rewrite = { .htype = 2,
		       .hrr = true,
		       .from = MLKEM1024_TLS_ID,
		       .to = SECP256R1_TLS_ID } },
	/* misbehaving server: ML-KEM ciphertext of the wrong length */
	{ .name = "short MLKEM768 ciphertext",
	  .cprio = TLS13 ":+GROUP-MLKEM768",
	  .sprio = TLS13 ":+GROUP-MLKEM768",
	  .client_err = GNUTLS_E_RECEIVED_ILLEGAL_PARAMETER,
	  .server_err = GNUTLS_E_AGAIN,
	  .rewrite = { .htype = 2,
		       .from = MLKEM768_TLS_ID,
		       .to = MLKEM768_TLS_ID,
		       .keep = MLKEM768_CT - 1 } },
	{ .name = "long MLKEM768 ciphertext",
	  .cprio = TLS13 ":+GROUP-MLKEM768",
	  .sprio = TLS13 ":+GROUP-MLKEM768",
	  .client_err = GNUTLS_E_RECEIVED_ILLEGAL_PARAMETER,
	  .server_err = GNUTLS_E_AGAIN,
	  .rewrite = { .htype = 2,
		       .from = MLKEM768_TLS_ID,
		       .to = MLKEM768_TLS_ID,
		       .keep = MLKEM768_CT,
		       .extra = 1 } },
	/* misbehaving client: ML-KEM encapsulation key of the wrong
	 * length, or failing the FIPS 203 modulus check */
	{ .name = "short MLKEM768 encapsulation key",
	  .cprio = TLS13 ":+GROUP-MLKEM768",
	  .sprio = TLS13 ":+GROUP-MLKEM768",
	  .client_err = GNUTLS_E_AGAIN,
	  .server_err = GNUTLS_E_RECEIVED_ILLEGAL_PARAMETER,
	  .rewrite = { .htype = 1,
		       .from = MLKEM768_TLS_ID,
		       .to = MLKEM768_TLS_ID,
		       .keep = MLKEM768_PUB - 1 } },
	{ .name = "long MLKEM768 encapsulation key",
	  .cprio = TLS13 ":+GROUP-MLKEM768",
	  .sprio = TLS13 ":+GROUP-MLKEM768",
	  .client_err = GNUTLS_E_AGAIN,
	  .server_err = GNUTLS_E_RECEIVED_ILLEGAL_PARAMETER,
	  .rewrite = { .htype = 1,
		       .from = MLKEM768_TLS_ID,
		       .to = MLKEM768_TLS_ID,
		       .keep = MLKEM768_PUB,
		       .extra = 1 } },
	{ .name = "MLKEM768 encapsulation key failing the modulus check",
	  .cprio = TLS13 ":+GROUP-MLKEM768",
	  .sprio = TLS13 ":+GROUP-MLKEM768",
	  .client_err = GNUTLS_E_AGAIN,
	  .server_err = GNUTLS_E_ILLEGAL_PARAMETER,
	  .rewrite = { .htype = 1,
		       .from = MLKEM768_TLS_ID,
		       .to = MLKEM768_TLS_ID,
		       .keep = MLKEM768_PUB,
		       .corrupt_first = true } },
};

void doit(void)
{
	size_t i;

	if (gnutls_group_get_id("MLKEM768") == GNUTLS_GROUP_INVALID ||
	    gnutls_group_get_id("MLKEM1024") == GNUTLS_GROUP_INVALID) {
		if (debug)
			fprintf(stderr, "ML-KEM is not supported, skipping\n");
		exit(77);
	}

	global_init();

	gnutls_global_set_log_function(tls_log_func);
	if (debug)
		gnutls_global_set_log_level(4711);

	assert(gnutls_fips140_context_init(&fips_context) >= 0);

	for (i = 0; i < sizeof(tests) / sizeof(tests[0]); i++)
		try(&tests[i]);

	try_resumption();
	try_client_hellos();

	gnutls_fips140_context_deinit(fips_context);
	gnutls_free(client_hello.data);

	gnutls_global_deinit();
}
