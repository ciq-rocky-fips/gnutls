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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "utils.h"
#include "cert-common.h"
#include "eagain-common.h"

/* This program checks that the TLS PRFs refuse to derive keying
 * material while the library is in the error state.
 *
 * A TLS 1.2 and a TLS 1.3 session are established first. The library
 * is then put into the error state, and gnutls_prf_raw(),
 * gnutls_prf() and gnutls_prf_rfc5705() on the established sessions
 * must fail with GNUTLS_E_LIB_IN_ERROR_STATE without writing their
 * output buffer. Once the library is operational again, the same
 * calls must succeed and produce the same output as before.
 *
 * For TLS 1.2 these calls use the TLS 1.2 PRF (_gnutls_prf_raw()).
 * For TLS 1.3 they use the exporter derivation of the TLS 1.3 key
 * schedule; it is included for completeness (its Derive-Secret step
 * hashes through the hash API, which also refuses to operate in the
 * error state).
 */

void _gnutls_lib_simulate_error(void);
void _gnutls_lib_force_operational(void);

const char *side;

static void tls_log_func(int level, const char *str)
{
	fprintf(stderr, "%s|<%d>| %s", side, level, str);
}

#define LABEL "EXPORTER-test"
#define CONTEXT "context"
#define OUT_SIZE 32

enum prf_api { PRF_RAW, PRF, PRF_RFC5705 };

static const char *prf_api_name(enum prf_api api)
{
	switch (api) {
	case PRF_RAW:
		return "gnutls_prf_raw";
	case PRF:
		return "gnutls_prf";
	default:
		return "gnutls_prf_rfc5705";
	}
}

static int call_prf(gnutls_session_t session, enum prf_api api, char *out)
{
	switch (api) {
	case PRF_RAW:
		return gnutls_prf_raw(session, sizeof(LABEL) - 1, LABEL,
				      sizeof(CONTEXT) - 1, CONTEXT, OUT_SIZE,
				      out);
	case PRF:
		return gnutls_prf(session, sizeof(LABEL) - 1, LABEL, 0, 0,
				  NULL, OUT_SIZE, out);
	default:
		return gnutls_prf_rfc5705(session, sizeof(LABEL) - 1, LABEL,
					  sizeof(CONTEXT) - 1, CONTEXT,
					  OUT_SIZE, out);
	}
}

static void check_prf(const char *version, gnutls_session_t session,
		      enum prf_api api)
{
	char before[OUT_SIZE], out[OUT_SIZE], sentinel[OUT_SIZE];
	const char *name = prf_api_name(api);
	int ret;

	memset(sentinel, 0xA5, sizeof(sentinel));

	ret = call_prf(session, api, before);
	if (ret < 0)
		fail("%s: %s failed when operational: %s\n", version, name,
		     gnutls_strerror(ret));

	_gnutls_lib_simulate_error();

	memset(out, 0xA5, sizeof(out));
	ret = call_prf(session, api, out);
	if (ret != GNUTLS_E_LIB_IN_ERROR_STATE)
		fail("%s: %s: unexpected result in error state: %d (%s)\n",
		     version, name, ret, gnutls_strerror(ret));
	if (memcmp(out, sentinel, sizeof(out)) != 0)
		fail("%s: %s: output written in error state\n", version, name);

	_gnutls_lib_force_operational();

	ret = call_prf(session, api, out);
	if (ret < 0)
		fail("%s: %s failed when operational again: %s\n", version,
		     name, gnutls_strerror(ret));
	if (memcmp(out, before, sizeof(out)) != 0)
		fail("%s: %s: output differs after leaving the error state\n",
		     version, name);
}

static void try(const char *version, const char *prio,
		const enum prf_api *apis, size_t apis_size)
{
	gnutls_certificate_credentials_t scred, ccred;
	gnutls_session_t server, client;
	int sret, cret;
	size_t i;

	success("Running %s\n", version);

	assert(gnutls_certificate_allocate_credentials(&scred) >= 0);
	assert(gnutls_certificate_set_x509_key_mem(
		       scred, &server_ca3_localhost_cert, &server_ca3_key,
		       GNUTLS_X509_FMT_PEM) >= 0);

	assert(gnutls_certificate_allocate_credentials(&ccred) >= 0);
	assert(gnutls_certificate_set_x509_trust_mem(ccred, &ca3_cert,
						     GNUTLS_X509_FMT_PEM) >= 0);

	assert(gnutls_init(&server, GNUTLS_SERVER) >= 0);
	assert(gnutls_init(&client, GNUTLS_CLIENT) >= 0);

	gnutls_credentials_set(server, GNUTLS_CRD_CERTIFICATE, scred);
	gnutls_credentials_set(client, GNUTLS_CRD_CERTIFICATE, ccred);

	gnutls_transport_set_push_function(server, server_push);
	gnutls_transport_set_pull_function(server, server_pull);
	gnutls_transport_set_ptr(server, server);
	assert(gnutls_priority_set_direct(server, prio, 0) >= 0);

	gnutls_transport_set_push_function(client, client_push);
	gnutls_transport_set_pull_function(client, client_pull);
	gnutls_transport_set_ptr(client, client);
	assert(gnutls_priority_set_direct(client, prio, 0) >= 0);

	HANDSHAKE(client, server);

	for (i = 0; i < apis_size; i++) {
		check_prf(version, client, apis[i]);
		check_prf(version, server, apis[i]);
	}

	gnutls_bye(client, GNUTLS_SHUT_WR);
	gnutls_bye(server, GNUTLS_SHUT_WR);

	gnutls_deinit(server);
	gnutls_deinit(client);
	gnutls_certificate_free_credentials(scred);
	gnutls_certificate_free_credentials(ccred);

	reset_buffers();
}

void doit(void)
{
	/* TLS 1.2: all PRF APIs use the TLS 1.2 PRF */
	static const enum prf_api tls12_apis[] = { PRF_RAW, PRF,
						   PRF_RFC5705 };
	/* TLS 1.3: gnutls_prf_raw() is not supported */
	static const enum prf_api tls13_apis[] = { PRF, PRF_RFC5705 };

	global_init();

	gnutls_global_set_log_function(tls_log_func);
	if (debug)
		gnutls_global_set_log_level(4711);

	try("TLS 1.2",
	    "NORMAL:-VERS-ALL:+VERS-TLS1.2:-KX-ALL:+ECDHE-RSA:-GROUP-ALL:+GROUP-SECP256R1",
	    tls12_apis, sizeof(tls12_apis) / sizeof(tls12_apis[0]));
	try("TLS 1.3",
	    "NORMAL:-VERS-ALL:+VERS-TLS1.3:-GROUP-ALL:+GROUP-SECP256R1",
	    tls13_apis, sizeof(tls13_apis) / sizeof(tls13_apis[0]));

	gnutls_global_deinit();
}
