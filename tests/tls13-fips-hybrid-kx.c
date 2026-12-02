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

#include "utils.h"
#include "cert-common.h"
#include "eagain-common.h"

/* This program checks the FIPS 140-3 service indicator for TLS 1.3
 * handshakes using the ML-KEM hybrid key exchange groups.  All of the
 * hybrids, including X25519-MLKEM768 (where the non-approved X25519
 * shared secret is only an auxiliary input combined after the
 * approved ML-KEM shared secret), are expected to be approved, while
 * plain X25519 must remain non-approved.
 */

const char *side;

static void tls_log_func(int level, const char *str)
{
	fprintf(stderr, "%s|<%d>| %s", side, level, str);
}

#define PRIO "NORMAL:-VERS-ALL:+VERS-TLS1.3:-GROUP-ALL"

/* @cgroups and @sgroups are priority string fragments listing the
 * groups the client and server enable, e.g.,
 * ":+GROUP-X25519-MLKEM768:+GROUP-SECP256R1"; @group is the group
 * expected to be negotiated.  Both sides run in the same thread, so
 * @expected is the combined client and server service indicator. */
static void try_groups(const char *cgroups, const char *sgroups,
		       const char *group, gnutls_fips140_context_t fips_context,
		       gnutls_fips140_operation_state_t expected)
{
	char cprio[256], sprio[256];
	gnutls_certificate_credentials_t scred, ccred;
	gnutls_session_t server, client;
	gnutls_fips140_operation_state_t state;
	int sret, cret;

	success("Running client %s, server %s\n", cgroups, sgroups);

	snprintf(cprio, sizeof(cprio), "%s%s", PRIO, cgroups);
	snprintf(sprio, sizeof(sprio), "%s%s", PRIO, sgroups);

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
	assert(gnutls_priority_set_direct(server, sprio, 0) >= 0);

	gnutls_transport_set_push_function(client, client_push);
	gnutls_transport_set_pull_function(client, client_pull);
	gnutls_transport_set_ptr(client, client);
	assert(gnutls_priority_set_direct(client, cprio, 0) >= 0);

	assert(gnutls_fips140_push_context(fips_context) >= 0);
	HANDSHAKE(client, server);
	assert(gnutls_fips140_pop_context() >= 0);

	state = gnutls_fips140_get_operation_state(fips_context);
	if (state != expected)
		fail("%s: operation state is %s, expected %s\n", cgroups,
		     fips_operation_state_to_string(state),
		     fips_operation_state_to_string(expected));

	if (gnutls_group_get(client) != gnutls_group_get_id(group))
		fail("%s: negotiated group is %s\n", cgroups,
		     gnutls_group_get_name(gnutls_group_get(client)));

	gnutls_bye(client, GNUTLS_SHUT_WR);
	gnutls_bye(server, GNUTLS_SHUT_WR);

	gnutls_deinit(server);
	gnutls_deinit(client);
	gnutls_certificate_free_credentials(scred);
	gnutls_certificate_free_credentials(ccred);

	reset_buffers();
}

static void try(const char *group, gnutls_fips140_context_t fips_context,
		gnutls_fips140_operation_state_t expected)
{
	char groups[128];

	snprintf(groups, sizeof(groups), ":+GROUP-%s", group);
	try_groups(groups, groups, group, fips_context, expected);
}

static bool group_supported(const char *name)
{
	gnutls_group_t id = gnutls_group_get_id(name);
	const gnutls_group_t *p;

	if (id == GNUTLS_GROUP_INVALID)
		return false;

	for (p = gnutls_group_list(); *p != 0; p++) {
		if (*p == id)
			return true;
	}
	return false;
}

void doit(void)
{
	gnutls_fips140_context_t fips_context;

	if (!gnutls_fips140_mode_enabled()) {
		if (debug)
			success("FIPS mode not enabled, skipping\n");
		exit(77);
	}

	if (!group_supported("X25519-MLKEM768") ||
	    !group_supported("SECP256R1-MLKEM768") ||
	    !group_supported("SECP384R1-MLKEM1024")) {
		if (debug)
			success("ML-KEM hybrid groups not supported, skipping\n");
		exit(77);
	}

	global_init();

	gnutls_global_set_log_function(tls_log_func);
	if (debug)
		gnutls_global_set_log_level(2);

	assert(gnutls_fips140_context_init(&fips_context) >= 0);

	/* Baselines */
	try("SECP256R1", fips_context, GNUTLS_FIPS140_OP_APPROVED);
	try("X25519", fips_context, GNUTLS_FIPS140_OP_NOT_APPROVED);

	/* ML-KEM hybrids */
	try("SECP256R1-MLKEM768", fips_context, GNUTLS_FIPS140_OP_APPROVED);
	try("SECP384R1-MLKEM1024", fips_context, GNUTLS_FIPS140_OP_APPROVED);
	try("X25519-MLKEM768", fips_context, GNUTLS_FIPS140_OP_APPROVED);

	/* Realistic preference list: the hybrid is preferred and
	 * negotiated, with classical fallbacks.  The client also sends a
	 * SECP256R1 key share (approved); no standalone X25519 share is
	 * generated as it overlaps with the hybrid. */
	try_groups(":+GROUP-X25519-MLKEM768:+GROUP-SECP256R1:+GROUP-X25519",
		   ":+GROUP-X25519-MLKEM768:+GROUP-SECP256R1:+GROUP-X25519",
		   "X25519-MLKEM768", fips_context, GNUTLS_FIPS140_OP_APPROVED);

	/* Hybrid groups are always placed first in the effective group
	 * list (see add_hybrid() in lib/priority.c), so even when plain
	 * X25519 is listed first, the client sends only the hybrid key
	 * share and never generates a standalone X25519 key. */
	try_groups(":+GROUP-X25519:+GROUP-X25519-MLKEM768",
		   ":+GROUP-X25519:+GROUP-X25519-MLKEM768", "X25519-MLKEM768",
		   fips_context, GNUTLS_FIPS140_OP_APPROVED);

	/* Plain X25519 must still be non-approved after a hybrid
	 * handshake has used the temporary context. */
	try("X25519", fips_context, GNUTLS_FIPS140_OP_NOT_APPROVED);

	gnutls_fips140_context_deinit(fips_context);

	gnutls_global_deinit();
}
