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
#include <gnutls/gnutls.h>
#include <gnutls/self-test.h>

#include "utils.h"

/* This program checks that ML-KEM encapsulation and decapsulation are
 * refused while the library is in the error state. There is no public
 * ML-KEM API; gnutls_pk_self_test() runs the ML-KEM decapsulation and
 * encapsulation known-answer tests through the same internal functions
 * used by the TLS 1.3 key exchange. In the error state it must fail
 * with GNUTLS_E_LIB_IN_ERROR_STATE; once the library is operational
 * again it must succeed.
 */

void _gnutls_lib_simulate_error(void);
void _gnutls_lib_force_operational(void);

static void check(gnutls_pk_algorithm_t pk)
{
	const char *name = gnutls_pk_get_name(pk);
	int ret;

	success("Running %s\n", name);

	ret = gnutls_pk_self_test(0, pk);
	if (ret < 0)
		fail("%s: self test failed when operational: %s\n", name,
		     gnutls_strerror(ret));

	_gnutls_lib_simulate_error();
	ret = gnutls_pk_self_test(0, pk);
	_gnutls_lib_force_operational();
	if (ret != GNUTLS_E_LIB_IN_ERROR_STATE)
		fail("%s: unexpected result in error state: %d (%s)\n", name,
		     ret, gnutls_strerror(ret));

	ret = gnutls_pk_self_test(0, pk);
	if (ret < 0)
		fail("%s: self test failed when operational again: %s\n",
		     name, gnutls_strerror(ret));
}

void doit(void)
{
	if (gnutls_group_get_id("MLKEM768") == GNUTLS_GROUP_INVALID ||
	    gnutls_group_get_id("MLKEM1024") == GNUTLS_GROUP_INVALID) {
		if (debug)
			fprintf(stderr, "ML-KEM is not supported, skipping\n");
		exit(77);
	}

	global_init();

	check(GNUTLS_PK_MLKEM768);
	check(GNUTLS_PK_MLKEM1024);

	gnutls_global_deinit();
}
