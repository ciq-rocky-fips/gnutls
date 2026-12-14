/*
 * Copyright (C) 2025, Stephan Mueller <smueller@chronox.de>
 *
 * License: see LICENSE file in root directory
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED
 * WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ALL OF
 * WHICH ARE HEREBY DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT
 * OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR
 * BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
 * LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE
 * USE OF THIS SOFTWARE, EVEN IF NOT ADVISED OF THE POSSIBILITY OF SUCH
 * DAMAGE.
 */

#ifndef FIPS_MODE_H
#define FIPS_MODE_H

#include "ext_headers.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Is FIPS 140 Mode enabled?
 *
 * return 0 == false, 1 == true
 */
int fips140_mode_enabled(void);

/*
 * Pairwise consistency test (PCT) in FIPS 140 mode.
 *
 * FIPS 140-3 IG 10.3.A requires that a PCT failure causes the module to
 * enter an error state. The PCT is therefore executed exactly once on the
 * newly generated key pair: a failure must not be retried (a later success
 * on the same key pair would otherwise mask the earlier failure), and the
 * failure must not depend on assert(), which is compiled out with NDEBUG.
 *
 * The PCT functions return 0 on success and a nonzero value on failure
 * (for example lc_memcmp_secure() returns a positive value on mismatch).
 * Any nonzero value is reported to the caller as a negative error so that
 * the CKINT() checks of the key generation and the calling application
 * (which enters its error state) detect the failure.
 */
#define FIPS140_PCT_LOOP(func)                                                 \
	if (fips140_mode_enabled()) {                                          \
		int __ret = func;                                              \
                                                                               \
		if (__ret)                                                     \
			return (__ret < 0) ? __ret : -EFAULT;                  \
	}

#ifdef __cplusplus
}
#endif

#endif /* FIPS_MODE_H */
