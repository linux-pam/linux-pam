/*
 * Check pam_umask return values and umask option validation.
 *
 * Copyright (c) 2026 Sagar Narayan <113566055+sagaragas@users.noreply.github.com>
 */

#include "test_assert.h"
#include "pam_inline.h"

#include <limits.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>
#include <security/pam_appl.h>

#define MODULE_NAME "pam_umask"

static const char service_file[] = "tst-" MODULE_NAME "-retval.service";
static struct pam_conv conv;

int
main(void)
{
	char above_long_max[64];
	char ulong_max[64];
	const struct {
		const char *opt;
		mode_t expect;
	} cases[] = {
		{ "umask=0000", 0000 },
		{ "umask=022", 0022 },
		{ "umask=+022", 0022 },
		{ "[umask=022 ]", 0022 },
		{ "umask=01022", 0022 },
		{ "umask=0177777", 0777 },
		{ above_long_max, 0022 },
		{ ulong_max, 0777 },
		{ "umask=", 0027 },
		{ "[umask= ]", 0027 },
		{ "umask=088", 0027 },
		{ "umask=-0", 0027 },
		{ "[umask= -0]", 0027 },
		{ "umask=-1", 0027 },
		{ "umask=777777777777777777777777", 0027 },
	};
	char cwd[PATH_MAX];

	ASSERT_LT(0, snprintf(above_long_max, sizeof(above_long_max),
			      "umask=%lo", (unsigned long) LONG_MAX + 1UL + 022));
	ASSERT_LT(0, snprintf(ulong_max, sizeof(ulong_max), "umask=%lo", ULONG_MAX));
	ASSERT_NE(NULL, getcwd(cwd, sizeof(cwd)));

	for (size_t i = 0; i < PAM_ARRAY_SIZE(cases); i++) {
		pam_handle_t *pamh = NULL;
		FILE *fp;

		ASSERT_NE(NULL, fp = fopen(service_file, "w"));
		ASSERT_LT(0, fprintf(fp, "#%%PAM-1.0\n"
				     "session required %s/" LTDIR "%s.so nousergroups %s\n",
				     cwd, MODULE_NAME, cases[i].opt));
		ASSERT_EQ(0, fclose(fp));

		umask(0027);
		ASSERT_EQ(PAM_SUCCESS,
			  pam_start_confdir(service_file, "root", &conv, ".", &pamh));
		ASSERT_EQ(PAM_SUCCESS, pam_open_session(pamh, 0));
		ASSERT_EQ(cases[i].expect, umask(0027));
		ASSERT_EQ(PAM_SUCCESS, pam_close_session(pamh, 0));
		ASSERT_EQ(PAM_SUCCESS, pam_end(pamh, 0));
	}

	ASSERT_EQ(0, unlink(service_file));
	return 0;
}
