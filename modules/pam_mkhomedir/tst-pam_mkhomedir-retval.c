/*
 * Check pam_mkhomedir return values.
 *
 * Copyright (c) 2020 Dmitry V. Levin <ldv@altlinux.org>
 */

#include "test_assert.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pwd.h>
#include <sys/stat.h>
#include <security/pam_appl.h>

#define MODULE_NAME "pam_mkhomedir"
#define TEST_NAME "tst-" MODULE_NAME "-retval"

static const char service_file[] = TEST_NAME ".service";
static const char user_empty[] = "";
static const char user_missing[] = ":";
static struct pam_conv conv;

/* Messages sent by the module, such as "Creating directory". */
static int messages;

static int
count_conv_func(int num_msg, const struct pam_message **msg UNUSED,
		struct pam_response **resp, void *appdata_ptr UNUSED)
{
	messages += num_msg;
	*resp = NULL;
	return PAM_SUCCESS;
}

static struct pam_conv count_conv = { .conv = count_conv_func };

/* The name of a user whose home directory does not exist, or NULL. */
static char *
user_without_home(void)
{
	struct passwd *pw;
	struct stat st;
	char *name = NULL;

	setpwent();
	while ((pw = getpwent()) != NULL) {
		if (pw->pw_name != NULL && pw->pw_name[0] != '\0' &&
		    pw->pw_dir != NULL && pw->pw_dir[0] == '/' &&
		    stat(pw->pw_dir, &st) != 0 && errno == ENOENT) {
			name = strdup(pw->pw_name);
			break;
		}
	}
	endpwent();
	return name;
}

int
main(void)
{
	pam_handle_t *pamh = NULL;
	FILE *fp;
	struct passwd *pw;
	struct stat st;
	char cwd[PATH_MAX];
	char *user_with_home = NULL;
	char *name;

	ASSERT_NE(NULL, getcwd(cwd, sizeof(cwd)));

	/* PAM_USER_UNKNOWN */
	ASSERT_NE(NULL, fp = fopen(service_file, "w"));
	ASSERT_LT(0, fprintf(fp, "#%%PAM-1.0\n"
			     "auth required %s/" LTDIR "%s.so\n"
			     "account required %s/" LTDIR "%s.so\n"
			     "password required %s/" LTDIR "%s.so\n"
			     "session required %s/" LTDIR "%s.so\n",
			     cwd, MODULE_NAME,
			     cwd, MODULE_NAME,
			     cwd, MODULE_NAME,
			     cwd, MODULE_NAME));
	ASSERT_EQ(0, fclose(fp));

	ASSERT_EQ(PAM_SUCCESS,
		  pam_start_confdir(service_file, user_empty,
				    &conv, ".", &pamh));
	ASSERT_NE(NULL, pamh);
	ASSERT_EQ(PAM_MODULE_UNKNOWN, pam_authenticate(pamh, 0));
	ASSERT_EQ(PAM_MODULE_UNKNOWN, pam_setcred(pamh, 0));
	ASSERT_EQ(PAM_MODULE_UNKNOWN, pam_acct_mgmt(pamh, 0));
	ASSERT_EQ(PAM_MODULE_UNKNOWN, pam_chauthtok(pamh, 0));
	ASSERT_EQ(PAM_USER_UNKNOWN, pam_open_session(pamh, 0));
	ASSERT_EQ(PAM_PERM_DENIED, pam_close_session(pamh, 0));
	ASSERT_EQ(PAM_SUCCESS, pam_end(pamh, 0));
	pamh = NULL;

	ASSERT_EQ(PAM_SUCCESS,
		  pam_start_confdir(service_file, user_missing,
				    &conv, ".", &pamh));
	ASSERT_NE(NULL, pamh);
	ASSERT_EQ(PAM_MODULE_UNKNOWN, pam_authenticate(pamh, 0));
	ASSERT_EQ(PAM_MODULE_UNKNOWN, pam_setcred(pamh, 0));
	ASSERT_EQ(PAM_MODULE_UNKNOWN, pam_acct_mgmt(pamh, 0));
	ASSERT_EQ(PAM_MODULE_UNKNOWN, pam_chauthtok(pamh, 0));
	ASSERT_EQ(PAM_USER_UNKNOWN, pam_open_session(pamh, 0));
	ASSERT_EQ(PAM_PERM_DENIED, pam_close_session(pamh, 0));
	ASSERT_EQ(PAM_SUCCESS, pam_end(pamh, 0));
	pamh = NULL;

	/* PAM_SUCCESS */
	ASSERT_NE(NULL, fp = fopen(service_file, "w"));
	ASSERT_LT(0, fprintf(fp, "#%%PAM-1.0\n"
			     "auth required %s/" LTDIR "%s.so debug\n"
			     "account required %s/" LTDIR "%s.so debug\n"
			     "password required %s/" LTDIR "%s.so debug\n"
			     "session required %s/" LTDIR "%s.so debug\n",
			     cwd, MODULE_NAME,
			     cwd, MODULE_NAME,
			     cwd, MODULE_NAME,
			     cwd, MODULE_NAME));
	ASSERT_EQ(0, fclose(fp));

	if ((pw = getpwuid(geteuid())) != NULL &&
	    pw->pw_dir != NULL &&
	    stat(pw->pw_dir, &st) == 0 &&
	    (st.st_mode & S_IFMT) == S_IFDIR) {
		ASSERT_NE(NULL, user_with_home = strdup(pw->pw_name));
		ASSERT_EQ(PAM_SUCCESS,
			  pam_start_confdir(service_file, pw->pw_name,
					    &conv, ".", &pamh));
		ASSERT_NE(NULL, pamh);
		ASSERT_EQ(PAM_MODULE_UNKNOWN, pam_authenticate(pamh, 0));
		ASSERT_EQ(PAM_MODULE_UNKNOWN, pam_setcred(pamh, 0));
		ASSERT_EQ(PAM_MODULE_UNKNOWN, pam_acct_mgmt(pamh, 0));
		ASSERT_EQ(PAM_MODULE_UNKNOWN, pam_chauthtok(pamh, 0));
		ASSERT_EQ(PAM_SUCCESS, pam_open_session(pamh, 0));
		ASSERT_EQ(PAM_SUCCESS, pam_close_session(pamh, 0));
		ASSERT_EQ(PAM_SUCCESS, pam_end(pamh, 0));
		pamh = NULL;
	}

	/* PAM_SESSION_ERR: "umask=" without a value */
	ASSERT_NE(NULL, fp = fopen(service_file, "w"));
	ASSERT_LT(0, fprintf(fp, "#%%PAM-1.0\n"
			     "session required %s/" LTDIR "%s.so umask=\n",
			     cwd, MODULE_NAME));
	ASSERT_EQ(0, fclose(fp));

	/* a home directory that exists is accepted as before */
	if (user_with_home != NULL) {
		ASSERT_EQ(PAM_SUCCESS,
			  pam_start_confdir(service_file, user_with_home,
					    &conv, ".", &pamh));
		ASSERT_NE(NULL, pamh);
		ASSERT_EQ(PAM_SUCCESS, pam_open_session(pamh, 0));
		ASSERT_EQ(PAM_SUCCESS, pam_end(pamh, 0));
		pamh = NULL;
		free(user_with_home);
	}

	/*
	 * A home directory that does not exist: the module fails before it
	 * announces the directory or runs mkhomedir_helper.  This is not
	 * checked as root, where a regression could let an installed helper
	 * create the directory.
	 */
	if (geteuid() == 0) {
		fprintf(stderr, "running as root, "
			"the umask= home creation check is skipped\n");
	} else if ((name = user_without_home()) != NULL) {
		ASSERT_EQ(PAM_SUCCESS,
			  pam_start_confdir(service_file, name,
					    &count_conv, ".", &pamh));
		ASSERT_NE(NULL, pamh);
		ASSERT_EQ(PAM_SESSION_ERR, pam_open_session(pamh, 0));
		ASSERT_EQ(0, messages);
		ASSERT_EQ(PAM_SUCCESS, pam_end(pamh, 0));
		pamh = NULL;
		free(name);
	} else {
		fprintf(stderr, "no user without a home directory, "
			"the umask= home creation check is skipped\n");
	}

	ASSERT_EQ(0, unlink(service_file));

	return 0;
}
