/*
 * Copyright (c) 2010 Tomas Mraz <tmraz@redhat.com>
 * Copyright (c) 2010 Red Hat, Inc.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, and the entire permission notice in its entirety,
 *    including the disclaimer of warranties.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. The name of the author may not be used to endorse or promote
 *    products derived from this software without specific prior
 *    written permission.
 *
 * ALTERNATIVELY, this product may be distributed under the terms of
 * the GNU Public License, in which case the provisions of the GPL are
 * required INSTEAD OF the above restrictions.  (This clause is
 * necessary due to a potential bad interaction between the GPL and
 * the restrictions contained in a BSD-style copyright.)
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED
 * WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT,
 * INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
 * STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED
 * OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include "config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <errno.h>
#include <pwd.h>
#include <time.h>
#include <sys/types.h>
#include <unistd.h>
#ifdef HAVE_LIBAUDIT
#include <libaudit.h>

#define AUDIT_NO_ID     ((unsigned int) -1)
#endif

#include "pam_inline.h"
#include "pam_i18n.h"
#include "faillock.h"
#include "faillock_config.h"

static int
args_parse(int argc, char **argv, struct options *opts)
{
	int i;
	int rv;
	const char *dir = NULL;
	const char *conf = NULL;

	memset(opts, 0, sizeof(*opts));

	opts->progname = argv[0];

	for (i = 1; i < argc; ++i) {
		if (strcmp(argv[i], "--conf") == 0) {
			++i;
			if (i >= argc || strlen(argv[i]) == 0) {
				fprintf(stderr, "%s: No configuration file supplied.\n",
						argv[0]);
				return -1;
			}
			conf = argv[i];
		}
		else if (strcmp(argv[i], "--dir") == 0) {
			++i;
			if (i >= argc || strlen(argv[i]) == 0) {
				fprintf(stderr, "%s: No records directory supplied.\n",
						argv[0]);
				return -1;
			}
			dir = argv[i];
		}
		else if (strcmp(argv[i], "--user") == 0) {
			++i;
			if (i >= argc || strlen(argv[i]) == 0) {
				fprintf(stderr, "%s: No user name supplied.\n", argv[0]);
				return -1;
			}
			opts->user = argv[i];
		}
		else if (strcmp(argv[i], "--reset") == 0) {
			opts->reset = 1;
		}
		else if (!strcmp(argv[i], "--legacy-output")) {
			opts->legacy_output = 1;
		}
		else {
			fprintf(stderr, "%s: Unknown option: %s\n", argv[0], argv[i]);
			return -1;
		}
	}

	if ((rv = read_config_file(NULL, opts, conf)) != PAM_SUCCESS) {
		fprintf(stderr, "Configuration file missing or broken");
		return rv;
	}

	if (dir != NULL) {
		free(opts->dir);
		opts->dir = strdup(dir);
		if (opts->dir == NULL) {
			fprintf(stderr, "Error allocating memory: %m");
			return -1;
		}
	}

	return 0;
}

static void
usage(const char *progname)
{
	fprintf(stderr,
		_("Usage: %s [--conf /path/to/config-file] [--dir /path/to/tally-directory]\n"
		  "       [--user username|UID] [--reset] [--legacy-output]\n"), progname);

}

static int
get_local_time(time_t when, char *timebuf, size_t timebuf_size)
{
	struct tm *tm;

	tm = localtime(&when);
	if (tm == NULL) {
		return -1;
	}
	strftime(timebuf, timebuf_size, "%Y-%m-%d %H:%M:%S", tm);
	return 0;
}

static void
print_in_new_format(struct options *opts, const struct tally_data *tallies, const char *user)
{
	uint32_t i;

	printf("%s:\n", user);
	printf("%-19s %-5s %-48s %-5s\n", "When", "Type", "Source", "Valid");

	for (i = 0; i < tallies->count; i++) {
		uint16_t status;
		char timebuf[80];

		if (get_local_time(tallies->records[i].time, timebuf, sizeof(timebuf)) != 0) {
			fprintf(stderr, "%s: Invalid timestamp in the tally record\n",
				opts->progname);
			continue;
		}

		status = tallies->records[i].status;

		printf("%-19s %-5s %-52.52s %s\n", timebuf,
			status & TALLY_STATUS_RHOST ? "RHOST" : (status & TALLY_STATUS_TTY ? "TTY" : "SVC"),
			tallies->records[i].source, status & TALLY_STATUS_VALID ? "V":"I");
	}
}

static void
print_in_legacy_format(struct options *opts, const struct tally_data *tallies, const char *user)
{
	uint32_t tally_count;
	static uint32_t pr_once;

	if (pr_once == 0) {
		printf(_("Login           Failures    Latest failure         From\n"));
		pr_once = 1;
	}

	printf("%-15.15s ", user);

	tally_count = tallies->count;

	if (tally_count > 0) {
		uint32_t i;
		char timebuf[80];

		i = tally_count - 1;

		if (get_local_time(tallies->records[i].time, timebuf, sizeof(timebuf)) != 0) {
			fprintf(stderr, "%s: Invalid timestamp in the tally record\n",
				opts->progname);
			return;
		}

		printf("%5u %25s    %s\n",
			tally_count, timebuf, tallies->records[i].source);
	}
	else {
		printf("%5u\n", tally_count);
	}
}

/*
 * do_user_by_uid: Process a tally file by strictly parsing the input as a UID.
 * This function is used when scanning directory entries in UID-based mode,
 * where filenames are UIDs and must not be redirected through username lookup.
 */
static int
do_user_by_uid(struct options *opts, const char *uid_str)
{
	int fd;
	int rv;
	struct tally_data tallies;
	struct passwd *pwd = NULL;
	const char *dir = get_tally_dir(opts);
	char *endptr;
	unsigned long uid_val;

	/* Validate that input starts with a digit (strtoul accepts signs/whitespace) */
	if (uid_str[0] < '0' || uid_str[0] > '9') {
		/* Skip non-numeric filenames silently - they might be leftover from username mode */
		return 0;
	}

	/* Parse as numeric UID */
	errno = 0;
	uid_val = strtoul(uid_str, &endptr, 10);
	
	/* Validate parsing was successful and complete */
	if (*endptr != '\0' || endptr == uid_str) {
		/* Skip malformed filenames silently */
		return 0;
	}
	
	/* Check for overflow */
	if (errno == ERANGE || uid_val > (uid_t)-1) {
		fprintf(stderr, "%s: Invalid UID value in filename: %s\n", opts->progname, uid_str);
		return 1;
	}

	/* Get user information by UID */
	pwd = getpwuid((uid_t)uid_val);
	if (pwd == NULL) {
		/* User may have been deleted but tally file remains - skip silently */
		return 0;
	}

	/* Open tally file using UID-based naming */
	fd = open_tally(dir, uid_str, pwd->pw_uid, 1, 1);

	if (fd == -1) {
		if (errno == ENOENT) {
			return 0;
		}
		else {
			fprintf(stderr, "%s: Error opening the tally file for UID %s (user %s):",
				opts->progname, uid_str, pwd->pw_name);
			perror(NULL);
			return 3;
		}
	}
	
	if (opts->reset) {
#ifdef HAVE_LIBAUDIT
		int audit_fd;
#endif

		while ((rv=ftruncate(fd, 0)) == -1 && errno == EINTR);
		if (rv == -1) {
			fprintf(stderr, "%s: Error clearing the tally file for %s:",
				opts->progname, pwd->pw_name);
			perror(NULL);
#ifdef HAVE_LIBAUDIT
		}
		if ((audit_fd=audit_open()) >= 0) {
			(void) !audit_log_acct_message(audit_fd,
				AUDIT_USER_MGMT, NULL,
				"faillock-reset", pwd->pw_name,
				pwd->pw_uid,
				NULL, NULL, NULL, rv == 0);
			close(audit_fd);
		}
		if (rv == -1) {
#endif
			close(fd);
			return 4;
		}
	}
	else {
		memset(&tallies, 0, sizeof(tallies));
		if (read_tally(fd, &tallies) == -1) {
			fprintf(stderr, "%s: Error reading the tally file for %s:",
				opts->progname, pwd->pw_name);
			perror(NULL);
			close(fd);
			return 5;
		}

		if (opts->legacy_output == 0) {
			print_in_new_format(opts, &tallies, pwd->pw_name);
		}
		else {
			print_in_legacy_format(opts, &tallies, pwd->pw_name);
		}

		free(tallies.records);
	}
	close(fd);
	return 0;
}

/*
 * do_user: Process a tally file based on user-specified input (--user argument).
 * In UID-based mode, tries username lookup first, then UID parsing.
 * This allows users to specify either usernames or UIDs on the command line.
 */
static int
do_user(struct options *opts, const char *user)
{
	int fd;
	int rv;
	struct tally_data tallies;
	struct passwd *pwd = NULL;
	const char *dir = get_tally_dir(opts);
	char *endptr;
	unsigned long uid_val;

	/* Lookup user information */
	if (opts->flags & FAILLOCK_FLAG_UID_BASED_FILES) {
		/* Try username lookup first to support 'faillock --user alice' */
		pwd = getpwnam(user);
		if (pwd == NULL) {
			/* If username lookup fails, try parsing as numeric UID */
			/* Validate that input starts with a digit (strtoul accepts signs/whitespace) */
			if (user[0] >= '0' && user[0] <= '9') {
				errno = 0;
				uid_val = strtoul(user, &endptr, 10);
				if (*endptr == '\0' && endptr != user) {
					if (errno == ERANGE || uid_val > (uid_t)-1) {
						fprintf(stderr, "%s: Invalid UID value: %s\n", opts->progname, user);
						return 1;
					}
					pwd = getpwuid((uid_t)uid_val);
				}
			}
		}
	} else {
		/* Username-based mode - always use username lookup */
		pwd = getpwnam(user);
	}

	/* Common error handling */
	if (pwd == NULL) {
		fprintf(stderr, "%s: Error no such user: %s\n",
			opts->progname, user);
		return 1;
	}

	/* Use original 'user' parameter for filename in default mode to avoid NSS canonicalization issues */
	fd = open_tally(dir, user, pwd->pw_uid, 1, opts->flags & FAILLOCK_FLAG_UID_BASED_FILES);

	if (fd == -1) {
		if (errno == ENOENT) {
			return 0;
		}
		else {
			fprintf(stderr, "%s: Error opening the tally file for %s:",
				opts->progname, pwd->pw_name);
			perror(NULL);
			return 3;
		}
	}
	if (opts->reset) {
#ifdef HAVE_LIBAUDIT
		int audit_fd;
#endif

		while ((rv=ftruncate(fd, 0)) == -1 && errno == EINTR);
		if (rv == -1) {
			fprintf(stderr, "%s: Error clearing the tally file for %s:",
				opts->progname, pwd->pw_name);
			perror(NULL);
#ifdef HAVE_LIBAUDIT
		}
		if ((audit_fd=audit_open()) >= 0) {
			(void) !audit_log_acct_message(audit_fd,
				AUDIT_USER_MGMT, NULL,
				"faillock-reset", pwd->pw_name,
				pwd->pw_uid,
				NULL, NULL, NULL, rv == 0);
			close(audit_fd);
		}
		if (rv == -1) {
#endif
			close(fd);
			return 4;
		}
	}
	else {
		memset(&tallies, 0, sizeof(tallies));
		if (read_tally(fd, &tallies) == -1) {
			fprintf(stderr, "%s: Error reading the tally file for %s:",
				opts->progname, pwd->pw_name);
			perror(NULL);
			close(fd);
			return 5;
		}

		if (opts->legacy_output == 0) {
			print_in_new_format(opts, &tallies, pwd->pw_name);
		}
		else {
			print_in_legacy_format(opts, &tallies, pwd->pw_name);
		}

		free(tallies.records);
	}
	close(fd);
	return 0;
}

/*
 * do_allusers: Process all tally files in the directory.
 * In UID-based mode, parses directory entries strictly as UIDs.
 * In username-based mode, processes entries as usernames.
 */
static int
do_allusers(struct options *opts)
{
	struct dirent **userlist;
	int rv, i;
	const char *dir = get_tally_dir(opts);

	rv = scandir(dir, &userlist, NULL, alphasort);
	if (rv < 0) {
		fprintf(stderr, "%s: Error reading tally directory: %m\n", opts->progname);
		return 2;
	}

	for (i = 0; i < rv; i++) {
		if (userlist[i]->d_name[0] == '.') {
			if ((userlist[i]->d_name[1] == '.' && userlist[i]->d_name[2] == '\0') ||
			    userlist[i]->d_name[1] == '\0')
				continue;
		}
		
		/*
		 * In UID-based mode, parse directory entries strictly as UIDs to avoid
		 * redirecting numeric filenames through username lookup.
		 * This prevents a file named "1000" from being processed as username "1000"
		 * when it should be processed as UID 1000.
		 */
		if (opts->flags & FAILLOCK_FLAG_UID_BASED_FILES) {
			do_user_by_uid(opts, userlist[i]->d_name);
		} else {
			do_user(opts, userlist[i]->d_name);
		}
		
		free(userlist[i]);
	}
	free(userlist);

	return 0;
}


/*-----------------------------------------------------------------------*/
int
main (int argc, char *argv[])
{
	struct options opts;

	if (args_parse(argc, argv, &opts)) {
		usage(argv[0]);
		return 1;
	}

	if (opts.user == NULL) {
		return do_allusers(&opts);
	}

	return do_user(&opts, opts.user);
}
