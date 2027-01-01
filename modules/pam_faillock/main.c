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
		else if (strcmp(argv[i], "--uid") == 0) {
			++i;
			if (i >= argc || strlen(argv[i]) == 0) {
				fprintf(stderr, "%s: No UID supplied.\n", argv[0]);
				return -1;
			}
			opts->user = argv[i];
			opts->use_uid_flag = 1;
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
		  "       [--user username] [--uid UID] [--reset] [--legacy-output]\n"
		  "Note: --uid requires uid_based_files mode in config\n"), progname);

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
 * parse_uid_strict: Parse and validate a UID string
 *
 * @uid_str: String to parse
 * @uid_out: Output parameter for parsed UID
 * @progname: Program name for error messages (can be NULL to suppress errors)
 * @canonical_only: If 1, reject leading zeros (e.g., 01000)
 *
 * Returns: 0 on success, -1 on failure
 */
static int
parse_uid_strict(const char *uid_str, uid_t *uid_out, const char *progname, int canonical_only)
{
	char *endptr;
	unsigned long uid_val;

	/* Reject non-numeric input */
	if (uid_str[0] < '0' || uid_str[0] > '9') {
		return -1;
	}

	/* Reject leading zeros in canonical mode (01000 vs 1000) */
	if (canonical_only && uid_str[0] == '0' && uid_str[1] != '\0') {
		return -1;
	}

	errno = 0;
	uid_val = strtoul(uid_str, &endptr, 10);

	/* Validate complete parsing */
	if (*endptr != '\0' || endptr == uid_str) {
		return -1;
	}

	/* Check overflow */
	if (errno == ERANGE || uid_val > (uid_t)-1) {
		if (progname) {
			fprintf(stderr, "%s: Invalid UID value: %s\n", progname, uid_str);
		}
		return -1;
	}

	*uid_out = (uid_t)uid_val;
	return 0;
}
/*
 * process_tally: Read and display or reset a tally file
 *
 * @opts: Options structure
 * @fd: File descriptor of open tally file
 * @display_name: Name to display in output/audit (username in default mode, canonical name in UID mode)
 * @uid: User ID for audit logging
 *
 * Returns: 0 on success, 4 on reset failure, 5 on read failure
 */
static int
process_tally(struct options *opts, int fd, const char *display_name, uid_t uid)
{
	int rv;
	struct tally_data tallies;

	if (opts->reset) {
#ifdef HAVE_LIBAUDIT
		int audit_fd;
#endif
		while ((rv=ftruncate(fd, 0)) == -1 && errno == EINTR);
		if (rv == -1) {
			fprintf(stderr, "%s: Error clearing the tally file for %s:",
				opts->progname, display_name);
			perror(NULL);
#ifdef HAVE_LIBAUDIT
		}
		if ((audit_fd=audit_open()) >= 0) {
			(void) !audit_log_acct_message(audit_fd,
				AUDIT_USER_MGMT, NULL,
				"faillock-reset", display_name,
				uid, NULL, NULL, NULL, rv == 0);
			close(audit_fd);
		}
		if (rv == -1) {
#endif
			return 4;
		}
	} else {
		memset(&tallies, 0, sizeof(tallies));
		if (read_tally(fd, &tallies) == -1) {
			fprintf(stderr, "%s: Error reading the tally file for %s:",
				opts->progname, display_name);
			perror(NULL);
			return 5;
		}

		if (opts->legacy_output == 0) {
			print_in_new_format(opts, &tallies, display_name);
		} else {
			print_in_legacy_format(opts, &tallies, display_name);
		}
		free(tallies.records);
	}
	return 0;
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
	int result;
	struct passwd *pwd = NULL;
	const char *dir = get_tally_dir(opts);
	uid_t uid;
	char canonical_uid[32];

	/* Parse UID strictly - reject non-canonical forms like 01000 */
	if (parse_uid_strict(uid_str, &uid, NULL, 1) != 0) {
		/* Not a valid canonical UID - skip silently (might be leftover username file) */
		return 0;
	}

	/* Verify canonical form: 01000 parsed to 1000, but 01000 != 1000 */
	snprintf(canonical_uid, sizeof(canonical_uid), "%u", uid);
	if (strcmp(uid_str, canonical_uid) != 0) {
		/* Non-canonical UID filename - skip silently */
		return 0;
	}

	/* Get user information by UID */
	pwd = getpwuid(uid);
	if (pwd == NULL) {
		/* User deleted but tally file remains - orphaned tally */
		return ENOENT;
	}

	/* Open EXISTING tally file - do NOT create during directory scan */
	fd = open_tally(dir, uid_str, pwd->pw_uid, 0, 1);

	if (fd == -1) {
		if (errno == ENOENT) {
			/* File doesn't exist - silently skip */
			return 0;
		}
		else {
			fprintf(stderr, "%s: Error opening the tally file for UID %s (user %s):",
				opts->progname, uid_str, pwd->pw_name);
			perror(NULL);
			return 3;
		}
	}

	/* Process tally using shared helper - display canonical username */
	result = process_tally(opts, fd, pwd->pw_name, pwd->pw_uid);
	close(fd);
	return result;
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
	int result;
	struct passwd *pwd = NULL;
	const char *dir = get_tally_dir(opts);
	const char *display_name;
	uid_t uid;

	/* Lookup user information */
	if (opts->flags & FAILLOCK_FLAG_UID_BASED_FILES) {
		if (opts->use_uid_flag) {
			/* Explicit --uid: parse as UID only */
			if (parse_uid_strict(user, &uid, opts->progname, 0) != 0) {
				fprintf(stderr, "%s: Invalid UID: %s\n", opts->progname, user);
				return 1;
			}
			pwd = getpwuid(uid);
		} else {
			/* --user: try username only to avoid ambiguity */
			pwd = getpwnam(user);
		}
	} else {
		/* Username mode */
		if (opts->use_uid_flag) {
			/* --uid requires uid_based_files mode */
			fprintf(stderr, "%s: --uid requires uid_based_files mode in config\n",
				opts->progname);
			return 1;
		}
		/* Always use username lookup */
		pwd = getpwnam(user);
	}

	/* Common error handling */
	if (pwd == NULL) {
		fprintf(stderr, "%s: Error no such user: %s\n",
			opts->progname, user);
		return 1;
	}

	/*
	 * Determine display name for output and audit:
	 * - UID mode: use canonical username (pwd->pw_name)
	 * - Username mode: use supplied name to identify the actual tally file
	 */
	if (opts->flags & FAILLOCK_FLAG_UID_BASED_FILES) {
		display_name = pwd->pw_name;
	} else {
		display_name = user;
	}

	/* Open tally file (create if missing for explicit --user request) */
	fd = open_tally(dir, user, pwd->pw_uid, 1, opts->flags & FAILLOCK_FLAG_UID_BASED_FILES);

	if (fd == -1) {
		if (errno == ENOENT) {
			return 0;
		}
		else {
			fprintf(stderr, "%s: Error opening the tally file for %s:",
				opts->progname, display_name);
			perror(NULL);
			return 3;
		}
	}

	/* Process tally using shared helper */
	result = process_tally(opts, fd, display_name, pwd->pw_uid);
	close(fd);
	return result;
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
	int result;
	int failed_count = 0;
	int orphaned_count = 0;
	int success_count = 0;

	rv = scandir(dir, &userlist, NULL, alphasort);
	if (rv < 0) {
		fprintf(stderr, "%s: Error reading tally directory: %m\n", opts->progname);
		return 2;
	}

	for (i = 0; i < rv; i++) {

		if (userlist[i]->d_name[0] == '.') {
			if ((userlist[i]->d_name[1] == '.' && userlist[i]->d_name[2] == '\0') ||
			    userlist[i]->d_name[1] == '\0') {
				free(userlist[i]);
				continue;
			}
		}

		/*
		 * In UID-based mode, parse directory entries strictly as UIDs to avoid
		 * redirecting numeric filenames through username lookup.
		 * This prevents a file named "1000" from being processed as username "1000"
		 * when it should be processed as UID 1000.
		 */
		if (opts->flags & FAILLOCK_FLAG_UID_BASED_FILES) {
			result = do_user_by_uid(opts, userlist[i]->d_name);
		} else {
			result = do_user(opts, userlist[i]->d_name);
		}

		/* Track results */
		if (result == 0) {
			success_count++;
		} else if (result == ENOENT) {
			/* Orphaned tally (user deleted) or non-canonical UID file */
			orphaned_count++;
		} else {
			/* Real error (open failed, reset failed, etc) */
			failed_count++;
		}

		free(userlist[i]);
	}
	free(userlist);

	/* Report summary if there were issues */
	if (failed_count > 0 || (orphaned_count > 0 && opts->reset)) {
		fprintf(stderr, "%s: Processed %d entries: %d succeeded, "
			"%d orphaned, %d failed\n",
			opts->progname,
			success_count + orphaned_count + failed_count,
			success_count, orphaned_count, failed_count);
	}

	/* Return error if any real failures occurred */
	return failed_count > 0 ? 6 : 0;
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
