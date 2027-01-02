/*
 * This program is designed to run setuid(root) or with sufficient
 * privilege to read all of the unix password databases. It is designed
 * to provide a mechanism for the current user (defined by this
 * process's uid) to verify their own password.
 *
 * The password is read from the standard input. The exit status of
 * this program indicates whether the user is authenticated or not.
 *
 * Copyright information is located at the end of the file.
 *
 */

#include "config.h"

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <pwd.h>
#include <shadow.h>
#include <signal.h>
#include <time.h>
#include <errno.h>
#ifdef __linux__
#include <linux/capability.h>
#include <sys/syscall.h>
#endif
#ifdef HAVE_LIBAUDIT
#include <libaudit.h>
#include "audit.h"
#endif

#include <security/_pam_types.h>
#include <security/_pam_macros.h>

#include "passverify.h"
#include "pam_inline.h"

#ifdef __linux__
static bool capabilities_are_empty(void)
{
	struct __user_cap_header_struct header = {
		.version = _LINUX_CAPABILITY_VERSION_3
	};
	struct __user_cap_data_struct data[_LINUX_CAPABILITY_U32S_3];

	if (syscall(SYS_capget, &header, data) != 0)
		return false;

	/*
	 * Empty permitted and inheritable sets also imply an empty ambient set.
	 * The bounding set is left unchanged: it limits what can be gained
	 * on exec and does not itself grant privileges to the running helper.
	 */
	for (size_t i = 0; i < _LINUX_CAPABILITY_U32S_3; ++i) {
		if (data[i].effective || data[i].permitted || data[i].inheritable)
			return false;
	}
	return true;
}
#endif

static int drop_capabilities(void)
{
#ifdef __linux__
	struct __user_cap_header_struct header = {
		.version = _LINUX_CAPABILITY_VERSION_3
	};
	struct __user_cap_data_struct data[_LINUX_CAPABILITY_U32S_3] = {};

	/*
	 * Sandbox policy may block capset even when there is nothing to drop.
	 * Skip it only if capget confirms the sets are empty; a failed query
	 * does not establish that.
	 */
	if (capabilities_are_empty())
		return 0;

	/* Use direct syscalls to avoid a libcap dependency. */
	if (syscall(SYS_capset, &header, data) != 0) {
		helper_log_err(LOG_ERR, "capset() failed: %m");
		return -1;
	}
#endif
	return 0;
}

static int _check_expiry(const char *uname)
{
	struct spwd *spent;
	struct passwd *pwent;
	int retval;
	long daysleft;

	retval = get_account_info(uname, &pwent, &spent);
	if (retval != PAM_SUCCESS) {
		helper_log_err(LOG_ERR, "could not obtain user info (%s)", uname);
		printf("-1\n");
		return retval;
	}

	if (spent == NULL) {
		printf("-1\n");
		return retval;
	}

	retval = check_shadow_expiry(spent, &daysleft);
	printf("%ld\n", daysleft);
	return retval;
}

int main(int argc, char *argv[])
{
	char pass[PAM_MAX_RESP_SIZE + 1];
	char *option;
	int npass, nullok;
	int blankpass = 0;
	int retval = PAM_AUTH_ERR;
	char *user;
	char *passwords[] = { pass };
	uid_t ruid = getuid();

	/*
	 * Catch or ignore as many signal as possible.
	 */
	setup_signals();

	/*
	 * we establish that this program is running with non-tty stdin.
	 * this is to discourage casual use. It does *NOT* prevent an
	 * intruder from repeatedly running this program to determine the
	 * password of the current user (brute force attack, but one for
	 * which the attacker must already have gained access to the user's
	 * account).
	 */

	if (isatty(STDIN_FILENO) || argc != 3 ) {
		helper_log_err(LOG_NOTICE
		      ,"inappropriate use of Unix helper binary [UID=%d]"
			 ,ruid);
#ifdef HAVE_LIBAUDIT
		audit_log(AUDIT_ANOM_EXEC, getuidname(ruid), PAM_SYSTEM_ERR);
#endif
		fprintf(stderr
		 ,"This binary is not designed for running in this way\n"
		      "-- the system administrator has been informed\n");
		sleep(10);	/* this should discourage/annoy the user */
		return PAM_SYSTEM_ERR;
	}

	/*
	 * Determine what the current user's name is.
	 * We must thus skip the check if the real uid is 0.
	 */
	if (ruid != 0) {
	  user = getuidname(ruid);
	  /*
	   * Only an exact match with the name resolved for the real UID retains
	   * privileges. An alias or a failed lookup takes the drop path.
	   */
	  if (user == NULL || strcmp(user, argv[1])) {
	    uid_t euid = geteuid();
	    gid_t rgid = getgid();
	    uid_t egid = getegid();

	    /* no match -> permanently change to the real user and group */
	    if (rgid != egid && setregid(rgid, rgid) != 0)
	      return PAM_AUTH_ERR;

	    if (ruid != euid && setreuid(ruid, ruid) != 0)
	      return PAM_AUTH_ERR;

	    /*
	     * File capabilities can grant shadow access without changing IDs.
	     * Even a switch away from UID 0 can leave capabilities intact
	     * when SECBIT_NO_SETUID_FIXUP is set. Drop them before checking
	     * whether the old IDs can be restored.
	     */
	    if (drop_capabilities() != 0)
	      return PAM_AUTH_ERR;

	    /* check that we cannot change back */
	    if (rgid != egid && setegid(egid) == 0)
	      return PAM_AUTH_ERR;

	    if (ruid != euid && seteuid(euid) == 0)
	      return PAM_AUTH_ERR;
	  }
	}

	user = argv[1];
	option = argv[2];

	if (strcmp(option, "chkexpiry") == 0)
	  /* Check account information from the shadow file */
	  return _check_expiry(user);
	/* read the nullok/nonull option */
	else if (strcmp(option, "nullok") == 0)
	  nullok = 1;
	else if (strcmp(option, "nonull") == 0)
	  nullok = 0;
	else {
#ifdef HAVE_LIBAUDIT
	  audit_log(AUDIT_ANOM_EXEC, getuidname(ruid), PAM_SYSTEM_ERR);
#endif
	  return PAM_SYSTEM_ERR;
	}
	/* read the password from stdin (a pipe from the pam_unix module) */

	npass = pam_read_passwords(STDIN_FILENO, 1, passwords);

	if (npass != 1) {	/* is it a valid password? */
		helper_log_err(LOG_DEBUG, "no password supplied");
		*pass = '\0';
	}

	if (*pass == '\0') {
		blankpass = 1;
	}

	retval = helper_verify_password(user, pass, nullok);

	pam_overwrite_array(pass);	/* clear memory of the password */

	/* return pass or fail */

	if (retval != PAM_SUCCESS) {
		if (!nullok || !blankpass) {
			/* no need to log blank pass test */
#ifdef HAVE_LIBAUDIT
			if (ruid != 0)
				audit_log(AUDIT_USER_AUTH, user, PAM_AUTH_ERR);
#endif
			helper_log_err(LOG_NOTICE, "password check failed for user (%s)", user);
		}
		/* if helper_verify_password() returned PAM_USER_UNKNOWN, the
		   most appropriate error to propagate to
		   _unix_verify_password() is PAM_AUTHINFO_UNAVAIL; otherwise
		   return general failure */
		if (retval == PAM_USER_UNKNOWN)
			return PAM_AUTHINFO_UNAVAIL;
		else
			return PAM_AUTH_ERR;
	} else {
	        if (ruid != 0) {
#ifdef HAVE_LIBAUDIT
			return audit_log(AUDIT_USER_AUTH, user, PAM_SUCCESS);
#else
		        return PAM_SUCCESS;
#endif
	        }
		return PAM_SUCCESS;
	}
}

/*
 * Copyright (c) Andrew G. Morgan, 1996. All rights reserved
 * Copyright (c) Red Hat, Inc., 2007,2008. All rights reserved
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
