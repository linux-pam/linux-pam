/*
 * Check that mkhomedir_helper refuses an invalid umask argument.
 */

#include "test_assert.h"

#include <pwd.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <security/pam_appl.h>

static int
run_helper(const char *helper, const char *user, const char *mask)
{
	int status;
	pid_t pid;

	ASSERT_LE(0, pid = fork());
	if (pid == 0) {
		execl(helper, helper, user, mask, (char *) NULL);
		_exit(127);
	}
	ASSERT_EQ(pid, waitpid(pid, &status, 0));
	ASSERT_NE(0, WIFEXITED(status));
	return WEXITSTATUS(status);
}

int
main(int argc, char *argv[])
{
	struct passwd *pw;
	struct stat st;

	ASSERT_EQ(2, argc);

	/*
	 * The helper leaves an existing home directory alone,
	 * so with one in place a valid umask creates nothing.
	 */
	if ((pw = getpwuid(geteuid())) == NULL ||
	    pw->pw_dir == NULL ||
	    stat(pw->pw_dir, &st) != 0 ||
	    (st.st_mode & S_IFMT) != S_IFDIR)
		return 77;

	ASSERT_EQ(PAM_SUCCESS, run_helper(argv[1], pw->pw_name, "0022"));
	ASSERT_EQ(PAM_SESSION_ERR, run_helper(argv[1], pw->pw_name, "0022x"));
	ASSERT_EQ(PAM_SESSION_ERR, run_helper(argv[1], pw->pw_name, "mask"));
	ASSERT_EQ(PAM_SESSION_ERR, run_helper(argv[1], pw->pw_name, ""));

	return 0;
}
