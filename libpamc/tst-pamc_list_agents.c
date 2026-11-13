/* Check that discovery returns a complete list for multiple agent IDs. */
#include <config.h>

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <security/pam_client.h>

#include "pam_inline.h"

int
main(void)
{
	static const char *const expected[] = { "Alpha", "middle", "zeta" };
	const size_t count = PAM_ARRAY_SIZE(expected);
	char dir[] = "pamc-list-agents-XXXXXX";
	pamc_handle_t handle = NULL;
	size_t first = count, n;
	char **list;
	int dirfd;
	int rc = 1;

	if (mkdtemp(dir) == NULL) {
		perror("mkdtemp");
		return rc;
	}
	dirfd = open(dir, O_RDONLY | O_DIRECTORY);
	if (dirfd < 0) {
		perror(dir);
		goto cleanup;
	}
	/* Only the names matter; discovery does not execute the files. */
	while (first > 0) {
		const char *name = expected[first - 1];
		int fd = openat(dirfd, name, O_WRONLY | O_CREAT | O_EXCL, 0600);

		if (fd < 0) {
			perror(name);
			goto cleanup;
		}
		--first;
		if (close(fd) != 0) {
			perror(name);
			goto cleanup;
		}
	}
	if (setenv("PAMC_AGENT_PATH", dir, 1) != 0) {
		perror("setenv");
		goto cleanup;
	}
	handle = pamc_start();
	if (handle == NULL) {
		perror("pamc_start");
		goto cleanup;
	}
	list = pamc_list_agents(handle);
	if (list == NULL) {
		perror("pamc_list_agents");
		goto cleanup;
	}
	rc = 0;
	for (n = 0; list[n] != NULL; ++n) {
		if (n < count && strcmp(list[n], expected[n]) != 0) {
			fprintf(stderr, "agent %zu: expected %s, got %s\n",
				n, expected[n], list[n]);
			rc = 1;
		}
		free(list[n]);
	}
	if (n != count) {
		fprintf(stderr, "expected %zu agents, got %zu\n", count, n);
		rc = 1;
	}
	free(list);

cleanup:
	if (handle != NULL)
		pamc_end(&handle);
	if (dirfd >= 0) {
		for (; first < count; ++first)
			unlinkat(dirfd, expected[first], 0);
		close(dirfd);
	}
	rmdir(dir);
	return rc;
}
