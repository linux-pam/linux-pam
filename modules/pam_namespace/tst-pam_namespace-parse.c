/*
 * Check parsing of the method field in namespace.conf.
 */

#include "pam_namespace.c"

#include <stdio.h>
#include <string.h>

static int failures;

static void
check_result(const char *what, struct polydir_s *poly,
	     enum polymethod expected_method, unsigned int expected_flags,
	     const char *expected_mount_opts, const char *expected_init_script,
	     int check_mode, mode_t expected_mode,
	     unsigned long expected_mount_flags)
{
    if (poly->method != expected_method) {
	fprintf(stderr, "%s: method is %d, expected %d\n", what,
		poly->method, expected_method);
	failures++;
    }
    if (poly->flags != expected_flags) {
	fprintf(stderr, "%s: flags are %#x, expected %#x\n", what,
		poly->flags, expected_flags);
	failures++;
    }
    if (expected_mount_opts != NULL &&
	(poly->mount_opts == NULL ||
	 strcmp(poly->mount_opts, expected_mount_opts) != 0)) {
	fprintf(stderr, "%s: mount options are \"%s\", expected \"%s\"\n",
		what, poly->mount_opts ? poly->mount_opts : "(null)",
		expected_mount_opts);
	failures++;
    }
    if (expected_init_script != NULL &&
	(poly->init_script == NULL ||
	 strcmp(poly->init_script, expected_init_script) != 0)) {
	fprintf(stderr, "%s: init script is \"%s\", expected \"%s\"\n",
		what, poly->init_script ? poly->init_script : "(null)",
		expected_init_script);
	failures++;
    }
    if (check_mode && poly->mode != expected_mode) {
	fprintf(stderr, "%s: mode is %#o, expected %#o\n", what,
		poly->mode, expected_mode);
	failures++;
    }
    if (poly->mount_flags != expected_mount_flags) {
	fprintf(stderr, "%s: mount flags are %#lx, expected %#lx\n", what,
		poly->mount_flags, expected_mount_flags);
	failures++;
    }

    free(poly->init_script);
    free(poly->mount_opts);
}

static void
check_method(const char *method, enum polymethod expected_method,
	     unsigned int expected_flags, const char *expected_mount_opts,
	     const char *expected_init_script, int check_mode,
	     mode_t expected_mode, unsigned long expected_mount_flags)
{
    struct instance_data idata;
    struct polydir_s poly;
    char buf[256];

    memset(&idata, 0, sizeof(idata));
    memset(&poly, 0, sizeof(poly));
    snprintf(buf, sizeof(buf), "%s", method);

    if (parse_method(buf, &poly, &idata) != 0) {
	fprintf(stderr, "%s: parse_method failed\n", method);
	failures++;
	return;
    }
    check_result(method, &poly, expected_method, expected_flags,
		 expected_mount_opts, expected_init_script, check_mode,
		 expected_mode, expected_mount_flags);
}

static void
check_line(const char *line, const char *expected_dir,
	   enum polymethod expected_method, unsigned int expected_flags,
	   const char *expected_mount_opts, const char *expected_init_script,
	   int check_mode, mode_t expected_mode)
{
    struct instance_data idata;
    struct polydir_s poly;
    char **config_options;
    int argc;

    memset(&idata, 0, sizeof(idata));
    memset(&poly, 0, sizeof(poly));

    if (argv_parse_ex(line, &argc, &config_options, 2) != 0) {
	fprintf(stderr, "%s: argv_parse failed\n", line);
	failures++;
	return;
    }
    if (argc < 3) {
	fprintf(stderr, "%s: too few fields\n", line);
	failures++;
	argv_free(config_options);
	return;
    }
    if (strcmp(config_options[0], expected_dir) != 0) {
	fprintf(stderr, "%s: directory is \"%s\", expected \"%s\"\n",
		line, config_options[0], expected_dir);
	failures++;
    }
    if (parse_method(config_options[2], &poly, &idata) != 0) {
	fprintf(stderr, "%s: parse_method failed\n", line);
	failures++;
	argv_free(config_options);
	return;
    }
    check_result(line, &poly, expected_method, expected_flags,
		 expected_mount_opts, expected_init_script, check_mode,
		 expected_mode, 0);
    argv_free(config_options);
}

int
main(void)
{
    char init_script[128];

    check_method("tmpfs:mntopts=size=50%,nosuid", TMPFS, POLYDIR_MNTOPTS,
		 "size=50%", NULL, 0, 0, MS_NOSUID);
    check_method("tmpfs:mntopts=size=50%:noinit", TMPFS,
		 POLYDIR_MNTOPTS | POLYDIR_NOINIT, "size=50%", NULL, 0, 0, 0);
    check_method("tmpfs:mntopts=size=50%:", TMPFS, POLYDIR_MNTOPTS,
		 "size=50%", NULL, 0, 0, 0);
    check_method("tmpfs:mntopts=size=50%::create=0700", TMPFS,
		 POLYDIR_MNTOPTS | POLYDIR_CREATE, "size=50%", NULL, 1, 0700, 0);
    check_method("tmpfs:mntopts=mpol=bind\\:0-1", TMPFS, POLYDIR_MNTOPTS,
		 "mpol=bind:0-1", NULL, 0, 0, 0);
    check_method("tmpfs:mntopts=mpol=bind\\:0-1:shared", TMPFS,
		 POLYDIR_MNTOPTS | POLYDIR_SHARED, "mpol=bind:0-1", NULL, 0, 0, 0);
    check_method("tmpfs:mntopts=size=50%\\\\:noinit", TMPFS,
		 POLYDIR_MNTOPTS | POLYDIR_NOINIT, "size=50%\\", NULL, 0, 0, 0);
    check_method("tmpfs:mntopts=size=50%:extra", TMPFS, POLYDIR_MNTOPTS,
		 "size=50%", NULL, 0, 0, 0);
    check_method("tmpfs:mntopts=size=50%:extra:noinit", TMPFS,
		 POLYDIR_MNTOPTS | POLYDIR_NOINIT, "size=50%", NULL, 0, 0, 0);

    snprintf(init_script, sizeof(init_script), "%s%s", NAMESPACE_D_DIR,
	     "setup");
    check_method("user:iscript=setup::create=0700", USER,
		 POLYDIR_ISCRIPT | POLYDIR_CREATE, NULL, init_script, 1, 0700, 0);
    snprintf(init_script, sizeof(init_script), "%s%s", NAMESPACE_D_DIR,
	     "setup\\");
    check_method("user:iscript=setup\\\\:create=0700", USER,
		 POLYDIR_ISCRIPT | POLYDIR_CREATE, NULL, init_script, 1, 0700, 0);

    check_line("/tmp/tmpdir /tmp/inst tmpfs:mntopts=mpol=bind\\:0-1:noinit",
	       "/tmp/tmpdir", TMPFS, POLYDIR_MNTOPTS | POLYDIR_NOINIT,
	       "mpol=bind:0-1", NULL, 0, 0);
    check_line("/tmp/tmpdir /tmp/inst tmpfs:mntopts=\"mpol=bind\\:0-1\"",
	       "/tmp/tmpdir", TMPFS, POLYDIR_MNTOPTS, "mpol=bind:0-1",
	       NULL, 0, 0);
    check_line("/tmp/tmpdir /tmp/inst tmpfs:mntopts=\"mpol=bind\\:0-1\":noinit",
	       "/tmp/tmpdir", TMPFS, POLYDIR_MNTOPTS | POLYDIR_NOINIT,
	       "mpol=bind:0-1", NULL, 0, 0);
    check_line("/srv/a\\:b /tmp/inst tmpfs:mntopts=size=50%",
	       "/srv/a:b", TMPFS, POLYDIR_MNTOPTS, "size=50%", NULL, 0, 0);
    check_line("/tmp/tmpdir /tmp/inst tmpfs:mntopts=size=50%\\\\:noinit",
	       "/tmp/tmpdir", TMPFS, POLYDIR_MNTOPTS | POLYDIR_NOINIT,
	       "size=50%\\", NULL, 0, 0);
    check_line("/tmp/tmpdir /tmp/inst tmpfs:mntopts=size=50%:extra:noinit",
	       "/tmp/tmpdir", TMPFS, POLYDIR_MNTOPTS | POLYDIR_NOINIT,
	       "size=50%", NULL, 0, 0);

    snprintf(init_script, sizeof(init_script), "%s%s", NAMESPACE_D_DIR,
	     "setup\\");
    check_line("/srv/a /srv/inst/ user:iscript=\"setup\\\":create=0700",
	       "/srv/a", USER, POLYDIR_ISCRIPT | POLYDIR_CREATE, NULL,
	       init_script, 1, 0700);
    check_line("/srv/a /srv/inst/ user:iscript=\"setup\\\\:create=0700\"",
	       "/srv/a", USER, POLYDIR_ISCRIPT | POLYDIR_CREATE, NULL,
	       init_script, 1, 0700);
    check_line("/srv/a /srv/inst/ user:iscript=setup\\\\:create=0700",
	       "/srv/a", USER, POLYDIR_ISCRIPT | POLYDIR_CREATE, NULL,
	       init_script, 1, 0700);

    snprintf(init_script, sizeof(init_script), "%s%s", NAMESPACE_D_DIR,
	     "setup\\:create=0700");
    check_line("/srv/a /srv/inst/ user:iscript=setup\\\\\\:create=0700",
	       "/srv/a", USER, POLYDIR_ISCRIPT, NULL, init_script, 0, 0);
    check_line("/srv/a /srv/inst/ user:iscript=\"setup\\\\\\:create=0700\"",
	       "/srv/a", USER, POLYDIR_ISCRIPT, NULL, init_script, 0, 0);

    snprintf(init_script, sizeof(init_script), "%s%s", NAMESPACE_D_DIR,
	     "setup\\\\");
    check_line("/srv/a /srv/inst/ user:iscript=setup\\\\\\\\:create=0700",
	       "/srv/a", USER, POLYDIR_ISCRIPT | POLYDIR_CREATE, NULL,
	       init_script, 1, 0700);
    check_line("/srv/a /srv/inst/ user:iscript=\"setup\\\\\\\\:create=0700\"",
	       "/srv/a", USER, POLYDIR_ISCRIPT | POLYDIR_CREATE, NULL,
	       init_script, 1, 0700);

    snprintf(init_script, sizeof(init_script), "%s%s", NAMESPACE_D_DIR,
	     "dir\\\\");
    check_line("/srv/a /srv/inst/ user:iscript=\"dir\\\\\":create=0700",
	       "/srv/a", USER, POLYDIR_ISCRIPT | POLYDIR_CREATE, NULL,
	       init_script, 1, 0700);

    snprintf(init_script, sizeof(init_script), "%s%s", NAMESPACE_D_DIR,
	     "dir\\\\setup");
    check_line("/srv/a /srv/inst/ user:iscript=\"dir\\\\setup\":create=0700",
	       "/srv/a", USER, POLYDIR_ISCRIPT | POLYDIR_CREATE, NULL,
	       init_script, 1, 0700);

    snprintf(init_script, sizeof(init_script), "%s%s", NAMESPACE_D_DIR,
	     "setup\\\\\\");
    check_line("/srv/a /srv/inst/ user:iscript=\"setup\\\\\\\"",
	       "/srv/a", USER, POLYDIR_ISCRIPT, NULL, init_script, 0, 0);

    return failures ? 1 : 0;
}
