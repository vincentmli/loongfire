/* This file is part of the IPCop Firewall.
 *
 * IPCop is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * IPCop is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with IPCop; if not, write to the Free Software
 * Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307 USA
 *
 * Copyright (C) 2003-04-22 Robert Kerr <rkerr@go.to>
 *
 * $Id: setuid.c,v 1.2.2.1 2005/11/18 14:51:43 franck78 Exp $
 *
 */

#define _GNU_SOURCE

#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <stdlib.h>
#include <sys/types.h>
#include <limits.h>
#include <sys/time.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <grp.h>
#include <signal.h>
#include <sys/wait.h>
#include <glob.h>
#include <ftw.h>
#include <pwd.h>
#include <stdarg.h>
#include "setuid.h"

#ifndef OPEN_MAX
#define OPEN_MAX 256
#endif

#define MAX_ARGUMENTS 128

/* Trusted environment for executing commands */
char * trusted_env[4] = {
	"PATH=/usr/local/bin:/usr/local/sbin:/sbin:/usr/sbin:/bin:/usr/bin",
	"SHELL=/bin/sh",
	"TERM=dumb",
	NULL
};

static int redirect_output(int fd, const char* path, int flags) {
	int f = open(path, flags, 0644);
	if (f < 0)
		return -1;

	if (dup2(f, fd) < 0) {
		close(f);
		return -1;
	}

	close(f);

	return 0;
}

static int system_core(char* command, char** args, uid_t uid, gid_t gid,
		int flags, const char* output, char *error) {
	int pid, status;

	char* argv[MAX_ARGUMENTS + 1];
	unsigned int argc = 0;

	if(!command)
		return 1;

	// Add command as first element to argv
	argv[argc++] = command;

	// Add all other arguments
	if (args) {
		while (*args) {
			argv[argc++] = *args++;

			// Break when argv is full
			if (argc >= MAX_ARGUMENTS) {
				return 2;
			}
		}
	}

	// Make sure that argv is NULL-terminated
	argv[argc] = NULL;

	switch(pid = fork()) {
		case -1:
			return -1;

		case 0: /* child */ {
			if (gid && setgid(gid))	{
				fprintf(stderr, "%s: ", error);
				perror("Couldn't setgid");
				exit(127);
			}

			if (uid && setuid(uid)) {
				fprintf(stderr, "%s: ", error);
				perror("Couldn't setuid");
				exit(127);
			}

			// Write standard output into a file
			if (output && redirect_output(STDOUT_FILENO, output, O_WRONLY|O_CREAT|O_TRUNC)) {
				fprintf(stderr, "%s: ", error);
				perror("Couldn't open output file");
				exit(127);
			}

			// Discard standard output
			if ((flags & RUN_DISCARD_STDOUT) && redirect_output(STDOUT_FILENO, "/dev/null", O_WRONLY)) {
				fprintf(stderr, "%s: ", error);
				perror("Couldn't discard standard output");
				exit(127);
			}

			// Discard standard error
			if ((flags & RUN_DISCARD_STDERR) && redirect_output(STDERR_FILENO, "/dev/null", O_WRONLY)) {
				fprintf(stderr, "%s: ", error);
				perror("Couldn't discard standard error");
				exit(127);
			}

			execve(command, argv, trusted_env);

			fprintf(stderr, "%s: ", error);
			perror("execve failed");
			exit(127);
		}

		default: /* parent */
			// Wait until the child process has finished
			waitpid(pid, &status, 0);

			// The child was terminated by a signal
			if (WIFSIGNALED(status))
				 return 128 + WTERMSIG(status);

			// Return the exit code if available
			if (WIFEXITED(status))
				return WEXITSTATUS(status);

			// Something unexpected happened, exiting with error
			return EXIT_FAILURE;
	}
}

int run(char* command, char** argv) {
	return system_core(command, argv, 0, 0, 0, NULL, "run");
}

/* Like run() but discards standard output and/or standard error */
int run_quiet(char* command, char** argv, int flags) {
	return system_core(command, argv, 0, 0, flags, NULL, "run_quiet");
}

/* Like run() but writes standard output into the given file */
int run_output(char* command, char** argv, const char* output) {
	return system_core(command, argv, 0, 0, 0, output, "run_output");
}

/* Like run() but runs the command as the given uid and gid */
int run_unprivileged(char* command, char** argv, uid_t uid, gid_t gid) {
	return system_core(command, argv, uid, gid, 0, NULL, "run_unprivileged");
}

/* Runs the initscript with the given name and action */
int run_initscript(const char* name, char* action, int flags) {
	char path[PATH_MAX];
	char* argv[] = { action, NULL };

	snprintf(path, sizeof(path), "/etc/rc.d/init.d/%s", name);

	return run_quiet(path, argv, flags);
}

/* Runs iptables with the given (NULL-terminated) arguments */
int iptables(int flags, ...) {
	char* argv[MAX_ARGUMENTS];
	unsigned int argc = 0;
	va_list ap;

	argv[argc++] = "--wait";

	va_start(ap, flags);
	while (argc < MAX_ARGUMENTS - 1 && (argv[argc] = va_arg(ap, char*)))
		argc++;
	va_end(ap);

	argv[argc] = NULL;

	return run_quiet("/sbin/iptables", argv, flags);
}

/* Replaces path with a symbolic link to target */
int replace_symlink(const char* target, const char* path) {
	unlink(path);

	if (symlink(target, path)) {
		perror(path);
		return 1;
	}

	return 0;
}

/* Writes all given (NULL-terminated) input files into output */
int concat_files(const char* output, const char** inputs) {
	char buffer[4096];
	size_t bytes;
	int r = 0;

	FILE* out = fopen(output, "w");
	if (!out) {
		perror(output);
		return 1;
	}

	for (; *inputs; inputs++) {
		FILE* in = fopen(*inputs, "r");
		if (!in) {
			perror(*inputs);
			r = 1;
			continue;
		}

		while ((bytes = fread(buffer, 1, sizeof(buffer), in)) > 0) {
			if (fwrite(buffer, 1, bytes, out) != bytes) {
				perror(output);
				r = 1;
				break;
			}
		}

		if (ferror(in))
			r = 1;

		fclose(in);
	}

	if (fclose(out))
		r = 1;

	return r;
}

/* Changes the owner (root if user is NULL), group and mode of a file */
int set_owner_and_mode(const char* path, const char* user, const char* group, mode_t mode) {
	uid_t uid = 0;

	if (user) {
		struct passwd* pw = getpwnam(user);
		if (!pw) {
			fprintf(stderr, "Could not find user '%s'\n", user);
			return 1;
		}

		uid = pw->pw_uid;
	}

	struct group* gr = getgrnam(group);
	if (!gr) {
		fprintf(stderr, "Could not find group '%s'\n", group);
		return 1;
	}

	if (chown(path, uid, gr->gr_gid)) {
		perror(path);
		return 1;
	}

	if (chmod(path, mode)) {
		perror(path);
		return 1;
	}

	return 0;
}

static uid_t chown_uid;
static gid_t chown_gid;

static int chown_entry(const char* path, const struct stat* st, int type, struct FTW* ftw) {
	// Don't follow symlinks but change the owner of the link itself (like chown -R)
	lchown(path, chown_uid, chown_gid);

	return 0;
}

/* Changes the owner of path and everything below it */
int chown_recursive(const char* path, const char* user, const char* group) {
	struct passwd* pw = getpwnam(user);
	struct group* gr = getgrnam(group);

	if (!pw || !gr)
		return 1;

	chown_uid = pw->pw_uid;
	chown_gid = gr->gr_gid;

	return nftw(path, chown_entry, 16, FTW_PHYS);
}

/* Removes all files that match the given pattern */
void unlink_glob(const char* pattern) {
	glob_t g = { 0 };

	if (glob(pattern, 0, NULL, &g) == 0) {
		for (size_t i = 0; i < g.gl_pathc; i++)
			unlink(g.gl_pathv[i]);
	}

	globfree(&g);
}

/* General routine to initialise a setuid root program, and put the
 * environment in a known state. Returns 1 on success, if initsetuid() returns
 * 0 then you should exit(1) immediately, DON'T attempt to recover from the
 * error */
int initsetuid(void) {
	int fds, i;
	struct stat st;
	struct rlimit rlim;

	/* Prevent signal tricks by ignoring all except SIGKILL and SIGCHILD */
	for (i = 0; i < NSIG; i++) {
		if (i != SIGKILL && i != SIGCHLD)
			signal(i, SIG_IGN);
	}

	/* dump all non-standard file descriptors (a full descriptor table could
	 * lead to DoS by preventing us opening files) */
	if ((fds = getdtablesize()) == -1)
		fds = OPEN_MAX;
	for (i = 3; i < fds; i++)
		close(i);

	/* check stdin, stdout & stderr are open before going any further */
	for (i = 0; i < 3; i++)
		if( fstat(i, &st) == -1 && ((errno != EBADF) || (close(i), open("/dev/null", O_RDWR, 0)) != i))
			return 0;

	/* disable core dumps in case we're processing sensitive information */
	rlim.rlim_cur = rlim.rlim_max = 0;
	if (setrlimit(RLIMIT_CORE, &rlim)) {
		perror("Couldn't disable core dumps");
		return 0;
	}

	/* drop any supplementary groups, set uid & gid to root */
	if (setgroups(0, NULL)) {
		perror("Couldn't clear group list");
		return 0;
	}

	if (setgid(0)) {
		perror("Couldn't setgid(0)");
		return 0;
	}

	if (setuid(0)) {
		perror("Couldn't setuid(0)");
		return 0;
	}

	return 1;
}

/* Checks if a string only contains alphanumerical characters, dash or underscore */
int is_valid_argument_alnum(const char* arg) {
	size_t l = strlen(arg);

	for (unsigned int i = 0; i < l; i++) {
		char c = arg[i];

		// Dash or underscore
		if (c == '-' || c == '_')
			continue;

		// Any alphanumerical character
		if (isalnum(c))
			continue;

		// Invalid
		return 0;
	}

	return 1;
}

/* Checks if a username is valid and cannot be mistaken for an option */
int is_valid_username(const char* name) {
	if (!name || !*name)
		return 0;

	if (*name == '-')
		return 0;

	return is_valid_argument_alnum(name);
}

int is_valid_argument_num(const char* arg) {
	size_t l = strlen(arg);

	for (unsigned int i = 0; i < l; i++) {
		char c = arg[i];

		// Any digit
		if (isdigit(c))
			continue;

		// Invalid
		return 0;
	}

	return 1;
}
