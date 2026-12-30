#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/types.h>
#include <fcntl.h>
#include <glob.h>
#include <grp.h>
#include <sys/stat.h>
#include <errno.h>
#include <limits.h>
#include <pwd.h>
#include "setuid.h"

#define BUFFER_SIZE 1024

#define SAMBA_INITSCRIPT "/etc/rc.d/init.d/samba"

// Directories below which share directories may be created automatically.
static const char *share_roots[] = {
	"/var/ipfire/samba",
	"/mnt",
	NULL,
};

// Opens a directory without following symbolic links in any path component.
static int open_directory_nofollow(const char *path) {
	int fd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0)
		return -1;

	char *copy = strdup(path);
	if (!copy) {
		int saved = errno;
		close(fd);
		errno = saved;
		return -1;
	}

	char *saveptr = NULL;
	char *component = strtok_r(copy, "/", &saveptr);
	while (component) {
		int next = openat(fd, component,
			O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
		if (next < 0) {
			int saved = errno;
			close(fd);
			free(copy);
			errno = saved;
			return -1;
		}

		close(fd);
		fd = next;
		component = strtok_r(NULL, "/", &saveptr);
	}

	free(copy);
	return fd;
}

// Creates a share directory below one of the allowed roots. Existing
// directories are left untouched. Symbolic links are never followed.
static int smbsharemkdir_cmd(int argc, char *argv[]) {
	if (argc < 3 || argc > 4) {
		fprintf(stderr, "Usage: sambactrl smbsharemkdir <path> [user]\n");
		return 1;
	}

	const char *raw_path = argv[2];
	size_t raw_len = strlen(raw_path);
	if (raw_len == 0 || raw_len >= PATH_MAX || raw_path[0] != '/') {
		fprintf(stderr, "invalid directory path\n");
		return 2;
	}

	// Normalise repeated/trailing slashes and reject anything that we
	// do not want to handle in a Samba share path.
	char path[PATH_MAX];
	size_t j = 0;
	for (size_t i = 0; i < raw_len; i++) {
		unsigned char c = (unsigned char)raw_path[i];
		if (c < 0x20 || c == 0x7f) {
			fprintf(stderr, "invalid directory path\n");
			return 2;
		}
		if (c == '%' || c == '\\' || c == '"' || c == '\'' || c == '#' || c == ';') {
			fprintf(stderr, "directory path contains unsupported characters\n");
			return 2;
		}
		if (c == '/' && j > 0 && path[j - 1] == '/')
			continue;
		path[j++] = (char)c;
	}
	while (j > 1 && path[j - 1] == '/')
		j--;
	path[j] = '\0';

	// Reject "." and ".." components and overlong names.
	char *check = strdup(path);
	if (!check) {
		fprintf(stderr, "out of memory\n");
		return 4;
	}
	char *saveptr = NULL;
	for (char *component = strtok_r(check, "/", &saveptr);
	     component;
	     component = strtok_r(NULL, "/", &saveptr)) {
		if (strcmp(component, ".") == 0 || strcmp(component, "..") == 0 ||
		    strlen(component) > NAME_MAX) {
			fprintf(stderr, "invalid directory path\n");
			free(check);
			return 2;
		}
	}
	free(check);

	int have_owner = 0;
	uid_t owner_uid = 0;
	gid_t owner_gid = 0;
	if (argc == 4) {
		const char *user = argv[3];
		if (!is_valid_username(user)) {
			fprintf(stderr, "invalid owner user '%s'\n", user);
			return 2;
		}

		struct passwd *pw = getpwnam(user);
		if (!pw) {
			fprintf(stderr, "unknown owner user '%s'\n", user);
			return 2;
		}

		owner_uid = pw->pw_uid;
		owner_gid = pw->pw_gid;
		have_owner = 1;
	}

	const char *root = NULL;
	for (int i = 0; share_roots[i]; i++) {
		size_t len = strlen(share_roots[i]);
		if (strncmp(path, share_roots[i], len) == 0 &&
		    (path[len] == '\0' || path[len] == '/')) {
			root = share_roots[i];
			break;
		}
	}
	if (!root) {
		fprintf(stderr, "directory is outside the allowed share roots (%s, %s)\n",
			share_roots[0], share_roots[1]);
		return 3;
	}

	int fd = open_directory_nofollow(root);
	if (fd < 0) {
		fprintf(stderr, "cannot open share root '%s': %s\n", root, strerror(errno));
		return 4;
	}

	if (strcmp(path, root) == 0) {
		close(fd);
		printf("exists\n");
		return 0;
	}

	const char *rest = path + strlen(root);
	while (*rest == '/')
		rest++;

	int created = 0;
	char *components = strdup(rest);
	if (!components) {
		fprintf(stderr, "out of memory\n");
		close(fd);
		return 4;
	}

	saveptr = NULL;
	for (char *component = strtok_r(components, "/", &saveptr);
	     component;
	     component = strtok_r(NULL, "/", &saveptr)) {
		int made = 0;
		if (mkdirat(fd, component, 0755) == 0) {
			made = 1;
		} else if (errno != EEXIST) {
			fprintf(stderr, "cannot create directory '%s': %s\n",
				component, strerror(errno));
			close(fd);
			free(components);
			return 4;
		}

		int next = openat(fd, component,
			O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
		if (next < 0) {
			int saved = errno;
			struct stat st;
			if ((fstatat(fd, component, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
			     S_ISLNK(st.st_mode)) || saved == ELOOP)
				fprintf(stderr, "refusing to follow symbolic link '%s'\n", component);
			else if (saved == ENOTDIR)
				fprintf(stderr, "'%s' is not a directory\n", component);
			else
				fprintf(stderr, "cannot open directory '%s': %s\n",
					component, strerror(saved));
			close(fd);
			free(components);
			return 4;
		}

		if (made) {
			created = 1;
			if (fchmod(next, 0755) < 0) {
				fprintf(stderr, "cannot set permissions on '%s': %s\n",
					component, strerror(errno));
				close(next);
				close(fd);
				free(components);
				return 4;
			}
			if (have_owner && fchown(next, owner_uid, owner_gid) < 0) {
				fprintf(stderr, "cannot set owner on '%s': %s\n",
					component, strerror(errno));
				close(next);
				close(fd);
				free(components);
				return 4;
			}
		}

		close(fd);
		fd = next;
	}

	close(fd);
	free(components);

	printf("%s\n", created ? "created" : "exists");
	return 0;
}

// Concatenates all given files into output
static void enable(void) {
	// Touch the enable file
	int fd = open("/var/ipfire/samba/enable", O_WRONLY|O_CREAT|O_NOCTTY, 0644);
	if (fd >= 0) {
		futimens(fd, NULL);
		close(fd);
	} else {
		perror("/var/ipfire/samba/enable");
	}

	replace_symlink(SAMBA_INITSCRIPT, "/etc/rc.d/rc3.d/S45samba");
	replace_symlink(SAMBA_INITSCRIPT, "/etc/rc.d/rc0.d/K48samba");
	replace_symlink(SAMBA_INITSCRIPT, "/etc/rc.d/rc6.d/K48samba");
}

static void disable(void) {
	unlink("/var/ipfire/samba/enable");

	unlink_glob("/etc/rc.d/rc*.d/*samba");
}

int main(int argc, char *argv[]) {
	char who[BUFFER_SIZE];
	int r;

	if (!(initsetuid()))
		exit(1);

	// Check what command is asked
	if (argc == 1) {
		fprintf (stderr, "Missing smbctrl command!\n");
		return 1;

	} else if (strcmp(argv[1], "smbsharemkdir") == 0) {
		return smbsharemkdir_cmd(argc, argv);

	} else if (strcmp(argv[1], "smbuserdisable") == 0) {
		if (!is_valid_username(argv[2])) {
			fprintf(stderr, "Invalid username '%s'\n", argv[2]);
			exit(2);
		}

		char* args[] = { "-d", argv[2], NULL };
		run_quiet("/usr/bin/smbpasswd", args, RUN_DISCARD_STDOUT);

	} else if (strcmp(argv[1], "smbuserenable") == 0) {
		if (!is_valid_username(argv[2])) {
			fprintf(stderr, "Invalid username '%s'\n", argv[2]);
			exit(2);
		}

		char* args[] = { "-e", argv[2], NULL };
		run_quiet("/usr/bin/smbpasswd", args, RUN_DISCARD_STDOUT);

	} else if (strcmp(argv[1], "smbuserdelete") == 0) {
		if (!is_valid_username(argv[2])) {
			fprintf(stderr, "Invalid username '%s'\n", argv[2]);
			exit(2);
		}

		char* smbpasswd_args[] = { "-x", argv[2], NULL };
		run_quiet("/usr/bin/smbpasswd", smbpasswd_args, RUN_DISCARD_STDOUT);

		char* userdel_args[] = { argv[2], NULL };
		run_quiet("/usr/sbin/userdel", userdel_args, RUN_DISCARD_STDOUT);

	} else if (strcmp(argv[1], "smbsafeconf") == 0) {
		const char* inputs[] = {
			"/var/ipfire/samba/global",
			"/var/ipfire/samba/shares",
			NULL,
		};

		concat_files("/var/ipfire/samba/smb.conf", inputs);

	} else if (strcmp(argv[1], "smbstop") == 0) {
		run_initscript("samba", "stop", RUN_DISCARD_STDOUT);
		disable();

	} else if (strcmp(argv[1], "smbstart") == 0) {
		run_initscript("samba", "start", RUN_DISCARD_STDOUT);
		enable();

	} else if (strcmp(argv[1], "smbrestart") == 0) {
		run_initscript("samba", "restart", RUN_DISCARD_STDOUT);

	} else if (strcmp(argv[1], "smbreload") == 0) {
		run_initscript("samba", "reload", RUN_DISCARD_STDOUT);

	} else if (strcmp(argv[1], "smbstatus") == 0) {
		run_quiet("/usr/bin/smbstatus", NULL, RUN_DISCARD_STDERR);

	} else if (strcmp(argv[1], "smbuseradd") == 0) {
		if (!is_valid_username(argv[2])) {
			fprintf(stderr, "Invalid username '%s'\n", argv[2]);
			exit(2);
		}

		char* groupadd_args[] = { "sambauser", NULL };
		run_quiet("/usr/sbin/groupadd", groupadd_args, RUN_DISCARD_STDOUT);

		char* useradd_args[] = {
			"-c", "Samba User",
			"-m",
			"-g", "sambauser",
			"-s", "/bin/false",
			argv[2],
			NULL,
		};
		run_quiet("/usr/sbin/useradd", useradd_args, RUN_DISCARD_STDOUT);

		run("/usr/sbin/samba-change-password", argv + 2);

	} else if (strcmp(argv[1], "smbchangepw") == 0) {
		if (!is_valid_username(argv[2])) {
			fprintf(stderr, "Invalid username '%s'\n", argv[2]);
			exit(2);
		}

		run("/usr/sbin/samba-change-password", argv + 2);

	} else if (strcmp(argv[1], "readsmbpasswd") == 0) {
		set_owner_and_mode("/var/ipfire/samba/private", NULL, "nobody", 0650);
		set_owner_and_mode("/var/ipfire/samba/private/smbpasswd", NULL, "nobody", 0640);

	} else if (strcmp(argv[1], "locksmbpasswd") == 0) {
		set_owner_and_mode("/var/ipfire/samba/private", NULL, "root", 0600);
		set_owner_and_mode("/var/ipfire/samba/private/smbpasswd", NULL, "root", 0600);

	} else if (strcmp(argv[1], "enable") == 0) {
		enable();

	} else if (strcmp(argv[1], "disable") == 0) {
		disable();

	} else if (strcmp(argv[1], "join") == 0) {
		if (argc == 4) {
			// Format who is joining
			r = snprintf(who, sizeof(who), "%s%%%s", argv[2], argv[3]);
			if (r < 0)
				return r;

			// Compose command line
			char* args[] = {
				"join",
				"-U",
				who,
				NULL,
			};

			// Run the operation
			return run("/usr/bin/net", args);
		} else {
			fprintf(stderr, "Wrong number of arguments. Need username and password.\n");
			return 1;
		}
	}

	return 0;
}
