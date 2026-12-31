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
#include <dirent.h>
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

// Normalises a share path and checks that it is below one of the allowed
// share roots. Returns 0 on success and stores the normalised path and the
// matching root. Prints a diagnostic and returns a non-zero exit code on
// failure.
static int check_share_path(const char *raw_path, char *path, size_t path_size,
		const char **root_out) {
	size_t raw_len = strlen(raw_path);
	if (raw_len == 0 || raw_len >= PATH_MAX || raw_len >= path_size || raw_path[0] != '/') {
		fprintf(stderr, "invalid directory path\n");
		return 2;
	}

	// Normalise repeated/trailing slashes and reject anything that we
	// do not want to handle in a Samba share path.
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

	if (root_out)
		*root_out = root;
	return 0;
}

// Opens an existing share directory without following symbolic links.
// Returns the directory file descriptor, or -1 after printing a diagnostic.
static int open_share_directory(const char *path, const char *root) {
	int fd = open_directory_nofollow(root);
	if (fd < 0) {
		fprintf(stderr, "cannot open share root '%s': %s\n", root, strerror(errno));
		return -1;
	}

	const char *rest = path + strlen(root);
	while (*rest == '/')
		rest++;

	char *components = strdup(rest);
	if (!components) {
		fprintf(stderr, "out of memory\n");
		close(fd);
		return -1;
	}

	char *saveptr = NULL;
	for (char *component = strtok_r(components, "/", &saveptr);
	     component;
	     component = strtok_r(NULL, "/", &saveptr)) {
		int next = openat(fd, component,
			O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
		if (next < 0) {
			int saved = errno;
			struct stat st;
			if ((fstatat(fd, component, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
			     S_ISLNK(st.st_mode)) || saved == ELOOP)
				fprintf(stderr, "refusing to follow symbolic link '%s'\n", component);
			else if (saved == ENOENT)
				fprintf(stderr, "directory does not exist\n");
			else if (saved == ENOTDIR)
				fprintf(stderr, "'%s' is not a directory\n", component);
			else
				fprintf(stderr, "cannot open directory '%s': %s\n",
					component, strerror(saved));
			close(fd);
			free(components);
			return -1;
		}

		close(fd);
		fd = next;
	}

	free(components);
	return fd;
}

// Parses an octal permission mode between 0000 and 0777.
static int parse_share_mode(const char *str, mode_t *mode_out) {
	if (!str || *str == '\0')
		return -1;

	size_t len = strlen(str);
	if (len > 4)
		return -1;

	unsigned long value = 0;
	for (size_t i = 0; i < len; i++) {
		if (str[i] < '0' || str[i] > '7')
			return -1;
		value = (value << 3) | (unsigned long)(str[i] - '0');
	}

	// Refuse setuid, setgid and sticky bits
	if (value > 0777)
		return -1;

	*mode_out = (mode_t)value;
	return 0;
}

// Applies ownership and permissions to an open directory or file.
static int apply_share_attributes(int fd, uid_t uid, gid_t gid, mode_t mode,
		const char *label) {
	// Change the owner first, because chown may clear permission bits
	if (fchown(fd, uid, gid) < 0) {
		fprintf(stderr, "cannot change owner of '%s': %s\n", label, strerror(errno));
		return -1;
	}

	if (fchmod(fd, mode) < 0) {
		fprintf(stderr, "cannot change permissions of '%s': %s\n", label, strerror(errno));
		return -1;
	}

	return 0;
}

// Recursively applies ownership and permissions to the contents of an open
// directory. Symbolic links and special files are skipped.
static int apply_share_attributes_recursive(int dirfd, uid_t uid, gid_t gid,
		mode_t mode) {
	int scanfd = dup(dirfd);
	if (scanfd < 0) {
		fprintf(stderr, "cannot scan directory: %s\n", strerror(errno));
		return -1;
	}

	DIR *dir = fdopendir(scanfd);
	if (!dir) {
		fprintf(stderr, "cannot scan directory: %s\n", strerror(errno));
		close(scanfd);
		return -1;
	}

	int ret = 0;
	struct dirent *entry;
	while ((entry = readdir(dir))) {
		if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0)
			continue;

		struct stat st;
		if (fstatat(dirfd, entry->d_name, &st, AT_SYMLINK_NOFOLLOW) < 0) {
			fprintf(stderr, "cannot inspect '%s': %s\n", entry->d_name, strerror(errno));
			ret = -1;
			break;
		}

		if (S_ISLNK(st.st_mode))
			continue;

		if (!S_ISDIR(st.st_mode) && !S_ISREG(st.st_mode))
			continue;

		int flags = O_RDONLY | O_NOFOLLOW | O_CLOEXEC;
		if (S_ISDIR(st.st_mode))
			flags |= O_DIRECTORY;

		int child = openat(dirfd, entry->d_name, flags);
		if (child < 0) {
			// The entry might have been replaced by a symbolic link
			if (errno == ELOOP)
				continue;
			fprintf(stderr, "cannot open '%s': %s\n", entry->d_name, strerror(errno));
			ret = -1;
			break;
		}

		if (S_ISDIR(st.st_mode) &&
		    apply_share_attributes_recursive(child, uid, gid, mode) < 0) {
			close(child);
			ret = -1;
			break;
		}

		if (apply_share_attributes(child, uid, gid, mode, entry->d_name) < 0) {
			close(child);
			ret = -1;
			break;
		}

		close(child);
	}

	closedir(dir);
	return ret;
}

// Creates a share directory below one of the allowed roots. Existing
// directories are left untouched. Symbolic links are never followed.
static int smbsharemkdir_cmd(int argc, char *argv[]) {
	if (argc < 3 || argc > 4) {
		fprintf(stderr, "Usage: sambactrl smbsharemkdir <path> [user]\n");
		return 1;
	}

	const char *raw_path = argv[2];
	char path[PATH_MAX];
	const char *root = NULL;
	int r = check_share_path(raw_path, path, sizeof(path), &root);
	if (r != 0)
		return r;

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

	char *saveptr = NULL;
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

// Changes the ownership and permissions of an existing share directory,
// optionally including all of its contents. Symbolic links are skipped.
static int smbsharechmod_cmd(int argc, char *argv[]) {
	if (argc < 6 || argc > 7) {
		fprintf(stderr, "Usage: sambactrl smbsharechmod <path> <owner> <group> <mode> [recursive]\n");
		return 1;
	}

	int recursive = 0;
	if (argc == 7) {
		if (strcmp(argv[6], "recursive") != 0) {
			fprintf(stderr, "Usage: sambactrl smbsharechmod <path> <owner> <group> <mode> [recursive]\n");
			return 1;
		}
		recursive = 1;
	}

	const char *owner = argv[3];
	const char *group = argv[4];
	const char *mode_str = argv[5];

	char path[PATH_MAX];
	const char *root = NULL;
	int r = check_share_path(argv[2], path, sizeof(path), &root);
	if (r != 0)
		return r;

	if (strcmp(path, root) == 0) {
		fprintf(stderr, "refusing to change the share root '%s'\n", root);
		return 3;
	}

	if (!is_valid_username(owner)) {
		fprintf(stderr, "invalid owner user '%s'\n", owner);
		return 2;
	}

	struct passwd *pw = getpwnam(owner);
	if (!pw) {
		fprintf(stderr, "unknown owner user '%s'\n", owner);
		return 2;
	}

	if (!is_valid_username(group)) {
		fprintf(stderr, "invalid group '%s'\n", group);
		return 2;
	}

	struct group *gr = getgrnam(group);
	if (!gr) {
		fprintf(stderr, "unknown group '%s'\n", group);
		return 2;
	}

	mode_t mode;
	if (parse_share_mode(mode_str, &mode) != 0) {
		fprintf(stderr, "invalid mode '%s'\n", mode_str);
		return 2;
	}

	int fd = open_share_directory(path, root);
	if (fd < 0)
		return 4;

	if (recursive &&
	    apply_share_attributes_recursive(fd, pw->pw_uid, gr->gr_gid, mode) < 0) {
		close(fd);
		return 4;
	}

	if (apply_share_attributes(fd, pw->pw_uid, gr->gr_gid, mode, path) < 0) {
		close(fd);
		return 4;
	}

	close(fd);
	printf("updated\n");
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

#define GUEST_ACCOUNT "samba"
#define SAMBA_USER_GROUP "sambauser"

// Returns 1 if the account is managed through the Samba user management.
// Only accounts in the sambauser group are considered managed. The guest
// account and system accounts are protected from deletion and password
// changes.
static int is_managed_samba_user(const struct passwd *pw) {
	if (!pw)
		return 0;

	if (strcmp(pw->pw_name, GUEST_ACCOUNT) == 0)
		return 0;

	struct group *gr = getgrnam(SAMBA_USER_GROUP);
	if (!gr)
		return 0;

	return pw->pw_gid == gr->gr_gid;
}

// Recreates the guest account if it is missing. It is a core system account
// that smb.conf uses as the guest account and that is the default owner of
// new share directories. The original uid 1000 (and gid 1000 for the group)
// are restored when they are still available.
static void ensure_guest_account(void) {
	if (getpwnam(GUEST_ACCOUNT))
		return;

	if (!getgrnam(GUEST_ACCOUNT)) {
		if (!getpwuid(1000) && !getgrgid(1000)) {
			char *args[] = { "-g", "1000", GUEST_ACCOUNT, NULL };
			run_quiet("/usr/sbin/groupadd", args, RUN_DISCARD_STDOUT);
		} else {
			char *args[] = { GUEST_ACCOUNT, NULL };
			run_quiet("/usr/sbin/groupadd", args, RUN_DISCARD_STDOUT);
		}
	}

	struct group *gr = getgrnam(GUEST_ACCOUNT);
	if (!gr) {
		fprintf(stderr, "cannot recreate group '%s'\n", GUEST_ACCOUNT);
		return;
	}

	char *args[12];
	int n = 0;
	args[n++] = "-M";
	args[n++] = "-d";
	args[n++] = "/var/empty";
	args[n++] = "-s";
	args[n++] = "/bin/false";
	args[n++] = "-g";
	args[n++] = GUEST_ACCOUNT;
	if (!getpwuid(1000)) {
		args[n++] = "-u";
		args[n++] = "1000";
	}
	args[n++] = GUEST_ACCOUNT;
	args[n] = NULL;

	run_quiet("/usr/sbin/useradd", args, RUN_DISCARD_STDOUT);

	if (!getpwnam(GUEST_ACCOUNT)) {
		fprintf(stderr, "cannot recreate guest account '%s'\n", GUEST_ACCOUNT);
		return;
	}

	fprintf(stderr, "recreated missing guest account '%s'\n", GUEST_ACCOUNT);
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

	} else if (strcmp(argv[1], "smbsharechmod") == 0) {
		return smbsharechmod_cmd(argc, argv);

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

		struct passwd *pw = getpwnam(argv[2]);
		if (pw && !is_managed_samba_user(pw)) {
			fprintf(stderr, "Refusing to delete system account '%s'\n", argv[2]);
			return 2;
		}

		char* smbpasswd_args[] = { "-x", argv[2], NULL };
		run_quiet("/usr/bin/smbpasswd", smbpasswd_args, RUN_DISCARD_STDOUT);

		if (pw) {
			char* userdel_args[] = { argv[2], NULL };
			run_quiet("/usr/sbin/userdel", userdel_args, RUN_DISCARD_STDOUT);
		}

	} else if (strcmp(argv[1], "smbsafeconf") == 0) {
		ensure_guest_account();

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
		ensure_guest_account();
		run_initscript("samba", "start", RUN_DISCARD_STDOUT);
		enable();

	} else if (strcmp(argv[1], "smbrestart") == 0) {
		ensure_guest_account();
		run_initscript("samba", "restart", RUN_DISCARD_STDOUT);

	} else if (strcmp(argv[1], "smbreload") == 0) {
		ensure_guest_account();
		run_initscript("samba", "reload", RUN_DISCARD_STDOUT);

	} else if (strcmp(argv[1], "smbstatus") == 0) {
		run_quiet("/usr/bin/smbstatus", NULL, RUN_DISCARD_STDERR);

	} else if (strcmp(argv[1], "smbuseradd") == 0) {
		if (!is_valid_username(argv[2])) {
			fprintf(stderr, "Invalid username '%s'\n", argv[2]);
			exit(2);
		}

		if (strcmp(argv[2], GUEST_ACCOUNT) == 0) {
			fprintf(stderr, "The guest account '%s' is a system account\n", argv[2]);
			return 2;
		}

		if (getpwnam(argv[2])) {
			fprintf(stderr, "The user '%s' already exists\n", argv[2]);
			return 2;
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

		struct passwd *pw = getpwnam(argv[2]);
		if (!is_managed_samba_user(pw)) {
			fprintf(stderr, "Refusing to change the password of system account '%s'\n", argv[2]);
			return 2;
		}

		run("/usr/sbin/samba-change-password", argv + 2);

	} else if (strcmp(argv[1], "readsmbpasswd") == 0) {
		set_owner_and_mode("/var/ipfire/samba/private", NULL, "nobody", 0650);
		set_owner_and_mode("/var/ipfire/samba/private/smbpasswd", NULL, "nobody", 0640);

	} else if (strcmp(argv[1], "locksmbpasswd") == 0) {
		set_owner_and_mode("/var/ipfire/samba/private", NULL, "root", 0600);
		set_owner_and_mode("/var/ipfire/samba/private/smbpasswd", NULL, "root", 0600);

	} else if (strcmp(argv[1], "smbguestfix") == 0) {
		ensure_guest_account();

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
