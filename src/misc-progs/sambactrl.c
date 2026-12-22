#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/types.h>
#include <fcntl.h>
#include <glob.h>
#include <grp.h>
#include <sys/stat.h>
#include "setuid.h"

#define BUFFER_SIZE 1024

#define SAMBA_INITSCRIPT "/etc/rc.d/init.d/samba"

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
