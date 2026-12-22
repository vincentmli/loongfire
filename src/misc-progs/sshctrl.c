/* SmoothWall helper program - sshctrl
 *
 * This program is distributed under the terms of the GNU General Public
 * Licence.  See the file COPYING for details.
 *
 * (c) Mark Wormgoor, 2001
 * Simple program intended to be installed setuid(0) that can be used for
 * restarting SSHd.
 *
 * $Id: sshctrl.c,v 1.3 2003/12/11 10:57:34 riddles Exp $
 *
 */

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <sys/types.h>
#include <fcntl.h>
#include <signal.h>
#include <errno.h>
#include <pwd.h>
#include <grp.h>
#include "libsmooth.h"
#include "setuid.h"

#define BUFFER_SIZE 1024

#define MAX_OPTIONS 16

/* Copies the configuration file from path to out and replaces every line
 * that sets one of the given options (e.g. "Port 222" replaces any line
 * starting with "Port ") */
static int write_config(const char* path, FILE* out, const char** options) {
	char* line = NULL;
	size_t size = 0;
	ssize_t length;
	int newline, r = 0;

	FILE* in = fopen(path, "r");
	if (!in) {
		perror(path);
		return 1;
	}

	while ((length = getline(&line, &size, in)) != -1) {
		// Strip the newline
		newline = (length > 0 && line[length - 1] == '\n');
		if (newline)
			line[length - 1] = '\0';

		const char* replacement = NULL;

		for (const char** option = options; *option; option++) {
			// The option name including the following space
			size_t l = strcspn(*option, " ") + 1;

			if (strncmp(line, *option, l) == 0) {
				replacement = *option;
				break;
			}
		}

		fputs(replacement ? replacement : line, out);

		if (newline)
			fputc('\n', out);
	}

	if (ferror(in) || ferror(out))
		r = 1;

	free(line);
	fclose(in);

	return r;
}

/* Rewrites path replacing the first occurrence of search in every line by
 * replace (like sed 's/search/replace/') and makes the file owned by
 * nobody:nobody */
static int disable_setting(const char* path, const char* search, const char* replace) {
	char tmp[STRING_SIZE];
	char* line = NULL;
	size_t size = 0;
	int r = 0;

	snprintf(tmp, sizeof(tmp), "%s2", path);

	FILE* in = fopen(path, "r");
	if (!in) {
		perror(path);
		return 1;
	}

	FILE* out = fopen(tmp, "w");
	if (!out) {
		perror(tmp);
		fclose(in);
		return 1;
	}

	while (getline(&line, &size, in) != -1) {
		char* match = strstr(line, search);

		if (match) {
			fwrite(line, 1, match - line, out);
			fputs(replace, out);
			fputs(match + strlen(search), out);
		} else {
			fputs(line, out);
		}
	}

	if (ferror(in))
		r = 1;

	free(line);
	fclose(in);

	if (fclose(out))
		r = 1;

	if (r == 0 && rename(tmp, path)) {
		perror(path);
		r = 1;
	}

	if (r)
		unlink(tmp);

	struct passwd* pw = getpwnam("nobody");
	struct group* gr = getgrnam("nobody");

	if (pw && gr && chown(path, pw->pw_uid, gr->gr_gid))
		perror(path);

	return r;
}

int main(int argc, char *argv[])
{
	if (argc < 2) {
				int fd, config_fd, rc, pid;
				char buffer[STRING_SIZE];
				const char* options[MAX_OPTIONS];
				unsigned int i = 0;
				struct keyvalue *kv = NULL;
				FILE* config;

				if (!(initsetuid()))
						exit(1);

				kv = initkeyvalues();
				if (!readkeyvalues(kv, CONFIG_ROOT "/remote/settings")){
						fprintf(stderr, "Cannot read remote access settings\n");
						exit(1);
				}

				/* By using O_CREAT with O_EXCL open() will fail if the file already exists,
				* this prevents 2 copies of sshctrl both trying to edit the config file
				* at once. It also prevents race conditions, but these shouldn't be
				* possible as /etc/ssh/ should only be writable by root anyhow
				*/

				if ((config_fd = open( "/etc/ssh/sshd_config.new", O_WRONLY|O_CREAT|O_EXCL, 0644 )) == -1 ){
						perror("Unable to open new config file");
						freekeyvalues(kv);
						exit(1);
				}

				options[i++] = "Protocol 2";

				if(findkey(kv, "ENABLE_SSH_KEYS", buffer) && !strcmp(buffer,"off")) {
						options[i++] = "RSAAuthentication no";
						options[i++] = "PubkeyAuthentication no";
				} else {
						options[i++] = "RSAAuthentication yes";
						options[i++] = "PubkeyAuthentication yes";
				}

				if(findkey(kv, "ENABLE_SSH_PASSWORDS", buffer) && !strcmp(buffer,"off"))
						options[i++] = "PasswordAuthentication no";
				else
						options[i++] = "PasswordAuthentication yes";

				if(findkey(kv, "ENABLE_SSH_PORTFW", buffer) && !strcmp(buffer,"on")) {
						options[i++] = "AllowTcpForwarding yes";
						options[i++] = "PermitOpen any";
				} else {
						options[i++] = "AllowTcpForwarding no";
						options[i++] = "PermitOpen none";
				}

				if(findkey(kv, "SSH_PORT", buffer) && !strcmp(buffer,"on"))
						options[i++] = "Port 22";
				else
						options[i++] = "Port 222";

				if(findkey(kv, "SSH_AGENT_FORWARDING", buffer) && !strcmp(buffer,"on"))
						options[i++] = "AllowAgentForwarding yes";
				else
						options[i++] = "AllowAgentForwarding no";

				options[i] = NULL;

				freekeyvalues(kv);

				if (!(config = fdopen(config_fd, "w"))) {
						perror("Unable to open new config file");
						close(config_fd);
						unlink("/etc/ssh/sshd_config.new");
						exit(1);
				}

				rc = write_config("/etc/ssh/sshd_config", config, options);

				if (fclose(config) || rc) {
						fprintf(stderr, "Unable to write new config file\n");
						unlink("/etc/ssh/sshd_config.new");
						exit(1);
				}
				if (rename("/etc/ssh/sshd_config.new","/etc/ssh/sshd_config") != 0){
						perror("Unable to replace old config file");
						unlink("/etc/ssh/sshd_config.new");
						exit(1);
				}

				memset(buffer, 0, STRING_SIZE);

				if ((fd = open("/var/run/sshd.pid", O_RDONLY)) != -1){
						if (read(fd, buffer, STRING_SIZE - 1) == -1)
								fprintf(stderr, "Couldn't read from pid file\n");
						else{
								pid = atoi(buffer);
								if (pid <= 1)
										fprintf(stderr, "Bad pid value\n");
								else{
										if (kill(pid, SIGTERM) == -1)
												fprintf(stderr, "Unable to send SIGTERM\n");
										else
												unlink("/var/run/sshd.pid");
										}
								}
						close(fd);
				}
				else{
						if (errno != ENOENT){
								perror("Unable to open pid file");
								exit(1);
						}
				}

				if ((fd = open(CONFIG_ROOT "/remote/enablessh", O_RDONLY)) != -1){
						close(fd);
						run("/usr/sbin/sshd", NULL);
				}

				return 0;
	}
	else if (strcmp(argv[1], "tempstart") == 0) {
		if (!is_valid_argument_num(argv[2])) {
			fprintf(stderr, "Invalid time '%s'\n", argv[2]);
			exit(2);
		}

				run("/usr/local/bin/sshctrl", NULL);
				sleep(5);
				unlink("/var/ipfire/remote/enablessh");
				disable_setting("/var/ipfire/remote/settings", "ENABLE_SSH=on", "ENABLE_SSH=off");

				// Restart sshctrl in the background after the given time
				pid_t child = fork();
				if (child == 0) {
						char* args[] = { "/usr/local/bin/sshctrl", NULL };

						setsid();
						sleep(strtoul(argv[2], NULL, 10));

						execve(args[0], args, trusted_env);
						_exit(127);
				} else if (child < 0) {
						perror("fork");
						exit(1);
				}
	}
}
