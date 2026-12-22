/* SmoothWall helper program - header file
 *
 * This program is distributed under the terms of the GNU General Public
 * Licence.  See the file COPYING for details.
 * Simple header file for all setuid progs.
 *
 */

#ifndef SETUID_H
#define SETUID_H 1

#include <stdlib.h>
#include <sys/types.h>

/* As nothing in setuid.c uses STRING_SIZE specifically there's no real reason
 * to redefine it if it already is set */
#ifndef STRING_SIZE
#define STRING_SIZE 1024
#endif

#ifndef CONFIG_ROOT
#define CONFIG_ROOT "/var/ipfire"
#endif

#ifndef SNAME
#define SNAME "SNAME to be filled"
#endif

extern char * trusted_env[4];

#define RUN_DISCARD_STDOUT	(1 << 0)
#define RUN_DISCARD_STDERR	(1 << 1)
#define RUN_DISCARD_OUTPUT	(RUN_DISCARD_STDOUT|RUN_DISCARD_STDERR)

int run(char* command, char** argv);
int run_quiet(char* command, char** argv, int flags);
int run_output(char* command, char** argv, const char* output);
int run_unprivileged(char* command, char** argv, uid_t uid, gid_t gid);
void unlink_glob(const char* pattern);
int run_initscript(const char* name, char* action, int flags);
int iptables(int flags, ...);
int replace_symlink(const char* target, const char* path);
int concat_files(const char* output, const char** inputs);
int set_owner_and_mode(const char* path, const char* user, const char* group, mode_t mode);
int chown_recursive(const char* path, const char* user, const char* group);
int initsetuid(void);

int is_valid_argument_alnum(const char* arg);
int is_valid_argument_num(const char* arg);
int is_valid_username(const char* name);

/* Compatibility for the local copy of strlcat,
 * which has been removed. */
#define strlcat(src, dst, size) strncat(src, dst, size)

#endif
