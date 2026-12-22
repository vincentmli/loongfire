/* This file is part of the IPFire Firewall.
 *
 * This program is distributed under the terms of the GNU General Public
 * Licence.  See the file COPYING for details.
 *
 */

#define _GNU_SOURCE
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <fcntl.h>
#include <ftw.h>
#include <glob.h>
#include <grp.h>
#include <pwd.h>
#include "setuid.h"

int main(int argc, char *argv[]) {

	if (!(initsetuid()))
		exit(1);

	if (argc < 2) {
		fprintf(stderr, "\nNo argument given.\n\nsuricatactrl (start|stop|restart|reload)\n\n");
		exit(1);
	}

	if (strcmp(argv[1], "start") == 0) {
		run_initscript("suricata", "start", 0);
	} else if (strcmp(argv[1], "stop") == 0) {
		run_initscript("suricata", "stop", 0);
	} else if (strcmp(argv[1], "restart") == 0) {
		run_initscript("suricata", "restart", 0);
	} else if (strcmp(argv[1], "reload") == 0) {
		run_initscript("suricata", "reload", 0);
	} else if (strcmp(argv[1], "fix-rules-dir") == 0) {
		chown_recursive("/var/lib/suricata", "nobody", "nobody");
	} else if (strcmp(argv[1], "cron") == 0) {
		if (argc < 3) {
			fprintf(stderr, "\nNo argument given.\n\nsuricatactrl cron (off|daily|weekly)\n\n");
			exit(1);
		}

			unlink_glob("/etc/fcron.*/suricata");
		if (strcmp(argv[2], "off") == 0) {
			return(1);
		} else if (strcmp(argv[2], "daily") == 0){
                        symlink("/usr/local/bin/update-ids-ruleset", "/etc/fcron.daily/suricata");
                } else if (strcmp(argv[2], "weekly") == 0){
                        symlink("/usr/local/bin/update-ids-ruleset", "/etc/fcron.weekly/suricata");
                } else{
                        printf("invalid parameter(s)\n");
                return(1);
                }
	} else {
		fprintf(stderr, "\nBad argument given.\n\nsuricatactrl (start|stop|restart|reload)\n\n");
		exit(1);
	}

	return 0;
}
