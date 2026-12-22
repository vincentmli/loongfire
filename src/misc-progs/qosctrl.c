/* This file is part of the IPFire Firewall.
 *
 * This program is distributed under the terms of the GNU General Public
 * Licence.  See the file COPYING for details.
 *
 */

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <fcntl.h>
#include <sys/stat.h>
#include "setuid.h"
#include "libsmooth.h"

#define QOS_SH "/var/ipfire/qos/bin/qos.sh"

static int qos_sh(char* action) {
	// qos.sh has no valid shebang line, so launch it with bash
	char* argv[] = { QOS_SH, action, NULL };

	return run("/bin/bash", argv);
}

int main(int argc, char *argv[]) {
	struct keyvalue* kv = NULL;
        int fd = -1;
	int r = 0;

        if (!(initsetuid()))
                exit(1);

        if (argc < 2) {
                fprintf(stderr, "\nNo argument given.\n\nqosctrl (start|stop|restart|status|generate)\n\n");
                exit(1);
        }

        if (strcmp(argv[1], "generate") == 0) {
		kv = initkeyvalues();
		if (!readkeyvalues(kv, CONFIG_ROOT "/qos/settings")) {
			fprintf(stderr, "Cannot read QoS settings\n");
			r = 1;
			goto END;
		}

		char enabled[STRING_SIZE];
		if (!findkey(kv, "ENABLED", enabled))
			strcpy(enabled, "off");

		if (strcmp(enabled, "on") == 0) {
			char* args[] = { "/var/ipfire/qos/bin/makeqosscripts.pl", NULL };

			run_output("/usr/bin/perl", args, QOS_SH);
		} else
			unlink(QOS_SH);
        }

        if ((fd = open(QOS_SH, O_RDONLY)) != -1) {
                close(fd);
        } else {
                // If there is no qos.sh do nothing.
                goto END;
        }

        chmod(QOS_SH, 0755);
        if (strcmp(argv[1], "start") == 0) {
                qos_sh("start");
        } else if (strcmp(argv[1], "stop") == 0) {
                qos_sh("clear");
        } else if (strcmp(argv[1], "status") == 0) {
                qos_sh("status");
        } else if (strcmp(argv[1], "restart") == 0) {
                qos_sh("restart");
        } else {
                if (strcmp(argv[1], "generate") == 0) {exit(0);}
                fprintf(stderr, "\nBad argument given.\n\nqosctrl (start|stop|restart|status|generate)\n\n");
                exit(1);
        }

END:
	if (kv)
		freekeyvalues(kv);

        return r;
}
