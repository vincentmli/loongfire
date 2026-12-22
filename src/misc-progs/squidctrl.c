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
#include <glob.h>
#include "setuid.h"

int main(int argc, char *argv[]) {

	if (!(initsetuid()))
		exit(1);

	if (argc < 2) {
		fprintf(stderr, "\nNo argument given.\n\nsquidctrl (start|stop|restart|flush|reconfigure)\n\n");
		exit(1);
	}

	if (strcmp(argv[1], "start") == 0) {
		run_initscript("squid", "start", 0);
	} else if (strcmp(argv[1], "stop") == 0) {
		run_initscript("squid", "stop", 0);
	} else if (strcmp(argv[1], "restart") == 0) {
		run_initscript("squid", "restart", 0);
	} else if (strcmp(argv[1], "reconfigure") == 0) {
		run_initscript("squid", "reconfigure", 0);
	} else if (strcmp(argv[1], "flush") == 0) {
		run_initscript("squid", "flush", 0);
	} else if (strcmp(argv[1], "enable") == 0) {
		unlink("/etc/rc.d/rc0.d/K00squid");
		symlink("../init.d/squid", "/etc/rc.d/rc0.d/K00squid");
		unlink("/etc/rc.d/rc6.d/K00squid");
		symlink("../init.d/squid", "/etc/rc.d/rc6.d/K00squid");
	} else if (strcmp(argv[1], "disable") == 0) {
		unlink_glob("/etc/rc.d/rc*.d/*squid");
	} else {
		fprintf(stderr, "\nBad argument given.\n\nsquidctrl (start|stop|restart|flush|reconfigure|setperms)\n\n");
		exit(1);
	}

	return 0;
}
