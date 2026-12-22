/* This file is part of the LoongFire Firewall.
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
#include "setuid.h"

int main(int argc, char *argv[]) {

	if (!(initsetuid()))
		exit(1);

	if (argc < 2) {
		fprintf(stderr, "\nNo argument given.\n\nxdpipblocklistctrl (start|stop|restart)\n\n");
		exit(1);
	}

	if (strcmp(argv[1], "start") == 0) {
		run_initscript("xdpipblocklist", "start", 0);
	} else if (strcmp(argv[1], "stop") == 0) {
		run_initscript("xdpipblocklist", "stop", 0);
	} else if (strcmp(argv[1], "restart") == 0) {
		run_initscript("xdpipblocklist", "restart", 0);
	} else if (strcmp(argv[1], "clear") == 0) {
		char* args[] = { "clear", NULL };
		run("/usr/sbin/xdp_ipblocklist", args);
	} else if (strcmp(argv[1], "status") == 0) {
		run_initscript("xdpipblocklist", "status", 0);
	} else {
		fprintf(stderr, "\nBad argument given.\n\nxdpipblocklistctrl (start|stop|restart|status)\n\n");
		exit(1);
	}

	return 0;
}
