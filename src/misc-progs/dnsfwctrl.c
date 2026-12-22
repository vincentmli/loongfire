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
		fprintf(stderr, "\nNo argument given.\n\ndnsfwctrl (start|stop|restart|sync|clear|status|custom-sync|custom-reload|custom-clear|custom-status)\n\n");
		exit(1);
	}

	if (strcmp(argv[1], "start") == 0) {
		run_initscript("dnsfw", "start", 0);
	} else if (strcmp(argv[1], "stop") == 0) {
		run_initscript("dnsfw", "stop", 0);
	} else if (strcmp(argv[1], "restart") == 0) {
		run_initscript("dnsfw", "restart", 0);
	} else if (strcmp(argv[1], "clear") == 0) {
		// Clear both blocklist and custom map
		char* blocklist_args[] = { "/sys/fs/bpf/dns-fw/dns_fw_blocklist", "clear", NULL };
		char* custom_args[] = { "/sys/fs/bpf/dns-fw/dns_fw_custom_map", "custom-clear", NULL };
		run("/usr/sbin/dns_fw", blocklist_args);
		run("/usr/sbin/dns_fw", custom_args);
	} else if (strcmp(argv[1], "sync") == 0) {
		run_initscript("dnsfw", "sync", 0);
	} else if (strcmp(argv[1], "status") == 0) {
		run_initscript("dnsfw", "status", 0);
	} else if (strcmp(argv[1], "custom-sync") == 0) {
		run_initscript("dnsfw", "custom-sync", 0);
	} else if (strcmp(argv[1], "custom-reload") == 0) {
		run_initscript("dnsfw", "custom-reload", 0);
	} else if (strcmp(argv[1], "custom-clear") == 0) {
		run_initscript("dnsfw", "custom-clear", 0);
	} else if (strcmp(argv[1], "custom-status") == 0) {
		run_initscript("dnsfw", "custom-status", 0);
	} else {
		fprintf(stderr, "\nBad argument given.\n\ndnsfwctrl (start|stop|restart|clear|sync|status|custom-sync|custom-reload|custom-clear|custom-status)\n\n");
		exit(1);
	}

	return 0;
}
