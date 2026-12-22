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
		fprintf(stderr, "\nNo argument given.\n\nclamavctrl (start|stop|restart)\n\n");
		exit(1);
	}

	if (strcmp(argv[1], "start") == 0) {
		run_initscript("clamav", "start", 0);
	} else if (strcmp(argv[1], "stop") == 0) {
		run_initscript("clamav", "stop", 0);
	} else if (strcmp(argv[1], "restart") == 0) {
		run_initscript("clamav", "restart", 0);
	} else if (strcmp(argv[1], "enable") == 0) {
		unlink("/etc/rc.d/rc3.d/S33clamav");
		symlink("../init.d/clamav", "/etc/rc.d/rc3.d/S33clamav");
		unlink("/etc/rc.d/rc0.d/K67clamav");
		symlink("../init.d/clamav", "/etc/rc.d/rc0.d/K67clamav");
		unlink("/etc/rc.d/rc6.d/K67clamav");
		symlink("../init.d/clamav", "/etc/rc.d/rc6.d/K67clamav");
		run_initscript("clamav", "start", 0);
	} else if (strcmp(argv[1], "disable") == 0) {
		run_initscript("clamav", "stop", 0);
		unlink_glob("/etc/rc.d/rc*.d/*clamav");
	} else {
		fprintf(stderr, "\nBad argument given.\n\nclamavctrl (start|stop|restart)\n\n");
		exit(1);
	}

	return 0;
}
