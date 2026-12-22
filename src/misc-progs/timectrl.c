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

static void remove_symlinks(void) {
	unlink_glob("/etc/rc.d/rc*.d/*ntpd");
}

int main(int argc, char *argv[]) {

	if (!(initsetuid()))
		exit(1);

	if (argc < 2) {
		fprintf(stderr, "\nNo argument given.\n\ntimectrl (start|stop|restart)\n\n");
		exit(1);
	}

	char* start[] = { "start", NULL };
	char* stop[] = { "stop", NULL };
	char* restart[] = { "restart", NULL };

	if (strcmp(argv[1], "start") == 0) {
		run("/etc/rc.d/init.d/ntp", start);
	} else if (strcmp(argv[1], "stop") == 0) {
		run("/etc/rc.d/init.d/ntp", stop);
	} else if (strcmp(argv[1], "restart") == 0) {
		run("/etc/rc.d/init.d/ntp", restart);
	} else if (strcmp(argv[1], "enable") == 0) {
		replace_symlink("../init.d/ntp", "/etc/rc.d/rc3.d/S26ntpd");
		replace_symlink("../init.d/ntp", "/etc/rc.d/rc0.d/K46ntpd");
		replace_symlink("../init.d/ntp", "/etc/rc.d/rc6.d/K46ntpd");
		run("/etc/rc.d/init.d/ntp", start);
	} else if (strcmp(argv[1], "disable") == 0) {
		run("/etc/rc.d/init.d/ntp", stop);
		remove_symlinks();
	} else {
		fprintf(stderr, "\nBad argument given.\n\ntimectrl (start|stop|restart)\n\n");
		exit(1);
	}

	return 0;
}
