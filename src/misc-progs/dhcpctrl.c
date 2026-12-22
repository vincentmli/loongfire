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
		fprintf(stderr, "\nNo argument given.\n\ndhcpctrl (start|stop|restart|reload)\n\n");
		exit(1);
	}

	if (strcmp(argv[1], "start") == 0) {
		run_initscript("dhcp", "start", 0);
	} else if (strcmp(argv[1], "stop") == 0) {
		run_initscript("dhcp", "stop", 0);
	} else if (strcmp(argv[1], "restart") == 0) {
		run_initscript("dhcp", "restart", 0);
	} else if (strcmp(argv[1], "reload") == 0) {
		run_initscript("dhcp", "reload", 0);
	} else if (strcmp(argv[1], "enable") == 0) {
		unlink("/etc/rc.d/rc3.d/S30dhcp");
		symlink("../init.d/dhcp", "/etc/rc.d/rc3.d/S30dhcp");
		unlink("/etc/rc.d/rc0.d/K30dhcp");
		symlink("../init.d/dhcp", "/etc/rc.d/rc0.d/K30dhcp");
		unlink("/etc/rc.d/rc6.d/K30dhcp");
		symlink("../init.d/dhcp", "/etc/rc.d/rc6.d/K30dhcp");
	} else if (strcmp(argv[1], "disable") == 0) {
		unlink_glob("/etc/rc.d/rc*.d/*dhcp");
	} else {
		fprintf(stderr, "\nBad argument given.\n\ndhcpctrl (start|stop|restart|reload)\n\n");
		exit(1);
	}

	return 0;
}
