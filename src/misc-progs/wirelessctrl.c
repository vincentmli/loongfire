/* IPCop helper program - wirelessctrl
 *
 * This program is distributed under the terms of the GNU General Public
 * Licence.  See the file COPYING for details.
 *
 * (c) Alan Hourihane, 2003
 *
 */

#include "libsmooth.h"
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <string.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <signal.h>
#include <errno.h>
#include <stdarg.h>

#include "setuid.h"
#include "netutil.h"

FILE *fd = NULL;
char blue_dev[STRING_SIZE] = "";

/*
	Runs iptables with the given arguments which must be terminated by NULL
*/
void exithandler(void) {
	/* added comment mark to the drop rules to be able to collect the bytes by telemetryd */
	if (strlen(blue_dev) > 0) {
		iptables(0, "-A", "WIRELESSINPUT", "-i", blue_dev, "-j", "DROP", "-m", "comment", "--comment", "DROP_Wirelessinput", NULL);
		iptables(0, "-A", "WIRELESSFORWARD", "-i", blue_dev, "-j", "DROP", "-m", "comment", "--comment", "DROP_Wirelessforward", NULL);
	}

	if (fd)
		fclose(fd);
}

int main(void) {
	char buffer[STRING_SIZE];
	char *index, *ipaddress, *macaddress, *enabled;
	struct keyvalue *kv = NULL;
	struct keyvalue* captive_settings = NULL;

	if (!(initsetuid()))
		exit(1);

	/* flush wireless iptables */
	iptables(RUN_DISCARD_OUTPUT, "-F", "WIRELESSINPUT", NULL);
	iptables(RUN_DISCARD_OUTPUT, "-F", "WIRELESSFORWARD", NULL);

	memset(buffer, 0, STRING_SIZE);

	/* Init the keyvalue structure */
	kv=initkeyvalues();

	/* Read in the current values */
	if (!readkeyvalues(kv, CONFIG_ROOT "/ethernet/settings")) {
		fprintf(stderr, "Cannot read ethernet settings\n");
		exit(1);
	}

	/* Read in the firewall values */
	if (!readkeyvalues(kv, CONFIG_ROOT "/optionsfw/settings")) {
		fprintf(stderr, "Cannot read optionsfw settings\n");
		exit(1);
	}

	// Read captive portal settings
	captive_settings = initkeyvalues();
	if (!readkeyvalues(captive_settings, CONFIG_ROOT "/captive/settings")) {
		fprintf(stderr, "Could not read captive portal settings\n");
		exit(1);
	}

	/* Get the BLUE interface details */
	if (findkey(kv, "BLUE_DEV", blue_dev) > 0) {
		if ((strlen(blue_dev) > 0) && !VALID_DEVICE(blue_dev)) {
			fprintf(stderr, "Bad BLUE_DEV: %s\n", blue_dev);
			exit(1);
		}
	}

	if (strlen(blue_dev) == 0) {
		exit(0);
	}

	// Check if the captive portal is enabled on blue. If so, we will
	// just keep the chains flushed and do not add any rules.
	char captive_enabled[STRING_SIZE];
	if (findkey(captive_settings, "ENABLE_BLUE", captive_enabled) > 0) {
		if (strcmp(captive_enabled, "on") == 0) {
			return 0;
		}
	}

	if ((fd = fopen(CONFIG_ROOT "/wireless/nodrop", "r")))
		return 0;

	/* register exit handler to ensure the block rule is always present */
	atexit(exithandler);

	if (!(fd = fopen(CONFIG_ROOT "/wireless/config", "r"))) {
		exit(0);
	}

	/* restrict blue access tp the proxy port */
	if (findkey(kv, "DROPPROXY", buffer) && strcmp(buffer, "on") == 0) {
		/* Read the proxy values */
		if (!readkeyvalues(kv, CONFIG_ROOT "/proxy/settings") || !(findkey(kv, "PROXY_PORT", buffer))) {
			fprintf(stderr, "Cannot read proxy settings\n");
			exit(1);
		}

		iptables(0, "-A", "WIRELESSFORWARD", "-i", blue_dev, "-p", "tcp", "!", "--dport", buffer, "-j", "DROP", "-m", "comment", "--comment", "DROP_Wirelessforward", NULL);
		iptables(0, "-A", "WIRELESSINPUT", "-i", blue_dev, "-p", "tcp", "!", "--dport", buffer, "-j", "DROP", "-m", "comment", "--comment", "DROP_Wirelessinput", NULL);
	}

	/* not allow blue to acces a samba server running on local fire*/
	if (findkey(kv, "DROPSAMBA", buffer) && strcmp(buffer, "on") == 0) {
		iptables(0, "-A", "WIRELESSFORWARD", "-i", blue_dev, "-p", "tcp", "-m", "multiport", "--ports", "135,137,138,139,445,1025", "-j", "DROP", "-m", "comment", "--comment", "DROP_Wirelessforward", NULL);
		iptables(0, "-A", "WIRELESSINPUT", "-i", blue_dev, "-p", "tcp", "-m", "multiport", "--ports", "135,137,138,139,445,1025", "-j", "DROP", "-m", "comment", "--comment", "DROP_Wirelessinput", NULL);
		iptables(0, "-A", "WIRELESSFORWARD", "-i", blue_dev, "-p", "udp", "-m", "multiport", "--ports", "135,137,138,139,445,1025", "-j", "DROP", "-m", "comment", "--comment", "DROP_Wirelessforward", NULL);
		iptables(0, "-A", "WIRELESSINPUT", "-i", blue_dev, "-p", "udp", "-m", "multiport", "--ports", "135,137,138,139,445,1025", "-j", "DROP", "-m", "comment", "--comment", "DROP_Wirelessinput", NULL);
	}

	while (fgets(buffer, STRING_SIZE, fd)) {
		buffer[strlen(buffer) - 1] = 0;

		index = strtok(buffer, ",");
		ipaddress = strtok(NULL, ",");
		macaddress = strtok(NULL, ",");
		enabled = strtok(NULL, ",");

		if (strcmp(enabled, "on") == 0) {
			/* both specified, added security */
			if ((strlen(macaddress) == 17) && (VALID_IP_AND_MASK(ipaddress))) {
				iptables(0, "-A", "WIRELESSINPUT", "-m", "mac", "--mac-source", macaddress, "-s", ipaddress, "-i", blue_dev, "-j", "RETURN", NULL);
				iptables(0, "-A", "WIRELESSFORWARD", "-m", "mac", "--mac-source", macaddress, "-s", ipaddress, "-i", blue_dev, "-j", "RETURN", NULL);
			} else {
				/* correctly formed mac address is 17 chars */
				if (strlen(macaddress) == 17) {
					iptables(0, "-A", "WIRELESSINPUT", "-m", "mac", "--mac-source", macaddress, "-i", blue_dev, "-j", "RETURN", NULL);
					iptables(0, "-A", "WIRELESSFORWARD", "-m", "mac", "--mac-source", macaddress, "-i", blue_dev, "-j", "RETURN", NULL);
				}

				if (VALID_IP_AND_MASK(ipaddress)) {
					iptables(0, "-A", "WIRELESSINPUT", "-s", ipaddress, "-i", blue_dev, "-j", "RETURN", NULL);
					iptables(0, "-A", "WIRELESSFORWARD", "-s", ipaddress, "-i", blue_dev, "-j", "RETURN", NULL);
				}
			}
		}
	}

	/* with this rule you can disable the logging of the dropped wireless input packets*/
	if (findkey(kv, "DROPWIRELESSINPUT", buffer) && strcmp(buffer, "on") == 0) {
		iptables(0, "-A", "WIRELESSINPUT", "-i", blue_dev, "-j", "LOG", "--log-prefix", "DROP_Wirelessinput ", NULL);
	}

	/* with this rule you can disable the logging of the dropped wireless forward packets*/
	if (findkey(kv, "DROPWIRELESSFORWARD", buffer) && strcmp(buffer, "on") == 0) {
		iptables(0, "-A", "WIRELESSFORWARD", "-i", blue_dev, "-j", "LOG", "--log-prefix", "DROP_Wirelessforward ", NULL);
	}

	return 0;
}
