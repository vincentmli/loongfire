/* IPFire helper program - rebuildroutes
 *
 * This program is distributed under the terms of the GNU General Public
 * Licence.  See the file COPYING for details.
 */

#include "libsmooth.h"
#include "setuid.h"

int main(int argc, char *argv[]) {
	if (!(initsetuid()))
		exit(1);

	char* args[] = { "start", NULL };

	run_quiet("/etc/init.d/static-routes", args, RUN_DISCARD_OUTPUT);

	return 0;
}
