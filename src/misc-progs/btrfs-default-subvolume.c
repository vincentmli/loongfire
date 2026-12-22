/* This file is part of the IPFire Firewall.
*
* This program is distributed under the terms of the GNU General Public
* Licence.  See the file COPYING for details.
*
*/

#include <stdlib.h>
#include <stdio.h>

#include <btrfsutil.h>

int main () {
	int ret;
	uint64_t id;
	char* path = NULL;
	const char* root = "/";

	// Get the current set default subvolume ID of the root filesystem.
	ret = btrfs_util_get_default_subvolume(root, &id);
	if (ret != BTRFS_UTIL_OK) {
		fprintf(stderr, "Could not get default subvolume. %s\n",
				btrfs_util_strerror(ret));
		goto ERROR;
	}

	// Grab the path of the omited ID
	ret = btrfs_util_subvolume_path(root, id, &path);
	if (ret != BTRFS_UTIL_OK) {
		fprintf(stderr, "Could not get path of default subvolume. %s\n",
				btrfs_util_strerror(ret));
		goto ERROR;
	}

	// Format absolute path and print it to the console.
	printf("%s%s\n", root, path);

ERROR:
	return (ret == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
