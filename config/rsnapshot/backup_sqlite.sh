#!/bin/bash
set -e
set -u
#set -x

##############################################################################
# backup_sqlite.sh
#
# http://www.rsnapshot.org/
#
# This is a simple shell script to backup a sqlite database with rsnapshot.
#
# This script simply needs to dump a file into the current working directory.
# rsnapshot handles everything else.
#
# The assumption is that this will be invoked from rsnapshot.
# See:
#	https://rsnapshot.org/rsnapshot/docs/docbook/rest.html#backup-script
#
#	Please remember that these backup scripts will be invoked as the user 
#	running rsnapshot. Make sure your backup scripts are owned by root, 
#	and not writable by anyone else. 
#	If you fail to do this, anyone with write access to these backup scripts
#	will be able to put commands in them that will be run as the root user. 
#	If they are malicious, they could take over your server.
#
#		chown root:root backup_sqlite.sh
#		chmod 700 backup_sqlite.sh
#
##############################################################################

umask 0077

# backup the database
#
# The names of the files are not under our control, so they must never be put
# into the script that is run for each of them. They are passed as an argument
# instead. The name of the backup is also read by sqlite3 and split at spaces
# and quotes, so everything but a few safe characters is replaced.
/bin/find /var -type f -iname '*.db' -exec /bin/bash -c '
	db="${1}"

	name="$(/usr/bin/basename "${db}")"
	name="${name//[^A-Za-z0-9._-]/_}"

	/usr/bin/file --brief -- "${db}" | /bin/grep -q "SQLite 3" && \
		/usr/bin/sqlite3 "${db}" ".backup ${name}"
' backup_sqlite {} \;

# make the backup readable only by root
#/bin/chmod 600 filename.db

exit
