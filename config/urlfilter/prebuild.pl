#!/usr/bin/perl
#
# This code is distributed under the terms of the GPL
#
# (c) written from scratch
#

require "/var/ipfire/general-functions.pl";

$dbdir="/var/ipfire/urlfilter/blacklists";

system("/usr/bin/squidGuard", "-C", "all");

system("/bin/chown", "-R", "nobody:nobody", $dbdir);

&General::set_blacklist_permissions($dbdir);
