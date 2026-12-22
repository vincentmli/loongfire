#!/usr/bin/perl -w
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2007-2025   IPFire Team   <info@ipfire.org>                   #
#                                                                             #
# This program is free software: you can redistribute it and/or modify        #
# it under the terms of the GNU General Public License as published by        #
# the Free Software Foundation, either version 3 of the License, or           #
# (at your option) any later version.                                         #
#                                                                             #
# This program is distributed in the hope that it will be useful,             #
# but WITHOUT ANY WARRANTY; without even the implied warranty of              #
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the               #
# GNU General Public License for more details.                                #
#                                                                             #
# You should have received a copy of the GNU General Public License           #
# along with this program.  If not, see <http://www.gnu.org/licenses/>.       #
#                                                                             #
###############################################################################

require "/opt/pakfire/etc/pakfire.conf";
require "/var/ipfire/general-functions.pl";
require "${General::swroot}/filesystem-functions.pl";

use File::Basename;
use File::Copy;
use Fcntl qw(:flock);
use Time::HiRes;
use LWP::UserAgent;
use HTTP::Response;
use HTTP::Headers;
use HTTP::Message;
use HTTP::Request;
use Net::Ping;
use URI;


package Pakfire;

my @VALID_KEY_FINGERPRINTS = (
	# 2022
	"98448779295007D302A91E32A551AE95C8DCE211",
	# 2018
	"3ECA8AA4478208B924BB96206FEF7A8ED713594B",
);

# A small color-hash :D
our %color;
	$color{'normal'}      = "\033[0m";
	$color{'black'}       = "\033[0;30m";
	$color{'darkgrey'}    = "\033[1;30m";
	$color{'blue'}        = "\033[0;34m";
	$color{'lightblue'}   = "\033[1;34m";
	$color{'green'}       = "\033[0;32m";
	$color{'lightgreen'}  = "\033[1;32m";
	$color{'cyan'}        = "\033[0;36m";
	$color{'lightcyan'}   = "\033[1;36m";
	$color{'red'}         = "\033[0;31m";
	$color{'lightred'}    = "\033[1;31m";
	$color{'purple'}      = "\033[0;35m";
	$color{'lightpurple'} = "\033[1;35m";
	$color{'brown'}       = "\033[0;33m";
	$color{'lightgrey'}   = "\033[0;37m";
	$color{'yellow'}      = "\033[1;33m";
	$color{'white'}       = "\033[1;37m";
our $enable_colors = 1;

my $download_fh;
my $download_size;
my $download_error;
my $download_offset;
my $download_min_speed;
my $download_too_slow;
my $download_window_start;
my $download_window_size;
my $total_size;
my $bfile;
my $has_snapshots;
my $root_is_read_only;

# Snapshot settings.
my $create_pre_snapshots = "True";
my $create_post_snapshots = "True";

my %pakfiresettings = ();
&General::readhash("${General::swroot}/pakfire/settings", \%pakfiresettings);

# Snapshots are being created unless they have been disabled
if (($pakfiresettings{'SNAPSHOTS'} // "on") eq "off") {
	$create_pre_snapshots = "False";
	$create_post_snapshots = "False";
}

# Make version
$Conf::version = &make_version();

# Pakfire lock file.
our $lockfile = "/run/pakfire.lock";

# Always keep this much space free on disk (in bytes)
our $space_reserve = 64 * 1024 * 1024;

# Downloads that are slower than this (in bytes per second) are moved to another mirror
our $min_download_speed = 128 * 1024;

# The download speed is measured over this many seconds
our $download_speed_interval = 15;

sub is_locked {
	### This subroutine returns 1 if a running instance of pakfire holds the lock.
	#   A lockfile that has been left behind by a killed instance is ignored.
	open(my $fh, "<", "$lockfile") or return 0;

	# We can't get a shared lock while pakfire is holding its exclusive lock
	my $locked = !flock($fh, Fcntl::LOCK_SH | Fcntl::LOCK_NB);
	close($fh);

	return $locked ? 1 : 0;
}

# Snapshots are only supported on systems with the new layout of BTRFS.
$has_snapshots = &Filesystem::has_snapshots();

# Check if the root filesystem is a read-only snapshot, which only systems
# that support snapshots can be
if ($has_snapshots) {
	# Get active subvolume.
        my $active_subvol = &Filesystem::btrfs_get_active_subvolume();

	# Check if the active subvolume is in read-only mode.
	if (&Filesystem::btrfs_is_subvolume_read_only($active_subvol)) {
		# Set the read-only value to "True".
		$root_is_read_only = "True";
	}
}

# Returns true if the root filesystem is a read-only BTRFS snapshot.
sub root_is_read_only {
	return $root_is_read_only;
}

sub message {
	my $message = shift;

	logger("$message");
	if ( $enable_colors == 1 ) {
		if ("$message" =~ /ERROR/) {
			$message = "$color{'red'}$message$color{'normal'}";
		} elsif ("$message" =~ /INFO/) {
			$message = "$color{'cyan'}$message$color{'normal'}";
		} elsif ("$message" =~ /WARN/) {
			$message = "$color{'yellow'}$message$color{'normal'}";
		} elsif ("$message" =~ /RESV/) {
			$message = "$color{'purple'}$message$color{'normal'}";
		} elsif ("$message" =~ /INST/) {
			$message = "$color{'green'}$message$color{'normal'}";
		} elsif ("$message" =~ /REMV/) {
			$message = "$color{'lightred'}$message$color{'normal'}";
		} elsif ("$message" =~ /UPGR/) {
			$message = "$color{'lightblue'}$message$color{'normal'}";
		}
	}
	print "$message\n";

}

sub logger {
	my $log = shift;
	if ($log) {
		# Don't pass the message through a shell
		system("/usr/bin/logger", "-t", "pakfire", "--", "$log");
	}
}

sub usage {
  &Pakfire::message("Usage: pakfire COMMAND [OPTIONS] [PACKAGE ...]");
  &Pakfire::message("Manage IPFire add-on packages and updates.");
  &Pakfire::message("PACKAGE:");
  &Pakfire::message("  one or more add-on package names");
  &Pakfire::message("COMMAND:");
  &Pakfire::message("  install      - install one or more packages");
  &Pakfire::message("  remove       - remove one or more packages");
  &Pakfire::message("  update       - update the pakfire database");
  &Pakfire::message("  upgrade      - upgrade all packages to the latest version");
  &Pakfire::message("  reinstall-core");
  &Pakfire::message("               - download and re-install the current Core Update");
  &Pakfire::message("                 (only on the testing and unstable trees)");
  &Pakfire::message("  list [installed | notinstalled | upgrade]");
  &Pakfire::message("               - display a list of installed, notinstalled,");
  &Pakfire::message("                 upgradeable or all packages");
  &Pakfire::message("  info         - display metadata for one or more packages");
  &Pakfire::message("  resolvedeps  - display dependencies for one or more packages");
  &Pakfire::message("  status       - display pakfire database status,");
  &Pakfire::message("                 available updates and whether a reboot");
  &Pakfire::message("                 is required to complete any upgrades");
  &Pakfire::message("OPTIONS:");
  &Pakfire::message("  --no-colors             - turn off colors");
  &Pakfire::message("  -y | --non-interactive  - automatic yes to prompts");
  &Pakfire::message("  -f | --force            - for the update command, force");
  &Pakfire::message("                            a pakfire database update");
  &Pakfire::message("");
  exit 1;
}

sub fetchfile {
	my $getfile = shift;
	my $gethost = shift;
	my (@server, $host, $proto, $file, $i);
	my $allok = 0;
	my $switchable = 0;

	# Hosts that failed to deliver the file
	my %failed;
	my $signature_failed = 0;

	use File::Basename;
	$bfile = basename("$getfile");

	logger("DOWNLOAD STARTED: $getfile");

	# Don't continue anything that might have been left behind
	unlink("$Conf::tmpdir/$bfile");

	$i = 0;
	while (($allok == 0) && $i < 5) {
		$i++;

		if ("$gethost" eq "") {
			@server = selectmirror(\%failed);
			$proto = $server[0];
			$host = $server[1];
			$file = "$server[2]/$getfile";
			$switchable = $server[3];
		} else {
			$host = $gethost;
			$file = $getfile;
			$switchable = 0;
		}

		$proto = "HTTPS" unless $proto;

		logger("DOWNLOAD INFO: Host: $host ($proto) - File: $file");

		# Init LWP::UserAgent, request SSL hostname verification
		# and specify CA file.
		my $ua = LWP::UserAgent->new(
			ssl_opts => {
				SSL_ca_file     => '/etc/ssl/cert.pem',
				verify_hostname => 1,
			}
		);
		$ua->agent("Pakfire/$Conf::version");

		# Only use HTTPS, also when following redirects
		$ua->protocols_allowed(["https"]);
		$ua->timeout(20);

		my %proxysettings=();
		&General::readhash("${General::swroot}/proxy/advanced/settings", \%proxysettings);

		if ($proxysettings{'UPSTREAM_PROXY'}) {
			logger("DOWNLOAD INFO: Upstream proxy: \"$proxysettings{'UPSTREAM_PROXY'}\"");
			if ($proxysettings{'UPSTREAM_USER'}) {
				$ua->proxy(["http", "https"], "http://$proxysettings{'UPSTREAM_USER'}:$proxysettings{'UPSTREAM_PASSWORD'}@"."$proxysettings{'UPSTREAM_PROXY'}/");
				logger("DOWNLOAD INFO: Logging in with \"$proxysettings{'UPSTREAM_USER'}\" against \"$proxysettings{'UPSTREAM_PROXY'}\"");
			} else {
				$ua->proxy(["http", "https"], "http://$proxysettings{'UPSTREAM_PROXY'}/");
			}
		}

		my $url;
		if ($proto eq "HTTPS") {
			$url = "https://$host/$file";
		} else {
			# skip all lines with unknown protocols
			logger("DOWNLOAD WARNING: Skipping Host: $host due to unknown protocol ($proto) in mirror database");
			next;
		}

		my $result = $ua->head($url);
		my $remote_headers = $result->headers;
		$total_size = $remote_headers->content_length;
		logger("DOWNLOAD INFO: $file has size of $total_size bytes");

		# Continue where a previous attempt has stopped
		$download_offset = (-s "$Conf::tmpdir/$bfile") || 0;

		if ($total_size && $download_offset >= $total_size) {
			unlink("$Conf::tmpdir/$bfile");
			$download_offset = 0;
		}

		# Don't start the download if it won't fit on disk
		if ($total_size && !&check_free_space($Conf::tmpdir, $total_size - $download_offset, "download $bfile")) {
			exit 1;
		}

		my @headers;
		if ($download_offset) {
			logger("DOWNLOAD INFO: Continuing $bfile at byte $download_offset");
			push(@headers, "Range" => "bytes=$download_offset-");
		}

		# Move on to another mirror if this one is too slow, but accept any speed
		# on the last attempt and if there is no other mirror to go to
		$download_min_speed = ($switchable && $i < 5) ? $min_download_speed : 0;
		$download_too_slow = undef;

		# The file is opened when the first data arrives
		$download_fh = undef;
		$download_size = $download_offset;
		$download_error = undef;

		my $response = $ua->get($url, @headers, ':content_cb' => \&callback );
		message("");

		if ($download_fh) {
			unless (close($download_fh)) {
				$download_error //= "$!";
			}
			$download_fh = undef;
		}

		my $code = $response->code();
		my $log = $response->status_line;
		logger("DOWNLOAD INFO: HTTP-Status-Code: $code - $log");

		# Abort if we could not write the file (e.g. because the disk is full)
		if (defined $download_error) {
			unlink("$Conf::tmpdir/$bfile");
			message("DOWNLOAD ERROR: Could not write $Conf::tmpdir/$bfile: $download_error");
			exit 1;
		}

		# Keep what we have and continue with another mirror if this one was too slow
		if (defined $download_too_slow) {
			message("DOWNLOAD WARN: $host is too slow (" . beautifysize($download_too_slow)
				. "/s). Trying another mirror...");
			$failed{$host} = 1;
			next;
		}

		if ($response->is_success && !$response->header("X-Died")) {
			# Continue with another mirror if the connection was closed too early
			if ($total_size && ((-s "$Conf::tmpdir/$bfile") || 0) < $total_size) {
				logger("DOWNLOAD ERROR: $host: Received an incomplete file");
				$failed{$host} = 1;
				next;
			}

			logger("DOWNLOAD INFO: File received. Start checking signature...");
			unless (&valid_signature("$Conf::tmpdir/$bfile")) {
				# Try another mirror
				message("DOWNLOAD WARN: The file received from $host could not be verified. Trying another mirror...");
				unlink("$Conf::tmpdir/$bfile");
				$failed{$host} = 1;
				$signature_failed = 1;
				next;
			}

			logger("DOWNLOAD INFO: Signature of $bfile is fine.");
			move("$Conf::tmpdir/$bfile","$Conf::cachedir/$bfile");

			logger("DOWNLOAD FINISHED: $file");
			$allok = 1;
			return 1;
		} else {
			# Keep what we have received so far so that the next mirror can continue
			# unless the server told us that the requested range is invalid
			unlink("$Conf::tmpdir/$bfile") if ($code == 416);

			logger("DOWNLOAD ERROR: $host: $log");
			$failed{$host} = 1;
		}
	}

	# If no file could be verified, the local clock might be wrong
	if ($signature_failed) {
		message("DOWNLOAD ERROR: The downloaded file ($getfile) wasn't verified by IPFire.org. Sorry - Exiting...");
		my $ntp = `ntpdate -q -t 10 pool.ntp.org 2>/dev/null | tail -1`;
		if ( $ntp !~ /time\ server(.*)offset(.*)/ ){message("TIME ERROR: Unable to get the nettime, this may lead to the verification error.");}
		else { $ntp =~ /time\ server(.*)offset(.*)/; message("TIME INFO: Time Server$1has$2 offset to localtime.");}
		exit 1;
	}

	message("DOWNLOAD ERROR: There was no chance to get the file \"$getfile\" from any available server.\nMay be you should run \"pakfire update\" to get some new servers.");
	return 0;
}

sub getmirrors {
	my $force = shift;
	my $age;

	use File::Copy;

	if ( -e "$Conf::dbdir/lists/server-list.db" ) {
		my @stat = stat("$Conf::dbdir/lists/server-list.db");
		my $time = time();
		$age = $time - $stat[9];
		$force = "force" if ("$age" >= "3600");
		logger("MIRROR INFO: server-list.db is $age seconds old. - DEBUG: $force");
	} else {
		# Force an update.
		$force = "force";
	}

	if ("$force" eq "force") {
		if (fetchfile("$Conf::version/lists/server-list.db", "$Conf::mainserver")) {
			move("$Conf::cachedir/server-list.db", "$Conf::dbdir/lists/server-list.db");
		} elsif (! -e "$Conf::dbdir/lists/server-list.db" ) {
			# if we end up with no server-list at all, return failure
			return 0;
		}
	}
	return 1;
}

sub getcoredb {
	my $force = shift;
	my $age;

	use File::Copy;

	if ( -e "$Conf::dbdir/lists/core-list.db" ) {
		my @stat = stat("$Conf::dbdir/lists/core-list.db");
		my $time = time();
		$age = $time - $stat[9];
		$force = "force" if ("$age" >= "3600");
		logger("CORE INFO: core-list.db is $age seconds old. - DEBUG: $force");
	} else {
		# Force an update.
		$force = "force";
	}

	if ("$force" eq "force") {
		if (fetchfile("lists/core-list.db", "")) {
			move("$Conf::cachedir/core-list.db", "$Conf::dbdir/lists/core-list.db");
		}
	}
}

sub valid_signature($) {
	my $filename = shift;

	open(my $cmd, "gpg --verify --status-fd 1 \"$filename\" 2>/dev/null |");
	while (<$cmd>) {
		# Process valid signature lines
		if (/VALIDSIG ([A-Z0-9]+)/) {
			# Check if we know the key
			foreach my $key (@VALID_KEY_FINGERPRINTS) {
				# Signature is valid
				return 1 if ($key eq $1);
			}
		}
	}
	close($cmd);

	# Signature is invalid
	return 0;
}

sub selectmirror {
	### This subroutine returns a randomly chosen mirror as (protocol, host, path, switchable).
	#   Mirrors whose host is in the (optional) hash of failed hosts are avoided
	#   unless there are no others left. switchable is 1 if there are other mirrors
	#   that could be used instead.
	my $failed = shift || {};

	if (defined ${Conf::mirror}) {
		my $uri = URI->new("${Conf::mirror}");

		# Only accept HTTPS mirrors
		if ($uri->scheme eq "https") {
			return ("HTTPS", $uri->host, $uri->path . "/" . ${Conf::version}, 0);
		} else {
			message("MIRROR ERROR: Unsupported mirror: " . ${Conf::mirror});
		}
	}

	### Check if there is a current server list and read it.
	#   If there is no list try to get one.
	unless ( -e "$Conf::dbdir/lists/server-list.db" ) {
		unless (getmirrors("noforce")) {
			message("MIRROR ERROR: Could not find or download a server list");
			exit 1;
		}
	}

	my @lines;
	if (open(FILE, "<$Conf::dbdir/lists/server-list.db")) {
		@lines = <FILE>;
		close(FILE);
	}

	### Collect all servers in the list
	my @servers = grep { /.*;.*;.*;/ } @lines;
	my $scount = scalar @servers;

	logger("MIRROR INFO: $scount servers found in list");

	if ($scount == 0) {
		logger("MIRROR INFO: Could not find any servers. Falling back to main server $Conf::mainserver");
		return ("HTTPS", $Conf::mainserver, "/$Conf::version", 0);
	}

	### Prefer servers that have not failed yet
	my @candidates = grep { my @t = split(/\;/, $_); !$failed->{$t[1]} } @servers;
	@candidates = @servers unless (@candidates);

	### Choose a random server
	my @templine = split(/\;/, $candidates[int(rand(scalar @candidates))]);

	return ($templine[0], $templine[1], $templine[2], ($scount > 1) ? 1 : 0);
}

sub dbgetlist {
	### Update the database if the file is older than one day.
	#   If you pass &Pakfire::dbgetlist(force) the list will be downloaded.
	#   Usage is always with an argument.
	my $force = shift;
	my $age;

	use File::Copy;

	if ( -e "$Conf::dbdir/lists/packages_list.db" ) {
		my @stat = stat("$Conf::dbdir/lists/packages_list.db");
		my $time = time();
		$age = $time - $stat[9];
		$force = "force" if ("$age" >= "3600");
		logger("DB INFO: packages_list.db is $age seconds old. - DEBUG: $force");
	} else {
		# Force an update.
		$force = "force";
	}

	if ("$force" eq "force") {
		if (fetchfile("lists/packages_list.db", "")) {
			move("$Conf::cachedir/packages_list.db", "$Conf::dbdir/lists/packages_list.db");
		} elsif (! -e "$Conf::dbdir/lists/packages_list.db" ) {
			# If we end up with no db file after download error there
			# is nothing more we can do here.
			return 0;
		}
	}

	# Update the meta database if new packages was in the package list
	my $file;
	my $line;
	my $prog;
	my %metadata;
	my @templine;

    my %paklist = &Pakfire::dblist("all");

	opendir(DIR,"$Conf::dbdir/meta");
	my @files = readdir(DIR);
	closedir(DIR);
	foreach $file (@files) {
		next if ( $file eq "." );
		next if ( $file eq ".." );
		next if ( $file eq "meta-" );
		next if ( $file =~ /^old/ );
		%metadata = parsemetafile("$Conf::dbdir/meta/$file");

		if ((defined $paklist{"$metadata{'Name'}"}) && (
			("$paklist{\"$metadata{'Name'}\"}{'Release'}" ne "$metadata{'Release'}") ||
			(defined $paklist{"$metadata{'Name'}"}{'AvailableRelease'}))
		   ) {
			move("$Conf::dbdir/meta/meta-$metadata{'Name'}","$Conf::dbdir/meta/old_meta-$metadata{'Name'}");
			getmetafile($metadata{'Name'});
		}
	}
}

sub coredbinfo {
	### This subroutine returns core db version information in a hash.
	# Usage is without arguments

	# Read the latest release from the core list
	$core_release = 0;

	if (open(my $fh, "<", "$Conf::dbdir/lists/core-list.db")) {
		while (<$fh>) {
			if (/^\$core_release\s*=\s*"(\d+)";/) {
				$core_release = $1;
				last;
			}
		}
		close($fh);
	}

	my %coredb = (
		CoreVersion => $Conf::version,
		Release => $Conf::core_mine,
	);

	$coredb{'AvailableRelease'} = $core_release if ("$Conf::core_mine" < "$core_release");

	return %coredb;
}

sub dblist {
	### This subroutine returns the packages from the packages_list db in a hash.
	#   It uses the currently cached version of packages_list. To ensure latest 
	#   data, run Pakfire::dbgetlist first.
	#   You may also pass a filter: &Pakfire::dblist(filter) 
	#   Usage is always with one argument.
	#   filter may be: 
	#		- "all": list all known paks,
	#		- "notinstalled": list only not installed paks,
	#		- "installed": list only installed paks
	#		- "upgrade": list only upgradable paks
	#
	#   Returned hash format:
    #   ( "<pak name>" => (
	#       "Installed" => "Yes" or "No" wether the pak is installed,
	#       "ProgVersion" => Installed program version when "Installed" => "Yes" or
    #                        Available version when "Installed" => No,
	#       "Release" => Installed pak release number when "Installed" => "Yes" or
    #                    Available pak release number when "Installed" => No,
	#       "AvailableProgVersion" => Available program version. 
	#                                 Only defined if an upgrade to a higher version is available,
	#       "AvailableRelease" => Available pak release version. 
	#                             Only defined if an upgrade to a higher version is available
	#	  ),
	#	  ...	
	#   )
	
	my $filter = shift;
	my %paklist = ();
	my $file;
	my $line;
	my %metadata;
	my @templine;
	
	open(FILE, "<$Conf::dbdir/lists/packages_list.db");
	my @db = <FILE>;
	close(FILE);

	if ("$filter" ne "notinstalled") {
		opendir(DIR,"$Conf::dbdir/installed");
		my @files = readdir(DIR);
		closedir(DIR);

		foreach $file (@files) {
			next if ( $file eq "." );
			next if ( $file eq ".." );
			next if ( $file =~ /^old/ );
			%metadata = parsemetafile("$Conf::dbdir/installed/$file");

			foreach $line (@db) {
				next unless ($line =~ /.*;.*;.*;/ );
				@templine = split(/\;/,$line);
				if (("$metadata{'Name'}" eq "$templine[0]") && ("$metadata{'Release'}" < "$templine[2]")) {
					# Add all upgradable paks to list
					$paklist{"$metadata{'Name'}"} = {
						ProgVersion => $metadata{'ProgVersion'},
						Release => $metadata{'Release'},
						AvailableProgVersion => $templine[1],
						AvailableRelease => $templine[2],
						Installed => "yes"
					};
					last;
				} elsif (("$metadata{'Name'}" eq "$templine[0]") && ("$filter" ne "upgrade")) {
					# Add installed paks without an upgrade available to list
					$paklist{"$metadata{'Name'}"} = {
						ProgVersion => $metadata{'ProgVersion'},
						Release => $metadata{'Release'},
						Installed => "yes"
					};
					last;
				}
			}
		}
	}

	# Add all not installed paks to list
	if (("$filter" ne "upgrade") && ("$filter" ne "installed")) {
		foreach $line (@db) {
			next unless ($line =~ /.*;.*;.*;/ );
			@templine = split(/\;/,$line);
			next if ((defined $paklist{"$templine[0]"}) || (&isinstalled($templine[0]) == 0));

			$paklist{"$templine[0]"} = {
				ProgVersion => "$templine[1]",
				Release => "$templine[2]",
				Installed => "no"
			};
		}
	}

	return %paklist;
}

sub resolvedeps_one {
	my $pak = shift;
	
	message("PAKFIRE RESV: $pak: Resolving dependencies...");

	unless (getmetafile("$pak")) {
		message("PAKFIRE ERROR: Error retrieving dependency information on $pak. Unable to resolve dependencies.");
		exit 1;
	};
	
	my %metadata = parsemetafile("$Conf::dbdir/meta/meta-$pak");
	my @all;
	my @deps = split(/ /, $metadata{'Dependencies'});
	chomp (@deps);
	foreach (@deps) {
		if ($_) {
		  my $return = &isinstalled($_);
		  if ($return eq 0) {
		  	message("PAKFIRE RESV: $pak: Dependency is already installed: $_");
		  } else {
		  	message("PAKFIRE RESV: $pak: Need to install dependency: $_");
				push(@all,$_);
			}
		}
	}

	return @all;
}

sub resolvedeps {
	my $pak = shift;
	my @all;

	# Resolve all not yet installed dependencies of $pak
	my @deps = &resolvedeps_one($pak);
	push(@all, @deps);

	# For each dependency, we check if more dependencies exist
	while (@deps) {
		my $dep = pop(@deps);

		my @subdeps = &resolvedeps_one($dep);
		foreach my $subdep (@subdeps) {
			# Skip the package we are currently resolving for
			next if ($pak eq $subdep);

			# If the package is not already to be installed,
			# we add it to the list (@all) and check if it has
			# more dependencies on its own.
			unless (grep {$_ eq $subdep} @all) {
				push(@deps, $subdep);
				push(@all, $subdep);
			}
		}
	}

	return @all;
}

sub resolvedeps_recursive {
	my @packages = @_;
	my @result = ();

	foreach my $pkg (@packages) {
		my @deps = &Pakfire::resolvedeps($pkg);

		foreach my $dep (@deps) {
			push(@result, $dep);
		}
	}

	# Sort the result array and remove dupes
	my %sort = map{ $_, 1 } @result;
	@result = keys %sort;

	return @result;
}

sub cleanup {
	my $dir = shift;
	my $path;

	logger("CLEANUP: $dir");

	if ( "$dir" eq "meta" ) {
		$path = "$Conf::dbdir/meta";
	} elsif ( "$dir" eq "tmp" ) {
		$path = "$Conf::tmpdir";
	}
	chdir("$path");
	opendir(DIR,".");
	my @files = readdir(DIR);
	closedir(DIR);
	foreach (@files) {
	  unless (($_ eq ".") || ($_ eq "..")) {
		   system("rm -rf $_");
		}
	}
}

sub remove_from_cache {
	### This subroutine removes the downloaded file of a package from the cache.
	my $pak = shift;

	return unless ( -e "$Conf::dbdir/meta/meta-$pak" );

	my %metadata = parsemetafile("$Conf::dbdir/meta/meta-$pak");

	if ($metadata{'File'}) {
		unlink("$Conf::cachedir/$metadata{'File'}");
	}
}

sub tidy_cache {
	### This subroutine removes all downloaded packages from the cache.
	#   They are only needed until they have been installed.
	foreach my $file (glob("$Conf::cachedir/*.ipfire")) {
		logger("CLEANUP: Removing $file");
		unlink($file);
	}
}

sub getmetafile {
	my $pak = shift;
	
	# Try to download meta-file if we don't have one yet, or it is empty for some reason
	if ((! -e "$Conf::dbdir/meta/meta-$pak" ) || ( -z "$Conf::dbdir/meta/meta-$pak" )) {
		return 0 unless (fetchfile("meta/meta-$pak", ""));
		move("$Conf::cachedir/meta-$pak", "$Conf::dbdir/meta/meta-$pak");
	}

	open(FILE, "<$Conf::dbdir/meta/meta-$pak");
	my @line = <FILE>;
	close(FILE);

	open(FILE, ">$Conf::dbdir/meta/meta-$pak");
	foreach (@line) {
		my $string = $_;
		$string =~ s/\r\n/\n/g;
		print FILE $string;
	}
	close(FILE);

	return 1;
}

sub getsize {
	my $pak = shift;

	getmetafile("$pak");

	if (my %metadata = parsemetafile("$Conf::dbdir/meta/meta-$pak")) {
		return $metadata{'Size'};
	}
	return 0;
}

sub parsemetafile {
	### This subroutine returns a hash with the contents of a meta- file
	#   Pass path to metafile as argument: Pakfire::parsemetafile("$Conf::dbdir/meta/meta-$pak")
	#   Usage is always with an argument.
	my $metafile = shift;

	my %metadata = ();

	my @templine;
	my @file;

	if (! -e $metafile ) {
		return 0;
	}

	open(FILE, "<$metafile");
	@file = <FILE>;
	close(FILE);

	foreach (@file) {
		@templine = split(/\: /,$_);
		if ($templine[1]) {
			chomp($templine[1]);
			$metadata{"$templine[0]"} = $templine[1];
		}
	}

	return %metadata;
}

sub getmetadata {
	### This subroutine returns a hash of available info for a package
	#   Pass package name and type of info as argument: Pakfire::getmetadata(package, type_of_info) 
	#	Type_of_info can be "latest" or "installed"
	#   Usage is always with two argument.
	my ($pak, $type) = @_;

	my %metadata = (
		Name => $pak, 
		Installed => "no",
		Available => "no");
	my %installed_metadata = ();

	my @templine;
	my @file;

	### Get available version information
	if ("$type" eq "latest") {
		### Check if package is in packages_list and get latest available version
		my %db = Pakfire::dblist("all");
		
		if (defined $db{$pak}) {
			### Get and parse latest available metadata
			if (getmetafile("$pak")) {
				%metadata = parsemetafile("$Conf::dbdir/meta/meta-$pak");

				$metadata{'Available'} = "yes";
				### Rename version info fields
				$metadata{'AvailableProgVersion'} = delete $metadata{'ProgVersion'};
				$metadata{'AvailableRelease'} = delete $metadata{'Release'};
			}
		}
	}
	
	### Parse installed pak metadata
	if (&isinstalled($pak) == 0) {
	    %installed_metadata = parsemetafile("$Conf::dbdir/installed/meta-$pak");

		if ("$type" eq "latest" && exists($metadata{'AvailableProgVersion'})) {
			### Add installed version info to latest metadata
			$metadata{'ProgVersion'} = $installed_metadata{'ProgVersion'};
			$metadata{'Release'} = $installed_metadata{'Release'};
		} else {
			### Use metadata of installed pak
			%metadata = %installed_metadata;
		}
		$metadata{'Installed'} = 'yes';
	} else {
		$metadata{'Installed'} = 'no';
	}

	return %metadata;
}

sub decryptpak {
	my $pak = shift;

	cleanup("tmp");

	my $file = getpak("$pak", "noforce");

	logger("DECRYPT STARTED: $pak");
	my $return = system("cd $Conf::tmpdir/ && gpg -d --batch --quiet --no-verbose --status-fd 2 --output - < $Conf::cachedir/$file 2>/dev/null | tar x");
	$return %= 255;
	logger("DECRYPT FINISHED: $pak - Status: $return");
	if ($return != 0) { exit 1; }
}

sub getpak {
	my $pak = shift;
	my $force = shift;

	unless (getmetafile("$pak")) {
		message("PAKFIRE ERROR: Unable to retrieve $pak metadata.");
		exit 1;
	}
	
	my %metadata = parsemetafile("$Conf::dbdir/meta/meta-$pak");
	my $file = $metadata{'File'};

	unless ($file) {
		message("No filename given in meta-file.");
		exit 1;
	}

	unless ( "$force" eq "force" ) {
		if ( -e "$Conf::cachedir/$file" ) {
			return $file;
		}
	}
	
	unless (fetchfile("paks/$file", "")) {
		message("PAKFIRE ERROR: Unable to download $pak.");
		exit 1;
	}
	return $file;
}

sub setuppak {
	my $pak = shift;

	message("PAKFIRE INST: $pak: Decrypting...");
	decryptpak("$pak");

	check_install_space("$pak");

	message("PAKFIRE INST: $pak: Copying files and running post-installation scripts...");
	my $return = system("cd $Conf::tmpdir && NAME=$pak ./install.sh >> $Conf::logdir/install-$pak.log 2>&1");
	$return %= 255;
	if ($return == 0) {
	  move("$Conf::tmpdir/ROOTFILES", "$Conf::dbdir/rootfiles/$pak");
	  cleanup("tmp");
	  remove_from_cache("$pak");
	  copy("$Conf::dbdir/meta/meta-$pak","$Conf::dbdir/installed/");
		message("PAKFIRE INST: $pak: Finished.");
		message("");
	} else {
		message("PAKFIRE ERROR: Returncode: $return. Sorry. Please search our forum to find a solution for this problem.");
		exit $return;
	}
	return $return;
}

sub upgradecore {
	# Safety check for lazy testers:
	# Before we upgrade to the latest release, we re-install the previous release
	# to make sure that the tester has always been on the latest version.
	my $tree = &get_tree();
	$Conf::core_mine-- if ($tree eq "testing" || $tree eq "unstable");

	message("CORE UPGR: Upgrading from release $Conf::core_mine to $core_release");
	
	my @seq = ($Conf::core_mine .. $core_release);
	shift @seq;

	# Download and install one update after the other so that we never
	# need space for more than one of them at a time
	foreach my $release (@seq) {
		# Always fetch the release that is being re-installed again,
		# because it might have been rebuilt in the meantime
		my $force = ($release == $Conf::core_mine + 1 && $tree ne "stable") ? "force" : "noforce";

		installcore($release, $force);
	}
}

sub reinstallcore {
	### This subroutine downloads the currently installed Core Update again
	#   and re-installs it. This is only allowed for testers.
	my $tree = &get_tree();

	unless ($tree eq "testing" || $tree eq "unstable") {
		message("CORE ERROR: Core Updates can only be re-installed on the testing or unstable tree.");
		exit 1;
	}

	unless ($Conf::core_mine > 0) {
		message("CORE ERROR: Could not determine which Core Update is installed.");
		exit 1;
	}

	message("CORE UPGR: Re-installing release $Conf::core_mine");

	installcore($Conf::core_mine, "force");
}

sub installcore($$) {
	### This subroutine downloads and installs a single Core Update.
	#   If force is passed, metadata and package are always downloaded again.
	my ($release, $force) = @_;
	my $pak = "core-upgrade-$release";

	# Remove any cached package and metadata
	if ("$force" eq "force") {
		remove_from_cache($pak);
		unlink("$Conf::dbdir/meta/meta-$pak");
	}

	unless (getmetafile($pak)) {
		message("CORE ERROR: Could not retrieve the metadata for release $release.");
		exit 1;
	}

	unless (check_download_space($pak)) {
		exit 1;
	}

	getpak($pak);

	# Value to store the id of the taken pre-snapshot.
	my $pre_snapshot_id;

	# Check if snapshots are supported and pre-snapshots should be created.
	if (($has_snapshots) && ($create_pre_snapshots eq "True")) {
		# Generate snapshot name.
		my $comment = "Before upgrade to " . "$release";

		# Call snapper and create a snapshot of the type pre.
		message("CORE UPGR: Creating automatic pre-snapshot...");
		$pre_snapshot_id = &Filesystem::btrfs_create_snapshot($comment, "pre");

		# Log a message if the snapshot could not be created.
		unless ($pre_snapshot_id) {
			message("CORE WARN: Could not create the pre-snapshot");
		}
	}

	# Install the core update.
	upgradepak($pak);

	# Check if snapshots are supported and post-snapshots should be created.
	if (($has_snapshots) && ($create_post_snapshots eq "True") && ($pre_snapshot_id)) {
		# Generate snapshot name.
		my $comment = "After upgrade to " . "$release";

		# Call snapper and create a snapshot of the type post.
		message("CORE UPGR: Creating automatic post-snapshot...");
		my $post_snapshot_id = &Filesystem::btrfs_create_snapshot($comment, "post", $pre_snapshot_id);

		# Log a message if the snapshot could not be created.
		unless ($post_snapshot_id) {
			message("CORE WARN: Could not create the post-snapshot");
		}
	}

	# Remember which release we are on now
	if (open(my $fh, ">", "$Conf::coredir/mine")) {
		print $fh "$release\n";
		close($fh);
	}
}

sub isinstalled {
	my $pak = shift;
	if ( open(FILE,"<$Conf::dbdir/installed/meta-$pak") ) {
		close(FILE);
		return 0;
	} else {
		return 1;
	}
}

sub upgradepak {
	my $pak = shift;

	message("PAKFIRE UPGR: $pak: Decrypting...");
	decryptpak("$pak");

	check_install_space("$pak");

	message("PAKFIRE UPGR: $pak: Upgrading files and running post-upgrading scripts...");
	my $return = system("cd $Conf::tmpdir && NAME=$pak ./update.sh >> $Conf::logdir/update-$pak.log 2>&1");
	$return %= 255;
	if ($return == 0) {
	  move("$Conf::tmpdir/ROOTFILES", "$Conf::dbdir/rootfiles/$pak");
	  cleanup("tmp");
	  remove_from_cache("$pak");
		copy("$Conf::dbdir/meta/meta-$pak", "$Conf::dbdir/installed/");
		message("PAKFIRE UPGR: $pak: Finished.");
		message("");
	} else {
		message("PAKFIRE ERROR: Returncode: $return. Sorry. Please search our forum to find a solution for this problem.");
		exit $return;
	}
	return $return;
}

sub removepak {
	my $pak = shift;

	message("PAKFIRE REMV: $pak: Decrypting...");
	decryptpak("$pak");

	message("PAKFIRE REMV: $pak: Removing files and running post-removing scripts...");
	my $return = system("cd $Conf::tmpdir && NAME=$pak ./uninstall.sh >> $Conf::logdir/uninstall-$pak.log 2>&1");
	$return %= 255;
	if ($return == 0) {
	  unlink("$Conf::dbdir/rootfiles/$pak");
	  unlink("$Conf::dbdir/installed/meta-$pak");
	  cleanup("tmp");
	  remove_from_cache("$pak");
		message("PAKFIRE REMV: $pak: Finished.");
		message("");
	} else {
		message("PAKFIRE ERROR: Returncode: $return. Sorry. Please search our forum to find a solution for this problem.");
		exit $return;
	}
	return $return;
}

sub beautifysize {
	my $size = shift;
	#$size = $size / 1024;
	my $unit;

	if ($size > 1023*1024) {
	  $size = ($size / (1024*1024));
	  $unit = "MB";
	} elsif ($size > 1023) {
	  $size = ($size / 1024);
	  $unit = "KB";
	} else {
	  $unit = "B";
	}
	$size = sprintf("%.2f" , $size);
	my $string = "$size $unit";
	return $string;
}

sub free_space($) {
	### This subroutine returns the number of bytes that are available
	#   on the file system that holds the given path.
	#   It returns undef if this could not be determined.
	my $path = shift;

	open(my $cmd, "-|", "/bin/df", "--portability", "--block-size=1", $path) or return undef;
	my @lines = <$cmd>;
	close($cmd);

	return undef unless (@lines >= 2);

	# Filesystem, Size, Used, Available, Use%, Mounted on
	my @fields = split(/\s+/, $lines[-1]);

	return undef unless ($fields[3] =~ /^\d+$/);

	return $fields[3];
}

sub check_free_space($$$) {
	### This subroutine checks if there are at least the given number of bytes
	#   (plus some reserve) available on the file system that holds the given
	#   path. It prints an error and returns 0 if that is not the case.
	my ($path, $required, $action) = @_;

	my $available = &free_space($path);

	# Don't stop anything if we could not determine the free space
	unless (defined $available) {
		logger("PAKFIRE WARN: Could not determine the free space on $path");
		return 1;
	}

	$required += $space_reserve;

	logger("PAKFIRE INFO: $action requires " . beautifysize($required)
		. ", " . beautifysize($available) . " are available on $path");

	if ($available < $required) {
		message("PAKFIRE ERROR: There is not enough free disk space to $action.");
		message("PAKFIRE ERROR: Required: " . beautifysize($required)
			. ", available: " . beautifysize($available));
		return 0;
	}

	return 1;
}

sub download_size {
	### This subroutine returns the number of bytes that need to be downloaded
	#   for the given packages. Packages that are already in the cache are skipped.
	my @paks = @_;
	my $size = 0;

	foreach my $pak (@paks) {
		next unless (getmetafile("$pak"));

		my %metadata = parsemetafile("$Conf::dbdir/meta/meta-$pak");

		# Skip anything that we have already downloaded
		next if ($metadata{'File'} && -e "$Conf::cachedir/$metadata{'File'}");

		$size += $metadata{'Size'} || 0;
	}

	return $size;
}

sub check_download_space {
	### This subroutine checks if there is enough space to download all
	#   given packages and to decrypt the largest of them.
	my @paks = @_;

	my $largest = 0;
	foreach my $pak (@paks) {
		my $size = &getsize("$pak") || 0;

		$largest = $size if ($size > $largest);
	}

	return check_free_space($Conf::cachedir, &download_size(@paks) + $largest,
		"download " . join(", ", @paks));
}

sub install_size() {
	### This subroutine returns how many bytes the files of the currently
	#   decrypted package will additionally occupy on disk once extracted.
	#   Files that already exist are only counted if they grow.
	#   It returns undef if this could not be determined.
	my $block_size = 4096;
	my $size = 0;

	my ($archive) = glob("$Conf::tmpdir/files*");
	return undef unless ($archive);

	open(my $cmd, "-|", "/bin/tar", "--list", "--verbose", "--numeric-owner", "--file", $archive)
		or return undef;

	while (<$cmd>) {
		chomp;

		# Only regular files take up space (hard links are listed as "h")
		next unless (/^-\S*\s+\S+\s+(\d+)\s+\S+\s+\S+\s+(.+)$/);

		my $new_size = $1;
		my $path = "/$2";

		# Round up to whole blocks
		my $new_blocks = int(($new_size + $block_size - 1) / $block_size);
		my $old_blocks = 0;

		if (-f $path && ! -l $path) {
			$old_blocks = int(((-s $path || 0) + $block_size - 1) / $block_size);
		}

		$size += ($new_blocks - $old_blocks) * $block_size if ($new_blocks > $old_blocks);
	}

	close($cmd) or return undef;

	return $size;
}

sub check_install_space {
	### This subroutine checks if there is enough space to extract the
	#   currently decrypted package and exits if that is not the case.
	my $pak = shift;

	my $size = &install_size();

	unless (defined $size) {
		logger("PAKFIRE WARN: Could not determine the installed size of $pak");
		return;
	}

	unless (check_free_space("/", $size, "install $pak")) {
		cleanup("tmp");
		exit 1;
	}
}

sub makeuuid {
	unless ( -e "$Conf::dbdir/uuid" ) {
		open(FILE, "</proc/sys/kernel/random/uuid");
		my @line = <FILE>;
		close(FILE);

		open(FILE, ">$Conf::dbdir/uuid");
		foreach (@line) {
			print FILE $_;
		}
		close(FILE);
	}
}

sub callback {
	my ($data, $response, $protocol) = @_;

	# Open the file when the first data arrives
	unless ($download_fh) {
		# Append if the server continues a previous download, otherwise start over
		my $mode = ($download_offset && $response->code == 206) ? ">>" : ">";
		$download_size = ($mode eq ">>") ? $download_offset : 0;

		unless (open($download_fh, $mode, "$Conf::tmpdir/$bfile")) {
			$download_error = "$!";
			die "$download_error\n";
		}
		binmode($download_fh);

		# Start measuring the speed
		$download_window_start = Time::HiRes::time();
		$download_window_size = 0;
	}

	# Write the received data to disk, abort the download if that fails
	unless (print $download_fh $data) {
		$download_error = "$!";
		die "$download_error\n";
	}

	$download_size += length($data);
	$download_window_size += length($data);

	# Abort if the download has been too slow for a while
	if ($download_min_speed) {
		my $elapsed = Time::HiRes::time() - $download_window_start;

		if ($elapsed >= $download_speed_interval) {
			my $speed = $download_window_size / $elapsed;

			if ($speed < $download_min_speed) {
				$download_too_slow = $speed;
				die "Download too slow\n";
			}

			# Start the next interval
			$download_window_start = Time::HiRes::time();
			$download_window_size = 0;
		}
	}

	print progress_bar($download_size, $total_size, 30, '=') if ($total_size);
}

sub progress_bar {
    my ( $got, $total, $width, $char ) = @_;
    my $show_bfile;
    $width ||= 30; $char ||= '=';
    my $len_bfile = length $bfile;
    if ("$len_bfile" >= "17") {
			$show_bfile = substr($bfile,0,17)."...";
		} else {
			$show_bfile = $bfile;
		}
		$progress = sprintf("%.2f%%", 100*$got/+$total);
    sprintf "$color{'lightgreen'}%-20s %7s |%-${width}s| %10s$color{'normal'}\r",$show_bfile, $progress, $char x (($width-1)*$got/$total). '>', beautifysize($got);
}

sub updates_available {
	# Get packets with updates available
	my %upgradepaks = &Pakfire::dblist("upgrade");

	# Get the length of the returned hash
	my $updatecount = keys %upgradepaks;

	return "$updatecount";
}

sub reboot_required {
	if ( -e "/var/run/need_reboot" ) {
		return "yes";
	}
	else {
		return "no";
	}
}

sub status {
	### This subroutine returns pakfire status information in a hash.
	# Usage is without arguments

	# Add core version info
	my %status = &Pakfire::coredbinfo();

	# Add last update info
	$status{'LastUpdate'} = &General::age("/opt/pakfire/db/core/mine");
	$status{'LastCoreListUpdate'} = &General::age("/opt/pakfire/db/lists/core-list.db");
	$status{'LastServerListUpdate'} = &General::age("/opt/pakfire/db/lists/server-list.db");
	$status{'LastPakListUpdate'} = &General::age("/opt/pakfire/db/lists/packages_list.db");

	# Add number of available package updates
	$status{'CoreUpdateAvailable'} = (defined $status{'AvailableRelease'}) ? "yes" : "no";
	$status{'PakUpdatesAvailable'} = &Pakfire::updates_available();

	# Add if reboot is required
	$status{'RebootRequired'} = &Pakfire::reboot_required();

	return %status;
}

sub get_arch() {
	# Append architecture
	my ($sysname, $nodename, $release, $version, $machine) = POSIX::uname();

	return $machine;
}

sub get_tree() {
	# Return stable if nothing is set
	return "stable" unless (defined $pakfiresettings{'TREE'});

	return $pakfiresettings{'TREE'};
}

sub make_version() {
	my $version = "";

	# Open /etc/system-release
	open(RELEASE, "</etc/system-release");
	my $release = <RELEASE>;
	close(RELEASE);

	# Add the main relase
	if ($release =~ m/IPFire ([\d\.]+)/) {
		$version .= $1;
	}

	# Append suffix for tree
	my $tree = &get_tree();
	if ($tree eq "testing") {
		$version .= ".1";
	} elsif ($tree eq "unstable") {
		$version .= ".2";
	}

	# Append architecture
	$version .= "-" . &get_arch();

	return $version;
}

1;
