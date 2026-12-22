# SmoothWall CGIs
#
# This code is distributed under the terms of the GPL
#
# (c) The SmoothWall Team
# Copyright (C) 2002 Alex Hudson - getcgihash() rewrite
# Copyright (C) 2002 Bob Grant <bob@cache.ucr.edu> - validmac()
# Copyright (c) 2002/04/13 Steve Bootes - add alias section, helper functions
# Copyright (c) 2002/08/23 Mark Wormgoor <mark@wormgoor.com> validfqdn()
# Copyright (c) 2003/09/11 Darren Critchley <darrenc@telus.net> srtarray()
#
# $Id: general-functions.pl,v 1.1.2.26 2006/01/04 16:33:55 franck78 Exp $
#

package General;

use strict;
use Sys::Syslog ();
use POSIX ();
use Fcntl ();
use IO::Handle ();
use Scalar::Util ();
use JSON::PP ();
use MIME::Base64 ();

$General::version = 'VERSION';
$General::swroot = 'CONFIG_ROOT';
$General::noipprefix = 'noipg-';

require "${General::swroot}/network-functions.pl";
require "${General::swroot}/wireguard-functions.pl";

# Load the main settings file
our %mainsettings = ();
&readhash("${General::swroot}/main/settings", \%mainsettings);

# This function executes a shell command without forking a shell or do any other
# Perl-voodoo before it. It deprecates the "system" command and is the only way
# to call shell commands.
sub safe_system($) {
	my @command = @_;

	system { ${command[0]} } @command;

	# Return exit code
	return $? >> 8;
}

# Launches a command in the background and returns immediately.
#
# The command is fully detached from the caller (it runs in its own session
# with all output sent to /dev/null) and won't be left behind as a zombie.
sub system_background($) {
	my @command = @_;

	my $pid = fork();
	return 1 unless (defined $pid);

	unless ($pid) {
		# Fork again so that the command won't be a child of the caller
		POSIX::_exit(0) if (fork());

		POSIX::setsid();

		open(STDIN, "<", "/dev/null");
		open(STDOUT, ">", "/dev/null");
		open(STDERR, ">&STDOUT");

		{ exec { $command[0] } @command; }
		POSIX::_exit(127);
	}

	# Wait for the first child which exits immediately
	waitpid($pid, 0);

	return 0;
}

# Launches a command (without a shell) and returns its output.
#
# Takes an optional hash reference with options as the first argument:
#
#   input  - Data that is written to the standard input of the command
#   stderr  - If true, standard error is included in the output,
#             otherwise it is passed on unchanged
#   discard - If true, all output is sent to /dev/null. This must be used
#             for commands that might leave processes behind which would
#             otherwise keep the output open (e.g. daemons).
#
# The exit code of the command can be read from $? afterwards.
sub _run($@) {
	my $options = shift;
	my @command = @_;
	my @output = ();

	my $pid = open(my $fh, "-|");

	# Return nothing if we could not fork
	return () unless (defined $pid);

	# Child process
	unless ($pid) {
		# Write any input to the standard input of the command
		if (defined $options->{'input'}) {
			my $writer = open(STDIN, "-|");

			# Exit if we could not fork
			POSIX::_exit(127) unless (defined $writer);

			unless ($writer) {
				print $options->{'input'};

				# Flush the output before exiting
				close(STDOUT);

				POSIX::_exit(0);
			}
		}

		# Discard all output
		if ($options->{'discard'}) {
			open(STDOUT, ">", "/dev/null");
			open(STDERR, ">&STDOUT");

		# Send standard error to the output
		} elsif ($options->{'stderr'}) {
			open(STDERR, ">&STDOUT");
		}

		unless (exec { $command[0] } @command) {
			print STDERR "Could not execute @command: $!\n";
		}

		POSIX::_exit(127);
	}

	while (<$fh>) {
		push(@output, $_);
	}

	# Closing the pipe waits for the process, so that $? holds its exit code
	close($fh);

	return @output;
}

# Returns the output of a command (including standard error)
#
# An optional hash reference with options can be passed as the first argument
# (see _run).
sub system_output($) {
	my %options = ( "stderr" => 1 );

	# Take any options
	if (ref $_[0] eq "HASH") {
		%options = ( %options, %{ shift(@_) } );
	}

	return &_run(\%options, @_);
}

# Calls a command and throws away the output
#
# An optional hash reference with options can be passed as the first argument
# (see _run).
sub system($) {
	my %options = ();

	# Take any options
	if (ref $_[0] eq "HASH") {
		%options = %{ shift(@_) };
	}

	# Run the command and discard its output
	&_run({ %options, "discard" => 1 }, @_);

	return $? >> 8;
}

# Creates a file if it does not exist and updates its modification time
sub touch($) {
	my $file = shift;

	open(my $fh, ">>", $file) or return 0;
	close($fh);

	return utime(undef, undef, $file);
}

# Sets the ownership of a file or of a directory and all files in it to
# the user and group of the web user interface (nobody:nobody)
sub set_ownership($) {
	my ($target) = @_;

	# User and group of the WUI.
	my $uname = "nobody";
	my $grname = "nobody";

	# The chown function implemented in perl requies the user and group as nummeric id's.
	my $uid = getpwnam($uname);
	my $gid = getgrnam($grname);

	# Check if the given target exists.
	unless ($target) {
		# Stop the script and print error message.
		die "The $target does not exist. Cannot change the ownership!\n";
	}

	# Check weather the target is a file or directory.
	if (-f $target) {
		# Change ownership ot the single file.
		chown($uid, $gid, "$target");
	} elsif (-d $target) {
		# Do a directory listing.
		opendir(DIR, $target) or die $!;
			# Loop through the direcory.
			while (my $file = readdir(DIR)) {

				# We only want files.
				next unless (-f "$target/$file");

				# Set correct ownership for the files.
				chown($uid, $gid, "$target/$file");
			}

		closedir(DIR);

		# Change ownership of the directory.
		chown($uid, $gid, "$target");
	}
}

# Resets the database of an OpenSSL CA
#
#   dir        - The directory with the database (index.txt, serial, ...)
#   attributes - The content of index.txt.attr (optional)
sub cleanssldatabase($;$) {
	my $dir = shift;
	my $attributes = shift // "";

	&write_file("${dir}/serial", "01");
	&write_file("${dir}/index.txt", "");
	&write_file("${dir}/index.txt.attr", $attributes);

	unlink("${dir}/index.txt.old");
	unlink("${dir}/index.txt.attr.old");
	unlink("${dir}/serial.old");

	# The first certificate will be written again with the reset serial
	unlink("${dir}/01.pem");
}

# Opens a (log) file for reading and decompresses it if it is gzipped.
# Returns a file handle or undef if the file could not be opened.
sub open_log($) {
	my $file = shift;

	if ($file =~ m/\.gz\z/) {
		# Only load the module when it is needed
		require IO::Uncompress::Gunzip;

		return IO::Uncompress::Gunzip->new($file, MultiStream => 1);
	}

	open(my $fh, "<", $file) or return undef;

	return $fh;
}

# Returns all entries of a directory (except hidden ones) in alphabetical order
sub list_directory($) {
	my $path = shift;

	opendir(my $dh, $path) or return ();
	my @entries = sort grep { !/^\./ } readdir($dh);
	closedir($dh);

	return @entries;
}

# Reads a file and returns all lines (without line breaks) in list context or
# the entire content in scalar context. Returns nothing if the file could not
# be read.
#
# The second argument can be an I/O layer (e.g. ":encoding(UTF-8)") or a hash
# reference with these options:
#   layer         - An I/O layer
#   keep_newlines - Return all lines with their line breaks
sub read_file($;$) {
	my ($file, $options) = @_;

	# Accept just an I/O layer
	$options = { "layer" => $options } unless (ref $options eq "HASH");

	open(my $fh, "<" . ($options->{'layer'} // ""), $file) or return;

	# Return all lines
	if (wantarray) {
		my @lines = <$fh>;
		close($fh);

		chomp(@lines) unless ($options->{'keep_newlines'});

		return @lines;
	}

	# Return the entire content
	my $content = do { local $/; <$fh> };
	close($fh);

	return $content;
}

# Writes the given content into a file (replacing it). The file is replaced
# atomically if possible (see open_for_writing()). Returns true on success.
#
# An optional hash reference with options can be passed after the filename:
#   mode  - The permissions of the file which are set before anything is
#           written (e.g. 0600 for files with secrets)
#   layer - An I/O layer (e.g. ":encoding(UTF-8)")
sub write_file($@) {
	my ($file, @content) = @_;

	my $options = {};

	# Take any options
	if (ref $content[0] eq "HASH") {
		$options = shift(@content);
	}

	my $fh = &open_for_writing($file, $options) or return 0;

	unless (print $fh @content) {
		&abort_writing($fh);
		return 0;
	}

	return &close_file($fh);
}

# Files that are being written to a temporary file (by file handle)
my %temporary_files = ();

# Opens a file for writing. This is for files that are written line by line
# and takes the same options as write_file(). Returns undef on error.
#
# The content is written to a temporary file in the same directory which
# replaces the file when close_file() is called. Readers will therefore
# always see either the old or the new file. The permissions and ownership
# of an existing file are kept.
#
# If the file cannot be replaced (because the directory is not writable,
# the file is a symlink or a hard link, or its ownership cannot be kept),
# it is locked exclusively and truncated instead.
#
# The file handle must be closed with close_file() (or abort_writing() to
# keep the old file).
sub open_for_writing($;$) {
	my ($file, $options) = @_;

	$options //= {};

	my $layer = $options->{'layer'} // "";

	# Replace the file atomically if possible
	my $temp = &_open_temporary_file($file, $options);
	return $temp if ($temp);

	# Open the file without truncating it
	open(my $fh, "+>>$layer", $file) or return undef;

	# Set permissions before writing anything
	if (defined $options->{'mode'}) {
		chmod($options->{'mode'}, $fh) or return undef;
	}

	# Lock the file
	flock($fh, Fcntl::LOCK_EX()) or return undef;

	# Truncate the file
	seek($fh, 0, 0);
	truncate($fh, 0) or return undef;

	return $fh;
}

# Creates a temporary file that will replace the given file
sub _open_temporary_file($$) {
	my ($file, $options) = @_;

	my ($directory, $basename) = ($file =~ m/^(.*\/)?([^\/]+)$/) or return undef;
	$directory //= "./";

	# We need to be able to create files in the directory
	return undef unless (-d $directory && -w _);

	my @stat = lstat($file);

	if (@stat) {
		# Don't replace symlinks, hard links or anything that isn't a file
		return undef if (-l _ || !-f _ || $stat[3] > 1);

		# Only root can keep the ownership of files that belong to someone else
		if ($> != 0) {
			my ($gid) = split(/ /, $));

			return undef if ($stat[4] != $> || $stat[5] != $gid);
		}
	}

	# Keep the permissions of an existing file
	my $mode = $options->{'mode'} // (@stat ? $stat[2] & 07777 : 0666 & ~umask());

	# Create the temporary file as a hidden file so that it won't match any globs
	my $temp;
	my $fh;

	for (my $i = 0; $i < 10; $i++) {
		$temp = sprintf("%s.%s.tmp-%d-%d", $directory, $basename, $$, int(rand(1e9)));

		last if (sysopen($fh, $temp, Fcntl::O_WRONLY() | Fcntl::O_CREAT() | Fcntl::O_EXCL(), 0600));

		$fh = undef;
	}

	return undef unless ($fh);

	# Keep the ownership of an existing file
	if (@stat && $> == 0) {
		chown($stat[4], $stat[5], $fh);
	}

	unless (chmod($mode, $fh) && binmode($fh, $options->{'layer'} || ":raw")) {
		close($fh);
		unlink($temp);

		return undef;
	}

	$temporary_files{ Scalar::Util::refaddr($fh) } = [ $temp, $file ];

	return $fh;
}

# Closes a file handle from open_for_writing() and replaces the file.
# Returns true on success.
sub close_file($) {
	my $fh = shift;

	my $entry = delete $temporary_files{ Scalar::Util::refaddr($fh) };

	# Files that have been written in place only need to be closed
	return close($fh) unless ($entry);

	my ($temp, $file) = @$entry;

	# Write everything to disk before replacing the file
	if ($fh->flush() && $fh->sync() && close($fh) && rename($temp, $file)) {
		return 1;
	}

	unlink($temp);

	return 0;
}

# Closes a file handle from open_for_writing() without replacing the file
sub abort_writing($) {
	my $fh = shift;

	my $entry = delete $temporary_files{ Scalar::Util::refaddr($fh) };

	close($fh);

	unlink($entry->[0]) if ($entry);
}

# Appends the given content to a file (which is locked exclusively).
# Returns true on success.
sub append_file($@) {
	my ($file, @content) = @_;

	open(my $fh, ">>", $file) or return 0;
	flock($fh, Fcntl::LOCK_EX()) or return 0;

	print $fh @content;

	return close($fh);
}

sub read_pids($) {
	my $pidfile = shift;

	# Open the PID file
	open(PIDFILE, "<${pidfile}");

	# Store all PIDs here
	my @pids = ();

	# Read all PIDs
	while (<PIDFILE>) {
		chomp $_;

		if (-d "/proc/$_") {
			push(@pids, $_);
		}
	}

	# Close the PID file
	close(PIDFILE);

	return @pids;
}

sub find_pids($) {
	my $process = shift;

	# Store all PIDs here
	my @pids = ();

	foreach my $status (</proc/*/status>) {
		# Open the status file
		open(STATUS, "<${status}");

		# Read the status file
		while (<STATUS>) {
			# If the name does not match, we break the loop immediately
			if ($_ =~ m/^Name:\s+(.*)$/) {
				last if ($process ne $1);

			# Push the PID onto the list
			} elsif ($_ =~ m/^Pid:\s+(\d+)$/) {
				push(@pids, $1);

				# Once we got here, we are done
				last;
			}
		}

		# Close the status file
		close(STATUS);
	}

	return @pids;
}

# Returns a hash with the names of all running processes and a list of their PIDs
sub get_processes() {
	my %processes = ();

	foreach my $status (</proc/[0-9]*/status>) {
		open(my $fh, "<", $status) or next;

		my $name;

		while (<$fh>) {
			if (m/^Name:\s+(.*)$/) {
				$name = $1;

			} elsif (m/^Pid:\s+(\d+)$/) {
				push(@{ $processes{$name} }, $1) if (defined $name);
				last;
			}
		}

		close($fh);
	}

	return %processes;
}

# Returns the PIDs of all processes whose command line (with arguments
# separated by spaces) matches the given regular expression
sub find_pids_by_cmdline($) {
	my $pattern = shift;
	my @pids = ();

	foreach my $dir (</proc/[0-9]*>) {
		open(my $fh, "<", "$dir/cmdline") or next;
		my $cmdline = do { local $/; <$fh> };
		close($fh);

		# Skip kernel threads
		next unless ($cmdline);

		$cmdline =~ s/\0+\z//;
		$cmdline =~ s/\0/ /g;

		if ($cmdline =~ $pattern) {
			push(@pids, substr($dir, length("/proc/")));
		}
	}

	return @pids;
}

sub get_memory_consumption() {
	my $memory = 0;

	foreach my $pid (@_) {
		# Open the status file or skip on error
		open(STATUS, "/proc/${pid}/status") or next;

		while (<STATUS>) {
			if ($_ =~ m/^VmRSS:\s+(\d+) kB/) {
				$memory += $1 * 1024;
				last;
			}
		}

		close(STATUS);
	}

	return $memory;
}

# Function to remove duplicates from an array
sub uniq { my %seen; grep !$seen{$_}++, @_ }

# Takes a reference to a hash with counters and returns its keys.
#
# If by_counter is true, the keys are sorted by their counter (highest first)
# and only the first $count keys are returned. Otherwise all keys are returned
# in numerical order.
sub top_keys($$$) {
	my $counters = shift;
	my $count = shift;
	my $by_counter = shift;

	# Return all keys in numerical order
	unless ($by_counter) {
		return sort { $a <=> $b } keys %$counters;
	}

	my @keys = sort { $counters->{$b} <=> $counters->{$a} } keys %$counters;

	# Only return the first $count keys
	if ($count < scalar @keys) {
		@keys = @keys[0 .. $count - 1];
	}

	return @keys;
}

#
# log ("message") use default 'ipcop' tag
# log ("tag","message") use your tag
#
sub log
{
	my $tag='ipfire';
	$tag = shift if (@_>1);
	my $logmessage = $_[0];
	$logmessage =~ /([\w\W]*)/;
	$logmessage = $1;

	&Sys::Syslog::openlog($tag, "", "user");
	&Sys::Syslog::syslog("notice", "%s", $logmessage);
	&Sys::Syslog::closelog();
}
sub setup_default_networks
{
	my %netsettings = %Network::ethernet;
	my $defaultNetworks = shift;

	# Get current defined networks (Red, Green, Blue, Orange)
	$defaultNetworks->{_('Any')}{'IPT'} = "0.0.0.0/0.0.0.0";
	$defaultNetworks->{_('Any')}{'NAME'} = "ALL";

	$defaultNetworks->{_('GREEN')}{'IPT'} = "$netsettings{'GREEN_NETADDRESS'}/$netsettings{'GREEN_NETMASK'}";
	$defaultNetworks->{_('GREEN')}{'NET'} = "$netsettings{'GREEN_ADDRESS'}";
	$defaultNetworks->{_('GREEN')}{'NAME'} = "GREEN";

	if ($netsettings{'RED_DEV'} ne ''){
		$defaultNetworks->{_('RED')}{'IPT'} = "$netsettings{'RED_NETADDRESS'}/$netsettings{'RED_NETMASK'}";
		$defaultNetworks->{_('RED')}{'NET'} = "$netsettings{'RED_ADDRESS'}";
		$defaultNetworks->{_('RED')}{'NAME'} = "RED";
	}
	if ($netsettings{'ORANGE_DEV'} ne ''){
		$defaultNetworks->{_('ORANGE')}{'IPT'} = "$netsettings{'ORANGE_NETADDRESS'}/$netsettings{'ORANGE_NETMASK'}";
		$defaultNetworks->{_('ORANGE')}{'NET'} = "$netsettings{'ORANGE_ADDRESS'}";
		$defaultNetworks->{_('ORANGE')}{'NAME'} = "ORANGE";
	}

	if ($netsettings{'BLUE_DEV'} ne ''){
		$defaultNetworks->{_('BLUE')}{'IPT'} = "$netsettings{'BLUE_NETADDRESS'}/$netsettings{'BLUE_NETMASK'}";
		$defaultNetworks->{_('BLUE')}{'NET'} = "$netsettings{'BLUE_ADDRESS'}";
		$defaultNetworks->{_('BLUE')}{'NAME'} = "BLUE";
	}

	#IPFire himself
	$defaultNetworks->{'IPFire'}{'NAME'} = "IPFire";

	# OpenVPN
	if(-e "${General::swroot}/ovpn/settings")
	{
		my %ovpnSettings = ();
		&readhash("${General::swroot}/ovpn/settings", \%ovpnSettings);

		# OpenVPN on Red?
		if(defined($ovpnSettings{'DOVPN_SUBNET'}))
		{
			my ($ip,$sub) = split(/\//,$ovpnSettings{'DOVPN_SUBNET'});
			$sub=&Network::get_prefix($ovpnSettings{'DOVPN_SUBNET'});
			my @tempovpnsubnet = split("\/", $ovpnSettings{'DOVPN_SUBNET'});
			$defaultNetworks->{'OpenVPN ' ."($ip/$sub)"}{'ADR'} = $tempovpnsubnet[0];
			$defaultNetworks->{'OpenVPN ' ."($ip/$sub)"}{'NAME'} = "OpenVPN-Dyn";
		}
	} # end OpenVPN
	# IPsec RW NET
	if(-e "${General::swroot}/vpn/settings")
	{
		my %ipsecsettings = ();
		&readhash("${General::swroot}/vpn/settings", \%ipsecsettings);
		if($ipsecsettings{'RW_NET'} ne '')
		{
			my $netaddress = &Network::get_netaddress($ipsecsettings{'RW_NET'});
			my $prefix     = &Network::get_prefix($ipsecsettings{'RW_NET'});

			$defaultNetworks->{"IPsec RW (${netaddress}/${prefix})"}{'ADR'}  = $netaddress;
			$defaultNetworks->{"IPsec RW (${netaddress}/${prefix})"}{'NAME'} = "IPsec RW";
			$defaultNetworks->{"IPsec RW (${netaddress}/${prefix})"}{'NET'}  = $netaddress;
		}
	}

	# WireGuard
	if ($Wireguard::settings{'CLIENT_POOL'}) {
		my $name = _('WireGuard Roadwarrior Peers');

		$defaultNetworks->{$name}{'NAME'} = "WGRW";
	}
}

# Returns the (translated) name of a default network by its internal name
# (e.g. "GREEN")
sub get_default_network_name($) {
	my $name = shift;
	my %defaultNetworks = ();

	&setup_default_networks(\%defaultNetworks);

	foreach my $network (sort keys %defaultNetworks) {
		return "$network" if ($name eq $defaultNetworks{$network}{'NAME'});
	}
}
sub set_defaults($$) {
	my $hash = shift;
	my $defaults = shift;

	foreach my $key (keys %$defaults) {
		unless (defined($hash->{$key})) {
			$hash->{$key} = $defaults->{$key};
		}
	}
}

sub readhash
{
	my $filename = $_[0];
	my $hash = $_[1];
	my ($var, $val);


	# Some ipcop code expects that readhash 'complete' the hash if new entries
	# are presents. Not clear it !!!
	#%$hash = ();

	open(FILE, "<", $filename) or die "Unable to read file $filename";

	while (<FILE>)
	{
		chop;

		# Skip comments.
		next if ($_ =~ /^#/);

		($var, $val) = split /=/, $_, 2;
		if ($var)
		{
			$val =~ s/^\'//g;
			$val =~ s/\'$//g;

			# Untaint variables read from hash
			# trim space from begin and end
			$var =~ s/^\s+//;
			$var =~ s/\s+$//;
			$var =~ /([A-Za-z0-9_-]*)/;
			$var = $1;
			$val =~ /([\w\W]*)/;
			$val = $1;
			$hash->{$var} = $val;
		}
	}
	close FILE;
}


sub writehash
{
	my $filename = $_[0];
	my $hash = $_[1];
	my ($var, $val);

	# write cgi vars to the file.
	my $fh = &open_for_writing($filename) or die "Unable to write file $filename";
	foreach $var (keys %$hash)
	{
		if ( $var eq "__CGI__"){next;}

		# Skip any keys that cannot be read back
		next unless ($var =~ m/^[A-Za-z0-9_-]+$/);

		$val = $hash->{$var};

		# Remove any line breaks which would allow to inject more keys
		$val =~ s/[\r\n]//g if (defined $val);

		# Darren Critchley Jan 17, 2003 added the following because when submitting with a graphic, the x and y
		# location of the mouse are submitted as well, this was being written to the settings file causing
		# some serious grief! This skips the variable.x and variable.y
		if (!($var =~ /(.x|.y)$/)) {
			if ($val =~ / /) {
				$val = "\'$val\'"; }
			if (!($var =~ /^ACTION/)) {
				print $fh "${var}=${val}\n"; }
		}
	}
	&close_file($fh) or die "Unable to write file $filename";
}

# Sorts the lines of a CSV file and writes them to the file
#
#   file    - The file to write
#   lines   - A reference to the lines of the file
#   columns - A reference to the names of all columns. Any further fields in
#             a line are dropped, missing fields are written empty.
#   sort    - The name of the column to sort by. If it ends with "Rev", the
#             lines are sorted in reverse order.
#   options - A hash reference with any of the following options (optional):
#     ip_column - The name of the column that holds IP addresses which are
#                 sorted numerically
#     unique    - A reference to a list of column names. Only the last line
#                 with the same values in these columns is kept.
#
# Returns the sorted lines.
sub sort_csv_file($$$$;$) {
	my $file = shift;
	my $lines = shift;
	my $columns = shift;
	my $sort = shift;
	my $options = shift || {};

	my $reverse = 0;

	# Sort in reverse order if the name of the column ends with "Rev"
	if (rindex($sort, "Rev") != -1) {
		$sort = substr($sort, 0, length($sort) - 3);
		$reverse = 1;
	}

	# Find the column to sort by and the unique columns
	my %index = map { $columns->[$_] => $_ } (0 .. $#$columns);
	my @unique = map { $index{$_} } @{ $options->{'unique'} || [] };

	my @records = ();
	my %positions = ();

	foreach my $line (@$lines) {
		chomp(my $l = $line);

		my @fields = split(/,/, $l);

		if (@unique) {
			my $key = join("", map { $fields[$_] // "" } @unique);

			# Replace any previous line with the same key
			if (exists $positions{$key}) {
				$records[$positions{$key}] = \@fields;
				next;
			}

			$positions{$key} = scalar @records;
		}

		push(@records, \@fields);
	}

	my $i = $index{$sort};

	if (defined $i) {
		my $compare;

		# Compare IP addresses numerically
		if (defined $options->{'ip_column'} && $sort eq $options->{'ip_column'}) {
			$compare = sub {
				return &Network::compare_ip_addresses($_[0]->[$i], $_[1]->[$i]);
			};
		} else {
			$compare = sub {
				return $_[0]->[$i] cmp $_[1]->[$i];
			};
		}

		@records = sort { $reverse ? $compare->($b, $a) : $compare->($a, $b) } @records;
	}

	my @sorted = ();

	foreach my $record (@records) {
		push(@sorted, join(",", map { $_ // "" } @$record[0 .. $#$columns]) . "\n");
	}

	&write_file($file, @sorted) or die "Unable to write file $file";

	return @sorted;
}

# Returns all URL filter blacklist categories (as paths) below a directory
#
# A category is a directory with a domains or urls file. If nonempty is
# true, at least one of those files must not be empty.
sub get_blacklist_categories($;$) {
	my $dir = shift;
	my $nonempty = shift;

	my @categories = ();

	foreach my $category (glob("$dir/*")) {
		next unless (-d $category);

		my $found = 0;

		if ($nonempty) {
			$found = ((-s "$category/domains") || (-s "$category/urls"));
		} else {
			$found = ((-e "$category/domains") || (-e "$category/urls"));
		}

		if ($found) {
			push(@categories, $category) unless ($category =~ /\bcustom\b/);
		}

		push(@categories, &get_blacklist_categories($category, $nonempty));
	}

	return @categories;
}

# Sets the permissions of all URL filter blacklists below a directory
sub set_blacklist_permissions($) {
	my $dir = shift;

	foreach my $category (glob("$dir/*")) {
		next unless (-d $category);

		chmod(0755, $category);

		foreach my $blacklist (glob("$category/*")) {
			if (-f $blacklist) { chmod(0644, $blacklist); }
			if (-d $blacklist) { chmod(0755, $blacklist); }
		}

		chmod(0666, glob("$category/*.db"));

		&set_blacklist_permissions($category);
	}
}

# Returns the short (English) name of a month (0-11) as it is used in logs
sub short_month($) {
	my $month = shift;

	my @months = ( "Jan", "Feb", "Mar", "Apr", "May", "Jun",
		"Jul", "Aug", "Sep", "Oct", "Nov", "Dec" );

	return $months[$month];
}

# Validates the MONTH and DAY that have been selected on a log page and moves
# them by one day (or one month if the whole month is shown) if ACTION is
# ">>" or "<<". Invalid dates are reset to today. DAY may be zero for the
# whole month if $whole_month is true.
sub navigate_log_date($;$) {
	my ($params, $whole_month) = @_;

	my @now = localtime();

	# Reset invalid dates to today
	unless (&is_number($params->{'MONTH'}, 0, 11)
			&& &is_number($params->{'DAY'}, $whole_month ? 0 : 1, 31)) {
		$params->{'MONTH'} = $now[4];
		$params->{'DAY'}   = $now[3];

		return;
	}

	my $action = $params->{'ACTION'} // "";
	return unless ($action eq ">>" || $action eq "<<");

	my $step = ($action eq ">>") ? 1 : -1;
	my @then = @now;

	# Move by one day
	if ($params->{'DAY'}) {
		$then[3] = $params->{'DAY'};
		$then[4] = $params->{'MONTH'};

		@then = localtime(POSIX::mktime(@then) + $step * 86400);

	# Move by one month
	} else {
		$then[3] = 1;
		$then[4] = ($params->{'MONTH'} + $step) % 12;

		@then = localtime(POSIX::mktime(@then));
		$then[3] = 0;
	}

	$params->{'MONTH'} = $then[4];
	$params->{'DAY'}   = $then[3];
}

# Returns a day as it is formatted in syslog (padded with a space) or a
# pattern that matches any day if day is zero
sub syslog_day($) {
	my $day = shift;

	return ".." unless ($day);

	return sprintf("%2d", $day);
}

# Returns the settings for the log viewers with their default values
sub read_logging_settings() {
	my %settings = (
		"LOGVIEW_REVERSE"  => "off",
		"LOGVIEW_VIEWSIZE" => 150,
	);

	&readhash("${General::swroot}/logging/settings", \%settings);

	return %settings;
}

# Reads the position, month, day and any additional values from the query
# string of the links to older and newer entries on the log pages, unless
# the date has been changed with the Update button. The last value may
# contain commas.
#
# Returns the position (or undef if there is none) and in list context also
# whether the query string has been parsed.
sub parse_log_query($@) {
	my ($params, @keys) = @_;

	my $query = $ENV{'QUERY_STRING'};

	return wantarray ? (undef, 0) : undef unless ($query);
	return wantarray ? (undef, 0) : undef if (($params->{'ACTION'} // "") eq _('Update'));

	my ($start, $month, $day, @values) = split(/,/, $query, 3 + scalar @keys);

	$params->{'MONTH'} = $month;
	$params->{'DAY'}   = $day;

	foreach my $key (@keys) {
		$params->{$key} = shift(@values);
	}

	$start = undef unless (&is_number($start));

	return wantarray ? ($start, 1) : $start;
}

# Returns the index of the weekly rotated log file that contains the given
# day and the year of that day (days in the future are from last year)
sub log_rotation_index($$) {
	my ($month, $day) = @_;

	my @now = localtime();
	my $year = $now[5] + 1900;

	# Dates in the future are from last year
	if (($month == $now[4] && $day > $now[3]) || ($month > $now[4])) {
		$year--;
	}

	my $then = POSIX::mktime(0, 0, 0, $day, $month, $year - 1900);

	# Logs are rotated at the end of the week (Saturday 23:59)
	my $end_of_week = POSIX::mktime(0, 0, 0, $now[3], $now[4], $now[5]);
	$end_of_week += (6 - $now[6]) * 86400;

	return (int(($end_of_week - $then) / 604800), $year);
}

# Returns the name of the rotated log file with the given index (which might
# have been compressed)
sub rotated_log_file($$) {
	my ($file, $index) = @_;

	return $file unless ($index);

	return (-f "$file.$index.gz") ? "$file.$index.gz" : "$file.$index";
}

# Formats a timestamp as date (YYYY-MM-DD)
sub format_date($) {
	my $time = shift;

	return POSIX::strftime("%Y-%m-%d", localtime($time));
}

sub age {
	my ($dev, $ino, $mode, $nlink, $uid, $gid, $rdev, $size,
		$atime, $mtime, $ctime, $blksize, $blocks) = stat $_[0];
	my $t = time() - $mtime;

	return &format_time($t);
}

sub format_time($) {
	my $totalsecs = shift;
	my @s = ();

	my $secs = $totalsecs % 60;
	$totalsecs /= 60;
	if ($secs > 0) {
		push(@s, "${secs}s");
	}

	my $min = $totalsecs % 60;
	$totalsecs /= 60;
	if ($min > 0) {
		push(@s, "${min}m");
	}

	my $hrs = $totalsecs % 24;
	$totalsecs /= 24;
	if ($hrs > 0) {
		push(@s, "${hrs}h");
	}

	my $days = int($totalsecs);
	if ($days > 0) {
		push(@s, "${days}d");
	}

	# Show something if less than a second has passed
	return "0s" unless (@s);

	return join(" ", reverse(@s));
}

sub checksubnets
{
	my %ccdconfhash=();
	my %ovpnconfhash=();
	my %vpnconf=();
	my %ipsecconf=();
	my %ownnet=();
	my %ovpnconf=();
	my $ccdname=$_[0];
	my $ccdnet=$_[1];
	my $ownnet=$_[2];
	my $checktype=$_[3];
	my $errormessage;
	my ($ip,$cidr)=split(/\//,$ccdnet);
	$cidr=&Network::get_prefix($ccdnet);

	#get OVPN-Subnet (dynamic range)
	&readhash("${General::swroot}/ovpn/settings", \%ovpnconf);
	my ($ovpnip,$ovpncidr)= split (/\//,$ovpnconf{'DOVPN_SUBNET'});
	$ovpncidr=&Network::get_prefix($ovpnconf{'DOVPN_SUBNET'});

	#check if we try to use same network as ovpn server
	if ("$ip/$cidr" eq "$ovpnip/$ovpncidr") {
			$errormessage=$errormessage._('The subnet address is already in use for the OpenVPN server.')."<br>";
			return $errormessage;
	}

	#check if we try to use same network as another ovpn N2N
	if($ownnet ne 'ovpn'){
		&readhasharray("${General::swroot}/ovpn/ovpnconfig", \%ovpnconfhash);
		foreach my $key (keys %ovpnconfhash) {
			if ($ovpnconfhash{$key}[3] eq 'net'){
				if (&Network::ip_address_in_network($ip, $ovpnconfhash{$key}[11])){
					$errormessage=$errormessage._('The subnet address is already in use for an OpenVPN net-to-net connection.')." " . &Header::escape($ovpnconfhash{$key}[1]) . "<br>";
					return $errormessage;
				}
			}
		}
	}

	#check if we use a network-name/subnet (static-ovpn) that already exists
	&readhasharray("${General::swroot}/ovpn/ccd.conf", \%ccdconfhash);
	foreach my $key (keys %ccdconfhash) {
		if ($ccdname eq $ccdconfhash{$key}[0])
		{
			$errormessage=$errormessage._('Name already exists.')."<br>";
			return $errormessage;
		}
		if (&Network::ip_address_in_network($ip, $ccdconfhash{$key}[1]))
		{
			$errormessage=$errormessage._('Subnet address already in use.')." " . &Header::escape($ccdconfhash{$key}[0]) . "<br>";
			return $errormessage;
		}
	}

	#check if we use a ipsec right network which is already defined
	if($ownnet ne 'ipsec'){
		&General::readhasharray("${General::swroot}/vpn/config", \%ipsecconf);
		foreach my $key (keys %ipsecconf){
			if ($ipsecconf{$key}[11] ne '' && $ipsecconf{$key}[36] eq ""){
				foreach my $ipsecsubitem (split(/\|/, $ipsecconf{$key}[11])) {
					if($ipsecconf{$key}[1] ne $ccdname){
						if (&Network::ip_address_in_network($ip, $ipsecsubitem)){
							$errormessage=_('The given subnet address is already used by an IPsec network.')." Name: " . &Header::escape($ipsecconf{$key}[1]);
							return $errormessage;
						}
					}
				}
			}
		}
	}

	#check if we use the ipsec RW Network (if defined)
	&readhash("${General::swroot}/vpn/settings", \%vpnconf);
	if ($vpnconf{'RW_NET'} ne ''){
		if (&Network::ip_address_in_network($ip, $vpnconf{'RW_NET'}))
		{
			$errormessage=$errormessage._('The given subnet address is already used by the IPsec rw network.')."<br>";
			return $errormessage;
		}
	}

	#call check_net_internal
	if ($checktype eq "exact")
	{
		&General::check_net_internal_exact($ccdnet);
	}else{
		&General::check_net_internal_range($ccdnet);
	}
}

sub check_net_internal_range{
	my $network=shift;
	my ($ip,$cidr)=split(/\//,$network);
	my %ownnet = %Network::ethernet;
	my $errormessage;
	#check if we use one of ipfire's networks (green,orange,blue)
	if (($ownnet{'GREEN_NETADDRESS'}  	ne '' && $ownnet{'GREEN_NETADDRESS'} 	ne '0.0.0.0') && &Network::ip_address_in_network($ip, "$ownnet{'GREEN_NETADDRESS'}/$ownnet{'GREEN_NETMASK'}")){ $errormessage=_('This is the GREEN subnet.');return $errormessage;}
	if (($ownnet{'ORANGE_NETADDRESS'}	ne '' && $ownnet{'ORANGE_NETADDRESS'} 	ne '0.0.0.0') && &Network::ip_address_in_network($ip, "$ownnet{'ORANGE_NETADDRESS'}/$ownnet{'ORANGE_NETMASK'}")){ $errormessage=_('This is the ORANGE subnet.');return $errormessage;}
	if (($ownnet{'BLUE_NETADDRESS'} 	ne '' && $ownnet{'BLUE_NETADDRESS'} 	ne '0.0.0.0') && &Network::ip_address_in_network($ip, "$ownnet{'BLUE_NETADDRESS'}/$ownnet{'BLUE_NETMASK'}")){ $errormessage=_('This is the BLUE subnet.');return $errormessage;}
	if (($ownnet{'RED_NETADDRESS'} 		ne '' && $ownnet{'RED_NETADDRESS'} 		ne '0.0.0.0') && &Network::ip_address_in_network($ip, "$ownnet{'RED_NETADDRESS'}/$ownnet{'RED_NETMASK'}")){ $errormessage=_('This is the RED subnet.');return $errormessage;}
}

sub check_net_internal_exact{
	my $network=shift;
	my ($ip,$cidr)=split(/\//,$network);
	my %ownnet = %Network::ethernet;
	my $errormessage;
	#check if we use one of ipfire's networks (green,orange,blue)
	if (($ownnet{'GREEN_NETADDRESS'}  	ne '' && $ownnet{'GREEN_NETADDRESS'} 	ne '0.0.0.0') && &Network::network_equal("$ownnet{'GREEN_NETADDRESS'}/$ownnet{'GREEN_NETMASK'}", $network)){ $errormessage=_('This is the GREEN subnet.');return $errormessage;}
	if (($ownnet{'ORANGE_NETADDRESS'}	ne '' && $ownnet{'ORANGE_NETADDRESS'} 	ne '0.0.0.0') && &Network::network_equal("$ownnet{'ORANGE_NETADDRESS'}/$ownnet{'ORANGE_NETMASK'}", $network)){ $errormessage=_('This is the ORANGE subnet.');return $errormessage;}
	if (($ownnet{'BLUE_NETADDRESS'} 	ne '' && $ownnet{'BLUE_NETADDRESS'} 	ne '0.0.0.0') && &Network::network_equal("$ownnet{'BLUE_NETADDRESS'}/$ownnet{'BLUE_NETMASK'}", $network)){ $errormessage=_('This is the BLUE subnet.');return $errormessage;}
	if (($ownnet{'RED_NETADDRESS'} 		ne '' && $ownnet{'RED_NETADDRESS'} 		ne '0.0.0.0') && &Network::network_equal("$ownnet{'RED_NETADDRESS'}/$ownnet{'RED_NETMASK'}", $network)){ $errormessage=_('This is the RED subnet.');return $errormessage;}
}

sub validportrange # used to check a port range
{
	my $port = $_[0]; # port values
	$port =~ tr/-/:/; # replace all - with colons just in case someone used -
	my $srcdst = $_[1]; # is it a source or destination port

	if (!($port =~ /^(\d+)\:(\d+)\z/)) {

		if (!(&Network::check_port($port))) {
			if ($srcdst eq 'src'){
				return _('Source port must be a valid port number or port range.');
			} else 	{
				return _('Destination port must be a valid port number or port range.');
			}
		}
	}
	else
	{
		my @ports = ($1, $2);
		if ($1 >= $2){
			if ($srcdst eq 'src'){
				return _('The Source port range has a first value that is greater than or equal to the second value.');
			} else 	{
				return _('The Destination port range has a first value that is greater than or equal to the second value.');
			}
		}
		foreach $_ (@ports)
		{
			if (!(&Network::check_port($_))) {
				if ($srcdst eq 'src'){
					return _('Source port must be a valid port number or port range.');
				} else 	{
					return _('Destination port must be a valid port number or port range.');
				}
			}
		}
		return;
	}
}

# Returns the common name of the subject of a certificate (or undef)
sub x509_common_name($) {
	my $file = shift;

	my @output = &system_output("/usr/bin/openssl", "x509", "-noout", "-subject",
		"-nameopt", "RFC2253", "-in", $file);

	return undef if ($? != 0);

	foreach my $line (@output) {
		chomp($line);

		# The attributes are separated by commas, special characters are escaped
		if ($line =~ m/^subject=\s*(?:(?:[^,\\]|\\.)*,)*?CN=((?:[^,\\]|\\.)*)/) {
			my $cn = $1;

			# Remove the escape characters
			$cn =~ s/\\(.)/$1/g;

			return $cn;
		}
	}

	return undef;
}

# Returns true if the value is a whole number, optionally within the given range
sub is_number($;$$) {
	my ($value, $min, $max) = @_;

	return 0 unless (defined $value && $value =~ m/^\d+\z/);

	return 0 if (defined $min && $value < $min);
	return 0 if (defined $max && $value > $max);

	return 1;
}

# Returns true if this system is a virtual machine
sub is_virtual_machine() {
	# Some hypervisors tell so
	return 1 if (-e "/sys/hypervisor/type");

	# Processors have a flag if they are virtual
	open(my $fh, "<", "/proc/cpuinfo") or return 0;

	while (my $line = <$fh>) {
		if ($line =~ m/^flags\s*:.*\bhypervisor\b/) {
			close($fh);

			return 1;
		}
	}

	close($fh);

	return 0;
}

# Returns true if the value is one of the given choices (e.g. "on" and "off").
# An undefined value (e.g. an unchecked checkbox) is treated as empty string.
sub is_one_of($@) {
	my ($value, @choices) = @_;

	$value //= "";

	return (grep { $_ eq $value } @choices) ? 1 : 0;
}

# Free text can contain anything, but must not break files that are separated by commas.
# These values are stored base64 encoded with a prefix (to be able to read what has been
# stored without it).
sub encode_csv_value($) {
	my $value = shift // "";

	return "" if ($value eq "");

	return "b64:" . MIME::Base64::encode_base64($value, "");
}

sub decode_csv_value($) {
	my $value = shift // "";

	if ($value =~ m/^b64:(.*)$/) {
		return MIME::Base64::decode_base64($1);
	}

	return $value;
}

# Checks if a remark is valid
#
# By default, a remark may only contain letters, digits, spaces and a few
# punctuation characters and has to start with a letter or digit.
# If $any_printable is true, any printable UTF-8 characters are allowed.
sub validremark($;$) {
	my $remark = shift;
	my $any_printable = shift;

	if ($any_printable) {
		# Try to decode $remark into UTF-8. If this doesn't work,
		# we assume that the string it not sane.
		if (!utf8::decode($remark)) {
			return 0;
		}

		# Check if the string only contains of printable characters.
		if ($remark =~ /^[[:print:]]*\z/) {
			return 1;
		}

		return 0;
	}

	# The remark must be between 1 and 255 characters long
	if (length ($remark) < 1 || length ($remark) > 255) {
		return 0;}
	# Only valid characters are a-z, A-Z, 0-9, umlauts, space, tab and -.:;|_()/
	if ($remark !~ /^[a-zäöüA-ZÖÄÜ0-9-.:;\|_()\/ \t]*\z/) {
		return 0;}
	# First character can only be a letter or a digit
	if (substr ($remark, 0, 1) !~ /^[a-zäöüA-ZÖÄÜ0-9]*\z/) {
		return 0;}
	# Last character can only be a letter, a digit or one of .:;_)
	if (substr ($remark, -1, 1) !~ /^[a-zöäüA-ZÖÄÜ0-9.:;_)]*\z/) {
		return 0;}
	return 1;
}

sub validemail {
    my $address = shift;
    my @parts = split( /\@/, $address );
    my $count=@parts;

    #check if we have one part before and after '@'
    return 0 if ( $count != 2 );

    #check if one of the parts starts or ends with a dot
    return 0 if ( substr($parts[0],0,1) eq '.' );
    return 0 if ( substr($parts[0],-1,1) eq '.' );
    return 0 if ( substr($parts[1],0,1) eq '.' );
    return 0 if ( substr($parts[1],-1,1) eq '.' );

    #check first addresspart (before '@' sign)
    return 0 if  ( $parts[0] !~ m/^[a-zA-Z0-9\.!\-\_\+#]+\z/ );

    #check second addresspart (after '@' sign)
    return 0 if  ( $parts[1] !~ m/^[a-zA-Z0-9\.\-]+\z/ );

    return 1;
}

#
# Currently only vpnmain use this three procs (readhasharray, writehasharray, findhasharray)
# The 'key' used is numeric but is perfectly unneeded! This will to be removed so don't use
# this code. Vpnmain will be splitted in parts: x509/pki, connection ipsec, connection other,... .
#
# If any_key is true, readhasharray and writehasharray accept any key instead
# of numeric ones only.
#
sub readhasharray {
    my ($filename, $hash, $any_key) = @_;
    %$hash = ();

    open(FILE, "<", $filename) or die "Unable to read file $filename";

    while (<FILE>) {
	my ($key, $rest, @temp);
	chomp;
	($key, $rest) = split (/,/, $_, 2);
	if ($any_key || $key =~ /^[0-9]+$/) {
	    @temp = split (/,/, $rest);
	    $hash->{$key} = \@temp;
        }
    }
    close FILE;
    return;
}

sub writehasharray {
    my ($filename, $hash, $any_key) = @_;
    my ($key, @temp, $i);

    my $fh = &open_for_writing($filename) or die "Unable to write to file $filename";

    foreach $key (keys %$hash) {
		if ($any_key || $key =~ /^[0-9]+$/) {
			print $fh "$key";
			foreach $i (0 .. $#{$hash->{$key}}) {
				my $val = $hash->{$key}[$i];

				# Remove any line breaks which would allow to inject more lines
				$val =~ s/[\r\n]//g if (defined $val);

				print $fh ",$val";
			}
			print $fh "\n";
		}
    }
    &close_file($fh) or die "Unable to write to file $filename";
    return;
}

sub findhasharraykey {
    foreach my $i (1 .. 1000000) {
	if ( ! exists $_[0]{$i}) {
	     return $i;
	}
    }
}

my $FIREWALL_RELOAD_INDICATOR = "${General::swroot}/firewall/reread";

sub firewall_config_changed() {
	open FILE, ">$FIREWALL_RELOAD_INDICATOR" or die "Could not open $FIREWALL_RELOAD_INDICATOR";
	close FILE;
}

sub firewall_needs_reload() {
	if (-e "$FIREWALL_RELOAD_INDICATOR") {
		return 1;
	}

	return 0;
}

sub firewall_reload() {
	&system("/usr/local/bin/firewallctrl");
}

sub number_cpu_cores() {
	open my $cpuinfo, "/proc/cpuinfo" or die "Can't open cpuinfo: $!\n";
	my $cores = scalar (map /^processor/, <$cpuinfo>);
	close $cpuinfo;

	return $cores;
}

# Parses the status of an OpenVPN server that has been written with "status-version 3"
#
# Returns a hash with:
#   updated - The time when the status has been written
#   clients - A list of all clients, each as a hash by the names of the columns
#   routes  - A list of all routes, each as a hash by the names of the columns
# Queries the state of the N2N connection with the given name from its
# management interface and returns the fields of the state (time, state, ...)
# or nothing
sub openvpn_state($;$) {
	my ($name, $timeout) = @_;

	# Only load the modules when they are needed
	require IO::Socket::UNIX;
	require Net::Telnet;

	my $socket = IO::Socket::UNIX->new(
		Type => Socket::SOCK_STREAM(),
		Peer => "/var/run/openvpn/${name}-n2n.sock",
	) or return ();

	my $telnet = Net::Telnet->new(
		Fhopen     => $socket,
		Telnetmode => 0,
		Timeout    => $timeout // 5,
		Errmode    => "return",
	);

	my @output = $telnet->cmd(
		String => "state",
		Prompt => "/(END.*\n|ERROR:.*\n)/",
	);

	$telnet->close();

	return () unless (defined $output[1]);

	chomp(my $state = $output[1]);

	return split(/,/, $state);
}

sub parse_openvpn_status(@) {
	my %status = (
		"updated" => undef,
		"clients" => [],
		"routes"  => [],
	);

	# The names of the columns of each type
	my %headers = ();

	foreach my $line (@_) {
		chomp(my $l = $line);

		my ($type, @fields) = split(/\t/, $l, -1);
		next unless (defined $type);

		# TIME<tab>[time]<tab>[time_t]
		if ($type eq "TIME") {
			$status{'updated'} = $fields[0];

		# HEADER<tab>[type]<tab>[column]...
		} elsif ($type eq "HEADER") {
			my $t = shift(@fields);

			$headers{$t} = [ @fields ];

		} elsif ($type eq "CLIENT_LIST" || $type eq "ROUTING_TABLE") {
			my %row = ();

			# Name all fields by their column
			@row{ @{ $headers{$type} || [] } } = @fields;

			push(@{ $status{ ($type eq "CLIENT_LIST") ? "clients" : "routes" } }, \%row);
		}
	}

	return %status;
}

# Function to format a string containing the amount of bytes to
# something human-readable.
sub format_bytes {
	# Private array which contains the units.
	my @units = qw(B KB MB GB TB PB);

	my $bytes = shift;
	my $unit;

	# Loop through the array of units.
	foreach my $element (@units) {
		# Assign current processed element to unit.
		$unit = $element;

		# Break loop if the bytes are less than the next unit.
		last if $bytes < 1024;

		# Divide bytes amount with 1024.
		$bytes /= 1024;
	}

	# Return the divided and rounded bytes count and the unit.
	return sprintf("%.2f %s", $bytes, $unit);
}

# Formats a rate in bits per second as something human-readable (decimal units).
sub format_bit_rate($) {
	my $rate = shift;

	my $unit;

	foreach my $element ("bit/s", "kbit/s", "Mbit/s", "Gbit/s", "Tbit/s") {
		$unit = $element;

		last if $rate < 1000;

		$rate /= 1000;
	}

	return sprintf("%.2f %s", $rate, $unit);
}

# Returns the labels of all file systems as a hash (device name => label),
# e.g. "sr0" => "IPFire 2.29 x86_64".
sub block_device_labels() {
	my %labels = ();

	my $dir = "/dev/disk/by-label";

	foreach my $entry (&list_directory($dir)) {
		next unless (-l "$dir/$entry");

		my $device = (split(/\//, readlink("$dir/$entry")))[-1];

		# The names of the links have special characters as \xNN
		(my $label = $entry) =~ s/\\x([0-9a-fA-F]{2})/chr(hex($1))/ge;

		$labels{$device} = $label;
	}

	return %labels;
}

# Returns the traffic that vnstat has recorded for an interface (or undef).
#
# The mode is one of "f" (five minutes), "h" (hours), "d" (days), "m" (months)
# or "t" (the days with the most traffic). Returns a reference to a list of
# hashes with the time (timestamp) and the bytes that have been received (rx)
# and sent (tx), as well as the total of all time.
sub vnstat($$$) {
	my ($device, $mode, $limit) = @_;

	return undef unless ($device =~ m/^[\w\.\-]+$/ && $mode =~ m/^[fhdmt]$/ && $limit =~ m/^\d+$/);

	my $output = join("", &system_output({ stderr => 0 }, "/usr/bin/vnstat", "-i", $device, "--json", $mode, $limit));

	my $data = eval { JSON::PP::decode_json($output) };
	return undef unless (ref $data eq "HASH" && ref $data->{'interfaces'} eq "ARRAY" && @{ $data->{'interfaces'} });

	my $traffic = $data->{'interfaces'}->[0]->{'traffic'} || {};

	my %keys = ("f" => "fiveminute", "h" => "hour", "d" => "day", "m" => "month", "t" => "top");

	return {
		"total"   => $traffic->{'total'} || { "rx" => 0, "tx" => 0 },
		"entries" => [ map { { "time" => $_->{'timestamp'}, "rx" => $_->{'rx'}, "tx" => $_->{'tx'} } }
			@{ $traffic->{ $keys{$mode} } || [] } ],
	};
}

# Cloud Stuff

sub running_in_cloud() {
	return &running_on_ec2() || &running_on_gcp();
}

sub running_on_ec2() {
	if (-e "/var/run/aws-instance-id") {
		return 1;
	}

	return 0;
}

sub running_on_gcp() {
	if (-e "/var/run/gcp-instance-id") {
		return 1;
	}

	return 0;
}

# Reads a single value from a file (e.g. from /sys or /proc) and returns it
# without any surrounding whitespace. Returns nothing if the file cannot be read
# or is empty.
sub read_value($) {
	my $file = shift;

	my ($value) = &read_file($file);
	return unless (defined $value);

	$value =~ s/\0//g;
	$value =~ s/^\s+//;
	$value =~ s/\s+$//;

	return ($value ne "") ? $value : undef;
}

# Returns the amount of memory (in bytes) as a hash (e.g. MemTotal, MemFree,
# MemAvailable, SwapTotal, SwapFree).
sub meminfo() {
	my %meminfo = ();

	foreach my $line (&read_file("/proc/meminfo")) {
		$meminfo{$1} = $2 * 1024 if ($line =~ m/^(\w+):\s+(\d+) kB/);
	}

	return %meminfo;
}

# Returns information about the processor(s) as a hash with the model
# (model), the number of threads (threads), cores (cores) and sockets
# (sockets), and a list of the flags (flags).
sub cpuinfo() {
	my %cpu = ( "threads" => 0, "flags" => [] );
	my %cores = ();

	my $physical_id = 0;
	my $core_count;

	foreach my $line (&read_file("/proc/cpuinfo")) {
		my ($key, $value) = split(/\s*:\s*/, $line, 2);
		next unless (defined $key && defined $value);

		if ($key eq "processor") {
			$cpu{'threads'}++;
		} elsif ($key eq "model name" || $key eq "Hardware" || $key eq "cpu model") {
			$cpu{'model'} //= $value;
		} elsif ($key eq "flags" || $key eq "Features") {
			$cpu{'flags'} = [ split(/\s+/, $value) ] unless (@{ $cpu{'flags'} });
		} elsif ($key eq "physical id") {
			$physical_id = $value;
		} elsif ($key eq "cpu cores") {
			$cores{$physical_id} = $value;
		}
	}

	$cpu{'sockets'} = scalar keys %cores;

	# Not every architecture tells us about cores
	$cpu{'cores'} = 0;
	$cpu{'cores'} += $_ foreach (values %cores);
	$cpu{'cores'} ||= $cpu{'threads'};

	return %cpu;
}

# Returns a list of all disks as hash references with the name (name), the
# model (model), the size in bytes (size) and the type (type: NVMe, SSD or
# HDD). Virtual devices are ignored.
sub block_devices() {
	my @disks = ();

	opendir(my $dh, "/sys/block") or return;
	my @names = sort grep { !m/^\./ } readdir($dh);
	closedir($dh);

	foreach my $name (@names) {
		next if ($name =~ m/^(loop|ram|zram|dm-|md|nbd|sr|fd)\d*/);

		my $size = (&read_value("/sys/block/$name/size") // 0) * 512;
		next unless ($size);

		my $rotational = &read_value("/sys/block/$name/queue/rotational");

		my $type;
		if ($name =~ m/^nvme/) {
			$type = "NVMe";
		} elsif (defined $rotational) {
			$type = $rotational ? "HDD" : "SSD";
		}

		push(@disks, {
			"name"  => $name,
			"model" => join(" ", grep { defined } (&read_value("/sys/block/$name/device/vendor"),
				&read_value("/sys/block/$name/device/model"))),
			"size"  => $size,
			"type"  => $type,
		});
	}

	return @disks;
}

# Returns a list of all mounted file systems on block devices as hash references
# with the device (device), the mount point (mountpoint), and the size, used and
# free space in bytes (size, used, free).
sub filesystems() {
	my @filesystems = ();

	my @lines = &system_output({ stderr => 0 }, "/bin/df", "-B1", "-P");
	shift(@lines);

	foreach my $line (@lines) {
		next unless ($line =~ m/^(\/dev\/\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+\d+%\s+(.+)$/);

		my ($device, $size, $used, $free, $mountpoint) = ($1, $2, $3, $4, $5);
		next unless ($size);

		push(@filesystems, {
			"device"     => $device,
			"mountpoint" => $mountpoint,
			"size"       => $size,
			"used"       => $used,
			"free"       => $free,
		});
	}

	return @filesystems;
}

# Returns information about a network interface as a hash with the MAC address
# (mac), the driver (driver), the link state (state: up, down or unknown) and
# the speed in Mbit/s (speed), if known.
sub network_interface_info($) {
	my $dev = shift;

	return unless ($dev =~ m/^[\w\.\-]+$/ && -d "/sys/class/net/$dev");

	my %info = ( "mac" => &read_value("/sys/class/net/$dev/address") );

	# The driver is a link to the directory of the driver
	if (my $driver = readlink("/sys/class/net/$dev/device/driver")) {
		$info{'driver'} = (split(/\//, $driver))[-1];
	}

	my $state = &read_value("/sys/class/net/$dev/operstate") // "";
	$info{'state'} = ($state eq "up" || $state eq "down") ? $state : "unknown";

	# The speed is not known (-1) if there is no link or for virtual devices
	my $speed = &read_value("/sys/class/net/$dev/speed");
	$info{'speed'} = $speed if (defined $speed && $speed > 0);

	return %info;
}

1;
