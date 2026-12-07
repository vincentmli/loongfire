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
use Socket;
use IO::Socket;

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

# Calls a process in the background and returns nothing
sub system_background($) {
	my $pid = fork();

	unless ($pid) {
		my $rc = &system(@_);
		exit($rc);
	}

	return 0;
}

# Returns the output of a shell command
sub system_output($) {
	my @command = @_;
	my $pid;
	my @output = ();

	unless ($pid = open(OUTPUT, "-|")) {
		open(STDERR, ">&STDOUT");
		exec { ${command[0]} } @command;
		die "Could not execute @command: $!";
	}

	while (<OUTPUT>) {
		push(@output, $_);
	}

	# Closing the pipe waits for the process, so that $? holds its exit code
	close(OUTPUT);

	return @output;
}

# Calls a shell command and throws away the output
sub system($) {
	my @command = @_;

	open(SAVEOUT, ">&STDOUT");
	open(SAVEERR, ">&STDERR");

	open(STDOUT, ">/dev/null");
	open(STDERR, ">&STDOUT");

	select(STDERR); $|=1;
	select(STDOUT); $|=1;

	my $rc = &safe_system(@command);

	close(STDOUT);
	close(STDERR);

	# Restore
	open(STDOUT, ">&SAVEOUT");
	open(STDERR, ">&SAVEERR");

	return $rc;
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
	&system('logger', '-t', $tag, $logmessage);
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

	open(FILE, $filename) or die "Unable to read file $filename";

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
	open(FILE, ">${filename}") or die "Unable to write file $filename";
	flock FILE, 2;
	foreach $var (keys %$hash)
	{
		if ( $var eq "__CGI__"){next;}
		$val = $hash->{$var};
		# Darren Critchley Jan 17, 2003 added the following because when submitting with a graphic, the x and y
		# location of the mouse are submitted as well, this was being written to the settings file causing
		# some serious grief! This skips the variable.x and variable.y
		if (!($var =~ /(.x|.y)$/)) {
			if ($val =~ / /) {
				$val = "\'$val\'"; }
			if (!($var =~ /^ACTION/)) {
				print FILE "${var}=${val}\n"; }
		}
	}
	close FILE;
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
					$errormessage=$errormessage._('The subnet address is already in use for an OpenVPN net-to-net connection.')." $ovpnconfhash{$key}[1] <br>";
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
			$errormessage=$errormessage._('Subnet address already in use.')." $ccdconfhash{$key}[0]<br>";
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
							$errormessage=_('The given subnet address is already used by an IPsec network.')." Name:  $ipsecconf{$key}[1]";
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

	if (!($port =~ /^(\d+)\:(\d+)$/)) {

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
    return 0 if  ( $parts[0] !~ m/^[a-zA-Z0-9\.!\-\_\+#]+$/ );

    #check second addresspart (after '@' sign)
    return 0 if  ( $parts[1] !~ m/^[a-zA-Z0-9\.\-]+$/ );

    return 1;
}

#
# Currently only vpnmain use this three procs (readhasharray, writehasharray, findhasharray)
# The 'key' used is numeric but is perfectly unneeded! This will to be removed so don't use
# this code. Vpnmain will be splitted in parts: x509/pki, connection ipsec, connection other,... .
#
sub readhasharray {
    my ($filename, $hash) = @_;
    %$hash = ();

    open(FILE, $filename) or die "Unable to read file $filename";

    while (<FILE>) {
	my ($key, $rest, @temp);
	chomp;
	($key, $rest) = split (/,/, $_, 2);
	if ($key =~ /^[0-9]+$/) {
	    @temp = split (/,/, $rest);
	    $hash->{$key} = \@temp;
        }
    }
    close FILE;
    return;
}

sub writehasharray {
    my ($filename, $hash) = @_;
    my ($key, @temp, $i);

    open(FILE, ">$filename") or die "Unable to write to file $filename";

    foreach $key (keys %$hash) {
		if ($key =~ /^[0-9]+$/) {
			print FILE "$key";
			foreach $i (0 .. $#{$hash->{$key}}) {
				print FILE ",$hash->{$key}[$i]";
			}
			print FILE "\n";
		}
    }
    close FILE;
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

1;
