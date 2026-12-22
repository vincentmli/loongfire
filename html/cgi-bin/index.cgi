#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2007-2026  IPFire Team  <info@ipfire.org>                     #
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

use strict;
use Sort::Naturally;

# enable only the following on debugging purpose
#use warnings;
#use CGI::Carp 'fatalsToBrowser';

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";
require "${General::swroot}/filesystem-functions.pl";
require "${General::swroot}/wireguard-functions.pl";
require "${General::swroot}/ovpn-functions.pl";
require "/opt/pakfire/lib/functions.pl";

use UI::Form;
use UI::Table;

my %cgiparams=();
my %pppsettings=();
my %modemsettings=();
my %netsettings=();
my %ddnssettings=();
my %proxysettings=();
my %vpnsettings=();
my %vpnconfig=();
my %ovpnconfig=();
my $warnmessage = '';
my $refresh = "";
my $ipaddr='';
my $showbox=0;
my $showipsec=0;
my $showovpn=0;

&Header::showhttpheaders();

$cgiparams{'ACTION'} = '';
&Header::getcgihash(\%cgiparams);
$pppsettings{'VALID'} = '';
$pppsettings{'PROFILENAME'} = 'None';
&General::readhash("${General::swroot}/ppp/settings", \%pppsettings);
&General::readhash("${General::swroot}/modem/settings", \%modemsettings);
&General::readhash("${General::swroot}/ethernet/settings", \%netsettings);
&General::readhash("${General::swroot}/ddns/settings", \%ddnssettings);
&General::readhash("${General::swroot}/proxy/advanced/settings", \%proxysettings);
&General::readhash("${General::swroot}/vpn/settings", \%vpnsettings);

# Returns the names of all enabled IPsec connections that use IKEv1
sub ikev1_connections() {
	my @names = ();

	# There is nothing to warn about if IPsec is disabled
	return @names unless ($vpnsettings{'ENABLED'} eq 'on' || $vpnsettings{'ENABLED_BLUE'} eq 'on');

	foreach my $key (sort { ncmp($vpnconfig{$a}[1], $vpnconfig{$b}[1]) } keys %vpnconfig) {
		next unless ($vpnconfig{$key}[0] eq 'on');

		# Connections without an IKE version default to IKEv1
		next if ($vpnconfig{$key}[29] eq 'ikev2');

		push(@names, $vpnconfig{$key}[1]);
	}

	return @names;
}
my %mainsettings = ();
&General::readhash("${General::swroot}/main/settings", \%mainsettings);

my $connstate = &Header::connectionstatus();

if ($connstate =~ /@{[ _('Connecting...') ]}/ || /@{[ _('Not connected...') ]}/ ){
	$refresh = "<meta http-equiv='refresh' content='5;'>";
} elsif ($connstate =~ /@{[ _('Dial on Demand Waiting') ]}/ || -e "${General::swroot}/main/refreshindex") {
	$refresh = "<meta http-equiv='refresh' content='30;'>";
}

# Only accept the number of an existing profile
if ($cgiparams{'ACTION'} eq _('Connect With Profile')
		&& (!&General::is_number($cgiparams{'PROFILE'}, 1, 5)
		|| ! -e "${General::swroot}/ppp/settings-$cgiparams{'PROFILE'}")) {
	$cgiparams{'ACTION'} = '';
}

if ($cgiparams{'ACTION'} eq _('Connect With Profile'))
{
	my $profile = $cgiparams{'PROFILE'};
	my %tempcgiparams = ();
	$tempcgiparams{'PROFILE'} = '';
	&General::readhash("${General::swroot}/ppp/settings-$cgiparams{'PROFILE'}",
		\%tempcgiparams);

	# make a link from the selected profile to the "default" one.
	unlink("${General::swroot}/ppp/settings");
	link("${General::swroot}/ppp/settings-$cgiparams{'PROFILE'}",
		"${General::swroot}/ppp/settings");
	&General::touch("${General::swroot}/ppp/updatesettings");
	# read in the new params "early".
	%cgiparams = ();
	&General::readhash("${General::swroot}/ppp/settings", \%cgiparams);
	$cgiparams{'PROFILE'} = $profile;
	$cgiparams{'BACKUPPROFILE'} = $profile;
	&General::writehash("${General::swroot}/ppp/settings-$cgiparams{'PROFILE'}",
		\%cgiparams);

	&General::log("@{[ _('Profile Made Current:') ]} $tempcgiparams{'PROFILENAME'}");
	$cgiparams{'ACTION'} = _('Connect');
}

if ($cgiparams{'ACTION'} eq _('Connect')) {
	&General::system('/usr/local/bin/redctrl', 'start') == 0
	or &General::log("Dial failed: $?"); sleep 1;
}elsif ($cgiparams{'ACTION'} eq _('Disconnect')) {
	&General::system('/usr/local/bin/redctrl', 'stop') == 0
	or &General::log("Hangup failed: $?"); sleep 1;
}

my $c;
my $maxprofiles = 5;
my @profilenames = ();

for ($c = 1; $c <= $maxprofiles; $c++)
{
	my %temppppsettings = ();
	$temppppsettings{'PROFILENAME'} = '';
	&General::readhash("${General::swroot}/ppp/settings-$c", \%temppppsettings);
	$profilenames[$c] = $temppppsettings{'PROFILENAME'};
}
my $dialButtonDisabled = "disabled='disabled'";

&Header::openpage('', 1, $refresh);
if (my ($address) = &General::read_file("${General::swroot}/red/local-ipaddress")) {
	$ipaddr = $address;
}

my @warnings = ();

# Warn about IPsec connections that still use IKEv1 which will be removed from strongSwan
&General::readhasharray("${General::swroot}/vpn/config", \%vpnconfig);
my @ikev1 = &ikev1_connections();
if (@ikev1) {
	push(@warnings, sprintf(
		_('Support for IKEv1 will be removed from strongSwan in a future release. Please migrate the following IPsec connections to IKEv2: %s'),
		join(", ", map { &Header::escape($_) } @ikev1)
	));
}

# Diskspace usage warning
my %volumes = &Filesystem::volumes_status(df => "True");

# The most space in bytes that has to be available on any
# filesystem before a warning is being shown.
my $diskspace_warning_limit = 2 * 1024 ** 3;

# Snapshots are only supported on a BTRFS with the new layout
my $has_snapshots = &Filesystem::has_snapshots();

foreach my $device (sort keys %volumes) {
	# Grab the size of the filesystem and the space that is still available.
	my $size = $volumes{$device}{'size'};
	my $avail = $volumes{$device}{'avail'};

	# Only check volumes that are mounted and have a size.
	if ($size) {
		# Warn as soon as less than 10% of the filesystem are available.
		my $threshold = $size / 10;

		# That would be a lot of space on a large disk, where a warning
		# is only helpful once there is as little left as there would be
		# on a small one. So never ask for more than 2 GiB to be available.
		if ($threshold > $diskspace_warning_limit) {
			$threshold = $diskspace_warning_limit;
		}

		if ($avail < $threshold) {
			push(@warnings, sprintf(_('Filesystem Full: %s <strong>Free=%s</strong>'), &Header::escape($device), &General::format_bytes($avail)));
		}
	}

	# Check if the root filesystem has got snapshots.
	if ($has_snapshots && (($volumes{$device}{"mpoint"} // "") eq "/") && (($volumes{$device}{"filesystem"} // "") eq "btrfs")) {
		# Get the current active subvolume ID.
		my $id = &Filesystem::btrfs_get_active_subvolume();

		# Check if an ID could be grabbed and if the filesystem is in read-only mode.
		if ($id && &Filesystem::btrfs_is_subvolume_read_only($id)) {
			push(@warnings, _('Read-Only Filesystem: Any changes will be lost when the system is rebooted or powered off.'));
		}
	}
}

# S.M.A.R.T. health warning
foreach my $file (glob("/var/run/smartctl_out_hddtemp-*")) {
	my ($disk) = ($file =~ m/^[^-]*-([^-]*)/);

	if (grep { /SAVE ALL DATA/ } &General::read_file($file)) {
		push(@warnings, sprintf(_('Device: %s reports S.M.A.R.T. error'), &Header::escape("/dev/$disk")));
	}
}

my %coredb = &Pakfire::coredbinfo();
if (defined $coredb{'AvailableRelease'}) {
	push(@warnings, "<a href='pakfire.cgi'>@{[ sprintf(_('<strong>Notice:</strong> There is a core update from %s to %s available.'), &Header::escape($coredb{'Release'}), &Header::escape($coredb{'AvailableRelease'})) ]}</a>");
}

# Don't ask for a restart while pakfire is still running
if ( -e "/var/run/need_reboot" && !&Pakfire::is_locked() ) {
	push(@warnings, _('An Update Requires a Restart'));
}

# Show any warnings first
&Header::warningbox(@warnings);

print "<div class='dashboard'>\n<div>\n";

&Header::opensection(_('Internet'));
if ( ( $pppsettings{'VALID'} eq 'yes' && $modemsettings{'VALID'} eq 'yes' ) || &Network::is_red_mode_ip()) {
	if (my ($address) = &General::read_file("${General::swroot}/ddns/ipcache")) {
		$ipaddr = $address;
	}
	if (my ($address) = &General::read_file("${General::swroot}/red/local-ipaddress")) {
		$ipaddr = $address;
	}
} elsif ($modemsettings{'VALID'} eq 'no') {
	print "@{[ _('Modem settings have errors') ]}\n";
} else {
	print "@{[ _('Profile has errors') ]}\n";
}

# The state of the connection
my ($state_class, $state_text) = ("is-disconnected", _('Not connected...'));
my $connected_for = "";

if (-e "${General::swroot}/red/active") {
	($state_class, $state_text) = ("is-connected", _('Connected'));
	$connected_for = &General::age("${General::swroot}/red/active");
} elsif (index($connstate, _('Connecting...')) >= 0) {
	($state_class, $state_text) = ("is-connecting", _('Connecting...'));
} elsif (index($connstate, _('Idle')) >= 0) {
	($state_class, $state_text) = ("is-disabled", _('Idle'));
}

print "<div class='status is-large $state_class'>" . &Header::escape($state_text) . "</div>\n";
print "<p class='has-text-centered has-text-muted'>" . &Header::escape($connected_for) . "</p>\n" if ($connected_for ne "");

# The facts about the connection
my @facts = ();

push(@facts, [ _('IP Address'), "<a href='/cgi-bin/pppsetup.cgi'>" . &Header::escape($ipaddr) . "</a>" ]) if ($ipaddr ne "");

my $HOSTNAME = (gethostbyaddr(pack("C4", split(/\./, $ipaddr)), 2))[0];
if ( "$HOSTNAME" ne "" ) {
	push(@facts, [ _('Hostname:'), &Header::escape($HOSTNAME) ]);
}

if ( -e "${General::swroot}/red/remote-ipaddress" ) {
	my ($GATEWAY) = &General::read_file("${General::swroot}/red/remote-ipaddress");

	push(@facts, [ _('Gateway:'), &Header::escape($GATEWAY) ]);
}

if (&Network::is_red_wireless()) {
	my $iface = $netsettings{"RED_DEV"} || "red0";

	my $essid        = &Network::wifi_get_essid($iface);
	my $frequency    = &Network::wifi_get_frequency($iface);
	my $access_point = &Network::wifi_get_access_point($iface);
	my $bit_rate     = &Network::wifi_get_bit_rate($iface);
	my $signal_level = &Network::wifi_get_signal_level($iface);

	push(@facts,
		[ _('WiFi Network:'), &Header::escape("$essid ($access_point @ $frequency)") ],
		[ _('Uplink Bit Rate:'), &Header::escape("$bit_rate ($signal_level)") ],
	);
}

print &Header::facts(@facts);

#Dial profiles
if ( $netsettings{'RED_TYPE'} ne "STATIC" && $netsettings{'RED_TYPE'} ne "DHCP" ){
	if ( ( $pppsettings{'VALID'} eq 'yes' ) || &Network::is_red_mode_ip() ) {
		my @profiles = ();

		for ($c = 1; $c <= $maxprofiles; $c++)
		{
			if ($profilenames[$c] ne '') {
				$dialButtonDisabled = "";
				push(@profiles, [ $c, "$c. $profilenames[$c]" ]);
			}
		}
		$dialButtonDisabled = "disabled='disabled'" if (-e '/var/run/ppp-ipfire.pid' || -e "${General::swroot}/red/active");

		my $form = UI::Form->new(values => { "PROFILE" => $pppsettings{'PROFILE'} });

		$form->select("PROFILE", _('Profile:'), options => \@profiles);
		$form->submit(_('Connect With Profile'), disabled => ($dialButtonDisabled ne ""));

		print $form->render();

		print UI::Form::button_bar(
			{ label => _('Connect') },
			{ label => _('Disconnect') },
		);
	} else {
		print "<p class='has-text-danger'>@{[ _('Profile has errors') ]}</p>";
	}
}

&Header::closesection();

&Header::opensection(_('System'));
# The state of the system
@facts = ();

my ($uptime) = split(/\s+/, (&General::read_file("/proc/uptime"))[0] // "");
push(@facts, [ _('Uptime'), &Header::escape(&General::format_time(int($uptime))) ]) if ($uptime);

my ($load) = join(" ", (split(/\s+/, (&General::read_file("/proc/loadavg"))[0] // ""))[0 .. 2]);
push(@facts, [ _('Load'), &Header::escape($load) ]) if ($load =~ m/\d/);

# The memory that is used by programs (and not by caches)
my %meminfo = ();
foreach my $line (&General::read_file("/proc/meminfo")) {
	$meminfo{$1} = $2 * 1024 if ($line =~ m/^(\w+):\s+(\d+) kB/);
}

if ($meminfo{'MemTotal'}) {
	my $used = $meminfo{'MemTotal'} - ($meminfo{'MemAvailable'} // $meminfo{'MemFree'} // 0);

	push(@facts, [ _('Memory'), &Header::percentbar(sprintf("%d%%", 100 * $used / $meminfo{'MemTotal'}))
		. " " . &Header::escape(&General::format_bytes($used) . " / " . &General::format_bytes($meminfo{'MemTotal'})) ]);
}

# The root filesystem
my @df_root = &General::system_output({ stderr => 0 }, "/bin/df", "-B1", "-P", "/");
if (my ($size, $used) = (($df_root[1] // "") =~ m/^\S+\s+(\d+)\s+(\d+)\s+/)) {
	push(@facts, [ _('Disk'), &Header::percentbar(sprintf("%d%%", 100 * $used / $size))
		. " " . &Header::escape(&General::format_bytes($used) . " / " . &General::format_bytes($size)) ]) if ($size);
}

push(@facts, [ _('Core-Update-Level:'), "<a href='/cgi-bin/pakfire.cgi'>" . &Header::escape($coredb{'Release'}) . "</a>" ]) if (defined $coredb{'Release'});

print &Header::facts(@facts);

&Header::closesection();

# The second column
print "</div>\n<div>\n";

&Header::opensection(_('Networks'));
my $table = UI::Table->new(columns => [
	{ title => _('Network'),    html => 1, class => "has-text-centered" },
	{ title => _('IP Address'), align => "center" },
	{ title => _('Status'),     align => "center" },
]);

if ( $netsettings{'GREEN_DEV'} ) {
	my $sub=&Network::convert_netmask2prefix($netsettings{'GREEN_NETMASK'});
	my $proxy = _('Proxy Off');

	if ( $proxysettings{'ENABLE'} eq 'on' ) {
		$proxy = _('Proxy On');
		if ( $proxysettings{'TRANSPARENT'} eq 'on' ) { $proxy .= " (transparent)"; }
	}

	$table->add_row([
		{ html => "<a href='/cgi-bin/dhcp.cgi'><strong>@{[ &Header::escape(_('LAN')) ]}</strong></a>", class => "zone green" },
		"$netsettings{'GREEN_ADDRESS'}/$sub",
		$proxy,
	]);
}
if (&Network::is_zone_available("blue")) {
	my $sub=&Network::convert_netmask2prefix($netsettings{'BLUE_NETMASK'});
	my $proxy = _('Proxy Off');

	if ( $proxysettings{'ENABLE_BLUE'} eq 'on' ) {
		$proxy = _('Proxy On');
		if ( $proxysettings{'TRANSPARENT_BLUE'} eq 'on' ) { $proxy .= " (transparent)"; }
	}

	$table->add_row([
		{ html => "<a href='/cgi-bin/wireless.cgi'><strong>@{[ &Header::escape(_('Wireless')) ]}</strong></a>", class => "zone blue" },
		"$netsettings{'BLUE_ADDRESS'}/$sub",
		$proxy,
	]);
}
if (&Network::is_zone_available("orange")) {
	my $sub=&Network::convert_netmask2prefix($netsettings{'ORANGE_NETMASK'});

	$table->add_row([
		{ html => "<a href='/cgi-bin/firewall.cgi'><strong>@{[ &Header::escape(_('DMZ')) ]}</strong></a>", class => "zone orange" },
		"$netsettings{'ORANGE_ADDRESS'}/$sub",
		{ text => _('Online'), class => "has-text-success" },
	]);
}
#check if IPSEC is running
if ( $vpnsettings{'ENABLED'} eq 'on' || $vpnsettings{'ENABLED_BLUE'} eq 'on' ) {
	$table->add_row([
		{ html => "<a href='/cgi-bin/vpnmain.cgi'><strong>@{[ &Header::escape(_('IPsec')) ]}</strong></a>", class => "zone ipsec" },
		"",
		{ text => _('Online'), class => "has-text-success" },
	]);
}

#check if OpenVPN is running
my %confighash=();
&General::readhash("${General::swroot}/ovpn/settings", \%confighash);

if (($confighash{'ENABLED'} eq "on") ||
    ($confighash{'ENABLED_BLUE'} eq "on") ||
    ($confighash{'ENABLED_ORANGE'} eq "on")) {
	my ($ovpnip,$sub) = split("/",$confighash{'DOVPN_SUBNET'});
	$sub=&Network::get_prefix($confighash{'DOVPN_SUBNET'});
	$ovpnip="$ovpnip/$sub";

	$table->add_row([
		{ html => "<a href='/cgi-bin/ovpnmain.cgi'><strong>OpenVPN</strong></a>", class => "zone openvpn" },
		$ovpnip,
		{ text => _('Online'), class => "has-text-success" },
	]);
}

# Show WireGuard status
if (&Wireguard::is_enabled()) {
	my $network = $Wireguard::settings{'CLIENT_POOL'};

	$table->add_row([
		{ html => "<a href='/cgi-bin/wireguard.cgi'><strong>@{[ &Header::escape(_('WireGuard')) ]}</strong></a>", class => "zone wireguard" },
		$network,
		{ text => _('Online'), class => "has-text-success" },
	]);
}

print $table->render();

&Header::closesection();

#Check if there are any vpns configured (ipsec and openvpn)
foreach my $key (sort { ncmp($vpnconfig{$a}[1],$vpnconfig{$b}[1]) } keys %vpnconfig) {
	if ($vpnconfig{$key}[0] eq 'on' && $vpnconfig{$key}[3] ne 'host'){
		$showipsec=1;
		$showbox=1;
		last;
	}
}
&General::readhasharray("${General::swroot}/ovpn/ovpnconfig", \%ovpnconfig);
foreach my $dkey (sort { ncmp($ovpnconfig{$a}[1],$ovpnconfig{$b}[1])} keys %ovpnconfig) {
	if (($ovpnconfig{$dkey}[3] eq 'net') && (-e "/var/run/$ovpnconfig{$dkey}[1]n2n.pid")){
		$showbox=1;
		$showovpn=1;
		last;
	}
}

# WireGuard net-to-net connections (they do not depend on the settings of the roadwarriors)
my @wireguard_peers = grep { $Wireguard::peers{$_}[0] eq 'on' && $Wireguard::peers{$_}[1] eq 'net' }
	sort { ncmp($Wireguard::peers{$a}[2], $Wireguard::peers{$b}[2]) } keys %Wireguard::peers;

$showbox = 1 if (@wireguard_peers);

if ($showbox){
# Start of Box wich contains all vpn connections
	&Header::opensection(_('VPN'));

	# All connections are in one table (their colours say what kind they are)
	my $vpn = UI::Table->new(columns => [
		{ title => _('Connection') },
		{ title => _('IP Address'), align => "center", html => 1 },
		{ title => _('Status') },
	]);

	#show ipsec connectiontable
	if ( $showipsec ) {
		my @status = &General::system_output({ stderr => 0 }, "/usr/local/bin/ipsecctrl", "I");

		foreach my $key (sort { uc($vpnconfig{$a}[1]) cmp uc($vpnconfig{$b}[1]) } keys %vpnconfig) {
			if ($vpnconfig{$key}[0] eq 'on' && $vpnconfig{$key}[3] ne 'host') {
				my @n = ();

				my @networks = split(/\|/, $vpnconfig{$key}[11]);
				foreach my $network (@networks) {
					my ($vpnip, $vpnsub) = split("/", $network);
					$vpnsub = &Network::convert_netmask2prefix($vpnsub) || $vpnsub;
					push(@n, &Header::escape("$vpnip/$vpnsub"));
				}

				my $activeclass = "is-disconnected";
				my $activestatus = _('DISCONNECTED');
				if ($vpnconfig{$key}[33] eq "add") {
					$activeclass = "is-connecting";
					$activestatus = _('WAITING');
				}
				if ($vpnconfig{$key}[0] eq 'off') {
					$activeclass = "is-disabled";
					$activestatus = _('DISCONNECTED');
				} else {
					foreach my $line (@status) {
						if (($line =~ /\"$vpnconfig{$key}[1]\".*IPsec SA established/) || ($line =~/$vpnconfig{$key}[1]\{.*INSTALLED/ )){
							$activeclass = "is-connected";
							$activestatus = _('CONNECTED');
							last;
						} elsif ($line =~ /$vpnconfig{$key}[1]\[.*CONNECTING/) {
							$activeclass = "is-connecting";
							$activestatus = _('CONNECTING');
						} elsif ($line =~ /$vpnconfig{$key}[1]\{.*ROUTED/) {
							$activeclass = "is-connecting";
							$activestatus = _('ON-DEMAND');
						}
					}
				}

				$vpn->add_row([
					{ text => $vpnconfig{$key}[1], class => "zone ipsec" },
					join("<br>", @n),
					{ text => $activestatus, class => "status $activeclass" },
				]);
			}
		}

	}

	# Check if there is any OpenVPN connection configured.
	if ( $showovpn ){
		# Print the OpenVPN N2N connection status.
		if ( -d "${General::swroot}/ovpn/n2nconf") {
			foreach my $dkey (sort { ncmp ($ovpnconfig{$a}[1],$ovpnconfig{$b}[1])} keys %ovpnconfig) {
				if (($ovpnconfig{$dkey}[3] eq 'net') && (-e "/var/run/$ovpnconfig{$dkey}[1]n2n.pid")){
					my $display = _('DISCONNECTED');
					my $display_class = "is-disconnected";
					if (&OpenVPN::n2n_status($ovpnconfig{$dkey}[1]) eq "CONNECTED") {
						$display_class = "is-connected";
						$display = _('CONNECTED');
					}
					#make cidr from ip
					my ($vpnip,$vpnsub) = split("/",$ovpnconfig{$dkey}[11]);
					my $vpnsub=&Network::get_prefix($ovpnconfig{$dkey}[11]);
					my $vpnip="$vpnip/$vpnsub";

					$vpn->add_row([
						{ text => $ovpnconfig{$dkey}[1], class => "zone openvpn" },
						$vpnip,
						{ text => $display, class => "status $display_class" },
					]);
				}
			}
		}

	}

	# Show the WireGuard connections
	if (@wireguard_peers) {
		foreach my $key (@wireguard_peers) {
			my $name     = $Wireguard::peers{$key}[2];
			my $pubkey   = $Wireguard::peers{$key}[3];
			my $endpoint = $Wireguard::peers{$key}[6];

			# WireGuard performs a handshake every two minutes, so we are connected if there has been one recently
			my %dump = &Wireguard::dump("wg$key");
			my $status = $dump{$pubkey};
			my $connected = (time - ($status->{"latest-handshake"} // 0)) <= 120;

			$vpn->add_row([
				{ text => $name, class => "zone wireguard" },
				$endpoint,
				{ text => $connected ? _('CONNECTED') : _('DISCONNECTED'),
					class => "status " . ($connected ? "is-connected" : "is-disconnected") },
			]);
		}

	}

	print $vpn->render();

	&Header::closesection();
}

print "</div>\n</div>\n";

&Header::closepage();
