#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2005-2026  IPFire Team                                        #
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

# enable only the following on debugging purpose
#use warnings;
#use CGI::Carp 'fatalsToBrowser';

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";
require "${General::swroot}/graphs.pl";

my %netsettings = ();
&General::readhash("${General::swroot}/ethernet/settings", \%netsettings);

my %dhcpinfo = ();

# The names of all zones
my %names = (
	"red"    => _('RED'),
	"green"  => _('GREEN'),
	"blue"   => _('BLUE'),
	"orange" => _('ORANGE'),
);

# The interfaces of all zones
my %zones = ();

# RED
if ($netsettings{'RED_TYPE'} eq 'PPPOE') {
	$zones{'red'} = "ppp0";
} elsif ($netsettings{'RED_DEV'} ne $netsettings{'GREEN_DEV'}) {
	$zones{'red'} = $netsettings{'RED_DEV'};
}

# GREEN
$zones{'green'} = $netsettings{'GREEN_DEV'};

# BLUE & ORANGE
foreach my $zone ("blue", "orange") {
	my $dev = $netsettings{uc($zone) . "_DEV"};

	if (&Network::is_zone_available($zone) && $dev) {
		$zones{$zone} = $dev;
	}
}

# Find all wireless interfaces
my @wireless = map { m|^/sys/class/net/([^/]+)/phy80211$| } glob("/sys/class/net/*/phy80211");

&Header::showhttpheaders();
&Header::openpage(_('Network'), 1, '');
&Header::openbigbox('100%', 'left');

# Show a section for each zone
foreach my $zone ("red", "green", "blue", "orange") {
	my $intf = $zones{$zone};
	next unless ($intf);

	my @graphs = (
		{ title => _('Throughput'), graph => "InterfaceThroughput", object => $intf },
	);

	# Show the latency of the gateway on RED
	if ($zone eq "red") {
		push(@graphs, { title => _('Gateway Latency'), graph => "LegacyGatewayLatency4" });
	}

	push(@graphs, &wireless_graphs($intf)) if (grep { $_ eq $intf } @wireless);

	push(@graphs,
		{ title => _('Packets'), graph => "InterfacePackets", object => $intf, detail => 1 },
		{ title => _('Errors'),  graph => "InterfaceErrors",  object => $intf, detail => 1 },
	);

	# Show the DHCP lease on RED
	if ($zone eq "red" && $netsettings{'CONFIG_TYPE'} =~ /^(1|2|3|4)$/ && $netsettings{'RED_TYPE'} eq "DHCP") {
		push(@graphs, \&dhcp);
	}

	&Graphs::section("$names{$zone} ($intf)", @graphs);
}

# Show any wireless interfaces that don't belong to any zone
foreach my $intf (@wireless) {
	next if (grep { $_ eq $intf } values %zones);

	&Graphs::section(sprintf(_('Wireless (%s)'), $intf), &wireless_graphs($intf));
}

# Show the protocols
&Graphs::section(_('Protocols'),
	{ graph => "IP4Packets" },

	# Details
	{ graph => "IP4Errors",        detail => 1 },
	{ graph => "IP4Fragmentation", detail => 1 },
	{ graph => "IP4ECN",           detail => 1 },

	# ICMP, UDP and TCP only count what has been sent and received by this system
	{ graph => "ICMP4Messages",    detail => 1 },
	{ graph => "UDP4Datagrams",    detail => 1 },
	{ graph => "UDP4Errors",       detail => 1 },
	{ graph => "TCPConnections",   detail => 1 },
	{ graph => "TCPEstablished",   detail => 1 },
	{ graph => "TCPSegments",      detail => 1 },
	{ graph => "TCPErrors",        detail => 1 },
	{ graph => "TCPAborts",        detail => 1 },
);

my $output = '';

&Header::openbox('100%', 'left', _('Routing Table Entries'));
$output = `/sbin/ip route show`;
$output = &Header::escape($output);
print "<pre>$output</pre>\n";
&Header::closebox();

$output = `/sbin/ip route list table 220`;
if ( $output ) {
	&Header::openbox('100%', 'left', _('IPsec Routing Table Entries'));
	$output = &Header::escape($output);
	print "<pre>$output</pre>\n";
	&Header::closebox()
}

&Header::openbox('100%', 'left', _('ARP Table Entries'));
$output = `/sbin/ip neigh show`;
$output = &Header::escape($output);
print "<pre>$output</pre>\n";
&Header::closebox();

&Header::closebigbox();
&Header::closepage();

# Returns all graphs for a wireless interface
sub wireless_graphs($) {
	my $intf = shift;

	return (
		{ title => _('Wireless Stations'),   graph => "WirelessStations",           object => $intf },
		{ title => _('Channel Utilization'), graph => "WirelessChannelUtilization", object => $intf },
		{ title => _('Signal Strength'),     graph => "WirelessSignal",             object => $intf },
		{ title => _('Bit Rate'),            graph => "WirelessBitrate",            object => $intf },

		# Details
		{ title => _('Wireless Errors'),     graph => "WirelessErrors",             object => $intf, detail => 1 },
	);
}

# Shows the DHCP lease on RED
sub dhcp() {
	&Header::openbox('100%', 'left', "RED @{[ _('DHCP Configuration') ]}");
	if (-s "${General::swroot}/dhcpc/dhcpcd-$netsettings{'RED_DEV'}.info") {

		&General::readhash("${General::swroot}/dhcpc/dhcpcd-$netsettings{'RED_DEV'}.info", \%dhcpinfo);

		my ($DNS1, $DNS2) = split(/ /, $dhcpinfo{'domain_name_servers'});

		my $lsetme=0;
		my $leasetime="";
		if ($dhcpinfo{'dhcp_lease_time'} ne "") {
			$lsetme=$dhcpinfo{'dhcp_lease_time'};
			$lsetme=($lsetme/60);

			if ($lsetme > 59) {
				$lsetme=($lsetme/60); $leasetime=$lsetme." Hour";
			}else{
				$leasetime=$lsetme." Minute";
			}

			if ($lsetme > 1) {
				$leasetime=$leasetime."s";
			}
		}

		my $rentme=0;
		my $rnwltime="";

		if ($dhcpinfo{'dhcp_renewal_time'} ne "") {
			$rentme=$dhcpinfo{'dhcp_renewal_time'};
			$rentme=($rentme/60);

			if ($rentme > 59){
				$rentme=($rentme/60); $rnwltime=$rentme." Hour";
			}else{
				$rnwltime=$rentme." Minute";
			}

			if ($rentme > 1){
				$rnwltime=$rnwltime."s";
			}
		}

		my $maxtme=0;
		my $maxtime="";

		if ($dhcpinfo{'dhcp_rebinding_time'} ne "") {
			$maxtme=$dhcpinfo{'dhcp_rebinding_time'};
			$maxtme=($maxtme/60);

			if ($maxtme > 59){
				$maxtme=($maxtme/60); $maxtime=$maxtme." Hour";
			} else {
				$maxtime=$maxtme." Minute";
			}

			if ($maxtme > 1) {
				$maxtime=$maxtime."s";
			}
		}


		print <<END
<table width='100%'>
	<tr><td width='30%'>@{[ _('Domain') ]}</td><td>$dhcpinfo{'domain_name'}</td></tr>
	<tr><td>@{[ _('Gateway') ]}</td><td>$dhcpinfo{'routers'}</td></tr>
	<tr><td>@{[ _('Primary DNS:') ]}</td><td>$DNS1</td></tr>
	<tr><td>@{[ _('Secondary DNS:') ]}</td><td>$DNS2</td></tr>
	<tr><td>@{[ _('DHCP Server') ]}</td><td>$dhcpinfo{'dhcp_server_identifier'}</td></tr>
	<tr><td>@{[ _('Default Lease Time') ]}</td><td>$leasetime</td></tr>
	<tr><td>@{[ _('Default Renewal Time') ]}</td><td>$rnwltime</td></tr>
	<tr><td>@{[ _('Maximum Renewal Time') ]}</td><td>$maxtime</td></tr>
</table>
END
;
	}else{
		print _('No DHCP lease has been acquired');
	}
	&Header::closebox();
}
