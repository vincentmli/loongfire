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

use UI::Empty;
use UI::Table;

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

# The periods that are shown for each interface:
# the title, the mode of vnstat, the number of entries, the seconds of each entry
# (to calculate the average rate) and the format of the time
my @periods = (
	[ _('Last 24 Hours'),                 "h", 24, 3600,  "%Y-%m-%d %H:00" ],
	[ _('Last 30 Days'),                  "d", 30, 86400, "%Y-%m-%d" ],
	[ _('Last 12 Months'),                "m", 12, undef, "%Y-%m" ],
	[ _('Days With the Most Traffic'),    "t", 10, 86400, "%Y-%m-%d" ],
	[ _('Last 2 Hours (5 Minutes Each)'), "f", 24, 300,   "%Y-%m-%d %H:%M" ],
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

# Show a tab for each zone
my @tabs = ();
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
	if ($zone eq "red" && &General::is_one_of($netsettings{'CONFIG_TYPE'}, 1, 2, 3, 4) && $netsettings{'RED_TYPE'} eq "DHCP") {
		push(@graphs, \&dhcp);
	}

	push(@tabs, [ $names{$zone}, sub { &Graphs::section("", @graphs); &traffic_history($intf); } ]);
}

# Show any wireless interfaces that don't belong to any zone
foreach my $intf (@wireless) {
	next if (grep { $_ eq $intf } values %zones);

	push(@tabs, [ sprintf(_('Wireless (%s)'), $intf), sub { &Graphs::section("", &wireless_graphs($intf)) } ]);
}

# Show the protocols
push(@tabs, [ _('Protocols'), sub { &Graphs::section("",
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
) } ]);

# The time range is for all tabs
&Graphs::range_selector();

&Header::tabs(@tabs);

my $output = '';

&Header::openbox('100%', 'left', _('Routing Table Entries'));
$output = join("", &General::system_output({ stderr => 0 }, "/sbin/ip", "route", "show"));
&Header::pre($output);
&Header::closebox();

$output = join("", &General::system_output({ stderr => 0 }, "/sbin/ip", "route", "list", "table", "220"));
if ( $output ) {
	&Header::openbox('100%', 'left', _('IPsec Routing Table Entries'));
	&Header::pre($output);
	&Header::closebox()
}

&Header::openbox('100%', 'left', _('ARP Table Entries'));
$output = join("", &General::system_output({ stderr => 0 }, "/sbin/ip", "neigh", "show"));
&Header::pre($output);
&Header::closebox();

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


		my $table = UI::Table->new(
			columns => [
				{ row_header => 1 },
				{ },
			],
			header => 0,
		);

		$table->add_row([ _('Domain'), $dhcpinfo{'domain_name'} ]);
		$table->add_row([ _('Gateway'), $dhcpinfo{'routers'} ]);
		$table->add_row([ _('Primary DNS:'), $DNS1 ]);
		$table->add_row([ _('Secondary DNS:'), $DNS2 ]);
		$table->add_row([ _('DHCP Server'), $dhcpinfo{'dhcp_server_identifier'} ]);
		$table->add_row([ _('Default Lease Time'), $leasetime ]);
		$table->add_row([ _('Default Renewal Time'), $rnwltime ]);
		$table->add_row([ _('Maximum Renewal Time'), $maxtime ]);

		print $table->render();
	}else{
		print _('No DHCP lease has been acquired');
	}
	&Header::closebox();
}

# Shows the recorded traffic of an interface
sub traffic_history($) {
	my $device = shift;

	my @sections = ();

	foreach my $period (@periods) {
		my ($title, $mode, $limit, $seconds, $format) = @$period;

		my $traffic = &General::vnstat($device, $mode, $limit);
		next unless ($traffic && @{ $traffic->{'entries'} });

		my @entries = @{ $traffic->{'entries'} };

		# The largest amount of traffic is the full bar
		my $max = 0;
		foreach my $entry (@entries) {
			my $sum = $entry->{'rx'} + $entry->{'tx'};

			$max = $sum if ($sum > $max);
		}

		# The most recent entries are shown first (except for the top list)
		@entries = reverse @entries unless ($mode eq "t");

		my $table = UI::Table->new(
			columns => [
				{ title => _('Time') },
				{ title => _('Received'), align => "right" },
				{ title => _('Sent'),     align => "right" },
				{ title => _('Total'),    align => "right" },
				{ title => _('Average Rate'), align => "right" },
				{ html => 1 },
			],
		);

		foreach my $entry (@entries) {
			my $sum = $entry->{'rx'} + $entry->{'tx'};

			$table->add_row([
				POSIX::strftime($format, localtime($entry->{'time'})),
				&General::format_bytes($entry->{'rx'}),
				&General::format_bytes($entry->{'tx'}),
				&General::format_bytes($sum),
				$seconds ? &General::format_bit_rate($sum * 8 / $seconds) : "",
				$max ? &Header::percentbar(sprintf("%d%%", $sum * 100 / $max)) : "",
			]);
		}

		push(@sections, [ $title, $table ]);
	}

	print "<details class=\"graphs\">\n";
	print "	<summary>@{[ _('Traffic History') ]}</summary>\n";

	if (@sections) {
		foreach my $section (@sections) {
			my ($title, $table) = @$section;

			&Header::opensection(&Header::escape($title));
			print $table->render();
			&Header::closesection();
		}
	} else {
		print UI::Empty->new(
			icon  => "monitor",
			title => _('No Data'),
			text  => _('No traffic has been recorded for this interface, yet.'),
		)->render();
	}

	print "</details>\n";
}
