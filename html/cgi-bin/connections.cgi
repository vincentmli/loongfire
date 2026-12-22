#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2007-2025  IPFire Team  <info@ipfire.org>                     #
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

# only enable the following for debugging purposes
#use warnings;
#use CGI::Carp 'fatalsToBrowser';

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";
require "${General::swroot}/network-functions.pl";
require "${General::swroot}/location-functions.pl";

use UI::Table;

my %settings = ();
&General::readhash("/var/ipfire/ethernet/settings", \%settings);

&Header::showhttpheaders();

# Collect all known networks
my %networks = (
	# Localhost
	"127.0.0.0/8" => "firewall",

	# Multicast
	"224.0.0.0/3" => "multicast",

	# GREEN
	"$settings{'GREEN_ADDRESS'}/32" => "firewall",
	"$settings{'GREEN_NETADDRESS'}/$settings{'GREEN_NETMASK'}" => "green",

	# BLUE
	"$settings{'BLUE_ADDRESS'}/32" => "firewall",
	"$settings{'BLUE_NETADDRESS'}/$settings{'BLUE_NETMASK'}" => "blue",

	# ORANGE
	"$settings{'ORANGE_ADDRESS'}/32" => "firewall",
	"$settings{'ORANGE_NETADDRESS'}/$settings{'ORANGE_NETMASK'}" => "orange",
);

# RED Address
my $address = &Network::grab_address_from_file("${General::swroot}/red/local-ipaddress");
if ($address) {
	$networks{"${address}/32"} = "firewall";
}

# Add all aliases
my @aliases = &Network::get_aliases();
for my $alias (@aliases) {
	$networks{"${alias}/32"} = "firewall";
}

my %interfaces = (
	$settings{'GREEN_DEV'}  => "green",
	$settings{'BLUE_DEV'}   => "blue",
	$settings{'ORANGE_DEV'} => "orange",

	# IPsec
	"gre[0-9]+"             => "ipsec",
	"vti[0-9]+"             => "ipsec",

	# OpenVPN
	"tun[0-9]+"             => "openvpn",
);

my @routes = &General::system_output("ip", "route", "show");

# Find all routes
foreach my $intf (keys %interfaces) {
	# Skip empty interfaces
	next if ($intf eq "");

	foreach my $route (grep(/dev ${intf}/, @routes)) {
		if ($route =~ m/^(\d+\.\d+\.\d+\.\d+\/\d+)/) {
			$networks{$1} = $interfaces{$intf};
		}
	}
}

# Load the WireGuard client pool
if (-e "/var/ipfire/wireguard/settings") {
	my %wgsettings = ();

	&General::readhash("/var/ipfire/wireguard/settings", \%wgsettings);

	$networks{$wgsettings{'CLIENT_POOL'}} = "wireguard";
}

# Load routed WireGuard networks
if (-e "/var/ipfire/wireguard/peers") {
	my %wgpeers = ();

	# Load all peers
	&General::readhasharray("/var/ipfire/wireguard/peers", \%wgpeers);

	foreach my $key (keys %wgpeers) {
		my $networks = $wgpeers{$key}[8];

		# Split the string
		my @networks = split(/\|/, $networks);

		foreach my $network (@networks) {
			$networks{$network} = "wireguard";
		}
	}
}

# Add OpenVPN net and RED/BLUE/ORANGE entry (when appropriate)
if (-e "${General::swroot}/ovpn/settings") {
	my %ovpnsettings = ();
	&General::readhash("${General::swroot}/ovpn/settings", \%ovpnsettings);

	$networks{$ovpnsettings{'DOVPN_SUBNET'}} = "openvpn";
}

# Add OpenVPN net for custom OVPNs
if (-e "${General::swroot}/ovpn/ccd.conf") {
	foreach my $line (&General::read_file("${General::swroot}/ovpn/ccd.conf")) {
		my @ovpn = split(',', $line);

		$networks{$ovpn[3]} = "openvpn";
	}
}

foreach my $line (&General::read_file("${General::swroot}/vpn/config")) {
	my @vpn = split(',', $line);

	my @subnets = split(/\|/, $vpn[12]);
	for my $subnet (@subnets) {
		$networks{$subnet} = "ipsec";
	}
}

if (-e "${General::swroot}/ovpn/n2nconf") {
	foreach my $line (&General::read_file("${General::swroot}/ovpn/ovpnconfig")) {
		my @ovpn = split(',', $line);
		next if ($ovpn[4] ne 'net');

		$networks{$ovpn[12]} = "openvpn";
	}
}

# Sort all networks so we find the best match, but skip any default
# networks (e.g. 0.0.0.0/0 of an IPsec tunnel with GRE/VTI) because
# they would match every address, although not all traffic is going
# through them
my @networks = reverse sort {
	&Network::get_prefix($a) <=> &Network::get_prefix($b)
} grep { &Network::get_prefix($_) } keys %networks;

# Show the page.
&Header::openpage(_('Connections'), 1, '');
&Header::opensection();

# Print legend.
print &Header::legend(
	{ description => _('LAN'),       class => "zone green" },
	{ description => _('INTERNET'),  class => "zone red" },
	{ description => _('DMZ'),       class => "zone orange" },
	{ description => _('Wireless'),  class => "zone blue" },
	{ description => "IPFire",       class => "zone firewall" },
	{ description => _('VPN'),       class => "zone ipsec" },
	{ description => _('WireGuard'), class => "zone wireguard" },
	{ description => _('OpenVPN'),   class => "zone openvpn" },
	{ description => "Multicast",    class => "zone multicast" },
);

# Create the table
my $table = UI::Table->new(
	columns => [
		{ title => _('Protocol'), align => "center" },
		{ title => _('Source IP: Port'), header_span => 2, align => "center" },
		{ align => "center" },
		{ align => "center" },
		{ title => _('Dest. IP: Port'), header_span => 2, align => "center" },
		{ align => "center" },
		{ align => "center" },
		{ title => _('Data Transfer'), header_span => 2 },
		{ },
		{ title_html => "@{[ _('Connection') ]}<br>@{[ _('Status') ]}", align => "center" },
		{ title_html => "@{[ _('Expires') ]}<br>(@{[ _('H:M:S') ]})", align => "center" },
	],
	legend => 0,
);

# Read and sort the connection tracking table
my @output = &General::system_output({ stderr => 0 }, "/usr/local/bin/getconntracktable");

# Sort by the remaining lifetime which is in the fifth column
my @conntrack = map { $_->[1] }
	sort { $b->[0] <=> $a->[0] }
	map { [ (split(' ', $_))[4], $_ ] } @output;

foreach my $line (@conntrack) {
	my @conn = split(' ', $line);

	# The first bit is the l3 protocol.
	my $l3proto = $conn[0];

	# Skip everything that is not IPv4.
	if ($l3proto ne 'ipv4') {
		next;
	}

	# L4 protocol (tcp, udp, ...).
	my $l4proto = $conn[2];

	# Translate unknown protocols.
	if ($l4proto eq 'unknown') {
		my $l4protonum = $conn[3];
		if ($l4protonum eq '2') {
			$l4proto = 'IGMP';
		} elsif ($l4protonum eq '4') {
			$l4proto = 'IPv4 Encap';
		} elsif ($l4protonum eq '33') {
			$l4proto = 'DCCP';
		} elsif ($l4protonum eq '41') {
			$l4proto = 'IPv6 Encap';
		} elsif ($l4protonum eq '50') {
			$l4proto = 'ESP';
		} elsif ($l4protonum eq '51') {
			$l4proto = 'AH';
		} elsif ($l4protonum eq '132') {
			$l4proto = 'SCTP';
		} else {
			$l4proto = $l4protonum;
		}
	} else {
		$l4proto = uc($l4proto);
	}

	# Source and destination.
	my $sip;
	my $sip_ret;
	my $dip;
	my $dip_ret;
	my $sport;
	my $sport_ret;
	my $dport;
	my $dport_ret;
	my @packets;
	my @bytes;

	my $ttl = $conn[4];
	my $state;
	if ($l4proto eq 'TCP') {
		$state = $conn[5];
	}

	# Kick out everything that is not IPv4.
	foreach my $item (@conn) {
		my ($key, $val) = split('=', $item);

		if ($key eq "src") {
			if ($sip == "") {
				$sip = $val;
			} else {
				$dip_ret = $val;
			}
		} elsif ($key eq "dst") {
			if ($dip == "") {
				$dip = $val;
			} else {
				$sip_ret = $val;
			}
		} elsif ($key eq "sport") {
			if ($sport == "") {
				$sport = $val;
			} else {
				$dport_ret = $val;
			}
		} elsif ($key eq "dport") {
			if ($dport == "") {
				$dport = $val;
			} else {
				$sport_ret = $val;
			}
		} elsif ($key eq "packets") {
			push(@packets, $val);
		} elsif ($key eq "bytes") {
			push(@bytes, $val);
		}
	}

	my $sip_zone = &zone($sip);
	# use the zone of the destination network for DNAT
	my $dip_zone = $dip ne $dip_ret ? &zone($dip_ret) : &zone($dip);

	my $sserv = '';
	if ($sport < 1024) {
		$sserv = uc(getservbyport($sport, lc($l4proto)));
	}

	my $dserv = '';
	if ($dport < 1024) {
		$dserv = uc(getservbyport($dport, lc($l4proto)));
	}

	# Format bytes
	my $bytes_in  = &General::format_bytes($bytes[0]);
	my $bytes_out = &General::format_bytes($bytes[1]);

	# enumerate location information
	my $srcccode = &Location::Functions::lookup_country_code($sip_ret);
	my $src_flag_icon = &Location::Functions::get_flag_icon($srcccode);
	my $dstccode = &Location::Functions::lookup_country_code($dip_ret);
	my $dst_flag_icon = &Location::Functions::get_flag_icon($dstccode);

	# Format TTL
	$ttl = &General::format_time($ttl);

	my $sip_extra;
	if ($sip_ret && $sip ne $sip_ret) {
		$sip_extra = "&gt; ";
		$sip_extra .= "<a href='/cgi-bin/ipinfo.cgi?ip=" . &Header::escape($sip_ret) . "'>";
		$sip_extra .= &Header::escape($sip_ret);
		$sip_extra .= "</a>";
	}

	my $dip_extra;
	if ($dip_ret && $dip ne $dip_ret) {
		$dip_extra = "&gt; ";
		$dip_extra .= "<a href='/cgi-bin/ipinfo.cgi?ip=" . &Header::escape($dip_ret) . "'>";
		$dip_extra .= &Header::escape($dip_ret);
		$dip_extra .= "</a>";
	}

	my $sport_extra;
	if ($sport ne $sport_ret) {
		my $sserv_ret = '';
		if ($sport_ret < 1024) {
			$sserv_ret = uc(getservbyport($sport_ret, lc($l4proto)));
		}

		$sport_extra = "&gt; ";
		$sport_extra .= "<a href='https://isc.sans.edu/port.html?port=" . &Header::escape($sport_ret) . "' target='top' title='" . &Header::escape($sserv_ret) . "'>";
		$sport_extra .= &Header::escape($sport_ret);
		$sport_extra .= "</a>";
	}

	my $dport_extra;
	if ($dport ne $dport_ret) {
		my $dserv_ret = '';
		if ($dport_ret < 1024) {
			$dserv_ret = uc(getservbyport($dport_ret, lc($l4proto)));
		}

		$dport_extra = "&gt; ";
		$dport_extra .= "<a href='https://isc.sans.edu/port.html?port=" . &Header::escape($dport_ret) . "' target='top' title='" . &Header::escape($dserv_ret) . "'>";
		$dport_extra .= &Header::escape($dport_ret);
		$dport_extra .= "</a>";
	}

	$table->add_row([
		$l4proto,
		{
			class => "zone $sip_zone",
			html  => "<a href='/cgi-bin/ipinfo.cgi?ip=@{[ &Header::escape($sip) ]}'>@{[ &Header::escape($sip) ]}</a> " . ($sip_extra // ""),
		},
		{
			class => "zone $sip_zone",
			html  => "<a href='https://isc.sans.edu/port.html?port=@{[ &Header::escape($sport) ]}' target='top' title='@{[ &Header::escape($sserv) ]}'>@{[ &Header::escape($sport) ]}</a> " . ($sport_extra // ""),
		},
		{
			class => "zone $sip_zone",
			html  => "<a href='country.cgi#@{[ &Header::escape($srcccode) ]}'>" . &Header::icon($src_flag_icon, title => $srcccode) . "</a>",
		},
		{
			class => "zone $dip_zone",
			html  => "<a href='/cgi-bin/ipinfo.cgi?ip=@{[ &Header::escape($dip) ]}'>@{[ &Header::escape($dip) ]}</a> " . ($dip_extra // ""),
		},
		{
			class => "zone $dip_zone",
			html  => "<a href='https://isc.sans.edu/port.html?port=@{[ &Header::escape($dport) ]}' target='top' title='@{[ &Header::escape($dserv) ]}'>@{[ &Header::escape($dport) ]}</a> " . ($dport_extra // ""),
		},
		{
			class => "zone $dip_zone",
			html  => "<a href='country.cgi#@{[ &Header::escape($dstccode) ]}'>" . &Header::icon($dst_flag_icon, title => $dstccode) . "</a>",
		},
		{ class => "has-text-right", text => "> $bytes_in" },
		{ class => "has-text-right", text => "< $bytes_out" },
		$state,
		$ttl,
	]);
}

print $table->render();


&Header::closesection();
&Header::closepage();

# Returns the zone of an IP address
sub zone($) {
	my $address = shift;

	foreach my $network (@networks) {
		if (defined $network) {
			if (&Network::check_subnet($network)) {
				if (&Network::ip_address_in_network($address, $network)) {
					return $networks{$network};
				}
			}
		}
	}

	# If we don't know the network, the address must be from the RED network
	return "red";
}

1;
