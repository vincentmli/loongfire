#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2014  Alexnder Marx                                           #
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
require "${General::swroot}/wireguard-functions.pl";

my $graphs = 0;

&Header::showhttpheaders();
&Header::openpage(_('VPN'), 1, '');
&Header::openbigbox('100%', 'left');

# IPsec
my %ipsec = ();
&General::readhasharray("${General::swroot}/vpn/config", \%ipsec);

my @ipsec = sort map { $ipsec{$_}[1] } keys %ipsec;

if (@ipsec) {
	$graphs += &Graphs::section(_('IPsec'),
		{
			title   => sub { shift },
			graph   => "IPsecThroughput",
			objects => \@ipsec,
		},

		# Details
		{
			title   => sub { sprintf(_('Security Associations of %s'), shift) },
			graph   => "IPsecSecurityAssociations",
			objects => \@ipsec,
			detail  => 1,
		},
		{ graph => "IPsecErrors",         detail => 1 },
		{ graph => "IPsecInboundErrors",  detail => 1 },
		{ graph => "IPsecOutboundErrors", detail => 1 },
	);
}

# WireGuard
my @wireguard = ();

foreach my $key (sort { $Wireguard::peers{$a}[2] cmp $Wireguard::peers{$b}[2] } keys %Wireguard::peers) {
	my $peer = &Wireguard::load_peer($key);

	push(@wireguard, {
		"name"   => $peer->{'NAME'},
		"object" => &Wireguard::telemetry_object($peer->{'PUBLIC_KEY'}),
	});
}

$graphs += &Graphs::section(_('WireGuard'),
	{ title => _('Connected Roadwarriors'), graph => "WireGuardPeers", object => "wg0" },

	# map takes everything that follows as its list, so the details need to be kept apart
	(map {
		+{ title => $_->{'name'}, graph => "WireGuardPeerThroughput", object => $_->{'object'} }
	} @wireguard),

	# Details
	map {
		+{
			title  => sprintf(_('Last Handshake of %s'), $_->{'name'}),
			graph  => "WireGuardPeerHandshake",
			object => $_->{'object'},
			detail => 1,
		}
	} @wireguard,
);

# OpenVPN Roadwarriors
my %ovpn = ();
&General::readhasharray("${General::swroot}/ovpn/ovpnconfig", \%ovpn);

my @roadwarriors = ();
my @n2n = ();

foreach my $key (sort { $ovpn{$a}[1] cmp $ovpn{$b}[1] } keys %ovpn) {
	if ($ovpn{$key}[3] eq "host") {
		push(@roadwarriors, { title => $ovpn{$key}[1], graph => "OpenVPNClientThroughput", object => $ovpn{$key}[2] });
	} elsif ($ovpn{$key}[3] eq "net") {
		push(@n2n, { title => $ovpn{$key}[1], graph => "OpenVPNNetToNetThroughput", object => $ovpn{$key}[1] });
	}
}

$graphs += &Graphs::section(_('OpenVPN Roadwarriors'),
	{ title => _('Throughput'), graph => "InterfaceThroughput", object => "tun0" },
	@roadwarriors,
);

# OpenVPN Net-to-Net
$graphs += &Graphs::section(_('OpenVPN Net-to-Net'), @n2n);

unless ($graphs) {
	&Header::openbox('100%', 'center');
	print _('No Data');
	&Header::closebox();
}

&Header::closebigbox();
&Header::closepage();
