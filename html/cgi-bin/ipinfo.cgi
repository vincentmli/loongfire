#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2007-2020  IPFire Team  <info@ipfire.org>                     #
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

use CGI;
use IO::Socket;
use strict;

# enable only the following on debugging purpose
#use warnings;
#use CGI::Carp 'fatalsToBrowser';

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";
require "${General::swroot}/location-functions.pl";

use UI::Table;

my %mainsettings = ();
&General::readhash("${General::swroot}/main/settings", \%mainsettings);

my %cgiparams=();

&Header::showhttpheaders();

my @lines=();
my $extraquery='';

# Hash which contains the whois servers from
# the responisible RIR of the continent.
my %whois_servers_by_continent = (
	"AF" => "whois.afrinic.net",
	"AS" => "whois.apnic.net",
	"EU" => "whois.ripe.net",
	"NA" => "whois.arin.net",
	"SA" => "whois.lacnic.net"
);

# Default whois server if no continent could be determined.
my $whois_server = "whois.arin.net";

my $addr = CGI::param("ip") || "";

if (&Network::check_ip_address($addr)) {
	# Write HTML page header...
	&Header::openpage(sprintf(_('IP Information for %s'), &Header::escape($addr)), 1, '');

	my $iaddr = inet_aton($addr);
	my $hostname = &Header::escape(gethostbyaddr($iaddr, AF_INET));
	if (!$hostname) { $hostname = _('Reverse Lookup Failed'); }

	# Enumerate location information for IP address...
	my $ccode = &Location::Functions::lookup_country_code($addr);
	my $cname = &Location::Functions::get_full_country_name($ccode);
	my @network_flags = &Location::Functions::address_has_flags($addr);

	# Try to get the continent of the country code.
	my $continent = &Location::Functions::get_continent_code($ccode);

	# Enumerate Autonomous System details for IP address...
	my $asn = &Location::Functions::lookup_asn($addr);
	my $as_name;
	if ($asn) {
		$as_name = &Location::Functions::get_as_name($asn);

		# In case we have found an AS name, make output more readable...
		if ($as_name) {
			$as_name = "- " . &Header::escape($as_name);
		}
		$asn = "AS" . &Header::escape($asn);
	} else {
		$asn = _('AS Lookup Failed');
	}

	# Check if a whois server for the continent is known.
	if($whois_servers_by_continent{$continent}) {
		# Use it.
		$whois_server = $whois_servers_by_continent{$continent};
	}

	my $flag_icon = &Location::Functions::get_flag_icon($ccode);

	&Header::openbox('100%', 'left', _('Basic IP Information'));

	my $table = UI::Table->new(
		columns => [
			{ row_header => 1 },
			{ html => 1 },
		],
		header => 0,
	);

	$table->add_row([ _('Country'), &Header::escape($cname) . " <a href='country.cgi#@{[ &Header::escape($ccode) ]}'>@{[ &Header::icon($flag_icon, title => $cname) ]}</a>" ]);
	$table->add_row([ _('PTR'), $hostname ]);
	$table->add_row([ _('Autonomous System'), "$asn $as_name" ]);

	# Add a row for each flag of the address
	foreach my $network_flag (@network_flags) {
		$table->add_row([ &Location::Functions::get_full_country_name($network_flag), _('Yes') ]);
	}

	print $table->render();

	&Header::closebox();

	my $sock = new IO::Socket::INET ( PeerAddr => $whois_server, PeerPort => 43, Proto => 'tcp');
	if ($sock)
	{
		print $sock "$addr\n";
		while (<$sock>) {
			# Only follow referrals to valid hostnames (always on port 43)
			if (/ReferralServer:\s+whois:\/\/([^\s:\/]+)/) {
				my $referral = $1;

				$extraquery = $referral if (&Network::check_fqdn($referral));
			}
			push(@lines,$_);
		}
		close($sock);
		if ($extraquery) {
			undef (@lines);
			$whois_server = $extraquery;
			my $sock = new IO::Socket::INET ( PeerAddr => $whois_server, PeerPort => 43, Proto => 'tcp');
			if ($sock)
			{
				print $sock "$addr\n";
				while (<$sock>) {
					push(@lines,$_);
				}
			}
			else
			{
				@lines = ( "@{[ _('Unable to Contact') ]} $whois_server" );
			}
		}
	}
	else
	{
		@lines = ( "@{[ _('Unable to Contact') ]} $whois_server" );
	}

	&Header::openbox('100%', 'left', sprintf(_('WHOIS Results from %s'), $whois_server));

	&Header::pre(join("", @lines));
	&Header::closebox();
} else {
	# Open HTML page header in case of invalid IP addresses
	&Header::openpage(_('IP Information'), 1, '');

	&Header::openbox('100%', 'left', _('Invalid IP Address'));
	print <<EOF;
		<p class="has-text-centered">
			@{[ _('Invalid IP Address') ]}
		</p>
EOF
	&Header::closebox();
}


&Header::closepage();
