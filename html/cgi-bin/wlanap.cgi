#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2007-2021  IPFire Team  <info@ipfire.org>                     #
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
use URI;
use UI::Empty;
use UI::Form;
use UI::Table;
use UI::Validate;

# enable only the following on debugging purpose
#use warnings;
#use CGI::Carp 'fatalsToBrowser';

require '/var/ipfire/general-functions.pl';
require '/var/ipfire/lang.pl';
require '/var/ipfire/header.pl';

my $errormessage = '';
my %wlanapsettings=();

# Read the configuration file
&General::readhash("/var/ipfire/wlanap/settings", \%wlanapsettings);

# Set MODE from HW_MODE
unless (defined $wlanapsettings{'MODE'}) {
	if ($wlanapsettings{'HW_MODE'} eq "ac") {
		$wlanapsettings{'BAND'} = '5g';
		$wlanapsettings{'MODE'} = "VHT20";
	} elsif ($wlanapsettings{'HW_MODE'} eq "an") {
		$wlanapsettings{'BAND'} = '5g';
		$wlanapsettings{'MODE'} = "HT20";
	} elsif ($wlanapsettings{'HW_MODE'} eq "gn") {
		$wlanapsettings{'BAND'} = '2g';
		$wlanapsettings{'MODE'} = "HT20";
	}

	# Remove the old value
	undef $wlanapsettings{'HW_MODE'};
}

# WPA1 is no longer supported
if ($wlanapsettings{'ENC'} eq "wpa1" || $wlanapsettings{'ENC'} eq "wpa1+2") {
	$wlanapsettings{'ENC'} = "wpa2";
}

# Set defaults
&General::set_defaults(\%wlanapsettings, {
	"APMODE" => "on",
	"SSID" => "IPFire",
	"HIDESSID" => "off",
	"ENC" => "wpa2",
	"TXPOWER" => "auto",
	"CHANNEL" => "0",
	"COUNTRY" => "00",
	"BAND" => "5g",
	"MODE" => "HT20",
	"PWD" => "",
	"NOSCAN" => "on",
	"CLIENTISOLATION" => "off",
	"IEEE80211W" => "off",
});

my %cgiparams = ();

# Fetch arguments from browser
&Header::getcgihash(\%cgiparams);

# Find the selected interface
my $INTF = &Network::get_intf_by_address($wlanapsettings{'INTERFACE'});

delete $wlanapsettings{'__CGI__'};
delete $wlanapsettings{'x'};
delete $wlanapsettings{'y'};

&Header::showhttpheaders();

# Show the graphs of a client
my %query = URI->new($ENV{'REQUEST_URI'} // '')->query_form;
my $station = $query{'station'} // '';

if ($station =~ m/^[0-9a-f]{12}$/) {
	# Format the address of the client
	my $address = join(":", unpack("(A2)*", $station));

	&Header::openpage(sprintf(_('Wireless Client %s'), $address), 1, '');

	my $graphs = &Graphs::show(
		{ title => _('Bandwidth'),       graph => "WirelessStationBandwidth", object => $station },
		{ title => _('Signal Strength'), graph => "WirelessStationSignal",    object => $station },
		{ title => _('Bit Rate'),        graph => "WirelessStationRateInfo",  object => $station },
		{ title => _('Airtime'),         graph => "WirelessStationAirtime",   object => $station, detail => 1 },
		{ title => _('Errors'),          graph => "WirelessStationErrors",    object => $station, detail => 1 },
	);

	unless ($graphs) {
		print UI::Empty->new(icon => "monitor", title => _('No Data'))->render();
	}

	print UI::Form::button_bar({ label => _('Back'), name => undef, method => "get" });

	&Header::closepage();
	exit(0);
}

# The rules to check the settings
my %interfaces = &Network::list_wireless_interfaces();

my $settings_rules = [
	"BAND"      => { type => "one_of", choices => [ "2g", "5g", "6g" ], required => 1, message => _('Invalid Band') },
	"MODE"      => { type => "pattern", pattern => qr/(|HT|HE|VHT|EHT)(20|40|80|160|320)/, required => 1,
		message => _('Invalid Mode') },
	"CHANNEL"   => { type => "pattern", pattern => qr/\d{1,3}/, required => 1, message => _('Invalid Channel') },

	# 1 to 32 bytes without any control characters
	"SSID"      => { type => "pattern", pattern => qr/[^\x00-\x1f\x7f]{1,32}/, required => 1, message => _('Invalid SSID') },

	"INTERFACE" => { type => "one_of", choices => [ keys %interfaces ], required => 1, message => _('Invalid Input') },
	"COUNTRY"   => { type => "one_of", choices => [ &get_countrylist() ], required => 1, message => _('Invalid Country Code') },
	"ENC"       => { type => "one_of", choices => [ "none", "owe", "wpa2", "wpa3", "wpa2+3" ], required => 1,
		message => _('Invalid Input') },
	# Either automatic or a limit of 1 to 36 dBm
	"TXPOWER"   => { type => "pattern", pattern => qr/auto|[1-9]|[12]\d|3[0-6]/, message => _('Invalid Tx Power') },
];

if ($cgiparams{'ACTION'} eq _('Save')) {
	# verify WPA Passphrase - only if one is being used
	if ($cgiparams{'ENC'} ne "none" && $cgiparams{'ENC'} ne "owe") {
		# must be 8 .. 63 characters
		if ((length($cgiparams{'PWD'}) < 8) || (length($cgiparams{'PWD'}) > 63)) {
			$errormessage .= "@{[ _('Invalid length in WPA passphrase. Must be between 8 and 63 characters.') ]}<br />";
			&UI::Validate::mark("PWD");
		}
	}

	# only printable ASCII alowed (the passphrase is stored even if not used)
	if ($cgiparams{'PWD'} =~ /[^\x20-\x7e]/) {
		$errormessage .= "@{[ _('Invalid length in WPA passphrase. Must be between 8 and 63 characters.') ]}<br />";
		&UI::Validate::mark("PWD");
	}

	# Use the automatic setting if nothing has been entered
	$cgiparams{'TXPOWER'} = "auto" if (($cgiparams{'TXPOWER'} // "") eq "");

	foreach my $error (&UI::Validate::check(\%cgiparams, $settings_rules)) {
		$errormessage .= "$error<br />";
	}

	# WPA3 and OWE require Management Frame Protection
	if ($cgiparams{'ENC'} eq "wpa3" && $cgiparams{'IEEE80211W'} ne "on") {
		$errormessage .= "@{[ _('WPA3 requires Management Frame Protection to be enforced') ]}<br />";
		&UI::Validate::mark("IEEE80211W");
	} elsif ($cgiparams{'ENC'} eq "owe" && $cgiparams{'IEEE80211W'} ne "on") {
		$errormessage .= "@{[ _('OWE requires Management Frame Protection to be enforced') ]}<br />";
		&UI::Validate::mark("IEEE80211W");
	} elsif ($cgiparams{'ENC'} eq "wpa2+3" && $cgiparams{'IEEE80211W'} ne "on" && $cgiparams{'IEEE80211W'} ne "optional") {
		$errormessage .= "@{[ _('WPA2+3 requires Management Frame Protection to be enabled') ]}<br />";
		&UI::Validate::mark("IEEE80211W");
	}

	# The 6 GHz band only permits WPA3 and OWE
	if ($cgiparams{'BAND'} eq "6g" && $cgiparams{'ENC'} ne "wpa3" && $cgiparams{'ENC'} ne "owe") {
		$errormessage .= "@{[ _('The 6 GHz band requires WPA3 or OWE') ]}<br />";
		&UI::Validate::mark("ENC");
	}

	# Check that the mode can be used in the selected band
	if ($cgiparams{'BAND'} eq "6g") {
		unless ($cgiparams{'MODE'} =~ m/^(HE|EHT)/) {
			$errormessage .= "@{[ _('The 6 GHz band requires IEEE 802.11ax or newer') ]}<br />";
			&UI::Validate::mark("MODE");
		}
	} elsif ($cgiparams{'BAND'} eq "5g") {
		if ($cgiparams{'MODE'} eq "EHT320") {
			$errormessage .= "@{[ _('320 MHz channels are only available in the 6 GHz band') ]}<br />";
			&UI::Validate::mark("MODE");
		}
	} elsif ($cgiparams{'BAND'} eq "2g") {
		if ($cgiparams{'MODE'} =~ m/^VHT/) {
			$errormessage .= "@{[ _('IEEE 802.11ac is not available in the 2.4 GHz band') ]}<br />";
			&UI::Validate::mark("MODE");
		} elsif ($cgiparams{'MODE'} =~ m/(80|160|320)$/) {
			$errormessage .= "@{[ _('The 2.4 GHz band only supports channels of up to 40 MHz') ]}<br />";
			&UI::Validate::mark("MODE");
		}
	}

	$wlanapsettings{'INTERFACE'} = $cgiparams{'INTERFACE'};
	$wlanapsettings{'SSID'} = $cgiparams{'SSID'};
	$wlanapsettings{'HIDESSID'} = ($cgiparams{'HIDESSID'} eq 'on') ? 'on' : 'off';
	$wlanapsettings{'CLIENTISOLATION'} = ($cgiparams{'CLIENTISOLATION'} eq 'on') ? 'on' : 'off';
	$wlanapsettings{'COUNTRY'} = $cgiparams{'COUNTRY'};
	$wlanapsettings{'MODE'} = $cgiparams{'MODE'};
	$wlanapsettings{'BAND'} = $cgiparams{'BAND'};
	$wlanapsettings{'CHANNEL'} = $cgiparams{'CHANNEL'};
	# The scan is enabled when the box is checked (it is stored the other way around)
	$wlanapsettings{'NOSCAN'} = ($cgiparams{'NEIGHBOURHOOD_SCAN'} eq 'on') ? 'off' : 'on';
	$wlanapsettings{'ENC'} = $cgiparams{'ENC'};
	$wlanapsettings{'PWD'} = $cgiparams{'PWD'};
	$wlanapsettings{'IEEE80211W'} = ($cgiparams{'IEEE80211W'} eq 'on' || $cgiparams{'IEEE80211W'} eq 'optional') ? $cgiparams{'IEEE80211W'} : 'off';
	$wlanapsettings{'TXPOWER'} = $cgiparams{'TXPOWER'};

	# This was stored under the wrong name before
	delete $wlanapsettings{'TX_POWER'};

	if ($errormessage eq '') {
		&General::writehash("/var/ipfire/wlanap/settings", \%wlanapsettings);

		&General::system("/usr/local/bin/wlanapctrl", "restart");
	}

# Start
} elsif ($cgiparams{'ACTION'} eq _('Start')) {
	&General::system("/usr/local/bin/wlanapctrl", "start");

# Stop
} elsif ($cgiparams{'ACTION'} eq _('Stop')) {
	&General::system("/usr/local/bin/wlanapctrl", "stop");

# Disconnect a client
} elsif ($cgiparams{'ACTION'} eq _('Disconnect')) {
	if ($cgiparams{'ADDRESS'} =~ m/^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/) {
		&General::system("/usr/local/bin/wlanapctrl", "disconnect", $cgiparams{'ADDRESS'});
	}
}

&Header::openpage(_('Wireless Access Point Configuration'), 1, '', '');

# Show any errors
&Header::errorbox($errormessage);

#
# Driver and status detection
#
my $message = "";

my %INTERFACES = &Network::list_wireless_interfaces();

# Change old "n" to "gn"
if ( $wlanapsettings{'HW_MODE'} eq 'n' ) {
	$wlanapsettings{'HW_MODE'}='gn';
}

# Fetch all available channels (after an error, of the interface that has been selected)
my $channel_intf = $INTF;
if ($errormessage && $cgiparams{'INTERFACE'}) {
	$channel_intf = &Network::get_intf_by_address($cgiparams{'INTERFACE'}) // $INTF;
}

my @channellist = &get_channellist($channel_intf);

# Fetch countries
my @countrylist = &get_countrylist();

# Show status
&Header::opensection();

&Header::ServiceStatus({
	_('Wireless Access Point') => {
		"process" => "hostapd",
	}
});

print UI::Form::button_bar(
	{ label => _('Start') },
	{ label => _('Stop') },
);

&Header::closesection();

#
# Configuration
#
&Header::openbox("100%", "center", _('Wireless Access Point Configuration'));

my $form = UI::Form->new(
	values => \%wlanapsettings,
	title  => _('Wireless Access Point Configuration'),
	rules  => $settings_rules,
);

$form->select("INTERFACE", _('Select Interface'), required => 1,
	options => [ map { [ $_, $INTERFACES{$_} ] } sort keys %INTERFACES ]);

$form->text("SSID", _('SSID'), required => 1);
$form->checkbox("HIDESSID", _('Hide SSID'));
$form->checkbox("CLIENTISOLATION", _('Client Isolation'));
$form->select("COUNTRY", _('Country Code'), options => \@countrylist);

$form->select("MODE", _('Wireless Mode'), options => [
	{
		group   => _('IEEE 802.11be'),
		options => [
			[ "EHT320", _('IEEE 802.11be @ 320 MHz') ],
			[ "EHT160", _('IEEE 802.11be @ 160 MHz') ],
			[ "EHT80",  _('IEEE 802.11be @ 80 MHz') ],
			[ "EHT40",  _('IEEE 802.11be @ 40 MHz') ],
			[ "EHT20",  _('IEEE 802.11be @ 20 MHz') ],
		],
	},
	{
		group   => _('IEEE 802.11ax'),
		options => [
			[ "HE160", _('IEEE 802.11ax @ 160 MHz') ],
			[ "HE80",  _('IEEE 802.11ax @ 80 MHz') ],
			[ "HE40",  _('IEEE 802.11ax @ 40 MHz') ],
			[ "HE20",  _('IEEE 802.11ax @ 20 MHz') ],
		],
	},
	{
		group   => _('IEEE 802.11ac'),
		options => [
			[ "VHT160", _('IEEE 802.11ac @ 160 MHz') ],
			[ "VHT80",  _('IEEE 802.11ac @ 80 MHz') ],
			[ "VHT40",  _('IEEE 802.11ac @ 40 MHz') ],
			[ "VHT20",  _('IEEE 802.11ac @ 20 MHz') ],
		],
	},
	{
		group   => _('IEEE 802.11an/gn'),
		options => [
			[ "HT40", _('IEEE 802.11an/gn @ 40 MHz') ],
			[ "HT20", _('IEEE 802.11an/gn @ 20 MHz') ],
		],
	},
	{
		group   => _('IEEE 802.11a/g'),
		options => [
			[ "20", _('IEEE802.11a/g @ 20 MHz') ],
		],
	},
]);

$form->select("BAND", _('Band'), options => [
	[ "6g", _('6 GHz') ],
	[ "5g", _('5 GHz') ],
	[ "2g", _('2.4 GHz') ],
]);

$form->select("CHANNEL", _('Channel'), options => [
	map { $_ eq "0" ? [ $_, "- " . _('Automatic Channel Selection') . " -" ] : $_ } @channellist
]);

$form->checkbox("NEIGHBOURHOOD_SCAN", _('Neighbourhood Scan'),
	checked => ($wlanapsettings{'NOSCAN'} ne 'on'),
	help    => _('Warning: Disabling the scan may violate regulatory rules'));

$form->select("ENC", _('Encryption'), options => [
	[ "none", _('None') ],
	[ "owe", _('Enhanced Open (OWE)') ],
	[ "wpa2", "WPA2" ],
	[ "wpa3", "WPA3" ],
	[ "wpa2+3", "WPA2+3" ],
]);

$form->text("PWD", _('Pre-Shared Key'));

$form->select("IEEE80211W", _('Management Frame Protection (802.11w)'), options => [
	[ "off",      _('Disabled') ],
	[ "optional", _('Optional') ],
	[ "on",       _('Enforced') ],
]);

$form->text("TXPOWER", _('Tx Power'), placeholder => "auto", help => "dBm");

$form->submit(_('Save'));

print $form->render();

&Header::closebox();

if ($INTF) {
	my %status = &get_status($INTF);
	my @stations = &get_stations($INTF);

	&Header::opensection();

	if (%status) {
		my $clients = scalar @stations;

		# Link to the graph of all clients
		my $graph = &Graphs::icon("WirelessStations", $INTF);

		print "<h6>@{[ _('WiFi Status') ]}</h6>\n";

		my $table = UI::Table->new(
			columns => [
				{ row_header => 1 },
				{},
			],
			header => 0,
		);

		$table->add_row([ _('SSID'), $status{'ssid'} // "" ]);
		$table->add_row([ _('BSSID'), $status{'address'} ]);

		if ($status{'channel'}) {
			$table->add_row([ _('Channel'), "$status{'channel'} ($status{'band'}, $status{'frequency'} MHz)" ]);
			$table->add_row([ _('Channel Width'), "$status{'width'} MHz" ]);
		}

		if ($status{'txpower'}) {
			$table->add_row([ _('Tx Power'), "$status{'txpower'} dBm" ]);
		}

		$table->add_row([ _('Clients'), { html => &Header::escape($clients) . " $graph" } ]);

		print $table->render();
	}

	if (@stations) {
		my %leases = &get_leases();
		my %neighbours = &get_neighbours();

		print "<h6>@{[ _('WiFi Clients') ]}</h6>\n";

		my $table = UI::Table->new(
			columns => [
				{ title => _('Client'), html => 1, row_header => 1 },
				{ title => _('Standard'), align => "center", html => 1 },
				{ title => _('Signal'), align => "center" },
				{ title => _('Bit Rate'), align => "center" },
				{ title => _('Traffic'), align => "center" },
				{ title => _('Connected'), align => "center" },
				{ title => _('Features'), html => 1 },
			],
		);

		foreach my $station (@stations) {
			my $address = $station->{'address'};

			# telemetryd knows the client by its address without any colons
			my $object = $address =~ s/://gr;

			# Show the hostname and IP address if we know them
			my @names = ();

			if ($leases{$address}) {
				push(@names, "<strong>@{[ &Header::escape($leases{$address}) ]}</strong>");
			}

			if ($neighbours{$address}) {
				push(@names, &Header::escape($neighbours{$address}));
			}

			push(@names, "<small>@{[ &Header::escape($address) ]}</small>");

			# The best standard that the client is using in any direction
			my ($rx, $tx) = ($station->{'rx'}, $station->{'tx'});

			my $standard = ($rx->{'generation'} // 0) > ($tx->{'generation'} // 0) ? $rx : $tx;
			my @standard = ($standard->{'standard'} // "");

			if ($standard->{'nss'}) {
				push(@standard, "<small>" . sprintf(_('%d Stream(s)'), $standard->{'nss'}) . "</small>");
			}

			if ($standard->{'width'}) {
				push(@standard, "<small>$standard->{'width'} MHz</small>");
			}

			# Signal
			my $signal = defined $station->{'signal'} ? "$station->{'signal'} dBm" : "";

			# Show the bit rates for both directions
			my $bitrate = join(" / ", map { $_->{'rate'} // "-" } $rx, $tx);
			$bitrate .= " MBit/s" if ($rx->{'rate'} || $tx->{'rate'});

			# Traffic
			my $traffic = join(" / ",
				&General::format_bytes($station->{'rx_bytes'} // 0),
				&General::format_bytes($station->{'tx_bytes'} // 0),
			);

			# Connected
			my $connected = $station->{'connected'} ? &General::format_time($station->{'connected'}) : "";

			# Features
			my @features = ();

			unless ($station->{'authorized'}) {
				push(@features, "<span class=\"tag is-warning\">@{[ _('Not Authorized') ]}</span>");
			}

			foreach my $feature (
				[ "wmm",            "WMM" ],
				[ "mfp",            _('Protected Management Frames') ],
				[ "short_gi",       _('Short Guard Interval') ],
				[ "short_preamble", _('Short Preamble') ],
				[ "short_slot",     _('Short Slot Time') ],
			) {
				my ($key, $name) = @$feature;

				# Some features are only known from the bit rates
				next unless ($station->{$key} || $rx->{$key} || $tx->{$key});

				push(@features, "<span class=\"tag\">$name</span>");
			}

			# Show the retries if there were any
			if ($station->{'tx_retries'} || $station->{'tx_failed'}) {
				push(@features, "<span class=\"tag is-warning\">" . sprintf(_('%d Retries, %d Failed'),
					$station->{'tx_retries'} // 0, $station->{'tx_failed'} // 0) . "</span>");
			}

			# Link to the graphs of this client
			my $graph = &Graphs::icon("WirelessStationBandwidth", $object, "/cgi-bin/wlanap.cgi?station=$object");

			$table->add_row([
				join("<br>", @names),
				join("<br>", @standard),
				$signal,
				$bitrate,
				$traffic,
				$connected,
				"@features",
			], actions => [
				$graph ? { html => $graph } : undef,
				{ action => _('Disconnect'), label => _('Disconnect'), hidden => { ADDRESS => $address } },
			]);
		}

		print $table->render();
	}

	&Header::closesection();
}

&Header::closepage();

# Returns the status of the access point
sub get_status($) {
	my $intf = shift;

	my %status = ();

	my @output = &General::system_output({ stderr => 0 }, "/usr/sbin/iw", "dev", $intf, "info");

	foreach (@output) {
		if ($_ =~ m/^\s+ssid (.*)$/) {
			$status{'ssid'} = $1;
		} elsif ($_ =~ m/^\s+addr ([0-9a-f:]{17})/) {
			$status{'address'} = $1;
		} elsif ($_ =~ m/^\s+channel (\d+) \((\d+) MHz\), width: (\d+) MHz/) {
			$status{'channel'}   = $1;
			$status{'frequency'} = $2;
			$status{'width'}     = $3;
		} elsif ($_ =~ m/^\s+txpower ([\d.]+) dBm/) {
			$status{'txpower'} = $1;
		}
	}

	# Find the band
	if ($status{'frequency'}) {
		if ($status{'frequency'} < 2500) {
			$status{'band'} = "2.4 GHz";
		} elsif ($status{'frequency'} < 5925) {
			$status{'band'} = "5 GHz";
		} else {
			$status{'band'} = "6 GHz";
		}
	}

	return %status;
}

# Parses a bit rate like "866.7 MBit/s VHT-MCS 9 80MHz short GI VHT-NSS 2"
sub parse_bitrate($) {
	my $bitrate = shift;

	my %rate = ();

	if ($bitrate =~ m/^([\d.]+) MBit\/s/) {
		$rate{'rate'} = $1;
	}

	# Channel width (20 MHz unless said otherwise)
	if ($bitrate =~ m/(\d+)MHz/) {
		$rate{'width'} = $1;
	}

	# Wi-Fi 7
	if ($bitrate =~ m/EHT-MCS (\d+)/) {
		$rate{'generation'} = 7;
		$rate{'standard'}   = "Wi-Fi 7 (802.11be)";
		($rate{'nss'})      = ($bitrate =~ m/EHT-NSS (\d+)/);

	# Wi-Fi 6
	} elsif ($bitrate =~ m/HE-MCS (\d+)/) {
		$rate{'generation'} = 6;
		$rate{'standard'}   = "Wi-Fi 6 (802.11ax)";
		($rate{'nss'})      = ($bitrate =~ m/HE-NSS (\d+)/);

	# Wi-Fi 5
	} elsif ($bitrate =~ m/VHT-MCS (\d+)/) {
		$rate{'generation'} = 5;
		$rate{'standard'}   = "Wi-Fi 5 (802.11ac)";
		($rate{'nss'})      = ($bitrate =~ m/VHT-NSS (\d+)/);

	# Wi-Fi 4 (every eight MCS indexes are another spatial stream)
	} elsif ($bitrate =~ m/\bMCS (\d+)/) {
		$rate{'generation'} = 4;
		$rate{'standard'}   = "Wi-Fi 4 (802.11n)";
		$rate{'nss'}        = int($1 / 8) + 1;

	# Anything older
	} elsif ($rate{'rate'}) {
		$rate{'generation'} = 1;
		$rate{'standard'}   = "802.11a/b/g";
	}

	# The short guard interval only exists until Wi-Fi 5
	if ($bitrate =~ m/short GI/) {
		$rate{'short_gi'} = 1;
	}

	return \%rate;
}

# Returns all clients that are connected to the access point
sub get_stations($) {
	my $intf = shift;

	my @stations = ();
	my $station;

	my @output = &General::system_output({ stderr => 0 }, "/usr/sbin/iw", "dev", $intf, "station", "dump");

	foreach (@output) {
		# Each client starts with its address
		if ($_ =~ m/^Station ([0-9a-f:]{17})/) {
			$station = { "address" => $1, "rx" => {}, "tx" => {} };
			push(@stations, $station);

		} elsif ($station) {
			if ($_ =~ m/^\s+signal:\s+(-?\d+)/) {
				$station->{'signal'} = $1;
			} elsif ($_ =~ m/^\s+rx bitrate:\s+(.*)$/) {
				$station->{'rx'} = &parse_bitrate($1);
			} elsif ($_ =~ m/^\s+tx bitrate:\s+(.*)$/) {
				$station->{'tx'} = &parse_bitrate($1);
			} elsif ($_ =~ m/^\s+(rx bytes|tx bytes|tx retries|tx failed):\s+(\d+)/) {
				my ($key, $value) = ($1, $2);

				$station->{$key =~ s/ /_/r} = $value;
			} elsif ($_ =~ m/^\s+connected time:\s+(\d+) seconds/) {
				$station->{'connected'} = $1;
			} elsif ($_ =~ m/^\s+authorized:\s+yes/) {
				$station->{'authorized'} = 1;
			} elsif ($_ =~ m/^\s+WMM\/WME:\s+yes/) {
				$station->{'wmm'} = 1;
			} elsif ($_ =~ m/^\s+MFP:\s+yes/) {
				$station->{'mfp'} = 1;
			} elsif ($_ =~ m/^\s+preamble:\s+short/) {
				$station->{'short_preamble'} = 1;
			} elsif ($_ =~ m/^\s+short slot time:\s*yes/) {
				$station->{'short_slot'} = 1;
			}
		}
	}

	return @stations;
}

# Returns the hostnames of all clients that have a lease (by their address)
sub get_leases() {
	my %leases = ();
	my $address;
	my $hostname;

	open(my $file, "<", "/var/state/dhcp/dhcpd.leases") or return %leases;

	while (<$file>) {
		# Every lease starts again
		if ($_ =~ m/^lease /) {
			$address = $hostname = undef;
		} elsif ($_ =~ m/^\s+hardware ethernet ([0-9a-f:]{17});/) {
			$address = $1;
		} elsif ($_ =~ m/^\s+client-hostname "(.*)";/) {
			$hostname = $1;

		# The last lease of a client is the most recent one
		} elsif ($_ =~ m/^}/ && $address && $hostname) {
			$leases{$address} = $hostname;
		}
	}

	close($file);

	return %leases;
}

# Returns the IP addresses of all neighbours (by their address)
sub get_neighbours() {
	my %neighbours = ();

	my @output = &General::system_output({ stderr => 0 }, "/sbin/ip", "-4", "neigh", "show");

	foreach (@output) {
		if ($_ =~ m/^(\S+) .* lladdr ([0-9a-f:]{17})/) {
			$neighbours{$2} = $1;
		}
	}

	return %neighbours;
}

sub get_phy($) {
	my $intf = shift;

	my ($phy) = &General::read_file("/sys/class/net/$intf/phy80211/index");

	return $phy;
}

sub get_channellist($) {
	my $intf = shift;

	# Fetch the PHY ID
	my $phy = &get_phy($intf);

	my @channels = (0);

	my @output = &General::system_output({ stderr => 0 }, "/usr/sbin/iw", "phy", "phy$phy", "info");

	foreach (@output) {
		# Skip everything we are not interested in
		next unless ($_ =~ m/MHz \[(\d+)\]/);

		my $channel = $1;

		# Skip disabled and otherwise unusable channels
		next if ($_ =~ m/disabled/);
		next if ($_ =~ m/no IBSS/);
		next if ($_ =~ m/no IR/);
		next if ($_ =~ m/passive scanning/);

		push(@channels, $channel);
	}

	return @channels;
}

sub get_countrylist() {
	return map { m/^country ([A-Z0-9]{2}):/ } &General::read_file("/lib/firmware/regulatorydb.txt");
}
