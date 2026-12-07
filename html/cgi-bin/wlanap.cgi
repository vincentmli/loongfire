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

# enable only the following on debugging purpose
#use warnings;
#use CGI::Carp 'fatalsToBrowser';

require '/var/ipfire/general-functions.pl';
require '/var/ipfire/lang.pl';
require '/var/ipfire/header.pl';

my $errormessage = '';
my %selected=();
my %checked=();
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
		&Header::openbox('100%', 'center');
		print _('No Data');
		&Header::closebox();
	}

	&Header::closepage();
	exit(0);
}

if ($cgiparams{'ACTION'} eq _('Save')) {
	# verify WPA Passphrase - only if one is being used
	if ($cgiparams{'ENC'} ne "none" && $cgiparams{'ENC'} ne "owe") {
		# must be 8 .. 63 characters
		if ((length($cgiparams{'PWD'}) < 8) || (length($cgiparams{'PWD'}) > 63)) {
			$errormessage .= "@{[ _('Invalid length in WPA passphrase. Must be between 8 and 63 characters.') ]}<br />";
		}
	}

	# only printable ASCII alowed (the passphrase is stored even if not used)
	if ($cgiparams{'PWD'} =~ /[^\x20-\x7e]/) {
		$errormessage .= "@{[ _('Invalid length in WPA passphrase. Must be between 8 and 63 characters.') ]}<br />";
	}

	# Validate BAND
	unless ($cgiparams{'BAND'} =~ m/^[256]g$/) {
		$errormessage .= "@{[ _('Invalid Band') ]}<br />";
	}

	# Validate MODE
	unless ($cgiparams{'MODE'} =~ m/^(|HT|HE|VHT|EHT)(20|40|80|160|320)$/) {
		$errormessage .= "@{[ _('Invalid Mode') ]}<br />";
	}

	# Validate INTERFACE
	unless ($cgiparams{'INTERFACE'} =~ m/^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/) {
		$errormessage .= "@{[ _('Invalid Interface') ]}<br />";
	}

	# Validate SSID (1-32 bytes without any control characters)
	my $ssid = $cgiparams{'SSID'} // "";
	utf8::encode($ssid) if (utf8::is_utf8($ssid));

	if ((length($ssid) < 1) || (length($ssid) > 32) || ($cgiparams{'SSID'} =~ /[\x00-\x1f\x7f]/)) {
		$errormessage .= "@{[ _('Invalid SSID') ]}<br />";
	}

	# Validate COUNTRY
	unless ($cgiparams{'COUNTRY'} =~ m/^[A-Z0-9]{2}$/) {
		$errormessage .= "@{[ _('Invalid Country Code') ]}<br />";
	}

	# Validate CHANNEL
	unless ($cgiparams{'CHANNEL'} =~ m/^\d{1,3}$/) {
		$errormessage .= "@{[ _('Invalid Channel') ]}<br />";
	}

	# Validate TXPOWER (either automatic or a limit in dBm)
	$cgiparams{'TXPOWER'} = "auto" if (($cgiparams{'TXPOWER'} // "") eq "");

	unless ($cgiparams{'TXPOWER'} eq "auto" || ($cgiparams{'TXPOWER'} =~ m/^\d{1,2}$/ && $cgiparams{'TXPOWER'} >= 1 && $cgiparams{'TXPOWER'} <= 36)) {
		$errormessage .= "@{[ _('Invalid Tx Power') ]}<br />";
	}

	# Validate ENC
	unless ($cgiparams{'ENC'} =~ m/^(none|owe|wpa2|wpa3|wpa2\+3)$/) {
		$errormessage .= "@{[ _('Invalid Encryption') ]}<br />";
	}

	# WPA3 and OWE require Management Frame Protection
	if ($cgiparams{'ENC'} eq "wpa3" && $cgiparams{'IEEE80211W'} ne "on") {
		$errormessage .= "@{[ _('WPA3 requires Management Frame Protection to be enforced') ]}<br />";
	} elsif ($cgiparams{'ENC'} eq "owe" && $cgiparams{'IEEE80211W'} ne "on") {
		$errormessage .= "@{[ _('OWE requires Management Frame Protection to be enforced') ]}<br />";
	} elsif ($cgiparams{'ENC'} eq "wpa2+3" && $cgiparams{'IEEE80211W'} ne "on" && $cgiparams{'IEEE80211W'} ne "optional") {
		$errormessage .= "@{[ _('WPA2+3 requires Management Frame Protection to be enabled') ]}<br />";
	}

	# The 6 GHz band only permits WPA3 and OWE
	if ($cgiparams{'BAND'} eq "6g" && $cgiparams{'ENC'} ne "wpa3" && $cgiparams{'ENC'} ne "owe") {
		$errormessage .= "@{[ _('The 6 GHz band requires WPA3 or OWE') ]}<br />";
	}

	# Check that the mode can be used in the selected band
	if ($cgiparams{'BAND'} eq "6g") {
		unless ($cgiparams{'MODE'} =~ m/^(HE|EHT)/) {
			$errormessage .= "@{[ _('The 6 GHz band requires IEEE 802.11ax or newer') ]}<br />";
		}
	} elsif ($cgiparams{'BAND'} eq "5g") {
		if ($cgiparams{'MODE'} eq "EHT320") {
			$errormessage .= "@{[ _('320 MHz channels are only available in the 6 GHz band') ]}<br />";
		}
	} elsif ($cgiparams{'BAND'} eq "2g") {
		if ($cgiparams{'MODE'} =~ m/^VHT/) {
			$errormessage .= "@{[ _('IEEE 802.11ac is not available in the 2.4 GHz band') ]}<br />";
		} elsif ($cgiparams{'MODE'} =~ m/(80|160|320)$/) {
			$errormessage .= "@{[ _('The 2.4 GHz band only supports channels of up to 40 MHz') ]}<br />";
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
&Header::openbigbox('100%', 'left', '', $errormessage);

# Show any errors
&Header::errorbox($errormessage);

#
# Driver and status detection
#
my $message = "";

my %INTERFACES = &Network::list_wireless_interfaces();

foreach my $intf (keys %INTERFACES) {
	$selected{'INTERFACE'}{$intf} = '';
}
$selected{'INTERFACE'}{$wlanapsettings{'INTERFACE'}} = "selected='selected'";

# Change old "n" to "gn"
if ( $wlanapsettings{'HW_MODE'} eq 'n' ) {
	$wlanapsettings{'HW_MODE'}='gn';
}

$checked{'HIDESSID'}{'off'} = '';
$checked{'HIDESSID'}{'on'} = '';
$checked{'HIDESSID'}{$wlanapsettings{'HIDESSID'}} = "checked='checked'";

$checked{'NEIGHBOURHOOD_SCAN'} = ($wlanapsettings{'NOSCAN'} eq 'on') ? '' : "checked='checked'";

$checked{'CLIENTISOLATION'}{'off'} = '';
$checked{'CLIENTISOLATION'}{'on'} = '';
$checked{'CLIENTISOLATION'}{$wlanapsettings{'CLIENTISOLATION'}} = "checked='checked'";

$selected{'IEEE80211W'}{'off'} = '';
$selected{'IEEE80211W'}{'optional'} = '';
$selected{'IEEE80211W'}{'on'} = '';
$selected{'IEEE80211W'}{$wlanapsettings{'IEEE80211W'}} = "selected";

$selected{'ENC'}{$wlanapsettings{'ENC'}} = "selected='selected'";
$selected{'CHANNEL'}{$wlanapsettings{'CHANNEL'}} = "selected='selected'";
$selected{'COUNTRY'}{$wlanapsettings{'COUNTRY'}} = "selected='selected'";

$selected{'MODE'}{$wlanapsettings{'MODE'}} = "selected";
$selected{'BAND'}{$wlanapsettings{'BAND'}} = "selected";

# Fetch all available channels
my @channellist = &get_channellist($INTF);

# Fetch countries
my @countrylist = &get_countrylist();

# Show status
&Header::opensection();

&Header::ServiceStatus({
	_('Wireless Access Point') => {
		"process" => "hostapd",
	}
});

print <<EOF;
	<table class="form">
		<tr class="action">
			<td>
				<form method='post' action='$ENV{'SCRIPT_NAME'}'>
					<input type='submit' name='ACTION' value='@{[ _('Start') ]}' />
				</form>

				<form method='post' action='$ENV{'SCRIPT_NAME'}'>
					<input type='submit' name='ACTION' value='@{[ _('Stop') ]}' />
				</form>
			</td>
		</tr>
	</table>
EOF

&Header::closesection();

#
# Configuration
#
&Header::openbox("100%", "center", _('Wireless Access Point Configuration'));

print <<END;
	<form method='post' action='$ENV{'SCRIPT_NAME'}'>
		<h6>@{[ _('Wireless Access Point Configuration') ]}</h6>

		<table class="form">
			<tr>
				<td>@{[ _('Select Interface') ]}</td>

				<td>
					<select name="INTERFACE" required>
END

foreach my $intf (sort keys %INTERFACES) {
	print <<END;
						<option value="$intf" $selected{'INTERFACE'}{$intf}>
							$INTERFACES{$intf}
						</option>
END
}

print <<END;
					</select>
				</td>
			</tr>

			<tr>
				<td>@{[ _('SSID') ]}</td>
				<td>
					<input type='text' name='SSID' value='$wlanapsettings{'SSID'}' required>
				</td>
			</tr>

			<tr>
				<td>@{[ _('Hide SSID') ]}</td>
				<td>
					<input type='checkbox' name='HIDESSID' $checked{'HIDESSID'}{'on'}>
				</td>
			</tr>

			<tr>
				<td>@{[ _('Client Isolation') ]}</td>
				<td>
					<input type='checkbox' name='CLIENTISOLATION' $checked{'CLIENTISOLATION'}{'on'}>
				</td>
			</tr>

			<tr>
				<td>@{[ _('Country Code') ]}</td>
				<td>
					<select name="COUNTRY">
END

foreach my $country (@countrylist){
	print "					<option $selected{'COUNTRY'}{$country}>$country</option>";
}

print <<END;
					</select>
				</td>
			</tr>

			<tr>
				<td>@{[ _('Wireless Mode') ]}</td>
				<td>
					<select name='MODE'>
						<optgroup label="@{[ _('IEEE 802.11be') ]}">
							<option value="EHT320" $selected{'MODE'}{'EHT320'}>
								@{[ _('IEEE 802.11be @ 320 MHz') ]}
							</option>
							<option value="EHT160" $selected{'MODE'}{'EHT160'}>
								@{[ _('IEEE 802.11be @ 160 MHz') ]}
							</option>
							<option value="EHT80" $selected{'MODE'}{'EHT80'}>
								@{[ _('IEEE 802.11be @ 80 MHz') ]}
							</option>
							<option value="EHT40" $selected{'MODE'}{'EHT40'}>
								@{[ _('IEEE 802.11be @ 40 MHz') ]}
							</option>
							<option value="EHT20" $selected{'MODE'}{'EHT20'}>
								@{[ _('IEEE 802.11be @ 20 MHz') ]}
							</option>
						</optgroup>

						<optgroup label="@{[ _('IEEE 802.11ax') ]}">
							<option value="HE160" $selected{'MODE'}{'HE160'}>
								@{[ _('IEEE 802.11ax @ 160 MHz') ]}
							</option>
							<option value="HE80" $selected{'MODE'}{'HE80'}>
								@{[ _('IEEE 802.11ax @ 80 MHz') ]}
							</option>
							<option value="HE40" $selected{'MODE'}{'HE40'}>
								@{[ _('IEEE 802.11ax @ 40 MHz') ]}
							</option>
							<option value="HE20" $selected{'MODE'}{'HE20'}>
								@{[ _('IEEE 802.11ax @ 20 MHz') ]}
							</option>
						</optgroup>

						<optgroup label="@{[ _('IEEE 802.11ac') ]}">
							<option value="VHT160" $selected{'MODE'}{'VHT160'}>
								@{[ _('IEEE 802.11ac @ 160 MHz') ]}
							</option>
							<option value="VHT80" $selected{'MODE'}{'VHT80'}>
								@{[ _('IEEE 802.11ac @ 80 MHz') ]}
							</option>
							<option value="VHT40" $selected{'MODE'}{'VHT40'}>
								@{[ _('IEEE 802.11ac @ 40 MHz') ]}
							</option>
							<option value="VHT20" $selected{'MODE'}{'VHT20'}>
								@{[ _('IEEE 802.11ac @ 20 MHz') ]}
							</option>
						</optgroup>

						<optgroup label="@{[ _('IEEE 802.11an/gn') ]}">
							<option value="HT40" $selected{'MODE'}{'HT40'}>
								@{[ _('IEEE 802.11an/gn @ 40 MHz') ]}
							</option>
							<option value="HT20" $selected{'MODE'}{'HT20'}>
								@{[ _('IEEE 802.11an/gn @ 20 MHz') ]}
							</option>
						</optgroup>

						<optgroup label="@{[ _('IEEE 802.11a/g') ]}">
							<option value="20" $selected{'MODE'}{'20'}>
								@{[ _('IEEE802.11a/g @ 20 MHz') ]}
							</option>
						</optgroup>
					</select>
				</td>
			</tr>

			<tr>
				<td>@{[ _('Band') ]}</td>
				<td>
					<select name='BAND'>
						<option value="6g" $selected{'BAND'}{'6g'}>
							@{[ _('6 GHz') ]}
						</option>
						<option value="5g" $selected{'BAND'}{'5g'}>
							@{[ _('5 GHz') ]}
						</option>
						<option value="2g" $selected{'BAND'}{'2g'}>
							@{[ _('2.4 GHz') ]}
						</option>
					</select>
				</td>
			</tr>

			<tr>
				<td>@{[ _('Channel') ]}</td>
				<td>
					<select name='CHANNEL'>
END

foreach my $channel (@channellist){
	print "<option value='$channel' $selected{'CHANNEL'}{$channel}>";
	if ($channel eq 0) {
		print "- @{[ _('Automatic Channel Selection') ]} -";
	} else {
		print $channel;
	}
	print "</option>";
}

print <<END;
					</select>
				</td>
			</tr>

			<tr>
				<td>@{[ _('Neighbourhood Scan') ]}</td>
				<td>
					<input type='checkbox' name='NEIGHBOURHOOD_SCAN' $checked{'NEIGHBOURHOOD_SCAN'}>

					@{[ _('Warning: Disabling the scan may violate regulatory rules') ]}
				</td>
			</tr>

			<tr>
				<td>@{[ _('Encryption') ]}</td>
				<td>
					<select name='ENC'>
						<option value='none' $selected{'ENC'}{'none'}>@{[ _('None') ]}</option>
						<option value='owe' $selected{'ENC'}{'owe'}>@{[ _('Enhanced Open (OWE)') ]}</option>
						<option value='wpa2' $selected{'ENC'}{'wpa2'}>WPA2</option>
						<option value='wpa3' $selected{'ENC'}{'wpa3'}>WPA3</option>
						<option value='wpa2+3' $selected{'ENC'}{'wpa2+3'}>WPA2+3</option>
					</select>
				</td>
			</tr>

			<tr>
				<td>@{[ _('Pre-Shared Key') ]}</td>
				<td>
					<input type='text' name='PWD' value='@{[ &Header::escape($wlanapsettings{'PWD'}) ]}' />
				</td>
			</tr>

			<tr>
				<td>@{[ _('Management Frame Protection (802.11w)') ]}</td>
				<td>
					<select name="IEEE80211W">
						<option value="off" $selected{'IEEE80211W'}{'off'}>
							@{[ _('Disabled') ]}
						</option>
						<option value="optional" $selected{'IEEE80211W'}{'optional'}>
							@{[ _('Optional') ]}
						</option>
						<option value="on" $selected{'IEEE80211W'}{'on'}>
							@{[ _('Enforced') ]}
						</option>
					</select>
				</td>
			</tr>

			<tr>
				<td>@{[ _('Tx Power') ]}</td>
				<td>
					<input type='text' name='TXPOWER' value='@{[ &Header::escape($wlanapsettings{'TXPOWER'}) ]}' placeholder="auto" />
					dBm
				</td>
			</tr>

			<tr class="action">
				<td colspan="2">
					<input type='submit' name='ACTION' value='@{[ _('Save') ]}' />
				</td>
			</tr>
		</table>
	</form>
END
;

&Header::closebox();

if ($INTF) {
	my %status = &get_status($INTF);
	my @stations = &get_stations($INTF);

	&Header::opensection();

	if (%status) {
		my $clients = scalar @stations;

		# Link to the graph of all clients
		my $graph = &Graphs::icon("WirelessStations", $INTF);

		print <<END;
			<h6>@{[ _('WiFi Status') ]}</h6>

			<table class="form">
				<tr>
					<td>@{[ _('SSID') ]}</td>
					<td>@{[ &Header::escape($status{'ssid'} // "") ]}</td>
				</tr>

				<tr>
					<td>@{[ _('BSSID') ]}</td>
					<td>$status{'address'}</td>
				</tr>
END

		if ($status{'channel'}) {
			print <<END;
				<tr>
					<td>@{[ _('Channel') ]}</td>
					<td>
						$status{'channel'} ($status{'band'}, $status{'frequency'} MHz)
					</td>
				</tr>

				<tr>
					<td>@{[ _('Channel Width') ]}</td>
					<td>$status{'width'} MHz</td>
				</tr>
END
		}

		if ($status{'txpower'}) {
			print <<END;
				<tr>
					<td>@{[ _('Tx Power') ]}</td>
					<td>$status{'txpower'} dBm</td>
				</tr>
END
		}

		print <<END;
				<tr>
					<td>@{[ _('Clients') ]}</td>
					<td>$clients $graph</td>
				</tr>
			</table>
END
	}

	if (@stations) {
		my %leases = &get_leases();
		my %neighbours = &get_neighbours();

		print <<END;
			<h6>@{[ _('WiFi Clients') ]}</h6>

			<table class="tbl">
				<tr>
					<th>@{[ _('Client') ]}</th>
					<th>@{[ _('Standard') ]}</th>
					<th>@{[ _('Signal') ]}</th>
					<th>@{[ _('Bit Rate') ]}</th>
					<th>@{[ _('Traffic') ]}</th>
					<th>@{[ _('Connected') ]}</th>
					<th>@{[ _('Features') ]}</th>
					<th></th>
					<th></th>
				</tr>
END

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
				push(@names, $neighbours{$address});
			}

			push(@names, "<small>$address</small>");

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
				push(@features, "<span class=\"badge is-warning\">@{[ _('Not Authorized') ]}</span>");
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

				push(@features, "<span class=\"badge\">$name</span>");
			}

			# Show the retries if there were any
			if ($station->{'tx_retries'} || $station->{'tx_failed'}) {
				push(@features, "<span class=\"badge is-warning\">" . sprintf(_('%d Retries, %d Failed'),
					$station->{'tx_retries'} // 0, $station->{'tx_failed'} // 0) . "</span>");
			}

			# Link to the graphs of this client
			my $graph = &Graphs::icon("WirelessStationBandwidth", $object, "/cgi-bin/wlanap.cgi?station=$object");

			print <<END;
				<tr>
					<th scope="row">@{[ join("<br>", @names) ]}</th>
					<td class="text-center">@{[ join("<br>", @standard) ]}</td>
					<td class="text-center">$signal</td>
					<td class="text-center">$bitrate</td>
					<td class="text-center">$traffic</td>
					<td class="text-center">$connected</td>
					<td>@features</td>
					<td class="text-center">$graph</td>
					<td class="text-center">
						<form method="post" action="$ENV{'SCRIPT_NAME'}">
							<input type="hidden" name="ADDRESS" value="$address">
							<input type="submit" name="ACTION" value="@{[ _('Disconnect') ]}">
						</form>
					</td>
				</tr>
END
		}

		print "</table>\n";
	}

	&Header::closesection();
}

&Header::closebigbox();
&Header::closepage();

# Returns the status of the access point
sub get_status($) {
	my $intf = shift;

	my %status = ();

	open(my $iw, "-|", "iw", "dev", $intf, "info") or return %status;

	while (<$iw>) {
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

	close($iw);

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

	open(my $iw, "-|", "iw", "dev", $intf, "station", "dump") or return @stations;

	while (<$iw>) {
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

	close($iw);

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

	open(my $ip, "-|", "ip", "-4", "neigh", "show") or return %neighbours;

	while (<$ip>) {
		if ($_ =~ m/^(\S+) .* lladdr ([0-9a-f:]{17})/) {
			$neighbours{$2} = $1;
		}
	}

	close($ip);

	return %neighbours;
}

sub get_phy($) {
	my $intf = shift;
	my $phy;

	open(my $file, "/sys/class/net/$intf/phy80211/index") or return undef;

	while (<$file>) {
		chomp $_;

		$phy = $_;
		last;
	}

	close($file);

	return $phy;
}

sub get_channellist($) {
	my $intf = shift;

	# Fetch the PHY ID
	my $phy = &get_phy($intf);

	my @channels = (0);

	open(my $command, "-|", "iw", "phy", "phy$phy", "info");

	while (<$command>) {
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

	close($command);

	return @channels;
}

sub get_countrylist() {
	open(my $file, "</lib/firmware/regulatorydb.txt");

	my @countries = ();

	while (<$file>)	{
		if ($_ =~ m/^country ([A-Z0-9]{2}):/) {
			push(@countries, $1);
		}
	}

	close($file);

	return @countries;
}
