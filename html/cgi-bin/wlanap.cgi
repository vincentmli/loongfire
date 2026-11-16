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
	} elsif ($wlanapsettings{'HW_MODE'} eq "an" || $wlanapsettings{'HW_MODE'} eq "gn") {
		$wlanapsettings{'BAND'} = '2g';
		$wlanapsettings{'MODE'} = "HT20";
	}

	# Remove the old value
	undef $wlanapsettings{'HW_MODE'};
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

if ($cgiparams{'ACTION'} eq _('Save')) {
	# verify WPA Passphrase - only with enabled enc
	if ($cgiparams{'ENC'} ne "none") {
		# must be 8 .. 63 characters
		if ((length($cgiparams{'PWD'}) < 8) || (length($cgiparams{'PWD'}) > 63)) {
			$errormessage .= "@{[ _('Invalid length in WPA passphrase. Must be between 8 and 63 characters.') ]}<br />";
		}

		# only ASCII alowed
		if (!($cgiparams{'PWD'} !~ /[^\x00-\x7f]/)) {
			$errormessage .= "@{[ _('Invalid length in WPA passphrase. Must be between 8 and 63 characters.') ]}<br />";
		}
	}

	# Validate BAND
	unless ($cgiparams{'BAND'} =~ m/^[256]g$/) {
		$errormessage .= "@{[ _('Invalid Band') ]}<br />";
	}

	# Validate MODE
	unless ($cgiparams{'MODE'} =~ m/^(|HT|HE|VHT|EHT)(20|40|80|160|320)$/) {
		$errormessage .= "@{[ _('Invalid Mode') ]}<br />";
	}

	# XXX This needs validation
	$wlanapsettings{'INTERFACE'} = $cgiparams{'INTERFACE'};
	$wlanapsettings{'SSID'} = $cgiparams{'SSID'};
	$wlanapsettings{'HIDESSID'} = ($cgiparams{'HIDESSID'} eq 'on') ? 'on' : 'off';
	$wlanapsettings{'CLIENTISOLATION'} = ($cgiparams{'CLIENTISOLATION'} eq 'on') ? 'on' : 'off';
	$wlanapsettings{'COUNTRY'} = $cgiparams{'COUNTRY'};
	$wlanapsettings{'MODE'} = $cgiparams{'MODE'};
	$wlanapsettings{'BAND'} = $cgiparams{'BAND'};
	$wlanapsettings{'CHANNEL'} = $cgiparams{'CHANNEL'};
	$wlanapsettings{'NOSCAN'} = ($cgiparams{'NOSCAN'} eq 'on') ? 'on' : 'off';
	$wlanapsettings{'ENC'} = $cgiparams{'ENC'};
	$wlanapsettings{'PWD'} = $cgiparams{'PWD'};
	$wlanapsettings{'IEEE80211W'} = ($cgiparams{'IEEE80211W'} eq 'on' || $cgiparams{'IEEE80211W'} eq 'optional') ? $cgiparams{'IEEE80211W'} : 'off';
	$wlanapsettings{'TX_POWER'} = $cgiparams{'TX_POWER'};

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

$checked{'NOSCAN'}{'off'} = '';
$checked{'NOSCAN'}{'on'} = '';
$checked{'NOSCAN'}{$wlanapsettings{'NOSCAN'}} = "checked='checked'";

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
$selected{'TXPOWER'}{$wlanapsettings{'TXPOWER'}} = "selected='selected'";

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
				<td>@{[ _('Disable Neighborhood Scan') ]}</td>
				<td>
					<input type='checkbox' name='NOSCAN' $checked{'NOSCAN'}{'on'}>

					@{[ _('Warning: Disabling may violate regulatory rules') ]}
				</td>
			</tr>

			<tr>
				<td>@{[ _('Encryption') ]}</td>
				<td>
					<select name='ENC'>
						<option value='none' $selected{'ENC'}{'none'}>@{[ _('None') ]}</option>
						<option value='wpa1' $selected{'ENC'}{'wpa1'}>WPA1</option>
						<option value='wpa2' $selected{'ENC'}{'wpa2'}>WPA2</option>
						<option value='wpa3' $selected{'ENC'}{'wpa3'}>WPA3</option>
						<option value='wpa1+2' $selected{'ENC'}{'wpa1+2'}>WPA1+2</option>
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
				<td>Tx Power</td>
				<td>
					<input type='text' name='TXPOWER' value='$wlanapsettings{'TXPOWER'}' />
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
	&Header::opensection();

	open(my $iw, "-|", "iw", "dev", $INTF, "info");
	my @status = <$iw>;
	close($iw);

	if (@status) {
		print <<END;
			<h6>@{[ _('WiFi Status') ]}</h6>

			<pre>@status</pre>
END
	}

	open($iw, "-|", "iw", "dev", $INTF, "station", "dump");
	@status = <$iw>;
	close($iw);

	if (@status) {
		print <<END;
			<h6>@{[ _('WiFi Clients') ]}</h6>

			<pre>@status</pre>
END
	}

	&Header::closesection();
}

&Header::closebigbox();
&Header::closepage();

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
