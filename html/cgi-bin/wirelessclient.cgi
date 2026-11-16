#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2012-2025  IPFire Team  <info@ipfire.org>                     #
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

# DEVICE,ENABLED,MODE,WPA_MODE,SSID,PSK,PRIO,AUTH,ANONYMOUS,IDENTITY,PASSWORD
# wlan0,on,WPA2,,Use This One Mum,ThisIsTheKey,2,TTLS,anonymous,username,password

use strict;

# only enable the following for debugging purposes
#use warnings;
#use CGI::Carp 'fatalsToBrowser';

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";

#workaround to suppress a warning when a variable is used only once
my @dummy = ( ${Header::colouryellow} );
undef (@dummy);

# Files used
my $setting = "${General::swroot}/main/settings";
our $datafile = "${General::swroot}/ethernet/wireless";

my %color = ();
my %mainsettings = ();
&General::readhash("${General::swroot}/main/settings", \%mainsettings);
&General::readhash("/srv/web/ipfire/html/themes/ipfire/include/colors.txt", \%color);

our %settings = ();
our %netsettings = ();

$settings{'ID'} = '';
$settings{'INTERFACE'} = '';
$settings{'ENABLED'} = '';
$settings{'ENCRYPTION'} = '';
$settings{'WPA_MODE'} = '';
$settings{'SSID'} = '';
$settings{'PSK'} = '';
$settings{'PRIO'} = '';

$settings{'ACTION'} = '';		# add/edit/remove
$settings{'ID'} = '';			# point record for ACTION

my $errormessage = '';
my $warnmessage = '';

&Header::showhttpheaders();

#Get GUI values
&Header::getcgihash(\%settings);

# Load multiline data
our @configs = ();
if (open(FILE, "$datafile")) {
    @configs = <FILE>;
    close (FILE);
}

&General::readhash("${General::swroot}/main/settings", \%settings);
&General::readhash("${General::swroot}/ethernet/settings", \%netsettings);

# Toggle enable/disable field.
if ($settings{'ACTION'} eq _('Enable or Disable')) {
	my @update;

	foreach my $line (@configs) {
		chomp($line);
		my @config = split(/\,/, $line);

		# Update the entry with the matching ID.
		if ($config[0] eq $settings{'ID'}) {
			# Toggle enabled/disabled status.

			if ($config[2] eq 'on') {
				$config[2] = 'off';
			} else {
				$config[2] = 'on';
			}

			$line = join(',', @config);
		}

		push(@update, $line."\n");
	}

    # Save updated configuration settings.
    open(FILE, ">$datafile") or die 'wlan client datafile error';
    print FILE @update;
    close(FILE);

	@configs = @update;

	# Update configuration files.
	&BuildConfiguration();

	# Reset ACTION.
	$settings{'ACTION'} = '';
}

if ($settings{'ACTION'} eq _('Add')) {
	# Validate input data.
	$errormessage = ValidateInput("add");

	unless ($errormessage) {
		# Search for the next free id.
		my $next_id = NextID();

		my @config = ($next_id);
		push(@config, $settings{'INTERFACE'});
		push(@config, $settings{'ENABLED'});
		push(@config, $settings{'ENCRYPTION'});
		push(@config, $settings{'WPA_MODE'});
		push(@config, $settings{'SSID'});
		push(@config, $settings{'PSK'});
		push(@config, $settings{'PRIO'});
		push(@config, $settings{'AUTH'});
		push(@config, $settings{'ANONYMOUS'});
		push(@config, $settings{'IDENTITY'});
		push(@config, $settings{'PASSWORD'});

		# Add the new configuration and write all the stuff to the configuration file.
		my $line = join(',', @config) . "\n";
		push(@configs, $line);

		# Save updated configuration settings.
		open(FILE, ">$datafile") or die 'wlan client datafile error';
		print FILE @configs;
		close(FILE);

		# Update configuration files.
		&BuildConfiguration();

		# Reset ACTION.
		$settings{'ACTION'} = '';
	}
}

if ($settings{'ACTION'} eq _('Edit')) {
	foreach my $line (@configs) {
		chomp($line);
		my @config = split(/\,/, $line);

		if ($config[0] eq $settings{'ID'}) {
			$settings{'ID'}         = $config[0];
			$settings{'INTERFACE'}  = $config[1];
			$settings{'ENABLED'}    = $config[2];
			$settings{'ENCRYPTION'} = $config[3];
			$settings{'WPA_MODE'}   = $config[4];
			$settings{'SSID'}       = $config[5];
			$settings{'PSK'}        = $config[6];
			$settings{'PRIO'}       = $config[7];
			$settings{'AUTH'}	= $config[8];
			$settings{'ANONYMOUS'}	= $config[9];
			$settings{'IDENTITY'}	= $config[10];
			$settings{'PASSWORD'}	= $config[11];
		}
	}
}

if ($settings{'ACTION'} eq _('Update')) {
	$errormessage = ValidateInput("update");

	unless ($errormessage) {
		my @update;
		foreach my $line (@configs) {
			chomp($line);
			my @config = split(/\,/, $line);

			# Update the entry with the matching ID.
			if ($config[0] eq $settings{'ID'}) {
				# Update all configuration settings.
				# ID and INTERFACE cannot be changed.
				$config[2]  = $settings{'ENABLED'};
				$config[3]  = $settings{'ENCRYPTION'};
				$config[4]  = $settings{'WPA_MODE'};
				$config[5]  = $settings{'SSID'};
				$config[6]  = $settings{'PSK'};
				$config[7]  = $settings{'PRIO'};
				$config[8]  = $settings{'AUTH'};
				$config[9]  = $settings{'ANONYMOUS'};
				$config[10] = $settings{'IDENTITY'};
				$config[11] = $settings{'PASSWORD'};

				$line = join(',', @config);
			}

			push(@update, $line."\n");
		}

		# Save updated configuration settings.
		open(FILE, ">$datafile") or die 'wlan client datafile error';
		print FILE @update;
		close(FILE);

		@configs = @update;

		# Update configuration files.
		&BuildConfiguration();

		# Reset ACTION.
		$settings{'ACTION'} = '';
	}
}

if ($settings{'ACTION'} eq _('Remove')) {
	my @update;

	foreach my $line (@configs) {
		chomp($line);
		my @config = split(/\,/, $line);

		# Skip the to be removed entry.
		if ($config[0] eq $settings{'ID'}) {
			next;
		}

		push(@update, $line."\n");
	}

    # Save updated configuration settings.
    open(FILE, ">$datafile") or die 'wlan client datafile error';
    print FILE @update;
    close(FILE);

	@configs = @update;

	# Update configuration files.
	&BuildConfiguration();

	# Reset ACTION.
	$settings{'ACTION'} = '';
}

if ($settings{'ACTION'} eq '') { # First launch from GUI
	&showMainBox();
} else {
	# Action has been set, so show the edit box.
	&showEditBox();
}

sub showMainBox() {
	&Header::openpage(_('Wireless Client Configuration'), 1, '');
	&Header::openbigbox('100%', 'left', '', $errormessage);

	&Header::openbox('100%', 'left', _('Wireless Client Configuration'));

	print <<END;
		<form method='POST' action='$ENV{'SCRIPT_NAME'}' style='text-align: center;'>
			<input type='submit' name='ACTION' value='@{[ _('New Network') ]}' />
		</form>

		<br><hr><br>

		<table width="100%" class='tbl'>
			<tr>
				<th align='center'>@{[ _('SSID') ]}</th>
				<th align='center'>@{[ _('Encryption') ]}</th>
				<th align='center'>@{[ _('Priority') ]}</th>
				<th></th>
				<th></th>
				<th></th>
			</tr>
END

	#
	# Print each line of @configs list
	#

	my $key = 0;
	my $col="";
	foreach my $line (@configs) {
		# Skip commented lines.
		my $firstchar = substr($line, 0, 1);
		next if ($firstchar eq "#");

		chomp($line);
		my @config = split(/\,/,$line);

		#Choose icon for checkbox
		my $gif = '';
		my $gdesc = '';
		if ($config[2] eq 'on' ) {
			$gif = 'on.gif';
			$gdesc = _('Enabled (click to disable)');
		} else {
			$gif = 'off.gif';
			$gdesc = _('Disabled (click to enable)');
		}

		# Colorize each line
		if ($key % 2) {
			print "<tr>";
			$col="bgcolor='$color{'color20'}'";
		} else {
			print "<tr>";
			$col="bgcolor='$color{'color22'}'";
		}

		my $encryption_mode = _('UNKNOWN');
		if ($config[3] eq "NONE") {
			$encryption_mode = _('None');
		} elsif ($config[3] eq "WPA") {
			$encryption_mode = _('WPA');
		} elsif ($config[3] eq "WPA2") {
			$encryption_mode = _('WPA2');
		} elsif ($config[3] eq "WPA3") {
			$encryption_mode = _('WPA3');
		} elsif ($config[3] eq "EAP") {
			$encryption_mode = _('EAP');
		}

		if ($config[3] eq "EAP") {
			if ($config[8] eq "PEAP") {
				$encryption_mode .= " (@{[ _('PEAP') ]})";
			} elsif ($config[8] eq "TTLS") {
				$encryption_mode .= " (@{[ _('TTLS') ]})";
			} else {
				$encryption_mode .= " (@{[ _('Auto') ]})";
			}

			$encryption_mode .= "<hr>";

			if ($config[10]) {
				$encryption_mode .= "<strong>@{[ _('Identity') ]}</strong>: ";
				$encryption_mode .= $config[10];
			}

			# Anonymous identity
			if ($config[9]) {
				$encryption_mode .= "<br>";
				$encryption_mode .= "<strong>@{[ _('Anonymous Identity') ]}</strong>: ";
				$encryption_mode .= $config[9];
			}

		} elsif (($config[3] eq "WPA") || ($config[3] eq "WPA2")) {
			my $wpa_pairwise = _('CCMP and TKIP');
			my $wpa_group = _('CCMP and TKIP');

			if ($config[4] eq "CCMP-CCMP") {
				$wpa_pairwise = _('CCMP');
				$wpa_group = _('CCMP');
			} elsif ($config[4] eq "CCMP-TKIP") {
				$wpa_pairwise = _('CCMP');
				$wpa_group = _('TKIP');
			} elsif ($config[4] eq "TKIP-TKIP") {
				$wpa_pairwise = _('TKIP');
				$wpa_group = _('TKIP');
			}

			$encryption_mode .= "<hr>";
			$encryption_mode .= "<strong>@{[ _('PKA') ]}</strong>: ";
			$encryption_mode .= $wpa_pairwise;
			$encryption_mode .= "<br>";
			$encryption_mode .= "<strong>@{[ _('GKA') ]}</strong>: ";
			$encryption_mode .= $wpa_group;
		}

		print <<END;
				<td align='center' $col>$config[5]</td>
				<td align='center' $col>$encryption_mode</td>
				<td align='center' $col>$config[7]</td>
				<td align='center' width='5%' $col>
					<form method='post' action='$ENV{'SCRIPT_NAME'}'>
						<input type='hidden' name='ACTION' value='@{[ _('Enable or Disable') ]}' />
						<input type='image' name='@{[ _('Enable or Disable') ]}' src='/images/$gif' alt='$gdesc' title='$gdesc' />
						<input type='hidden' name='ID' value='$config[0]' />
					</form>
				</td>
				<td align='center' width='5%' $col>
					<form method='post' action='$ENV{'SCRIPT_NAME'}'>
						<input type='hidden' name='ACTION' value='@{[ _('Edit') ]}' />
						<input type='image' name='@{[ _('Edit') ]}' src='/images/edit.gif' alt='@{[ _('Edit') ]}' title='@{[ _('Edit') ]}' />
						<input type='hidden' name='ID' value='$config[0]' />
					</form>
				</td>
				<td align='center' width='5%' $col>
					<form method='post' action='$ENV{'SCRIPT_NAME'}'>
						<input type='hidden' name='ACTION' value='@{[ _('Remove') ]}' />
						<input type='image' name='@{[ _('Remove') ]}' src='/images/delete.gif' alt='@{[ _('Remove') ]}' title='@{[ _('Remove') ]}' />
						<input type='hidden' name='ID' value='$config[0]' />
					</form>
				</td>
			</tr>
END
		$key++;
	}
	print "</table>";

	# If table contains entries, print 'Key to action icons'
	if ($key) {
		print <<END;
			<table>
				<tr>
					<td class='boldbase'>&nbsp;<b>@{[ _('Legend:') ]}&nbsp;</b></td>
					<td><img src='/images/on.gif' alt='@{[ _('Enabled (click to disable)') ]}' /></td>
					<td class='base'>@{[ _('Enabled (click to disable)') ]}</td>
					<td>&nbsp;&nbsp;</td>
					<td><img src='/images/off.gif' alt='@{[ _('Disabled (click to enable)') ]}' /></td>
					<td class='base'>@{[ _('Disabled (click to enable)') ]}</td>
					<td>&nbsp;&nbsp;</td>
					<td><img src='/images/edit.gif' alt='@{[ _('Edit') ]}' /></td>
					<td class='base'>@{[ _('Edit') ]}</td>
					<td>&nbsp;&nbsp;</td>
					<td><img src='/images/delete.gif' alt='@{[ _('Remove') ]}' /></td>
					<td class='base'>@{[ _('Remove') ]}</td>
				</tr>
			</table>
END
	}

	&Header::closebox();

	# Show status box.
	&ShowStatus();

	&Header::closebigbox();
	&Header::closepage();
}

sub showEditBox() {
	&Header::openpage(_('Wireless Client Configuration'), 1, '');
	&Header::openbigbox('100%', 'left', '', $errormessage);

	if ($errormessage) {
		&Header::openbox('100%', 'left', _('Error Messages'));
		print "<font class='base'>$errormessage&nbsp;</font>";
		&Header::closebox();
	}

	my $buttontext = _('Add');
	if ($settings{'ID'} ne '') {
		$buttontext = _('Update');
		&Header::openbox('100%', 'left', _('Edit Wireless Client Configuration'));
	} else {
		&Header::openbox('100%', 'left', _('Create New Wireless Client Configuration'));
		$settings{'ENABLED'} = 'on';
	}
	my $action = $buttontext;

	my %checked = ();
	$checked{'ENABLED'} = ($settings{'ENABLED'} ne 'on' ) ? '' : "checked='checked'";

	my %selected = ();
	$selected{'ENCRYPTION'} = ();
	$selected{'ENCRYPTION'}{'NONE'} = '';
	$selected{'ENCRYPTION'}{'WPA3'} = '';
	$selected{'ENCRYPTION'}{'WPA2'} = '';
	$selected{'ENCRYPTION'}{'WPA'} = '';
	$selected{'ENCRYPTION'}{$settings{'ENCRYPTION'}} = "selected='selected'";

	$selected{'WPA_MODE'} = ();
	$selected{'WPA_MODE'}{''} = '';
	$selected{'WPA_MODE'}{'CCMP-CCMP'} = '';
	$selected{'WPA_MODE'}{'CCMP-TKIP'} = '';
	$selected{'WPA_MODE'}{'TKIP-TKIP'} = '';
	$selected{'WPA_MODE'}{$settings{'WPA_MODE'}} = "selected='selected'";

	$selected{'AUTH'} = ();
	$selected{'AUTH'}{''} = '';
	$selected{'AUTH'}{'PEAP'} = '';
	$selected{'AUTH'}{'TTLS'} = '';
	$selected{'AUTH'}{$settings{'AUTH'}} = "selected='selected'";

	$selected{'PRIO'} = ();
	$selected{'PRIO'}{'0'} = '';
	$selected{'PRIO'}{'1'} = '';
	$selected{'PRIO'}{'2'} = '';
	$selected{'PRIO'}{'3'} = '';
	$selected{'PRIO'}{'4'} = '';
	$selected{'PRIO'}{$settings{'PRIO'}} = "selected='selected'";

	print <<END;
		<form method='POST' action='$ENV{'SCRIPT_NAME'}'>
			<input type='hidden' name='ID' value='$settings{'ID'}'>

			<table width='100%'>
				<tr>
					<td class='base' width='20%'>@{[ _('SSID:') ]}</td>
					<td width='40%'><input type='text' name='SSID' value="$settings{'SSID'}" size='25'/></td>
					<td class='base' width='10%'>@{[ _('Enabled:') ]}</td>
					<td width='30%'><input type='checkbox' name='ENABLED' $checked{'ENABLED'} /></td>
				</tr>
				<tr>
					<td class='base' width='20%'>@{[ _('Encryption:') ]}</td>
					<td width='40%'>
						<select name='ENCRYPTION'>
							<option value="NONE" $selected{'ENCRYPTION'}{'NONE'}>@{[ _('None') ]}</option>
							<option value="EAP"  $selected{'ENCRYPTION'}{'EAP'}>@{[ _('EAP') ]}</option>
							<option value="WPA3" $selected{'ENCRYPTION'}{'WPA3'}>@{[ _('WPA3') ]}</option>
							<option value="WPA2" $selected{'ENCRYPTION'}{'WPA2'}>@{[ _('WPA2') ]}</option>
							<option value="WPA"  $selected{'ENCRYPTION'}{'WPA'}>@{[ _('WPA') ]}</option>
						</select>
					</td>
					<td colspan="2" width='40%'></td>
				</tr>
				<tr>
					<td class='base' width='20%'>@{[ _('Pre-Shared Key:') ]}&nbsp;</td>
					<td width='40%'><input type='password' name='PSK' value="$settings{'PSK'}" size='25'/></td>
					<td colspan="2" width='40%'></td>
				</tr>
			</table>

			<br>
			<hr>

			<strong>
				@{[ _('Authentication Settings:') ]}
			</strong>

			<table width='100%'>
				<tr>
					<td class='base' width='20%'>
						@{[ _('EAP Authentication Method:') ]}
					</td>
					<td width='40%'>
						<select name='AUTH'>
							<option value="" $selected{'AUTH'}{''}>@{[ _('Auto') ]}</option>
							<option value="PEAP" $selected{'AUTH'}{'PEAP'}>@{[ _('PEAP') ]}</option>
							<option value="TTLS" $selected{'AUTH'}{'TTLS'}>@{[ _('TTLS') ]}</option>
						</select>
					</td>
					<td colspan="2" width='40%'></td>
				</tr>
				<tr>
					<td class='base' width='20%'>
						@{[ _('Anonymous Identity:') ]}
					</td>
					<td width='40%'>
						<input type="text" name="ANONYMOUS" value="$settings{"ANONYMOUS"}" size="25" />
					</td>
					<td colspan="2" width='40%'></td>
				</tr>
				<tr>
					<td class='base' width='20%'>
						@{[ _('Identity:') ]}
					</td>
					<td width='40%'>
						<input type="text" name="IDENTITY" value="$settings{"IDENTITY"}" size="25" />
					</td>
					<td colspan="2" width='40%'></td>
				</tr>
				<tr>
					<td class='base' width='20%'>
						@{[ _('Password:') ]}
					</td>
					<td width='40%'>
						<input type="password" name="PASSWORD" value="$settings{"PASSWORD"}" size="25" />
					</td>
					<td colspan="2" width='40%'></td>
				</tr>
			</table>

			<br>
			<hr>


			<strong>
				@{[ _('Advanced Settings:') ]}
			</strong>

			<table width='100%'>
				<tr>
					<td class='base' width='20%'>
						@{[ _('WPA Mode:') ]}
					</td>
					<td width='40%'>
						<select name='WPA_MODE'>
							<option value="" $selected{'WPA_MODE'}{''}>@{[ _('Auto') ]}</option>
							<option value="CCMP-CCMP" $selected{'WPA_MODE'}{'CCMP-CCMP'}>@{[ _('CCMP-CCMP') ]}</option>
							<option value="CCMP-TKIP" $selected{'WPA_MODE'}{'CCMP-TKIP'}>@{[ _('CCMP-TKIP') ]}</option>
							<option value="TKIP-TKIP" $selected{'WPA_MODE'}{'TKIP-TKIP'}>@{[ _('TKIP-TKIP') ]}</option>
						</select>
					</td>
					<td colspan="2" width='40%'>
						<em>(@{[ _('Pairwise Key/Group Key') ]})</em>
					</td>
				</tr>
				<tr>
					<td class='base' width='20%'>
						@{[ _('Priority:') ]}
					</td>
					<td width='40%'>
						<select name='PRIO'>
							<option value="0" $selected{'PRIO'}{'0'}>0 (@{[ _('Least Preferred') ]})</option>
							<option value="1" $selected{'PRIO'}{'1'}>1</option>
							<option value="2" $selected{'PRIO'}{'2'}>2</option>
							<option value="3" $selected{'PRIO'}{'3'}>3</option>
							<option value="4" $selected{'PRIO'}{'4'}>4 (@{[ _('Most Preferred') ]})</option>
						</select>
					</td>
					<td colspan="2" width='40%'></td>
				</tr>
			</table>

			<br>
			<hr>

			<table width='100%'>
				<tr>
					<td width='50%' align='center'>
						<input type='hidden' name='ACTION' value='$action' />
						<input type='submit' name='SUBMIT' value='$buttontext' />
					</td>
				</tr>
			</table>
		</form>
END
	&Header::closebox();

	&Header::closebigbox();
	&Header::closepage();
}

sub ShowStatus() {
	my $device = $netsettings{'RED_DEV'};

	# Exit if no device is configured.
	return if ($device eq "");

	# Exit if wpa_supplicant is not running on this interface.
	#return if (! -e "/var/run/wpa_supplicant/$device");

	open(FILE, "/usr/local/bin/wirelessclient status |");

	my %status = ();
	while (<FILE>) {
		chomp($_);

		my ($key, $value) = split("=", $_);
		$status{$key} = $value;
	}

	close(FILE);

	# End here, if no there is no input.
	return if (!keys %status);

	&Header::openbox('100%', 'left', _('Status'));

	if ($status{'ssid'} eq "") {
		print "<p>@{[ _('Disconnected') ]}</p>";

	} else {
		print <<END;
			<table width='100%'>
				<tr>
					<td width='20%'>
						@{[ _('SSID') ]}
					</td>
					<td width='80%'>
						$status{'ssid'}
					</td>
				</tr>
				<tr>
					<td width='20%'>
						@{[ _('BSSID') ]}
					</td>
					<td width='80%'>
						$status{'bssid'}
					</td>
				</tr>
END

		if ($status{'pmf'} eq "1") {
			print <<END;
				<tr>
					<td width='20%'>
						@{[ _('Management Frame Protection') ]}
					</td>
					<td width='80%'>
						@{[ _('Active') ]}
					</td>
				</tr>
END
		}

		if ($status{'EAP state'}) {
			my $selected_method = $status{'selectedMethod'};
			$selected_method =~ s/\d+ \((.*)\)/$1/e;

			print <<END;
				<tr>
					<td colspan='2'>
						<strong>@{[ _('EAP') ]}</strong>
					</td>
				</tr>
				<tr>
					<td width='20%'>
						@{[ _('EAP Status') ]}
					</td>
					<td width='80%'>
						$status{'EAP state'}
					</td>
				</tr>
				<tr>
					<td width='20%'>
						@{[ _('Method') ]}
					</td>
					<td width='80%'>
						$selected_method
					</td>
				</tr>
				<tr>
					<td width='20%'>
						@{[ _('TLS Version') ]}
					</td>
					<td width='80%'>
						$status{'eap_tls_version'}
					</td>
				</tr>
				<tr>
					<td width='20%'>
						@{[ _('TLS Cipher') ]}
					</td>
					<td width='80%'>
						$status{'EAP TLS cipher'}
					</td>
				</tr>
				<tr>
					<td width='20%'>
						@{[ _('EAP Phase 2 Method') ]}
					</td>
					<td width='80%'>
						$status{"${selected_method}v0 Phase2 method"}
					</td>
				</tr>
END
		}

		if (($status{'pairwise_cipher'} ne "NONE") || ($status{'group_cipher'} ne "NONE")) {
			if ($status{'key_mgmt'} eq "SAE") {
				print <<END;
				<tr>
					<td colspan='2'>
						<strong>@{[ _('WPA3') ]}</strong>
					</td>
				</tr>
END
			} else {
				print <<END;
				<tr>
					<td colspan='2'>
						<strong>@{[ _('WPA') ]}</strong>
					</td>
				</tr>
END
			}

			print <<END;
				<tr>
					<td width='20%'>
						@{[ _('Pairwise Cipher') ]}
					</td>
					<td width='80%'>
						$status{'pairwise_cipher'}
					</td>
				</tr>
				<tr>
					<td width='20%'>
						@{[ _('Group Cipher') ]}
					</td>
					<td width='80%'>
						$status{'group_cipher'}
					</td>
				</tr>
END
		}

		print "</table>";
	}

	&Header::closebox();
}

sub BuildConfiguration() {
	&General::system("/usr/local/bin/wirelessclient", "restart");
}

sub NextID() {
	my $highest_id = 0;
	foreach my $line (@configs) {
		# Skip commented lines.
		my $firstchar = substr($line, 0, 1);
		next if ($firstchar eq "#");

		my @config = split(/\,/, $line);
		if ($config[0] > $highest_id) {
			$highest_id = $config[0];
		}
	}

	return $highest_id + 1;
}

sub DuplicateSSID($) {
	my $ssid = shift;

	foreach my $line (@configs) {
		# Skip commented lines.
		my $firstchar = substr($line, 0, 1);
		next if ($firstchar eq "#");

		my @config = split(/\,/, $line);
		if ($config[5] eq $ssid) {
			return 1;
		}
	}

	return 0;
}

sub ValidKeyLength($$) {
	my $algo = shift;
	my $key = shift;

	my $key_length = length($key);

	if (($algo eq "WPA2") || ($algo eq "WPA")) {
		# Key must be between 8 and 63 chars.
		if (($key_length >= 8) && ($key_length <= 63)) {
			return 0;
		}

		return 1;
	}

	# Say okay for all other algorithms.
	return 0;
}

sub ValidateInput($) {
	my $mode = shift;

	# Check for duplicate SSIDs.
	if (($mode eq "add") && (DuplicateSSID($settings{'SSID'}))) {
		return "@{[ _('Duplicate SSID:') ]} $settings{'SSID'}";

	# Check for invalid key length.
	} elsif (ValidKeyLength($settings{'ENCRYPTION'}, $settings{'PSK'})) {
		return _('Invalid key length.');
	}

	# Reset WPA mode, if WPA(2) is not selected.
	if (($settings{'ENCRYPTION'} ne "WPA") && ($settings{'ENCRYPTION'} ne "WPA2")) {
		$settings{'WPA_MODE'} = '';
	}

	if ($settings{'ENABLED'} ne "") {
		$settings{'ENABLED'} = 'on';
	} else {
		$settings{'ENABLED'} = 'off';
	}

	return;
}
