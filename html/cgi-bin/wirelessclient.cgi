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

use UI::Form;
use UI::Table;
use UI::Validate;

# Files used
my $setting = "${General::swroot}/main/settings";
our $datafile = "${General::swroot}/ethernet/wireless";

my %mainsettings = ();
&General::readhash("${General::swroot}/main/settings", \%mainsettings);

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
$settings{'AUTH'} = '';

$settings{'ACTION'} = '';		# add/edit/remove
$settings{'ID'} = '';			# point record for ACTION

my $errormessage = '';
my $warnmessage = '';

# Only accept the values that the form offers
our @rules = (
	"ENCRYPTION" => { label => _('Encryption:'), type => "one_of", required => 1,
		choices => [ "NONE", "EAP", "WPA3", "WPA2", "WPA" ], message => _('Invalid Input') },
	"WPA_MODE"   => { label => _('WPA Mode:'), type => "one_of",
		choices => [ "", "CCMP-CCMP", "CCMP-TKIP", "TKIP-TKIP" ], message => _('Invalid Input') },
	"AUTH"       => { label => _('EAP Authentication Method:'), type => "one_of",
		choices => [ "", "PEAP", "TTLS" ], message => _('Invalid Input') },
	"PRIO"       => { label => _('Priority:'), type => "one_of", required => 1,
		choices => [ 0 .. 4 ], message => _('Invalid Input') },

	# Control characters would break the configuration files (commas are fine, they are encoded)
	map { $_ => { type => "pattern", pattern => qr/[^\x00-\x1f\x7f]*/, message => _('Invalid Input') } }
		('SSID', 'PSK', 'ANONYMOUS', 'IDENTITY', 'PASSWORD'),
	"INTERFACE"  => { type => "pattern", pattern => qr/[^,\x00-\x1f\x7f]*/, message => _('Invalid Input') },
);

&Header::showhttpheaders();

#Get GUI values
&Header::getcgihash(\%settings);

# Load multiline data
our @configs = &General::read_file($datafile, { keep_newlines => 1 });

&General::readhash("${General::swroot}/main/settings", \%settings);
&General::readhash("${General::swroot}/ethernet/settings", \%netsettings);

# Check if the ID belongs to an existing entry.
if (($settings{'ACTION'} eq _('Enable or Disable')) || ($settings{'ACTION'} eq _('Edit'))
		|| ($settings{'ACTION'} eq _('Update')) || ($settings{'ACTION'} eq _('Remove'))) {
	unless (&General::is_number($settings{'ID'}) && (grep { (split(/\,/, $_))[0] eq $settings{'ID'} } @configs)) {
		$errormessage = _('Invalid Input');
		$settings{'ACTION'} = '';
	}
}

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
    &General::write_file($datafile, @update) or die 'wlan client datafile error';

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
		push(@config, &General::encode_csv_value($settings{'SSID'}));
		push(@config, &General::encode_csv_value($settings{'PSK'}));
		push(@config, $settings{'PRIO'});
		push(@config, $settings{'AUTH'});
		push(@config, &General::encode_csv_value($settings{'ANONYMOUS'}));
		push(@config, &General::encode_csv_value($settings{'IDENTITY'}));
		push(@config, &General::encode_csv_value($settings{'PASSWORD'}));

		# Add the new configuration and write all the stuff to the configuration file.
		my $line = join(',', @config) . "\n";
		push(@configs, $line);

		# Save updated configuration settings.
		&General::write_file($datafile, @configs) or die 'wlan client datafile error';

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
			$settings{'SSID'}       = &General::decode_csv_value($config[5]);
			$settings{'PSK'}        = &General::decode_csv_value($config[6]);
			$settings{'PRIO'}       = $config[7];
			$settings{'AUTH'}	= $config[8];
			$settings{'ANONYMOUS'}	= &General::decode_csv_value($config[9]);
			$settings{'IDENTITY'}	= &General::decode_csv_value($config[10]);
			$settings{'PASSWORD'}	= &General::decode_csv_value($config[11]);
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
				$config[5]  = &General::encode_csv_value($settings{'SSID'});
				$config[6]  = &General::encode_csv_value($settings{'PSK'});
				$config[7]  = $settings{'PRIO'};
				$config[8]  = $settings{'AUTH'};
				$config[9]  = &General::encode_csv_value($settings{'ANONYMOUS'});
				$config[10] = &General::encode_csv_value($settings{'IDENTITY'});
				$config[11] = &General::encode_csv_value($settings{'PASSWORD'});

				$line = join(',', @config);
			}

			push(@update, $line."\n");
		}

		# Save updated configuration settings.
		&General::write_file($datafile, @update) or die 'wlan client datafile error';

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
    &General::write_file($datafile, @update) or die 'wlan client datafile error';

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

	&Header::errorbox($errormessage);

	&Header::openbox('100%', 'left', _('Wireless Client Configuration'));

	print UI::Form::button_bar(
		{ label => _('New Network') },
	);

	print "<hr>\n";

	my $table = UI::Table->new(columns => [
		{ title => _('SSID'),       align => "center" },
		{ title => _('Encryption'), align => "center", html => 1 },
		{ title => _('Priority'),   align => "center" },
	]);

	foreach my $line (@configs) {
		# Skip commented lines.
		my $firstchar = substr($line, 0, 1);
		next if ($firstchar eq "#");

		chomp($line);
		my @config = split(/\,/,$line);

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
				$encryption_mode .= &Header::escape(&General::decode_csv_value($config[10]));
			}

			# Anonymous identity
			if ($config[9]) {
				$encryption_mode .= "<br>";
				$encryption_mode .= "<strong>@{[ _('Anonymous Identity') ]}</strong>: ";
				$encryption_mode .= &Header::escape(&General::decode_csv_value($config[9]));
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

		$table->add_row([ &General::decode_csv_value($config[5]), $encryption_mode, $config[7] ], actions => [
			{ action => _('Enable or Disable'), image => ($config[2] eq 'on') ? "on" : "off", hidden => { ID => $config[0] } },
			{ action => _('Edit'),   image => "edit",   hidden => { ID => $config[0] } },
			{ action => _('Remove'), image => "remove", hidden => { ID => $config[0] } },
		]);
	}

	print $table->render();

	&Header::closebox();

	# Show status box.
	&ShowStatus();

	&Header::closepage();
}

sub showEditBox() {
	&Header::openpage(_('Wireless Client Configuration'), 1, '');

	&Header::errorbox($errormessage);

	my $buttontext = _('Add');
	if ($settings{'ID'} ne '') {
		$buttontext = _('Update');
		&Header::openbox('100%', 'left', _('Edit Wireless Client Configuration'));
	} else {
		&Header::openbox('100%', 'left', _('Create New Wireless Client Configuration'));
		# New networks are enabled, unless the form has been submitted with an error
		$settings{'ENABLED'} = 'on' unless ($errormessage);
	}
	my $action = $buttontext;

	my $form = UI::Form->new(values => \%settings, rules => \@rules, hidden => {
		"ID"     => $settings{'ID'},
		"ACTION" => $action,
	});

	$form->checkbox("ENABLED", _('Enabled:'));
	$form->text("SSID", _('SSID:'));
	$form->select("ENCRYPTION", _('Encryption:'), options => [
		[ "NONE", _('None') ],
		[ "EAP",  _('EAP') ],
		[ "WPA3", _('WPA3') ],
		[ "WPA2", _('WPA2') ],
		[ "WPA",  _('WPA') ],
	]);
	$form->password("PSK", _('Pre-Shared Key:'), value => $settings{'PSK'});

	$form->section(_('Authentication Settings'));

	$form->select("AUTH", _('EAP Authentication Method:'), options => [
		[ "",     _('Auto') ],
		[ "PEAP", _('PEAP') ],
		[ "TTLS", _('TTLS') ],
	]);
	$form->text("ANONYMOUS", _('Anonymous Identity:'));
	$form->text("IDENTITY", _('Identity:'));
	$form->password("PASSWORD", _('Password:'), value => $settings{'PASSWORD'});

	$form->section(_('Advanced Settings'));

	$form->select("WPA_MODE", _('WPA Mode:'), options => [
		[ "",          _('Auto') ],
		[ "CCMP-CCMP", _('CCMP-CCMP') ],
		[ "CCMP-TKIP", _('CCMP-TKIP') ],
		[ "TKIP-TKIP", _('TKIP-TKIP') ],
	], help_html => "<em>(" . &Header::escape(_('Pairwise Key/Group Key')) . ")</em>");
	$form->select("PRIO", _('Priority:'), options => [
		[ "0", "0 (" . _('Least Preferred') . ")" ],
		1 .. 3,
		[ "4", "4 (" . _('Most Preferred') . ")" ],
	]);

	$form->submit($buttontext, name => "SUBMIT");

	# The Back button submits the empty form below to open the main page
	$form->submit(_('Back'), name => undef, form => "wirelessclient-return", formnovalidate => 1);

	print $form->render();
	print "<form method='get' action='/cgi-bin/wirelessclient.cgi' id='wirelessclient-return'></form>\n";

	&Header::closebox();

	&Header::closepage();
}

sub ShowStatus() {
	my $device = $netsettings{'RED_DEV'};

	# Exit if no device is configured.
	return if ($device eq "");

	# Exit if wpa_supplicant is not running on this interface.
	#return if (! -e "/var/run/wpa_supplicant/$device");

	my @output = &General::system_output({ stderr => 0 }, "/usr/local/bin/wirelessclient", "status");

	my %status = ();
	foreach (@output) {
		chomp($_);

		my ($key, $value) = split("=", $_);
		$status{$key} = $value;
	}

	# End here, if no there is no input.
	return if (!keys %status);

	&Header::openbox('100%', 'left', _('Status'));

	if ($status{'ssid'} eq "") {
		print "<p>@{[ _('Disconnected') ]}</p>";

	} else {
		my $table = UI::Table->new(
			columns => [
				{ row_header => 1 },
				{ },
			],
			header => 0,
		);

		$table->add_row([ _('SSID'), $status{'ssid'} ]);
		$table->add_row([ _('BSSID'), $status{'bssid'} ]);

		if ($status{'pmf'} eq "1") {
			$table->add_row([ _('Management Frame Protection'), _('Active') ]);
		}

		if ($status{'EAP state'}) {
			my $selected_method = $status{'selectedMethod'};
			$selected_method =~ s/\d+ \((.*)\)/$1/e;

			$table->add_row([ { html => "<strong>@{[ &Header::escape(_('EAP')) ]}</strong>", colspan => 2 } ]);
			$table->add_row([ _('EAP Status'), $status{'EAP state'} ]);
			$table->add_row([ _('Method'), $selected_method ]);
			$table->add_row([ _('TLS Version'), $status{'eap_tls_version'} ]);
			$table->add_row([ _('TLS Cipher'), $status{'EAP TLS cipher'} ]);
			$table->add_row([ _('EAP Phase 2 Method'), $status{"${selected_method}v0 Phase2 method"} ]);
		}

		if (($status{'pairwise_cipher'} ne "NONE") || ($status{'group_cipher'} ne "NONE")) {
			my $title = ($status{'key_mgmt'} eq "SAE") ? _('WPA3') : _('WPA');

			$table->add_row([ { html => "<strong>@{[ &Header::escape($title) ]}</strong>", colspan => 2 } ]);
			$table->add_row([ _('Pairwise Cipher'), $status{'pairwise_cipher'} ]);
			$table->add_row([ _('Group Cipher'), $status{'group_cipher'} ]);
		}

		print $table->render();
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
		if (&General::decode_csv_value($config[5]) eq $ssid) {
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

	my ($error) = &UI::Validate::check(\%settings, \@rules);
	return $error if ($error);

	# Check for duplicate SSIDs.
	if (($mode eq "add") && (DuplicateSSID($settings{'SSID'}))) {
		&UI::Validate::mark("SSID");
		return "@{[ _('Duplicate SSID:') ]} @{[ &Header::escape($settings{'SSID'}) ]}";

	# Check for invalid key length.
	} elsif (ValidKeyLength($settings{'ENCRYPTION'}, $settings{'PSK'})) {
		&UI::Validate::mark("PSK");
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
