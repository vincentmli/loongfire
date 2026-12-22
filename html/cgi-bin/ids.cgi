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
use experimental 'smartmatch';
use JSON::PP;
use UI::Form;
use UI::Table;
use UI::Validate;

# enable only the following on debugging purpose
#use warnings;
#use CGI::Carp 'fatalsToBrowser';

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";
require "${General::swroot}/ids-functions.pl";
require "${General::swroot}/network-functions.pl";

# Import ruleset providers file.
require "$IDS::rulesetsourcesfile";

my %mainsettings = ();
my %idsrules = ();
my %idssettings=();
my %used_providers=();
my %cgiparams=();
my %ignored=();

# Read-in main settings, for language, theme and colors.
&General::readhash("${General::swroot}/main/settings", \%mainsettings);

# Get the available network zones, based on the config type of the system and store
# the list of zones in an array.
my @network_zones = &Network::get_available_network_zones();

# Always show IPsec & Wireguard
push(@network_zones, "ipsec", "wg");

# Check if openvpn is started and add it to the array of network zones.
if ( -e "/var/run/openvpn-rw.pid") {
	push(@network_zones, "ovpn");
}

my $errormessage;

# Create files if they does not exist yet.
&IDS::check_and_create_filelayout();

&Header::showhttpheaders();

#Get GUI values
&Header::getcgihash(\%cgiparams);

# Going back from the editor of the whitelist shows the main page without selecting an entry
if ($cgiparams{'WHITELIST'} eq _('Back')) {
	undef($cgiparams{'ID'});
	undef($cgiparams{'WHITELIST'});
}

# Check if a given ID is numeric and refers to an existing entry.
if ($cgiparams{'ID'} ne '') {
	my %entries = ();

	# IDs of the whitelist refer to the ignore file, all others to the providers.
	my $file = ($cgiparams{'WHITELIST'} ne '') ? $IDS::ignored_file : $IDS::providers_settings_file;

	# Read-in the file.
	&General::readhasharray($file, \%entries) if (-e $file);

	unless (&General::is_number($cgiparams{'ID'}) && (exists($entries{$cgiparams{'ID'}}))) {
		$errormessage = _('Invalid Input');

		# Don't perform any action.
		undef($cgiparams{'ID'});
		undef($cgiparams{'WHITELIST'});
		undef($cgiparams{'PROVIDERS'});
		undef($cgiparams{'AUTOUPDATE'});
	}
}

# Remember if the settings have been submitted (to show them again after an error)
my $settings_submitted = ($cgiparams{'IDS'} eq _('Save'));

## The rules for the entries of the ignore file.
#
my @whitelist_rules = (
	"IGNORE_ENTRY_ADDRESS" => { type => "ip_address_or_subnet", required => 1,
		empty_message => _('Empty input: Please enter a valid host address or subnet.'),
		message => _('Invalid host address or subnet.') },

	# The remark must not contain any commas, which would break the file format.
	"IGNORE_ENTRY_REMARK"  => { type => "pattern", pattern => '[^,\r\n]*', message => _('Invalid characters in remark.') },
);

## Add/edit an entry to the ignore file.
#
if (($cgiparams{'WHITELIST'} eq _('Add')) || ($cgiparams{'WHITELIST'} eq _('Update'))) {

	# The last error is shown
	my @errors = &UI::Validate::check(\%cgiparams, \@whitelist_rules);
	$errormessage = $errors[-1] if (@errors);

	# Go further if there was no error.
	if ($errormessage eq '') {
		my %ignored = ();
		my $id;
		my $status;

		# Assign hash values.
		my $new_entry_address = $cgiparams{'IGNORE_ENTRY_ADDRESS'};
		my $new_entry_remark = $cgiparams{'IGNORE_ENTRY_REMARK'};

		# Read-in ignoredfile.
		&General::readhasharray($IDS::ignored_file, \%ignored) if (-e $IDS::ignored_file);

		# Check if we should edit an existing entry and got an ID.
		if (($cgiparams{'WHITELIST'} eq _('Update')) && ($cgiparams{'ID'})) {
			# Assin the provided id.
			$id = $cgiparams{'ID'};

			# Undef the given ID.
			undef($cgiparams{'ID'});

			# Grab the configured status of the corresponding entry.
			$status = $ignored{$id}[2];
		} else {
			# Each newly added entry automatically should be enabled.
			$status = "enabled";

			# Generate the ID for the new entry.
			#
			# Sort the keys by their ID and store them in an array.
			my @keys = sort { $a <=> $b } keys %ignored;

			# Reverse the key array.
			my @reversed = reverse(@keys);

			# Obtain the last used id.
			my $last_id = @reversed[0];

			# Increase the last id by one and use it as id for the new entry.
			$id = ++$last_id;
		}

		# Add/Modify the entry to/in the ignored hash.
		$ignored{$id} = ["$new_entry_address", "$new_entry_remark", "$status"];

		# Write the changed ignored hash to the ignored file.
		&General::writehasharray($IDS::ignored_file, \%ignored);

		# Regenerate the ignore file.
		&IDS::generate_ignore_file();
	}

	# Check if the IDS is running.
	if(&IDS::ids_is_running()) {
		# Call suricatactrl to perform a reload.
		&IDS::call_suricatactrl("reload");
	}

## Toggle Enabled/Disabled for an existing entry on the ignore list.
#

} elsif ($cgiparams{'WHITELIST'} eq _('Enable or Disable')) {
	my %ignored = ();

	# Only go further, if an ID has been passed.
	if ($cgiparams{'ID'}) {
		# Assign the given ID.
		my $id = $cgiparams{'ID'};

		# Undef the given ID.
		undef($cgiparams{'ID'});

		# Read-in ignoredfile.
		&General::readhasharray($IDS::ignored_file, \%ignored) if (-e $IDS::ignored_file);

		# Grab the configured status of the corresponding entry.
		my $status = $ignored{$id}[2];

		# Switch the status.
		if ($status eq "disabled") {
			$status = "enabled";
		} else {
			$status = "disabled";
		}

		# Modify the status of the existing entry.
		$ignored{$id} = ["$ignored{$id}[0]", "$ignored{$id}[1]", "$status"];

		# Write the changed ignored hash to the ignored file.
		&General::writehasharray($IDS::ignored_file, \%ignored);

		# Regenerate the ignore file.
		&IDS::generate_ignore_file();

		# Check if the IDS is running.
		if(&IDS::ids_is_running()) {
			# Call suricatactrl to perform a reload.
			&IDS::call_suricatactrl("reload");
		}
	}

## Remove entry from ignore list.
#
} elsif ($cgiparams{'WHITELIST'} eq _('Remove')) {
	my %ignored = ();

	# Read-in ignoredfile.
	&General::readhasharray($IDS::ignored_file, \%ignored) if (-e $IDS::ignored_file);

	# Drop entry from the hash.
	delete($ignored{$cgiparams{'ID'}});

	# Undef the given ID.
	undef($cgiparams{'ID'});

	# Write the changed ignored hash to the ignored file.
	&General::writehasharray($IDS::ignored_file, \%ignored);

	# Regenerate the ignore file.
	&IDS::generate_ignore_file();

	# Check if the IDS is running.
	if(&IDS::ids_is_running()) {
		# Call suricatactrl to perform a reload.
		&IDS::call_suricatactrl("reload");
	}
}

# Check if the page is locked, in this case, the ids_page_lock_file exists.
if (-e $IDS::ids_page_lock_file) {
	# Lock the webpage and print notice about autoupgrade of the ruleset
	# is in progess.
	&working_notice(_('Ruleset update in progress. Please wait until all operations have completed successfully...'));

	# Loop and check if the file still exists.
	while(-e $IDS::ids_page_lock_file) {
		# Sleep for a second and re-check.
		sleep 1;
	}

	# Page has been unlocked, perform a reload.
	&reload();
}

# Gather the details of the ruleset.
#
# Only the list of the rules files is read for the page that customizes the
# ruleset. The rules themselves are parsed when the rules of a file are shown or
# when the changes are applied (only for the files that have been shown).
my @rulefiles = ();
my %enabled_rulefiles = ();

if ($cgiparams{'RULESET'} || ($cgiparams{'RULESET_FILE'} ne '')) {
	# Get the rules files of the enabled providers.
	@rulefiles = &IDS::get_ruleset_files();

	# Get the rules files that are in use.
	foreach my $provider (&IDS::get_enabled_providers()) {
		foreach my $rulefile (&IDS::get_provider_used_rulesfiles($provider)) {
			$enabled_rulefiles{$rulefile} = 1;
		}
	}

	# Find the files whose rules we need. Only names of existing files are accepted.
	my @load = ();

	if ($cgiparams{'RULESET_FILE'} ne '') {
		@load = ($cgiparams{'RULESET_FILE'});
	} elsif ($cgiparams{'RULESET'} eq _('Apply')) {
		@load = split(/\|/, $cgiparams{'RULES_LOADED'});
	}

	foreach my $rulefile (@rulefiles) {
		&readrulesfile($rulefile) if (grep { $_ eq $rulefile } @load);
	}
}

# Show the rules of a file (requested by the page that customizes the ruleset).
if ($cgiparams{'RULESET_FILE'} ne '') {
	&show_ruleset_file($cgiparams{'RULESET_FILE'});

	exit(0);
}

# Check if any error has been stored.
if (-e $IDS::storederrorfile) {
        # Open file to read in the stored error message.
        open(FILE, "<$IDS::storederrorfile") or die "Could not open $IDS::storederrorfile. $!\n";

        # Read the stored error message.
        $errormessage = &Header::escape(scalar <FILE>);

        # Close file.
        close (FILE);

        # Delete the file, which is now not longer required.
        unlink($IDS::storederrorfile);
}

# Only accept known ruleset providers, the handle is used in file names.
if (($cgiparams{'PROVIDERS'} eq _('Add')) || ($cgiparams{'PROVIDERS'} eq _('Update')) ||
    ($cgiparams{'PROVIDERS'} eq _('Reset Provider')) || ($cgiparams{'PROVIDERS'} eq _('Force Ruleset Update'))) {
	unless (exists($IDS::Ruleset::Providers{$cgiparams{'PROVIDER'}})) {
		$errormessage = _('Invalid Input');

		# Don't perform any action.
		undef($cgiparams{'PROVIDERS'});
	}
}

# Save ruleset.
if ($cgiparams{'RULESET'} eq _('Apply')) {
	# Get enabled providers.
	my @enabled_providers = &IDS::get_enabled_providers();

	# Loop through the array of enabled providers.
	foreach my $provider (@enabled_providers) {
		# Hash to store the used-enabled and disabled sids.
		my %enabled_disabled_sids;

		# Hash to store the enabled rulefiles for the current processed provider.
		my %used_rulefiles;

		# Get name of the file which holds the ruleset modification of the provider.
		my $modifications_file = &IDS::get_provider_ruleset_modifications_file($provider);

		# Get the name of the file which contains the used rulefiles for this provider.
		my $used_rulefiles_file = &IDS::get_provider_used_rulesfiles_file($provider);

		# Read-in modifications file, if exists.
		&General::readhash("$modifications_file", \%enabled_disabled_sids) if (-f "$modifications_file");

		# Loop through the rules files.
		foreach my $rulefile (@rulefiles) {
			# Split the rulefile to get the vendor.
			my @filename_parts = split(/-/, $rulefile);

			# Assign rulefile vendor.
			my $rulefile_vendor = @filename_parts[0];

			# Skip the rulefile if the vendor is not our current processed provider.
			next unless ($rulefile_vendor eq $provider);

			# Check if the rulefile is enabled.
			if ($cgiparams{$rulefile} eq "on") {
				# Add the rulefile to the hash of enabled rulefiles of this provider.
				# The name is stored without the extension (and anything after a dot),
				# which is how it is read again and what can be written to the file.
				my ($name) = split(/\./, $rulefile);

				$used_rulefiles{$name} = "enabled";

				# Drop item from cgiparams hash.
				delete $cgiparams{$rulefile};
			}

			# The rules have only been submitted for the files that have been
			# shown. The state of the rules of all other files stays unchanged.
			next unless ($idsrules{$rulefile});

			# Loop through the single rules of the rulefile.
			foreach my $sid (keys %{$idsrules{$rulefile}}) {
				# Skip the current sid if it is not numeric.
				next unless ($sid =~ /\d+/ );

				# Check if there exists a key in the cgiparams hash for this sid.
				if (exists($cgiparams{$sid})) {
					# Look if the rule is disabled.
					if ($idsrules{$rulefile}{$sid}{'State'} eq "off") {
						# Check if the state has been set to 'on'.
						if ($cgiparams{$sid} eq "on") {
							# Add/Modify the sid to/in the enabled_disabled_sids hash.
							$enabled_disabled_sids{$sid} = "enabled";

							# Drop item from cgiparams hash.
							delete $cgiparams{$rulefile}{$sid};
						}
					}
				} else {
					# Look if the rule is enabled.
					if ($idsrules{$rulefile}{$sid}{'State'} eq "on") {
						# Check if the state is 'on' and should be disabled.
						# In this case there is no entry
						# for the sid in the cgiparams hash.
						# Add/Modify it to/in the enabled_disabled_sids hash.
						$enabled_disabled_sids{$sid} = "disabled";

						# Drop item from cgiparams hash.
						delete $cgiparams{$rulefile}{$sid};
					}
				}
			}
		}

		# Check if the hash for enabled/disabled sids contains any entries.
		if (%enabled_disabled_sids) {
			# Write the modifications file.
			&General::writehash("$modifications_file", \%enabled_disabled_sids);
		}

		# Write the used rulefiles file.
		&General::writehash("$used_rulefiles_file", \%used_rulefiles);
	}

	# Call function to generate and write the used rulefiles file.
	&IDS::write_used_rulefiles_file(@enabled_providers);

	# Lock the webpage and print message.
	&oinkmaster_web();

	# Check if the IDS is running.
	if(&IDS::ids_is_running()) {
		# Call suricatactrl to perform a reload.
		&IDS::call_suricatactrl("reload");
	}

	# Reload page.
	&reload();

# Download new ruleset.
} elsif ($cgiparams{'PROVIDERS'} eq _('Force Ruleset Update')) {
	# Assign given provider handle.
	my $provider = $cgiparams{'PROVIDER'};

	# Check if the red device is active.
	unless (-e "${General::swroot}/red/active") {
		$errormessage = "@{[ _('Could not download latest updates.') ]} - @{[ _('The system is offline.') ]}";
	}

	# Check if enought free disk space is availabe.
	if(&IDS::checkdiskspace()) {
		$errormessage = _('Not enough disk space');
	}

	# Check if any errors happend.
	unless ($errormessage) {
		# Lock the webpage and print notice about downloading
		# a new ruleset.
		&_open_working_notice(_('Downloading and unpacking new ruleset. Please wait until all operations have completed successfully...'));

		# Call subfunction to download the ruleset.
		my $return = &IDS::downloadruleset($provider);

		# Check if the download function gives a return code.
		if ($return) {
			# Handle different return codes.
			if ($return eq "not modified") {
				$errormessage = "$provider - @{[ _('No update required - The ruleset is up to date.') ]}";
			} else {
				$errormessage = "$provider - @{[ _('Could not download latest updates.') ]}: $return";
			}

			# Call function to store the errormessage.
			&IDS::_store_error_message($errormessage);

			# Close the working notice.
			&_close_working_notice();

			# Preform a reload of the page.
			&reload();
		} else {
			# Call subfunction to launch oinkmaster.
			&oinkmaster_web("nolock");

			# Close the working notice.
			&_close_working_notice();

			# Check if the IDS is running.
			if(&IDS::ids_is_running()) {
				# Call suricatactrl to perform a reload.
				&IDS::call_suricatactrl("reload");
			}

			# Perform a reload of the page.
			&reload();
		}
	}

# Reset a provider to it's defaults.
} elsif ($cgiparams{'PROVIDERS'} eq _('Reset Provider')) {
	# Get enabled providers.
	my @enabled_providers = &IDS::get_enabled_providers();

	# Grab provider handle from cgihash.
	my $provider = $cgiparams{'PROVIDER'};

	# Lock the webpage and print message.
	&working_notice(_('The ruleset changes are being applied. Please wait until all operations have completed successfully...'));

	# Get the name of the file which contains the used rulefiles for this provider.
	my $used_rulefiles_file = &IDS::get_provider_used_rulesfiles_file($provider);

	# Remove the file if it exists.
	unlink("$used_rulefiles_file") if (-f "$used_rulefiles_file");

	# Call function to get the path and name for file which holds the ruleset modifications
	# for the given provider.
	my $modifications_file = &IDS::get_provider_ruleset_modifications_file($provider);

	# Check if the file exists.
	if (-f $modifications_file) {
		# Remove the file, as requested.
		unlink("$modifications_file");
	}

	# Write used rulesfiles file.
	&IDS::write_used_rulefiles_file(@enabled_providers);

	# Regenerate ruleset.
	&oinkmaster_web();

	# Check if the IDS is running.
	if(&IDS::ids_is_running()) {
		# Get amount of enabled providers.
		my $amount = @enabled_providers;

		# Check if at least one enabled provider remains.
		if ($amount >= 1) {
			# Call suricatactrl to perform a reload.
			&IDS::call_suricatactrl("reload");

		# Stop suricata if no enabled provider remains.
		} else {
			# Call suricatactrel to perform the stop.
			&IDS::call_suricatactrl("stop");
		}
	}

	# Undefine providers flag.
	undef($cgiparams{'PROVIDERS'});

	# Reload page.
	&reload();

# Save IDS settings.
} elsif ($cgiparams{'IDS'} eq _('Save')) {
	my %oldidssettings;
	my $reload_page;
	my $monitored_zones = 0;

	# Read-in current (old) IDS settings.
	&General::readhash("$IDS::ids_settings_file", \%oldidssettings);

	# Get enabled providers.
	my @enabled_providers = &IDS::get_enabled_providers();

	# Prevent form name from been stored in conf file.
	delete $cgiparams{'IDS'};

	# Check if the IDS should be enabled.
	if ($cgiparams{'ENABLE_IDS'} eq "on") {
		# Check if at least one provider is enabled. Otherwise abort and display an error.
		unless(@enabled_providers) {
			$errormessage = _('No enabled ruleset is available. Please activate or add one first.');
			&UI::Validate::mark("ENABLE_IDS");
		}

		# Loop through the array of available interfaces.
		foreach my $zone (@network_zones) {
			# Convert interface name into upper case.
			my $zone_upper = uc($zone);

			# Check if the IDS is enabled for these interfaces.
			if ($cgiparams{"ENABLE_IDS_$zone_upper"}) {
				# Increase count.
				$monitored_zones++;
			}
		}

		# Check if at least one zone should be monitored, or show an error.
		unless ($monitored_zones >= 1) {
			$errormessage = _('Please select at least one network zone to be monitored');
			&UI::Validate::mark(map { "ENABLE_IDS_" . uc($_) } @network_zones);
		}
	}

	# Check if the e-mail feature should be used.
	if (($cgiparams{'ENABLE_EMAIL'} eq "on") || ($cgiparams{'ENABLE_REPORT_DAILY'} eq "on") ||
	    ($cgiparams{'ENABLE_REPORT_WEEKLY'} eq "on") || ($cgiparams{'ENABLE_REPORT_MONTHLY'} eq "on")) {
		# Check if a sender mail address has been provided.
		unless($cgiparams{'EMAIL_SENDER'}) {
			$errormessage = _('No Sender Email Address Specified');
			&UI::Validate::mark("EMAIL_SENDER");
		}

		# Check if at least one mail recipient has been given.
		unless($cgiparams{'EMAIL_RECIPIENTS'}) {
			$errormessage = _('No Email Recipients Given');
			&UI::Validate::mark("EMAIL_RECIPIENTS");
		}
	}

	# The addresses end up in the configuration, so they must be valid even if the
	# e-mail feature is not used right now
	# Check if the given sender mail address is valid.
	if (&_validate_mail_address($cgiparams{'EMAIL_SENDER'})) {
		$errormessage = "@{[ &Header::escape($cgiparams{'EMAIL_SENDER'}) ]} - @{[ _('Is or contains an invalid mail address.') ]}";
		&UI::Validate::mark("EMAIL_SENDER");
	}

	# Check if the given recipient mail address or addresses are valid.
	if (&_validate_mail_address($cgiparams{'EMAIL_RECIPIENTS'})) {
		$errormessage = "@{[ &Header::escape($cgiparams{'EMAIL_RECIPIENTS'}) ]} - @{[ _('Is or contains an invalid mail address.') ]}";
		&UI::Validate::mark("EMAIL_RECIPIENTS");
	}

	if (&_validate_mail_address($cgiparams{'EMAIL_RECIPIENTS_REPORT_DAILY'})) {
		$errormessage = "@{[ _('Is or contains an invalid mail address.') ]}: @{[ &Header::escape($cgiparams{'EMAIL_RECIPIENTS_REPORT_DAILY'}) ]}";
		&UI::Validate::mark("EMAIL_RECIPIENTS_REPORT_DAILY");
	}

	if (&_validate_mail_address($cgiparams{'EMAIL_RECIPIENTS_REPORT_WEEKLY'})) {
		$errormessage = "@{[ _('Is or contains an invalid mail address.') ]}: @{[ &Header::escape($cgiparams{'EMAIL_RECIPIENTS_REPORT_WEEKLY'}) ]}";
		&UI::Validate::mark("EMAIL_RECIPIENTS_REPORT_WEEKLY");
	}

	if (&_validate_mail_address($cgiparams{'EMAIL_RECIPIENTS_REPORT_MONTHLY'})) {
		$errormessage = "@{[ _('Is or contains an invalid mail address.') ]}: @{[ &Header::escape($cgiparams{'EMAIL_RECIPIENTS_REPORT_MONTHLY'}) ]}";
		&UI::Validate::mark("EMAIL_RECIPIENTS_REPORT_MONTHLY");
	}

	# Check all checkboxes and the alert severity.
	my @rules = (
		(map { $_ => { type => "one_of", choices => [ "on", "off" ], message => _('Invalid Input') } }
			grep { m/^ENABLE_/ } sort keys %cgiparams),
		"EMAIL_ALERT_SEVERITY" => { type => "one_of", choices => [ 1 .. 4 ], message => _('Invalid Input') },
	);

	if (my ($error) = &UI::Validate::check(\%cgiparams, \@rules)) {
		$errormessage = $error;
	}

	# Go on if there are no error messages.
	if (!$errormessage) {
		# Store settings into settings file.
		&General::writehash("$IDS::ids_settings_file", \%cgiparams);
	}

	# Generate file to store the home net.
	&IDS::generate_home_net_file();

	# Generate file to the store the DNS servers.
	&IDS::generate_dns_servers_file();

	# Generate file to store the HTTP ports.
	&IDS::generate_http_ports_file();

	# Generate report generator config file.
	&IDS::generate_report_generator_config();

	# Check if the IDS currently is running.
	if(&IDS::ids_is_running()) {
		# Check if ENABLE_IDS is set to on.
		if($cgiparams{'ENABLE_IDS'} eq "on") {
			# Call suricatactrl to perform a reload of suricata.
			&IDS::call_suricatactrl("reload");
		} else {
			# Call suricatactrl to stop suricata.
			&IDS::call_suricatactrl("stop");
		}
	} else {
		# Call suricatactrl to start suricata.
		&IDS::call_suricatactrl("start");
	}

	# Check if the page should be reloaded.
	if ($reload_page) {
		# Perform a reload of the page.
		&reload();
	}

# Toggle Enable/Disable autoupdate for a provider
} elsif ($cgiparams{'AUTOUPDATE'} eq _('Enable or Disable')) {
	my %used_providers = ();

	# Only go further, if an ID has been passed.
	if ($cgiparams{'ID'}) {
		# Assign the given ID.
		my $id = $cgiparams{'ID'};

		# Undef the given ID.
		undef($cgiparams{'ID'});

		# Read-in providers settings file.
		&General::readhasharray($IDS::providers_settings_file, \%used_providers);

		# Grab the configured status of the corresponding entry.
		my $status_autoupdate = $used_providers{$id}[2];

		# Switch the status.
		if ($status_autoupdate eq "disabled") {
			$status_autoupdate = "enabled";
		} else {
			$status_autoupdate = "disabled";
		}

		# Modify the status of the existing entry.
		$used_providers{$id} = ["$used_providers{$id}[0]", "$used_providers{$id}[1]", "$status_autoupdate", "$used_providers{$id}[3]", "$used_providers{$id}[4]"];

		# Write the changed hash to the providers settings file.
		&General::writehasharray($IDS::providers_settings_file, \%used_providers);
	}

# Add/Edit a provider to the list of used providers.
#
} elsif (($cgiparams{'PROVIDERS'} eq _('Add')) || ($cgiparams{'PROVIDERS'} eq _('Update'))) {
	my %used_providers = ();

	# Read-in providers settings file.
	&General::readhasharray("$IDS::providers_settings_file", \%used_providers);

	# Assign some nice human-readable values.
	my $provider = $cgiparams{'PROVIDER'};
	my $subscription_code = $cgiparams{'SUBSCRIPTION_CODE'};
	my $status_autoupdate;
	my $mode;
	my $regenerate_ruleset_required;

	# Handle autoupdate checkbox.
	if ($cgiparams{'ENABLE_AUTOUPDATE'} eq "on") {
		$status_autoupdate = "enabled";
	} else {
		$status_autoupdate = "disabled";
	}

	# Handle monitor traffic only checkbox.
	if ($cgiparams{'MONITOR_TRAFFIC_ONLY'} eq "on") {
		$mode = "IDS";
	} else {
		$mode = "IPS";
	}

	# Check if we are going to add a new provider.
	if ($cgiparams{'PROVIDERS'} eq _('Add')) {
		# Loop through the hash of used providers.
		foreach my $id ( keys %used_providers) {
			# Check if the choosen provider is already in use.
			if ($used_providers{$id}[0] eq "$provider") {
				# Assign error message.
				$errormessage = _('The chosen provider is already in use.');
				&UI::Validate::mark("PROVIDER");
			}
		}
	}

	# Check if the provider requires a subscription code.
	if ($IDS::Ruleset::Providers{$provider}{'requires_subscription'} eq "True") {
		# Check if an subscription code has been provided.
		if ($subscription_code) {
			# Check if the code contains unallowed chars.
			unless ($subscription_code =~ /^[a-z0-9]+$/) {
				$errormessage = _('Invalid Input for Subscription Code');
				&UI::Validate::mark("SUBSCRIPTION_CODE");
			}
		} else {
			# Print an error message, that an subsription code is required for this
			# provider.
			$errormessage = _('The selected ruleset requires a subscription code');
			&UI::Validate::mark("SUBSCRIPTION_CODE");
		}
	}

	# Go further if there was no error.
	if ($errormessage eq '') {
		my $id;
		my $status;

		# Check if we should edit an existing entry and got an ID.
		if (($cgiparams{'PROVIDERS'} eq _('Update')) && ($cgiparams{'ID'})) {
			# Assin the provided id.
			$id = $cgiparams{'ID'};

			# Undef the given ID.
			undef($cgiparams{'ID'});

			# Grab the configured mode.
			my $stored_mode = $used_providers{$id}[4];

			# Check if the ruleset action (mode) has been changed.
			if ($stored_mode ne $mode) {
				# It has been changed, so the ruleset needs to be regenerated.
				$regenerate_ruleset_required = "1";
			}

			# Grab the configured status of the corresponding entry.
			$status = $used_providers{$id}[3];
		} else {
			# Each newly added entry automatically should be enabled.
			$status = "enabled";

			# Generate the ID for the new entry.
			#
			# Sort the keys by their ID and store them in an array.
			my @keys = sort { $a <=> $b } keys %used_providers;

			# Reverse the key array.
			my @reversed = reverse(@keys);

			# Obtain the last used id.
			my $last_id = @reversed[0];

			# Increase the last id by one and use it as id for the new entry.
			$id = ++$last_id;
		}

		# Add/Modify the entry to/in the used providers hash..
		$used_providers{$id} = ["$provider", "$subscription_code", "$status_autoupdate", "$status", "$mode"];

		# Write the changed hash to the providers settings file.
		&General::writehasharray($IDS::providers_settings_file, \%used_providers);

		# Check if a new provider will be added.
		if ($cgiparams{'PROVIDERS'} eq _('Add')) {
			# Check if the red device is active.
			unless (-e "${General::swroot}/red/active") {
				$errormessage = "@{[ _('Could not add provider') ]} - @{[ _('The system is offline.') ]}";
			}

			# Check if enough free disk space is availabe.
			if(&IDS::checkdiskspace()) {
				$errormessage = "@{[ _('Could not add provider') ]} - @{[ _('Not enough disk space') ]}";
			}

			# Check if any errors happend.
			unless ($errormessage) {
				# Lock the webpage and print notice about downloading
				# a new ruleset.
				&working_notice(_('Changes are being applied. Please wait until all operations have completed successfully...'));

				# Download the ruleset.
				my $return = &IDS::downloadruleset($provider);

				# Check if the downloader returned a code.
				if ($return) {
					$errormessage = "@{[ _('Could not add provider') ]} - @{[ _('Unable to Download the Ruleset:') ]} $return";

					# Call function to store the errormessage.
					&IDS::_store_error_message($errormessage);

					# Remove the configured provider again.
					&remove_provider($id);
				} else {
					# Extract the ruleset
					&IDS::extractruleset($provider);

					# Move the ruleset.
					&IDS::move_tmp_ruleset();

					# Cleanup temporary directory.
					&IDS::cleanup_tmp_directory();
				}

				# Perform a reload of the page.
				&reload();
			} else {
				# Remove the configured provider again.
				&remove_provider($id);
			}
		}

		# Check if the ruleset has to be regenerated.
		if ($regenerate_ruleset_required) {
			# Call oinkmaster web function.
			&oinkmaster_web();

			# Perform a reload of the page.
			&reload();
		}

		# Undefine providers flag (the form is shown again after an error in the input).
		undef($cgiparams{'PROVIDERS'});
	}

## Toggle Enabled/Disabled for an existing provider.
#
} elsif ($cgiparams{'PROVIDERS'} eq _('Enable or Disable')) {
	my %used_providers = ();
	my $provider_includes_action;

	# Value if oinkmaster has to be executed.
	my $oinkmaster = "False";

	# Only go further, if an ID has been passed.
	if ($cgiparams{'ID'}) {
		# Assign the given ID.
		my $id = $cgiparams{'ID'};

		# Undef the given ID.
		undef($cgiparams{'ID'});

		# Read-in file which contains the provider settings.
		&General::readhasharray($IDS::providers_settings_file, \%used_providers);

		# Grab the configured status of the corresponding entry.
		my $status = $used_providers{$id}[3];

		# Grab the provider handle.
		my $provider_handle = $used_providers{$id}[0];

		# Switch the status.
		if ($status eq "enabled") {
			$status = "disabled";

			# Set the provider includes action to "remove" for removing the entry.
			$provider_includes_action = "remove";
		} else {
			$status = "enabled";

			# Set the provider includes action to "add".
			$provider_includes_action = "add";

			# This operation requires to launch oinkmaster.
			$oinkmaster = "True";
		}

		# Modify the status of the existing entry.
		$used_providers{$id} = ["$used_providers{$id}[0]", "$used_providers{$id}[1]", "$used_providers{$id}[2]", "$status", "$used_providers{$id}[4]"];

		# Write the changed hash to the providers settings file.
		&General::writehasharray($IDS::providers_settings_file, \%used_providers);

		# Get all enabled providers.
		my @enabled_providers = &IDS::get_enabled_providers();

		# Write the main providers include file.
		&IDS::write_used_rulefiles_file(@enabled_providers);

		# Check if oinkmaster has to be executed.
		if ($oinkmaster eq "True") {
			# Launch oinkmaster.
			&oinkmaster_web();
		}

		# Check if the IDS is running.
		if(&IDS::ids_is_running()) {
			# Gather the amount of enabled providers (elements in the array).
			my $amount = @enabled_providers;

			# Check if there are still enabled ruleset providers.
			if ($amount >= 1) {
				# Call suricatactrl to perform a restart.
				&IDS::call_suricatactrl("restart");

			# No active ruleset provider, suricata has to be stopped.
			} else {
				# Stop suricata.
				&IDS::call_suricatactrl("stop");
			}
		}

		# Undefine providers flag.
		undef($cgiparams{'PROVIDERS'});

		# Reload page.
		&reload();
	}

## Remove provider from the list of used providers.
#
} elsif ($cgiparams{'PROVIDERS'} eq _('Remove')) {
	# Assign a nice human-readable variable.
	my $id = $cgiparams{'ID'};

	# Grab the provider name bevore deleting.
	my $provider = &get_provider_handle($id);

	# Remove the provider.
	&remove_provider($id);

	# Undef the given ID.
	undef($cgiparams{'ID'});

	# Drop the stored ruleset file.
	&IDS::drop_dl_rulesfile($provider);

	# Remove may stored etag data.
	&IDS::remove_from_etags($provider);

	# Get the name of the provider rulessets include file.
	my $provider_used_rulefile = &IDS::get_provider_used_rulesfiles_file($provider);

	# Drop the file, it is not longer needed.
	unlink("$provider_used_rulefile");

	# Call function to get the path and name for the given providers
	# ruleset modifications file..
	my $modifications_file = &IDS::get_provider_ruleset_modifications_file($provider);

	# Check if the file exists.
	if (-f $modifications_file) {
		# Remove the file, which is not longer needed.
		unlink("$modifications_file");
	}

	# Regenerate ruleset.
	&oinkmaster_web();

	# Gather all enabled providers.
	my @enabled_providers = &IDS::get_enabled_providers();

	# Regenerate main providers include file.
	&IDS::write_used_rulefiles_file(@enabled_providers);

	# Check if the IDS is running.
	if(&IDS::ids_is_running()) {
		# Get amount of enabled providers.
		my $amount = @enabled_providers;

		# Check if at least one enabled provider remains.
		if ($amount >= 1) {
			# Call suricatactrl to perform a reload.
			&IDS::call_suricatactrl("restart");

		# Stop suricata if no enabled provider remains.
		} else {
			# Call suricatactrel to perform the stop.
			&IDS::call_suricatactrl("stop");
		}
	}

	# Undefine providers flag.
	undef($cgiparams{'PROVIDERS'});

	# Reload page.
	&reload();
}

&Header::openpage(_('Intrusion Prevention System'), 1, '');


&show_display_error_message();

if ($cgiparams{'RULESET'} eq _('Customize Ruleset') ) {
	&show_customize_ruleset();
} elsif ($cgiparams{'PROVIDERS'} ne "") {
	&show_add_provider();
} else {
	&show_mainpage();
}

&Header::closepage();

#
## Tiny function to show if a error message happened.
#
sub show_display_error_message() {
	&Header::errorbox($errormessage);
}

#
## Function to display the main IDS page.
#
sub show_mainpage() {
	# Read-in idssettings and provider settings.
	&General::readhash("$IDS::ids_settings_file", \%idssettings);
	&General::readhasharray("$IDS::providers_settings_file", \%used_providers);

	# Read-in ignored hosts.
	&General::readhasharray("$IDS::ignored_file", \%ignored) if (-e $IDS::ignored_file);

	# After an error in the settings the submitted values are shown
	my $rejected = ($settings_submitted && $errormessage);

	# Checkboxes are checked if they are enabled in the settings (or in the
	# submitted form in case of an error)
	my %enabled = map {
		$_ => ($rejected ? $cgiparams{$_} eq 'on' : $idssettings{$_} eq 'on')
	} ("ENABLE_IDS", "ENABLE_EMAIL", "ENABLE_REPORT_DAILY", "ENABLE_REPORT_WEEKLY", "ENABLE_REPORT_MONTHLY");

	# Set E-Mail settings from settings hash.
	my $email_sender = $idssettings{'EMAIL_SENDER'};
	my $email_recipients = $idssettings{'EMAIL_RECIPIENTS'};

	my %email_recipients_reports = (
		"DAILY" => $idssettings{'EMAIL_RECIPIENTS_REPORT_DAILY'},
		"WEEKLY" => $idssettings{'EMAIL_RECIPIENTS_REPORT_WEEKLY'},
		"MONTHLY" => $idssettings{'EMAIL_RECIPIENTS_REPORT_MONTHLY'},
	);

	# Set form values to cgiparams state in error case.
	if ($rejected) {
		$email_sender = $cgiparams{'EMAIL_SENDER'};
		$email_recipients = $cgiparams{'EMAIL_RECIPIENTS'};

		%email_recipients_reports = (
			"DAILY" => $cgiparams{'EMAIL_RECIPIENTS_REPORT_DAILY'},
			"WEEKLY" => $cgiparams{'EMAIL_RECIPIENTS_REPORT_WEEKLY'},
			"MONTHLY" => $cgiparams{'EMAIL_RECIPIENTS_REPORT_MONTHLY'},
		);
	}

	# Draw current state of the IDS
	&Header::opensection();

	&Header::ServiceStatus({
		_('Intrusion Prevention System') => {
			"pidfile" => "/var/run/suricata.pid",
		},
	});

	# Only show this area, if at least one ruleset provider is configured.
	if (%used_providers) {
		my $form = UI::Form->new(values => $rejected ? \%cgiparams : \%idssettings);

		$form->checkbox("ENABLE_IDS", _('Enable Intrusion Prevention System'), checked => $enabled{'ENABLE_IDS'});

		$form->section(_('Monitored Interfaces'));

		# The translated names and the CSS classes of the network zones
		my %zone_names = (
			'green'  => [ _('GREEN'),     "green" ],
			'blue'   => [ _('BLUE'),      "blue" ],
			'orange' => [ _('ORANGE'),    "orange" ],
			'red'    => [ _('RED'),       "red" ],
			'ipsec'  => [ _('IPsec'),     "ipsec" ],
			'wg'     => [ _('WireGuard'), "wireguard" ],
			'ovpn'   => [ _('OpenVPN'),   "openvpn" ],
		);

		# Loop through the array of available networks and print config options.
		foreach my $zone (@network_zones) {
			# Convert current zone name to upper case.
			my $zone_upper = uc($zone);

			my ($zone_name, $zone_class) = @{ $zone_names{$zone} || [ $zone, "" ] };

			# Grab checkbox status from settings hash (or the cgiparams state in error case).
			$form->checkbox("ENABLE_IDS_$zone_upper", undef,
				label_html => "<span class='has-text-zone " . &Header::escape($zone_class) . "'>" . &Header::escape($zone_name) . "</span>",
				checked => ($rejected ? $cgiparams{"ENABLE_IDS_$zone_upper"} eq "on"
					: $idssettings{"ENABLE_IDS_$zone_upper"} eq "on"));
		}

		$form->section(_('Email Alerts'));

		$form->text("EMAIL_SENDER", _('Sender Address'), value => $email_sender);
		$form->text("EMAIL_RECIPIENTS", _('Recipients'), value => $email_recipients);
		$form->checkbox("ENABLE_EMAIL", _('Send Email on Alert'), id => "ENABLED_EMAIL", checked => $enabled{'ENABLE_EMAIL'});
		$form->select("EMAIL_ALERT_SEVERITY", _('Severity'), options => [
			[ "4", _('All, Including Informational Alerts') ],
			[ "3", _('High, Medium, and Low Severity') ],
			[ "2", _('High and Medium Severity') ],
			[ "1", _('High Severity Only') ],
		]);

		# One row for each of the reports
		$form->section(_('Reports'));

		my %reports = (
			"DAILY"   => _('Daily Report'),
			"WEEKLY"  => _('Weekly Report'),
			"MONTHLY" => _('Monthly Report'),
		);

		foreach my $report ("DAILY", "WEEKLY", "MONTHLY") {
			$form->group($reports{$report}, [
				{ type => "checkbox", name => "ENABLE_REPORT_$report", id => "ENABLE_REPORT_$report",
					label_after => _('Enable'), checked => $enabled{"ENABLE_REPORT_$report"} },
				{ type => "text", name => "EMAIL_RECIPIENTS_REPORT_$report", value => $email_recipients_reports{$report},
					placeholder => _('Recipients'), size => 40 },
			]);
		}

		$form->submit(_('Save'), name => "IDS");

		print $form->render();
	}

	&Header::closesection();

	#
	# Used Ruleset Providers section.
	#
	&Header::openbox('100%', 'center', _('Rulesets'));

	my $table = UI::Table->new(
		columns => [
			{ title => _('Ruleset Provider'), row_header => 1 },
			{ title => _('Last Updated'), align => "center" },
			{ title => _('Automatic Updates'), align => "center", html => 1 },
		],
		empty => _('No entries at the moment.'),
	);

	# Loop through all entries of the hash.
	foreach my $id (sort keys(%used_providers)) {
		# Assign data array positions to some nice variable names.
		my $provider = $used_providers{$id}[0];
		my $provider_name = &get_provider_name($provider);
		my $rulesetdate = &IDS::get_ruleset_date($provider);

		my $autoupdate_status = $used_providers{$id}[2];
		my $status  = $used_providers{$id}[3];

		# Handle providers which are not longer supported.
		my $unsupported = !$IDS::Ruleset::Providers{$provider}{'dl_url'};

		$table->add_row([
			$unsupported ? "$provider_name " . _('(EOL)') : $provider_name,
			$rulesetdate,
			&Header::action_button(field => "AUTOUPDATE", action => _('Enable or Disable'), image => ($autoupdate_status eq 'enabled' ? "on" : "off"), hidden => { ID => $id }),
		], actions => [
			{ field => "PROVIDERS", action => _('Enable or Disable'), image => ($status eq 'enabled' ? "on" : "off"), hidden => { ID => $id } },
			{ field => "PROVIDERS", action => _('Edit'), image => "edit", hidden => { ID => $id } },
			{ field => "PROVIDERS", action => _('Remove'), image => "remove", hidden => { ID => $id } },
		], highlight => $unsupported);
	}

	print $table->render();

	my @buttons = ();

	# Only show this button if a ruleset provider is configured.
	if (%used_providers) {
		push(@buttons, { label => _('Customize Ruleset'), name => "RULESET" });
	}

	push(@buttons, { label => _('Add Provider'), name => "PROVIDERS" });

	print UI::Form::button_bar(@buttons);

	&Header::closebox();

	#
	# Whitelist / Ignorelist
	#
	&Header::openbox('100%', 'center', _('Whitelisted Hosts'));

	$table = UI::Table->new(
		columns => [
			{ title => _('IP Address') },
			{ title => _('Remark') },
		],
		empty => _('No entries at the moment.'),
	);

	# Loop through all entries of the hash.
	foreach my $key (sort { $a <=> $b } keys %ignored)  {
		# Assign data array positions to some nice variable names.
		my $address = $ignored{$key}[0];
		my $remark = $ignored{$key}[1];
		my $status  = $ignored{$key}[2];

		$table->add_row([ $address, $remark ], actions => [
			{ field => "WHITELIST", action => _('Enable or Disable'), image => ($status eq 'enabled' ? "on" : "off"), hidden => { ID => $key } },
			{ field => "WHITELIST", action => _('Edit'), image => "edit", hidden => { ID => $key } },
			{ field => "WHITELIST", action => _('Remove'), image => "remove", hidden => { ID => $key } },
		], highlight => ($cgiparams{'ID'} eq $key));
	}

	print $table->render();

	# Section to add new elements or edit existing ones.
	my $buttontext;
	my $title;
	my $entry_address;
	my $entry_remark;

	# Check if an ID (key) has been given, in this case an existing entry should be edited.
	if ($cgiparams{'ID'} ne '') {
		$buttontext = _('Update');
		$title = _('Update');

		# Grab address and remark for the given key.
		$entry_address = $ignored{$cgiparams{'ID'}}[0];
		$entry_remark = $ignored{$cgiparams{'ID'}}[1];
	} else {
		$buttontext = _('Add');
		$title = _('Add a New Entry');
	}

	# After an error show what has been submitted
	if ($errormessage && (($cgiparams{'WHITELIST'} eq _('Add')) || ($cgiparams{'WHITELIST'} eq _('Update')))) {
		$entry_address = $cgiparams{'IGNORE_ENTRY_ADDRESS'};
		$entry_remark = $cgiparams{'IGNORE_ENTRY_REMARK'};
	}

	my $form = UI::Form->new(hidden => { ID => $cgiparams{'ID'} // "" }, title => $title, rules => \@whitelist_rules);

	$form->text("IGNORE_ENTRY_ADDRESS", _('IP Address'), value => $entry_address, size => 24);
	$form->text("IGNORE_ENTRY_REMARK", _('Remark'), value => $entry_remark, size => 24);

	$form->submit($buttontext, name => "WHITELIST");

	# Leave the editor without saving
	$form->submit(_('Back'), name => "WHITELIST", formnovalidate => 1) if ($cgiparams{'ID'} ne '');

	print $form->render();

	&Header::closebox();
}

#
## Function to show the customize ruleset section.
#
sub show_customize_ruleset() {
	&Header::openbox('100%', 'LEFT', _('Ruleset') );

	my $form = UI::Form->new();

	print $form->start();

	# Output display table for rule files
	my $table = UI::Table->new(
		columns => [
			{ html => 1 },
			{ html => 1 },
			{ align => "right", html => 1 },
		],
		header => 0,
	);

	# Loop over each rule file
	foreach my $rulefile (@rulefiles) {
		# HTML-escaped copy for output.
		my $rulefile_html = &Header::escape($rulefile);

		# The rules are loaded into the hidden row when the link is clicked.
		$table->add_row([
			"<input type='checkbox' name='$rulefile_html' @{[ &Header::checked($enabled_rulefiles{$rulefile}) ]}>",
			"<strong>$rulefile_html</strong>",
			"<a href='#' data-rules='$rulefile_html' data-show='@{[ &Header::escape(_('Show')) ]}' data-hide='@{[ &Header::escape(_('Hide')) ]}' data-error='@{[ &Header::escape(_('The rules could not be loaded.')) ]}'>@{[ _('Show') ]}</a>",
		], details => [ { html => "", class => "is-hidden" } ]);
	}

	print $table->render();

	$form->submit(_('Back'), name => undef);
	$form->submit(_('Apply'), name => "RULESET");

	print $form->fields() . $form->end();

	&Header::closebox();
}

#
## Function to show the rules of a rules file.
##
## Only this fragment (a table with a checkbox for each rule) is sent, when the
## rules of a file are requested by the page that customizes the ruleset.
#
sub show_ruleset_file($) {
	my $rulefile = shift;

	print "<div class='ids-rules'>\n";

	# Only files of the list can be shown.
	if ($idsrules{$rulefile}) {
		# Remember that the rules of this file have been submitted.
		print "<input type='hidden' name='RULES_LOADED' value='@{[ &Header::escape($rulefile) ]}'>\n";

		# Table for the single rules.
		my $rules = UI::Table->new(
			columns => [
				{ align => "right", html => 1 },
				{ class => "ids-rule" },
				{ align => "right", html => 1 },
				{ class => "ids-rule" },
			],
			header => 0,
		);

		my @cells = ();

		# Loop over rule file rules
		foreach my $sid (sort {$a <=> $b} keys(%{$idsrules{$rulefile}})) {
			# Create rule checkbox and display rule description
			push(@cells,
				"<input type='checkbox' name='@{[ &Header::escape($sid) ]}' @{[ &Header::checked($idsrules{$rulefile}{$sid}{'State'} eq 'on') ]}>",
				$idsrules{$rulefile}{$sid}{'Description'},
			);

			# If 2 rules have been collected, add a row
			if (@cells == 4) {
				$rules->add_row([ @cells ]);
				@cells = ();
			}
		}

		# Add the last rule (without a second one)
		$rules->add_row([ @cells ]) if (@cells);

		print $rules->render();
	} else {
		print "<p>@{[ _('Invalid Input') ]}</p>\n";
	}

	print "</div>\n";
}

#
## Function to show section for add/edit a provider.
#
sub show_add_provider() {
	my %used_providers = ();
	my @subscription_providers;

	# Read -in providers settings file.
	&General::readhasharray("$IDS::providers_settings_file", \%used_providers);

	# Get all supported ruleset providers.
	my @ruleset_providers = &IDS::get_ruleset_providers();

	my %urls = ();

	# Loop through the array of supported providers.
	foreach my $provider (@ruleset_providers) {
		# Check if the provider requires a subscription.
		if ($IDS::Ruleset::Providers{$provider}{'requires_subscription'} eq "True") {
			# Add the provider to the array of subscription_providers.
			push(@subscription_providers, $provider);
		}

		# Grab the URL for the provider.
		$urls{$provider} = $IDS::Ruleset::Providers{$provider}{'website'};
	}

	# Send the websites of the providers and which providers require a
	# subscription to ipfire.js
	my $providers = JSON::PP->new->canonical->encode({
		"urls"         => \%urls,
		"subscription" => \@subscription_providers,
	});

	# Don't let the data end the <script> element
	$providers =~ s/\//\\\//g;

	print "<script type=\"application/json\" id=\"ids-providers\">$providers</script>\n";

	my $enable_autoupdate = 0;
	my $monitor_traffic_only = 0;

	# The input has been rejected, so that the form is shown again
	my $rejected = (($cgiparams{'PROVIDERS'} eq _('Add')) || ($cgiparams{'PROVIDERS'} eq _('Update')));

	# Check if an existing provider is edited (or has been edited before an error).
	my $edit = (($cgiparams{'PROVIDERS'} eq _('Edit')) || ($cgiparams{'PROVIDERS'} eq _('Update')));

	# Check if an existing provider should be edited.
	if ($rejected) {
		$enable_autoupdate = ($cgiparams{'ENABLE_AUTOUPDATE'} eq "on");
		$monitor_traffic_only = ($cgiparams{'MONITOR_TRAFFIC_ONLY'} eq "on");

		# Display section to force an rules update and to reset the provider.
		&show_additional_provider_actions() if ($edit);

	} elsif ($cgiparams{'PROVIDERS'} eq _('Edit')) {
		# Check if autoupdate is enabled for this provider.
		$enable_autoupdate = ($used_providers{$cgiparams{'ID'}}[2] eq "enabled");

		# Check if the monitor traffic only mode is set for this provider.
		$monitor_traffic_only = ($used_providers{$cgiparams{'ID'}}[4] eq "IDS");

		# Display section to force an rules update and to reset the provider.
		&show_additional_provider_actions();

	} elsif ($cgiparams{'PROVIDERS'} eq _('Add Provider')) {
		# Set the autoupdate to true as default.
		$enable_autoupdate = 1;
	}

	&Header::openbox('100%', 'center', _('Provider Settings'));

	my $form = UI::Form->new(hidden => { ID => $cgiparams{'ID'} // "" });

	# Add hidden input with the provider because the disabled select does not
	# submit it.
	if ($edit) {
		$form->hidden("PROVIDER", $used_providers{$cgiparams{'ID'}}[0]);
	}

	# Temporary hash to store the provier names and their handles.
	my %tmphash = ();

	# Loop through the array of ruleset providers.
	foreach my $handle (@ruleset_providers) {
		# Get the provider name.
		my $name = &get_provider_name($handle);

		# Add the grabbed provider  name and handle to the
		# temporary hash.
		$tmphash{$name} = "$handle";
	}

	my @providers = ();

	# Sort and loop through the temporary hash.
	foreach my $provider_name ( sort keys %tmphash ) {
		# Grab the provider handle.
		my $provider = $tmphash{$provider_name};

		# Check if we are not in edit mode.
		unless ($edit) {
			# Skip unsupported ruleset provider.
			next unless(exists($IDS::Ruleset::Providers{$provider}{"dl_url"}));
		}

		push(@providers, [ $provider, $provider_name ]);
	}

	# Pre-select the provider if one is given.
	$form->select("PROVIDER", _('Ruleset Provider'), id => "PROVIDER", disabled => $edit, options => \@providers,
		selected => [ $used_providers{$cgiparams{'ID'}}[0], $cgiparams{'PROVIDER'} ],
		help_html => "<a id='website' target='_blank' href='#'>" . &Header::escape(_('Visit Provider Website')) . "</a>");

	# This field is only shown for providers that require a subscription
	$form->text("SUBSCRIPTION_CODE", _('Subscription Code'), size => 40,
		value => $rejected ? $cgiparams{'SUBSCRIPTION_CODE'} : $used_providers{$cgiparams{'ID'}}[1], row_class => "subscription_code is-hidden");

	$form->checkbox("ENABLE_AUTOUPDATE", _('Enable Automatic Updates'), checked => $enable_autoupdate);
	$form->checkbox("MONITOR_TRAFFIC_ONLY", _('Monitor Traffic Only'), checked => $monitor_traffic_only);

	$form->submit(_('Back'), name => undef);

	# Check if a provider should be added or edited.
	if ($edit) {
		# Display button for updating the existing provider.
		$form->submit(_('Update'), name => "PROVIDERS");
	} else {
		# Display button to add the new provider.
		$form->submit(_('Add'), name => "PROVIDERS");
	}

	print $form->render();

	&Header::closebox();
}

#
## Function to show the area where additional provider actions can be done.
#
sub show_additional_provider_actions() {
	my %used_providers = ();

	# Read-in providers settings file.
	&General::readhasharray("$IDS::providers_settings_file", \%used_providers);

	# Assign variable for provider handle.
	my $provider = "$used_providers{$cgiparams{'ID'}}[0]";

	# Call function to get the path and name for the given provider
	# ruleset modifications file.
	my $modifications_file = &IDS::get_provider_ruleset_modifications_file($provider);

	&Header::openbox('100%', 'center', "");

	print UI::Form::button_bar(
		# Disable the reset provider button if no provider modified sids file exists.
		{ label => _('Reset Provider'), name => "PROVIDERS", hidden => { PROVIDER => $provider },
			disabled => !(-f $modifications_file) },

		# Disable the manual update button if the provider is not longer supported.
		{ label => _('Force Ruleset Update'), name => "PROVIDERS", hidden => { PROVIDER => $provider },
			disabled => !$IDS::Ruleset::Providers{$provider}{"dl_url"} },
	);

	&Header::closebox();
}

#
## A function to display a notice, to lock the webpage and
## tell the user which action currently will be performed.
#
sub working_notice ($) {
	my ($message) = @_;

	&_open_working_notice ($message);
	&_close_working_notice();
}

#
## Private function to lock the page and tell the user what is going on.
#
sub _open_working_notice ($) {
	my ($message) = @_;

	&Header::openpage(_('Intrusion Prevention System'), 1, '');
	&Header::openbox( 'Waiting', 1,);
		print <<END;
			<p>@{[ &Header::icon("busy") ]} $message</p>

			<ul>
END
}

#
## Private function to close a working notice.
#
sub _close_working_notice () {
	print "</ul>\n";

	&Header::closebox();
	&Header::closepage();
}

#
## Function which locks the webpage and basically does the same as the
## oinkmaster function, but provides a lot of HTML formated status output.
#
sub oinkmaster_web () {
	my ($nolock) = @_;

	my @enabled_providers = &IDS::get_enabled_providers();

	# Lock the webpage and print message.
	unless ($nolock) {
		&_open_working_notice(_('The ruleset changes are being applied. Please wait until all operations have completed successfully...'));
	}

        # Check if the files in rulesdir have the correct permissions.
        &IDS::_check_rulesdir_permissions();

        # Cleanup the rules directory before filling it with the new rulests.
        &_add_to_notice(_('Remove Old Rule Structures...'));
        &IDS::_cleanup_rulesdir();

        # Loop through the array of enabled providers.
        foreach my $provider (@enabled_providers) {
                &_add_to_notice("@{[ _('Extracting Ruleset for Provider:') ]} @{[ &Header::escape($provider) ]}");
                # Call the extractruleset function.
                &IDS::extractruleset($provider);
        }

        # Call function to process the ruleset and do all modifications.
        &_add_to_notice(_('Adjust rules and add user defined customizations...'));
        &IDS::process_ruleset(@enabled_providers);

        # Call function to merge the classification files.
        &_add_to_notice(_('Merging Classifications...'));
        &IDS::merge_classifications(@enabled_providers);

        # Call function to merge the sid to message mapping files.
        &_add_to_notice(_('Merging Sid to Message Files...'));
        &IDS::merge_sid_msg(@enabled_providers);

        # Cleanup temporary directory.
        &_add_to_notice(_('Cleanup Temporary Directory...'));
        &IDS::cleanup_tmp_directory();

	# Finished - print a notice.
        &_add_to_notice(_('Finished...'));

	# Close the working notice.
	unless ($nolock) {
		&_close_working_notice();
	}
}

#
## Tiny private function to add a given message to a notice table.
#
sub _add_to_notice ($) {
	my ($message) = @_;

	print "<li><strong>$message</strong></li>\n";
}

#
## A tiny function to perform a reload of the webpage after one second.
#
sub reload () {
	print "<meta http-equiv='refresh' content='1'>\n";

	# Stop the script.
	exit;
}

#
## Private function to read-in and parse rules of a given rulefile.
#
## The given file will be read, parsed and all valid rules will be stored by ID,
## message/description and it's state in the idsrules hash.
#
sub readrulesfile ($) {
	my $rulefile = shift;

	# Open rule file and read in contents
	open(RULEFILE, "<", "$IDS::rulespath/$rulefile") or die "Unable to read $rulefile!";

	# Store file content in an array.
	my @lines = <RULEFILE>;

	# Close file.
	close(RULEFILE);

	# Loop over rule file contents
	foreach my $line (@lines) {
		# Remove whitespaces.
		chomp $line;

		# Skip blank  lines.
		next if ($line =~ /^\s*$/);

		# Local vars.
		my $sid;
		my $msg;

		# Gather rule sid and message from the ruleline.
		if ($line =~ m/.*msg:\s*\"(.*?)\"\;.*sid:\s*(.*?); /) {
			$msg = $1;
			$sid = $2;

			# Check if a rule has been found.
			if ($sid && $msg) {
				# Add rule to the idsrules hash.
				$idsrules{$rulefile}{$sid}{'Description'} = $msg;

				# Grab status of the rule. Check if ruleline starts with a "dash".
				if ($line =~ /^\#/) {
					# If yes, the rule is disabled.
					$idsrules{$rulefile}{$sid}{'State'} = "off";
				} else {
					# Otherwise the rule is enabled.
					$idsrules{$rulefile}{$sid}{'State'} = "on";
				}
			}
		}
	}
}

#
## Function to get the provider handle by a given ID.
#
sub get_provider_handle($) {
	my ($id) = @_;

	my %used_providers = ();

	# Read-in provider settings file.
	&General::readhasharray($IDS::providers_settings_file, \%used_providers);

	# Obtain the provider handle for the given ID.
	my $provider_handle = $used_providers{$cgiparams{'ID'}}[0];

	# Return the handle.
	return $provider_handle;
}

#
## Function to get the provider name from the language file or providers file for a given handle.
#
sub get_provider_name($) {
	my ($handle) = @_;
	my $provider_name;

	# Early exit if the given provider does not longer exist.
	return unless ($IDS::Ruleset::Providers{$handle});

	# Get the required translation string for the given provider handle.
	my $tr_string = $IDS::Ruleset::Providers{$handle}{'tr_string'};

	# The translated names of the known providers.
	my %provider_names = (
		'registered user rules' => _('Talos VRT Rules for Registered Users'),
		'subscripted user rules' => _('Talos VRT Rules With Subscription'),
		'community rules' => _('Snort/VRT GPLv2 Community Rules'),
		'emerging rules' => _('EmergingThreats.net Community Rules'),
		'emerging pro rules' => _('EmergingThreats.net Pro Rules'),
		'ipfire dbl' => _('IPFire DBL Domain Blocklists'),
	);

	# Check if a translation is available for the provider.
	if ($provider_names{$tr_string}) {
		# Use the translated string.
		$provider_name = $provider_names{$tr_string};
	} else {
		# Fallback and use the provider summary from the providers file.
		$provider_name = $IDS::Ruleset::Providers{$handle}{'summary'};
	}

	# Return the obtained provider name.
	return $provider_name;
}

#
## Function to remove a provider by a given ID.
#
sub remove_provider($) {
	my ($id) = @_;

	my %used_providers = ();

	# Read-in provider settings file.
	&General::readhasharray($IDS::providers_settings_file, \%used_providers);

	# Drop entry from the hash.
	delete($used_providers{$id});

	# Write the changed hash to the provider settings file.
	&General::writehasharray($IDS::providers_settings_file, \%used_providers);
}

#
## Private function to validate if a given string contains one or
## more valid mail addresses.
#
sub _validate_mail_address($) {
	my ($address) = @_;

	# Temporary array, which holds the single mail addresses.
	my @temp;

	# Split the string of mail addresses into single pieces and
	# store them into the temporary array.
	@temp = split(/[,;]/, $address);

	# Loop through the array of mail addresses.
	foreach my $addr (@temp) {
		# Ignore the whitespace around the addresses
		$addr =~ s/^\s+|\s+$//g;

		return 1 unless (&General::validemail($addr));
	}

	# Return nothing if the address is valid.
	return;
}
