#!/usr/bin/perl

###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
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
# Copyright (C) 2018 - 2020 The IPFire Team                                   #
#                                                                             #
###############################################################################

use strict;

# enable the following only for debugging purposes
#use warnings;
#use CGI::Carp 'fatalsToBrowser';

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";
require "${General::swroot}/ipblocklist-functions.pl";

use UI::Form;
use UI::Table;
use UI::Validate;

# Import blockist sources and settings file.
require "${General::swroot}/ipblocklist/sources";

###############################################################################
# Configuration variables
###############################################################################

my $settings      = "${General::swroot}/ipblocklist/settings";
my %cgiparams     = ('ACTION' => '');
my $xdp_program   = "/usr/sbin/xdp_ipblocklist";  # Path to XDP user space program
my $blocklist_dir = "/var/lib/ipblocklist";       # Directory with blocklist files
my $xdp_ctrl      = "/usr/local/bin/xdpipblocklistctrl";  # Secure wrapper for init script

###############################################################################
# Variables
###############################################################################

my $errormessage  = '';
my $notice = '';
my $updating      = 0;
my %mainsettings;
my %old_settings;  # To store previous settings for comparison
my $firewall_reload_needed = 0;  # Flag to track if firewall reload is needed

# Default settings - normally overwritten by settings file
my %settings = (
	'DEBUG'           => 0,
	'LOGGING'         => 'on',
	'ENABLE'          => 'off',
	'XDP_ACCEL'       => 'off'  # New: XDP acceleration enable/disable
);

# Read all parameters
&Header::getcgihash( \%cgiparams);
&General::readhash( "${General::swroot}/main/settings", \%mainsettings );

# Get list of supported blocklists.
my @blocklists = &IPblocklist::get_blocklists();

# Show Headers
&Header::showhttpheaders();

# Process actions
if ($cgiparams{'ACTION'} eq _('Save')) {
	# Assign checkbox values, in case they are not checked.
	$cgiparams{'ENABLE'} = "off" unless($cgiparams{'ENABLE'});
	$cgiparams{'LOGGING'} = "off" unless($cgiparams{'LOGGING'});
	$cgiparams{'XDP_ACCEL'} = "off" unless($cgiparams{'XDP_ACCEL'});  # New XDP acceleration checkbox
	
	# IMPORTANT: If XDP acceleration is enabled, force LOGGING to off
	# because XDP doesn't support iptables logging
	if ($cgiparams{'XDP_ACCEL'} eq 'on') {
		$cgiparams{'LOGGING'} = 'off';
		&General::log("IP Blocklist: XDP acceleration enabled, forcing LOGGING to off");
	}
	
	# Read current settings to compare with new ones
	&General::readhash($settings, \%old_settings) if (-r $settings);
	
	# Check all checkboxes.
	my @rules = map { $_ => { type => "one_of", choices => [ "on", "off" ], message => _('Invalid Input') } }
		("ENABLE", "LOGGING", "XDP_ACCEL", @blocklists);

	$errormessage = (&UI::Validate::check(\%cgiparams, \@rules))[0] // "";
	
	# Validate settings: XDP acceleration requires main feature to be enabled
	if (!$errormessage && $cgiparams{'XDP_ACCEL'} eq 'on' && $cgiparams{'ENABLE'} eq 'off') {
		$errormessage = "XDP acceleration requires IP blocklist feature to be enabled. Please enable IP blocklists first or disable XDP acceleration.";
	}

	# Array to store if blocklists are missing on the system
	# and needs to be downloaded first.
	my @missing_blocklists = ();

	# Loop through the array of supported blocklists.
	foreach my $blocklist (@blocklists) {
		# Skip the blocklist if it is not enabled.
		next if($cgiparams{$blocklist} ne "on");

		# Get the file name which keeps the converted blocklist.
		my $ipset_db_file = &IPblocklist::get_ipset_db_file($blocklist);

		# Check if the blocklist already has been downloaded.
		if(-f "$ipset_db_file") {
			# Blocklist already exits, we can skip it.
			next;
		} else {
			# Blocklist not present, store in array to download it.
			push(@missing_blocklists, $blocklist);
		}
	}

	# Check if the red device is not active and blocklists are missing.
	if ((not -e "${General::swroot}/red/active") && (@missing_blocklists)) {
		# The system is offline, cannot download the missing blocklists.
		# Store an error message.
		$errormessage = _('The system is offline.');
	} else {
		# Loop over the array of missing blocklists.
		foreach my $missing_blocklist (@missing_blocklists) {
			# Call the download and convert function to get the missing blocklist.
			my $status = &IPblocklist::download_and_create_blocklist($missing_blocklist);

			# Check if there was an error during download.
			if ($status eq "dl_error") {
				$errormessage = "@{[ _('Could not download blocklist') ]} - @{[ _('A download error occurred.') ]}";
			} elsif ($status eq "empty_list") {
				$errormessage = "@{[ _('Could not download blocklist') ]} - @{[ _('An empty blocklist has been received.') ]}";
			}
		}
	}

	# Check if there was an error.
	unless($errormessage) {
		# Write configuration hash.
		&General::writehash($settings, \%cgiparams);

		# Get old and new states for comparison
		my $old_enable = $old_settings{'ENABLE'} || 'off';
		my $new_enable = $cgiparams{'ENABLE'} || 'off';
		my $old_xdp = $old_settings{'XDP_ACCEL'} || 'off';
		my $new_xdp = $cgiparams{'XDP_ACCEL'} || 'off';
		
		# Manage XDP program state
		&manage_xdp_state(\%old_settings, \%cgiparams);
		
		# Manage XDP blocklists when settings change
		&manage_xdp_blocklists(\%old_settings, \%cgiparams);
		
		# Determine if firewall reload is needed:
		# 1. Using iptables mode (XDP_ACCEL='off') AND feature is enabled OR being disabled
		# 2. Switching between modes (to clean up old rules)
		if ($new_enable eq 'on' && $new_xdp eq 'off') {
			# Iptables mode is active - reload needed
			$firewall_reload_needed = 1;
			&General::log("IP Blocklist: Iptables mode active, firewall reload needed");
		}
		elsif ($old_enable eq 'on' && $new_enable eq 'off' && $old_xdp eq 'off') {
			# Disabling iptables mode - reload needed to clean up
			$firewall_reload_needed = 1;
			&General::log("IP Blocklist: Disabling iptables mode, firewall reload needed for cleanup");
		}
		elsif ($old_enable eq 'on' && $new_enable eq 'on' && $old_xdp ne $new_xdp) {
			# Switching between modes - reload needed to clean up old rules
			$firewall_reload_needed = 1;
			&General::log("IP Blocklist: Switching between XDP and iptables modes, firewall reload needed");
		}
		# Note: No firewall reload needed when:
		# 1. XDP mode is active (rules.pl will skip iptables rules)
		# 2. Feature is disabled with XDP (XDP program handles cleanup)

		# Call function to mark a required reload of the firewall if needed
		if ($firewall_reload_needed) {
			&General::firewall_config_changed();
			# Display notice about a required reload of the firewall.
			$notice = _('The changes only take effect after you have applied the firewall rules. Open Firewall Rules and press Apply Changes.');
		} else {
			# Display success message
			$notice = "Settings saved successfully.";
			if ($cgiparams{'XDP_ACCEL'} eq 'on') {
				$notice .= " @{[ _('ipblocklist xdp notice') ]}";
			}
		}
	}
}

# Show site
&Header::openpage(_('IP Address Blocklists'), 1, '');

# Display error message if there was one.
&Header::errorbox($errormessage);
&Header::infobox($notice);

# Read-in ipblocklist settings (after an error the form shows what has been entered).
if ($errormessage) {
	%settings = (%settings, %cgiparams);
} else {
	&General::readhash( $settings, \%settings ) if (-r $settings);
}

# Display configuration section.
&configsite();

# End of page
&Header::closepage();


#------------------------------------------------------------------------------
# sub configsite()
#
# Displays configuration
#------------------------------------------------------------------------------

sub configsite {
	&Header::openbox('100%', 'left', _('Settings'));

	my $form = UI::Form->new(values => \%settings);

	$form->checkbox("ENABLE", _('Enable IP Blocklists'));
	$form->checkbox("XDP_ACCEL", _('XDP acceleration'),
		disabled => ($settings{'ENABLE'} eq 'off'),
		title => ($settings{'ENABLE'} eq 'off') ? "Enable IP blocklists first to use XDP acceleration" : "Kernel-level acceleration for faster blocking (bypasses iptables)",
		help => _('Kernel-level acceleration for faster blocking (bypasses iptables)'));

	# Information about XDP acceleration vs traditional blocking
	my $info_message = "";
	if ($settings{'ENABLE'} eq 'on') {
		if ($settings{'XDP_ACCEL'} eq 'on') {
			$info_message = "<div style='color: green; margin: 10px 0; padding: 10px; background-color: #f0f8f0; border: 1px solid #90ee90;'>
				<strong>@{[ _('ipblocklist xdp active') ]}</strong>@{[ _('ipblocklist xdp blocking') ]}
				<br><em>Note: Logging is not available for XDP acceleration.</em>
				</div>";
		} else {
			$info_message = "<div style='color: blue; margin: 10px 0; padding: 10px; background-color: #f0f0ff; border: 1px solid #add8e6;'>
				<strong>@{[ _('ipblocklist iptables active') ]}</strong>@{[ _('ipblocklist iptables blocking') ]}
				</div>";
		}
	}
	$form->html($info_message) if ($info_message);

	# Show LOGGING checkbox only when using traditional iptables/ipset path
	if ($settings{'ENABLE'} eq 'on' && $settings{'XDP_ACCEL'} ne 'on') {
		$form->checkbox("LOGGING", _('Log Dropped Packets'),
			title => "Log blocked connections to syslog (iptables/ipset path only)");
	} elsif ($settings{'ENABLE'} eq 'on' && $settings{'XDP_ACCEL'} eq 'on') {
		# Show info about logging not being available with XDP
		$form->html("<div style='margin: 10px 0; padding: 8px; background-color: #fff3cd; border: 1px solid #ffeaa7; border-radius: 4px;'>
				<strong>Note:</strong>@{[ _('ipblocklist log option') ]}
			</div>");
	}

	# JavaScript to enable/disable XDP checkbox based on main feature
	$form->html(<<'END');
		<script type="text/javascript">
		(function() {
			var enableCb = document.querySelector("input[name='ENABLE']");
			var xdpCb = document.querySelector("input[name='XDP_ACCEL']");
			if (!enableCb || !xdpCb) return;
			enableCb.addEventListener("change", function() {
				if (enableCb.checked) {
					xdpCb.disabled = false;
					xdpCb.title = "Kernel-level acceleration for faster blocking (bypasses iptables)";
				} else {
					xdpCb.disabled = true;
					xdpCb.checked = false;
					xdpCb.title = "Enable IP blocklists first to use XDP acceleration";
				}
			});
		})();
		</script>
END

	$form->section(_('Blocklist Settings'));

	my $table = UI::Table->new(
		columns => [
			{ title => _('Blocklist'), align => "left", html => 1 },
			{ title => _('Name'), align => "left" },
			{ title => _('Category'), align => "left", html => 1 },
			{ title => _('Enable'), align => "center", html => 1 },
		],
	);

	# Translated names of the categories
	my %categories = (
		'application' => _('Application'),
		'attacker'    => _('Attacker'),
		'c and c'     => _('Malware C&amp;C'),
		'composite'   => _('Composite'),
		'invalid'     => _('Invalid Address'),
		'reputation'  => _('Reputation'),
		'scanner'     => _('Scanner'),
	);

	# Iterate through the list of sources
	foreach my $blocklist (@blocklists) {
		# Display blocklist name or provide a link to the website if available.
		my $website = &Header::escape($blocklist);
		if ($IPblocklist::List::sources{$blocklist}{info}) {
			$website = "<a href='@{[ &Header::escape($IPblocklist::List::sources{$blocklist}{info}) ]}' target='_blank'>$website</a>";
		}

		$table->add_row([
			$website,

			# The full name of the blocklist
			$IPblocklist::List::sources{$blocklist}{'name'},

			# The category of the blocklist
			$categories{$IPblocklist::List::sources{$blocklist}{'category'}},

			"<input type='checkbox' name='@{[ &Header::escape($blocklist) ]}' @{[ &Header::checked($settings{$blocklist} eq 'on') ]} @{[ &UI::Validate::invalid($blocklist) ? q(class='is-invalid' aria-invalid='true') : '' ]} />",
		]);
	}

	$form->html($table->render());

	$form->submit(_('Save'));

	print $form->render();

	&Header::closebox();
}

#------------------------------------------------------------------------------
# sub manage_xdp_state()
#
# Manage XDP program state based on ENABLE and XDP_ACCEL settings
#------------------------------------------------------------------------------

sub manage_xdp_state {
    my ($old_settings_ref, $new_settings_ref) = @_;
    my %old_settings = %$old_settings_ref;
    my %new_settings = %$new_settings_ref;
    
    my $old_enable = $old_settings{'ENABLE'} || 'off';
    my $new_enable = $new_settings{'ENABLE'} || 'off';
    my $old_xdp = $old_settings{'XDP_ACCEL'} || 'off';
    my $new_xdp = $new_settings{'XDP_ACCEL'} || 'off';
    
    # Check if the secure wrapper exists
    unless (-x $xdp_ctrl) {
        &General::log("XDP Blocklist: Secure wrapper not found or not executable: $xdp_ctrl");
        return;
    }
    
    # Determine what action to take
    if ($new_enable eq 'on' && $new_xdp eq 'on') {
        # XDP should be running
        &General::log("XDP Blocklist: Feature enabled with XDP acceleration, starting/restarting service");
        my $output = &General::system_output($xdp_ctrl, 'restart');
        my $result = $?;
        if ($result == 0) {
            &General::log("XDP Blocklist: Service restarted successfully");
        } else {
            &General::log("XDP Blocklist: Failed to restart service: $output");
        }
    } elsif ($old_enable eq 'on' && $old_xdp eq 'on' && ($new_enable eq 'off' || $new_xdp eq 'off')) {
        # XDP was running but should now be stopped
        &General::log("XDP Blocklist: Feature disabled or XDP acceleration disabled, stopping service");
        my $output = &General::system_output($xdp_ctrl, 'stop');
        my $result = $?;
        if ($result == 0) {
            &General::log("XDP Blocklist: Service stopped successfully");
        } else {
            &General::log("XDP Blocklist: Failed to stop service: $output");
        }
    }
    # Note: If switching from iptables to XDP, XDP will be started above
    # If switching from XDP to iptables, XDP will be stopped above
}

#------------------------------------------------------------------------------
# sub manage_xdp_blocklists()
#
# Manage XDP blocklists based on settings changes
# Updates the BPF map directly (when XDP is loaded) or prepares for next load
#------------------------------------------------------------------------------

sub manage_xdp_blocklists {
	my ($old_settings_ref, $new_settings_ref) = @_;
	my %old_settings = %$old_settings_ref;
	my %new_settings = %$new_settings_ref;
	
	# Get old and new XDP states
	my $old_xdp = $old_settings{'XDP_ACCEL'} || 'off';
	my $new_xdp = $new_settings{'XDP_ACCEL'} || 'off';
	
	# Only manage XDP blocklists if main feature is enabled AND XDP acceleration is enabled
	if ($new_settings{'ENABLE'} ne 'on' || $new_settings{'XDP_ACCEL'} ne 'on') {
		if ($new_settings{'ENABLE'} ne 'on') {
			&General::log("XDP Blocklist: Main feature disabled, skipping XDP blocklist updates");
		} else {
			&General::log("XDP Blocklist: XDP acceleration disabled, skipping XDP blocklist updates");
		}
		return;
	}
	
	# Check if XDP is currently loaded
	my $xdp_loaded = &is_xdp_loaded();
	
	if (!$xdp_loaded) {
		&General::log("XDP Blocklist: XDP not loaded, blocklist updates will be applied when XDP starts");
		return;
	}
	
	# SPECIAL CASE: When switching from iptables to XDP mode,
	# we need to force update of all enabled blocklists
	my $force_update = ($old_xdp eq 'off' && $new_xdp eq 'on');
	
	# Loop through all blocklists
	foreach my $blocklist (@blocklists) {
		my $old_state = $old_settings{$blocklist} || 'off';
		my $new_state = $new_settings{$blocklist} || 'off';
		
		# Skip if state hasn't changed AND we're not forcing an update
		next if (!$force_update && $old_state eq $new_state);
		
		# Get the blocklist file name
		my $blocklist_file = "$blocklist_dir/$blocklist.conf";
		
		# Check if the blocklist file exists
		if (-f $blocklist_file) {
			# Determine action based on NEW state (not change)
			my $action = ($new_state eq 'on') ? 'add' : 'delete';
			
			# Use General::system instead of General::system_output
			my $exit_code = &General::system($xdp_program, $action, $blocklist_file);
			
			if ($exit_code == 0) {
				&General::log("XDP Blocklist: Successfully ${action}ed $blocklist");
			} else {
				&General::log("XDP Blocklist: ${action} $blocklist returned exit code $exit_code");
			}	
		} else {
			# Blocklist file doesn't exist, might need to be downloaded first
			if ($new_state eq 'on') {
				&General::log("XDP Blocklist: File $blocklist_file not found for $blocklist");
			}
		}
	}
}

#------------------------------------------------------------------------------
# sub is_xdp_loaded()
#
# Check if XDP IP blocklist is currently loaded
#------------------------------------------------------------------------------

sub is_xdp_loaded {
    my @output = &General::system_output($xdp_ctrl, 'status');
    
    # Check if ANY element contains "not"
    if (grep { /not/i } @output) {
        &General::log("XDP Blocklist: Found 'not' -> NOT loaded");
        return 0;
    }
    
    &General::log("XDP Blocklist: program Found -> loaded");
    return 1;
}
