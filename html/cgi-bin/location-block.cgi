#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2007-2020  IPFire Team  <info@ipfire.org>                     #
# Copyright (C) 2024-2025  LoongFire Team  <vincent.mc.li@gmail.com>          #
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
require "${General::swroot}/location-functions.pl";
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";
require "/usr/lib/firewall/firewall-lib.pl";

use UI::Form;
use UI::Table;

my $notice;
my $settingsfile = "${General::swroot}/firewall/locationblock";

my %mainsettings = ();
my %settings = ();
my %cgiparams = ();
my $errormessage='';

# Read configuration file.
&General::readhash("$settingsfile", \%settings);

&General::readhash("${General::swroot}/main/settings", \%mainsettings);

&Header::showhttpheaders();

#Get GUI values
&Header::getcgihash(\%cgiparams);

# Call subfunction to get all available locations.
my @locations = &Location::Functions::get_locations();

if ($cgiparams{'ACTION'} eq _('Save')) {
        # Check if we want to disable locationblock.
        if (exists $cgiparams{'LOCATIONBLOCK_ENABLED'}) {
                $settings{'LOCATIONBLOCK_ENABLED'} = "on";
        } else {
                $settings{'LOCATIONBLOCK_ENABLED'} = "off";
        }

        # Loop through our locations array to prevent from
        # non existing countries or code.
        foreach my $cn (@locations) {
                # Get the current setting for the country (on/off)
                my $current_status = $settings{$cn};

                # Determine if the country should be blocked based on CGI input
                my $new_status = exists $cgiparams{$cn} ? "on" : "off";

                # Update settings based on the user input
                $settings{$cn} = $new_status;

                # If the new status is "on" and the current status was "off", add the country's IPs
                if ($new_status eq "on" && $current_status eq "off") {
                # Call function to add IPs for this country to the eBPF map
                        &add_country_ips($cn);
                } # If the new status is "off" and the current status was "on", remove the country's IPs
                elsif ($new_status eq "off" && $current_status eq "on") {
                # Call function to remove IPs for this country from the eBPF map
                        &remove_country_ips($cn);
                }
        }

        &General::writehash("$settingsfile", \%settings);

        # Mark the firewall config as changed.
        &General::firewall_config_changed();

        # Check if we want to disable locationblock.
        if ( $settings{'LOCATIONBLOCK_ENABLED'} eq "on" ) {
                &General::system('/usr/local/bin/xdpgeoipctrl', 'start');
        } else {
                &General::system('/usr/local/bin/xdpgeoipctrl', 'stop');
        }

	# Assign reload notice.
	$notice = _('The changes only take effect after you have applied the firewall rules. Open Firewall Rules and press Apply Changes.');
}

&Header::openpage(_('Location Configuration'), 1, '');

# Print notice that a firewall reload is required.
&Header::infobox($notice);

# The form spans both boxes
my $form = UI::Form->new(values => \%settings);

print $form->start();

# Print box to enable/disable locationblock.
&Header::openbox('100%', 'center', _('Location Block'));

$form->checkbox("LOCATIONBLOCK_ENABLED", _('Enable Location Based Blocking:'));

$form->submit(_('Save'));

print $form->fields();

&Header::closebox();

&Header::openbox('100%', 'center', _('Block Countries'));

# Two countries are shown next to each other
my @columns = (
	{ title => "", align => "center", html => 1 },
	{ title => _('Flag'), align => "center", html => 1 },
	{ title => _('Code'), align => "center" },
	{ title => _('Country'), align => "left" },
);

my $table = UI::Table->new(id => "countries", columns => [ @columns, @columns ]);

my @row = ();

foreach my $location (@locations) {
	# Country code in upper case. (DE)
	my $ccode_uc = $location;

	# County code in lower case. (de)
	my $ccode_lc = lc($location);

	# Full name of the country based on the country code.
	my $cname = &Location::Functions::get_full_country_name($ccode_lc);

	# Get flag icon for of the country.
	my $flag_icon = &Location::Functions::get_flag_icon($ccode_uc);

	# HTML-escaped copy for output.
	my $ccode_uc_html = &Header::escape($ccode_uc);

	my $flag;
	# Check if a flag for the country is available.
	if ($flag_icon) {
		$flag = &Header::icon($flag_icon, title => $ccode_uc);
	} else {
		$flag = "<strong>N/A</strong>";
	}

	push(@row,
		"<input type='checkbox' name='$ccode_uc_html' @{[ &Header::checked($settings{$ccode_uc} eq 'on') ]} />",
		$flag,
		$ccode_uc,
		$cname,
	);

	# Add the row when it is full or this was the last country
	if (@row == 2 * @columns || $location eq $locations[-1]) {
		$table->add_row([ @row ]);

		@row = ();
	}
}

$form->html($table->render());

$form->html(<<END);
<p class='has-text-right'>
	<a href="#" data-check="#countries">@{[ _('Check All') ]}</a> /
	<a href="#" data-uncheck="#countries">@{[ _('Uncheck All') ]}</a>
</p>
END

$form->submit(_('Save'));

print $form->fields();

print &Header::legend(
	[ "on", _('Incoming traffic from this country will be blocked') ],
	[ "off", _('Incoming traffic from this country is allowed') ],
);

&Header::closebox();

print $form->end();

&Header::closepage();

sub add_country_ips {

        my ($set) = @_;

        # Libloc adds the IP type (v4 or v6) as part of the set and file name.
        my $loc_set = "$set" . "v4";

        # The bare filename equals the set name.
        my $filename = $loc_set;

        # Libloc uses "ipset" as file extension.
        my $file_extension = "ipset";

        # Generate full path and filename for the ipset db file.
        my $db_file = "$Location::Functions::ipset_db_directory/$filename.$file_extension";

        my @options;
        my $command = 'xdp_geoip';
        push(@options, "add", $db_file, $set);
        &General::system_output($command, @options);
        #my @output = &General::system_output($command, @options);
        #$errormessage = join('', @output);
}

sub remove_country_ips {
        my ($set) = @_;

        # Libloc adds the IP type (v4 or v6) as part of the set and file name.
        my $loc_set = "$set" . "v4";

        # The bare filename equals the set name.
        my $filename = $loc_set;

        # Libloc uses "ipset" as file extension.
        my $file_extension = "ipset";

        # Generate full path and filename for the ipset db file.
        my $db_file = "$Location::Functions::ipset_db_directory/$filename.$file_extension";

        my @options;
        my $command = 'xdp_geoip';
        push(@options, "delete", $db_file, $set);
        &General::system_output($command, @options);
        #my @output = &General::system_output($command, @save_options);
        #$errormessage = join('', @output);
}
