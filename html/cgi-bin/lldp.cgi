#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2025 Michael Tremer <michael.tremer@ipfire.org>               #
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
use JSON::PP;

# enable only the following on debugging purpose
#use warnings;
#use CGI::Carp 'fatalsToBrowser';

require "/var/ipfire/general-functions.pl";
require "${General::swroot}/header.pl";

use UI::Form;
use UI::Validate;
use UI::Table;

my %cgiparams = ();
my @errormessages = ();

# Fetch CGI parameters
&Header::getcgihash(\%cgiparams, {'wantfile' => 1, 'filevar' => 'FH'});

# Read the settings
my %settings = ();
&General::readhash("${General::swroot}/lldp/settings", \%settings);

# Hash which will contain any discovered peers.
my %peerhash = ();

my @rules = (
	"DESCRIPTION" => { label => _('Description'), type => "pattern", pattern => qr/[A-Za-z0-9_\-]+/,
		message => _('Invalid description. Allowed characters are A-Z, a-z, numbers, hyphen and underscores.') },
);

# Save on main page
if ($cgiparams{"ACTION"} eq _('Save')) {
	# Store whether enabled or not
	if (($cgiparams{'ENABLED'} eq "") || &General::is_one_of($cgiparams{'ENABLED'}, "on", "off")) {
		$settings{'ENABLED'} = $cgiparams{'ENABLED'};
	}

	# Validate the description
	push(@errormessages, &UI::Validate::check(\%cgiparams, \@rules));

	# Don't continue on error
	goto MAIN if (scalar @errormessages);

	$settings{"DESCRIPTION"} = $cgiparams{"DESCRIPTION"};

	# Store the configuration file
	&General::writehash("${General::swroot}/lldp/settings", \%settings);

	# Start if enabled
	if ($settings{"ENABLED"} eq "on") {
		&General::system("/usr/local/bin/lldpdctrl", "restart");
	} else {
		&General::system("/usr/local/bin/lldpdctrl", "stop");
	}
}

# The main page starts here
MAIN:
	# Send HTTP Headers
	&Header::showhttpheaders();

	# Open the page
	&Header::openpage(_('Link Layer Discovery Protocol'), 1, '');

	# Show any error messages
	&Header::errorbox(@errormessages);

	# Open a box for Global Settings
	&Header::openbox('100%', '', _('Global Settings'));

	# Description field, defaults to CGI input otherwise use configured description.
	my $description = $cgiparams{'DESCRIPTION'} // $settings{'DESCRIPTION'};

	my $form = UI::Form->new(values => \%settings, rules => \@rules);

	$form->checkbox("ENABLED", _('Enabled:'));
	$form->text("DESCRIPTION", _('Description'), value => $description);

	$form->submit(_('Save'));

	print $form->render();

	&Header::closebox();

	# Show a list with all peers if the service is enabled
	if ($settings{"ENABLED"} eq "on") {
		# Load data about all peers
		my @output = &General::system_output("lldpctl", "-f", "json0");

		my $json;

		# Parse the JSON output
		eval {
			$json = decode_json join("\n", @output);
			1;
		} or do {
			$json = undef;
		};

		&Header::opensection(_('Neighbors'));

		# Fetch the interface object
		my $interface = $json->{"lldp"}[0]->{"interface"};

		# Loop through all detected peers and add their sent names as keys
		# and their data as values to the peerhash.
		foreach my $peer (@{ $interface}) {
			my $name = &Header::escape($peer->{"chassis"}[0]->{"name"}[0]->{"value"});

			$peerhash{$name} = $peer;
		}

		my $table = UI::Table->new(
			columns => [
				{ title => _('Name'), row_header => 1 },
				{ title => _('Interface') },
				{ title => _('Port') },
				{ title => _('VLAN'), align => "right" },
				{ title => _('Protocol') },
				{ title => _('Description'), html => 1 },
			],
			empty => _('There are currently no neighbors'),
		);

				# Sort the detected peers alphabetically and loop over them.
				foreach my $peer (sort { $a cmp $b } keys %peerhash) {
					my $intf = $peerhash{$peer}{"name"};
					my $proto = $peerhash{$peer}{"via"};
					my $name = "";
					my $descr = "";
					my $port_name = "";
					my $vlan_id = "";

					# Fetch the chassis
					foreach my $chassis (@{ $peerhash{$peer}{"chassis"} }) {
						$name = $chassis->{"name"}[0]->{"value"};
						$descr = &Header::escape(
							$chassis->{"descr"}[0]->{"value"}
						);

						# Replace any line breaks in the description
						$descr =~ s/\n/<br>/g;
					}

					# Fetch the port
					foreach my $port (@{ $peerhash{$peer}{"port"} }) {
						$port_name = $port->{"descr"}[0]->{"value"};
					}

					# Fetch the VLAN
					foreach my $vlan (@{ $peerhash{$peer}{"vlan"} }) {
						$vlan_id = $vlan->{"vlan-id"};
					}

					$table->add_row([ $name, $intf, $port_name, $vlan_id, $proto, $descr ]);
				}

		print $table->render();

		&Header::closesection();
	}

	&Header::closepage();

	exit(0);
