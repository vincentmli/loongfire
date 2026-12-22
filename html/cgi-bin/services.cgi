#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2005-2025  IPFire Team                                        #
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
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";
require "/opt/pakfire/lib/functions.pl";

use UI::Table;
use UI::Validate;

my %mainsettings = ();
my %netsettings=();
&General::readhash("${General::swroot}/main/settings", \%mainsettings);
&General::readhash("${General::swroot}/ethernet/settings", \%netsettings);

my %cgiparams=();

&Header::getcgihash(\%cgiparams);

# Make sure the action is one of the allowed service actions and
# the names of the add-on and the service don't contain any illegal character
my @rules = (
	"ACTION"  => { type => "one_of", choices => [ 'start', 'stop', 'restart', 'enable', 'disable' ], required => 1 },
	"PAK"     => { type => "pattern", pattern => qr/[a-zA-Z_0-9\-]*/ },
	"SERVICE" => { type => "pattern", pattern => qr/[a-zA-Z_0-9\-]*/ },
);

	&Header::showhttpheaders();
	&Header::openpage(_('Status Information'), 1, '');

	&Header::opensection();

	&Header::ServiceStatus({
		# DHCP Server
		_('DHCP Server') => {
			"process" => "dhcpd",
		},

		# Web Server
		_('Web Server') => {
			"process" => "httpd",
		},

		# Cron Server
		_('CRON Server') => {
			"process" => "fcron",
		},

		# DNS Resolver
		_('DNS Resolver') => {
			"process" => "kresd",
		},

		# Syslog
		_('Logging Server') => {
			"process" => "syslogd",
		},

		# Time Server
		_('NTP Server') => {
			"process" => "ntpd",
		},

		# SSH Server
		_('Secure Shell Server') => {
			"process" => "sshd",
		},

		# IPsec
		_('VPN') => {
			"process" => "charon",
		},

		# Web Proxy
		_('Web Proxy') => {
			"process" => "squid",
		},

		# IPS
		_('Intrusion Prevention System') => {
			"pidfile" => "/var/run/suricata.pid",
		},

		# OpenVPN Roadwarrior
		_('OpenVPN Roadwarrior Server') => {
			"process" => "openvpn",
			"pidfile" => "/var/run/openvpn-rw.pid",
		},

		# LLDPD
		_('Link Layer Discovery Protocol') => {
			"process" => "lldpd",
		},

		# DBus
		_('D-Bus Daemon') => {
			"process" => "dbus-daemon",
			"pidfile" => "/var/run/dbus/pid",
		}
	});

	&Header::closesection();

	&Header::openbox('100%', 'left', "@{[ _('Add-on') ]} - @{[ _('Services') ]}");
	# Ignore any invalid requests
	unless (&UI::Validate::check(\%cgiparams, \@rules)) {
		&General::system("/usr/local/bin/addonctrl", "$cgiparams{'PAK'}", "$cgiparams{'ACTION'}", "$cgiparams{'SERVICE'}");
	}

	my $table = UI::Table->new(
		columns => [
			{ title => _('Add-on') . " " . _('Service'), align => "left" },
			{ title => "Boot", align => "center", html => 1 },
			{ title => _('Action'), header_span => 2, align => "center", html => 1 },
			{ align => "center", html => 1 },
			{ title => _('Status') },
			{ title => _('Memory'), align => "right" },
		],
		empty => _('No add-on services are installed'),
	);

	# Generate list of installed addon pak services
	my %paklist = &Pakfire::dblist("installed");

	foreach my $pak (sort keys %paklist) {
		my %metadata = &Pakfire::getmetadata($pak, "installed");

		if ("$metadata{'Services'}") {
			foreach my $service (split(/ /, "$metadata{'Services'}")) {
				# Add addon name to displayname of service if servicename differs from addon
				my $displayname = ($pak ne $service) ? "$service ($pak)" : $service;

				$table->add_row([
					$displayname,
					&isautorun($pak, $service),
					&isrunningaddon($pak, $service),
				]);
			}
		}
	}

	print $table->render();

	&Header::closebox();

	&Header::closepage();

sub isautorun (@) {
	my ($pak, $service) = @_;
	my @testcmd = &General::system_output("/usr/local/bin/addonctrl", "$pak", "boot-status", "$service");
	my $testcmd = @testcmd[0];
	my $status = &Header::icon("warning", title => _('No valid runlevel symlink was found for the initscript of this service.'));

	# Check if autorun for the given service is enabled.
	if ( $testcmd =~ /enabled\ on\ boot/ ) {
		# Adjust status.
		$status = &Header::action_button(action => "disable", image => "on", title => _('Deactivate'),
			hidden => { PAK => $pak, SERVICE => $service });
	} elsif ( $testcmd =~ /disabled\ on\ boot/ ) {
		# Adjust status.
		$status = &Header::action_button(action => "enable", image => "off", title => _('Activate'),
			hidden => { PAK => $pak, SERVICE => $service });
	}

	# Return the status.
	return $status;
}

# Returns the cells for the actions, the status and the memory consumption
sub isrunningaddon (@) {
	my ($pak, $service) = @_;
	my %hidden = ( PAK => $pak, SERVICE => $service );

	my @testcmd = &General::system_output("/usr/local/bin/addonctrl", "$pak", "status", "$service");
	my $testcmd = @testcmd[0];

	if ( $testcmd =~ /is\ running/ && $testcmd !~ /is\ not\ running/){
		$testcmd =~ s/.* //gi;
		$testcmd =~ s/[a-z_]//gi;
		$testcmd =~ s/\[[0-1]\;[0-9]+//gi;
		$testcmd =~ s/[\(\)\.]//gi;
		$testcmd =~ s/  //gi;
		$testcmd =~ s///gi;

		my @pid = split(/\s/,$testcmd);

		# Fetch the memory consumption
		my $memory = &General::get_memory_consumption(@pid);

		# Format memory
		$memory = &General::format_bytes($memory);

		return (
			&Header::action_button(action => "stop", image => "go-down", title => _('Stop'), hidden => \%hidden),
			&Header::action_button(action => "restart", image => "reload", title => _('Restart'), hidden => \%hidden),
			{ text => _('RUNNING'), class => "status is-running" },
			$memory,
		);
	}

	return (
		&Header::action_button(action => "start", image => "go-up", title => _('Start'), hidden => \%hidden),
		"",
		{ text => _('STOPPED'), class => "status is-stopped is-fixed" },
		"",
	);
}
