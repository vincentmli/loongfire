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

# only enable the following for debugging purposes
#use warnings;
#use CGI::Carp 'fatalsToBrowser';

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";
require "${General::swroot}/modem-lib.pl";

use UI::Table;

my $modem;
my %ethsettings = {};
my %pppsettings = {};

&General::readhash("${General::swroot}/ethernet/settings", \%ethsettings);

if ($ethsettings{"RED_TYPE"} eq "PPPOE") {
	&General::readhash("${General::swroot}/ppp/settings", \%pppsettings);

	# Establish the connection to the modem.
	my $port = $pppsettings{'MONPORT'};
	if ($port) {
		$port = "/dev/$port";
		$modem = Modem->new($port, $pppsettings{"DTERATE"});
	}
}

&Header::showhttpheaders();
&Header::openpage(_('Modem Information'), 1, '');

if ($modem) {
	# Hardware
	my $table = UI::Table->new(
		columns => [
			{ row_header => 1 },
			{ },
		],
		header => 0,
	);

	my $vendor = $modem->get_vendor();
	if ($vendor) {
		$table->add_row([ _('Vendor'), $vendor ]);
	}

	my $model = $modem->get_model();
	if ($model) {
		$table->add_row([ _('Model'), $model ]);
	}

	my $software_version = $modem->get_software_version();
	if ($software_version) {
		$table->add_row([ _('Software Version'), $software_version ]);
	}

	my $imei = $modem->get_imei();
	if ($imei) {
		$table->add_row([ _('IMEI'), $imei ]);
	}

	my @caps = $modem->get_capabilities();
	if (@caps) {
		$table->add_row([ _('Capabilities'), join(", ", @caps) ]);
	}

	&Header::openbox("100%", "center", _('Modem Hardware'));
	print $table->render();
	&Header::closebox();

	# SIM
	$table = UI::Table->new(
		columns => [
			{ row_header => 1 },
			{ },
		],
		header => 0,
	);

	my $imsi = $modem->get_sim_imsi();
	if ($imsi) {
		$table->add_row([ _('IMSI'), $imsi ]);
	}

	&Header::openbox("100%", "center", _('SIM Information'));
	print $table->render();
	&Header::closebox();

	# Network
	$table = UI::Table->new(
		columns => [
			{ row_header => 1 },
			{ },
		],
		header => 0,
	);

	my $network_registration = $modem->get_network_registration();
	if ($network_registration) {
		$table->add_row([ _('Network Registration'), $network_registration ]);
	}

	my $network_operator = $modem->get_network_operator();
	if ($network_operator) {
		$table->add_row([ _('Network Operator'), $network_operator ]);
	}

	my $network_mode = $modem->get_network_mode();
	if ($network_mode) {
		$table->add_row([ _('Network Mode'), $network_mode ]);
	}

	my $signal_quality = $modem->get_signal_quality();
	if ($signal_quality) {
		$table->add_row([ _('Signal Quality'), "$signal_quality dBm" ]);
	}

	my $bit_error_rate = $modem->get_bit_error_rate();
	if ($bit_error_rate) {
		$table->add_row([ _('Bit Error Rate'), $bit_error_rate ]);
	}

	&Header::openbox("100%", "center", _('Network Information'));
	print $table->render();
	&Header::closebox();
} else {
	&Header::openbox("100%", "center", _('No Connection'));
	print "<p>@{[ _('No connection to the modem could be established.') ]}</p>";
	&Header::closebox();
}

&Header::closepage();
