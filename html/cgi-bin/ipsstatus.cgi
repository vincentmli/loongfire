#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2026  IPFire Team                                             #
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
require "${General::swroot}/header.pl";

use UI::Empty;

&Header::showhttpheaders();

&Header::openpage(_('Intrusion Prevention'), 1, '');

my $graphs = &Graphs::show(
	{ title => _('Throughput'),                   graph => "LegacySuricata" },
	{ title => _('Alerts'),                       graph => "SuricataAlerts" },

	# Details
	{ title => _('Verdicts'),                     graph => "SuricataVerdicts",     detail => 1 },
	{ title => _('New Flows'),                    graph => "SuricataFlows",        detail => 1 },
	{ title => _('Reasons for Dropped Packets'),  graph => "SuricataDropReasons",  detail => 1 },
	{ title => _('Application Layer Protocols'),  graph => "SuricataApplications", detail => 1 },
	{ title => _('Protocols'),                    graph => "SuricataProtocols",    detail => 1 },
	{ title => _('TCP'),                          graph => "SuricataTCP",          detail => 1 },
	{ title => _('Bypassed Packets'),             graph => "SuricataBypass",       detail => 1 },
	{ title => _('Rules'),                        graph => "SuricataRules",        detail => 1 },
	{ title => _('Memory Usage'),                 graph => "SuricataMemory",       detail => 1 },
);

unless ($graphs) {
	print UI::Empty->new(icon => "shield", title => _('No Data'))->render();
}

&Header::closepage();
