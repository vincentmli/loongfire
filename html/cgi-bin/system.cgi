#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2005-2010  IPFire Team                                        #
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

my %mainsettings = ();
&General::readhash("${General::swroot}/main/settings", \%mainsettings);

&Header::showhttpheaders();

&Header::openpage(_('Status Information'), 1, '');

&Graphs::show(
	{ title => _('Processors'),    graph => "Processor" },
	{ title => _('Load Average'),  graph => "LoadAverage" },
	{ title => _('Memory Usage'),  graph => "Memory" },
	{ title => _('CPU Frequency'), graph => "CPUFreq" },

	# Details
	{ title => _('Processor Pressure'),    graph => "PressureCPU",     detail => 1 },
	{ title => _('Memory Pressure'),       graph => "PressureMemory",  detail => 1 },
	{ title => _('Input/Output Pressure'), graph => "PressureIO",      detail => 1 },
	{ title => _('Context Switches'),      graph => "ContextSwitches", detail => 1 },
	{ title => _('Software Interrupts'),   graph => "SoftIRQ",         detail => 1 },
);

&Header::closepage();
