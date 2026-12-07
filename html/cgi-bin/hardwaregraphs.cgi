#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2005-2011  IPFire Team                                        #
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
require "${General::swroot}/graphs.pl";

&Header::showhttpheaders();
&Header::openpage(_('Hardware'), 1, '');
&Header::openbigbox('100%', 'left');

my $graphs = &Graphs::show(
	{ title => _('Processor Temperature'),       graph => "ProcessorTemperature" },
	{ title => _('System Temperature'),          graph => "SystemTemperature" },
	{ title => _('Processor Power Consumption'), graph => "ProcessorPowerConsumption" },
	{ title => _('Fans'),                        graph => "SensorsFans" },
	{ title => _('Voltages'),                    graph => "SensorsVoltages" },
);

unless ($graphs) {
	&Header::openbox('100%', 'center');
	print _('No Data');
	&Header::closebox();
}

&Header::closebigbox();
&Header::closepage();
