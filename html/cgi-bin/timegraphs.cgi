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

use UI::Empty;

&Header::showhttpheaders();
&Header::openpage(_('Time'), 1, '');

my $graphs = &Graphs::show(
	{ graph => "NtpdOffset" },
	{ graph => "NtpdSources" },
	{ graph => "NtpdStratum" },

	# Details
	{ graph => "NtpdRequests",   detail => 1 },
	{ graph => "ClockOffset",    detail => 1 },
	{ graph => "ClockFrequency", detail => 1 },
);

unless ($graphs) {
	print UI::Empty->new(
		icon  => "clock",
		title => _('No Data'),
		text  => _('The time server has not reported anything, yet. The graphs will show up as soon as it is running and the system has collected data from it.'),
	)->render();
}

&Header::closepage();
