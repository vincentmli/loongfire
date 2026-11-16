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
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";
require "${General::swroot}/graphs.pl";

my %color = ();
my %mainsettings = ();
my %netsettings=();
&General::readhash("${General::swroot}/ethernet/settings", \%netsettings);
&General::readhash("${General::swroot}/main/settings", \%mainsettings);
&General::readhash("/srv/web/ipfire/html/themes/ipfire/include/colors.txt", \%color);

my @graphs=();
my @wireless=();

&Header::showhttpheaders();
&Header::openpage(_('Net-Traffic Graphs (internal)'), 1, '');
&Header::openbigbox('100%', 'left');

push (@graphs, ($netsettings{'GREEN_DEV'}));
if (&Network::is_zone_available("blue") && $netsettings{'BLUE_DEV'}) {push (@graphs, ($netsettings{'BLUE_DEV'})); }
if (&Network::is_zone_available("orange") && $netsettings{'ORANGE_DEV'}) {push (@graphs, ($netsettings{'ORANGE_DEV'})); }

foreach (glob("/var/log/rrd/collectd/localhost/wireless-*")) {
	if ($_ =~ /\/wireless-(.*)/) {
		push(@wireless, $1);
	}
}

foreach (@graphs) {
	&Header::openbox('100%', 'center', "$_ @{[ _('Graph') ]}");
	&Graphs::makegraphbox("netinternal.cgi",$_,"day");
	&Header::closebox();
}

foreach (@wireless) {
	&Header::openbox('100%', 'center', "Wireless $_ @{[ _('Graph') ]}");
	&Graphs::makegraphbox("netinternal.cgi","wireless".$_,"day");
	&Header::closebox();
}

&Header::closebigbox();
&Header::closepage();
