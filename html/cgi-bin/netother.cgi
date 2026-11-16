#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2008  Michael Tremer & Christian Schmidt                      #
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
&General::readhash("${General::swroot}/main/settings", \%mainsettings);
&General::readhash("/srv/web/ipfire/html/themes/ipfire/include/colors.txt", \%color);

my @pings=();

&Header::showhttpheaders();
&Header::openpage(_('Network (others)'), 1, '');
&Header::openbigbox('100%', 'left');

foreach (glob("/var/log/rrd/collectd/localhost/ping/ping-*.rrd")) {
	if ($_ =~ /\/ping\/ping-(.*)\.rrd/) {
		push(@pings, $1);
	}
}

foreach (@pings) {
	&Header::openbox('100%', 'center', "$_ @{[ _('Graph') ]}");
	&Graphs::makegraphbox("netother.cgi",$_,"day");
	&Header::closebox();
}

&Header::openbox('100%', 'center', _('Connection Tracking'));
&Graphs::makegraphbox("netother.cgi", "conntrack", "day");
&Header::closebox();

&Header::openbox('100%', 'center', "@{[ _('Firewall Hits') ]} @{[ _('Graph') ]}");
&Graphs::makegraphbox("netother.cgi","fwhits","day");
&Header::closebox();

my $output = '';

&Header::openbox('100%', 'left', _('Routing Table Entries'));
$output = `/sbin/ip route show`;
$output = &Header::escape($output);
print "<pre>$output</pre>\n";
&Header::closebox();

$output = `/sbin/ip route list table 220`;
if ( $output ) {
	&Header::openbox('100%', 'left', _('IPsec Routing Table Entries'));
	$output = &Header::escape($output);
	print "<pre>$output</pre>\n";
	&Header::closebox()
}

&Header::openbox('100%', 'left', _('ARP Table Entries'));
$output = `/sbin/ip neigh show`;
$output = &Header::escape($output);
print "<pre>$output</pre>\n";
&Header::closebox();

&Header::closebigbox();
&Header::closepage();
