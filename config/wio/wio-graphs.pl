#!/usr/bin/perl
#
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2017-2020 Stephan Feddersen <sfeddersen@ipfire.org>           #
# All Rights Reserved.                                                        #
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
#
# Version: 2020/05/26 10:34:23
#
# This wio-graphs.pl is based on the code from the IPCop WIO Addon
# and is extremly adapted to work with IPFire.
#
# Autor: Stephan Feddersen
# Co-Autor: Alexander Marx
#

package WIOGraphs;

use strict;

# enable only the following on debugging purpose
#use warnings;

use RRDs;

require '/var/ipfire/general-functions.pl';
require '/var/ipfire/lang.pl';
require '/var/ipfire/graphs.pl';

my %mainsettings = ();

&General::readhash('/var/ipfire/main/settings', \%mainsettings);

my %time_range_names = (
	'hour'  => _('Hour'),
	'day'   => _('Day'),
	'week'  => _('Week'),
	'month' => _('Month'),
	'year'  => _('Year'),
);

sub wiograph {
	my $hostid = $_[0];
	my $host   = $_[1];
	my $period = $_[2];

	my $title  = "$host ($time_range_names{$period})\n";

	my @rrd = ();

	push @rrd, ("-");
	push @rrd, ("--title", "$title");
	push @rrd, ("--start", "-1$period", "-aPNG", "-i", "-z");
	push @rrd, ("--border", "0");
	push @rrd, ("--full-size-mode");
	push @rrd, ("--slope-mode");
	push @rrd, ("--pango-markup");
	push @rrd, ("--alt-y-grid", "-w 910", "-h 300");
	if ( $period eq 'day' ) { push @rrd, ("--x-grid", "MINUTE:30:HOUR:1:HOUR:2:0:%H:%M"); }
	push @rrd, ("--color", "SHADEA".$Graphs::color{"color19"});
	push @rrd, ("--color", "SHADEB".$Graphs::color{"color19"});
	push @rrd, ("--color", "BACK".$Graphs::color{"color21"});
	push @rrd, "DEF:mode=/var/log/rrd/wio/$hostid.rrd:mode:AVERAGE";
	push @rrd, "CDEF:online=mode,UN,0,mode,IF,50,GT,100,0,IF";
	push @rrd, "CDEF:offline=mode,UN,100,mode,IF,50,LT,100,0,IF";
	push @rrd, "AREA:online".$Graphs::color{"color12"}.":@{[ _('Active') ]}\\j";
	push @rrd, "AREA:offline".$Graphs::color{"color13"}.":@{[ _('Inactive') ]}\\j";
	push @rrd, "-W www.ipfire.org";

	RRDs::graph (@rrd);

	my $error = RRDs::error;
	print "Error in RRD::graph for Who Is Online: $error\n" if $error;
}

sub wiographbox {
	my ($script, $hostid, $period, $hostname) = @_;

	# Links to show the graph of each time range in the frame below
	print "<nav class='graph-ranges'>\n\t<ul>\n";

	foreach my $range ("hour", "day", "week", "month", "year") {
		print "\t\t<li><a href='$script?$hostid?$range?$hostname' target='${hostid}box'>"
			. &Header::escape($time_range_names{$range}) . "</a></li>\n";
	}

	print "\t</ul>\n</nav>\n";

	print "<div class='has-text-centered'><iframe height='300' width='940' src='$script?$hostid?$period?$hostname' scrolling='no' marginheight='0' name='${hostid}box'></iframe></div>\n";
}
