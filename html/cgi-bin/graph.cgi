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
use URI;

# enable only the following on debugging purpose
#use warnings;
#use CGI::Carp 'fatalsToBrowser';

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/header.pl";
require "${General::swroot}/graphs.pl";

use UI::Empty;

# URL format: /?graph=[graph name]&object=[object]
my $uri = URI->new($ENV{'REQUEST_URI'});
my %query = $uri->query_form;

my $graph  = $query{'graph'}  // '';
my $object = $query{'object'} // '';

my %info = ();

# Only show graphs from telemetryd
if ($graph =~ m/^[A-Za-z0-9]+\z/ && $object !~ m/[\x00-\x1f\x7f]/) {
	%info = &Graphs::check($graph, $object);
}

&Header::showhttpheaders();

&Header::openpage((defined $info{'title'}) ? &Header::escape($info{'title'}) : _('Graph'), 1, '');

if ($info{'available'}) {
	&Header::opensection();
	&Graphs::makegraphbox($graph, $object, $info{'retention'}, $info{'description'});
	&Header::closesection();
} else {
	print UI::Empty->new(icon => "monitor", title => _('No Data'))->render();
}

&Header::closepage();
