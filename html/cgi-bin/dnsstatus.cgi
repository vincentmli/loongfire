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

&Header::showhttpheaders();

&Header::openpage(_('Domain Name System'));

&Graphs::show(
	{ title => _('DNS Queries'),           graph => "KnotResolverQueries" },
	{ title => _('DNS Responses'),         graph => "KnotResolverResponses" },
	{ title => _('DNS Cache Performance'), graph => "KnotResolverCache" },
	{ title => _('DNS Transports'),        graph => "KnotResolverTransports" },
	{ title => _('DNS Response Time'),     graph => "KnotResolverResponseTime" },
);

&Header::closepage();
