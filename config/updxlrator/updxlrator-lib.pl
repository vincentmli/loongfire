#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2007-2022  IPFire Team  <info@ipfire.org>                     #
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

package UPDXLT;

use strict;

use HTTP::Date ();

require '/var/ipfire/general-functions.pl';

$|=1; # line buffering

$UPDXLT::swroot='/var/ipfire';
$UPDXLT::apphome="/var/ipfire/updatexlrator";

$UPDXLT::sfUnknown  = "0";
$UPDXLT::sfOk       = "1";
$UPDXLT::sfOutdated = "2";
$UPDXLT::sfNoSource = "3";

$UPDXLT::wget="/usr/bin/wget";
$UPDXLT::useragent="Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)";

# -------------------------------------------------------------------

sub diskfree
{
	my @dfdata = &General::system_output({ stderr => 0 }, "/bin/df", "--block-size=1", $_[0]);
	shift(@dfdata);
	chomp(@dfdata);
	my $dfstr = join(' ',@dfdata);
	my ($device,$size,$used,$free,$percent,$mount) = split(' ',$dfstr);
	if ($free =~ m/^(\d+)$/)
	{
        	return $free;
	}
}

# -------------------------------------------------------------------

sub diskusage
{
	my @dfdata = &General::system_output({ stderr => 0 }, "/bin/df", $_[0]);
	shift(@dfdata);
	chomp(@dfdata);
	my $dfstr = join(' ',@dfdata);
	my ($device,$size,$used,$free,$percent,$mount) = split(' ',$dfstr);
	if ($percent =~ m/^(\d+)%$/)
	{
        	$percent =~ s/%$//;
	        return $percent;
	}
}

# -------------------------------------------------------------------

sub setcachestatus
{
	&General::write_file($_[0], "$_[1]\n");
}

# -------------------------------------------------------------------

# Appends a message with a timestamp and the PID to the given log file
sub writelog($$)
{
	my ($file, $message) = @_;

	my @now = localtime(time);
	&General::append_file($file, sprintf("%04d-%02d-%02d %02d:%02d:%02d [%d] %s\n",$now[5]+1900,$now[4]+1,$now[3],$now[2],$now[1],$now[0],$$,$message));
}

# -------------------------------------------------------------------

# Returns the wget arguments to log in to the upstream proxy (if any)
sub proxy_login($)
{
	my $proxysettings = shift;
	my @login = ();

	if (($proxysettings->{'UPSTREAM_PROXY'}) && ($proxysettings->{'UPSTREAM_USER'}))
	{
		push(@login, "--proxy-user=$proxysettings->{'UPSTREAM_USER'}");
		if ($proxysettings->{'UPSTREAM_PASSWORD'})
		{
			push(@login, "--proxy-password=$proxysettings->{'UPSTREAM_PASSWORD'}");
		}
	}

	return @login;
}

# -------------------------------------------------------------------

# Asks the server (through the upstream proxy, if any) for the headers of
# the given URL and returns a hash with the HTTP status ("200 OK", or
# "000 n/a" if there was no response), the size and the modification time
# of the file (0 if unknown) and the original Last-Modified header.
# Any further arguments are passed to wget (e.g. the proxy login).
sub get_remote_info($$@)
{
	my ($url, $proxy, @args) = @_;

	my %info = (
		"status" => "000 n/a",
		"size"   => 0,
		"mtime"  => 0,
	);

	$ENV{'http_proxy'} = $proxy;
	my @http_header = &General::system_output($UPDXLT::wget, @args, "--user-agent=$UPDXLT::useragent", "--spider", "-S", "--", $url);
	$ENV{'http_proxy'} = '';

	foreach (@http_header)
	{
		chomp;
		if (/^\s*HTTP\/\d+\.\d+\s\d+\s+\w+/) { $info{'status'} = $_; $info{'status'} =~ s/^\s*HTTP\/\d+\.\d+\s+//; }
		if (/^\s*Content-Length:\s/) { $info{'size'} = $_; $info{'size'} =~ s/[^0-9]//g; }
		if (/^\s*Last-Modified:\s/) { $info{'last_modified'} = $_; $info{'last_modified'} =~ s/^\s*Last-Modified:\s//; $info{'mtime'} = HTTP::Date::str2time($info{'last_modified'}); }
	}

	return %info;
}

# -------------------------------------------------------------------
