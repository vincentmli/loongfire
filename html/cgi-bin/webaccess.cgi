#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2007  Michael Tremer & Christian Schmidt                      #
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

#usable only the following on debugging purpose
#use warnings;
#use CGI::Carp 'fatalsToBrowser';
use CGI;

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";


my $swroot = "/var/ipfire";
my $apdir  = "$swroot/proxy/advanced";
my $group_def_file = "$apdir/cre/classrooms";
my $svhosts_file = "$apdir/cre/supervisors";
my $acl_src_noaccess_ips = "$apdir/acls/src_noaccess_ip.acl";
my $acl_src_noaccess_mac = "$apdir/acls/src_noaccess_mac.acl";

my $banner = "A D V A N C E D &nbsp; P R O X Y &nbsp; - &nbsp; W E B &nbsp; A C C E S S &nbsp; M A N A G E R";
my %cgiparams;
my %proxysettings;
my %temp;

my %acl=();
my @group_defs=();
my @groups=();

### Initialize environment
&General::readhash("${swroot}/proxy/advanced/settings", \%proxysettings) if (-e "${swroot}/proxy/advanced/settings");

### Initialize language
require "${swroot}/lang.pl";

&Header::getcgihash(\%cgiparams);

&read_all_groups;
&read_acl_groups;

foreach (@groups)
{
       if ($cgiparams{$_} eq _('Deny')) { $acl{$_}='on'; }
       if ($cgiparams{$_} eq _('Allow')) { $acl{$_}='off'; }
}

&read_all_groups;

my $is_supervisor=0;

if ((-e $svhosts_file) && (!-z $svhosts_file))
{
	foreach (&General::read_file($svhosts_file))
	{
		if ($ENV{'REMOTE_ADDR'} eq $_) { $is_supervisor=1; }
	}

} else { $is_supervisor=1; }

if (($cgiparams{'ACTION'} eq 'submit') && ($is_supervisor))
{
	if (	($cgiparams{'PASSWORD'} eq $proxysettings{'SUPERVISOR_PASSWORD'}) && (!($proxysettings{'SUPERVISOR_PASSWORD'} eq '')) ||
		((defined($proxysettings{'SUPERVISOR_PASSWORD'})) && ($proxysettings{'SUPERVISOR_PASSWORD'} eq '')))
	{
		&write_acl;
		&General::system("/usr/local/bin/squidctrl", "restart");
	}
}

&read_acl_groups;

#undef(%cgiparams);

# -------------------------------------------------------------------

print <<END
Pragma: no-cache
Cache-control: no-cache
Connection: close
Content-type: text/html

<!DOCTYPE HTML PUBLIC '-//W3C//DTD HTML 4.01 Transitional//EN' 'http://www.w3.org/TR/html4/loose.dtd'>
<html>
<head>
<meta http-equiv='Content-Type' content='text/html; charset=UTF-8'>
<title>Advanced Proxy - Web Access Manager</title>
<link href='@{[ &Header::asset("css/ipfire.css") ]}' rel='stylesheet' type='text/css'>
</head>
<body class='webaccess'>

<form method='post' action='$ENV{'SCRIPT_NAME'}'>
@{[ &Header::csrf_field() ]}

<div class='page'>
	<div class='bar'></div>

	<div class='inner'>
		<div class='banner'>$banner</div>

END
;
if ($proxysettings{'CLASSROOM_EXT'} eq 'on')
{
if (@groups)
{
print <<END
		<div>
			<input type='hidden' name='ACTION' value='submit'>
END
;
if (($is_supervisor) && ((defined($proxysettings{'SUPERVISOR_PASSWORD'})) && (!($proxysettings{'SUPERVISOR_PASSWORD'} eq ''))))
{
print <<END
			<label class='password'>
				@{[ _('Supervisor Password:') ]}
				<input type='password' name='PASSWORD' size='15'>
			</label>
END
;
}
	foreach (@groups) {
		my $html_group = &Header::escape($_);
		my $status = ((defined($acl{$_})) && ($acl{$_} eq 'on')) ? "denied" : "allowed";

		print "\t\t\t<div class='group@{[ $is_supervisor ? ' supervisor' : '' ]}'>\n";
		print "\t\t\t\t<span class='$status'>$html_group</span>\n";
		if ($is_supervisor)
		{
			if ($status eq "denied")
			{
				print "\t\t\t\t<span class='action'><input type='submit' name='$html_group' value=' @{[ _('Allow') ]} '></span>\n";
			} else {
				print "\t\t\t\t<span class='action'><input type='submit' name='$html_group' value=' @{[ _('Deny') ]} '></span>\n";
			}
			print "\t\t\t\t<span class='marker $status'></span>\n";
		}
		print "\t\t\t</div>\n";
	}

print <<END
		</div>
END
;
} else {
	print "\t\t<div class='message'>@{[ _('There are no access groups available') ]}</div>\n";
}
} else {
	print "\t\t<div class='message'>@{[ _('The management interface has been disabled by the administrator') ]}</div>\n";
}

print <<END
	</div>

	<div class='foot'>
		<a href='http://www.advproxy.net' target='_blank'>Advanced Proxy</a> running on
		<a href='http://www.ipfire.org' target='_blank'>IPFire</a>
	</div>
</div>

</form>

</body>

</html>
END
;

# -------------------------------------------------------------------

sub read_acl_groups
{
	undef(%acl);
	my @aclgroups = &General::read_file($acl_src_noaccess_ips);
	foreach (@aclgroups)
	{
		if (/^\#/)
		{
			s/^\# //;
			$acl{$_}='on';
		}
	}
}

# -------------------------------------------------------------------

sub read_all_groups
{
	my $grpstr;

	@group_defs = &General::read_file($group_def_file);

	undef(@groups);
	foreach (@group_defs)
	{
		if (/^\s*\[.*\]\s*$/)
		{
			$grpstr=$_;
			$grpstr =~ s/^\s*\[\s*//;
			$grpstr =~ s/\s*\]\s*$//;
			push(@groups,$grpstr);
		}
	}
}

# -------------------------------------------------------------------

sub write_acl
{
	my $is_blocked=0;
	my @ips = ();
	my @macs = ();

	foreach (@group_defs)
	{
		if (/^\s*\[.*\]\s*$/)
		{
			s/^\s*\[\s*//;
			s/\s*\]\s*$//;
			if ((defined($acl{$_})) && ($acl{$_} eq 'on'))
			{
				push(@ips, "# $_\n");
				push(@macs, "# $_\n");
				$is_blocked=1;
			} else { $is_blocked=0; }
		} elsif (($is_blocked) && ($_))
		{
			s/^\s+//g; s/\s+$//g;
			&Network::valid_mac($_) ? push(@macs, "$_\n") : push(@ips, "$_\n");
		}
	}

	&General::write_file($acl_src_noaccess_ips, @ips);
	&General::write_file($acl_src_noaccess_mac, @macs);
}

# -------------------------------------------------------------------
