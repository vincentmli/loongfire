#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2007-2025  IPFire Team  <info@ipfire.org>                     #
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

use CGI qw(param);

require '/var/ipfire/general-functions.pl';

my %cgiparams;
my %mainsettings;
my %proxysettings;

$proxysettings{'NCSA_MIN_PASS_LEN'} = 6;

### Initialize environment
&General::readhash("${General::swroot}/main/settings", \%mainsettings) if (-e "${General::swroot}/main/settings");
&General::readhash("${General::swroot}/proxy/advanced/settings", \%proxysettings) if (-e "${General::swroot}/proxy/advanced/settings");

### Initialize language
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";

use UI::Validate;

my $userdb = "$General::swroot/proxy/advanced/ncsa/passwd";

&General::readhash("$General::swroot/ethernet/settings", \%netsettings) if (-e "$General::swroot/ethernet/settings");

my $success = 0;

&Header::getcgihash(\%cgiparams);

if ($cgiparams{'SUBMIT'} eq _('Change Password'))
{
	my @rules = (
		"USERNAME" => { required => 1, message => _('Username cannot be empty') },
		map { $_ => { required => 1, message => _('Password cannot be empty') } }
			('OLD_PASSWORD', 'NEW_PASSWORD_1', 'NEW_PASSWORD_2'),
	);

	($errormessage) = &UI::Validate::check(\%cgiparams, \@rules);
	goto ERROR if ($errormessage);

	if (!($cgiparams{'NEW_PASSWORD_1'} eq $cgiparams{'NEW_PASSWORD_2'}))
	{
		$errormessage = _('Passwords don\'t match');
		&UI::Validate::mark('NEW_PASSWORD_1', 'NEW_PASSWORD_2');
		goto ERROR;
	}
	if (length($cgiparams{'NEW_PASSWORD_1'}) < $proxysettings{'NCSA_MIN_PASS_LEN'})
	{
		$errormessage = sprintf(_('Password must have at least %d characters'), $proxysettings{'NCSA_MIN_PASS_LEN'});
		&UI::Validate::mark('NEW_PASSWORD_1');
		goto ERROR;
	}

	# If the htpasswd verification status is 0 then update the database
	# otherwise respond with an error message.
	if (&General::system("/usr/bin/htpasswd", "-bv", "$userdb", "$cgiparams{'USERNAME'}", "$cgiparams{'OLD_PASSWORD'}") != 0) {
		$errormessage = _('Error in Username and/or Password');
		&UI::Validate::mark('USERNAME', 'OLD_PASSWORD');
		goto ERROR;
	} else {
		&General::system("/usr/bin/htpasswd", "-bB", "-C 10", "$userdb", "$cgiparams{'USERNAME'}", "$cgiparams{'NEW_PASSWORD_1'}");
	}

	$success = 1;
	undef %cgiparams;
}

ERROR:

print "Pragma: no-cache\n";
print "Cache-control: no-cache\n";
print "Connection: close\n";
print "Content-type: text/html\n\n";

print <<END
<html>
<head>
<meta http-equiv="Content-Type" content="text/html; charset=UTF-8"/>
<title></title>
<link href="@{[ &Header::asset("css/ipfire.css") ]}" rel="stylesheet" type="text/css" />
</head>

<body class="chpasswd">

<form method='post' action='$ENV{'SCRIPT_NAME'}'>
@{[ &Header::csrf_field() ]}

<div class="panel">
	<div class="title">@{[ _('C h a n g e &nbsp; w e b &nbsp; a c c e s s &nbsp; p a s s w o r d') ]}</div>
	<div>
		<table class="fields">
			<tr>
				<th scope="row">@{[ _('Username:') ]}</th>
				<td><input type="text" name="USERNAME" value="@{[ &Header::escape($cgiparams{'USERNAME'}) ]}" size="30"@{[ &UI::Validate::invalid('USERNAME') ? " class=\"is-invalid\" aria-invalid=\"true\"" : "" ]}></td>
			</tr>
			<tr>
				<th scope="row">@{[ _('Current Password:') ]}</th>
				<td><input type="password" name="OLD_PASSWORD" value="@{[ &Header::escape($cgiparams{'OLD_PASSWORD'}) ]}" size="30"@{[ &UI::Validate::invalid('OLD_PASSWORD') ? " class=\"is-invalid\" aria-invalid=\"true\"" : "" ]}></td>
			</tr>
			<tr>
				<th scope="row">@{[ _('New Password:') ]}</th>
				<td><input type="password" name="NEW_PASSWORD_1" value="@{[ &Header::escape($cgiparams{'NEW_PASSWORD_1'}) ]}" size="30"@{[ &UI::Validate::invalid('NEW_PASSWORD_1') ? " class=\"is-invalid\" aria-invalid=\"true\"" : "" ]}></td>
			</tr>
			<tr>
				<th scope="row">@{[ _('New Password (confirm):') ]}</th>
				<td><input type="password" name="NEW_PASSWORD_2" value="@{[ &Header::escape($cgiparams{'NEW_PASSWORD_2'}) ]}" size="30"@{[ &UI::Validate::invalid('NEW_PASSWORD_2') ? " class=\"is-invalid\" aria-invalid=\"true\"" : "" ]}></td>
			</tr>
		</table>

		<p class="action"><input type='submit' name='SUBMIT' value="@{[ _('Change Password') ]}"></p>
	</div>
END
;

if ($errormessage)
{
	print <<END
	<div class="error"><strong>@{[ _('E R R O R :') ]}</strong> $errormessage</div>
END
;
}

if ($success)
{
	print <<END
	<div class="success"><strong>@{[ _('S U C C E S S :') ]}</strong> @{[ _('Password for Web Access Successfully Changed') ]}</div>
END
;
}

print <<END
</div>

</form>

</body>

</html>
END
;

# -------------------------------------------------------------------
