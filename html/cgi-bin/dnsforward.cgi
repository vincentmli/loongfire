#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2013  IPFire Development Team                                 #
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

#workaround to suppress a warning when a variable is used only once
my @dummy = ( ${Header::colouryellow} );
undef (@dummy);

my %cgiparams=();
my %checked=();
my %selected=();
my $errormessage = '';
my $filename = "${General::swroot}/dnsforward/config";
my $changed = 'no';

my %color = ();
my %mainsettings = ();
&General::readhash("${General::swroot}/main/settings", \%mainsettings);
&General::readhash("/srv/web/ipfire/html/themes/ipfire/include/colors.txt", \%color);

&Header::showhttpheaders();

$cgiparams{'ENABLED'} = 'off';
$cgiparams{'ACTION'} = '';
$cgiparams{'ZONE'} = '';
$cgiparams{'FORWARD_SERVERS'} = '';
$cgiparams{'REMARK'} ='';
$cgiparams{'DISABLE_DNSSEC'} = 'off';
&Header::getcgihash(\%cgiparams);
open(FILE, $filename) or die 'Unable to open config file.';
my @current = <FILE>;
close(FILE);

###
# Add / Edit entries.
#
if ($cgiparams{'ACTION'} eq _('Add'))
{
	# Check if the entered domainname is valid.
	unless (&Network::check_domainname($cgiparams{'ZONE'})) {
		$errormessage = _('Invalid domain name.');
	}

	my @forward_servers = split(/\,/, $cgiparams{'FORWARD_SERVERS'});
	foreach my $forward_server (@forward_servers) {
		# Check if the settings for the forward server are valid.
		unless(&Network::check_ip_address($forward_server)) {
			$errormessage = "@{[ _('Invalid IP Address:') ]} $forward_server";
			last;
		}
	}

	if ($cgiparams{'DISABLE_DNSSEC'} !~ /^(on|off)?$/) {
		$errormessage = _('Invalid Input');
	}

	# Go further if there was no error.
	if ( ! $errormessage)
	{
		# Save servers separated by |
		$cgiparams{'FORWARD_SERVERS'} = join("|", @forward_servers);

	    # Check if a remark has been entered.
	    $cgiparams{'REMARK'} = &Header::escape($cgiparams{'REMARK'});

		# Set to off if not enabled
		if (!$cgiparams{'DISABLE_DNSSEC'}) {
			$cgiparams{'DISABLE_DNSSEC'} = "off";
		}

		# Check if we want to edit an existing or add a new entry.
		if($cgiparams{'EDITING'} eq 'no') {
			open(FILE,">>$filename") or die 'Unable to open config file.';
			flock FILE, 2;
			print FILE "$cgiparams{'ENABLED'},$cgiparams{'ZONE'},$cgiparams{'FORWARD_SERVERS'},$cgiparams{'REMARK'},$cgiparams{'DISABLE_DNSSEC'}\n";
		} else {
			open(FILE, ">$filename") or die 'Unable to open config file.';
			flock FILE, 2;
			my $id = 0;
			foreach my $line (@current)
			{
				$id++;
				if ($cgiparams{'EDITING'} eq $id) {
					print FILE "$cgiparams{'ENABLED'},$cgiparams{'ZONE'},$cgiparams{'FORWARD_SERVERS'},$cgiparams{'REMARK'},$cgiparams{'DISABLE_DNSSEC'}\n";
				} else { print FILE "$line"; }
			}
		}
		close(FILE);
		undef %cgiparams;
		$changed = 'yes';
	} else {
		# stay on edit mode if an error occur
		if ($cgiparams{'EDITING'} ne 'no')
		{
			$cgiparams{'ACTION'} = _('Edit');
			$cgiparams{'ID'} = $cgiparams{'EDITING'};
		}
	}

	# Reload DNS
	&General::system_background("/usr/local/bin/dnsctrl", "reload");
}

###
# Remove existing entries.
#
if ($cgiparams{'ACTION'} eq _('Remove'))
{
	my $id = 0;
	open(FILE, ">$filename") or die 'Unable to open config file.';
	flock FILE, 2;
	foreach my $line (@current)
	{
		$id++;
		unless ($cgiparams{'ID'} eq $id) { print FILE "$line"; }
	}
	close(FILE);

	# Reload DNS
	&General::system_background("/usr/local/bin/dnsctrl", "reload");
}

###
# Toggle Enable/Disable for entries.
#
if ($cgiparams{'ACTION'} eq _('Enable or Disable'))
{
	open(FILE, ">$filename") or die 'Unable to open config file.';
	flock FILE, 2;
	my $id = 0;
	foreach my $line (@current)
	{
		$id++;
		unless ($cgiparams{'ID'} eq $id) { print FILE "$line"; }
		else
		{
			chomp($line);
			my @temp = split(/\,/,$line);

			$temp[0] = $cgiparams{'ENABLE'};

			print FILE join(",", @temp) . "\n";
		}
	}
	close(FILE);

	# Reload DNS
	&General::system_background("/usr/local/bin/dnsctrl", "reload");
}

###
# Read items for edit mode.
#
if ($cgiparams{'ACTION'} eq _('Edit'))
{
	my $id = 0;
	foreach my $line (@current)
	{
		$id++;
		if ($cgiparams{'ID'} eq $id)
		{
			chomp($line);
			my @temp = split(/\,/,$line);
			$cgiparams{'ENABLED'} = $temp[0];
			$cgiparams{'ZONE'} = $temp[1];
			$cgiparams{'FORWARD_SERVERS'} = join(",", split(/\|/, $temp[2]));
			$cgiparams{'REMARK'} = $temp[3];
			$cgiparams{'DISABLE_DNSSEC'} = ($temp[4] eq "on") ? "on" : "off";
		}
	}
}

$checked{'ENABLED'}{'off'} = '';
$checked{'ENABLED'}{'on'} = '';
$checked{'ENABLED'}{$cgiparams{'ENABLED'}} = "checked='checked'";

$checked{'DISABLE_DNSSEC'}{'off'} = '';
$checked{'DISABLE_DNSSEC'}{'on'} = '';
$checked{'DISABLE_DNSSEC'}{$cgiparams{'DISABLE_DNSSEC'}} = "checked='checked'";

&Header::openpage(_('DNS Forward Configuration'), 1, '');

&Header::openbigbox('100%', 'left', '', $errormessage);

###
# Error messages layout.
#
if ($errormessage) {
	&Header::openbox('100%', 'left', _('Error Messages'));
	print "<class name='base'>$errormessage\n";
	print "&nbsp;</class>\n";
	&Header::closebox();
}

print "<form method='post' action='$ENV{'SCRIPT_NAME'}'>\n";

my $buttontext = _('Add');
if ($cgiparams{'ACTION'} eq _('Edit')) {
	&Header::openbox('100%', 'left', _('Edit an Existing Entry'));
	$buttontext = _('Update');
} else {
	&Header::openbox('100%', 'left', _('Add a New Entry'));
}

###
# Content of the main page.
#
print <<END
<table width='100%'>
	<tr>
		<td width='20%' class='base'>@{[ _('Zone:') ]}&nbsp;<img src='/blob.gif' alt='*' /></td>
		<td><input type='text' name='ZONE' value='$cgiparams{'ZONE'}' size='24' /></td>
		<td width='30%' class='base'>@{[ _('Enabled:') ]}<input type='checkbox' name='ENABLED' $checked{'ENABLED'}{'on'} /></td>
	</tr>

	<tr>
		<td width='20%' class='base'>@{[ _('Nameservers:') ]}&nbsp;<img src='/blob.gif' alt='*' /></td>
		<td><input type='text' name='FORWARD_SERVERS' value='$cgiparams{'FORWARD_SERVERS'}' size='24' /></td>
	</tr>
</table>

<table width='100%'>
	<tr>
		<td width ='20%' class='base'>@{[ _('Remark:') ]}</td>
		<td><input type='text' name='REMARK' value='$cgiparams{'REMARK'}' size='40' maxlength='50' /></td>
	</tr>
	<tr>
		<td width ='20%' class='base'>@{[ _('Disable DNSSEC (dangerous):') ]}</td>
		<td><input type='checkbox' name='DISABLE_DNSSEC' $checked{'DISABLE_DNSSEC'}{'on'} /></td>
	</tr>
</table>
<br>
<hr>

<table width='100%'>
	<tr>
		<td class='base' width='55%'><img src='/blob.gif' alt ='*' align='top' />&nbsp;@{[ _('Required Field') ]}</td>
		<td width='40%' align='right'>
			<input type='hidden' name='ACTION' value='@{[ _('Add') ]}' />
			<input type='submit' name='SUBMIT' value='$buttontext' />
		</td>
	</tr>
</table>
END
;
if ($cgiparams{'ACTION'} eq _('Edit')) {
	print "<input type='hidden' name='EDITING' value='$cgiparams{'ID'}' />\n";
} else {
	print "<input type='hidden' name='EDITING' value='no' />\n";
}

&Header::closebox();
print "</form>\n";

###
# Existing rules.
#
&Header::openbox('100%', 'left', _('Current Entries'));
print <<END
<table width='100%' class='tbl'>
	<tr>
		<th width='35%' class='boldbase' align='center'><b>@{[ _('Zone') ]}</b></th>
		<th width='30%' class='boldbase' align='center'><b>@{[ _('Nameservers') ]}</b></th>
		<th width='30%' class='boldbase' align='center'><b>@{[ _('Remark') ]}</b></th>
		<th width='5%' class='boldbase' colspan='3' align='center'><b>@{[ _('Action') ]}</b></th>
	</tr>
END
;

# If something has happened re-read config
if($cgiparams{'ACTION'} ne '' or $changed ne 'no')
{
	open(FILE, $filename) or die 'Unable to open config file.';
	@current = <FILE>;
	close(FILE);
}

###
# Re-read entries and highlight selected item for editing.
#
my $id = 0;
my $col="";
foreach my $line (@current)
{
	$id++;
	chomp($line);
	my @temp = split(/\,/,$line);
	my $toggle = '';
	my $gif = '';
	my $gdesc = '';
	my $toggle = '';
	my $notice = "";

	# Format lists of servers
	my $servers = join(", ", split(/\|/, $temp[2]));

	my $disable_dnssec = $temp[4];

	if($cgiparams{'ACTION'} eq _('Edit') && $cgiparams{'ID'} eq $id) {
		print "<tr>";
		$col="bgcolor='${Header::colouryellow}'"; }
	elsif ($disable_dnssec eq 'on') {
		print "<tr>";
		$col="bgcolor='${Header::colourred}' style='color: black'"; }
	elsif ($id % 2) {
		print "<tr>";
		$col="bgcolor='$color{'color22'}'"; }
	else {
		print "<tr>";
		$col="bgcolor='$color{'color20'}'"; }

	if ($temp[0] eq 'on') { $gif='on.gif'; $toggle='off'; $gdesc=_('Enabled (click to disable)');}
	else { $gif='off.gif'; $toggle='on'; $gdesc=_('Disabled (click to enable)'); }

	if ($disable_dnssec eq "on") {
		$notice = _('(DNSSEC disabled)');
	}

###
# Display edit page.
#
print <<END
	<td align='center' $col>$temp[1] $notice</td>
	<td align='center' $col>$servers</td>
	<td align='center' $col>$temp[3]</td>
	<td align='center' $col>
		<form method='post' name='frma$id' action='$ENV{'SCRIPT_NAME'}'>
			<input type='image' name='@{[ _('Enable or Disable') ]}' src='/images/$gif' title='$gdesc' alt='$gdesc' />
			<input type='hidden' name='ID' value='$id' />
			<input type='hidden' name='ENABLE' value='$toggle' />
			<input type='hidden' name='ACTION' value='@{[ _('Enable or Disable') ]}' />
		</form>
	</td>
	<td align='center' $col>
		<form method='post' name='frmb$id' action='$ENV{'SCRIPT_NAME'}'>
			<input type='image' name='@{[ _('Edit') ]}' src='/images/edit.gif' title='@{[ _('Edit') ]}' alt='@{[ _('Edit') ]}' />
			<input type='hidden' name='ID' value='$id' />
			<input type='hidden' name='ACTION' value='@{[ _('Edit') ]}' />
		</form>
	</td>
	<td align='center' $col>
		<form method='post' name='frmc$id' action='$ENV{'SCRIPT_NAME'}'>
			<input type='image' name='@{[ _('Remove') ]}' src='/images/delete.gif' title='@{[ _('Remove') ]}' alt='@{[ _('Remove') ]}' />
			<input type='hidden' name='ID' value='$id' />
			<input type='hidden' name='ACTION' value='@{[ _('Remove') ]}' />
		</form>
	</td>
</tr>
END
	;
}
print "</table>\n";

###
# Print the legend at the bottom if there are any configured entries.
#
# Check if the file size is zero - no existing entries.
if ( ! -z "$filename") {
print <<END
<table>
	<tr>
		<td class='boldbase'>&nbsp; <b>@{[ _('Legend:') ]}</b></td>
		<td>&nbsp; <img src='/images/on.gif' alt='@{[ _('Enabled (click to disable)') ]}' /></td>
		<td class='base'>@{[ _('Enabled (click to disable)') ]}</td>
		<td>&nbsp; &nbsp; <img src='/images/off.gif' alt='@{[ _('Disabled (click to enable)') ]}' /></td>
		<td class='base'>@{[ _('Disabled (click to enable)') ]}</td>
		<td>&nbsp; &nbsp; <img src='/images/edit.gif' alt='@{[ _('Edit') ]}' /></td>
		<td class='base'>@{[ _('Edit') ]}</td>
		<td>&nbsp; &nbsp; <img src='/images/delete.gif' alt='@{[ _('Remove') ]}' /></td>
		<td class='base'>@{[ _('Remove') ]}</td>
		<td>&nbsp; &nbsp; <span style="background-color: $Header::colourred">&nbsp; &nbsp;</span></td>
		<td class='base'>@{[ _('DNSSEC Validation is disabled') ]}</td>
	</tr>
</table>
END
;
}

&Header::closebox();

&Header::closebigbox();

&Header::closepage();
