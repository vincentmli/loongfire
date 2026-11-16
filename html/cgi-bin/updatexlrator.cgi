#!/usr/bin/perl
#
# This code is distributed under the terms of the GPL
#
# (c) 2006-2008 marco.s - http://update-accelerator.advproxy.net
#
# Portions (c) 2008 by dotzball - http://www.blockouttraffic.de
#
# $Id: updatexlrator.cgi,v 2.1.0 2008/07/16 00:00:00 marco.s Exp $
#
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
#
# Changelog:
# 2012-10-27: nightshift - Bugfix regarding showing wrong vendor icon while Download of new Updates
# 2012-10-27: nightshift - Optimizing logic of check for vendor icons
#

use strict;

# enable only the following on debugging purpose
#use warnings; no warnings 'once';# 'redefine', 'uninitialized';
#use CGI::Carp 'fatalsToBrowser';

use IO::Socket;

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";

my %color = ();
my %checked=();
my %selected=();
my %netsettings=();
my %mainsettings=();
my %proxysettings=();
my %xlratorsettings=();
my %dlinfo=();
my $id=0;
my @dfdata=();
my $dfstr='';
my @updatelist=();
my @sources=();
my $sourceurl='';
my $vendorid='';
my $uuid='';
my $status=0;
my $updatefile='';
my $shortname='';
my $time='';
my $filesize=0;
my $filedate='';
my $lastaccess='';
my $lastcheck='';
my $cachedtraffic=0;
my @requests=();
my $data='';
my $counts=0;
my $numfiles=0;
my $cachehits=0;
my $efficiency='0.0';
my @vendors=();
my %vendorstats=();

my $repository = "/var/updatecache/";
my $webhome = "/srv/web/ipfire/html";
my $hintcolour = '#FFFFCC';
my $colourgray = '#808080';

my $sfUnknown='0';
my $sfOk='1';
my $sfOutdated='2';
my $sfNoSource='3';

my $not_accessed_last='';

my $errormessage='';

my @repositorylist=();
my @repositoryfiles=();
my @downloadlist=();
my @downloadfiles=();

my @metadata=();

&General::readhash("${General::swroot}/ethernet/settings", \%netsettings);
&General::readhash("${General::swroot}/main/settings", \%mainsettings);
&General::readhash("${General::swroot}/proxy/settings", \%proxysettings);
&General::readhash("/srv/web/ipfire/html/themes/ipfire/include/colors.txt", \%color);

$xlratorsettings{'ACTION'} = '';
$xlratorsettings{'ENABLE_LOG'} = 'off';
$xlratorsettings{'PASSIVE_MODE'} = 'off';
$xlratorsettings{'MAX_DISK_USAGE'} = '75';
$xlratorsettings{'LOW_DOWNLOAD_PRIORITY'} = 'off';
$xlratorsettings{'MAX_DOWNLOAD_RATE'} = '';
$xlratorsettings{'ENABLE_AUTOCHECK'} = 'off';
$xlratorsettings{'FULL_AUTOSYNC'} = 'off';
$xlratorsettings{'NOT_ACCESSED_LAST'} = 'month1';
$xlratorsettings{'REMOVE_NOSOURCE'} = 'off';
$xlratorsettings{'REMOVE_OUTDATED'} = 'off';
$xlratorsettings{'REMOVE_OBSOLETE'} = 'off';

&Header::getcgihash(\%xlratorsettings);

$xlratorsettings{'EXTENDED_GUI'} = '';

if ($xlratorsettings{'ACTION'} eq "@{[ _('Statistics') ]} >>")
{
	$xlratorsettings{'EXTENDED_GUI'} = 'statistics';
}

if ($xlratorsettings{'ACTION'} eq "@{[ _('Maintenance') ]} >>")
{
	$xlratorsettings{'EXTENDED_GUI'} = 'maintenance';
}

if ($xlratorsettings{'ACTION'} eq _('Purge'))
{
	$xlratorsettings{'EXTENDED_GUI'} = 'maintenance';

	if (($xlratorsettings{'REMOVE_OBSOLETE'} eq 'on') || ($xlratorsettings{'REMOVE_NOSOURCE'} eq 'on') || ($xlratorsettings{'REMOVE_OUTDATED'} eq 'on'))
	{
		undef (@sources);
		undef @repositoryfiles;
		foreach (<$repository/*>)
		{
			if (-d $_)
			{
				unless (/^$repository\/download$/) { push(@sources,$_); }
			}
		}

		foreach (@sources)
		{
			@updatelist=<$_/*>;
			$vendorid = substr($_,rindex($_,"/")+1);
			foreach(@updatelist)
			{
				$uuid = substr($_,rindex($_,"/")+1);
				if (-e "$_/source.url")
				{
					open (FILE,"$_/source.url");
					$sourceurl=<FILE>;
					close FILE;
					chomp($sourceurl);
					$updatefile = substr($sourceurl,rindex($sourceurl,'/')+1,length($sourceurl));
					$updatefile = "$vendorid/$uuid/$updatefile";
					push(@repositoryfiles,$updatefile);
				}
			}
		}

		foreach (@repositoryfiles)
		{
			($vendorid,$uuid,$updatefile) = split('/');

			if (-e "$repository/$vendorid/$uuid/status")
			{
				open (FILE,"$repository/$vendorid/$uuid/status");
				@metadata = <FILE>;
				close FILE;
				chomp(@metadata);
				$status = $metadata[-1];
			}

			if (-e "$repository/$vendorid/$uuid/access.log")
			{
				open (FILE,"$repository/$vendorid/$uuid/access.log");
				@metadata = <FILE>;
				close FILE;
				chomp(@metadata);
				$lastaccess = $metadata[-1];
			}

			if (($xlratorsettings{'REMOVE_NOSOURCE'} eq 'on') && ($status == $sfNoSource))
			{
				if (-e "$repository/$vendorid/$uuid/$updatefile") { &General::system("rm", "-r", "$repository/$vendorid/$uuid"); }
			}
			if (($xlratorsettings{'REMOVE_OUTDATED'} eq 'on') && ($status == $sfOutdated))
			{
				if (-e "$repository/$vendorid/$uuid/$updatefile") { &General::system("rm", "-r", "$repository/$vendorid/$uuid"); }
			}
			if ($xlratorsettings{'REMOVE_OBSOLETE'} eq 'on')
			{
				if (($xlratorsettings{'NOT_ACCESSED_LAST'} eq 'week') && ($lastaccess < (time - 604800)))
				{
					if (-e "$repository/$vendorid/$uuid/$updatefile") { &General::system("rm", "-r", "$repository/$vendorid/$uuid"); }
				}
				if (($xlratorsettings{'NOT_ACCESSED_LAST'} eq 'month1') && ($lastaccess < (time - 2505600)))
				{
					if (-e "$repository/$vendorid/$uuid/$updatefile") { &General::system("rm", "-r", "$repository/$vendorid/$uuid"); }
				}
				if (($xlratorsettings{'NOT_ACCESSED_LAST'} eq 'month3') && ($lastaccess < (time - 7516800)))
				{
					if (-e "$repository/$vendorid/$uuid/$updatefile") { &General::system("rm", "-r", "$repository/$vendorid/$uuid"); }
				}
				if (($xlratorsettings{'NOT_ACCESSED_LAST'} eq 'month6') && ($lastaccess < (time - 15033600)))
				{
					if (-e "$repository/$vendorid/$uuid/$updatefile") { &General::system("rm", "-r", "$repository/$vendorid/$uuid"); }
				}
				if (($xlratorsettings{'NOT_ACCESSED_LAST'} eq 'year') && ($lastaccess < (time - 31536000)))
				{
					if (-e "$repository/$vendorid/$uuid/$updatefile") { &General::system("rm", "-r", "$repository/$vendorid/$uuid"); }
				}
			}
		}
	}
}

if ($xlratorsettings{'ACTION'} eq _('Save'))
{
	if (!($xlratorsettings{'MAX_DISK_USAGE'} =~ /^\d+$/) || ($xlratorsettings{'MAX_DISK_USAGE'} < 1) || ($xlratorsettings{'MAX_DISK_USAGE'} > 100))
	{
		$errormessage = _('Invalid Value for Max. Disk Usage');
		goto ERROR;
	}
	if (($xlratorsettings{'MAX_DOWNLOAD_RATE'} ne '') && ((!($xlratorsettings{'MAX_DOWNLOAD_RATE'} =~ /^\d+$/)) || ($xlratorsettings{'MAX_DOWNLOAD_RATE'} < 1)))
	{
		$errormessage = _('Invalid Value for Max. Download Rate');
		goto ERROR;
	}

	&savesettings;
}

if ($xlratorsettings{'ACTION'} eq _('Save and Restart'))
{
	if (!($xlratorsettings{'MAX_DISK_USAGE'} =~ /^\d+$/) || ($xlratorsettings{'MAX_DISK_USAGE'} < 1) || ($xlratorsettings{'MAX_DISK_USAGE'} > 100))
	{
		$errormessage = _('Invalid Value for Max. Disk Usage');
		goto ERROR;
	}
	if (($xlratorsettings{'MAX_DOWNLOAD_RATE'} ne '') && ((!($xlratorsettings{'MAX_DOWNLOAD_RATE'} =~ /^\d+$/)) || ($xlratorsettings{'MAX_DOWNLOAD_RATE'} < 1)))
	{
		$errormessage = _('Invalid Value for Max. Download Rate');
		goto ERROR;
	}
	if ((!(-e "${General::swroot}/proxy/enable")) && (!(-e "${General::swroot}/proxy/enable_blue")))
	{
		$errormessage = _('Web proxy service must be enabled to use Update Accelerator');
		goto ERROR;
	}
	if (!($proxysettings{'ENABLE_UPDXLRATOR'} eq 'on'))
	{
		$errormessage = _('Update Accelerator is not enabled on the web proxy page');
		goto ERROR;
	}

	&savesettings;

	&General::system('/usr/local/bin/squidctrl', 'restart');
}

if ($xlratorsettings{'ACTION'} eq _('Remove From Cache'))
{
	$xlratorsettings{'EXTENDED_GUI'} = 'maintenance';

	$updatefile = $xlratorsettings{'ID'};

	unless ($updatefile =~ /^download\//)
	{
		($vendorid,$uuid,$updatefile) = split('/',$updatefile);
		if (-e "$repository/$vendorid/$uuid/$updatefile") { &General::system("rm", "-r", "$repository/$vendorid/$uuid"); }
	}
}

if (($xlratorsettings{'ACTION'} eq _('Cancel Download')) || ($xlratorsettings{'ACTION'} eq _('Remove From Cache')))
{
	$updatefile = $xlratorsettings{'ID'};

	if ($updatefile =~ /^download\//)
	{
		($uuid,$vendorid,$updatefile) = split('/',$updatefile);

		if (-e "$repository/download/$vendorid/$updatefile.info")
		{
			&General::readhash("$repository/download/$vendorid/$updatefile.info", \%dlinfo);

			$id = &getPID("\\s${General::swroot}/updatexlrator/bin/download\\s.*\\s".quotemeta($dlinfo{'SRCURL'})."\\s\\d\\s\\d\$");
			if ($id) { &General::system("/bin/kill", "-9", "$id"); }
			$id = &getPID("\\s/usr/bin/wget\\s.*\\s".quotemeta($dlinfo{'SRCURL'})."\$");
			if ($id) { &General::system("/bin/kill", "-9", "$id"); }

			&General::system("rm", "$repository/download/$vendorid/$updatefile.info");
		}

		if (-e "$repository/download/$vendorid/$updatefile")
		{
			&General::system("rm", "$repository/download/$vendorid/$updatefile");
		}
	}

}

$not_accessed_last =  $xlratorsettings{'NOT_ACCESSED_LAST'};
undef($xlratorsettings{'NOT_ACCESSED_LAST'});

if (-e "${General::swroot}/updatexlrator/settings")
{
	&General::readhash("${General::swroot}/updatexlrator/settings", \%xlratorsettings);
}

if ($xlratorsettings{'NOT_ACCESSED_LAST'} eq '')
{
	$xlratorsettings{'NOT_ACCESSED_LAST'} = $not_accessed_last;
}

ERROR:

$checked{'ENABLE_LOG'}{'off'} = '';
$checked{'ENABLE_LOG'}{'on'} = '';
$checked{'ENABLE_LOG'}{$xlratorsettings{'ENABLE_LOG'}} = "checked='checked'";
$checked{'PASSIVE_MODE'}{'off'} = '';
$checked{'PASSIVE_MODE'}{'on'} = '';
$checked{'PASSIVE_MODE'}{$xlratorsettings{'PASSIVE_MODE'}} = "checked='checked'";
$checked{'LOW_DOWNLOAD_PRIORITY'}{'off'} = '';
$checked{'LOW_DOWNLOAD_PRIORITY'}{'on'} = '';
$checked{'LOW_DOWNLOAD_PRIORITY'}{$xlratorsettings{'LOW_DOWNLOAD_PRIORITY'}} = "checked='checked'";
$checked{'ENABLE_AUTOCHECK'}{'off'} = '';
$checked{'ENABLE_AUTOCHECK'}{'on'} = '';
$checked{'ENABLE_AUTOCHECK'}{$xlratorsettings{'ENABLE_AUTOCHECK'}} = "checked='checked'";
$checked{'FULL_AUTOSYNC'}{'off'} = '';
$checked{'FULL_AUTOSYNC'}{'on'} = '';
$checked{'FULL_AUTOSYNC'}{$xlratorsettings{'FULL_AUTOSYNC'}} = "checked='checked'";
$checked{'REMOVE_NOSOURCE'}{'off'} = '';
$checked{'REMOVE_NOSOURCE'}{'on'} = '';
$checked{'REMOVE_NOSOURCE'}{$xlratorsettings{'REMOVE_NOSOURCE'}} = "checked='checked'";
$checked{'REMOVE_OUTDATED'}{'off'} = '';
$checked{'REMOVE_OUTDATED'}{'on'} = '';
$checked{'REMOVE_OUTDATED'}{$xlratorsettings{'REMOVE_OUTDATED'}} = "checked='checked'";
$checked{'REMOVE_OBSOLETE'}{'off'} = '';
$checked{'REMOVE_OBSOLETE'}{'on'} = '';
$checked{'REMOVE_OBSOLETE'}{$xlratorsettings{'REMOVE_OBSOLETE'}} = "checked='checked'";


$selected{'AUTOCHECK_SCHEDULE'}{'daily'} = '';
$selected{'AUTOCHECK_SCHEDULE'}{'weekly'} = '';
$selected{'AUTOCHECK_SCHEDULE'}{'monthly'} = '';
$selected{'AUTOCHECK_SCHEDULE'}{$xlratorsettings{'AUTOCHECK_SCHEDULE'}} = "selected='selected'";

$selected{'NOT_ACCESSED_LAST'}{'week'} = '';
$selected{'NOT_ACCESSED_LAST'}{'month1'} = '';
$selected{'NOT_ACCESSED_LAST'}{'month3'} = '';
$selected{'NOT_ACCESSED_LAST'}{'month6'} = '';
$selected{'NOT_ACCESSED_LAST'}{'year'} = '';
$selected{'NOT_ACCESSED_LAST'}{$xlratorsettings{'NOT_ACCESSED_LAST'}} = "selected='selected'";

# ----------------------------------------------------
#    Settings dialog
# ----------------------------------------------------

&Header::showhttpheaders();

&Header::openpage(_('Update Accelerator Configuration'), 1, $Header::extraHead);

&Header::openbigbox('100%', 'left', '', $errormessage);

if ($errormessage) {
	&Header::openbox('100%', 'left', _('Error Messages'));
	print "<font class='base'>$errormessage&nbsp;</font>\n";
	&Header::closebox();
}

print "<form method='post' action='$ENV{'SCRIPT_NAME'}' enctype='multipart/form-data'>\n";

&Header::openbox('100%', 'left', _('Update Accelerator'));

print <<END
<table width='100%'>
<tr>
        <td colspan='4'><b>@{[ _('Common Settings') ]}</b></td>
</tr>
<tr>
	<td class='base' width='25%'>@{[ _('Enable Log:') ]}</td>
	<td class='base' width='20%'><input type='checkbox' name='ENABLE_LOG' $checked{'ENABLE_LOG'}{'on'} /></td>
	<td class='base' width='25%'></td>
	<td class='base' width='30%'></td>
</tr>
<tr>
	<td class='base'>@{[ _('Delivery Only/No Download Mode:') ]}</td>
	<td class='base'><input type='checkbox' name='PASSIVE_MODE' $checked{'PASSIVE_MODE'}{'on'} /></td>
	<td class='base'>@{[ _('Max. Disk Usage:') ]}&nbsp;<img src='/blob.gif' alt='*' /></td>
	<td class='base'><input type='text' name='MAX_DISK_USAGE' value='$xlratorsettings{'MAX_DISK_USAGE'}' size='3' /> %</td>
</tr>
</table>
<hr size='1'>
<table width='100%'>
<tr>
        <td colspan='4'><b>@{[ _('Performance Options') ]}</b></td>
</tr>
<tr>
	<td class='base' width='25%'>@{[ _('Lower CPU Priority for Downloads:') ]}</td>
	<td class='base' width='20%'><input type='checkbox' name='LOW_DOWNLOAD_PRIORITY' $checked{'LOW_DOWNLOAD_PRIORITY'}{'on'} /></td>
	<td class='base' width='25%'>@{[ _('Max. External Download Rate (kbit/s):') ]}</td>
	<td class='base' width='30%'><input type='text' name='MAX_DOWNLOAD_RATE' value='$xlratorsettings{'MAX_DOWNLOAD_RATE'}' size='5' /></td>
</tr>
</table>
<hr size='1'>
<table width='100%'>
<tr>
        <td colspan='4'><b>@{[ _('Source Checkup') ]}</b></td>
</tr>
<tr>
	<td class='base' width='25%'>@{[ _('Enable Automatic Source Checkup:') ]}</td>
	<td class='base' width='20%'><input type='checkbox' name='ENABLE_AUTOCHECK' $checked{'ENABLE_AUTOCHECK'}{'on'} /></td>
	<td class='base' width='25%'>@{[ _('Source Checkup Schedule:') ]}</td>
	<td class='base' width='30%'>
	<select name='AUTOCHECK_SCHEDULE'>
	<option value='daily' $selected{'AUTOCHECK_SCHEDULE'}{'daily'}>@{[ _('Daily') ]}</option>
	<option value='weekly' $selected{'AUTOCHECK_SCHEDULE'}{'weekly'}>@{[ _('Weekly') ]}</option>
	<option value='monthly' $selected{'AUTOCHECK_SCHEDULE'}{'monthly'}>@{[ _('Monthly') ]}</option>
	</select>
	</td>
</tr>
<tr>
	<td class='base'>@{[ _('Replace Outdated Files During Checkup:') ]}</td>
	<td class='base'><input type='checkbox' name='FULL_AUTOSYNC' $checked{'FULL_AUTOSYNC'}{'on'} /></td>
	<td>&nbsp;</td>
	<td>&nbsp;</td>
</tr>
</table>
<hr size='1'>
<table width='100%'>
<tr>
	<td align='center' width='20%'><input type='submit' name='ACTION' value='@{[ _('Save') ]}' /></td>
	<td align='center' width='20%'><input type='submit' name='ACTION' value='@{[ _('Save and Restart') ]}' /></td>
	<td>&nbsp;</td>
END
;

print"	<td align='center' width='20%'><input type='submit' name='ACTION' value='@{[ _('Statistics') ]}";
if ($xlratorsettings{'EXTENDED_GUI'} eq 'statistics') { print " <<' "; } else { print " >>' "; }
print "/></td>\n";

print" 	<td align='center' width='20%'><input type='submit' name='ACTION' value='@{[ _('Maintenance') ]}";
if ($xlratorsettings{'EXTENDED_GUI'} eq 'maintenance') { print " <<' "; } else { print " >>' "; }
print "/></td>\n";

print <<END
</tr>
</table>
END
;

&Header::closebox();

print "</form>\n";

# ----------------------------------------------------
#   List pending downloads - if any
# ----------------------------------------------------

if (($xlratorsettings{'EXTENDED_GUI'} ne 'statistics') && ($xlratorsettings{'EXTENDED_GUI'} ne 'maintenance'))
{
	@downloadlist = <$repository/download/*>;

	undef(@downloadfiles);
	foreach (@downloadlist)
	{
		if (-d)
		{
			my @filelist = <$_/*>;
			$vendorid = substr($_,rindex($_,"/")+1);
			foreach(@filelist)
			{
				next if(/\.info$/);
				$updatefile = substr($_,rindex($_,"/")+1);
				$updatefile .= ":download/$vendorid/$updatefile";
				$updatefile = " ".$updatefile;
				push(@downloadfiles, $updatefile);
			}
		}
	}

	if (@downloadfiles)
	{
		&Header::openbox('100%', 'left', _('Pending Downloads'));

		print <<END
<table>
	<tr><td class='boldbase'><b>@{[ _('Files being downloaded into the local cache') ]}</b></td></tr>
</table>
<table width='100%'>
<colgroup span='3' width='2%'></colgroup>
<colgroup span='1' width='0*'></colgroup>
<colgroup span='3' width='5%'></colgroup>
<colgroup span='1' width='2%'></colgroup>
<tr>
	<td class='base' align='center'>&nbsp;</td>
	<td class='base' align='left' colspan='2'><i>@{[ _('Source') ]}</i></td>
	<td class='base' align='center'><i>@{[ _('Name') ]}</i></td>
	<td class='base' align='center'><i>@{[ _('Size') ]}</i></td>
	<td class='base' align='center'><i>@{[ _('Date') ]}</i></td>
	<td class='base' align='center'><i>@{[ _('Progress') ]}</i></td>
	<td class='base' align='center'>&nbsp;</td>
</tr>
END
;
		$id = 0;
		foreach $updatefile (@downloadfiles)
		{
			$updatefile =~ s/.*:download/download/;
			my $size_updatefile = 0;
			my $mtime = 0;
			if(-e "$repository/$updatefile") {
				$size_updatefile = (-s "$repository/$updatefile");
				$mtime = &getmtime("$repository/$updatefile");
			}
			if (-e "$repository/$updatefile.info") {
				&General::readhash("$repository/$updatefile.info", \%dlinfo);
			} else {
				undef(%dlinfo);
			}

			$id++;
			if ($id % 2) {
				print "<tr class='table1colour'>\n"; }
			else {
				print "<tr class='table2colour'>\n"; }

			$filesize = &General::format_bytes($size_updatefile);

			my ($SECdt,$MINdt,$HOURdt,$DAYdt,$MONTHdt,$YEARdt) = localtime($mtime);
			$DAYdt   = sprintf ("%.02d",$DAYdt);
			$MONTHdt = sprintf ("%.02d",$MONTHdt+1);
			$YEARdt  = sprintf ("%.04d",$YEARdt+1900);
			$filedate = $YEARdt."-".$MONTHdt."-".$DAYdt;

			($uuid,$vendorid,$shortname) = split('/',$updatefile);

		print "\t\t<td align='center' nowrap='nowrap'>&nbsp;";
		if (&getPID("\\s/usr/bin/wget\\s.*\\s".quotemeta($dlinfo{'SRCURL'})."\$"))
		{
			print "<img src='/images/updbooster/updxl-led-blue.gif' alt='@{[ _('Download') ]}' />&nbsp;</td>\n";
		} else {
			print "<img src='/images/updbooster/updxl-led-gray.gif' alt='@{[ _('Suspended') ]}' />&nbsp;</td>\n";
		}

		print "\t\t<td align='center' nowrap='nowrap'>&nbsp;";

		if (($vendorid ne '') && (-e "$webhome/images/updbooster/updxl-src-$vendorid.gif"))
		{
			print "<img src='/images/updbooster/updxl-src-" . $vendorid . ".gif' alt='" . ucfirst $vendorid . "' />&nbsp;</td>\n";
		} else {
			print "<img src='/images/updbooster/updxl-src-unknown.gif' alt='" . ucfirst $vendorid . "' />&nbsp;</td>\n";
		}

		$shortname = substr($updatefile,rindex($updatefile,"/")+1);
		$shortname =~ s/(.*)_[\da-f]*(\.(exe|cab|psf)$)/$1_*$2/i;

		$filesize = &General::format_bytes($dlinfo{'REMOTESIZE'});
		$dlinfo{'VENDORID'} = ucfirst $vendorid;

		print <<END
		<td class='base' align='center'>&nbsp;$dlinfo{'VENDORID'}&nbsp;</td>
		<td class='base' align='left' title='cache:/$updatefile'>$shortname</td>
		<td class='base' align='right'  nowrap='nowrap'>&nbsp;$filesize&nbsp;</td>
		<td class='base' align='center' nowrap='nowrap'>&nbsp;$filedate&nbsp;</td>
		<td class='base' align='center' nowrap='nowrap'>
END
;
			my $percent="0%";
			if ($dlinfo{'REMOTESIZE'} && $size_updatefile)
			{
				$percent=int(100 / ($dlinfo{'REMOTESIZE'} / $size_updatefile))."%";
			}
			print $percent; &percentbar($percent);
			print <<END
		</td>
		<td align='center'>
		<form method='post' name='frma$id' action='$ENV{'SCRIPT_NAME'}'>
		<input type='image' name='@{[ _('Cancel Download') ]}' src='/images/delete.gif' title='@{[ _('Cancel Download') ]}' alt='@{[ _('Cancel Download') ]}' />
		<input type='hidden' name='ID' value='$updatefile' />
		<input type='hidden' name='ACTION' value='@{[ _('Cancel Download') ]}' />
		</form>
		</td>
	</tr>
END
;
		}

		print "</table>\n<br>\n<table>\n";
		&printlegenddownload();
		print "</table>\n";

		&Header::closebox();
	}
}
# =====================================================================================
#  CACHE STATISTICS
# =====================================================================================

if ($xlratorsettings{'EXTENDED_GUI'} eq 'statistics')
{

# ----------------------------------------------------
#    Get statistics
# ----------------------------------------------------

@sources=();
foreach (<$repository/*>)
{
	if (-d $_)
	{
		unless ((/^$repository\/download$/) || (/^$repository\/lost\+found$/)) { push(@sources,$_); }
	}
}

# Reset as this has been used for the list of the pending downloads
$filesize = 0;

@vendors=();
foreach (@sources)
{
	$vendorid=substr($_,rindex($_,'/')+1,length($_));
	push(@vendors,$vendorid);
	$vendorstats{$vendorid."_filesize"} = 0;
	$vendorstats{$vendorid."_requests"} = 0;
	$vendorstats{$vendorid."_files"} = 0;
	$vendorstats{$vendorid."_cachehits"} = 0;
	$vendorstats{$vendorid."_0"} = 0;
	$vendorstats{$vendorid."_1"} = 0;
	$vendorstats{$vendorid."_2"} = 0;
	$vendorstats{$vendorid."_3"} = 0;
	@updatelist=<$_/*>;
	foreach $data (@updatelist)
	{
		if (-e "$data/source.url")
		{
			open (FILE,"$data/source.url");
			$sourceurl=<FILE>;
			close FILE;
			chomp($sourceurl);
			$updatefile = substr($sourceurl,rindex($sourceurl,'/')+1,length($sourceurl));

			my $size_updatefile = 0;
			if(-e "$data/$updatefile") {
				$size_updatefile = (-s "$data/$updatefile");
			}
			else
			{
				# DEBUG
				#die "file not found: $data/$updatefile\n";
			}
		#
		# Total file size
		#
			$filesize += $size_updatefile;
		#
		# File size for this source
		#
			$vendorstats{$vendorid."_filesize"} += $size_updatefile;
		#
		# Number of requests from cache for this source
		#
			open (FILE,"$data/access.log");
			@requests=<FILE>;
			close FILE;
			chomp(@requests);
			$counts = @requests;
			$counts--;
			$vendorstats{$vendorid."_requests"} += $counts;
			$cachehits += $counts;
		#
		# Total number of files in cache
		#
			$numfiles++;
		#
		# Number of files for this source
		#
			$vendorstats{$vendorid."_files"}++;
		#
		# Count cache status occurences
		#
			open (FILE,"$data/status");
			$_=<FILE>;
			close FILE;
			chomp;
			$vendorstats{$vendorid."_".$_}++;
		#
		# Calculate cached traffic for this source
		#
			$vendorstats{$vendorid."_cachehits"} += $counts * $size_updatefile;
		#
		# Calculate total cached traffic
		#
			$cachedtraffic += $counts * $size_updatefile;

		}
	}
}

if ($numfiles) { $efficiency = sprintf("%.1f", $cachehits / $numfiles); }

$filesize = &General::format_bytes($filesize);
$cachedtraffic = &General::format_bytes($cachedtraffic);

# ----------------------------------------------------
#    Show statistics
# ----------------------------------------------------

&Header::openbox('100%', 'left', _('Cache Statistics'));

unless ($numfiles) { print "<i>@{[ _('Local cache is empty') ]}</i>\n<hr size='1'>\n"; }

print <<END
<table>
<tr>
<td class='boldbase'><b>@{[ _('Disk Usage') ]}</b></td>
</tr>
</table>
<table width='75%' cellspacing='5'>
<tr>
<td align='center' class='boldbase'><b>@{[ _('Cache Directory') ]}</b></td>
<td align='center' class='boldbase'><b>@{[ _('Size') ]}</b></td>
<td align='center' class='boldbase'><b>@{[ _('Used') ]}</b></td>
<td align='center' class='boldbase'><b>@{[ _('Free') ]}</b></td>
<td></td>
<td align='left' class='boldbase' colspan='2'><b>@{[ _('Percentage') ]}</b></td>
</tr>
END
;

open(DF, "-|", "/bin/df", "-h", $repository);
@dfdata = <DF>;
close DF;
shift(@dfdata);
chomp(@dfdata);
$dfstr = join(' ',@dfdata);
my ($device,$size,$used,$free,$percent,$mount) = split(' ',$dfstr);

print <<END
<tr>
<td align='center'>[$repository]</td>
<td align='center'>$size</td>
<td align='center'>$used</td>
<td align='center'>$free</td>
<td align='right' colspan='2'>
END
;
&percentbar($percent);
print <<END
</td>
<td align='center'>$percent</td>
</tr>
</table>
END
;

if ($numfiles)
{
	print <<END
<hr size='1'>
<table width='100%'>
<tr>
        <td colspan='5'><b>@{[ _('Summary') ]}</b></td>
</tr>
<tr>
	<td class='base' width='25%'>@{[ _('Total Files in Cache:') ]}</td>
	<td class='base' width='20%'><font color='$colourgray'>$numfiles</font></td>
	<td class='base' width='25%'>@{[ _('Total Cache Size:') ]}</td>
	<td class='base' width='15%' align='right'><font color='$colourgray'>$filesize</font></td>
	<td class='base'></td>
</tr>
<tr>
	<td class='base'>@{[ _('Cache Efficiency Index:') ]}</td>
	<td class='base'><font color='$colourgray'>$efficiency</font></td>
	<td class='base'>@{[ _('Total Data Delivered From Cache:') ]}</td>
	<td class='base' align='right'><font color='$colourgray'>$cachedtraffic</font></td>
	<td class='base'></td>
</tr>
</table>
<hr size='1'>
<table>
<tr>
        <td colspan='17'><b>@{[ _('Statistics by Source') ]}</b></td>
</tr>
<tr>
	<td class='base' colspan='2'><i>@{[ _('Source') ]}</i></td>
	<td class='base' width='7%'>&nbsp;</td>
	<td class='base' align='right'><i>@{[ _('Files') ]}</i></td>
	<td class='base' width='7%'>&nbsp;</td>
	<td class='base' align='right'><nobr><i>@{[ _('Cache Size') ]}</i></nobr></td>
	<td class='base' width='7%'>&nbsp;</td>
	<td class='base' align='right'><nobr><i>@{[ _('Data From Cache') ]}</i></nobr></td>
	<td class='base' width='15%'>&nbsp;</td>
	<td class='base'><img src="/images/updbooster/updxl-led-green.gif" /></td>
	<td class='base' width='15%'>&nbsp;</td>
	<td class='base'><img src="/images/updbooster/updxl-led-yellow.gif" /></td>
	<td class='base' width='15%'>&nbsp;</td>
	<td class='base'><img src="/images/updbooster/updxl-led-red.gif" /></td>
	<td class='base' width='15%'>&nbsp;</td>
	<td class='base'><img src="/images/updbooster/updxl-led-gray.gif" /></td>
	<td class='base' width='90%'>&nbsp;</td>
</tr>
END
;

$id = 0;

foreach (@vendors)
{
	$vendorid = $_;

	unless ($vendorstats{$vendorid . "_files"}) { next; }

	$id++;
	if ($id % 2) {
		print "<tr class='color20'>\n"; }
	else {
		print "<tr class='color22'>\n"; }

	print "<td class='base' align='center'><nobr>&nbsp;";

	if ($vendorid =~ /^Adobe$/i)
	{
		print "<img src='/images/updbooster/updxl-src-adobe.gif' alt='Adobe'}' />&nbsp;</nobr></td>\n";
		print "<td class='base'>&nbsp;Adobe&nbsp;</td>\n";
	} elsif ($vendorid =~ /^Microsoft$/i)
	{
		print "<img src='/images/updbooster/updxl-src-windows.gif' alt='Microsoft'}' />&nbsp;</nobr></td>\n";
		print "<td class='base'>&nbsp;Microsoft&nbsp;</td>\n";
	} elsif ($vendorid =~ /^Symantec$/i)
	{
		print "<img src='/images/updbooster/updxl-src-symantec.gif' alt='Symantec'}' />&nbsp;</nobr></td>\n";
		print "<td class='base'>&nbsp;Symantec&nbsp;</td>\n";
	} elsif ($vendorid =~ /^Linux$/i)
	{
		print "<img src='/images/updbooster/updxl-src-linux.gif' alt='Linux'}' />&nbsp;</nobr></td>\n";
		print "<td class='base'>&nbsp;Linux&nbsp;</td>\n";
	} elsif ($vendorid =~ /^TrendMicro$/i)
	{
		print "<img src='/images/updbooster/updxl-src-trendmicro.gif' alt='Trend Micro'}' />&nbsp;</nobr></td>\n";
		print "<td class='base'>&nbsp;Trend&nbsp;Micro&nbsp;</td>\n";
	} elsif ($vendorid =~ /^Apple$/i)
	{
		print "<img src='/images/updbooster/updxl-src-apple.gif' alt='Apple'}' />&nbsp;</nobr></td>\n";
		print "<td class='base'>&nbsp;Apple&nbsp;</td>\n";
	} elsif ($vendorid =~ /^Avast$/i)
	{
	 	print "<img src='/images/updbooster/updxl-src-avast.gif' alt='Avast'}' />&nbsp;</nobr></td>\n";
		print "<td class='base'>&nbsp;Avast&nbsp;</td>\n";
  } elsif ($vendorid =~ /^Avira$/i)
	{
		print "<img src='/images/updbooster/updxl-src-avira.gif' alt='Avira' />&nbsp;</td>\n";
		print "<td class='base'>&nbsp;Avira&nbsp;</td>\n";
	} elsif ($vendorid =~ /^AVG$/i)
	{
		print "<img src='/images/updbooster/updxl-src-avg.gif' alt='AVG' />&nbsp;</td>\n";
		print "<td class='base'>&nbsp;AVG&nbsp;</td>\n";
	} elsif ($vendorid =~ /^Ipfire$/i)
	{
		print "<img src='/images/IPFire.png' width='18' height='18' alt='IPFire' />&nbsp;</td>\n";
		print "<td class='base'>&nbsp;IPFire&nbsp;</td>\n";
	} else
	{
		if (-e "/srv/web/ipfire/html/images/updbooster/updxl-src-" . $vendorid . ".gif")
		{
			print "<img src='/images/updbooster/updxl-src-" . $vendorid . ".gif' alt='" . ucfirst $vendorid . "' />&nbsp;</nobr></td>\n";
		} else {
			print "<img src='/images/updbooster/updxl-src-unknown.gif' alt='" . ucfirst $vendorid . "' />&nbsp;</nobr></td>\n";
		}
		print "<td class='base'>&nbsp;" . ucfirst $vendorid . "&nbsp;</td>\n";
	}

	print "<td class='base' colspan=2 align='right'>";
	printf "%5d", $vendorstats{$vendorid."_files"};
	print "&nbsp;</td>\n";

	print "<td class='base' colspan=2 align='right'><nobr>";
	print &General::format_bytes($vendorstats{$vendorid."_filesize"} || 0);
	print "</nobr>";
	print "&nbsp;</td>\n";

	print "<td class='base' colspan=2 align='right'><nobr>";
	print &General::format_bytes($vendorstats{$vendorid."_cachehits"} || 0);
	print "</nobr>";
	print "&nbsp;</td>\n";

	print "<td class='base' colspan=2 align='right'>";
	printf "%5d", $vendorstats{$vendorid."_1"};
	print "&nbsp;&nbsp;</td>\n";

	print "<td class='base' colspan=2 align='right'>";
	printf "%5d", $vendorstats{$vendorid."_3"};
	print "&nbsp;&nbsp;</td>\n";

	print "<td class='base' colspan=2 align='right'>";
	printf "%5d", $vendorstats{$vendorid."_2"};
	print "&nbsp;&nbsp;</td>\n";

	print "<td class='base' colspan=2 align='right'>";
	printf "%5d", $vendorstats{$vendorid."_0"};
	print "&nbsp;&nbsp;</td>\n";

	print "<td class='base'>&nbsp;</td>\n";
	print "</tr>\n";
}

print "</table>\n";

print <<END
<br>
<table>
	<tr>
		<td class='boldbase'>&nbsp; <b>@{[ _('Legend:') ]}</b></td>
		<td class='base'>&nbsp;</td>
		<td align='center'><img src='/images/updbooster/updxl-led-green.gif' alt='@{[ _('Up to Date') ]}' /></td>
		<td class='base'>@{[ _('Up to Date') ]}</td>
		<td class='base'>&nbsp;&nbsp;&nbsp;</td>
		<td align='center'><img src='/images/updbooster/updxl-led-yellow.gif' alt='@{[ _('No Source') ]}' /></td>
		<td class='base'>@{[ _('No Source') ]}</td>
		<td class='base'>&nbsp;&nbsp;&nbsp;</td>
		<td align='center'><img src='/images/updbooster/updxl-led-red.gif' alt='@{[ _('Out of Date') ]}' /></td>
		<td class='base'>@{[ _('Out of Date') ]}</td>
		<td class='base'>&nbsp;&nbsp;&nbsp;</td>
		<td align='center'><img src='/images/updbooster/updxl-led-gray.gif' alt='@{[ _('Unknown') ]}' /></td>
		<td class='base'>@{[ _('Unknown') ]}</td>
		<td class='base'>&nbsp;&nbsp;&nbsp;</td>
	</tr>
</table>
END
;

}

&Header::closebox();

}

# =====================================================================================
#  CACHE MAINTENANCE
# =====================================================================================

if ($xlratorsettings{'EXTENDED_GUI'} eq 'maintenance')
{


# ----------------------------------------------------
#    File list dialog
# ----------------------------------------------------

&Header::openbox('100%', 'left', _('Cache Maintenance'));

@sources= <$repository/download/*>;

undef @repositoryfiles;
foreach (@sources)
{
	if (-d)
	{
		@updatelist = <$_/*>;
		$vendorid = substr($_,rindex($_,"/")+1);
		foreach(@updatelist)
		{
			next if(/\.info$/);
			$updatefile = substr($_,rindex($_,"/")+1);
			$_ = $updatefile; tr/[A-Z]/[a-z]/;
			$updatefile = "$_:separator:download/$vendorid/$updatefile";
			$updatefile = " ".$updatefile;
			push(@repositoryfiles,$updatefile);
		}
	}
}

undef (@sources);
foreach (<$repository/*>)
{
	if (-d $_)
{
		unless (/^$repository\/download$/) { push(@sources,$_); }
	}
}

foreach (@sources)
{
	@updatelist=<$_/*>;
	$vendorid = substr($_,rindex($_,"/")+1);
	foreach(@updatelist)
	{
		$uuid = substr($_,rindex($_,"/")+1);
		if (-e "$_/source.url")
		{
			open (FILE,"$_/source.url");
			$sourceurl=<FILE>;
			close FILE;
			chomp($sourceurl);
			$updatefile = substr($sourceurl,rindex($sourceurl,'/')+1,length($sourceurl));
			$_ = $updatefile; tr/[A-Z]/[a-z]/;
			$updatefile = "$_:separator:$vendorid/$uuid/$updatefile";
			push(@repositoryfiles,$updatefile);
		}
	}
}

@repositoryfiles = sort(@repositoryfiles);

unless (@repositoryfiles) { print "<i>@{[ _('Local cache is empty') ]}</i>\n<hr size='1'>\n"; }

print <<END
<table>
<tr>
<td class='boldbase'><b>@{[ _('Disk Usage') ]}</b></td>
</tr>
</table>
<table width='75%' cellspacing='5'>
<tr>
<td align='center' class='boldbase'><b>@{[ _('Cache Directory') ]}</b></td>
<td align='center' class='boldbase'><b>@{[ _('Size') ]}</b></td>
<td align='center' class='boldbase'><b>@{[ _('Used') ]}</b></td>
<td align='center' class='boldbase'><b>@{[ _('Free') ]}</b></td>
<td></td>
<td align='left' class='boldbase' colspan='2'><b>@{[ _('Percentage') ]}</b></td>
</tr>
END
;

open(DF, "-|", "/bin/df", "-h", $repository);
@dfdata = <DF>;
close DF;
shift(@dfdata);
chomp(@dfdata);
$dfstr = join(' ',@dfdata);
my ($device,$size,$used,$free,$percent,$mount) = split(' ',$dfstr);

print <<END
<tr>
<td align='center'>[$repository]</td>
<td align='center'>$size</td>
<td align='center'>$used</td>
<td align='center'>$free</td>
<td align='right' colspan='2'>
END
;
&percentbar($percent);
print <<END
</td>
<td align='center'>$percent</td>
</tr>
</table>
END
;

if (@repositoryfiles)
{
	print <<END
<hr size='1'>
<form method='post' action='$ENV{'SCRIPT_NAME'}' enctype='multipart/form-data'>
<table width='100%'>
<tr>
	<td class='base' colspan='3'><input type='submit' name='ACTION' value='@{[ _('Purge') ]}' /> &nbsp;@{[ _('All Files ...') ]}</td>
	<td class='base' width='25%'>
		<input type='checkbox' name='REMOVE_OBSOLETE' $checked{'REMOVE_OBSOLETE'}{'on'} />&nbsp;@{[ _('Not Accessed Since') ]}
	</td>
	<td class='base' colspan='3'>
		<select name='NOT_ACCESSED_LAST'>
			<option value='week'   $selected{'NOT_ACCESSED_LAST'}{'week'}>@{[ _('One Week') ]}</option>
			<option value='month1' $selected{'NOT_ACCESSED_LAST'}{'month1'}>@{[ _('One Month') ]}</option>
			<option value='month3' $selected{'NOT_ACCESSED_LAST'}{'month3'}>@{[ _('Three Months') ]}</option>
			<option value='month6' $selected{'NOT_ACCESSED_LAST'}{'month6'}>@{[ _('Six Months') ]}</option>
			<option value='year'   $selected{'NOT_ACCESSED_LAST'}{'year'}>@{[ _('One Year') ]}</option>
		</select>
	</td>
</tr>
<tr>
</tr>
<tr>
	<td class='base' width='25%'>
		<input type='checkbox' name='REMOVE_NOSOURCE' $checked{'REMOVE_NOSOURCE'}{'on'} />&nbsp;@{[ _('Marked As') ]}
	</td>
	<td class='base' width='3%'><img src='/images/updbooster/updxl-led-yellow.gif' alt='@{[ _('No Source') ]}' /></td>
	<td class='base' width='17%'>[<i>@{[ _('No Source') ]}</i>]</td>
	<td class='base' width='25%'>
		<input type='checkbox' name='REMOVE_OUTDATED' $checked{'REMOVE_OUTDATED'}{'on'} />&nbsp;@{[ _('Marked As') ]}
	</td>
	<td class='base' width='3%'><img src='/images/updbooster/updxl-led-red.gif' alt='@{[ _('Out of Date') ]}' /></td>
	<td class='base' width='27%'>[<i>@{[ _('Out of Date') ]}</i>]</td>
</tr>
</table>
</form>
<hr size='1'>
END
;

	&printcurrentfiles(_('Current Files in Local Cache'), @repositoryfiles);
	print "<br>\n<table>\n";
	&printlegendicons();
	&printlegendspacer();
	&printlegendstatus();
	&printlegendspacer();
	&printlegendsource();
	print "</table>\n";
}

&Header::closebox();

}

# =====================================================================================

&Header::closebigbox();

&Header::closepage();

# -------------------------------------------------------------------

sub printcurrentfiles
{
	my $title = shift;
	my @files = @_;

	print <<END
<table>
<tr><td class='boldbase'><b>@{[ _('Current Files in Local Cache') ]}</b></td></tr>
</table>
<table width='100%'>
<colgroup span='2' width='2%'></colgroup>
<colgroup span='1' width='0*'></colgroup>
<colgroup span='4' width='5%'></colgroup>
<colgroup span='1' width='2%'></colgroup>
<tr>
	<td class='base' align='center'>&nbsp;</td>
	<td class='base' align='center'>&nbsp;</td>
	<td class='base' align='center'><i>@{[ _('Name') ]}</i></td>
	<td class='base' align='center'><i>@{[ _('Size') ]}</i></td>
	<td class='base' align='center'><i>@{[ _('Date') ]}</i></td>
	<td class='base' align='center'><img src='/images/reload.gif' alt='@{[ _('Last Cache Access') ]}' /></td>
	<td class='base' align='center'><img src='/images/updbooster/updxl-globe.gif' alt='@{[ _('Last Source Checkup') ]}' /></td>
	<td class='base' align='center'>&nbsp;</td>
</tr>
END
;
	$id = 0;
	foreach $updatefile (@files)
	{
		$updatefile =~ s/.*:separator://;
		my $size_updatefile = 0;
		my $mtime = 0;
		if(-e "$repository/$updatefile") {
			$size_updatefile = (-s "$repository/$updatefile");
			$mtime = &getmtime("$repository/$updatefile");
		}

		$id++;
		if ($id % 2) {
			print "<tr class='table1colour'>\n"; }
		else {
			print "<tr class='table2colour'>\n"; }

		$filesize = &General::format_bytes($size_updatefile);

		my ($SECdt,$MINdt,$HOURdt,$DAYdt,$MONTHdt,$YEARdt) = localtime($mtime);
		$DAYdt   = sprintf ("%.02d",$DAYdt);
		$MONTHdt = sprintf ("%.02d",$MONTHdt+1);
		$YEARdt  = sprintf ("%.04d",$YEARdt+1900);
		$filedate = $YEARdt."-".$MONTHdt."-".$DAYdt;

		$lastaccess = "n/a";
		$lastcheck  = "n/a";

		$status = $sfUnknown;

		unless ($updatefile =~ /^download\//)
		{
			($vendorid,$uuid,$shortname) = split('/',$updatefile);

			if (-e "$repository/$vendorid/$uuid/access.log")
			{
				open (FILE,"$repository/$vendorid/$uuid/access.log");
				@metadata = <FILE>;
				close(FILE);
				chomp @metadata;

				($SECdt,$MINdt,$HOURdt,$DAYdt,$MONTHdt,$YEARdt) = localtime($metadata[-1]);
				$DAYdt   = sprintf ("%.02d",$DAYdt);
				$MONTHdt = sprintf ("%.02d",$MONTHdt+1);
				$YEARdt  = sprintf ("%.04d",$YEARdt+1900);
				if (($metadata[-1] =~ /^\d+/) && ($metadata[-1] >= 1)) { $lastaccess = $YEARdt."-".$MONTHdt."-".$DAYdt; }
			}
			if (-e "$repository/$vendorid/$uuid/checkup.log")
			{
				open (FILE,"$repository/$vendorid/$uuid/checkup.log");
				@metadata = <FILE>;
				close(FILE);
				chomp @metadata;

				($SECdt,$MINdt,$HOURdt,$DAYdt,$MONTHdt,$YEARdt) = localtime($metadata[-1]);
				$DAYdt   = sprintf ("%.02d",$DAYdt);
				$MONTHdt = sprintf ("%.02d",$MONTHdt+1);
				$YEARdt  = sprintf ("%.04d",$YEARdt+1900);
				if (($metadata[-1] =~ /^\d+/) && ($metadata[-1] >= 1)) { $lastcheck = $YEARdt."-".$MONTHdt."-".$DAYdt; }
			}
			if (-e "$repository/$vendorid/$uuid/status")
			{
				open (FILE,"$repository/$vendorid/$uuid/status");
				@metadata = <FILE>;
				close(FILE);
				chomp @metadata;
				$status = $metadata[-1];
			}
		} else {
			($uuid,$vendorid,$shortname) = split('/',$updatefile);
			$status = $sfOutdated;
		}

		print "\t\t<td align='center' nowrap='nowrap'>&nbsp;";
		if ($status == $sfUnknown)
		{
			print "<img src='/images/updbooster/updxl-led-gray.gif' alt='@{[ _('Unknown') ]}' />&nbsp;</td>\n";
		}
		if ($status == $sfOk)
		{
			print "<img src='/images/updbooster/updxl-led-green.gif' alt='@{[ _('Up to Date') ]}' />&nbsp;</td>\n";
		}
		if ($status == $sfNoSource)
		{
			print "<img src='/images/updbooster/updxl-led-yellow.gif' alt='@{[ _('No Source') ]}' />&nbsp;</td>\n";
		}
		if (($status == $sfOutdated) && (!($updatefile =~ /^download\//i)))
		{
			print "<img src='/images/updbooster/updxl-led-red.gif' alt='@{[ _('Out of Date') ]}' />&nbsp;</td>\n";
		}
		if (($status == $sfOutdated) && ($updatefile =~ /^download\//i))
		{
			print "<img src='/images/updbooster/updxl-led-blue.gif' alt='@{[ _('Download') ]}' />&nbsp;</td>\n";
		}

		print "\t\t<td align='center' nowrap='nowrap'>&nbsp;";
		if ($vendorid =~ /^Adobe$/i)
		{
			print "<img src='/images/updbooster/updxl-src-adobe.gif' alt='Adobe'}' />&nbsp;</td>\n";
		} elsif ($vendorid =~ /^Microsoft$/i)
		{
			print "<img src='/images/updbooster/updxl-src-windows.gif' alt='Microsoft'}' />&nbsp;</td>\n";
		} elsif ($vendorid =~ /^Symantec$/i)
		{
			print "<img src='/images/updbooster/updxl-src-symantec.gif' alt='Symantec'}' />&nbsp;</td>\n";
		} elsif ($vendorid =~ /^Linux$/i)
		{
			print "<img src='/images/updbooster/updxl-src-linux.gif' alt='Linux'}' />&nbsp;</td>\n";
		} elsif ($vendorid =~ /^TrendMicro$/i)
		{
			print "<img src='/images/updbooster/updxl-src-trendmicro.gif' alt='Trend Micro'}' />&nbsp;</td>\n";
		} elsif ($vendorid =~ /^Apple$/i)
		{
			print "<img src='/images/updbooster/updxl-src-apple.gif' alt='Apple'}' />&nbsp;</td>\n";
		} elsif ($vendorid =~ /^Avast$/i)
		{
			print "<img src='/images/updbooster/updxl-src-avast.gif' alt='Avast'}' />&nbsp;</td>\n";
  	} elsif ($vendorid =~ /^Avira$/i)
		{
			print "<img src='/images/updbooster/updxl-src-avira.gif' alt='Avira' />&nbsp;</td>\n";
		} elsif ($vendorid =~ /^AVG$/i)
		{
			print "<img src='/images/updbooster/updxl-src-avg.gif' alt='AVG' />&nbsp;</td>\n";
		} elsif ($vendorid =~ /^Ipfire$/i)
		{
			print "<img src='/images/IPFire.png' width='18' height='18' alt='IPFire' />&nbsp;</td>\n";
		}
		else
		{
			if (-e "/srv/web/ipfire/html/images/updbooster/updxl-src-" . $vendorid . ".gif")
			{
				print "<img src='/images/updbooster/updxl-src-" . $vendorid . ".gif' alt='" . ucfirst $vendorid . "' />&nbsp;</td>\n";
			} else {
				print "<img src='/images/updbooster/updxl-src-unknown.gif' alt='" . ucfirst $vendorid . "' />&nbsp;</td>\n";
			}
		}

		$shortname = substr($updatefile,rindex($updatefile,"/")+1);
		$shortname =~ s/(.*)_[\da-f]*(\.(exe|cab|psf)$)/$1_*$2/i;

print <<END
		<td class='base' align='left' title='cache:/$updatefile'><a href="/updatecache/$updatefile">$shortname</a></td>
		<td class='base' align='right'  nowrap='nowrap'>&nbsp;$filesize&nbsp;</td>
		<td class='base' align='center' nowrap='nowrap'>&nbsp;$filedate&nbsp;</td>
		<td class='base' align='center' nowrap='nowrap'>&nbsp;$lastaccess&nbsp;</td>
		<td class='base' align='center' nowrap='nowrap'>&nbsp;$lastcheck&nbsp;</td>
		<td align='center'>
		<form method='post' name='frma$id' action='$ENV{'SCRIPT_NAME'}'>
		<input type='image' name='@{[ _('Remove From Cache') ]}' src='/images/delete.gif' title='@{[ _('Remove From Cache') ]}' alt='@{[ _('Remove From Cache') ]}' />
		<input type='hidden' name='ID' value='$updatefile' />
		<input type='hidden' name='ACTION' value='@{[ _('Remove From Cache') ]}' />
		</form>
		</td>
	</tr>
END
;
	}

	print "</table>\n";

}

# -------------------------------------------------------------------

sub printlegenddownload
{
	print <<END
	<tr>
		<td class='boldbase'>&nbsp; <b>@{[ _('Legend:') ]}</b></td>
		<td class='base'>&nbsp;</td>
		<td><img src='/images/updbooster/updxl-led-blue.gif' alt='@{[ _('Download') ]}' /></td>
		<td class='base'>@{[ _('Download') ]}</td>
		<td class='base'>&nbsp;</td>
		<td class='base'>&nbsp;</td>
		<td><img src='/images/updbooster/updxl-led-gray.gif' alt='@{[ _('Suspended') ]}' /></td>
		<td class='base'>@{[ _('Suspended') ]}</td>
		<td class='base'>&nbsp;</td>
		<td class='base'>&nbsp;</td>
		<td><img src='/images/delete.gif' alt='@{[ _('Cancel Download') ]}' /></td>
		<td class='base'>@{[ _('Cancel Download') ]}</td>
	</tr>
END
;
}

# -------------------------------------------------------------------

sub printlegendicons
{
	print <<END



	<tr>
		<td class='boldbase'>&nbsp; <b>@{[ _('Legend:') ]}</b></td>
		<td class='base'>&nbsp;</td>
		<td><img src='/images/reload.gif' alt='@{[ _('Last Cache Access') ]}' /></td>
		<td class='base'>@{[ _('Last Cache Access') ]}</td>
		<td class='base'>&nbsp;</td>
		<td><img src='/images/updbooster/updxl-globe.gif' alt='@{[ _('Last Source Checkup') ]}' /></td>
		<td class='base'>@{[ _('Last Source Checkup') ]}</td>
		<td class='base'>&nbsp;</td>
		<td><img src='/images/delete.gif' alt='@{[ _('Remove From Cache') ]}' /></td>
		<td class='base'>@{[ _('Remove From Cache') ]}</td>
		<td class='base'>&nbsp;</td>
		<td class='base'>&nbsp;</td>
		<td class='base'>&nbsp;</td>
	</tr>
END
;
}

# -------------------------------------------------------------------

sub printlegendstatus
{
	print <<END
	<tr>
		<td class='base'>&nbsp; @{[ _('Status:') ]}</td>
		<td class='base'>&nbsp;</td>
		<td align='center'><img src='/images/updbooster/updxl-led-green.gif' alt='@{[ _('Up to Date') ]}' /></td>
		<td class='base'>@{[ _('Up to Date') ]}</td>
		<td class='base'>&nbsp;</td>
		<td align='center'><img src='/images/updbooster/updxl-led-yellow.gif' alt='@{[ _('No Source') ]}' /></td>
		<td class='base'>@{[ _('No Source') ]}</td>
		<td class='base'>&nbsp;</td>
		<td align='center'><img src='/images/updbooster/updxl-led-red.gif' alt='@{[ _('Out of Date') ]}' /></td>
		<td class='base'>@{[ _('Out of Date') ]}</td>
		<td class='base'>&nbsp;</td>
		<td class='base'>&nbsp;</td>

		<td class='base'>&nbsp;</td>
	</tr>
	<tr>
		<td class='base'>&nbsp;</td>
		<td class='base'>&nbsp;</td>
		<td align='center'><img src='/images/updbooster/updxl-led-blue.gif' alt='@{[ _('Download') ]}' /></td>
		<td class='base'>@{[ _('Download') ]}</td>
		<td class='base'>&nbsp;</td>
		<td align='center'><img src='/images/updbooster/updxl-led-gray.gif' alt='@{[ _('Unknown') ]}' /></td>
		<td class='base'>@{[ _('Unknown') ]}</td>
		<td class='base'>&nbsp;</td>
		<td class='base'>&nbsp;</td>
		<td class='base'>&nbsp;</td>
		<td class='base'>&nbsp;</td>
		<td class='base'>&nbsp;</td>

		<td class='base'>&nbsp;</td>
	</tr>
END
;
}

# -------------------------------------------------------------------

sub printlegendsource
{
	print <<END
	<tr>



		<td class='base'>&nbsp; @{[ _('Source:') ]}</td>
		<td class='base'>&nbsp;</td>
		<td align='center'><img src='/images/updbooster/updxl-src-adobe.gif' alt='Adobe' /></td>
		<td class='base'>Adobe</td>
		<td class='base'>&nbsp;</td>
		<td align='center'><img src='/images/updbooster/updxl-src-apple.gif' alt='Apple' /></td>
		<td class='base'>Apple</td>
		<td class='base'>&nbsp;</td>
		<td align='center'><img src='/images/updbooster/updxl-src-avast.gif' alt='Avast' /></td>
		<td class='base'>Avast</td>
		<td class='base'>&nbsp;</td>
		<td align='center'><img src='/images/updbooster/updxl-src-linux.gif' alt='Linux' /></td>
		<td class='base'>Linux</td>
	</tr>
	<tr>
		<td colspan='13'></td>
	</tr>
	<tr>
		<td class='base'>&nbsp;</td>
		<td class='base'>&nbsp;</td>
		<td align='center'><img src='/images/updbooster/updxl-src-windows.gif' alt='Microsoft' /></td>
		<td class='base'>Microsoft</td>
		<td class='base'>&nbsp;</td>
		<td align='center'><img src='/images/updbooster/updxl-src-symantec.gif' alt='Symantec' /></td>
		<td class='base'>Symantec</td>
		<td class='base'>&nbsp;</td>
		<td align='center'><img src='/images/updbooster/updxl-src-trendmicro.gif' alt='Trend Micro' /></td>
		<td class='base'>Trend Micro</td>
		<td class='base'>&nbsp;</td>
		<td align='center'><img src='/images/IPFire.png' width='18' height='18' alt='IPFire' /></td>
		<td class='base'>IPFire</td>
	</tr>
	<tr>
		<td class='base'>&nbsp;</td>
		<td class='base'>&nbsp;</td>
		<td align='center'><img src='/images/updbooster/updxl-src-avira.gif' alt='Avira' /></td>
		<td class='base'>Avira</td>
		<td class='base'>&nbsp;</td>
		<td align='center'><img src='/images/updbooster/updxl-src-avg.gif' alt='AVG' /></td>
		<td class='base'>AVG</td>
		<td class='base'>&nbsp;</td>
		<td align='center'><img src='/images/updbooster/updxl-src-unknown.gif' alt='@{[ _('Other') ]}' /></td>
		<td class='base'>@{[ _('Other') ]}</td>
		<td class='base'>&nbsp;</td>
		<td align='center'></td>
		<td class='base'>&nbsp;</td>
	</tr>

END
;

}

# -------------------------------------------------------------------

sub printlegendspacer
{
	print <<END
	<tr>
		<td colspan='13'>&nbsp;<br></td>
	</tr>
END
;
}

# -------------------------------------------------------------------

sub savesettings
{

	if (($xlratorsettings{'ENABLE_AUTOCHECK'} eq 'on') && ($xlratorsettings{'AUTOCHECK_SCHEDULE'} eq 'daily'))
	{
		&General::system('/usr/local/bin/updxlratorctrl', 'cron', 'daily');
	}
	if (($xlratorsettings{'ENABLE_AUTOCHECK'} eq 'on') && ($xlratorsettings{'AUTOCHECK_SCHEDULE'} eq 'weekly'))
	{
		&General::system('/usr/local/bin/updxlratorctrl', 'cron', 'weekly');
	}
	if (($xlratorsettings{'ENABLE_AUTOCHECK'} eq 'on') && ($xlratorsettings{'AUTOCHECK_SCHEDULE'} eq 'monthly'))
	{
		&General::system('/usr/local/bin/updxlratorctrl', 'cron', 'monthly');
	}

	# don't save those variable to the settings file,
	# but we wan't to have them in the hash again after saving to file
	my $obsolete = $xlratorsettings{'REMOVE_OBSOLETE'};
	my $nosource = $xlratorsettings{'REMOVE_NOSOURCE'};
	my $outdated = $xlratorsettings{'REMOVE_OUTDATED'};
	my $gui = $xlratorsettings{'EXTENDED_GUI'};

	delete($xlratorsettings{'REMOVE_OBSOLETE'});
	delete($xlratorsettings{'REMOVE_NOSOURCE'});
	delete($xlratorsettings{'REMOVE_OUTDATED'});

	delete($xlratorsettings{'EXTENDED_GUI'});

	&General::writehash("${General::swroot}/updatexlrator/settings", \%xlratorsettings);

	# put temp variables back into the hash
	$xlratorsettings{'REMOVE_OBSOLETE'} = $obsolete;
	$xlratorsettings{'REMOVE_NOSOURCE'} = $nosource;
	$xlratorsettings{'REMOVE_OUTDATED'} = $outdated;
	$xlratorsettings{'EXTENDED_GUI'} = $gui;
}

# -------------------------------------------------------------------

sub percentbar
{
  my $percent = $_[0];

  if ($percent =~ m/^(\d+)%$/ )
  {
    print <<END
<table width='100' border='1' cellspacing='0' cellpadding='0' class='percent-box'>
<tr>
END
;
    if ($percent eq "100%") {
      print "<td width='100%' class='percent-bar'>"
    } elsif ($percent eq "0%") {
      print "<td width='100%' class='percent-space'>"
    } else {
      print "<td width='$percent' class='percent-bar'></td><td width='" . (100-$1) . "%' class='percent-space'>"
    }
    print <<END
<img src='/images/null.gif' width='1' height='1' alt='' /></td></tr></table>
END
;
  }
}

# -------------------------------------------------------------------

sub getmtime
{
	my ($dev,$ino,$mode,$nlink,$uid,$gid,$rdev,$size,$atime,$mtime,$ctime,$blksize,$blocks) = stat($_[0]);

	return $mtime;
}

# -------------------------------------------------------------------

sub getPID
{
	my $pid='';

	# Find all processes
	opendir(PROC, "/proc") or return $pid;
	my @pids = sort { $a <=> $b } grep { /^\d+$/ } readdir(PROC);
	closedir(PROC);

	foreach my $p (@pids)
	{
		# Read the command line which has its arguments separated by NUL
		open(CMDLINE, "/proc/$p/cmdline") or next;
		my $cmdline = join('', <CMDLINE>);
		close(CMDLINE);

		$cmdline =~ s/\0+$//;
		$cmdline =~ tr/\0/ /;

		if ("$p $cmdline" =~ /$_[0]/) { $pid = $p; }
	}

	return $pid;
}

# -------------------------------------------------------------------
