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

use File::Path ();
use UI::Form;
use UI::Table;
use UI::Validate;

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";

my %netsettings=();
my %mainsettings=();
my %proxysettings=();
my %xlratorsettings=();
my %dlinfo=();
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

my $sfUnknown='0';
my $sfOk='1';
my $sfOutdated='2';
my $sfNoSource='3';

# The icons and names of the known sources
my %vendor_logos = (
	"adobe"      => [ "file",     "Adobe" ],
	"apple"      => [ "apple",    "Apple" ],
	"avast"      => [ "shield",   "Avast" ],
	"avg"        => [ "shield",   "AVG" ],
	"avira"      => [ "shield",   "Avira" ],
	"ipfire"     => [ "ipfire",   "IPFire" ],
	"kaspersky"  => [ "shield",   "Kaspersky" ],
	"linux"      => [ "linux",    "Linux" ],
	"microsoft"  => [ "windows",  "Microsoft" ],
	"symantec"   => [ "shield",   "Symantec" ],
	"trendmicro" => [ "shield",   "Trend Micro" ],
	"windows"    => [ "windows",  "Windows" ],
);

# Sources that are not known have a package
my $unknown_source = "package";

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
					($sourceurl) = &General::read_file("$_/source.url");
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
				@metadata = &General::read_file("$repository/$vendorid/$uuid/status");
				$status = $metadata[-1];
			}

			if (-e "$repository/$vendorid/$uuid/access.log")
			{
				@metadata = &General::read_file("$repository/$vendorid/$uuid/access.log");
				$lastaccess = $metadata[-1];
			}

			if (($xlratorsettings{'REMOVE_NOSOURCE'} eq 'on') && ($status == $sfNoSource))
			{
				if (-e "$repository/$vendorid/$uuid/$updatefile") { File::Path::remove_tree("$repository/$vendorid/$uuid"); }
			}
			if (($xlratorsettings{'REMOVE_OUTDATED'} eq 'on') && ($status == $sfOutdated))
			{
				if (-e "$repository/$vendorid/$uuid/$updatefile") { File::Path::remove_tree("$repository/$vendorid/$uuid"); }
			}
			if ($xlratorsettings{'REMOVE_OBSOLETE'} eq 'on')
			{
				if (($xlratorsettings{'NOT_ACCESSED_LAST'} eq 'week') && ($lastaccess < (time - 604800)))
				{
					if (-e "$repository/$vendorid/$uuid/$updatefile") { File::Path::remove_tree("$repository/$vendorid/$uuid"); }
				}
				if (($xlratorsettings{'NOT_ACCESSED_LAST'} eq 'month1') && ($lastaccess < (time - 2505600)))
				{
					if (-e "$repository/$vendorid/$uuid/$updatefile") { File::Path::remove_tree("$repository/$vendorid/$uuid"); }
				}
				if (($xlratorsettings{'NOT_ACCESSED_LAST'} eq 'month3') && ($lastaccess < (time - 7516800)))
				{
					if (-e "$repository/$vendorid/$uuid/$updatefile") { File::Path::remove_tree("$repository/$vendorid/$uuid"); }
				}
				if (($xlratorsettings{'NOT_ACCESSED_LAST'} eq 'month6') && ($lastaccess < (time - 15033600)))
				{
					if (-e "$repository/$vendorid/$uuid/$updatefile") { File::Path::remove_tree("$repository/$vendorid/$uuid"); }
				}
				if (($xlratorsettings{'NOT_ACCESSED_LAST'} eq 'year') && ($lastaccess < (time - 31536000)))
				{
					if (-e "$repository/$vendorid/$uuid/$updatefile") { File::Path::remove_tree("$repository/$vendorid/$uuid"); }
				}
			}
		}
	}
}

# The rules for the fields which the browser can check, too
my @rules = (
	"MAX_DISK_USAGE"    => { type => "number", min => 1, max => 100, required => 1,
		message => _('Invalid Value for Max. Disk Usage') },
	"MAX_DOWNLOAD_RATE" => { type => "number", min => 1, message => _('Invalid Value for Max. Download Rate') },
);

# The checkboxes and select boxes cannot be empty, but are not required in the browser
my @checks = (
	@rules,
	(map { $_ => { type => "one_of", choices => [ "on", "off" ], required => 1, message => _('Invalid Input') } }
		('ENABLE_LOG', 'PASSIVE_MODE', 'LOW_DOWNLOAD_PRIORITY', 'ENABLE_AUTOCHECK', 'FULL_AUTOSYNC')),
	"AUTOCHECK_SCHEDULE" => { type => "one_of", choices => [ "daily", "weekly", "monthly" ], required => 1,
		message => _('Invalid Input') },
	"NOT_ACCESSED_LAST"  => { type => "one_of", choices => [ "week", "month1", "month3", "month6", "year" ],
		required => 1, message => _('Invalid Input') },
);

if (($xlratorsettings{'ACTION'} eq _('Save')) || ($xlratorsettings{'ACTION'} eq _('Save and Restart')))
{
	if (my ($error) = &UI::Validate::check(\%xlratorsettings, \@checks))
	{
		$errormessage = $error;
		goto ERROR;
	}
}

if ($xlratorsettings{'ACTION'} eq _('Save'))
{
	&savesettings;
}

if ($xlratorsettings{'ACTION'} eq _('Save and Restart'))
{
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

if (($xlratorsettings{'ACTION'} eq _('Cancel Download')) || ($xlratorsettings{'ACTION'} eq _('Remove From Cache')))
{
	# The ID is either "<vendor>/<uuid>/<file>" or "download/<vendor>/<file>"
	my @parts = split('/', $xlratorsettings{'ID'}, -1);

	unless ((@parts == 3)
		&& ($parts[0] =~ /^[A-Za-z0-9_-]+\z/)
		&& ($parts[1] =~ /^[A-Za-z0-9_-]+\z/)
		&& ($parts[2] =~ /^[^\/\0\n]+\z/)
		&& ($parts[2] ne '.') && ($parts[2] ne '..'))
	{
		$errormessage = _('Invalid Input');
		$xlratorsettings{'ACTION'} = '';
	}
}

if ($xlratorsettings{'ACTION'} eq _('Remove From Cache'))
{
	$xlratorsettings{'EXTENDED_GUI'} = 'maintenance';

	$updatefile = $xlratorsettings{'ID'};

	unless ($updatefile =~ /^download\//)
	{
		($vendorid,$uuid,$updatefile) = split('/',$updatefile);
		if (-e "$repository/$vendorid/$uuid/$updatefile") { File::Path::remove_tree("$repository/$vendorid/$uuid"); }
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

			kill(9, &General::find_pids_by_cmdline(qr/(?:^|\s)\Q${General::swroot}\E\/updatexlrator\/bin\/download\s.*\s\Q$dlinfo{'SRCURL'}\E\s\d\s\d$/));
			kill(9, &General::find_pids_by_cmdline(qr/(?:^|\s)\/usr\/bin\/wget\s.*\s\Q$dlinfo{'SRCURL'}\E$/));

			unlink("$repository/download/$vendorid/$updatefile.info");
		}

		if (-e "$repository/download/$vendorid/$updatefile")
		{
			unlink("$repository/download/$vendorid/$updatefile");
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

# ----------------------------------------------------
#    Settings dialog
# ----------------------------------------------------

&Header::showhttpheaders();

&Header::openpage(_('Update Accelerator Configuration'), 1, '');


&Header::errorbox($errormessage);

&Header::openbox('100%', 'left', _('Update Accelerator'));

my $form = UI::Form->new(values => \%xlratorsettings, title => _('Common Settings'), rules => \@rules);

$form->checkbox("ENABLE_LOG", _('Enable Log:'));
$form->checkbox("PASSIVE_MODE", _('Delivery Only/No Download Mode:'));
$form->number("MAX_DISK_USAGE", _('Max. Disk Usage:'), size => 3, help => "%");

$form->section(_('Performance Options'));

$form->checkbox("LOW_DOWNLOAD_PRIORITY", _('Lower CPU Priority for Downloads:'));
$form->number("MAX_DOWNLOAD_RATE", _('Max. External Download Rate (kbit/s):'), size => 5);

$form->section(_('Source Checkup'));

$form->checkbox("ENABLE_AUTOCHECK", _('Enable Automatic Source Checkup:'));
$form->select("AUTOCHECK_SCHEDULE", _('Source Checkup Schedule:'), options => [
	[ "daily",   _('Daily') ],
	[ "weekly",  _('Weekly') ],
	[ "monthly", _('Monthly') ],
]);
$form->checkbox("FULL_AUTOSYNC", _('Replace Outdated Files During Checkup:'));

$form->submit(_('Save'));
$form->submit(_('Save and Restart'));

# These buttons only show or hide the statistics and the maintenance
$form->submit(_('Statistics') . ($xlratorsettings{'EXTENDED_GUI'} eq 'statistics' ? " <<" : " >>"), formnovalidate => 1);
$form->submit(_('Maintenance') . ($xlratorsettings{'EXTENDED_GUI'} eq 'maintenance' ? " <<" : " >>"), formnovalidate => 1);

print $form->render();

&Header::closebox();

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

		print "<h6>" . &Header::escape(_('Files being downloaded into the local cache')) . "</h6>\n";

		my $table = UI::Table->new(
			columns => [
				{ html => 1, align => "center" },
				{ title => _('Source'), header_span => 2, html => 1, align => "center" },
				{ },
				{ title => _('Name') },
				{ title => _('Size'), align => "right" },
				{ title => _('Date'), align => "center" },
				{ title => _('Progress'), html => 1, align => "center" },
			],
			legend => 0,
		);

		foreach $updatefile (@downloadfiles)
		{
			$updatefile =~ s/.*:download/download/;
			my $size_updatefile = 0;
			my $mtime = 0;
			if(-e "$repository/$updatefile") {
				$size_updatefile = (-s "$repository/$updatefile");
				$mtime = (stat("$repository/$updatefile"))[9];
			}
			if (-e "$repository/$updatefile.info") {
				&General::readhash("$repository/$updatefile.info", \%dlinfo);
			} else {
				undef(%dlinfo);
			}

			$filedate = &General::format_date($mtime);

			($uuid,$vendorid,$shortname) = split('/',$updatefile);

			my $led;

			if (&General::find_pids_by_cmdline(qr/(?:^|\s)\/usr\/bin\/wget\s.*\s\Q$dlinfo{'SRCURL'}\E$/))
			{
				$led = &Header::icon("led-blue", title => _('Download'));
			} else {
				$led = &Header::icon("led-gray", title => _('Suspended'));
			}

			my ($logo_icon, $logo_name) = @{ $vendor_logos{lc $vendorid} || [ $unknown_source, ucfirst $vendorid ] };

			my $logo = &Header::icon($logo_icon, title => $logo_name, ($logo_icon eq "ipfire" ? (class => "is-small") : ()));

			$shortname = substr($updatefile,rindex($updatefile,"/")+1);
			$shortname =~ s/(.*)_[\da-f]*(\.(exe|cab|psf)$)/$1_*$2/i;

			$filesize = &General::format_bytes($dlinfo{'REMOTESIZE'});
			$dlinfo{'VENDORID'} = ucfirst $vendorid;

			my $percent="0%";
			if ($dlinfo{'REMOTESIZE'} && $size_updatefile)
			{
				$percent=int(100 / ($dlinfo{'REMOTESIZE'} / $size_updatefile))."%";
			}

			$table->add_row([
				$led,
				$logo,
				$dlinfo{'VENDORID'},
				{ text => $shortname, title => "cache:/$updatefile" },
				$filesize,
				$filedate,
				"$percent " . &Header::percentbar($percent),
			], actions => [
				{ action => _('Cancel Download'), image => "remove", title => _('Cancel Download'), hidden => { ID => $updatefile } },
			]);
		}

		print $table->render();
		print &Header::legend(
			[ "led-blue", _('Download') ],
			[ "led-gray", _('Suspended') ],
			[ "delete", _('Cancel Download') ],
		);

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
			($sourceurl) = &General::read_file("$data/source.url");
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
			@requests = &General::read_file("$data/access.log");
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
			my ($cachestatus) = &General::read_file("$data/status");
			$vendorstats{$vendorid."_".$cachestatus}++;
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

unless ($numfiles) { print "<p><em>@{[ _('Local cache is empty') ]}</em></p>\n"; }

print "<h6>" . &Header::escape(_('Disk Usage')) . "</h6>\n";

@dfdata = &General::system_output({ stderr => 0 }, "/bin/df", "-h", $repository);
shift(@dfdata);
chomp(@dfdata);
$dfstr = join(' ',@dfdata);
my ($device,$size,$used,$free,$percent,$mount) = split(' ',$dfstr);

my $diskusage = UI::Table->new(
	columns => [
		{ title => _('Cache Directory') },
		{ title => _('Size'), align => "center" },
		{ title => _('Used'), align => "center" },
		{ title => _('Free'), align => "center" },
		{ title => _('Percentage'), header_span => 2, html => 1 },
		{ align => "right" },
	],
);

$diskusage->add_row([ "[$repository]", $size, $used, $free, &Header::percentbar($percent) // "", $percent ]);

print $diskusage->render();

if ($numfiles)
{
	print "<h6>" . &Header::escape(_('Summary')) . "</h6>\n";

	my $summary = UI::Table->new(
		columns => [
			{ row_header => 1 },
			{ align => "right" },
			{ row_header => 1 },
			{ align => "right" },
		],
		header => 0,
	);

	$summary->add_row([ _('Total Files in Cache:'), $numfiles, _('Total Cache Size:'), $filesize ]);
	$summary->add_row([ _('Cache Efficiency Index:'), $efficiency, _('Total Data Delivered From Cache:'), $cachedtraffic ]);

	print $summary->render();

	print "<h6>" . &Header::escape(_('Statistics by Source')) . "</h6>\n";

	my $table = UI::Table->new(
		columns => [
			{ title => _('Source'), header_span => 2, html => 1, align => "center" },
			{ },
			{ title => _('Files'), align => "right" },
			{ title => _('Cache Size'), align => "right" },
			{ title => _('Data From Cache'), align => "right" },
			{ title_html => &Header::icon("led-green", title => _('Up to Date')), align => "right" },
			{ title_html => &Header::icon("led-yellow", title => _('No Source')), align => "right" },
			{ title_html => &Header::icon("led-red", title => _('Out of Date')), align => "right" },
			{ title_html => &Header::icon("led-gray", title => _('Unknown')), align => "right" },
		],
	);

	foreach $vendorid (@vendors)
	{
		next unless ($vendorstats{$vendorid . "_files"});

		# Show the logo of known sources
		my ($logo, $name) = @{ $vendor_logos{lc $vendorid} || [ $unknown_source, ucfirst $vendorid ] };

		$table->add_row([
			&Header::icon($logo, title => $name, ($logo eq "ipfire" ? (class => "is-small") : ())),
			$name,
			sprintf("%d", $vendorstats{$vendorid . "_files"}),
			&General::format_bytes($vendorstats{$vendorid . "_filesize"} || 0),
			&General::format_bytes($vendorstats{$vendorid . "_cachehits"} || 0),
			sprintf("%d", $vendorstats{$vendorid . "_1"}),
			sprintf("%d", $vendorstats{$vendorid . "_3"}),
			sprintf("%d", $vendorstats{$vendorid . "_2"}),
			sprintf("%d", $vendorstats{$vendorid . "_0"}),
		]);
	}

	print $table->render();

	print &Header::legend(
		[ "led-green", _('Up to Date') ],
		[ "led-yellow", _('No Source') ],
		[ "led-red", _('Out of Date') ],
		[ "led-gray", _('Unknown') ],
	);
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
			($sourceurl) = &General::read_file("$_/source.url");
			$updatefile = substr($sourceurl,rindex($sourceurl,'/')+1,length($sourceurl));
			$_ = $updatefile; tr/[A-Z]/[a-z]/;
			$updatefile = "$_:separator:$vendorid/$uuid/$updatefile";
			push(@repositoryfiles,$updatefile);
		}
	}
}

@repositoryfiles = sort(@repositoryfiles);

unless (@repositoryfiles) { print "<p><em>@{[ _('Local cache is empty') ]}</em></p>\n"; }

print "<h6>" . &Header::escape(_('Disk Usage')) . "</h6>\n";

@dfdata = &General::system_output({ stderr => 0 }, "/bin/df", "-h", $repository);
shift(@dfdata);
chomp(@dfdata);
$dfstr = join(' ',@dfdata);
my ($device,$size,$used,$free,$percent,$mount) = split(' ',$dfstr);

my $diskusage = UI::Table->new(
	columns => [
		{ title => _('Cache Directory') },
		{ title => _('Size'), align => "center" },
		{ title => _('Used'), align => "center" },
		{ title => _('Free'), align => "center" },
		{ title => _('Percentage'), header_span => 2, html => 1 },
		{ align => "right" },
	],
);

$diskusage->add_row([ "[$repository]", $size, $used, $free, &Header::percentbar($percent) // "", $percent ]);

print $diskusage->render();

if (@repositoryfiles)
{
	my $form = UI::Form->new(values => \%xlratorsettings, title => _('All Files ...'));

	$form->group(_('Not Accessed Since'), [
		{ type => "checkbox", name => "REMOVE_OBSOLETE" },
		{ type => "select", name => "NOT_ACCESSED_LAST", options => [
			[ "week",   _('One Week') ],
			[ "month1", _('One Month') ],
			[ "month3", _('Three Months') ],
			[ "month6", _('Six Months') ],
			[ "year",   _('One Year') ],
		] },
	]);
	$form->checkbox("REMOVE_NOSOURCE", undef, label_html => &Header::escape(_('Marked As')) . " "
		. &Header::icon("led-yellow", title => _('No Source'))
		. " [<em>" . &Header::escape(_('No Source')) . "</em>]");
	$form->checkbox("REMOVE_OUTDATED", undef, label_html => &Header::escape(_('Marked As')) . " "
		. &Header::icon("led-red", title => _('Out of Date'))
		. " [<em>" . &Header::escape(_('Out of Date')) . "</em>]");

	$form->submit(_('Purge'));

	print $form->render();

	&printcurrentfiles(_('Current Files in Local Cache'), @repositoryfiles);
	print &Header::legend({ label => _('Status:') },
		[ "led-green", _('Up to Date') ],
		[ "led-yellow", _('No Source') ],
		[ "led-red", _('Out of Date') ],
		[ "led-blue", _('Download') ],
		[ "led-gray", _('Unknown') ],
	);

	print &Header::legend({ label => _('Source:') },
		(map { [ @{ $vendor_logos{$_} }, ($_ eq "ipfire") ? (class => "is-small") : () ] }
			qw(adobe apple avast linux microsoft symantec trendmicro ipfire avira avg)),
		[ $unknown_source, _('Other') ],
	);
}

&Header::closebox();

}

# =====================================================================================


&Header::closepage();

# -------------------------------------------------------------------

sub printcurrentfiles
{
	my $title = shift;
	my @files = @_;

	print "<h6>" . &Header::escape(_('Current Files in Local Cache')) . "</h6>\n";

	my $table = UI::Table->new(
		columns => [
			{ html => 1, align => "center" },
			{ html => 1, align => "center" },
			{ title => _('Name'), html => 1 },
			{ title => _('Size'), align => "right" },
			{ title => _('Date'), align => "center" },
			{ title_html => &Header::icon("reload", title => _('Last Cache Access')), align => "center" },
			{ title_html => &Header::icon("globe", title => _('Last Source Checkup')), align => "center" },
		],
		legend => 0,
	);

	foreach $updatefile (@files)
	{
		$updatefile =~ s/.*:separator://;
		my $size_updatefile = 0;
		my $mtime = 0;
		if(-e "$repository/$updatefile") {
			$size_updatefile = (-s "$repository/$updatefile");
			$mtime = (stat("$repository/$updatefile"))[9];
		}

		$filesize = &General::format_bytes($size_updatefile);

		$filedate = &General::format_date($mtime);

		$lastaccess = "n/a";
		$lastcheck  = "n/a";

		$status = $sfUnknown;

		unless ($updatefile =~ /^download\//)
		{
			($vendorid,$uuid,$shortname) = split('/',$updatefile);

			if (-e "$repository/$vendorid/$uuid/access.log")
			{
				@metadata = &General::read_file("$repository/$vendorid/$uuid/access.log");

				if (&General::is_number($metadata[-1], 1)) { $lastaccess = &General::format_date($metadata[-1]); }
			}
			if (-e "$repository/$vendorid/$uuid/checkup.log")
			{
				@metadata = &General::read_file("$repository/$vendorid/$uuid/checkup.log");

				if (&General::is_number($metadata[-1], 1)) { $lastcheck = &General::format_date($metadata[-1]); }
			}
			if (-e "$repository/$vendorid/$uuid/status")
			{
				@metadata = &General::read_file("$repository/$vendorid/$uuid/status");
				$status = $metadata[-1];
			}
		} else {
			($uuid,$vendorid,$shortname) = split('/',$updatefile);
			$status = $sfOutdated;
		}

		my $led = "";

		if ($status == $sfUnknown)
		{
			$led = &Header::icon("led-gray", title => _('Unknown'));
		}
		if ($status == $sfOk)
		{
			$led = &Header::icon("led-green", title => _('Up to Date'));
		}
		if ($status == $sfNoSource)
		{
			$led = &Header::icon("led-yellow", title => _('No Source'));
		}
		if (($status == $sfOutdated) && (!($updatefile =~ /^download\//i)))
		{
			$led = &Header::icon("led-red", title => _('Out of Date'));
		}
		if (($status == $sfOutdated) && ($updatefile =~ /^download\//i))
		{
			$led = &Header::icon("led-blue", title => _('Download'));
		}

		# Show the logo of known sources
		my ($logo, $name) = @{ $vendor_logos{lc $vendorid} || [ $unknown_source, ucfirst $vendorid ] };

		$shortname = substr($updatefile,rindex($updatefile,"/")+1);
		$shortname =~ s/(.*)_[\da-f]*(\.(exe|cab|psf)$)/$1_*$2/i;

		$table->add_row([
			$led,
			&Header::icon($logo, title => $name, ($logo eq "ipfire" ? (class => "is-small") : ())),
			{
				html  => "<a href='" . &Header::escape("/updatecache/" . join("/", map { URI::Escape::uri_escape($_) } split("/", $updatefile))) . "'>"
					. &Header::escape($shortname) . "</a>",
				title => "cache:/$updatefile",
			},
			$filesize,
			$filedate,
			$lastaccess,
			$lastcheck,
		], actions => [
			{ action => _('Remove From Cache'), image => "remove", title => _('Remove From Cache'), hidden => { ID => $updatefile } },
		]);
	}

	print $table->render();

	print &Header::legend(
		[ "reload", _('Last Cache Access') ],
		[ "globe", _('Last Source Checkup') ],
		[ "delete", _('Remove From Cache') ],
	);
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

