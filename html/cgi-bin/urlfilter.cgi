#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2005-2025  IPFire Team                                        #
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

use File::Copy;
use UI::Form;
use UI::Table;
use UI::Validate;
use File::Path ();

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";

my $http_port='81';
my %netsettings=();
my %mainsettings=();
my %proxysettings=();
my %filtersettings=();
my %tcsettings=();
my %uqsettings=();
my %besettings=();
my %updatesettings=();
my $id=0;
my $line='';
my $i=0;
my $n=0;
my $time='';
my $category='';
my $section='';
my $blacklist='';
my $blistbackup='';

my $changed = 'no';
my $tcfile = "${General::swroot}/urlfilter/timeconst";
my $uqfile = "${General::swroot}/urlfilter/userquota";
my $dbdir = "${General::swroot}/urlfilter/blacklists";
my $editdir = "${General::swroot}/urlfilter/editor";
my $templatedir = "/srv/web/ipfire/html/redirect-templates";
my $repository = "/var/urlrepo";

my $sourceurlfile = "${General::swroot}/urlfilter/autoupdate/autoupdate.urls";
my $updconffile = "${General::swroot}/urlfilter/autoupdate/autoupdate.conf";
my $updflagfile = "${General::swroot}/urlfilter/blacklists/.autoupdate.last";

my $errormessage='';
my $settings_read=0;
my $updatemessage='';
my $restoremessage='';
my $buttontext='';
my $source_name='';
my $source_url='';
my $blacklistage=0;

my @repositorylist=();
my @repositoryfiles=();
my @categories=();
my @selectedcategories=();
my @filtergroups=();
my @tclist=();
my @uqlist=();
my @source_urllist=();
my @clients=();
my @temp=();

my $lastslashpos=0;

my $toggle='';
my $led='';
my $ldesc='';

if (! -d $dbdir) { mkdir("$dbdir"); }
if (! -e $tcfile) { &General::touch($tcfile); }
if (! -e $uqfile) { &General::touch($uqfile); }
if (! -e $sourceurlfile) { &General::touch($sourceurlfile); }

&General::readhash("${General::swroot}/ethernet/settings", \%netsettings);
&General::readhash("${General::swroot}/main/settings", \%mainsettings);
&General::readhash("${General::swroot}/proxy/settings", \%proxysettings);

&readblockcategories;

@tclist = &General::read_file($tcfile, { keep_newlines => 1 });
@uqlist = &General::read_file($uqfile, { keep_newlines => 1 });
@source_urllist = &General::read_file($sourceurlfile);

$filtersettings{'ENABLE_CUSTOM_BLACKLIST'} = 'off';
$filtersettings{'ENABLE_CUSTOM_WHITELIST'} = 'off';
$filtersettings{'ENABLE_CUSTOM_EXPRESSIONS'} = 'off';
$filtersettings{'BLOCK_EXECUTABLES'} = 'off';
$filtersettings{'BLOCK_AUDIO-VIDEO'} = 'off';
$filtersettings{'BLOCK_ARCHIVES'} = 'off';
$filtersettings{'ENABLE_REWRITE'} = 'off';
$filtersettings{'UNFILTERED_CLIENTS'} = '';
$filtersettings{'BANNED_CLIENTS'} = '';
$filtersettings{'SHOW_CATEGORY'} = 'off';
$filtersettings{'SHOW_URL'} = 'off';
$filtersettings{'SHOW_IP'} = 'off';
$filtersettings{'ENABLE_DNSERROR'} = 'off';
$filtersettings{'ENABLE_JPEG'} = 'off';
$filtersettings{'REDIRECT_PAGE'} = '';
$filtersettings{'MSG_TEXT_1'} = '';
$filtersettings{'MSG_TEXT_2'} = '';
$filtersettings{'MSG_TEXT_3'} = '';
$filtersettings{'ENABLE_EXPR_LISTS'} = 'off';
$filtersettings{'BLOCK_IP_ADDR'} = 'off';
$filtersettings{'BLOCK_ALL'} = 'off';
$filtersettings{'ENABLE_EMPTY_ADS'} = 'off';
$filtersettings{'ENABLE_GLOBAL_WHITELIST'} = 'off';
$filtersettings{'ENABLE_LOG'} = 'off';
$filtersettings{'ENABLE_USERNAME_LOG'} = 'off';
$filtersettings{'ENABLE_CATEGORY_LOG'} = 'off';
$filtersettings{'ENABLE_AUTOUPDATE'} = 'off';
$filtersettings{'REDIRECT_TEMPLATE'} = 'legacy';

$filtersettings{'ACTION'} = '';
$filtersettings{'VALID'} = '';

&Header::getcgihash(\%filtersettings);
&Header::getcgihash(\%tcsettings);
&Header::getcgihash(\%uqsettings);
&Header::getcgihash(\%besettings);

# What has been submitted (the settings are read again from disk below)
my %submitted = %filtersettings;

if (($filtersettings{'ACTION'} eq _('Save')) ||
    ($filtersettings{'ACTION'} eq _('Save and Restart')) ||
    ($filtersettings{'ACTION'} eq _('Upload File')) ||
    ($filtersettings{'ACTION'} eq _('Remove File From Repository')) ||
    ($filtersettings{'ACTION'} eq _('Upload Blacklist')) ||
    ($filtersettings{'ACTION'} eq _('Create Backup File')) ||
    ($filtersettings{'ACTION'} eq _('Import Backup File')))
{

	@clients = split(/\n/,$filtersettings{'UNFILTERED_CLIENTS'});
	foreach (@clients)
	{
		s/^\s+//g; s/\s+$//g; s/\s+-\s+/-/g; s/\s+/ /g; s/\n//g;
		if (/.*-.*-.*/) { $errormessage = _('Invalid IP Address or Network Mask'); &UI::Validate::mark("UNFILTERED_CLIENTS"); }
		@temp = split(/-/);
		foreach (@temp) { unless (&Network::check_ip_address_or_subnet($_)) { $errormessage = _('Invalid IP Address or Network Mask'); &UI::Validate::mark("UNFILTERED_CLIENTS"); } }
	}
	@clients = split(/\n/,$filtersettings{'BANNED_CLIENTS'});
	foreach (@clients)
	{
		s/^\s+//g; s/\s+$//g; s/\s+-\s+/-/g; s/\s+/ /g; s/\n//g;
		if (/.*-.*-.*/) { $errormessage = _('Invalid IP Address or Network Mask'); &UI::Validate::mark("BANNED_CLIENTS"); }
		@temp = split(/-/);
		foreach (@temp) { unless (&Network::check_ip_address_or_subnet($_)) { $errormessage = _('Invalid IP Address or Network Mask'); &UI::Validate::mark("BANNED_CLIENTS"); } }
	}
	if ($errormessage) { goto ERROR; }

	if ((!($filtersettings{'REDIRECT_PAGE'} eq '')) && (!($filtersettings{'REDIRECT_PAGE'} =~ /^https?:\/\//)))
	{
		$filtersettings{'REDIRECT_PAGE'} = "http://".$filtersettings{'REDIRECT_PAGE'};
	}

	if ($filtersettings{'ACTION'} eq _('Remove File From Repository'))
	{
		# Only remove files that are actually in the repository
		if (grep { $_ eq "$repository/$filtersettings{'ID'}" } <$repository/*>)
		{
			unlink("$repository/$filtersettings{'ID'}");
		}
		$filtersettings{'ACTION'} = _('Manage Repository');
	}

	if ($filtersettings{'ACTION'} eq _('Upload File'))
	{
		&Header::getcgihash(\%filtersettings, {'wantfile' => 1, 'filevar' => 'UPLOADFILE'});

		$filtersettings{'ACTION'} = _('Manage Repository');
		$_ = $filtersettings{'UPLOADFILE'};
		tr/\\/\//;
		$_ = substr($_,rindex($_,"/")+1);

		# The file name is used in a rewrite rule in squidGuard.conf
		if ($_ && !/^[A-Za-z0-9_+\-][A-Za-z0-9_.+\-]*\z/)
		{
			$errormessage = _('Invalid Input');
			&UI::Validate::mark("UPLOADFILE");
			goto ERROR;
		}

		if ($_) {
			if (copy($filtersettings{'UPLOADFILE'}, "$repository/$_") != 1)
			{
				$errormessage = $!;
				goto ERROR;
			}
		}

	}

	if ($filtersettings{'ACTION'} eq _('Upload Blacklist'))
	{
		&Header::getcgihash(\%filtersettings, {'wantfile' => 1, 'filevar' => 'UPDATEFILE'});

		if (!($filtersettings{'UPDATEFILE'} =~ /.tar.gz$/))
		{
			$errormessage = _('File does not have the extension .tar.gz');
			goto ERROR;
		}

		if (copy($filtersettings{'UPDATEFILE'}, "${General::swroot}/urlfilter/blacklists.tar.gz") != 1)
		{
			$errormessage = $!;
			goto ERROR;
		}

		if (!(-d "${General::swroot}/urlfilter/update")) { mkdir("${General::swroot}/urlfilter/update"); }

		my $exitcode = &General::system("/bin/tar", "--no-same-owner", "-xzf", "${General::swroot}/urlfilter/blacklists.tar.gz", "-C", "${General::swroot}/urlfilter/update");

		if ($exitcode > 0)
		{
			$errormessage = _('Could not extract files from tar archive');
		} else {

			if (-d "${General::swroot}/urlfilter/update/BL")
			{
				rename("${General::swroot}/urlfilter/update/BL", "${General::swroot}/urlfilter/update/blacklists");
			}

			if (-d "${General::swroot}/urlfilter/update/category")
			{
				rename("${General::swroot}/urlfilter/update/category", "${General::swroot}/urlfilter/update/blacklists");
			}

			if (!(-d "${General::swroot}/urlfilter/update/blacklists"))
			{
				$errormessage = _('File is not a squidGuard compatible blacklist');
			} else {
				&General::system("cp", "-r", glob("${General::swroot}/urlfilter/update/blacklists/*"), $dbdir);

				&readblockcategories;
				&readcustomlists;

				&writeconfigfile;

				$updatemessage = _('Blacklist upload successfully completed.');
				&General::system_background("${General::swroot}/urlfilter/bin/prebuild.pl");
				&General::log("installpackage[urlfilter]", "URL filter blacklist - Blacklist update from local source completed");
			}
		}
		if (-d "${General::swroot}/urlfilter/update") { File::Path::remove_tree("${General::swroot}/urlfilter/update"); }
		if (-e "${General::swroot}/urlfilter/blacklists.tar.gz") { unlink("${General::swroot}/urlfilter/blacklists.tar.gz"); }
		if ($errormessage) { goto ERROR; }
	}

	if ($filtersettings{'ACTION'} eq _('Create Backup File'))
	{
		$blistbackup = ($filtersettings{'ENABLE_FULLBACKUP'} eq 'on') ? "blacklists" : "blacklists/custom";
		if (&General::system("/bin/tar", "-C", "${General::swroot}/urlfilter", "-czf", "${General::swroot}/urlfilter/backup.tar.gz", "settings", "timeconst", "userquota", "autoupdate", "$blistbackup"))
		{
			$errormessage = _('Unable to Create Backup File');
			goto ERROR;
		}
		else
		{
			&Header::send_file("${General::swroot}/urlfilter/backup.tar.gz", "urlfilter-backup.tar.gz", "application/gzip");

			if (-e "${General::swroot}/urlfilter/backup.tar.gz") { unlink("${General::swroot}/urlfilter/backup.tar.gz"); }
			exit;
		}
	}

	if ($filtersettings{'ACTION'} eq _('Import Backup File'))
	{
		&Header::getcgihash(\%filtersettings, {'wantfile' => 1, 'filevar' => 'UPDATEFILE'});

		if (!($filtersettings{'UPDATEFILE'} =~ /.tar.gz$/))
		{
			$errormessage = _('File does not have the extension .tar.gz');
			goto ERROR;
		}

		if (!(-d "${General::swroot}/urlfilter/restore")) { mkdir("${General::swroot}/urlfilter/restore"); }

		if (copy($filtersettings{'UPDATEFILE'}, "${General::swroot}/urlfilter/backup.tar.gz") != 1)
		{
			$errormessage = $!;
		}

		my $exitcode = &General::system("/bin/tar", "--no-same-owner", "--preserve-permissions", "-xzf", "${General::swroot}/urlfilter/backup.tar.gz", "-C", "${General::swroot}/urlfilter/restore");
		if ($exitcode > 0)
		{
			$errormessage = _('Could not extract files from tar archive');
		} else {
			if (!(-e "${General::swroot}/urlfilter/restore/settings"))
			{
				$errormessage = _('File is not a valid URL filter backup file');
			} else {
				&General::system("cp", "-rp", glob("${General::swroot}/urlfilter/restore/*"), "${General::swroot}/urlfilter/");
				&readblockcategories;
				&readcustomlists;
				&writeconfigfile;

				$restoremessage = _('URL filter configuration has been restored. The URL filter must be restarted to activate the new settings.');
			}
		}

		if (-e "${General::swroot}/urlfilter/backup.tar.gz") { unlink("${General::swroot}/urlfilter/backup.tar.gz"); }
		if (-d "${General::swroot}/urlfilter/restore") { File::Path::remove_tree("${General::swroot}/urlfilter/restore"); }
		if ($errormessage) { goto ERROR; }
	}

	if (($filtersettings{'ACTION'} eq _('Save')) || ($filtersettings{'ACTION'} eq _('Save and Restart')))
	{
		# The template name is used in a path by redirect.cgi
		if (!(($filtersettings{'REDIRECT_TEMPLATE'} =~ /^[A-Za-z0-9_-]+\z/) && (-e "$templatedir/$filtersettings{'REDIRECT_TEMPLATE'}/template.html")))
		{
			$errormessage = _('Invalid Input');
			&UI::Validate::mark("REDIRECT_TEMPLATE");
			goto ERROR;
		}

		my @errors = &UI::Validate::check(\%filtersettings, {
			# The URL is written into squidGuard.conf
			"REDIRECT_PAGE" => { type => "pattern", pattern => 'https?:\/\/[^\s\{\}\#\"\']+',
				message => _('Invalid URL:') . " " . &Header::escape($filtersettings{'REDIRECT_PAGE'}) },
		});

		if (@errors)
		{
			$errormessage = $errors[0];
			goto ERROR;
		}
	}

	if ($filtersettings{'ACTION'} eq _('Save'))
	{
              	$filtersettings{'VALID'} = 'yes';
		&savesettings;
	}

	if ($filtersettings{'ACTION'} eq _('Save and Restart'))
	{
		if ((!(-e "${General::swroot}/proxy/enable")) && (!(-e "${General::swroot}/proxy/enable_blue")))
		{
			$errormessage = _('Web proxy service must be enabled to use URL filter');
			goto ERROR;
		}
		if (!($proxysettings{'ENABLE_FILTER'} eq 'on'))
		{
			$errormessage = _('URL filter is not enabled on the Web proxy page');
			goto ERROR;
		}

              	$filtersettings{'VALID'} = 'yes';
		&savesettings;

		&General::system('/usr/local/bin/squidctrl', 'restart');
	}
}

if ($tcsettings{'ACTION'} eq _('Set Time Constraints')) { $tcsettings{'TCMODE'} = 'on'}

# The rules to check the definition, the days and the times of time constraints
my $tcrules = [
	"DEFINITION" => { type => "one_of", choices => [ "within", "outside" ], required => 1, message => _('Invalid Input') },
	"ACCESS"     => { type => "one_of", choices => [ "block", "allow" ],    required => 1, message => _('Invalid Input') },

	(map { ($_ => { type => "one_of", choices => [ "on", "off" ], message => _('Invalid Input') }) }
		('MON', 'TUE', 'WED', 'THU', 'FRI', 'SAT', 'SUN')),

	(map { (
		"${_}_HOUR"   => { type => "pattern", pattern => '[01]\d|2[0-4]', required => 1,
			message => _('Error in Time Space Declaration') },
		"${_}_MINUTE" => { type => "one_of", choices => [ "00", "15", "30", "45" ], required => 1,
			message => _('Error in Time Space Declaration') },
	) } ('FROM', 'TO')),
];

if (($tcsettings{'MODE'} eq 'TIMECONSTRAINT') && ($tcsettings{'ACTION'} eq _('Add')))
{
	$tcsettings{'TCMODE'}='on';

	if (!$tcsettings{'DST'})
	{
		$errormessage=_('There must be at least one category selected');
		&UI::Validate::mark("DST");
	}

	if (!$tcsettings{'SRC'})
	{
		$errormessage=_('Source cannot be empty');
		&UI::Validate::mark("SRC");
	}

	if (!($tcsettings{'TO_HOUR'}.$tcsettings{'TO_MINUTE'} gt $tcsettings{'FROM_HOUR'}.$tcsettings{'FROM_MINUTE'}))
	{
		$errormessage=_('Error in Time Space Declaration');
		&UI::Validate::mark("FROM_HOUR", "FROM_MINUTE", "TO_HOUR", "TO_MINUTE");
	}

	if (!(($tcsettings{'MON'} eq 'on') || ($tcsettings{'TUE'} eq 'on') || ($tcsettings{'WED'} eq 'on') || ($tcsettings{'THU'} eq 'on') || ($tcsettings{'FRI'} eq 'on') || ($tcsettings{'SAT'} eq 'on') || ($tcsettings{'SUN'} eq 'on')))
	{
		$errormessage=_('There must be at least one day selected');
		&UI::Validate::mark('MON', 'TUE', 'WED', 'THU', 'FRI', 'SAT', 'SUN');
	}

	# The last error is shown
	my @errors = &UI::Validate::check(\%tcsettings, $tcrules);
	$errormessage = $errors[-1] if (@errors);

	# Only allow categories that are offered in the drop-down list
	foreach (split(/\|/, $tcsettings{'DST'}))
	{
		my $dst = $_;
		unless (grep { $_ eq $dst } ('any', 'in-addr', 'files', 'custom-blocked', 'custom-expressions', @categories))
		{
			$errormessage=_('Invalid Input');
			&UI::Validate::mark("DST");
		}
	}

	# The clients are written into squidGuard.conf either as addresses or as user names
	my %srctypes = ();
	$_ = $tcsettings{'SRC'}; s/\s+-\s+/-/g;
	foreach (split(/\s+/))
	{
		next if ($_ eq '');
		@temp = split(/-/);
		if ((@temp <= 2) && !(grep { !&Network::check_ip_address_or_subnet($_) } @temp))
		{
			$srctypes{'ip'} = 1;
		} elsif (/^[\w.@\$\\-]+\z/) {
			$srctypes{'user'} = 1;
		} else {
			$errormessage=_('Invalid Input');
			&UI::Validate::mark("SRC");
		}
	}
	if (keys(%srctypes) > 1) { $errormessage=_('Invalid Input'); &UI::Validate::mark("SRC"); }

	# The remark is stored in a comma-separated file
	if ($tcsettings{'COMMENT'} =~ /[,\r\n]/)
	{
		$errormessage=_('Invalid characters in remark.');
		&UI::Validate::mark("COMMENT");
	}

	unless (($tcsettings{'EDITING'} eq 'no') || &General::is_number($tcsettings{'EDITING'}))
	{
		$errormessage=_('Invalid Input');
	}

	if (!$errormessage)
	{
		# transform to pre1.8 client definitions
		@clients = split(/\n/,$tcsettings{'SRC'});
		undef $tcsettings{'SRC'};
		foreach(@clients)
		{
			s/^\s+//g; s/\s+$//g; s/\s+-\s+/-/g; s/\s+/ /g; s/\n//g;
			$tcsettings{'SRC'} .= "$_ ";
		}
		$tcsettings{'SRC'} =~ s/\s+$//;

		if ($tcsettings{'DST'} =~ /^any/) { $tcsettings{'DST'} = 'any'; }
		if ($tcsettings{'ENABLERULE'} eq 'on') { $tcsettings{'ACTIVE'} = $tcsettings{'ENABLERULE'}; } else { $tcsettings{'ACTIVE'} = 'off'}

		$tcsettings{'ENABLERULE'} = 'on';
		my $rule = "$tcsettings{'DEFINITION'},$tcsettings{'MON'},$tcsettings{'TUE'},$tcsettings{'WED'},$tcsettings{'THU'},$tcsettings{'FRI'},$tcsettings{'SAT'},$tcsettings{'SUN'},$tcsettings{'FROM_HOUR'},$tcsettings{'FROM_MINUTE'},$tcsettings{'TO_HOUR'},$tcsettings{'TO_MINUTE'},$tcsettings{'SRC'},$tcsettings{'DST'},$tcsettings{'ACCESS'},$tcsettings{'ACTIVE'},$tcsettings{'COMMENT'}\n";

		if($tcsettings{'EDITING'} eq 'no') {
			&General::append_file($tcfile, $rule);
		} else {
			my @lines = ();
			$id = 0;
			foreach $line (@tclist)
			{
				$id++;
				push(@lines, ($tcsettings{'EDITING'} eq $id) ? $rule : $line);
			}
			&General::write_file($tcfile, @lines);
		}
		undef %tcsettings;
		$tcsettings{'CHANGED'}='yes';
		$tcsettings{'TCMODE'}='on';
		$changed = 'yes';
	} else {
		if ($tcsettings{'EDITING'} ne 'no')
		{
			$tcsettings{'ACTION'} = _('Edit');
			$tcsettings{'ID'} = $tcsettings{'EDITING'};
		}
	}
}

if (($tcsettings{'MODE'} eq 'TIMECONSTRAINT') && ($tcsettings{'ACTION'} eq _('Copy')) && (!$errormessage))
{
	$id = 0;
	foreach $line (@tclist)
	{
		$id++;
		if ($tcsettings{'ID'} eq $id)
		{
			chomp($line);
			@temp = split(/\,/,$line);
			$tcsettings{'DEFINITION'} = $temp[0];
			$tcsettings{'MON'} = $temp[1];
			$tcsettings{'TUE'} = $temp[2];
			$tcsettings{'WED'} = $temp[3];
			$tcsettings{'THU'} = $temp[4];
			$tcsettings{'FRI'} = $temp[5];
			$tcsettings{'SAT'} = $temp[6];
			$tcsettings{'SUN'} = $temp[7];
			$tcsettings{'FROM_HOUR'} = $temp[8];
			$tcsettings{'FROM_MINUTE'} = $temp[9];
			$tcsettings{'TO_HOUR'} = $temp[10];
			$tcsettings{'TO_MINUTE'} = $temp[11];
			$tcsettings{'SRC'} = $temp[12];
			$tcsettings{'DST'} = $temp[13];
			$tcsettings{'ACCESS'} = $temp[14];
			$tcsettings{'ENABLERULE'} = $temp[15];
			$tcsettings{'COMMENT'} = $temp[16];
		}
	}
	$tcsettings{'TCMODE'}='on';
}

if (($tcsettings{'MODE'} eq 'TIMECONSTRAINT') && ($tcsettings{'ACTION'} eq _('Remove')))
{
	$id = 0;
	&General::write_file($tcfile, grep { ++$id ne $tcsettings{'ID'} } @tclist);
	$tcsettings{'CHANGED'}='yes';
	$tcsettings{'TCMODE'}='on';
}

if (($tcsettings{'MODE'} eq 'TIMECONSTRAINT') && ($tcsettings{'ACTION'} eq _('Restart URL Filter')))
{
	if (!($proxysettings{'ENABLE_FILTER'} eq 'on'))
	{
		$errormessage = _('URL filter is not enabled on the Web proxy page');
	}
	if ((!(-e "${General::swroot}/proxy/enable")) && (!(-e "${General::swroot}/proxy/enable_blue")))
	{
		$errormessage = _('Web proxy service must be enabled to use URL filter');
	}

	if (!$errormessage) { &General::system('/usr/local/bin/squidctrl', 'restart'); }
	$tcsettings{'TCMODE'}='on';
}

if (($tcsettings{'MODE'} eq 'TIMECONSTRAINT') && ($tcsettings{'ACTION'} eq _('Enable or Disable')))
{
	my @lines = ();
	$id = 0;
	foreach $line (@tclist)
	{
		$id++;
		unless ($tcsettings{'ID'} eq $id) { push(@lines, $line); }
		else
		{
			chomp($line);
			@temp = split(/\,/,$line);
			if ($temp[15] eq 'on') { $temp[15] = 'off'; } else { $temp[15] = 'on' }
			push(@lines, "$temp[0],$temp[1],$temp[2],$temp[3],$temp[4],$temp[5],$temp[6],$temp[7],$temp[8],$temp[9],$temp[10],$temp[11],$temp[12],$temp[13],$temp[14],$temp[15],$temp[16]\n");
		}
	}
	&General::write_file($tcfile, @lines);
	$tcsettings{'CHANGED'}='yes';
	$tcsettings{'TCMODE'}='on';
}

if (($tcsettings{'MODE'} eq 'TIMECONSTRAINT') && ($tcsettings{'ACTION'} eq _('Edit')) && (!$errormessage))
{
	$id = 0;
	foreach $line (@tclist)
	{
		$id++;
		if ($tcsettings{'ID'} eq $id)
		{
			chomp($line);
			@temp = split(/\,/,$line);
			$tcsettings{'DEFINITION'} = $temp[0];
			$tcsettings{'MON'} = $temp[1];
			$tcsettings{'TUE'} = $temp[2];
			$tcsettings{'WED'} = $temp[3];
			$tcsettings{'THU'} = $temp[4];
			$tcsettings{'FRI'} = $temp[5];
			$tcsettings{'SAT'} = $temp[6];
			$tcsettings{'SUN'} = $temp[7];
			$tcsettings{'FROM_HOUR'} = $temp[8];
			$tcsettings{'FROM_MINUTE'} = $temp[9];
			$tcsettings{'TO_HOUR'} = $temp[10];
			$tcsettings{'TO_MINUTE'} = $temp[11];
			$tcsettings{'SRC'} = $temp[12];
			$tcsettings{'DST'} = $temp[13];
			$tcsettings{'ACCESS'} = $temp[14];
			$tcsettings{'ENABLERULE'} = $temp[15];
			$tcsettings{'COMMENT'} = $temp[16];
		}
	}
	$tcsettings{'TCMODE'}='on';
}

if ((!$errormessage) && (!($tcsettings{'ACTION'} eq _('Copy'))) && (!($tcsettings{'ACTION'} eq _('Edit')))) {
	$tcsettings{'ENABLERULE'}='on';
	$tcsettings{'TO_HOUR'}='24';
}

if ($uqsettings{'ACTION'} eq _('Set User Quota')) { $uqsettings{'UQMODE'} = 'on'}

# The rules to check the time quota, the activity detection and the renewal of user quotas
my $uqrules = [
	"TIME_QUOTA" => { type => "number", min => 1, required => 1, message => _('Invalid Value for Time Quota') },
	"SPORADIC"   => { type => "one_of", choices => [ "0", "300", "900" ], required => 1, message => _('Invalid Input') },
	"RENEWAL"    => { type => "one_of", choices => [ "hourly", "daily", "weekly" ], required => 1, message => _('Invalid Input') },
];

if (($uqsettings{'MODE'} eq 'USERQUOTA') && ($uqsettings{'ACTION'} eq _('Add')))
{
	$uqsettings{'UQMODE'}='on';

	# The last error is shown
	my @errors = &UI::Validate::check(\%uqsettings, $uqrules);
	$errormessage = $errors[-1] if (@errors);

	@temp = split(/\n/,$uqsettings{'QUOTA_USERS'});
	undef $uqsettings{'QUOTA_USERS'};
	foreach (@temp)
	{
		s/^\s+//g; s/\s+$//g;
		if ($_) { $uqsettings{'QUOTA_USERS'} .= $_."\n"; }
	}

	if ($uqsettings{'QUOTA_USERS'} eq '')
	{
		$errormessage=_('At least one username is required');
		&UI::Validate::mark("QUOTA_USERS");
	}

	$_  = $uqsettings{'QUOTA_USERS'};
	chomp; s/\n/|/g;
	my $quota_users = $_;

	if ($uqsettings{'QUOTA_USERS'} =~ /\\/)
	{
		$errormessage=_('Invalid Username');
		&UI::Validate::mark("QUOTA_USERS");
	}

	unless (($uqsettings{'EDITING'} eq 'no') || &General::is_number($uqsettings{'EDITING'}))
	{
		$errormessage=_('Invalid Input');
	}

	if (!$errormessage) {
		if ($uqsettings{'ENABLEQUOTA'} eq 'on') { $uqsettings{'ACTIVE'} = $uqsettings{'ENABLEQUOTA'}; } else { $uqsettings{'ACTIVE'} = 'off'}

		$uqsettings{'ENABLERULE'} = 'on';
		my $rule = "$uqsettings{'TIME_QUOTA'},$uqsettings{'SPORADIC'},$uqsettings{'RENEWAL'},$quota_users,$uqsettings{'ACTIVE'}\n";

		if($uqsettings{'EDITING'} eq 'no') {
			&General::append_file($uqfile, $rule);
		} else {
			my @lines = ();
			$id = 0;
			foreach $line (@uqlist)
			{
				$id++;
				push(@lines, ($uqsettings{'EDITING'} eq $id) ? $rule : $line);
			}
			&General::write_file($uqfile, @lines);
		}
		undef %uqsettings;
		$uqsettings{'CHANGED'}='yes';
		$uqsettings{'MODE'}='USERQUOTA';
		$uqsettings{'UQMODE'}='on';
		$changed = 'yes';
	} else {
		if ($uqsettings{'EDITING'} ne 'no')
		{
			$uqsettings{'ACTION'} = _('Edit');
			$uqsettings{'ID'} = $uqsettings{'EDITING'};
		}
	}
}

if (($uqsettings{'MODE'} eq 'USERQUOTA') && ($uqsettings{'ACTION'} eq _('Remove')))
{
	$id = 0;
	&General::write_file($uqfile, grep { ++$id ne $uqsettings{'ID'} } @uqlist);
	$uqsettings{'CHANGED'}='yes';
	$uqsettings{'UQMODE'}='on';
}

if (!$errormessage) {
	$uqsettings{'ENABLEQUOTA'}='on';
}

if (($uqsettings{'MODE'} eq 'USERQUOTA') && ($uqsettings{'ACTION'} eq _('Edit')) && (!$errormessage))
{
	$id = 0;
	foreach $line (@uqlist)
	{
		$id++;
		if ($uqsettings{'ID'} eq $id)
		{
			chomp($line);
			@temp = split(/\,/,$line);
			$uqsettings{'TIME_QUOTA'} = $temp[0];
			$uqsettings{'SPORADIC'} = $temp[1];
			$uqsettings{'RENEWAL'} = $temp[2];
			$uqsettings{'QUOTA_USERS'} = $temp[3];
			$uqsettings{'ENABLEQUOTA'} = $temp[4];
		}
	}
	$uqsettings{'UQMODE'}='on';
}

if (($uqsettings{'MODE'} eq 'USERQUOTA') && ($uqsettings{'ACTION'} eq _('Enable or Disable')))
{
	my @lines = ();
	$id = 0;
	foreach $line (@uqlist)
	{
		$id++;
		unless ($uqsettings{'ID'} eq $id) { push(@lines, $line); }
		else
		{
			chomp($line);
			@temp = split(/\,/,$line);
			if ($temp[4] eq 'on') { $temp[4] = 'off'; } else { $temp[4] = 'on' }
			push(@lines, "$temp[0],$temp[1],$temp[2],$temp[3],$temp[4]\n");
		}
	}
	&General::write_file($uqfile, @lines);
	$uqsettings{'CHANGED'}='yes';
	$uqsettings{'UQMODE'}='on';
}

if (($uqsettings{'MODE'} eq 'USERQUOTA') && ($uqsettings{'ACTION'} eq _('Restart URL Filter')))
{
	if (!($proxysettings{'ENABLE_FILTER'} eq 'on'))
	{
		$errormessage = _('URL filter is not enabled on the Web proxy page');
	}
	if ((!(-e "${General::swroot}/proxy/enable")) && (!(-e "${General::swroot}/proxy/enable_blue")))
	{
		$errormessage = _('Web proxy service must be enabled to use URL filter');
	}

	if (!$errormessage) { &General::system('/usr/local/bin/squidctrl', 'restart'); }
	$uqsettings{'UQMODE'}='on';
}

if ($besettings{'ACTION'} eq _('Blacklist Editor')) { $besettings{'BEMODE'} = 'on'; }

if ($besettings{'MODE'} eq 'BLACKLIST_EDITOR')
{
	@temp = split(/\n/,$besettings{'BE_DOMAINS'});
        undef $besettings{'BE_DOMAINS'};
        foreach (@temp)
        {
                s/^\s+//g; s/\s+$//g;
                if ($_) { $besettings{'BE_DOMAINS'} .= $_."\n"; }
        }
	chomp($besettings{'BE_DOMAINS'});
	@temp = split(/\n/,$besettings{'BE_URLS'});
        undef $besettings{'BE_URLS'};
        foreach (@temp)
        {
                s/^\s+//g; s/\s+$//g;
                if ($_) { $besettings{'BE_URLS'} .= $_."\n"; }
        }
	chomp($besettings{'BE_URLS'});
	@temp = split(/\n/,$besettings{'BE_EXPRESSIONS'});
        undef $besettings{'BE_EXPRESSIONS'};
        foreach (@temp)
        {
                s/^\s+//g; s/\s+$//g;
                if ($_) { $besettings{'BE_EXPRESSIONS'} .= $_."\n"; }
        }
	chomp($besettings{'BE_EXPRESSIONS'});
}

# Only load blacklists that exist
if (($besettings{'ACTION'} eq _('Load Blacklist')) && &UI::Validate::check(\%besettings, {
	"BE_BLACKLIST" => { type => "one_of", choices => \@categories, required => 1 },
}))
{
	$errormessage = _('Invalid Input');
	$besettings{'BEMODE'} = 'on';
	$besettings{'ACTION'} = '';
}

if (($besettings{'ACTION'} eq _('Load Blacklist')) && ($besettings{'MODE'} eq 'BLACKLIST_EDITOR'))
{
	$besettings{'BEMODE'} = 'on';

	$besettings{'BE_NAME'} = $besettings{'BE_BLACKLIST'};

	delete $besettings{'BE_DOMAINS'};
	delete $besettings{'BE_URLS'};
	delete $besettings{'BE_EXPRESSIONS'};

	if (-e "$dbdir/$besettings{'BE_NAME'}/domains")
	{
		$besettings{'BE_DOMAINS'} = &General::read_file("$dbdir/$besettings{'BE_NAME'}/domains");
		chomp($besettings{'BE_DOMAINS'});
	}
	if (-e "$dbdir/$besettings{'BE_NAME'}/urls")
	{
		$besettings{'BE_URLS'} = &General::read_file("$dbdir/$besettings{'BE_NAME'}/urls");
		chomp($besettings{'BE_URLS'});
	}
	if (-e "$dbdir/$besettings{'BE_NAME'}/expressions")
	{
		$besettings{'BE_EXPRESSIONS'} = &General::read_file("$dbdir/$besettings{'BE_NAME'}/expressions");
		chomp($besettings{'BE_EXPRESSIONS'});
	}
}

if (($besettings{'ACTION'} eq _('Import Blacklist')) && ($besettings{'MODE'} eq 'BLACKLIST_EDITOR'))
{
	$besettings{'BEMODE'} = 'on';

	&Header::getcgihash(\%besettings, {'wantfile' => 1, 'filevar' => 'IMPORTFILE'});

	if (!($besettings{'IMPORTFILE'} =~ /.tar.gz$/))
	{
		$errormessage = _('File does not have the extension .tar.gz');
		&UI::Validate::mark("IMPORTFILE");
	} else {
		if (!-d "$editdir") { mkdir("$editdir"); }

		if (copy($besettings{'IMPORTFILE'}, "$editdir/blacklist.tar.gz") != 1)
		{
			$errormessage = $!;
		} else {

			my $exitcode = &General::system("/bin/tar", "--no-same-owner", "--preserve-permissions", "-xzf", "$editdir/blacklist.tar.gz", "-C", "$editdir");
			if ($exitcode > 0)
			{
				$errormessage = _('Could not extract files from tar archive');
			} else {
				$i = 0;
				foreach (<$editdir/blacklists/*>)
				{
					if (-d)
					{
						$i++;
						$besettings{'BE_NAME'} = substr($_, rindex($_,"/")+1);
					}
				}

				if (!($i == 1))
				{
					$errormessage = _('File is not a valid URL filter blacklist editor file');
				} else {
					delete $besettings{'BE_DOMAINS'};
					delete $besettings{'BE_URLS'};
					delete $besettings{'BE_EXPRESSIONS'};

					if (-e "$editdir/blacklists/$besettings{'BE_NAME'}/domains")
					{
						$besettings{'BE_DOMAINS'} = &General::read_file("$editdir/blacklists/$besettings{'BE_NAME'}/domains");
						chomp($besettings{'BE_DOMAINS'});
					}
					if (-e "$editdir/blacklists/$besettings{'BE_NAME'}/urls")
					{
						$besettings{'BE_URLS'} = &General::read_file("$editdir/blacklists/$besettings{'BE_NAME'}/urls");
						chomp($besettings{'BE_URLS'});
					}
					if (-e "$editdir/blacklists/$besettings{'BE_NAME'}/expressions")
					{
						$besettings{'BE_EXPRESSIONS'} = &General::read_file("$editdir/blacklists/$besettings{'BE_NAME'}/expressions");
						chomp($besettings{'BE_EXPRESSIONS'});
					}
				}
			}

		if (-d $editdir) { File::Path::remove_tree($editdir); }

		}
	}
}

if (($besettings{'ACTION'} eq _('Export Blacklist')) && ($besettings{'MODE'} eq 'BLACKLIST_EDITOR'))
{
	$besettings{'BEMODE'} = 'on';

	if ($besettings{'BE_NAME'} eq '')
	{
		$errormessage = _('Blacklist Category Name Required');
		&UI::Validate::mark("BE_NAME");
	} elsif (!($besettings{'BE_NAME'} =~ /^[a-zA-Z0-9_-]+\z/)) {
		$errormessage = _('Invalid blacklist name (use only alphanumeric characters plus hyphens or underscores)');
		&UI::Validate::mark("BE_NAME");
	} elsif ($besettings{'BE_DOMAINS'} || $besettings{'BE_URLS'} || $besettings{'BE_EXPRESSIONS'}) {

		$_ = $besettings{'BE_NAME'}; tr/A-Z/a-z/; $besettings{'BE_NAME'} = $_;

		if (!(-d "$editdir")) { mkdir("$editdir"); }
		if (!(-d "$editdir/blacklists")) { mkdir("$editdir/blacklists"); }
		if (!(-d "$editdir/blacklists/$besettings{'BE_NAME'}")) { mkdir("$editdir/blacklists/$besettings{'BE_NAME'}"); }

		&General::write_file("$editdir/blacklists/$besettings{'BE_NAME'}/domains", "$besettings{'BE_DOMAINS'}\n");
		&General::write_file("$editdir/blacklists/$besettings{'BE_NAME'}/urls", "$besettings{'BE_URLS'}\n");
		&General::write_file("$editdir/blacklists/$besettings{'BE_NAME'}/expressions", "$besettings{'BE_EXPRESSIONS'}\n");

		if (&General::system("/bin/tar", "-C", "$editdir", "-czf", "$editdir/$besettings{'BE_NAME'}.tar.gz", "blacklists"))
		{
			$errormessage = _('Unable to Create Export File');
		}
		else
		{
			&Header::send_file("$editdir/$besettings{'BE_NAME'}.tar.gz", "$besettings{'BE_NAME'}.tar.gz", "application/gzip");

			if (-d $editdir) { File::Path::remove_tree($editdir); }
			exit;
		}
	} else {
		$errormessage = _('Blacklist is empty');
		&UI::Validate::mark("BE_DOMAINS", "BE_URLS", "BE_EXPRESSIONS");
	}
}

if (($besettings{'ACTION'} eq _('Install Blacklist')) && ($besettings{'MODE'} eq 'BLACKLIST_EDITOR'))
{
	$besettings{'BEMODE'} = 'on';

	if ($besettings{'BE_NAME'} eq '')
	{
		$errormessage = _('Blacklist Category Name Required');
		&UI::Validate::mark("BE_NAME");
	} elsif (!($besettings{'BE_NAME'} =~ /^[a-zA-Z0-9_-]+\z/)) {
		$errormessage = _('Invalid blacklist name (use only alphanumeric characters plus hyphens or underscores)');
		&UI::Validate::mark("BE_NAME");
	} elsif ($besettings{'BE_DOMAINS'} || $besettings{'BE_URLS'} || $besettings{'BE_EXPRESSIONS'}) {

		$_ = $besettings{'BE_NAME'}; tr/A-Z/a-z/; $besettings{'BE_NAME'} = $_;

		if (!-d "$editdir") { mkdir("$editdir"); }

		if (!-d "$dbdir/$besettings{'BE_NAME'}") { mkdir("$dbdir/$besettings{'BE_NAME'}"); }

		if (-e "$dbdir/$besettings{'BE_NAME'}/domains") { unlink("$dbdir/$besettings{'BE_NAME'}/domains"); }
		if ($besettings{'BE_DOMAINS'})
		{
			&General::write_file("$dbdir/$besettings{'BE_NAME'}/domains", "$besettings{'BE_DOMAINS'}\n");
		}
		if (-e "$dbdir/$besettings{'BE_NAME'}/urls") { unlink("$dbdir/$besettings{'BE_NAME'}/urls"); }
		if ($besettings{'BE_URLS'})
		{
			&General::write_file("$dbdir/$besettings{'BE_NAME'}/urls", "$besettings{'BE_URLS'}\n");
		}
		if (-e "$dbdir/$besettings{'BE_NAME'}/expressions") { unlink("$dbdir/$besettings{'BE_NAME'}/expressions"); }
		if ($besettings{'BE_EXPRESSIONS'})
		{
			&General::write_file("$dbdir/$besettings{'BE_NAME'}/expressions", "$besettings{'BE_EXPRESSIONS'}\n");
		}

		&General::write_file("$editdir/install.conf",
			"logdir /var/log/squidGuard\n",
			"dbhome $dbdir/$besettings{'BE_NAME'}\n\n",
			"dest $besettings{'BE_NAME'} {\n",
			$besettings{'BE_DOMAINS'}     ? "    domainlist  domains\n" : (),
			$besettings{'BE_URLS'}        ? "    urllist     urls\n" : (),
			$besettings{'BE_EXPRESSIONS'} ? "    expressions expressions\n" : (),
			"}\n\n",
			"acl {\n",
			"    default {\n",
			"        pass none\n",
			"    }\n",
			"}\n");

		unlink(glob("$dbdir/$besettings{'BE_NAME'}/*.db"));
		&General::system("/usr/bin/squidGuard", "-c", "$editdir/install.conf", "-C", "all");
		foreach my $db (glob("$dbdir/$besettings{'BE_NAME'}/*.db"))
		{
			# Make the database writable for everybody
			chmod((stat($db))[2] & 07777 | 0222, $db);
		}

		&readblockcategories;
		&readcustomlists;

		&writeconfigfile;

		&General::system('/usr/local/bin/squidctrl', 'restart') unless ($besettings{'NORESTART'} eq 'on');

		if (-d $editdir) { File::Path::remove_tree($editdir); }
	} else {
		$errormessage = _('Blacklist is empty');
		&UI::Validate::mark("BE_DOMAINS", "BE_URLS", "BE_EXPRESSIONS");
	}
}

if (($filtersettings{'ACTION'} eq _('Save Update Settings')) || ($filtersettings{'ACTION'} eq _('Update Now')))
{
	my @sources = ('custom');
	foreach (@source_urllist)
	{
		my $url = $_;
		chomp($url);
		push(@sources, substr($url,index($url,",")+1));
	}

	# The last error is shown
	my @errors = &UI::Validate::check(\%filtersettings, [
		"ENABLE_AUTOUPDATE" => { type => "one_of", choices => [ "on", "off" ], required => 1, message => _('Invalid Input') },
		"UPDATE_SCHEDULE"   => { type => "one_of", choices => [ "daily", "weekly", "monthly" ], required => 1, message => _('Invalid Input') },
		"UPDATE_SOURCE"     => { type => "one_of", choices => \@sources, required => 1, message => _('Invalid Input') },

		# The URL is passed to wget through the shell by autoupdate.pl
		"CUSTOM_UPDATE_URL" => { type => "pattern", pattern => '(https?|ftp):\/\/[A-Za-z0-9\.\-_~:\/\?\%\+\=\@]+',
			message => _('Invalid URL:') . " " . &Header::escape($filtersettings{'CUSTOM_UPDATE_URL'}) },
	]);
	$errormessage = $errors[-1] if (@errors);
}

if (($filtersettings{'ACTION'} eq _('Save Update Settings')) && (!$errormessage))
{
	if (($filtersettings{'UPDATE_SOURCE'} eq 'custom') && ($filtersettings{'CUSTOM_UPDATE_URL'} eq ''))
	{
		$errormessage = _('Custom Source URL Required');
		&UI::Validate::mark("CUSTOM_UPDATE_URL");
	} else {
		&General::write_file($updconffile,
			"ENABLE_AUTOUPDATE=$filtersettings{'ENABLE_AUTOUPDATE'}\n",
			"UPDATE_SCHEDULE=$filtersettings{'UPDATE_SCHEDULE'}\n",
			"UPDATE_SOURCE=$filtersettings{'UPDATE_SOURCE'}\n",
			"CUSTOM_UPDATE_URL=$filtersettings{'CUSTOM_UPDATE_URL'}\n");


		if (($filtersettings{'ENABLE_AUTOUPDATE'} eq 'on') && ($filtersettings{'UPDATE_SCHEDULE'} eq 'daily'))
		{
			&General::system('/usr/local/bin/urlfilterctrl', 'cron', 'daily');
		}

		if (($filtersettings{'ENABLE_AUTOUPDATE'} eq 'on') && ($filtersettings{'UPDATE_SCHEDULE'} eq 'weekly'))
		{
			&General::system('/usr/local/bin/urlfilterctrl', 'cron', 'weekly');
		}

		if (($filtersettings{'ENABLE_AUTOUPDATE'} eq 'on') && ($filtersettings{'UPDATE_SCHEDULE'} eq 'monthly'))
		{
			&General::system('/usr/local/bin/urlfilterctrl', 'cron', 'monthly');
		}
		
		if ($filtersettings{'ENABLE_AUTOUPDATE'} eq 'off')
		{
			&General::system('/usr/local/bin/urlfilterctrl', 'cron', 'remove');
		}
	}
}

if (($filtersettings{'ACTION'} eq _('Update Now')) && (!$errormessage))
{
	if ($filtersettings{'UPDATE_SOURCE'} eq 'custom')
	{
		if ($filtersettings{'CUSTOM_UPDATE_URL'} eq '')
		{
			$errormessage = _('Custom Source URL Required');
			&UI::Validate::mark("CUSTOM_UPDATE_URL");
		} else {
			&General::system_background("${General::swroot}/urlfilter/bin/autoupdate.pl", "$filtersettings{'CUSTOM_UPDATE_URL'}");
		}
	} else {
		&General::system_background("${General::swroot}/urlfilter/bin/autoupdate.pl", "$filtersettings{'UPDATE_SOURCE'}");
	}
}


if (-e "${General::swroot}/urlfilter/settings") { &General::readhash("${General::swroot}/urlfilter/settings", \%filtersettings); }

&readcustomlists;

$settings_read = 1;

ERROR:

# An error in another form has skipped reading the settings, so that the
# form of the settings shows the stored ones (but not the ones that have
# been submitted, which are shown again).
if ($errormessage && !$settings_read && ($filtersettings{'ACTION'} ne _('Save')) && ($filtersettings{'ACTION'} ne _('Save and Restart')))
{
	my $action = $filtersettings{'ACTION'};

	if (-e "${General::swroot}/urlfilter/settings") { &General::readhash("${General::swroot}/urlfilter/settings", \%filtersettings); }

	&readcustomlists;

	$filtersettings{'ACTION'} = $action;
}

if ($errormessage) { $filtersettings{'VALID'} = 'no'; }

@selectedcategories = split(/\|/,$tcsettings{'DST'});

&Header::showhttpheaders();

&Header::openpage(_('URL Filter Configuration'), 1, '');


if ($errormessage) {
	&Header::errorbox($errormessage);
} elsif (($tcsettings{'CHANGED'} eq 'yes') || ($uqsettings{'CHANGED'} eq 'yes') ) {
	&writeconfigfile;
	print "<form method='post' action='$ENV{'SCRIPT_NAME'}'>\n";
	print &Header::csrf_field() . "\n";
	&Header::openbox('100%', 'left', "@{[ _('Activate Changed Rules') ]}");
	print "<p>@{[ _('The URL filter must be restarted to activate the changed rules') ]}</p>\n";
	if ($uqsettings{'MODE'} eq 'USERQUOTA') { print "<p>@{[ _('Note: The counters will be reset for all users when restarting the URL filter') ]}</p>\n"; }
	print "<p>" . UI::Form->button(_('Restart URL Filter'), icon => "reload") . "</p>\n";
	if ($tcsettings{'MODE'} eq 'TIMECONSTRAINT') { print "<input type='hidden' name='MODE' value='TIMECONSTRAINT' />"; }
	if ($uqsettings{'MODE'} eq 'USERQUOTA') { print "<input type='hidden' name='MODE' value='USERQUOTA' />"; }
	&Header::closebox();
	print "</form>\n";
}

if ($restoremessage) {
	&Header::openbox('100%', 'left', "@{[ _('Restore Results') ]}");
	print "<p>$restoremessage</p>\n";
	&Header::closebox();
}

if ((!$tcsettings{'TCMODE'}) && (!$uqsettings{'UQMODE'}) && (!$besettings{'BEMODE'})) {

if (!($filtersettings{'ACTION'} eq _('Manage Repository'))) {

#==========================================================
#
# Section: Main Configuration
#
#==========================================================

# transform from pre1.8 client definitions
foreach my $clients ('UNFILTERED_CLIENTS', 'BANNED_CLIENTS') {
	$filtersettings{$clients} =~ s/^\s+//g;
	$filtersettings{$clients} =~ s/\s+$//g;
	$filtersettings{$clients} =~ s/\s+-\s+/-/g;
	$filtersettings{$clients} =~ s/\s+/ /g;

	@clients = split(/ /,$filtersettings{$clients});
	undef $filtersettings{$clients};
	foreach (@clients) { $filtersettings{$clients} .= "$_\n"; }
}

my $form = UI::Form->new(values => \%filtersettings, upload => 1);

$form->section(_('Block Categories'));

if (@categories == 0) {
	$form->html("<p><em>@{[ &Header::escape(_('No Categories Available')) ]}</em></p>");
} else {
	$form->group(undef, [ map {
		{ type => "checkbox", name => $filtergroups[$_], label_after => $categories[$_] }
	} (0 .. $#categories) ]);
}

$form->section(_('Custom Blacklist'));

$form->textarea("CUSTOM_BLACK_DOMAINS", _('Blocked Domains (one per line)'),
	cols => 32, rows => 6, wrap => "off", help => _('Example: www.domain.com'));
$form->textarea("CUSTOM_BLACK_URLS", _('Blocked URLs (one per line)'),
	cols => 32, rows => 6, wrap => "off", help => _('Example: www.domain.com/ads/'));
$form->checkbox("ENABLE_CUSTOM_BLACKLIST", _('Enable Custom Blacklist:'));

$form->section(_('Custom Whitelist'));

$form->textarea("CUSTOM_WHITE_DOMAINS", _('Allowed Domains (one per line)'),
	cols => 32, rows => 6, wrap => "off", help => _('Example: www.domain.com'));
$form->textarea("CUSTOM_WHITE_URLS", _('Allowed URLs (one per line)'),
	cols => 32, rows => 6, wrap => "off", help => _('Example: www.domain.com/ads/'));
$form->checkbox("ENABLE_CUSTOM_WHITELIST", _('Enable Custom Whitelist:'));

$form->section(_('Custom Expression List'));

$form->textarea("CUSTOM_EXPRESSIONS", _('Blocked Expressions (as regular expressions)'),
	cols => 70, rows => 3, wrap => "off");
$form->checkbox("ENABLE_CUSTOM_EXPRESSIONS", _('Enable Custom Expression List:'));

$form->section(_('File Extension Blocking'));

$form->checkbox("BLOCK_EXECUTABLES", _('Block Executable Files:'));
$form->checkbox("BLOCK_AUDIO-VIDEO", _('Block Audio/Video Files:'));
$form->checkbox("BLOCK_ARCHIVES", _('Block Compressed Archive Files:'));

$form->section(_('Local File Redirection'));

$form->checkbox("ENABLE_REWRITE", _('Enable Local File Redirection:'));
$form->row(undef, $form->button(_('Manage Repository')));

$form->section(_('Network Based Access Control'));

$form->textarea("UNFILTERED_CLIENTS", _('Unfiltered IP Addresses'), cols => 32, rows => 6, wrap => "off");
$form->textarea("BANNED_CLIENTS", _('Banned IP Addresses'), cols => 32, rows => 6, wrap => "off");

$form->section(_('Time Based Access Control'));

$form->row(undef, $form->button(_('Set Time Constraints')) . "\n" . $form->button(_('Set User Quota')));

$form->section(_('Block Page Settings'));

$form->select("REDIRECT_TEMPLATE", _('Redirect Page Template'), options => [
	map { substr($_, rindex($_, "/") + 1) } grep { (-d $_) && (-e "$_/template.html") } <$templatedir/*>
]);
$form->checkbox("SHOW_CATEGORY", _('Show Category on Block Page:'));
$form->checkbox("SHOW_URL", _('Show URL on Block Page:'));
$form->checkbox("SHOW_IP", _('Show IP on Block Page:'));
$form->checkbox("ENABLE_DNSERROR", _('Use "DNS Error" to Block URLs:'));
$form->text("REDIRECT_PAGE", _('Redirect to this URL:'));
$form->text("MSG_TEXT_1", _('Message Line 1:'));
$form->text("MSG_TEXT_2", _('Message Line 2:'));
$form->text("MSG_TEXT_3", _('Message Line 3:'));

$form->section(_('Advanced Settings'));

$form->checkbox("ENABLE_EXPR_LISTS", _('Enable Expression Lists:'));
$form->checkbox("ENABLE_EMPTY_ADS", _('Block "ads" With Empty Window:'));
$form->checkbox("BLOCK_IP_ADDR", _('Block sites accessed by it\'s IP address:'));
$form->checkbox("BLOCK_ALL", _('Block all URLs not explicitly allowed:'));
$form->checkbox("ENABLE_LOG", _('Enable Log:'));
$form->checkbox("ENABLE_USERNAME_LOG", _('Log Username:'));
$form->checkbox("ENABLE_CATEGORY_LOG", _('Split Log by Categories:'));
$form->checkbox("ENABLE_GLOBAL_WHITELIST", _('Allow Custom Whitelist for Banned Clients:'));

$form->submit(_('Save'));
$form->submit(_('Save and Restart'));

&Header::openbox('100%', 'left', _('URL Filter Settings'));

print $form->render();

&Header::closebox();

$updatesettings{'UPDATE_SCHEDULE'} = 'monthly';
$updatesettings{'CUSTOM_UPDATE_URL'} = '';

if (-e "$updconffile") { &General::readhash("$updconffile", \%updatesettings); }

# After an error in this form show what has been submitted
if ($errormessage && (grep { $filtersettings{'ACTION'} eq $_ } (_('Save Update Settings'), _('Update Now'),
		_('Upload Blacklist'), _('Create Backup File'), _('Import Backup File'))))
{
	foreach my $name ('ENABLE_AUTOUPDATE', 'UPDATE_SCHEDULE', 'UPDATE_SOURCE', 'CUSTOM_UPDATE_URL', 'ENABLE_FULLBACKUP')
	{
		$updatesettings{$name} = $submitted{$name};
	}
}

$form = UI::Form->new(values => \%updatesettings, upload => 1);

$form->section(_('Blacklist Update'));

$form->html("<p>@{[ &Header::escape(_('The new blacklist will be automatically compiled to prebuilt databases. Depending on the size of the blacklist, this may take several minutes. Please wait for this task to be finished before restarting the URL filter.')) ]}</p>\n"
	. "<p>@{[ &Header::escape(_('To install an updated blacklist upload the .tar.gz file below:')) ]}</p>");

$form->group(undef, [
	{ type => "file", name => "UPDATEFILE" },
	{ type => "submit", label => _('Upload Blacklist') },
]);

$form->section(_('Automatic Blacklist Update'));

if (-e "$updflagfile")
{
	$blacklistage = int(-M "$updflagfile");

	$form->html("<p>@{[ &Header::escape(sprintf(_('Last successful blacklist update was %s days ago'), $blacklistage)) ]}</p>");
}

my @sources = ();

foreach (@source_urllist) {
	chomp;
	$source_name = substr($_,0,rindex($_,","));
	$source_url = substr($_,index($_,",")+1);
	push(@sources, [ $source_url, $source_name ]);
}

$form->checkbox("ENABLE_AUTOUPDATE", _('Enable Automatic Update:'));
$form->select("UPDATE_SCHEDULE", _('Automatic Update Schedule:'), options => [
	[ "daily",   _('Daily') ],
	[ "weekly",  _('Weekly') ],
	[ "monthly", _('Monthly') ],
]);
$form->select("UPDATE_SOURCE", _('Select Download Source:'), options => [
	@sources,
	[ "custom", _('Custom Source URL') ],
]);
$form->text("CUSTOM_UPDATE_URL", _('Custom Source URL:'));
$form->row(undef, $form->button(_('Save Update Settings')) . "\n" . $form->button(_('Update Now')));

$form->section(_('Blacklist Editor'));

$form->html("<p>@{[ &Header::escape(_('Create and edit your own blacklist files')) ]}</p>");
$form->row(undef, $form->button(_('Blacklist Editor')));

$form->section(_('Backup URL Filter Settings'));

$form->checkbox("ENABLE_FULLBACKUP", _('Include Complete Blacklist:'));
$form->row(undef, $form->button(_('Create Backup File')));

$form->section(_('Restore URL Filter Settings'));

$form->html("<p>@{[ &Header::escape(_('To restore a previously saved configuration upload the .tar.gz backup file below:')) ]}</p>");

$form->group(undef, [
	{ type => "file", name => "UPDATEFILE" },
	{ type => "submit", label => _('Import Backup File') },
]);

&Header::openbox('100%', 'left', _('URL Filter Maintenance'));

print $form->render();

&Header::closebox();

} else {

#==========================================================
#
# Section: Manage Repository
#
#==========================================================

@repositorylist = <$repository/*>;

undef @repositoryfiles;
foreach (@repositorylist)
{
	if (!-d) { push(@repositoryfiles,substr($_,rindex($_,"/")+1));	}
}

my $table = UI::Table->new(
	columns => [
		{ title => _('Name') },
		{ title => _('Size'), align => "right" },
	],
	empty => _('Local file repository is empty'),
);

foreach $line (@repositoryfiles)
{
	$table->add_row([ $line, &General::format_bytes(-s "$repository/$line") ],
		actions => [
			{ action => _('Remove File From Repository'), image => "remove", hidden => { ID => $line } },
		],
	);
}

# There is nothing to show without any files
if ($table->rows()) {
	&Header::openbox('100%', 'left', "@{[ _('Current Files in Local Repository:') ]} [$repository]");
	print $table->render();
	&Header::closebox();
}

my $form = UI::Form->new(upload => 1);

$form->html("<p>@{[ &Header::escape(_('Download requests for these files will be redirected from the original source to the local file repository.')) ]}</p>\n"
	. "<p>@{[ &Header::escape(_('To add a file to the local repository upload the file below:')) ]}</p>");

$form->group(undef, [
	{ type => "file", name => "UPLOADFILE" },
	{ type => "submit", label => _('Upload File') },
]);

$form->html("<p><strong>@{[ &Header::escape(_('Note:')) ]}</strong> @{[ &Header::escape(_('The URL filter needs to be restarted to activate changes to the repository.')) ]}</p>");

# The button submits the empty form below to open the main page
$form->submit(_('Back to Main Page'), name => undef, form => "urlfilter-return");

&Header::openbox('100%', 'left', _('Manage Local File Repository'));

print $form->render();
print "<form method='get' action='@{[ &Header::escape($ENV{'SCRIPT_NAME'}) ]}' id='urlfilter-return'></form>\n";

&Header::closebox();

}

} elsif ($tcsettings{'TCMODE'}) {

#==========================================================
#
# Section: Set Time Constraints
#
#==========================================================

my $table = UI::Table->new(
	columns => [
		{ title => _('Definition'),  align => "center" },
		{ title => _('Time Space'),  align => "center" },
		{ title => _('Source'),      align => "center" },
		{ title => _('Destination'), align => "center" },
		{ align => "center", html => 1 },
	],
	legend => 0,
);

if ($tcsettings{'ACTION'} ne '' or $changed ne 'no')
{
	@tclist = &General::read_file($tcfile, { keep_newlines => 1 });
}

$id = 0;
foreach $line (@tclist)
{
	$id++;
	chomp($line);
	@temp = split(/\,/,$line);
	if ($temp[0] eq 'within') { $temp[0]=_('Within'); } else { $temp[0]=_('Outside'); }
	if ($temp[13] eq 'any') { $temp[13]=_('Any'); }
	$toggle = ($temp[15] eq 'on') ? 'off' : 'on';
	if ($temp[14] eq 'block') { $led='led-red'; $ldesc=_('Block Access');}
	else { $led='led-green'; $ldesc=_('Allow Access'); }

	undef $time;
	if ($temp[1] eq 'on') { $time.=_('M'); } else { $time.='='; }
	if ($temp[2] eq 'on') { $time.=_('T', 'Tuesday'); } else { $time.='='; }
	if ($temp[3] eq 'on') { $time.=_('W'); } else { $time.='='; }
	if ($temp[4] eq 'on') { $time.=_('T'); } else { $time.='='; }
	if ($temp[5] eq 'on') { $time.=_('F'); } else { $time.='='; }
	if ($temp[6] eq 'on') { $time.=_('S'); } else { $time.='='; }
	if ($temp[7] eq 'on') { $time.=_('S', 'Sunday'); } else { $time.='='; }
	$time=$time.' '.$temp[8].':'.$temp[9].' to '.$temp[10].':'.$temp[11];

	$table->add_row([ $temp[0], $time, $temp[12], $temp[13],
			&Header::icon($led, title => $ldesc) ],
		actions => [
			{ action => _('Enable or Disable'), image => ($toggle eq 'off') ? "on" : "off", hidden => { MODE => "TIMECONSTRAINT", ID => $id, ACTIVE => $toggle } },
			{ action => _('Edit'),   image => "edit",                       hidden => { MODE => "TIMECONSTRAINT", ID => $id } },
			{ action => _('Copy'),   image => "copy", hidden => { MODE => "TIMECONSTRAINT", ID => $id } },
			{ action => _('Remove'), image => "remove",                     hidden => { MODE => "TIMECONSTRAINT", ID => $id } },
		],
		highlight => ($tcsettings{'ACTION'} eq _('Edit') && $tcsettings{'ID'} eq $id),
		details => [ ($temp[16] ne '') ? $temp[16] : () ],
	);
}

# There is nothing to show without any rules
if ($table->rows()) {
	&Header::openbox('100%', 'left', _('Current Rules'));

	print $table->render();

	print &Header::legend(
		["led-green", _('Allow')],
		["led-red", _('Block')],
		"on", "off", "edit",
		["copy", _('Copy')],
		"remove",
	);

	&Header::closebox();
}

$buttontext = _('Add');
if ($tcsettings{'ACTION'} eq _('Edit')) {
&Header::openbox('100%', 'left', _('Edit an Existing Time Constraint Rule'));
$buttontext = _('Update');
} else {
&Header::openbox('100%', 'left', _('Add New Time Constraint Rule'));
}

# transform from pre1.8 client definitions
$tcsettings{'SRC'} =~ s/^\s+//g;
$tcsettings{'SRC'} =~ s/\s+$//g;
$tcsettings{'SRC'} =~ s/\s+-\s+/-/g;
$tcsettings{'SRC'} =~ s/\s+/ /g;

@clients = split(/ /,$tcsettings{'SRC'});
undef $tcsettings{'SRC'};
foreach (@clients) { $tcsettings{'SRC'} .= "$_\n"; }

&readblockcategories;

my @hours = map { sprintf("%02s", $_) } (0 .. 24);
my @minutes = ("00", "15", "30", "45");

my $form = UI::Form->new(
	values => \%tcsettings,
	rules  => $tcrules,
	hidden => {
		"ACTION"  => _('Add'),
		"MODE"    => "TIMECONSTRAINT",
		"EDITING" => ($tcsettings{'ACTION'} eq _('Edit')) ? $tcsettings{'ID'} : "no",
	},
);

$form->checkbox("ENABLERULE", _('Enabled:'));

$form->group(_('Definition'), [
	{ type => "select", name => "DEFINITION", options => [
		[ "within",  _('Within') ],
		[ "outside", _('Outside') ],
	] },
	map {
		my ($name, $label) = @$_;

		{ type => "checkbox", name => $name, label_after => $label };
	} (
		[ "MON", _('Mon') ],
		[ "TUE", _('Tue') ],
		[ "WED", _('Wed') ],
		[ "THU", _('Thu') ],
		[ "FRI", _('Fri') ],
		[ "SAT", _('Sat') ],
		[ "SUN", _('Sun') ],
	),
]);

$form->group(_('From', 'time'), [
	{ type => "select", name => "FROM_HOUR", options => \@hours },
	":",
	{ type => "select", name => "FROM_MINUTE", options => \@minutes },
]);

$form->group(_('To', 'time'), [
	{ type => "select", name => "TO_HOUR", options => \@hours },
	":",
	{ type => "select", name => "TO_MINUTE", options => \@minutes },
]);

$form->textarea("SRC", _('Source host(s) Or network(s)'), cols => 28, rows => 5, wrap => "off",
	required => 1, mark_required => 1);

$form->select("DST", _('Destination'), size => 6, multiple => 1, required => 1, mark_required => 1,
	selected => \@selectedcategories, help => _('Press Ctrl key to select multiple categories'), options => [
		[ "any", _('Any') ],
		"in-addr",
		@categories,
		"files",
		"custom-blocked",
		"custom-expressions",
	]);

$form->select("ACCESS", _('Access'), options => [
	[ "block", _('Block') ],
	[ "allow", _('Allow') ],
]);

$form->text("COMMENT", _('Remark'));

$form->submit($buttontext, name => "SUBMIT");
$form->submit(_('Reset'), type => "reset");
# The button submits the empty form below to open the main page
$form->submit(_('Back to Main Page'), name => undef, form => "urlfilter-return");

print $form->render();
print "<form method='get' action='@{[ &Header::escape($ENV{'SCRIPT_NAME'}) ]}' id='urlfilter-return'></form>\n";

print "<p>@{[ &Header::required() ]} @{[ &Header::escape(_('Required Field')) ]}</p>\n";

&Header::closebox();

} elsif ($uqsettings{'UQMODE'}) {

#==========================================================
#
# Section: Set User Quota
#
#==========================================================

my $table = UI::Table->new(
	columns => [
		{ title => _('Time Quota'),         align => "center" },
		{ title => _('Activity Detection'), align => "center" },
		{ title => _('Renewal'),            align => "center" },
		{ title => _('Assigned Users'),     align => "center" },
	],
);

if ($uqsettings{'ACTION'} ne '' or $changed ne 'no')
{
	@uqlist = &General::read_file($uqfile, { keep_newlines => 1 });
}

$id = 0;
foreach $line (@uqlist)
{
	$id++;
	chomp($line);
	@temp = split(/\,/,$line);
	$toggle = ($temp[4] eq 'on') ? 'off' : 'on';

	$temp[5] = $temp[1];
	if ($temp[1] eq '0') { $temp[5] = _('Disabled') } else { $temp[5] = ($temp[5]/60).' '._('Minutes') }
	$_ = $temp[3]; s/\|/, /g; $temp[6] = $_;

	my %renewals = (
		'hourly' => _('Hourly'),
		'daily'  => _('Daily'),
		'weekly' => _('Weekly'),
	);

	$table->add_row([ "$temp[0] " . _('Minutes'), $temp[5], $renewals{$temp[2]}, $temp[6] ],
		actions => [
			{ action => _('Enable or Disable'), image => ($toggle eq 'off') ? "on" : "off", hidden => { MODE => "USERQUOTA", ID => $id, ACTIVE => $toggle } },
			{ action => _('Edit'),   image => "edit",   hidden => { MODE => "USERQUOTA", ID => $id } },
			{ action => _('Remove'), image => "remove", hidden => { MODE => "USERQUOTA", ID => $id } },
		],
		highlight => ($uqsettings{'ACTION'} eq _('Edit') && $uqsettings{'ID'} eq $id),
	);
}

# There is nothing to show without any rules
if ($table->rows()) {
	&Header::openbox('100%', 'left', _('Current Rules'));

	print $table->render();

	&Header::closebox();
}

$buttontext = _('Add');
if ($uqsettings{'ACTION'} eq _('Edit')) {
&Header::openbox('100%', 'left', _('Edit an Existing User Quota Rule'));
$buttontext = _('Update');
} else {
&Header::openbox('100%', 'left', _('Add New User Quota Rule'));
}

$uqsettings{'QUOTA_USERS'} =~ s/\|/\n/g;

my $form = UI::Form->new(
	values => \%uqsettings,
	rules  => $uqrules,
	hidden => {
		"ACTION"  => _('Add'),
		"MODE"    => "USERQUOTA",
		"EDITING" => ($uqsettings{'ACTION'} eq _('Edit')) ? $uqsettings{'ID'} : "no",
	},
);

$form->checkbox("ENABLEQUOTA", _('Enabled:'));

$form->number("TIME_QUOTA", _('Time Quota (in minutes):'), mark_required => 1);

$form->textarea("QUOTA_USERS", _('Assigned Users (one per line):'), cols => 32, rows => 6, required => 1, mark_required => 1);

$form->select("SPORADIC", _('Activity Detection:'), options => [
	[ "0",   _('Disabled') ],
	[ "300", "5 " . _('Minutes') ],
	[ "900", "15 " . _('Minutes') ],
]);

$form->select("RENEWAL", _('Renewal Period:'), options => [
	[ "hourly", _('Hourly') ],
	[ "daily",  _('Daily') ],
	[ "weekly", _('Weekly') ],
]);

$form->submit($buttontext, name => "SUBMIT");
$form->submit(_('Reset'), type => "reset");
# The button submits the empty form below to open the main page
$form->submit(_('Back to Main Page'), name => undef, form => "urlfilter-return");

print $form->render();
print "<form method='get' action='@{[ &Header::escape($ENV{'SCRIPT_NAME'}) ]}' id='urlfilter-return'></form>\n";

&Header::closebox();

} else {

#==========================================================
#
# Section: Blacklist editor
#
#==========================================================

&readblockcategories;

my $form = UI::Form->new(values => \%besettings, upload => 1,
	hidden => { "MODE" => "BLACKLIST_EDITOR" });

$form->section(_('Blacklist Name'));

$form->text("BE_NAME", _('Blacklist Category Name:'), mark_required => 1);

$form->section(undef);

$form->html("<h6>@{[ &Header::escape(_('Edit Domains, URLs and Expressions')) ]} @{[ &Header::required() ]}</h6>");

$form->textarea("BE_DOMAINS", _('Domains (one per line)'), cols => 38, rows => 10, wrap => "off");
$form->textarea("BE_URLS", _('URLs (one per line)'), cols => 38, rows => 10, wrap => "off");
$form->textarea("BE_EXPRESSIONS", _('Expressions (one per line)'), cols => 80, rows => 3, wrap => "off");

$form->section(_('Load Blacklist'));

$form->select("BE_BLACKLIST", _('Select Existing Blacklist:'), options => \@categories);
$form->row(undef, $form->button(_('Load Blacklist')));

$form->section(_('Import Blacklist'));

$form->html("<p>@{[ &Header::escape(_('To import a previously saved blacklist editor file upload the .tar.gz file below:')) ]}</p>");

$form->group(undef, [
	{ type => "file", name => "IMPORTFILE" },
	{ type => "submit", label => _('Import Blacklist') },
]);

$form->section(_('Export Blacklist'));

$form->row(undef, $form->button(_('Export Blacklist')));

$form->section(_('Install Blacklist'));

$form->checkbox("NORESTART", _('Do not restart URL filter:'),
	checked => ($errormessage && ($besettings{'NORESTART'} eq 'on')));
$form->row(undef, $form->button(_('Install Blacklist')));

$form->html("<p>@{[ &Header::escape(_('The new blacklist will be automatically compiled to prebuilt databases. Depending on the size of the blacklist, this may take several minutes.')) ]}</p>");

$form->submit(_('Reset'), type => "reset");
# The button submits the empty form below to open the main page
$form->submit(_('Back to Main Page'), name => undef, form => "urlfilter-return");

&Header::openbox('100%', 'left', _('URL Filter Blacklist Editor'));

print $form->render();
print "<form method='get' action='@{[ &Header::escape($ENV{'SCRIPT_NAME'}) ]}' id='urlfilter-return'></form>\n";

&Header::closebox();

}


&Header::closepage();

# -------------------------------------------------------------------

sub savesettings
{
	# transform to pre1.8 client definitions
	@clients = split(/\n/,$filtersettings{'UNFILTERED_CLIENTS'});
	undef $filtersettings{'UNFILTERED_CLIENTS'};
	foreach(@clients)
	{
		s/^\s+//g; s/\s+$//g; s/\s+-\s+/-/g; s/\s+/ /g; s/\n//g;
		$filtersettings{'UNFILTERED_CLIENTS'} .= "$_ ";
	}
	$filtersettings{'UNFILTERED_CLIENTS'} =~ s/\s+$//;

	# transform to pre1.8 client definitions
	@clients = split(/\n/,$filtersettings{'BANNED_CLIENTS'});
	undef $filtersettings{'BANNED_CLIENTS'};
	foreach(@clients)
	{
		s/^\s+//g; s/\s+$//g; s/\s+-\s+/-/g; s/\s+/ /g; s/\n//g;
		$filtersettings{'BANNED_CLIENTS'} .= "$_ ";
	}
	$filtersettings{'BANNED_CLIENTS'} =~ s/\s+$//;

	&writeconfigfile;

	delete $filtersettings{'CUSTOM_BLACK_DOMAINS'};
	delete $filtersettings{'CUSTOM_BLACK_URLS'};
	delete $filtersettings{'CUSTOM_WHITE_DOMAINS'};
	delete $filtersettings{'CUSTOM_WHITE_URLS'};
	delete $filtersettings{'CUSTOM_EXPRESSIONS'};
	delete $filtersettings{'BACKGROUND'};
	delete $filtersettings{'UPDATEFILE'};

	&General::system("chown", "-R", "nobody.nobody", "$dbdir");
	&General::system('/usr/bin/squidGuard', '-C', 'custom/allowed/domains');
	&General::system('/usr/bin/squidGuard', '-C', 'custom/allowed/urls');
	&General::system('/usr/bin/squidGuard', '-C', 'custom/blocked/domains');
	&General::system('/usr/bin/squidGuard', '-C', 'custom/blocked/urls');
	&General::set_blacklist_permissions($dbdir);

	&General::writehash("${General::swroot}/urlfilter/settings", \%filtersettings);
}

# -------------------------------------------------------------------

sub readblockcategories
{
	@categories = &General::get_blacklist_categories($dbdir);

	foreach (@categories) { $_ = substr($_,length($dbdir)+1); }

	@filtergroups = @categories;

	foreach (@filtergroups) {
		s/\//_/g;
        	tr/a-z/A-Z/;
	        $_ = "FILTER_".$_;
	}
}

# -------------------------------------------------------------------

sub readcustomlists
{
	if (-e "$dbdir/custom/blocked/domains") {
		$filtersettings{'CUSTOM_BLACK_DOMAINS'} = &General::read_file("$dbdir/custom/blocked/domains");
	}

	if (-e "$dbdir/custom/blocked/urls") {
		$filtersettings{'CUSTOM_BLACK_URLS'} = &General::read_file("$dbdir/custom/blocked/urls");
	}

	if (-e "$dbdir/custom/blocked/expressions") {
		$filtersettings{'CUSTOM_EXPRESSIONS'} = &General::read_file("$dbdir/custom/blocked/expressions");
	}

	if (-e "$dbdir/custom/allowed/domains") {
		$filtersettings{'CUSTOM_WHITE_DOMAINS'} = &General::read_file("$dbdir/custom/allowed/domains");
	}
	if (-e "$dbdir/custom/allowed/urls") {
		$filtersettings{'CUSTOM_WHITE_URLS'} = &General::read_file("$dbdir/custom/allowed/urls");
	}
}

# -------------------------------------------------------------------

sub aggregatedconstraints
{
	my $aggregated;
	my @old;
	my @new;
	my @tmp1;
	my @tmp2;
	my $x;

	if (-e $tcfile)
	{
		@old = &General::read_file($tcfile);

		while (@old > 0)
		{
			$aggregated = 0;
			$x = shift(@old);
			chomp($x);
			@tmp1 = split(/\,/,$x);
			$tmp1[16] = '';
			foreach (@new)
			{
				@tmp2 = split(/\,/);
				if (($tmp1[15] eq 'on') && ($tmp2[15] eq 'on'))
				{
					if (($tmp1[0] eq $tmp2[0]) && ($tmp1[12] eq $tmp2[12]) && ($tmp1[13] eq $tmp2[13]) && ($tmp1[14] eq $tmp2[14]))
					{
						$aggregated = 1;
						$tmp2[16] .= "    weekly ";
						if ($tmp1[1] eq 'on') { $tmp2[16] .= "m"; }
						if ($tmp1[2] eq 'on') { $tmp2[16] .= "t"; }
						if ($tmp1[3] eq 'on') { $tmp2[16] .= "w"; }
						if ($tmp1[4] eq 'on') { $tmp2[16] .= "h"; }
						if ($tmp1[5] eq 'on') { $tmp2[16] .= "f"; }
						if ($tmp1[6] eq 'on') { $tmp2[16] .= "a"; }
						if ($tmp1[7] eq 'on') { $tmp2[16] .= "s"; }
						$tmp2[16] .= " $tmp1[8]:$tmp1[9]-$tmp1[10]:$tmp1[11]\n";
						$_ = join(",",@tmp2);
					}

				}
			}
			if (!$aggregated)
			{
				$tmp1[16] .= "    weekly ";
				if ($tmp1[1] eq 'on') { $tmp1[16] .= "m"; }
				if ($tmp1[2] eq 'on') { $tmp1[16] .= "t"; }
				if ($tmp1[3] eq 'on') { $tmp1[16] .= "w"; }
				if ($tmp1[4] eq 'on') { $tmp1[16] .= "h"; }
				if ($tmp1[5] eq 'on') { $tmp1[16] .= "f"; }
				if ($tmp1[6] eq 'on') { $tmp1[16] .= "a"; }
				if ($tmp1[7] eq 'on') { $tmp1[16] .= "s"; }
				$tmp1[16] .= " $tmp1[8]:$tmp1[9]-$tmp1[10]:$tmp1[11]\n";
				$x = join(",",@tmp1);
				push(@new,$x);
			}
		}
	}

	return @new;

}

# -------------------------------------------------------------------

sub writeconfigfile
{
	my $executables = "/[^/]*\\.\(ade|adp|asx|bas|bat|chm|com|cmd|cpl|crt|dll|eml|exe|hiv|hlp|hta|inc|inf|ins|isp|jse|jtd|lnk|msc|msh|msi|msp|mst|nws|ocx|oft|ops|pcd|pif|plx|reg|scr|sct|sha|shb|shm|shs|sys|tlb|tsp|url|vbe|vbs|vxd|wsc|wsf|wsh\)\$";
	my $audiovideo = "/[^/]*\\.\(aiff|asf|avi|dif|divx|flv|mkv|mov|movie|mp3|mp4|mpe?g?|mpv2|ogg|ra?m|snd|qt|wav|wma|wmf|wmv\)\$";
	my $archives = "/[^/]*\\.\(7z|bin|bz2|cab|cdr|dmg|gz|hqx|rar|smi|sit|sea|tar|tgz|zip\)\$";

	my $ident = " anonymous";

	my $defaultrule='';
	my $tcrule='';
	my $redirect='';
	my $qredirect='';

	my $idx;

	my @ec=();
	my @tc=();
	my @uq=();

	if (!(-d "$dbdir/custom"))         { mkdir("$dbdir/custom") }
	if (!(-d "$dbdir/custom/blocked")) { mkdir("$dbdir/custom/blocked") }
	if (!(-d "$dbdir/custom/allowed")) { mkdir("$dbdir/custom/allowed") }

	&General::write_file("/$dbdir/custom/blocked/domains", $filtersettings{'CUSTOM_BLACK_DOMAINS'});
	&General::write_file("/$dbdir/custom/blocked/urls", $filtersettings{'CUSTOM_BLACK_URLS'});
	&General::write_file("/$dbdir/custom/blocked/expressions", $filtersettings{'CUSTOM_EXPRESSIONS'});
	&General::write_file("/$dbdir/custom/blocked/files",
		($filtersettings{'BLOCK_EXECUTABLES'} eq 'on') ? "$executables\n" : (),
		($filtersettings{'BLOCK_AUDIO-VIDEO'} eq 'on') ? "$audiovideo\n" : (),
		($filtersettings{'BLOCK_ARCHIVES'} eq 'on') ? "$archives\n" : ());
	&General::write_file("/$dbdir/custom/allowed/domains", $filtersettings{'CUSTOM_WHITE_DOMAINS'});
	&General::write_file("/$dbdir/custom/allowed/urls", $filtersettings{'CUSTOM_WHITE_URLS'});

	if ($filtersettings{'ENABLE_USERNAME_LOG'} eq 'on') { $ident = ""; }

	if ($filtersettings{'REDIRECT_PAGE'} eq '')
	{
		if (($filtersettings{'SHOW_CATEGORY'} eq 'on') || ($filtersettings{'SHOW_URL'} eq 'on') || ($filtersettings{'SHOW_IP'} eq 'on')) {
			if ($filtersettings{'SHOW_CATEGORY'} eq 'on') { $redirect .= "&category=%t"; }
			if ($filtersettings{'SHOW_URL'} eq 'on') { $redirect .= "&url=%u"; }
			if ($filtersettings{'SHOW_IP'} eq 'on') { $redirect .= "&ip=%a"; }
			$redirect  =~ s/^&/?/;
			$redirect = "http:\/\/$netsettings{'GREEN_ADDRESS'}:$http_port\/redirect.cgi".$redirect;
		} else {
			$redirect="http:\/\/$netsettings{'GREEN_ADDRESS'}:$http_port\/redirect.cgi";
		}
	} else { $redirect=$filtersettings{'REDIRECT_PAGE'}; }

	if ($filtersettings{'ENABLE_DNSERROR'} eq 'on') { $redirect  = "302:http://0.0.0.0"; }

	undef $defaultrule;

	if ($filtersettings{'ENABLE_CUSTOM_WHITELIST'} eq 'on')
	{
		$defaultrule .= "custom-allowed ";
	}
	if ($filtersettings{'BLOCK_ALL'} eq 'on')
	{
		$defaultrule .= "none";
	}
	else
	{
		if ($filtersettings{'BLOCK_IP_ADDR'} eq 'on')
		{
			$defaultrule .= "!in-addr ";
		}
		for ($i=0; $i<=@filtergroups; $i++) {
			if ($filtersettings{@filtergroups[$i]} eq 'on')
			{
				$defaultrule .= "!@categories[$i] ";
			}
		}
		if ($filtersettings{'ENABLE_CUSTOM_BLACKLIST'} eq 'on')
		{
			$defaultrule .= "!custom-blocked ";
		}
		if ($filtersettings{'ENABLE_CUSTOM_EXPRESSIONS'} eq 'on')
		{
			$defaultrule .= "!custom-expressions ";
		}
		if (($filtersettings{'BLOCK_EXECUTABLES'} eq 'on') ||
		    ($filtersettings{'BLOCK_AUDIO-VIDEO'} eq 'on') ||
		    ($filtersettings{'BLOCK_ARCHIVES'} eq 'on'))
		{
			$defaultrule .= "!files ";
		}
		$defaultrule .= "any";
	}

	$defaultrule =~ s/\//_/g;

	my $fh = &General::open_for_writing("${General::swroot}/urlfilter/squidGuard.conf") or die "Unable to write squidGuard.conf file";

	print $fh "logdir /var/log/squidGuard\n";
	print $fh "dbhome $dbdir\n\n";

	undef @repositoryfiles;
	if ($filtersettings{'ENABLE_REWRITE'} eq 'on')
	{
		@repositorylist = <$repository/*>;
		foreach (@repositorylist)
		{
			if (!-d) { push(@repositoryfiles,substr($_,rindex($_,"/")+1));  }
		}
	}

	if (($filtersettings{'ENABLE_REWRITE'} eq 'on') && (@repositoryfiles)) {
		print $fh "rewrite rew-rule-1 {\n";

		print $fh "    # rewrite localfiles\n";
		foreach (@repositoryfiles)
		{
			print $fh "    s@.*/$_\$\@http://$netsettings{'GREEN_ADDRESS'}:$http_port/repository/$_\@i\n";
		}
		print $fh "}\n\n";
	}

	if (!($filtersettings{'UNFILTERED_CLIENTS'} eq '')) {
		print $fh "src unfiltered {\n";
		print $fh "    ip $filtersettings{'UNFILTERED_CLIENTS'}\n";
		print $fh "}\n\n";
	}
	if (!($filtersettings{'BANNED_CLIENTS'} eq '')) {
		print $fh "src banned {\n";
		print $fh "    ip $filtersettings{'BANNED_CLIENTS'}\n";
		if ($filtersettings{'ENABLE_LOG'} eq 'on')
		{
			if ($filtersettings{'ENABLE_CATEGORY_LOG'} eq 'on')
			{
				print $fh "    logfile       ".$ident." banned.log\n";
			} else {
				print $fh "    logfile       ".$ident." urlfilter.log\n";
			}
		}
		print $fh "}\n\n";
	}

	if (-e $uqfile)
	{
		@uqlist = &General::read_file($uqfile);

		if (@uqlist > 0)
		{
			$idx=0;
			foreach (@uqlist)
			{
				chomp;
				@uq = split(/\,/);
				if ($uq[4] eq 'on')
				{
					$idx++;
					$uq[0] = $uq[0] * 60;
					if ($uq[1] eq '0') {
						if ($uq[2] eq 'hourly') { $uq[1] = 3600 }
						if ($uq[2] eq 'daily')  { $uq[1] = 86400 }
						if ($uq[2] eq 'weekly') { $uq[1] = 604800 }
					}
					$uq[3] =~ s/\|/ /g;
					print $fh "src quota-$idx {\n";
					print $fh "    user $uq[3]\n";
					print $fh "    userquota $uq[0] $uq[1] $uq[2]\n";
					print $fh "}\n\n";
				}
			}

		}
	}

	@tclist = &aggregatedconstraints;

	if (@tclist > 0)
	{
		$idx=0;
		foreach (@tclist)
		{
			chomp;
			@tc = split(/\,/);
			if ($tc[15] eq 'on')
			{
				$idx++;
				print $fh "src network-$idx {\n";
				@clients = split(/ /,$tc[12]);
				@temp = split(/-/,$clients[0]);
				if (&Network::check_ip_address_or_subnet($temp[0]))
				{
					print $fh "    ip $tc[12]\n";
				} else {
					print $fh "    user";
					@clients = split(/ /,$tc[12]);
					foreach $line (@clients)
					{
						$line =~ s/(^\w+)\\(\w+$)/$1%5c$2/;
						print $fh " $line";
					}
					print $fh "\n";
				}
				if (($filtersettings{'ENABLE_LOG'} eq 'on') && ($tc[14] eq 'block') && ($tc[13] eq 'any'))
				{
					if ($filtersettings{'ENABLE_CATEGORY_LOG'} eq 'on')
					{
						print $fh "    logfile       ".$ident." timeconst.log\n";
					} else {
						print $fh "    logfile       ".$ident." urlfilter.log\n";
					}
				}
				print $fh "}\n\n";
			}
		}

		$idx=0;
		foreach (@tclist)
		{
			chomp;
			@tc = split(/\,/);
			if ($tc[15] eq 'on')
			{
				$idx++;
				print $fh "time constraint-$idx {\n";
				print $fh "$tc[16]\n";
				print $fh "}\n\n";
			}
		}
	}

	foreach $category (@categories) {
		$blacklist = $category;
		$category =~ s/\//_/g;

		if ( $filtersettings{"FILTER_".uc($category)} ne "on" ){
			my $constraintrule = "false";

			foreach (@tclist){
				chomp;
				@tc = split(/\,/);
				$tc[13] =~ s/\//_/g;
				if ($tc[15] eq 'on' && $tc[13] =~ $category){
					$constraintrule = "true";
				}
			}

			if ( $constraintrule eq "false"){
				next;
			}
		}

		print $fh "dest $category {\n";
		if (-e "$dbdir/$blacklist/domains") {
			print $fh "    domainlist     $blacklist\/domains\n";
		}
		if (-e "$dbdir/$blacklist/urls") {
			print $fh "    urllist        $blacklist\/urls\n";
		}
		if ((-e "$dbdir/$blacklist/expressions") && ($filtersettings{'ENABLE_EXPR_LISTS'} eq 'on')) {
			print $fh "    expressionlist $blacklist\/expressions\n";
		}
		if ((($category eq 'ads') || ($category eq 'adv')) && ($filtersettings{'ENABLE_EMPTY_ADS'} eq 'on'))
		{
			print $fh "    redirect       http:\/\/$netsettings{'GREEN_ADDRESS'}:$http_port\/images/urlfilter/1x1.png\n";
		}
		if ($filtersettings{'ENABLE_LOG'} eq 'on')
		{
			if ($filtersettings{'ENABLE_CATEGORY_LOG'} eq 'on')
			{
				print $fh "    logfile       $ident $category.log\n";
			} else {
				print $fh "    logfile       $ident urlfilter.log\n";
			}
		}
		print $fh "}\n\n";
		$category = $blacklist;
	}

	print $fh "dest files {\n";
	print $fh "    expressionlist custom\/blocked\/files\n";
	if ($filtersettings{'ENABLE_LOG'} eq 'on')
	{
		if ($filtersettings{'ENABLE_CATEGORY_LOG'} eq 'on')
		{
			print $fh "    logfile       $ident files.log\n";
		} else {
			print $fh "    logfile       $ident urlfilter.log\n";
		}
	}
	print $fh "}\n\n";

	print $fh "dest custom-allowed {\n";
	print $fh "    domainlist     custom\/allowed\/domains\n";
	print $fh "    urllist        custom\/allowed\/urls\n";
	print $fh "}\n\n";

	print $fh "dest custom-blocked {\n";
	print $fh "    domainlist     custom\/blocked\/domains\n";
	print $fh "    urllist        custom\/blocked\/urls\n";
	if ($filtersettings{'ENABLE_LOG'} eq 'on')
	{
		if ($filtersettings{'ENABLE_CATEGORY_LOG'} eq 'on')
		{
			print $fh "    logfile       $ident custom.log\n";
		} else {
			print $fh "    logfile       $ident urlfilter.log\n";
		}
	}
	print $fh "}\n\n";

	print $fh "dest custom-expressions {\n";
	print $fh "    expressionlist custom\/blocked\/expressions\n";
	if ($filtersettings{'ENABLE_LOG'} eq 'on')
	{
		if ($filtersettings{'ENABLE_CATEGORY_LOG'} eq 'on')
		{
			print $fh "    logfile       $ident custom.log\n";
		} else {
			print $fh "    logfile       $ident urlfilter.log\n";
		}
	}
	print $fh "}\n\n";

	print $fh "acl {\n";
	if (!($filtersettings{'UNFILTERED_CLIENTS'} eq '')) {
		print $fh "    unfiltered {\n";
		print $fh "        pass all\n";
		print $fh "    }\n\n";
	}
	if (!($filtersettings{'BANNED_CLIENTS'} eq '')) {
		print $fh "    banned {\n";
		print $fh "        pass ";
		if (($filtersettings{'ENABLE_CUSTOM_WHITELIST'} eq 'on') && ($filtersettings{'ENABLE_GLOBAL_WHITELIST'} eq 'on'))
		{
			print $fh "custom-allowed ";
		}
		print $fh "none\n";
		print $fh "    }\n\n";
	}

	if (-s $uqfile)
	{
		@uqlist = &General::read_file($uqfile);

		$idx=0;
		foreach (@uqlist)
		{
			chomp;
			@uq = split(/\,/);
			if ($uq[4] eq 'on')
			{
				$idx++;
				$qredirect = $redirect;
				$qredirect =~ s/\%t/\%q\%20-\%20\%i/;
				print $fh "    quota-$idx {\n";
				print $fh "        pass ";
				if (($filtersettings{'ENABLE_CUSTOM_WHITELIST'} eq 'on') && ($filtersettings{'ENABLE_GLOBAL_WHITELIST'} eq 'on'))
				{
					print $fh "custom-allowed ";
				}
				print $fh "none\n";
				unless ($redirect eq $qredirect) { print $fh "        redirect $qredirect\n"; }
				print $fh "    }\n\n";
			}
		}
	}

	if (@tclist > 0)
	{
		$idx=0;
		foreach (@tclist)
		{
			chomp;
			@tc = split(/\,/);
			@ec = split(/\|/,$tc[13]);
			foreach (@ec) { s/\//_/g; }
			if ($tc[15] eq 'on')
			{
				$idx++;
				print $fh "    network-$idx $tc[0] constraint-$idx {\n";
				print $fh "        pass ";

				if ($filtersettings{'BLOCK_ALL'} eq 'on')
				{
					if ($tc[14] eq 'block')
					{
						if ((@ec == 1) && ($ec[0] eq 'any')) {
							if (($filtersettings{'ENABLE_CUSTOM_WHITELIST'} eq 'on') && ($filtersettings{'ENABLE_GLOBAL_WHITELIST'} eq 'on'))
							{
								print $fh "custom-allowed ";
							}
							print $fh "none";
						} else {
							print $fh $defaultrule;
						}
					} else {
						foreach (@ec)
						{
							print $fh "$_ ";
						}
						print $fh $defaultrule unless ((@ec == 1) && ($ec[0] eq 'any'));
					}
				} else {
					if ($tc[14] eq 'block')
					{
						$tcrule = $defaultrule;
						if ($filtersettings{'ENABLE_CUSTOM_WHITELIST'} eq 'on') {
							$tcrule =~ s/custom-allowed //;
							print $fh "custom-allowed " unless ((@ec == 1) && ($ec[0] eq 'any') && ($filtersettings{'ENABLE_GLOBAL_WHITELIST'} eq 'off'));
						}
						if ((@ec == 1) && ($ec[0] eq 'any')) {
							print $fh "none";
						} else {
							foreach (@ec)
							{
								print $fh "!$_ " unless (index($defaultrule,"!".$_." ") ge 0);
							}
						}
						print $fh $tcrule unless ((@ec == 1) && ($ec[0] eq 'any'));
					} else {
						$tcrule = $defaultrule;
						if ((@ec == 1) && ($ec[0] eq 'any'))
						{
							print $fh "any";
						} else {
							foreach (@ec)
							{
								$tcrule = "$_ ".$tcrule unless (index($defaultrule,"!".$_." ") ge 0);
								$tcrule =~ s/!$_ //;
							}
							print $fh $tcrule;
						}
					}
				}

				print $fh "\n";

				print $fh "    }\n\n";
			}
		}
	}

	print $fh "    default {\n";
	print $fh "        pass $defaultrule\n";
	if (($filtersettings{'ENABLE_LOG'} eq 'on') && ($filtersettings{'BLOCK_ALL'} eq 'on'))
	{
		if ($filtersettings{'ENABLE_CATEGORY_LOG'} eq 'on')
		{
			print $fh "        logfile".$ident." default.log\n";
		} else {
			print $fh "        logfile".$ident." urlfilter.log\n";
		}
	}
	if (($filtersettings{'ENABLE_REWRITE'} eq 'on') && (@repositoryfiles))
	{
		print $fh "        rewrite rew-rule-1\n";
	}
	print $fh "        redirect $redirect\n";
	print $fh "    }\n";
	print $fh "}\n";

	&General::close_file($fh) or die "Unable to write squidGuard.conf file";
}

# -------------------------------------------------------------------
