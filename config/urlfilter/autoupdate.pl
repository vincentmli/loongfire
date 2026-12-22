#!/usr/bin/perl
#
# This code is distributed under the terms of the GPL
#
# (c) 2004-2007 marco.s - http://www.urlfilter.net
#
# $Id: autoupdate.pl,v 1.1 2007/03/14 00:00:00 marco.s Exp $
#
use strict;
use File::Path;

require "/var/ipfire/general-functions.pl";

my $make_clean = 1;

my $swroot = "/var/ipfire";
my $target = "$swroot/urlfilter/download";
my $tempdb = "$target/blacklists";
my $dbdir  = "$swroot/urlfilter/blacklists";

my $sourceurlfile = "$swroot/urlfilter/autoupdate/autoupdate.urls";
my $updconffile = "$swroot/urlfilter/autoupdate/autoupdate.conf";
my $updflagfile = "$swroot/urlfilter/blacklists/.autoupdate.last";

my %cgiparams;
my %updatesettings;
my $blacklist_url;
my $blacklist_src;
my $source_url;
my $source_name;
my @source_urllist;

my @categories;
my $blacklist;
my $category;

my $exitcode = 1;

@source_urllist = &General::read_file($sourceurlfile);

&General::readhash("$updconffile", \%updatesettings) if (-e "$updconffile");

if (@ARGV[0] =~ m@^(f|h)tt?ps?://@) { $updatesettings{'UPDATE_SOURCE'} = @ARGV[0]; }

if ($updatesettings{'UPDATE_SOURCE'} eq 'custom')
{
	$blacklist_url=$updatesettings{'CUSTOM_UPDATE_URL'};
} else {
	$blacklist_url=$updatesettings{'UPDATE_SOURCE'};
	foreach (@source_urllist)
	{
		chomp;
		$source_name = substr($_,0,rindex($_,","));
		$source_url = substr($_,index($_,",")+1);
		if ($blacklist_url eq $source_url) { $blacklist_src=$source_name; }
	}
}

if ($blacklist_src eq '') { $blacklist_src="custom source URL"; }

$blacklist=substr($blacklist_url,rindex($blacklist_url,"/")+1);
if (($blacklist =~ /\?/) || (!($blacklist =~ /\.t(ar\.)?gz$/))) { $blacklist = 'blacklist.tar.gz'; }
$blacklist=$target.'/'.$blacklist;

unless ($blacklist_url eq '')
{

	if (-d $target) { &File::Path::remove_tree($target); }
	mkdir($target);

	&Network::setup_upstream_proxy();
	system("/usr/bin/wget", "-o", "$target/wget.log", "-O", $blacklist, $blacklist_url);

	if (-e $blacklist)
	{
		system("/bin/tar", "--no-same-owner", "-xzf", $blacklist, "-C", $target);
		if (-d "$target/BL") { rename("$target/BL", "$target/blacklists"); }
		if (-d "$tempdb")
		{
			@categories = &General::get_blacklist_categories($tempdb, 1);
			foreach (@categories) { $_ = substr($_,length($tempdb)+1); }

			my @lines = ();
			push(@lines, "logdir $target\n");
			push(@lines, "dbhome $tempdb\n\n");

			foreach $category (@categories) {
				$blacklist = $category;
				$category =~ s/\//_/g;
				push(@lines, "dest $category {\n");
				if (-s "$tempdb/$blacklist/domains") {
					push(@lines, "    domainlist     $blacklist\/domains\n");
				}
				if (-s "$tempdb/$blacklist/urls") {
					push(@lines, "    urllist        $blacklist\/urls\n");
				}
				push(@lines, "}\n\n");
				$category = $blacklist;
			}

			push(@lines, "acl {\n");
			push(@lines, "    default {\n");
			push(@lines, "        pass none\n");
			push(@lines, "    }\n");
			push(@lines, "}\n");
			&General::write_file("$target/update.conf", @lines);

			system("/usr/bin/squidGuard", "-d", "-c", "$target/update.conf", "-C", "all");

			&cleanupdbdir();
			system("/bin/cp", "-r", <$target/blacklists/*>, $dbdir);

			system("/bin/chown", "-R", "nobody:nobody", $dbdir);

			&General::set_blacklist_permissions($dbdir);

			&General::touch($updflagfile);
			chown(scalar getpwnam("nobody"), scalar getgrnam("nobody"), $updflagfile);

			system("/etc/init.d/squid", "restart");

			&General::log("installpackage[urlfilter]", "URL filter blacklist - Update from $blacklist_src completed");

			$exitcode = 0;

         	} else {
			&General::log("installpackage[urlfilter]", "URL filter blacklist - ERROR: Not a valid URL filter blacklist");
		}
	} else {
		&General::log("installpackage[urlfilter]", "URL filter blacklist - ERROR: Unable to retrieve blacklist from $blacklist_src");
	}

} else {
	&General::log("installpackage[urlfilter]", "URL filter blacklist - ERROR: No update source defined");
}

if ((-d $target) && ($make_clean)) { &File::Path::remove_tree($target); }

exit $exitcode;

# -------------------------------------------------------------------

sub cleanupdbdir {
	# Loop through the database directory.
	foreach my $item (&General::list_directory($dbdir)) {
		# Keep custom lists
		next if ($item eq "custom");

		# Generate absolute path.
		my $abs_path = "$dbdir/$item";

		# Remove the directory and the content.
		&File::Path::remove_tree($abs_path);
	}
}
