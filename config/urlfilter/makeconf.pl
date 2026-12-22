#!/usr/bin/perl

require "/var/ipfire/general-functions.pl";

$swroot="/var/ipfire";
$logdir="/var/log/squidGuard";
$dbdir="/var/ipfire/urlfilter/blacklists";

print "Creating configuration file ";
foreach $blacklist (<$dbdir/*>)
{
	if (-d $blacklist)
	{
		$lastslashpos = rindex($blacklist,"/");
		$section = substr($blacklist,$lastslashpos+1);
		push(@categories,$section);
	}
}
my @lines = ();
push(@lines, "logdir $logdir\n");
push(@lines, "dbhome $dbdir\n\n");
foreach $category (@categories)
{
	push(@lines, "dest $category {\n");
	if (-e "$dbdir/$category/domains") {
		push(@lines, "    domainlist     $category\/domains\n");
	}
	if (-e "$dbdir/$category/urls") {
		push(@lines, "    urllist        $category\/urls\n");
	}
	push(@lines, "}\n\n");
}
push(@lines, "acl {\n");
push(@lines, "    default {\n");
push(@lines, "        pass all\n");
push(@lines, "    }\n");
push(@lines, "}\n");
&General::write_file("$swroot/urlfilter/squidGuard.conf", @lines);
print "\n";

print "Creating custom directories ";
mkdir("$dbdir/custom");
mkdir("$dbdir/custom/allowed");
mkdir("$dbdir/custom/blocked");
&General::touch("$dbdir/custom/allowed/domains");
&General::touch("$dbdir/custom/allowed/urls");
&General::touch("$dbdir/custom/blocked/domains");
&General::touch("$dbdir/custom/blocked/urls");
print "\n";

print "Building blacklist databases ";
system("$swroot/urlfilter/bin/prebuild.pl");
print "\n";

exit
