#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2007-2020  IPFire Team  <info@ipfire.org>                     #
# Copyright (C) 2024  BPFire <vincent.mc.li@gmail.com>                     #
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

use IO::Socket;

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/location-functions.pl";
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";

use UI::Form;
use UI::Table;
use UI::Validate;

my %mainsettings = ();
my %settings = ();
my $errormessage = '';
my $setting = "${General::swroot}/main/settings";
my $xdpsnisettingfile = "${General::swroot}/xdpsni/settings";
my $xdpsnidomainfile = "${General::swroot}/xdpsni/domainfile";

# Read configuration file.
&General::readhash($setting, \%mainsettings);

$settings{'ENABLE_SNIBLOCK'} = 'off';
$settings{'ACTION'} = '';
$settings{'KEY1'} = '';                 # point record for ACTION
$settings{'domainName'} = '';
$settings{'SORT_domainNameLIST'} = $mainsettings{'SORT_domainNameLIST'} // 'domainName';
$settings{'SORT_domainNameLIST'} = 'domainName'
	unless ($settings{'SORT_domainNameLIST'} eq 'domainName' || $settings{'SORT_domainNameLIST'} eq 'domainNameRev');

# Load multiline data
our @current = &General::read_file($xdpsnidomainfile, { keep_newlines => 1 });

&Header::showhttpheaders();

&Header::getcgihash(\%settings);

# The column to sort by (never stored with the settings)
my $sort_column = delete $settings{'SORT_COLUMN'} // "";

if ($settings{'ACTION'} eq _('Save'))
{
	my %savedsettings = (
		'ENABLE_SNIBLOCK' => (($settings{'ENABLE_SNIBLOCK'} // '') eq 'on') ? 'on' : 'off',
	);
	&General::writehash($xdpsnisettingfile, \%savedsettings);

	if ($savedsettings{'ENABLE_SNIBLOCK'} eq 'on') {
		&General::system('/usr/bin/touch', "${General::swroot}/xdpsni/enablexdpsni");
		&General::system('/usr/local/bin/xdpsnictrl', 'start');
	} else {
		&General::system('/usr/local/bin/xdpsnictrl', 'stop');
		unlink "${General::swroot}/xdpsni/enablexdpsni";
	}
}

if ($settings{'ACTION'} eq _('Add') || $settings{'ACTION'} eq _('Update')) {
	if ($settings{'domainName'} =~ /^\s*$/) {
		$errormessage = _('Invalid Input');
	} elsif ($settings{'KEY1'} ne '' && !&General::is_number($settings{'KEY1'}, 0, $#current)) {
		$errormessage = _('Invalid Input');
	} elsif ($settings{'KEY1'} eq '') {
		# Check for already existing entry
		foreach my $line (@current) {
			my $domain = $line;
			chomp($domain);                           # remove newline
			# Same domain already used?
			if ($domain eq $settings{'domainName'}) {
				$errormessage = _('CCD error: XDP DNS list entry already exists');
				last;
			}
		}
	}

	unless ($errormessage) {
		if ($settings{'KEY1'} eq '') { # add or edit ?
			unshift (@current, "$settings{'domainName'}\n");
			&General::log(_('XDPSNI domain added'));
		} else {
			@current[$settings{'KEY1'}] = "$settings{'domainName'}\n";
			$settings{'KEY1'} = '';       # End edit mode
			&General::log(_('XDPSNI domain changed'));
		}

		&CreateDomain(%settings);

		# Write changes to config file.
		&SortDataFile;                          # sort newly added/modified entry
	}
}

if ($settings{'ACTION'} eq _('Remove')) {
	if (!&General::is_number($settings{'KEY1'}, 0, $#current)) {
		$errormessage = _('Invalid Input');
	} else {
		my $line = @current[$settings{'KEY1'}];     # KEY1 is the index in current
		chomp($line);
		$settings{'domainName'} = $line;

		&DeleteDomain(%settings);

		splice (@current, $settings{'KEY1'}, 1);              # Delete line
		open(my $fh, ">", $xdpsnidomainfile) or die "$xdpsnidomainfile open error";
		print $fh @current;
		close($fh);
		$settings{'KEY1'} = '';                             # End remove mode
	}
}

##  Check if sorting is asked
# If same column clicked, reverse the sort.
if ($sort_column eq 'domainName') {
	my $actual = $settings{'SORT_domainNameLIST'};
	my $newsort = ($actual eq 'domainName') ? 'domainNameRev' : 'domainName';
	$settings{'SORT_domainNameLIST'} = $newsort;

	# Only save the sort order, but not any other values from the form
	$mainsettings{'SORT_domainNameLIST'} = $newsort;
	&General::writehash($setting, \%mainsettings);

	&SortDataFile;
}

# Read configuration file to show the saved state.
&General::readhash($xdpsnisettingfile, \%settings);

&Header::openpage(_('XDP SNI Blocklist'), 1, '');

&Header::errorbox($errormessage);

my @status = &General::system_output('/usr/local/bin/xdpsnictrl', 'status');
my $running = (grep { /is attached/ } @status) ? 1 : 0;

&Header::openbox('100%', 'left', _('XDPSNI status'));

my $status_form = UI::Form->new(values => \%settings);

$status_form->row(_('XDPSNI status'),
	$running ? "<span class='status is-running'>" . _('RUNNING') . "</span>"
	         : "<span class='status is-stopped'>" . _('STOPPED') . "</span>");
$status_form->checkbox("ENABLE_SNIBLOCK", _('XDPSNI enable'));
$status_form->submit(_('Save'));

print $status_form->render();

&Header::closebox();

my $buttontext = _('Add');
if ($settings{'KEY1'} ne '') {
	$buttontext = _('Update');
	&Header::openbox('100%', 'left', _('XDPSNI domain edit'));
} else {
	&Header::openbox('100%', 'left', _('XDPSNI domain add'));
}

my $add_form = UI::Form->new(values => \%settings,
	hidden => { KEY1 => $settings{'KEY1'} });

$add_form->text("domainName", _('XDPSNI domain name'), size => 25, required => 1);
$add_form->submit($buttontext);

print $add_form->render();

&Header::closebox();

&Header::openbox('100%', 'left', _('XDPSNI domain entries'));

my $table = UI::Table->new(
	columns => [
		{ title => _('XDPSNI domain name'), sort => "domainName", align => "left" },
	],
	sorted_by => $settings{'SORT_domainNameLIST'},
	empty => _('No entries at the moment.'),
);

#
# Print each line of @current list
#
foreach my $key (0 .. $#current) {
	my $line = $current[$key];
	chomp($line);                               # remove newline

	# Skip empty lines
	next if ($line eq '');

	$table->add_row([ $line ],
		actions => [
			{ action => _('Remove'), image => "remove", hidden => { KEY1 => $key } },
		],
		highlight => ($settings{'KEY1'} ne '' && $settings{'KEY1'} eq $key),
	);
}

print $table->render();

&Header::closebox();

&Header::closepage();


## Ouf it's the end !

# Sort the "current" array according to choices
sub SortDataFile
{
	my $reverse = ($settings{'SORT_domainNameLIST'} =~ /Rev\z/) ? 1 : 0;

	my @lines = map { my $line = $_; chomp($line); $line } @current;
	my @sorted = sort { $a cmp $b } @lines;
	@sorted = reverse(@sorted) if ($reverse);

	open(my $fh, ">", $xdpsnidomainfile) or die "$xdpsnidomainfile open error";
	foreach my $line (@sorted) {
		print $fh "$line\n";
	}
	close($fh);

	@current = map { "$_\n" } @sorted;
}

sub manageDomain {
	my ($action, %opts) = @_;
	my $map_path = "/sys/fs/bpf/xdp-sni/sni_denylist";

	my $command = 'xdp_sni';
	my $domain = $opts{'domainName'};

	&General::system($command, $map_path, $action, $domain);
}

sub CreateDomain {
	my (%opts) = @_;
	manageDomain("add", %opts);
}

sub DeleteDomain {
	my (%opts) = @_;
	manageDomain("delete", %opts);
}
