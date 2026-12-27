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
my $successmessage = '';
my $setting = "${General::swroot}/main/settings";
my $xdpdnssettingfile = "${General::swroot}/xdpdns/settings";
my $xdpdnsdomainfile = "${General::swroot}/xdpdns/domainfile";
my $xdpdnsallowlistfile = "${General::swroot}/xdpdns/allowlist_file";  # Allowlist file

# Read configuration file.
&General::readhash($setting, \%mainsettings);

$settings{'ENABLE_DNSBLOCK'} = 'off';
$settings{'ACTION'} = '';
$settings{'KEY1'} = '';                 # point record for ACTION
$settings{'domainName'} = '';
$settings{'listType'} = 'denylist';     # Track which list we're editing
$settings{'SORT_domainNameLIST'} = $mainsettings{'SORT_domainNameLIST'} // 'domainName';
$settings{'SORT_domainNameLIST'} = 'domainName'
	unless ($settings{'SORT_domainNameLIST'} eq 'domainName' || $settings{'SORT_domainNameLIST'} eq 'domainNameRev');

# Load multiline data for denylist and allowlist
our @current = &General::read_file($xdpdnsdomainfile, { keep_newlines => 1 });
our @allowlist_current = &General::read_file($xdpdnsallowlistfile, { keep_newlines => 1 });

&Header::showhttpheaders();

&Header::getcgihash(\%settings);

# The column to sort by (never stored with the settings)
my $sort_column = delete $settings{'SORT_COLUMN'} // "";

# The list type must be one of the known lists
$settings{'listType'} = 'denylist' unless ($settings{'listType'} eq 'allowlist');

# The sort button submits its own form without the list selection, so the
# selected list is part of the form's action URL.
if ($sort_column eq 'domainName') {
	if ($ENV{'QUERY_STRING'} =~ /(?:^|&)listType=(denylist|allowlist)(?:&|$)/) {
		$settings{'listType'} = $1;
	}
}

if ($settings{'ACTION'} eq _('Save'))
{
	my %savedsettings = (
		'ENABLE_DNSBLOCK' => (($settings{'ENABLE_DNSBLOCK'} // '') eq 'on') ? 'on' : 'off',
	);
	&General::writehash($xdpdnssettingfile, \%savedsettings);

	if ($savedsettings{'ENABLE_DNSBLOCK'} eq 'on') {
		&General::system('/usr/bin/touch', "${General::swroot}/xdpdns/enablexdpdns");
		&General::system('/usr/local/bin/xdpdnsctrl', 'start');
		$successmessage = _('XDPDNS started');
	} else {
		&General::system('/usr/local/bin/xdpdnsctrl', 'stop');
		unlink "${General::swroot}/xdpdns/enablexdpdns";
		$successmessage = _('XDPDNS stopped');
	}
}

# Handle reload action
if ($settings{'ACTION'} eq _('Reload')) {
	&General::system('/usr/local/bin/xdpdnsctrl', 'reload');
	&General::log(_('XDP DNS domain lists reloaded successfully'));
	$successmessage = _('XDP DNS domain lists reloaded successfully');
}

if ($settings{'ACTION'} eq _('Add') || $settings{'ACTION'} eq _('Update')) {
	my $list_ref = ($settings{'listType'} eq 'allowlist') ? \@allowlist_current : \@current;

	if ($settings{'domainName'} =~ /^\s*$/) {
		$errormessage = _('Invalid Input');
	} elsif ($settings{'KEY1'} ne '' && !&General::is_number($settings{'KEY1'}, 0, $#$list_ref)) {
		$errormessage = _('Invalid Input');
	} elsif ($settings{'KEY1'} eq '') {
		# Check for already existing entry
		foreach my $line (@$list_ref) {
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
			unshift (@$list_ref, "$settings{'domainName'}\n");
			&General::log("$settings{'listType'}: " . _('XDPDNS domain added'));
		} else {
			@$list_ref[$settings{'KEY1'}] = "$settings{'domainName'}\n";
			$settings{'KEY1'} = '';       # End edit mode
			&General::log("$settings{'listType'}: " . _('XDPDNS domain changed'));
		}

		&CreateDomain(%settings);

		# Write changes to config file.
		&SortDataFile;                          # sort newly added/modified entry

		$successmessage = &Header::escape("Domain '$settings{'domainName'}' added to $settings{'listType'}");
	}
}

if ($settings{'ACTION'} eq _('Remove')) {
	my $list_ref = ($settings{'listType'} eq 'allowlist') ? \@allowlist_current : \@current;
	my $file = ($settings{'listType'} eq 'allowlist') ? $xdpdnsallowlistfile : $xdpdnsdomainfile;

	if (!&General::is_number($settings{'KEY1'}, 0, $#$list_ref)) {
		$errormessage = _('Invalid Input');
	} else {
		my $line = @$list_ref[$settings{'KEY1'}];     # KEY1 is the index in current
		chomp($line);
		$settings{'domainName'} = $line;

		&DeleteDomain(%settings);

		splice (@$list_ref, $settings{'KEY1'}, 1);     # Delete line
		open(my $fh, ">", $file) or die "$file open error";
		print $fh @$list_ref;
		close($fh);
		$settings{'KEY1'} = '';                             # End remove mode

		$successmessage = &Header::escape("Domain '$line' removed from $settings{'listType'}");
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
&General::readhash($xdpdnssettingfile, \%settings);

&Header::openpage(_('XDP DNS Blocklist'), 1, '');

&Header::errorbox($errormessage);
&Header::infobox($successmessage);

my @status = &General::system_output('/usr/local/bin/xdpdnsctrl', 'status');
my $running = (grep { /is attached/ } @status) ? 1 : 0;

&Header::openbox('100%', 'left', _('Status'));

my $status_form = UI::Form->new(values => \%settings,
	hidden => { listType => $settings{'listType'} });

$status_form->row(_('Status'),
	$running ? "<span class='status is-running'>" . _('RUNNING') . "</span>"
	         : "<span class='status is-stopped'>" . _('STOPPED') . "</span>");
$status_form->checkbox("ENABLE_DNSBLOCK", _('Enable XDP DNS Deny'));
$status_form->submit(_('Save'));

print $status_form->render();

&Header::closebox();

# List type selector
&Header::openbox('100%', 'left', _('List Selection'));

my $list_form = UI::Form->new(values => \%settings);

$list_form->select("listType", _('Select List'), options => [
	[ "denylist",  _('Denylist') ],
	[ "allowlist", _('Allowlist') ],
]);
$list_form->submit(_('View'));
$list_form->submit(_('Reload'));

print $list_form->render();

&Header::closebox();

# Display domain list based on selected type
my $buttontext = _('Add');
if ($settings{'KEY1'} ne '') {
	$buttontext = _('Update');
	&Header::openbox('100%', 'left', _('Edit Domain') . " - $settings{'listType'}");
} else {
	&Header::openbox('100%', 'left', _('Add Domain') . " - $settings{'listType'}");
}

my $add_form = UI::Form->new(values => \%settings,
	hidden => { KEY1 => $settings{'KEY1'}, listType => $settings{'listType'} });

$add_form->text("domainName", _('Domain Name'), size => 25, required => 1);
$add_form->submit($buttontext);

print $add_form->render();

&Header::closebox();

# Use the appropriate list reference for display
my $display_list_ref = ($settings{'listType'} eq 'allowlist') ? \@allowlist_current : \@current;

&Header::openbox('100%', 'left', _('Domain Blocklist Entries') . " - $settings{'listType'}");

my $table = UI::Table->new(
	columns => [
		{ title => _('Domain Name'), sort => "domainName", align => "left" },
	],
	sorted_by => $settings{'SORT_domainNameLIST'},
	url => $ENV{'SCRIPT_NAME'} . "?listType=" . $settings{'listType'},
	empty => _('No entries at the moment.'),
);

#
# Print each line of the selected list
#
foreach my $key (0 .. $#$display_list_ref) {
	my $line = $display_list_ref->[$key];
	chomp($line);                               # remove newline

	# Skip empty lines
	next if ($line eq '');

	$table->add_row([ $line ],
		actions => [
			{ action => _('Remove'), image => "remove",
			  hidden => { KEY1 => $key, listType => $settings{'listType'} } },
		],
		highlight => ($settings{'KEY1'} ne '' && $settings{'KEY1'} eq $key),
	);
}

print $table->render();

&Header::closebox();

&Header::closepage();


## Ouf it's the end !

# Sort the selected list file according to choices
sub SortDataFile
{
	my $list_ref = ($settings{'listType'} eq 'allowlist') ? \@allowlist_current : \@current;
	my $file = ($settings{'listType'} eq 'allowlist') ? $xdpdnsallowlistfile : $xdpdnsdomainfile;

	my $reverse = ($settings{'SORT_domainNameLIST'} =~ /Rev\z/) ? 1 : 0;

	my @lines = map { my $line = $_; chomp($line); $line } @$list_ref;
	my @sorted = sort { $a cmp $b } @lines;
	@sorted = reverse(@sorted) if ($reverse);

	open(my $fh, ">", $file) or die "$file open error";
	foreach my $line (@sorted) {
		print $fh "$line\n";
	}
	close($fh);

	@$list_ref = map { "$_\n" } @sorted;
}

sub manageDomain {
	my ($action, %opts) = @_;
	my $map_path;

	# Determine which map to use based on listType
	if ($opts{'listType'} eq 'allowlist') {
		$map_path = "/sys/fs/bpf/xdp-dns-denylist/domain_allowlist";
	} else {
		$map_path = "/sys/fs/bpf/xdp-dns-denylist/domain_denylist";
	}

	my $command = 'xdp_dns';
	my $domain = $opts{'domainName'};

	&General::system($command, '-m', $map_path, $action, $domain);
}

sub CreateDomain {
	my (%opts) = @_;
	manageDomain("add", %opts);
}

sub DeleteDomain {
	my (%opts) = @_;
	manageDomain("delete", %opts);
}
