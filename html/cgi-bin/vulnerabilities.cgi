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

use strict;

# enable only the following on debugging purpose
#use warnings;
#use CGI::Carp 'fatalsToBrowser';

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";

use UI::Form;
use UI::Validate;
use UI::Table;

my %VULNERABILITIES = (
	"gather_data_sampling" => "@{[ _('Downfall/Gather Data Sampling') ]} (CVE-2022-40982)",
	"indirect_target_selection" => "@{[ _('Indirect Target Selection') ]} (CVE-2024-28956)",
	"itlb_multihit" => "@{[ _('iTLB MultiHit') ]} (CVE-2018-12207)",
	"l1tf" => "@{[ _('Foreshadow') ]} (CVE-2018-3620)",
	"mds" => "@{[ _('Fallout/ZombieLoad/RIDL') ]} (CVE-2018-12126, CVE-2018-12130, CVE-2018-12127, CVE-2019-11091)",
	"meltdown" => "@{[ _('Meltdown') ]} (CVE-2017-5754)",
	"mmio_stale_data" => "@{[ _('MMIO Stale Data') ]} (CVE-2022-21123, CVE-2022-21125, CVE-2022-21127, CVE-2022-21166)",
	"reg_file_data_sampling" => "@{[ _('Register File Data Sampling (RFDS)') ]} (CVE-2023-28746)",
	"retbleed" => "@{[ _('Retbleed') ]} (CVE-2022-29900, CVE-2022-29901)",
	"spec_rstack_overflow" => "@{[ _('Speculative Return Stack Overflow') ]} (CVE-2023-20569)",
	"spec_store_bypass" => "@{[ _('Spectre Variant 4') ]} (CVE-2018-3639)",
	"spectre_v1" => "@{[ _('Spectre Variant 1') ]} (CVE-2017-5753)",
	"spectre_v2" => "@{[ _('Spectre Variant 2') ]} (CVE-2017-5715)",
	"srbds" => "@{[ _('Special Register Buffer Data Sampling') ]} (CVE-2020-0543)",
	"tsa" => "@{[ _('Transient Scheduler Attacks') ]} (CVE-2024-36350,36357,36348,36349)",
	"tsx_async_abort" => "@{[ _('TSX Async Abort/ZombieLoad v2') ]} (CVE-2019-11135)",
);

my $errormessage = "";
my $notice = "";

my %mainsettings = ();
&General::readhash("${General::swroot}/main/settings", \%mainsettings);

my %settings = (
	"ENABLE_SMT" => "auto",
);
&General::readhash("${General::swroot}/main/security", \%settings);

&Header::showhttpheaders();

&Header::getcgihash(\%settings);

my @rules = (
	"ENABLE_SMT" => { label => _('Enable Simultaneous Multi-Threading (SMT)'), type => "one_of",
		choices => [ "auto", "on" ], required => 1, message => _('Invalid Input') },
);

if ($settings{'ACTION'} eq _('Save')) {
	$errormessage = (&UI::Validate::check(\%settings, \@rules))[0] // "";

	unless ($errormessage) {
		&General::writehash("${General::swroot}/main/security", \%settings);
		$notice = _('Please reboot to apply your changes');
	}
}

&Header::openpage(_('Processor Vulnerability Mitigations'), 1, '');


&Header::errorbox($errormessage);
&Header::warningbox($notice);

&Header::opensection();

my $table = UI::Table->new(
	columns => [
		{ title => _('Vulnerability') },
		{ title => _('Status') },
	],
);

for my $vuln (sort keys %VULNERABILITIES) {
	my ($status, $message) = &check_status($vuln);
	next if (!$status);

	my $status_message = $status;

	# Not affected
	if ($status eq "not-affected") {
		$status_message = _('Not Affected');

	# Vulnerable
	} elsif ($status eq "vulnerable") {
		$status_message = _('Vulnerable');

	# Mitigated
	} elsif ($status eq "mitigation") {
		$status_message = _('Mitigated');
	}

	$status_message .= " - $message" if ($message);

	$table->add_row([
		$VULNERABILITIES{$vuln},
		{ text => $status_message, class => "status is-$status" },
	]);
}

print $table->render();

&Header::closesection();

&Header::openbox('100%', 'center', _('Settings'));

print "<p>" . &Header::escape(&smt_status()) . "</p>\n";

my $form = UI::Form->new(values => \%settings, rules => \@rules);

$form->radio("ENABLE_SMT", _('Enable Simultaneous Multi-Threading (SMT)'), options => [
	[ "auto", _('Automatic') ],
	[ "on",   _('Forced') . " (" . _('Dangerous') . ")" ],
]);

$form->submit(_('Save'));

print $form->render();

&Header::closebox();


&Header::closepage();

sub check_status($) {
	my $vuln = shift;

	my ($status) = &General::read_file("/sys/devices/system/cpu/vulnerabilities/$vuln");
	return undef unless (defined $status);

	# Fix status when something has been mitigated, but not fully, yet
	if ($status =~ /^(Mitigation): (.*vulnerable.*)$/) {
		return ("vulnerable", $status);

	} elsif ($status eq "Not affected") {
		return "not-affected";

	} elsif ($status =~ /^(Vulnerable|Mitigation): (.*)$/) {
		return (lc $1, $2);
	}

	return $status;
}

sub smt_status() {
	my ($status) = &General::read_file("/sys/devices/system/cpu/smt/control");

	if ($status eq "on") {
		return _('Simultaneous Multi-Threading (SMT) is enabled');
	} elsif (($status eq "off") || ($status eq "forceoff")) {
		return _('Simultaneous Multi-Threading (SMT) is disabled');
	} elsif ($status eq "notsupported") {
		return _('Simultaneous Multi-Threading (SMT) is not supported');
	} elsif ($status eq "notimplemented") {
		return _('Not Implemented');
	}

	return $status;
}
