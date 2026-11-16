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
my %color = ();
&General::readhash("${General::swroot}/main/settings", \%mainsettings);
&General::readhash("/srv/web/ipfire/html/themes/ipfire/include/colors.txt", \%color);

my %settings = (
	"ENABLE_SMT" => "auto",
);
&General::readhash("${General::swroot}/main/security", \%settings);

&Header::showhttpheaders();

&Header::getcgihash(\%settings);

if ($settings{'ACTION'} eq _('Save')) {
	if ($settings{'ENABLE_SMT'} !~ /^(auto|on)$/) {
		$errormessage = _('Invalid Input');
	}

	unless ($errormessage) {
		&General::writehash("${General::swroot}/main/security", \%settings);
		$notice = _('Please reboot to apply your changes');
	}
}

my %checked = ();
$checked{'ENABLE_SMT'}{'auto'} = '';
$checked{'ENABLE_SMT'}{'on'} = '';
$checked{'ENABLE_SMT'}{$settings{'ENABLE_SMT'}} = "checked";

&Header::openpage(_('Processor Vulnerability Mitigations'), 1, '');

&Header::openbigbox("100%", "left", "", $errormessage);

if ($errormessage) {
	&Header::openbox('100%', 'left', _('Error Messages'));
	print "<font color='red'>$errormessage</font>";
	&Header::closebox();
}

if ($notice) {
	&Header::openbox('100%', 'left', _('Notice'));
	print "<font color='red'>$notice</font>";
	&Header::closebox();
}

&Header::opensection();

print <<END;
	<table class="tbl">
		<thead>
			<tr>
				<th class="text-center">
					@{[ _('Vulnerability') ]}
				</th>

				<th class="text-center">
					@{[ _('Status') ]}
				</th>
			</tr>
		</thead>

		<tbody>
END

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

	print <<END;
		<tr>
			<th scope="row">
				$VULNERABILITIES{$vuln}
			</th>

			<td class="status is-$status">
END
	if ($message) {
		print "$status_message - $message";
	} else {
		print "$status_message";
	}

	print <<END;
			</td>
		</tr>
END
	}

print <<END;
		</tbody>
	</table>
END

&Header::closesection();

print "<form method='post' action='$ENV{'SCRIPT_NAME'}'>\n";

&Header::openbox('100%', 'center', _('Settings'));

my $smt_status = &smt_status();

print <<END;
	<table class="tbl" width="100%">
		<tbody>
			<tr>
				<th colspan="2" align="center">
					<strong>$smt_status</strong>
				</th>
			</tr>

			<tr>
				<td width="50%" align="left">
					@{[ _('Enable Simultaneous Multi-Threading (SMT)') ]}
				</td>

				<td width="50%" align="center">
					<label>
						<input type="radio" name="ENABLE_SMT"
							value="auto" $checked{'ENABLE_SMT'}{'auto'}>
						@{[ _('Automatic') ]}
					</label> /
					<label>
						<input type="radio" name="ENABLE_SMT"
							value="on" $checked{'ENABLE_SMT'}{'on'}>
						@{[ _('Forced') ]} (@{[ _('Dangerous') ]})
					</label>
				</td>
			</tr>

			<tr>
				<td colspan="2" align="right">
					<input type="submit" name="ACTION" value="@{[ _('Save') ]}">
				</td>
			</tr>
		</tbody>
	</table>
END

&Header::closebox();

print "</form>\n";

&Header::closebigbox();

&Header::closepage();

sub check_status($) {
	my $vuln = shift;

	open(FILE, "/sys/devices/system/cpu/vulnerabilities/$vuln") or return undef;
	my $status = <FILE>;
	close(FILE);

	chomp($status);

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
	open(FILE, "/sys/devices/system/cpu/smt/control");
	my $status = <FILE>;
	close(FILE);

	chomp($status);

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
