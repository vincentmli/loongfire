#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2011-2025  IPFire Team  <info@ipfire.org>                     #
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

# only enable the following for debugging purposes
#use warnings;
#use CGI::Carp 'fatalsToBrowser';

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";
require '/opt/pakfire/lib/functions.pl';

use JSON::PP;
use UI::Form;
use UI::Table;

my $configfile = "/var/ipfire/main/send_profile";

my %fireinfosettings=();
my $errormessage='';

&Header::showhttpheaders();

$fireinfosettings{'ENABLE_FIREINFO'} = 'off';
$fireinfosettings{'ACTION'} = '';

&Header::getcgihash(\%fireinfosettings);

if ( -e "$configfile" ) {
	$fireinfosettings{'ENABLE_FIREINFO'} = 'on';
}

if ("$fireinfosettings{'ACTION'}" eq "trigger") {
	if ($fireinfosettings{'ENABLE_FIREINFO'} eq 'off') 	{
		&General::log(_('Fireinfo is enabled'));

		# Write empty configfile.
		&General::touch($configfile);

		$fireinfosettings{'ENABLE_FIREINFO'} = 'on';
	} else {
		&General::log(_('Fireinfo is disabled'));
		unlink "$configfile";
		$fireinfosettings{'ENABLE_FIREINFO'} = 'off';
	}
	&General::system_background("/usr/local/bin/fireinfoctrl");
}

&Header::openpage(_('System Information'), 1, '');

&Header::errorbox($errormessage);

my %mainsettings = ();
&General::readhash("${General::swroot}/main/settings", \%mainsettings);

my %coredb = &Pakfire::coredbinfo();

# Get IPFire version string.
my ($ipfire_version) = &General::read_file("/etc/system-release");

my ($sysname, $nodename, $kernel_release, $kernel_version, $architecture) = POSIX::uname();

my ($uptime) = split(/\s+/, &General::read_file("/proc/uptime") // "");

# The time zone is a path to the zone file
my $timezone = $mainsettings{'TIMEZONE'} // "";
$timezone =~ s/^.*\/zoneinfo\/(posix\/)?//;

my $now = time();

my @facts = ();

push(@facts, [ _('Hostname'), &Header::escape(join(".", grep { defined && $_ ne "" } ($mainsettings{'HOSTNAME'}, $mainsettings{'DOMAINNAME'}))) ]);
push(@facts, [ _('IPFire Version'), &Header::escape($ipfire_version) ]);
push(@facts, [ _('Core-Update-Level'), "<a href='/cgi-bin/pakfire.cgi'>@{[ &Header::escape($coredb{'Release'}) ]}</a>" ]) if (defined $coredb{'Release'});
push(@facts, [ _('Pakfire Version'), &Header::escape(&Pakfire::make_version()) ]);
push(@facts, [ _('Kernel Version'), &Header::escape($kernel_release) ]);
push(@facts, [ _('Architecture'), &Header::escape($architecture) ]);

if ($uptime) {
	push(@facts,
		[ _('Boot Time'), &Header::escape(POSIX::strftime("%Y-%m-%d %H:%M:%S", localtime($now - int($uptime)))) ],
		[ _('Uptime'), &Header::escape(&General::format_time(int($uptime))) ],
	);
}

push(@facts, [ _('Time Zone'), &Header::escape($timezone) ]) if ($timezone ne "");
push(@facts, [ _('Current Time'), &Header::escape(POSIX::strftime("%Y-%m-%d %H:%M:%S %Z", localtime($now))) ]);

&Header::openbox('100%', 'left', _('System'));

print &Header::facts(@facts);

&Header::closebox();

# Read pregenerated profile data
my $profile = &General::read_file("/var/ipfire/fireinfo/profile");

# The profile might not exist (yet) or be broken
my $data = eval { JSON::PP->new->decode($profile // "") };
$data = {} unless (ref $data eq "HASH");

my $system = $data->{'profile'}->{'system'} // {};

# Hardware
@facts = ();

my %cpu = &General::cpuinfo();
my $cpu_model = $cpu{'model'} // $data->{'profile'}->{'cpu'}->{'model_string'};
$cpu_model =~ s/\s+/ /g if (defined $cpu_model);

push(@facts, [ _('Processor'), &Header::escape($cpu_model) ]) if (defined $cpu_model && $cpu_model ne "");
push(@facts, [ _('Cores'), &Header::escape($cpu{'cores'}) ]) if ($cpu{'cores'});
push(@facts, [ _('Threads'), &Header::escape($cpu{'threads'}) ]) if ($cpu{'threads'});

# Notable features of the processor
my %flags = map { $_ => 1 } (@{ $cpu{'flags'} }, @{ $data->{'profile'}->{'cpu'}->{'flags'} // [] });
my @features = ();

push(@features, $flags{'sse2'} ? "AES-NI" : "AES") if ($flags{'aes'});
push(@features, "VT-x")                  if ($flags{'vmx'});
push(@features, "AMD-V")                 if ($flags{'svm'});
push(@features, "AVX2")                  if ($flags{'avx2'});
push(@features, "AVX-512")               if ($flags{'avx512f'});
push(@features, "SHA")                   if ($flags{'sha_ni'} || $flags{'sha'});

push(@facts, [ _('CPU Features'), join(" ", map { "<span class='tag'>" . &Header::escape($_) . "</span>" } @features) ]) if (@features);

my %meminfo = &General::meminfo();
push(@facts, [ _('Memory'), &Header::escape(&General::format_bytes($meminfo{'MemTotal'})) ]) if ($meminfo{'MemTotal'});
push(@facts, [ _('Swap'), &Header::escape(&General::format_bytes($meminfo{'SwapTotal'})) ]) if ($meminfo{'SwapTotal'});

# Virtual machines tell us which hypervisor they run on
if (&General::is_virtual_machine()) {
	my $hypervisor = $data->{'profile'}->{'hypervisor'}->{'vendor'} // &General::read_value("/sys/hypervisor/type");

	push(@facts, [ _('System'), &Header::escape(defined $hypervisor ? sprintf(_('Virtual machine (%s)'), $hypervisor) : _('Virtual machine')) ]);
}

# The firmware tells us about the system
my $vendor  = &General::read_value("/sys/class/dmi/id/sys_vendor");
my $model   = &General::read_value("/sys/class/dmi/id/product_name") // &General::read_value("/proc/device-tree/model");
my $version = &General::read_value("/sys/class/dmi/id/product_version");

push(@facts, [ _('Vendor'), &Header::escape($vendor) ]) if (defined $vendor);
push(@facts, [ _('Model'), &Header::escape(join(" ", grep { defined } ($model, $version))) ]) if (defined $model);

my $bios = join(" ", grep { defined } (
	&General::read_value("/sys/class/dmi/id/bios_vendor"),
	&General::read_value("/sys/class/dmi/id/bios_version"),
));
my $bios_date = &General::read_value("/sys/class/dmi/id/bios_date");
$bios .= " ($bios_date)" if ($bios ne "" && defined $bios_date);

push(@facts, [ _('BIOS'), &Header::escape($bios) ]) if ($bios ne "");

if (@facts) {
	&Header::openbox('100%', 'left', _('Hardware'));

	print &Header::facts(@facts);

	&Header::closebox();
}

# Storage
my @disks = &General::block_devices();
my @filesystems = &General::filesystems();

if (@disks || @filesystems) {
	&Header::openbox('100%', 'left', _('Storage'));

	if (@disks) {
		my $table = UI::Table->new(columns => [
			{ title => _('Disk') },
			{ title => _('Model') },
			{ title => _('Type') },
			{ title => _('Size'), align => "right" },
		]);

		foreach my $disk (@disks) {
			$table->add_row([ $disk->{'name'}, $disk->{'model'}, $disk->{'type'} // "", &General::format_bytes($disk->{'size'}) ]);
		}

		print $table->render();
	}

	if (@filesystems) {
		my $table = UI::Table->new(columns => [
			{ title => _('Mount Point') },
			{ title => _('Device') },
			{ title => _('Size'), align => "right" },
			{ title => _('Used'), html => 1 },
			{ title => _('Free'), align => "right" },
		]);

		foreach my $fs (@filesystems) {
			$table->add_row([
				$fs->{'mountpoint'},
				$fs->{'device'},
				&General::format_bytes($fs->{'size'}),
				&Header::percentbar(sprintf("%d%%", 100 * $fs->{'used'} / $fs->{'size'}))
					. " " . &Header::escape(sprintf("%d%%", 100 * $fs->{'used'} / $fs->{'size'})),
				&General::format_bytes($fs->{'free'}),
			]);
		}

		print $table->render();
	}

	&Header::closebox();
}

# Network cards
my %netsettings = ();
&General::readhash("${General::swroot}/ethernet/settings", \%netsettings);

my $table = UI::Table->new(
	columns => [
		{ title => _('Interface') },
		{ title => _('Zone') },
		{ title => _('MAC Address') },
		{ title => _('Driver') },
		{ title => _('Link') },
	],
	legend => 0,
);

foreach my $zone (
	[ "RED",    "red",    _('Internet') ],
	[ "GREEN",  "green",  _('LAN') ],
	[ "BLUE",   "blue",   _('Wireless') ],
	[ "ORANGE", "orange", _('DMZ') ],
) {
	my ($key, $class, $name) = @$zone;

	my $dev = $netsettings{"${key}_DEV"};
	next unless (defined $dev && $dev ne "");

	my %info = &General::network_interface_info($dev);
	next unless (%info);

	my $link = ($info{'state'} eq "up") ? _('Up') : ($info{'state'} eq "down") ? _('Down') : "";
	$link .= " (" . &General::format_bit_rate($info{'speed'} * 1000000) . ")" if ($link ne "" && $info{'speed'});

	$table->add_row([
		$dev,
		{ text => $name, class => "zone $class" },
		$info{'mac'} // "",
		$info{'driver'} // "",
		{ text => $link, class => ($info{'state'} eq "up") ? "has-text-success" : ($info{'state'} eq "down") ? "has-text-danger" : "" },
	]);
}

if ($table->rows) {
	&Header::openbox('100%', 'left', _('Network Cards'));

	print $table->render();

	&Header::closebox();
}

# Read profile ID from file
my ($profile_id) = &General::read_file("/var/ipfire/fireinfo/public_id");

&Header::openbox('100%', 'left', _('Fireinfo Settings'));

my $form = UI::Form->new(hidden => { ACTION => "trigger" });

$form->row(_('Your profile ID:'), "<a href='https://fireinfo.ipfire.org/profile/@{[ &Header::escape($profile_id) ]}' target='_blank'>@{[ &Header::escape($profile_id) ]}</a>");

if ($fireinfosettings{'ENABLE_FIREINFO'} eq "on") {
	$form->row(undef,
		$form->button(_('No, I do not want to send my profile anymore'), name => "submit"),
		label_html => "<span class='has-text-success'>@{[ &Header::escape(_('Your profile is submitted to the fireinfo service.')) ]}</span>");
} else {
	$form->row(undef,
		$form->button(_('Yes, I want to send my profile'), name => "submit"),
		help_html => "<a href='https://fireinfo.ipfire.org' target='_blank'>@{[ &Header::escape(_('Read more about the reasons.')) ]}</a>",
		label_html => "<span class='has-text-danger'>@{[ &Header::escape(_('Your profile is not submitted to the fireinfo service.')) ]}</span>");
}

print $form->render();

# The profile is only shown on request
if (defined $profile && $profile ne "") {
	print "<details class='graphs'>\n";
	print "\t<summary>" . &Header::escape(_('Show profile')) . "</summary>\n";
	&Header::pre($profile);
	print "</details>\n";
}

&Header::closebox();

&Header::closepage();
