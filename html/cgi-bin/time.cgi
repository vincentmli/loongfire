#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2010-2025  IPFire Team  <info@ipfire.org>                     #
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
use POSIX qw(strftime);

# enable only the following on debugging purpose
#use warnings;
#use CGI::Carp 'fatalsToBrowser';

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";

use UI::Form;
use UI::Validate;

my %timesettings=();
my $errormessage = '';

&Header::showhttpheaders();

$timesettings{'ACTION'} = '';
$timesettings{'VALID'} = '';

$timesettings{'ENABLENTP'} = 'off';
$timesettings{'NTP_ADDR_1'} = '';
$timesettings{'NTP_ADDR_2'} = '';
$timesettings{'UPDATE_METHOD'} = 'manually';
$timesettings{'UPDATE_VALUE'} = '0';
$timesettings{'UPDATE_PERIOD'} = '';
$timesettings{'ENABLECLNTP'} = 'off';

&Header::getcgihash(\%timesettings);

# The rules to check the NTP servers (checked first)
my @ntp_rules = (
	# The primary server is only required if NTP is enabled
	"NTP_ADDR_1"    => { type => "ip_address_or_fqdn", required => 1,
		when => sub { $_[0]->{'ENABLENTP'} eq "on" || $_[0]->{'NTP_ADDR_1'} ne "" },
		message => _('Invalid Primary NTP Server Address') },
	"NTP_ADDR_2"    => { type => "ip_address_or_fqdn",
		message => _('Invalid Secondary NTP Server Address') },
);

my @rules = (
	"UPDATE_VALUE"  => { label => _('Every'), type => "number", min => 1, required => 1,
		message => _('Invalid Time Period') },
	"UPDATE_METHOD" => { type => "one_of", choices => [ "manually", "periodically" ], required => 1,
		message => _('Invalid Input') },
	"UPDATE_PERIOD" => { type => "one_of", choices => [ "hourly", "daily", "weekly", "monthly" ],
		message => _('Invalid Input') },
	"ENABLENTP"     => { type => "one_of", choices => [ "on", "off" ], required => 1,
		message => _('Invalid Input') },
	"ENABLECLNTP"   => { type => "one_of", choices => [ "on", "off" ], required => 1,
		message => _('Invalid Input') },
);

if ($timesettings{'ACTION'} eq _('Save'))
{
	$errormessage = (&UI::Validate::check(\%timesettings, \@ntp_rules))[0] // "";
	goto ERROR if ($errormessage);

	if (!($timesettings{'NTP_ADDR_1'}) && $timesettings{'NTP_ADDR_2'})
	{
		$errormessage = _('Cannot specify Secondary NTP server without specifying Primary');
		&UI::Validate::mark("NTP_ADDR_1");
		goto ERROR;
	}

	$errormessage = (&UI::Validate::check(\%timesettings, \@rules))[0] // "";
	goto ERROR if ($errormessage);

	if ($timesettings{'ENABLENTP'} ne "on" && $timesettings{'ENABLECLNTP'} eq "on")
	{
		$errormessage = _('NTP must be enabled to have clients.');
		&UI::Validate::mark("ENABLECLNTP");
		goto ERROR;
	}
	if ($timesettings{'ENABLENTP'} eq "on" && !($timesettings{'NTP_ADDR_1'}) && !($timesettings{'NTP_ADDR_2'}))
	{
		$errormessage = _('Cannot enable NTP without specifying primary.');
		&UI::Validate::mark("NTP_ADDR_1");
		goto ERROR;
	}
ERROR:
}

# Don't save anything if the settings are invalid
if ($timesettings{'ACTION'} eq _('Save') && !$errormessage)
{
	$timesettings{'VALID'} = 'yes';

		&General::writehash("${General::swroot}/time/settings", \%timesettings);
		&General::write_file("/${General::swroot}/time/settime.conf", "$timesettings{'NTP_ADDR_1'} $timesettings{'NTP_ADDR_2'}\n") or die "Unable to write settime.conf file";

		my $updateperiod=0;

		if  ($timesettings{'UPDATE_PERIOD'} eq 'daily') {
			$updateperiod = $timesettings{'UPDATE_VALUE'} * 1440; }
		elsif  ($timesettings{'UPDATE_PERIOD'} eq 'weekly') {
			$updateperiod = $timesettings{'UPDATE_VALUE'} * 10080; }
		elsif  ($timesettings{'UPDATE_PERIOD'} eq 'monthly') {
			$updateperiod = $timesettings{'UPDATE_VALUE'} * 40320; }
		else {
			$updateperiod = $timesettings{'UPDATE_VALUE'} * 60; }

		$updateperiod = $updateperiod - 5;

		if ($updateperiod <= 5) {
			$updateperiod = 5; }

		&General::write_file("/${General::swroot}/time/counter.conf", "$updateperiod\n") or die "Unable to write counter.conf file";

	if ($timesettings{'ENABLENTP'} eq 'on' && $timesettings{'VALID'} eq 'yes')
	{
		&General::touch("${General::swroot}/time/enable");
		&General::system('/usr/local/bin/timectrl', 'enable');
		&General::log(_('NTP Synchronization Enabled'));
		unlink "/var/lock/time/counter";
		if ($timesettings{'UPDATE_METHOD'} eq 'periodically')
		{
			&General::write_file("/var/lock/time/counter", "$updateperiod\n") or die "Unable to write counter file";
		}
		if ($timesettings{'ENABLECLNTP'} eq 'on') # DPC added to 1.3.1
		{
			&General::touch("${General::swroot}/time/allowclients"); # DPC added to 1.3.1
			&General::log(_('ntpd restarted')); # DPC added to 1.3.1
		} else {
			unlink "${General::swroot}/time/allowclients";
		}

	}
	else
	{
		unlink "${General::swroot}/time/enable";
		unlink "/var/lock/time/settimenow";
		unlink "${General::swroot}/time/allowclients"; # DPC added to 1.3.1
		&General::system('/usr/local/bin/timectrl', 'disable');
		&General::log(_('NTP Synchronization Disabled'))
	}
	if (! $errormessage) {
		&General::system('/usr/local/bin/timectrl', 'restart'); # DPC added to 1.3.1
	}
}

# After an error the submitted values are shown, not the stored ones
if (!$errormessage)
{
	&General::readhash("${General::swroot}/time/settings", \%timesettings);

	if ($timesettings{'VALID'} eq '')
	{
	 	$timesettings{'ENABLENTP'} = 'off';
		$timesettings{'UPDATE_METHOD'} = 'manually';
		$timesettings{'UPDATE_VALUE'} = '1';
		$timesettings{'UPDATE_PERIOD'} = 'daily';
		$timesettings{'NTP_ADDR_1'} = '0.ipfire.pool.ntp.org';
		$timesettings{'NTP_ADDR_2'} = '1.ipfire.pool.ntp.org';
	}
}

unless ($errormessage) {
	# Get date and time.
	my $date = strftime("%m %e %Y %H %M", localtime);

	# Split date string into single values.
	my ($month, $day, $year, $hour, $minute) = split(/ /, $date);

	# Assign values to the hash.
	$timesettings{'SETMONTH'} = $month;
	$timesettings{'SETDAY'} = $day;
	$timesettings{'SETYEAR'} = $year;
	$timesettings{'SETHOUR'} = $hour;
	$timesettings{'SETMINUTES'} = $minute;
	$_=$timesettings{'SETDAY'};
	$timesettings{'SETDAY'}=~ tr/ /0/;
}

&Header::openpage(_('NTP Configuration'), 1, '');


# DPC move error message to top so it is seen!
&Header::errorbox($errormessage);

&Header::openbox('100%', 'left', '');

my $form = UI::Form->new(values => \%timesettings, title => _('Common Settings'),
	rules => [ @ntp_rules, @rules ]);

$form->checkbox("ENABLENTP", _('Obtain time from a network time server'));

if (-e "/var/lock/time/lastset") {
	my ($output) = &General::read_file("/var/lock/time/lastset");

	$form->row(undef, sprintf(_('Clock was last synchronized at %s'), &Header::escape($output)));
} else {
	$form->row(undef, &Header::escape(_('Clock has not been synchronized')));
}

$form->text("NTP_ADDR_1", _('Primary NTP Server:'), required => 1);
$form->text("NTP_ADDR_2", _('Secondary NTP Server:'));
$form->checkbox("ENABLECLNTP", _('Provide Time to Local Network'));

my $now = strftime(_('%H:%M:%S %Z, %Y-%m-%d'), localtime);
$form->row(_('System Time (as of last page load):'), &Header::escape($now));

$form->section(_('Synchronization'));

$form->group(undef, [
	{ type => "radio", name => "UPDATE_METHOD", options => [ [ "periodically", _('Every') ] ] },
	{ type => "text", name => "UPDATE_VALUE", size => 3, maxlength => 3 },
	{ type => "select", name => "UPDATE_PERIOD", options => [
		[ "hourly",  _('Hours') ],
		[ "daily",   _('Days') ],
		[ "weekly",  _('Weeks') ],
		[ "monthly", _('Months') ],
	] },
]);

$form->radio("UPDATE_METHOD", undef, options => [ [ "manually", _('Manually') ] ]);

$form->submit(_('Save'));

print $form->render();

&Header::closebox();


# Show how well the clock is being synchronised
&Graphs::show(
	# ntpd
	{ graph => "NtpdOffset" },
	{ graph => "NtpdSources" },

	# Kernel
	{ graph => "ClockOffset" },

	# Details
	{ graph => "NtpdStratum",    detail => 1 },
	{ graph => "NtpdRequests",   detail => 1 },
	{ graph => "ClockFrequency", detail => 1 },
);

&Header::closepage();

