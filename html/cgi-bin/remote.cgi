#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2007-2020  IPFire Team  <info@ipfire.org>                     #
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
my %remotesettings=();
my $errormessage='';
my $counter = 0;

&General::readhash("${General::swroot}/main/settings", \%mainsettings);

&Header::showhttpheaders();

$remotesettings{'ENABLE_SSH'} = 'off';
$remotesettings{'ENABLE_SSH_PORTFW'} = 'off';
$remotesettings{'ACTION'} = '';
&Header::getcgihash(\%remotesettings);

if ( (($remotesettings{'ACTION'} eq _('Save')) || ($remotesettings{'ACTION'} eq _('Stop SSH Daemon in 15 Minutes')) || ($remotesettings{'ACTION'} eq _('Stop SSH Daemon in 30 Minutes'))) && $remotesettings{'ACTION'} ne "" )
{
	# not existing here indicates the box is unticked
	$remotesettings{'ENABLE_SSH_PASSWORDS'} = 'off' unless exists $remotesettings{'ENABLE_SSH_PASSWORDS'};
	$remotesettings{'ENABLE_SSH_KEYS'} = 'off' unless exists $remotesettings{'ENABLE_SSH_KEYS'};

	# All settings are checkboxes
	foreach my $key ('ENABLE_SSH', 'ENABLE_SSH_PORTFW', 'ENABLE_SSH_PASSWORDS',
			'ENABLE_SSH_KEYS', 'SSH_PORT', 'SSH_AGENT_FORWARDING') {
		next unless exists $remotesettings{$key};

		unless (&General::is_one_of($remotesettings{$key}, "on", "off")) {
			$errormessage = _('Invalid Input');
			&UI::Validate::mark($key);
		}
	}
}

if ($errormessage) {
	# Don't save anything
} elsif ( (($remotesettings{'ACTION'} eq _('Save')) || ($remotesettings{'ACTION'} eq _('Stop SSH Daemon in 15 Minutes')) || ($remotesettings{'ACTION'} eq _('Stop SSH Daemon in 30 Minutes'))) && $remotesettings{'ACTION'} ne "" )
{
	&General::writehash("${General::swroot}/remote/settings", \%remotesettings);
	if ($remotesettings{'ENABLE_SSH'} eq 'on')
	{
		&General::log(_('SSH is enabled. Restarting.'));
		if  ($remotesettings{'ENABLE_SSH_PASSWORDS'} eq 'off'
		 and $remotesettings{'ENABLE_SSH_KEYS'}      eq 'off')
		{
			$errormessage = _('You have not allowed any authentication methods; this will stop you logging in');
		}
		&General::touch("${General::swroot}/remote/enablessh");
	}
	else
	{
		&General::log(_('SSH is disabled. Stopping.'));
		unlink "${General::swroot}/remote/enablessh";
	}

	if ($remotesettings{'SSH_PORT'} eq 'on')
	{
		&General::log("SSH Port 22");
	}
	else
	{
		&General::log("SSH Port 222");
	}

if ( $remotesettings{'ACTION'} eq _('Stop SSH Daemon in 15 Minutes') || $remotesettings{'ACTION'} eq _('Stop SSH Daemon in 30 Minutes') ){
	if ($remotesettings{'ENABLE_SSH'} eq 'off')
	{
			&General::touch("${General::swroot}/remote/enablessh");
			&General::system('/usr/local/bin/sshctrl');
	}
  if ( $remotesettings{'ACTION'} eq _('Stop SSH Daemon in 15 Minutes') ) { $counter = 900;}
  elsif ( $remotesettings{'ACTION'} eq _('Stop SSH Daemon in 30 Minutes') ) { $counter = 1800;}

  &General::system("/usr/local/bin/sshctrl", "tempstart", $counter);
 }
else {
	system('/usr/local/bin/sshctrl') == 0
		or $errormessage = "@{[ _('Helper Program Returned Error Code') ]} " . $?/256;
 }
}

# After an error the form shows what has been entered
&General::readhash("${General::swroot}/remote/settings", \%remotesettings)
	unless ($errormessage);

# not existing here means they're undefined and the default value should be
# used
	$remotesettings{'ENABLE_SSH_PASSWORDS'} = 'on' unless exists $remotesettings{'ENABLE_SSH_PASSWORDS'};
	$remotesettings{'ENABLE_SSH_KEYS'} = 'on' unless exists $remotesettings{'ENABLE_SSH_KEYS'};
	$remotesettings{'SSH_AGENT_FORWARDING'} = 'off' unless exists $remotesettings{'SSH_AGENT_FORWARDING'};

&Header::openpage(_('Remote Access'), 1, '');


&Header::errorbox($errormessage);

&Header::openbox('100%', 'left', _('SSH'));

my $form = UI::Form->new(values => \%remotesettings);

$form->checkbox("ENABLE_SSH", _('SSH Access'));
$form->checkbox("SSH_AGENT_FORWARDING", _('Allow SSH Agent Forwarding'));
$form->checkbox("ENABLE_SSH_PORTFW", _('Allow TCP Forwarding'));
$form->checkbox("ENABLE_SSH_PASSWORDS", _('Allow Password Based Authentication'));
$form->checkbox("ENABLE_SSH_KEYS", _('Allow Public Key Based Authentication'));
$form->checkbox("SSH_PORT", _('Set SSH port to default 22 (222 is used otherwise)'));

$form->submit(_('Stop SSH Daemon in 15 Minutes'));
$form->submit(_('Stop SSH Daemon in 30 Minutes'));
$form->submit(_('Save'));

print $form->render();

&Header::closebox();

&Header::openbox('100%', 'center', _('SSH Host Keys'));

my $keys = UI::Table->new(
	columns => [
		{ title => _('Key'), html => 1 },
		{ title => _('Type'), align => "center" },
		{ title => _('Fingerprint'), html => 1 },
		{ title => _('Size (bits)'), align => "center" },
	],
);

foreach my $key (
		[ "/etc/ssh/ssh_host_key.pub", "RSA1" ],
		[ "/etc/ssh/ssh_host_rsa_key.pub", "RSA2" ],
		[ "/etc/ssh/ssh_host_dsa_key.pub", "DSA" ],
		[ "/etc/ssh/ssh_host_ecdsa_key.pub", "ECDSA" ],
		[ "/etc/ssh/ssh_host_ed25519_key.pub", "ED25519" ]) {
	my ($path, $name) = @$key;

	next unless (-e $path);

	# Use safe system_output function to call ssh-keygen and get the output from the tool.
	my @ssh_keygen = &General::system_output("/usr/bin/ssh-keygen", "-l", "-f", $path);

	my ($keysize, $fingerprint) = split(/ /, $ssh_keygen[0]);

	$keys->add_row([
		"<code>@{[ &Header::escape($path) ]}</code>",
		$name,
		"<code>@{[ &Header::escape($fingerprint) ]}</code>",
		$keysize,
	]);
}

print $keys->render();

&Header::closebox();

&Header::openbox('100%', 'center', _('Active Logins'));

my $logins = UI::Table->new(
	columns => [
		{ title => _('Username') },
		{ title => _('Logged in Since') },
		{ title => _('IP Address'), align => "center", html => 1 },
		{ title => _('Country'), align => "center", html => 1 },
		{ title => _('rDNS') },
	],
	empty => _('No Active Logins'),
);

# print active SSH logins (grep outpout of "who -s")
my @output = &General::system_output("who", "-s");
chomp(@output);

foreach my $line (@output) {
	my @arry = split(/\ +/, $line);

	my $username = $arry[0];
	my $logintime = join(' ', @arry[2..4]);
	my $remoteip = $arry[5];
	$remoteip =~ s/[()]//g;

	# display more information about that IP adress...
	my $ccode = &Location::Functions::lookup_country_code($remoteip);
	my $flag_icon = &Location::Functions::get_flag_icon($ccode);

	# get rDNS...
	my $iaddr = inet_aton($remoteip);
	my $rdns = gethostbyaddr($iaddr, AF_INET);
	if (!$rdns) { $rdns = _('Reverse Lookup Failed'); };

	$logins->add_row([
		$username,
		$logintime,
		"<a href='ipinfo.cgi?ip=@{[ &Header::escape(URI::Escape::uri_escape($remoteip)) ]}'>@{[ &Header::escape($remoteip) ]}</a>",
		"<a href='country.cgi#@{[ &Header::escape($ccode) ]}'>@{[ &Header::icon($flag_icon, title => $ccode) ]}</a>",
		$rdns,
	]);
}

print $logins->render();

&Header::closebox();


&Header::closepage();
