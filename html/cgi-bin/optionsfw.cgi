#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2007-2024  IPFire Team  <info@ipfire.org>                     #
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

# enable only the following on debugging purpose
#use warnings;
#use CGI::Carp 'fatalsToBrowser';

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";

use UI::Form;
use UI::Validate;


our %settings=();
my %fwdfwsettings=();
my %configfwdfw=();
my %configoutgoingfw=();

my $configfwdfw		= "${General::swroot}/firewall/config";
my $configoutgoing	= "${General::swroot}/firewall/outgoing";
my $errormessage = '';
my $warnmessage = '';
my $filename = "${General::swroot}/optionsfw/settings";

&General::readhash("${General::swroot}/firewall/settings", \%fwdfwsettings);
&Header::showhttpheaders();

#Get GUI values
&Header::getcgihash(\%settings);
if ($settings{'ACTION'} eq _('Save')) {
	# Only accept the values that are offered on this page
	my @rules = ();

	foreach my $option ('DROPNEWNOTSYN', 'DROPINPUT', 'DROPFORWARD', 'DROPOUTGOING', 'DROPPORTSCAN', 'DROPPROXY',
			'DROPSAMBA', 'DROPSPOOFEDMARTIAN', 'DROPHOSTILE', 'DROPWIRELESSINPUT', 'DROPWIRELESSFORWARD',
			'LOGDROPCTINVALID', 'LOGDROPHOSTILEIN', 'LOGDROPHOSTILEOUT', 'SHOWCOLORS', 'SHOWREMARK', 'SHOWTABLES',
			'SHOWDROPDOWN', 'MASQUERADE_GREEN', 'MASQUERADE_ORANGE', 'MASQUERADE_BLUE') {
		push(@rules, $option => { type => "one_of", choices => [ "on", "off" ], message => _('Invalid Input') });
	}
	foreach my $option ('FWPOLICY', 'FWPOLICY1', 'FWPOLICY2') {
		push(@rules, $option => { type => "one_of", choices => [ "DROP", "REJECT" ], message => _('Invalid Input') });
	}
	foreach my $option ('POLICY', 'POLICY1') {
		push(@rules, $option => { type => "one_of", choices => [ "MODE1", "MODE2" ], message => _('Invalid Input') });
	}
	foreach my $option ('FWBRIDGEMODE', 'BRIDGENETFILTER') {
		push(@rules, $option => { type => "one_of", choices => [ "on", "off" ], message => _('Invalid Input') });
	}
	foreach my $option ('FWBRIDGEIP', 'FWBRIDGEMASK') {
		push(@rules, $option => { type => "ip_address", message => _('Invalid Input') });
	}

	$errormessage = (&UI::Validate::check(\%settings, \@rules))[0] // "";
}
my $saved = 0;
if ($settings{'ACTION'} eq _('Save') && !$errormessage) {
	$saved = 1;
	if ($settings{'defpol'} ne '1'){
		$errormessage .= _('Some options need a reboot to take effect');
		&General::writehash($filename, \%settings);             # Save good settings
		&General::system("/usr/local/bin/firewallctrl");
	}else{
		if ($settings{'POLICY'} ne ''){
			$fwdfwsettings{'POLICY'} = $settings{'POLICY'};
		}
		if ($settings{'POLICY1'} ne ''){
			$fwdfwsettings{'POLICY1'} = $settings{'POLICY1'};
		}
		my $MODE = $fwdfwsettings{'POLICY'};
		my $MODE1 = $fwdfwsettings{'POLICY1'};
		%fwdfwsettings = ();
		$fwdfwsettings{'POLICY'} = "$MODE";
		$fwdfwsettings{'POLICY1'} = "$MODE1";
		&General::writehash("${General::swroot}/firewall/settings", \%fwdfwsettings);
		&General::readhash("${General::swroot}/firewall/settings", \%fwdfwsettings);
		&General::system("/usr/local/bin/firewallctrl");
	}
	&General::readhash($filename, \%settings);             # Load good settings
}

&Header::openpage(_('Firewall Options'), 1, '');

if ($settings{'ACTION'} eq _('Save') && $errormessage && !$saved) {
	# Keep what has been entered
	foreach my $name ('POLICY', 'POLICY1') {
		$fwdfwsettings{$name} = $settings{$name} if ($settings{$name} ne '');
	}
} else {
	&General::readhash($filename, \%settings);
}
&Header::warningbox($errormessage);

# Set new defaults
if (!$settings{'MASQUERADE_GREEN'}) {
	$settings{'MASQUERADE_GREEN'} = 'on';
}
if (!$settings{'MASQUERADE_ORANGE'}) {
	$settings{'MASQUERADE_ORANGE'} = 'on';
}
if (!$settings{'MASQUERADE_BLUE'}) {
	$settings{'MASQUERADE_BLUE'} = 'on';
}
if (!$settings{'DROPSPOOFEDMARTIAN'}) {
	$settings{'DROPSPOOFEDMARTIAN'} = 'on';
}
if (!$settings{'DROPHOSTILE'}) {
	$settings{'DROPHOSTILE'} = 'off';
}
if (!$settings{'LOGDROPHOSTILEIN'}) {
	$settings{'LOGDROPHOSTILEIN'} = 'on';
}
if (!$settings{'LOGDROPHOSTILEOUT'}) {
	$settings{'LOGDROPHOSTILEOUT'} = 'on';
}
if (!$settings{'LOGDROPCTINVALID'}) {
	$settings{'LOGDROPCTINVALID'} = 'on';
}
if (!$settings{'FWBRIDGEMODE'}) {
	$settings{'FWBRIDGEMODE'} = 'off';
}
if (!$settings{'FWBRIDGEIP'}) {
	$settings{'FWBRIDGEIP'} = '0.0.0.0';
}
if (!$settings{'FWBRIDGEMASK'}) {
	$settings{'FWBRIDGEMASK'} = '0.0.0.0';
}
if (!$settings{'BRIDGENETFILTER'}) {
	$settings{'BRIDGENETFILTER'} = 'off';
}

&Header::openbox('100%', 'center',);

my $form = UI::Form->new(values => \%settings);

# Options to switch something on or off
my @onoff = (
	[ "on",  _('on') ],
	[ "off", _('Off') ],
);

# Options for masquerading
my @masquerade = (
	[ "on",  _('Masquerading Enabled') ],
	[ "off", _('Masquerading Disabled') ],
);

$form->section(_('Firewall Mode'));

$form->select("FWBRIDGEMODE", _('Firewall Bridge Mode'), options => [
	[ "off", _('Firewall Bridge Mode Disabled') ],
	[ "on", _('Firewall Bridge Mode Enabled') ],
]);
$form->text("FWBRIDGEIP", _('Firewall Bridge IP'));
$form->text("FWBRIDGEMASK", _('Firewall Bridge Mask'));
$form->select("BRIDGENETFILTER", _('Firewall Bridge Netfilter'), options => [
	[ "off", _('Firewall Bridge Netfilter Disabled') ],
	[ "on", _('Firewall Bridge Netfilter Enabled') ],
]);

$form->section(_('Masquerading'));

$form->select("MASQUERADE_GREEN", _('Masquerade GREEN'), options => \@masquerade);

if (&Network::is_zone_available("orange")) {
	$form->select("MASQUERADE_ORANGE", _('Masquerade ORANGE'), options => \@masquerade);
}

if (&Network::is_zone_available("blue")) {
	$form->select("MASQUERADE_BLUE", _('Masquerade BLUE'), options => \@masquerade);
}

$form->section(_('Firewall Options for RED Interface'));

$form->radio("DROPHOSTILE", undef, inline => 1, options => \@onoff,
	label_html => _('Drop packets from and to hostile networks (listed at <a href="https://www.spamhaus.org/blocklists/do-not-route-or-peer/" target="_blank">Spamhaus DROP</a>, etc.)'));

$form->section(_('Firewall Options for BLUE Interface'));

$form->radio("DROPPROXY", _('Drop all packets not addressed to proxy'), inline => 1, options => \@onoff);
$form->radio("DROPSAMBA", _('Drop All Microsoft Ports 135,137,138,139,445,1025'), inline => 1, options => \@onoff);

$form->section(_('Firewall Logging'));

$form->radio("DROPNEWNOTSYN", _('Log dropped new not SYN packets'), inline => 1, options => \@onoff);
$form->radio("LOGDROPCTINVALID", _('Log dropped packets classified as INVALID by connection tracking'), inline => 1, options => \@onoff);
$form->radio("DROPINPUT", _('Log Dropped Input Packets'), inline => 1, options => \@onoff);
$form->radio("DROPFORWARD", _('Log Dropped Forward Packets'), inline => 1, options => \@onoff);
$form->radio("DROPOUTGOING", _('Log Dropped Outgoing Packets'), inline => 1, options => \@onoff);
$form->radio("DROPPORTSCAN", _('Log Dropped Portscan Packets'), inline => 1, options => \@onoff);
$form->radio("DROPWIRELESSINPUT", _('Log Dropped Wireless Input Packets'), inline => 1, options => \@onoff);
$form->radio("DROPWIRELESSFORWARD", _('Log Dropped Wireless Forward Packets'), inline => 1, options => \@onoff);
$form->radio("DROPSPOOFEDMARTIAN", _('Log Dropped Spoofed Packets and Martians'), inline => 1, options => \@onoff);
$form->radio("LOGDROPHOSTILEIN", _('Log Dropped Packets FROM Hostile Networks'), inline => 1, options => \@onoff);
$form->radio("LOGDROPHOSTILEOUT", _('Log Dropped Packets TO Hostile Networks'), inline => 1, options => \@onoff);

$form->section(_('Firewall Settings'));

$form->radio("SHOWCOLORS", _('Show Colors in Rule Table'), inline => 1, options => \@onoff);
$form->radio("SHOWREMARK", _('Show Remarks in Rule Table'), inline => 1, options => \@onoff);
$form->radio("SHOWTABLES", _('Show Empty Rule Tables'), inline => 1, options => \@onoff);
$form->radio("SHOWDROPDOWN", _('Show All Networks on Rule Creation Site'), inline => 1, options => \@onoff);

$form->section(_('Firewall Policy'));

$form->select("FWPOLICY", _('Default behaviour of (forward) firewall in mode "Blocked"'), options => [ "DROP", "REJECT" ]);
$form->select("FWPOLICY1", _('Default behaviour of (outgoing) firewall in mode "Blocked"'), options => [ "DROP", "REJECT" ]);
$form->select("FWPOLICY2", _('Default Behaviour of (input) Firewall'), options => [ "DROP", "REJECT" ]);

$form->submit(_('Save'));

print $form->render();

&Header::closebox();

&Header::openbox('100%', 'center', _('Default Firewall Behaviour'));

# The default policies
my @policies = (
	[ "POLICY", "FORWARD", _('Sets the default firewall behaviour for connections from local networks. You may either allow all new connections or block them by default. Connections between the local networks are also blocked in the latter mode.') ],
	[ "POLICY1", "OUTGOING", _('Sets the default firewall behaviour for connections initiated by the firewall itself. Attention! You may lock yourself out.') ],
);

foreach my $policy (@policies) {
	my ($name, $title, $description) = @$policy;

	my $form = UI::Form->new(values => \%fwdfwsettings, hidden => { "defpol" => 1 });

	$form->section($title, class => "has-text-danger");

	$form->html("<p>" . &Header::escape($description) . "</p>");

	$form->select($name, undef, options => [
		[ "MODE1", _('Blocked') ],
		[ "MODE2", _('Allowed') ],
	]);

	$form->submit(_('Save'));

	print $form->render();
}

&Header::closebox();

&Header::closepage();
