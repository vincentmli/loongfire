#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2007-2014  IPFire Team  <info@ipfire.org>                     #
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
use POSIX ();

# enable only the following on debugging purpose
#use warnings;
#use CGI::Carp 'fatalsToBrowser';

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";

use UI::Form;
use UI::Validate;

our %pppsettings=();
my %temppppsettings=();
our %modemsettings=();
our %netsettings=();
my @profilenames=();
my $errormessage = '';
my $maxprofiles = 5;

my $kernel=(POSIX::uname())[2];

my %mainsettings = ();
&General::readhash("${General::swroot}/main/settings", \%mainsettings);

&Header::showhttpheaders();

$pppsettings{'ACTION'} = '';
&initprofile();
&Header::getcgihash(\%pppsettings);

# The rules to check the profile when it is saved
my @rules = (
        "TYPE" => { type => "one_of", choices => [ "modem", "serial", "pppoe", "pptp", "vdsl", "qmi", "pppoeatm", "pptpatm" ],
                required => 1, message => _('Invalid Input') },
);

if (&General::is_one_of($pppsettings{'TYPE'}, "modem", "serial")) {
        push(@rules,
                "COMPORT" => { type => "pattern", pattern => 'ttyS0|ttyS1|ttyS2|ttyS3|ttyS4|ttyACM[0-9]|ttyUSB[0-9]|rfcomm0|rfcomm1',
                        required => 1, message => _('Invalid Input') },
                "MONPORT" => { type => "pattern", pattern => 'ttyACM[0-9]|ttyUSB[0-9]|rfcomm0|rfcomm1',
                        message => _('Invalid Input') },
                "DTERATE" => { type => "one_of", choices => [ "9600", "19200", "38400", "57600", "115200", "230400", "460800", "921600" ],
                        required => 1, message => _('Invalid Input') },
        );
}

if ($pppsettings{'TYPE'} eq 'modem') {
        push(@rules,
                "DIALMODE"  => { type => "one_of", choices => [ "T", "P" ], required => 1, message => _('Invalid Input') },
                "TELEPHONE" => { type => "pattern", pattern => '[\d\*\#\,]+', required => 1,
                        empty_message => _('Telephone not set.'), message => _('Bad characters in the telephone number field.') },
        );
}

if ($pppsettings{'TYPE'} eq 'qmi') {
        push(@rules, "APN" => { type => "domainname", required => 1,
                empty_message => _('Access Point Name is required'), message => _('Access Point Name is invalid') });
}

push(@rules,
        "AUTH" => { type => "one_of", choices => [ "pap-or-chap", "pap", "chap", "standard-login-script", "demon-login-script", "other-login-script" ],
                required => 1, message => _('Invalid Input') },

        # These are written into the quoted secrets file and passed to chat in single quotes
        "USERNAME" => { type => "pattern", pattern => q{[^'\\\\\r\n]*}, message => _('Invalid Username') },
        "PASSWORD" => { type => "pattern", pattern => q{[^'\\\\\r\n]*}, message => _('Password:') . ' ' . _('Invalid Input') },
        (map { $_ => { type => "pattern", pattern => q{[^'\r\n]*}, message => _('Invalid Input') } } ("ADD_AT1", "ADD_AT2", "ADD_AT3")),

        "BACKUPPROFILE" => { type => "one_of", choices => [ 1 .. $maxprofiles ], message => _('Invalid Input') },
        "PROFILENAME"   => { required => 1, message => _('Profile name not given.') },
        "LOGINSCRIPT"   => { type => "pattern", pattern => '[A-Za-z0-9_\-]*', message => _('Bad Characters in Script Field') },
        "HOLDOFF"       => { type => "number", required => 1, message => _('Only Digits Allowed in Holdoff Field') },
        "TIMEOUT"       => { type => "number", required => 1, empty_message => _('Idle timeout not set.'),
                message => _('Only digits allowed in the idle timeout.') },
        "MAXRETRIES"    => { type => "number", required => 1, empty_message => _('Max retries not set.'),
                message => _('Only digits allowed in max retries field.') },
        "INET_VLAN"     => { type => "number", min => 0, max => 4095, required => 1, message => 'INET_VLAN - ' . _('Invalid Input') },
        "IPTV_VLAN"     => { type => "number", min => 0, max => 4095, required => 1, message => 'IPTV_VLAN - ' . _('Invalid Input') },
);

if ($pppsettings{'ACTION'} ne '' &&
        ( -e "${General::swroot}/red/active")){
        $errormessage = _('Unable to alter profiles while RED is active.');
        # read in the current vars
        %pppsettings = ();
        $pppsettings{'VALID'} = '';
        &General::readhash("${General::swroot}/ppp/settings", \%pppsettings);}
elsif ($pppsettings{'ACTION'} ne '' &&
        !&General::is_number($pppsettings{'PROFILE'}, 1, $maxprofiles)) {
        $errormessage = _('Invalid Input');
        # read in the current vars
        %pppsettings = ();
        $pppsettings{'VALID'} = '';
        &General::readhash("${General::swroot}/ppp/settings", \%pppsettings);
        $pppsettings{'ACTION'} = '';
}
elsif ($pppsettings{'ACTION'} eq _('Refresh'))
{
        unless (&General::is_one_of($pppsettings{'TYPE'}, "modem", "serial", "pppoe", "pptp", "vdsl", "qmi", "pppoeatm", "pptpatm")) {
                $errormessage = _('Invalid Input');
                &UI::Validate::mark("TYPE");
                goto ERROR; }
        my $type = $pppsettings{'TYPE'};
        &General::readhash("${General::swroot}/ppp/settings", \%pppsettings);
        $pppsettings{'TYPE'} = $type;
}
elsif ($pppsettings{'ACTION'} eq _('Save'))
{
        if (my ($error) = &UI::Validate::check(\%pppsettings, \@rules)) {
                $errormessage = $error;
                goto ERROR; }

        unless (($pppsettings{'PROTOCOL'} eq 'RFC1483' && &General::is_one_of($pppsettings{'METHOD'}, "STATIC", "DHCP"))) {
                if ($pppsettings{'USERNAME'} eq '') {
                        $errormessage = _('Username not set.');
                        &UI::Validate::mark("USERNAME");
                        goto ERROR; }
		}

        if (&General::is_one_of($pppsettings{'TYPE'}, "pppoeatm", "pptpatm")) {
                if ( ($pppsettings{'VPI'} eq '') || ($pppsettings{'VCI'} eq '') ) {
                        $errormessage = _('Invalid VPI/VPCI Settings');
                        &UI::Validate::mark("VPI", "VCI");
                        goto ERROR; }
                if (!&General::is_number($pppsettings{'VPI'}) || !&General::is_number($pppsettings{'VCI'})) {
                        $errormessage = _('Invalid VPI/VPCI Settings');
                        &UI::Validate::mark("VPI", "VCI");
                        goto ERROR; }
                if (($pppsettings{'VPI'} eq '0') && ($pppsettings{'VCI'} eq '0')) {
                        $errormessage = _('Invalid VPI/VPCI Settings');
                        &UI::Validate::mark("VPI", "VCI");
                        goto ERROR; }
                if ($pppsettings{'ATM_DEV'} eq '') {
                        $errormessage = _('Invalid Input');
                        &UI::Validate::mark("ATM_DEV");
                        goto ERROR; }
                if ( $pppsettings{'PROTOCOL'} eq '' ) {
                        $errormessage = _('Invalid Input');
                        goto ERROR; }
        }

        if ( ($pppsettings{'PROTOCOL'} eq 'RFC1483') && ($pppsettings{'METHOD'} eq '') && \
                (!&General::is_one_of($pppsettings{'TYPE'}, "alcatelusb", "fritzdsl"))) {
                        $errormessage = _('Invalid Input');
                        goto ERROR; }

        if (($pppsettings{'PROTOCOL'} eq 'RFC1483' && $pppsettings{'METHOD'} eq 'DHCP')) {
                if ($pppsettings{'DHCP_HOSTNAME'} ne '') {
                        if (! &Network::check_fqdn($pppsettings{'DHCP_HOSTNAME'})) {
                                $errormessage = $errormessage.' '._('Hostname:').' '._('Invalid hostname.'); }
                }
        }

        if (($pppsettings{'PROTOCOL'} eq 'RFC1483' && $pppsettings{'METHOD'} eq 'STATIC')) {
                $errormessage = '';
                if (! &Network::check_ip_address($pppsettings{'IP'})) {
                        $errormessage = _('Static IP').' '._('Invalid IP Address'); }
                if (! &Network::check_ip_address($pppsettings{'GATEWAY'})) {
                        $errormessage = $errormessage.' '._('Gateway IP').' '._('Invalid IP Address'); }
                if (! (&Network::check_netmask($pppsettings{'NETMASK'}) || &Network::check_prefix($pppsettings{'NETMASK'}))) {
                        $errormessage = $errormessage.' '._('Netmask').' '._('Invalid Netmask'); }
                if ($pppsettings{'BROADCAST'} ne '') {
                        if (! &Network::check_ip_address($pppsettings{'BROADCAST'})) {
                                 $errormessage = $errormessage.' '._('Broadcast').' '._('Invalid Broadcast IP'); }
                }
                if ($errormessage ne '') {goto ERROR; }
        }

        if( $pppsettings{'PROTOCOL'} eq 'RFC1483' && $pppsettings{'METHOD'} ne 'PPPOE'  && \
                $pppsettings{'RECONNECTION'} eq 'dialondemand' ) {
                $errormessage = _('Invalid Input');
                &UI::Validate::mark("RECONNECTION");
                goto ERROR; }

	# Read-in ddns config file, to check if at least one provider is enabled.
	my @ddns_config = &General::read_file("${General::swroot}/ddns/config");

        if( $pppsettings{'RECONNECTION'} eq 'dialondemand' && grep(/on/, @ddns_config) ) {
                $errormessage = _('Dial on demand is not compatible with dynamic dns services');
                &UI::Validate::mark("RECONNECTION");
                goto ERROR; }

#       if( $pppsettings{'PROTOCOL'} eq 'RFC1483') {
#               $pppsettings{'ENCAP'} = $pppsettings{'ENCAP_RFC1483'}; }
#       if( $pppsettings{'PROTOCOL'} eq 'RFC2364') {
#               $pppsettings{'ENCAP'} = $pppsettings{'ENCAP_RFC2364'}; }
        delete $pppsettings{'ENCAP_RFC1483'};
        delete $pppsettings{'ENCAP_RFC2364'};

ERROR:
        # Don't save anything if the settings are invalid
        unless ($errormessage) {
                $pppsettings{'VALID'} = 'yes';

                # write cgi vars to the file.
                &General::writehash("${General::swroot}/ppp/settings-$pppsettings{'PROFILE'}",
                        \%pppsettings);

                # make link.
                &updatesettings();

                &General::log("@{[ _('Profile Saved:') ]} $pppsettings{'PROFILENAME'}");
        }
}
if ($pppsettings{'ACTION'} eq _('Select'))
{
        my $profile = $pppsettings{'PROFILE'};
        %temppppsettings = ();
        $temppppsettings{'PROFILE'} = '';
        &General::readhash("${General::swroot}/ppp/settings-$pppsettings{'PROFILE'}",
                \%temppppsettings);

        # make link.
        &updatesettings();

        # read in the new params "early".
        %pppsettings = ();
        &General::readhash("${General::swroot}/ppp/settings", \%pppsettings);
        $pppsettings{'PROFILE'} = $profile;
        &General::writehash("${General::swroot}/ppp/settings-$pppsettings{'PROFILE'}",
                \%pppsettings);

        &General::log("@{[ _('Profile Made Current:') ]} $pppsettings{'PROFILENAME'}");
}
elsif ($pppsettings{'ACTION'} eq _('Delete'))
{
        &General::log("@{[ _('Profile Deleted:') ]} $pppsettings{'PROFILENAME'}");

        my $profile = $pppsettings{'PROFILE'};
        truncate ("${General::swroot}/ppp/settings-$pppsettings{'PROFILE'}", 0);

        %temppppsettings = ();
        $temppppsettings{'PROFILE'} = '';
        &General::readhash("${General::swroot}/ppp/settings-$pppsettings{'PROFILE'}",
                \%temppppsettings);

        # make link.
        &updatesettings();

        # read in the new params "early".
        %pppsettings = ();
        &General::readhash("${General::swroot}/ppp/settings", \%pppsettings);
        $pppsettings{'PROFILE'} = $profile;
        &initprofile;
        &General::writehash("${General::swroot}/ppp/settings-$pppsettings{'PROFILE'}",
                \%pppsettings);
}
elsif ($pppsettings{'ACTION'} eq _('Refresh'))
{
}
elsif (($pppsettings{'ACTION'} eq _('Save')) && $errormessage)
{
        # Show what has been entered, not what is stored
}
else
{
        # read in the current vars
        %pppsettings = ();
        $pppsettings{'VALID'} = '';
        &General::readhash("${General::swroot}/ppp/settings", \%pppsettings);
}

# read in the profile names into @profilenames.
my $c=0;
for ($c = 1; $c <= $maxprofiles; $c++)
{
        %temppppsettings = ();
        $temppppsettings{'PROFILENAME'} = _('Empty');
        &General::readhash("${General::swroot}/ppp/settings-$c", \%temppppsettings);
        $profilenames[$c] = $temppppsettings{'PROFILENAME'};
}

if ($pppsettings{'VALID'} eq '')
{
        if ($pppsettings{'PROFILE'} eq '') {
                $pppsettings{'PROFILE'} = '1';
                &initprofile();
        }
}
# (but not after an error, then show what has been entered)
unless (($pppsettings{'ACTION'} eq _('Save')) && $errormessage) {
        if ($pppsettings{'INET_VLAN'} eq '') { $pppsettings{'INET_VLAN'}='7'; }
        if ($pppsettings{'IPTV_VLAN'} eq '') { $pppsettings{'IPTV_VLAN'}='8'; }
}

&Header::openpage(_('PPP Setup'), 1, '');

if ($netsettings{'RED_TYPE'} ne 'PPPOE') {
	$errormessage = _('Dialup profiles can only used if <strong>RED</strong> is set to <strong>PPP Dialup</strong><br>Check the networking setup.');
	&Header::errorbox($errormessage);

	&Header::closepage();
	exit(1);
}

&Header::errorbox($errormessage);


###
### Box for selecting profile
###

my @profiles = map { [ $_, "$_. $profilenames[$_]" ] } (1 .. $maxprofiles);

my $form = UI::Form->new(values => \%pppsettings, rules => \@rules);

print $form->start();

&Header::openbox('100%', 'center', _('Profile'));

$form->group(_('Profile'), [
	{ type => "select", name => "PROFILE", options => \@profiles },
], help_html => join("\n", map { $form->button($_, formnovalidate => 1) } (_('Select'), _('Delete'), _('Restore'))));

print $form->fields();

&Header::closebox();
&Header::openbox('100%', 'center', _('Connection'));

my @types = (
	[ "modem",  _('Modem') ],
	[ "serial", _('Serial') ],
	[ "pppoe",  "PPPoE" ],
	[ "pptp",   "PPTP" ],
	[ "vdsl",   "VDSL" ],
	[ "qmi",    "QMI" ],
);

# Read-in atm devices from proc.
my @atm_devices = &General::read_file("/proc/net/atm/devices");

my $atmdev = grep(/0/, @atm_devices);
chomp ($atmdev);
if ($atmdev ne '') {
	push(@types,
		[ "pppoeatm", "PPPoE over ATM-BRIDGE" ],
		[ "pptpatm",  "PPTP over ATM-BRIDGE" ],
	);
}

my $type_buttons = $form->button(_('Refresh'), formnovalidate => 1);

if ($pppsettings{'TYPE'} =~ /^(modem)$/) {
	$type_buttons .= "\n<a href='modem.cgi'>@{[ &Header::escape(_('Modem Configuration')) ]}</a>";
}

$form->group(_('Interface:'), [
	{ type => "select", name => "TYPE", options => \@types },
], help_html => $type_buttons);

if ($pppsettings{'TYPE'}) {
	if (&General::is_one_of($pppsettings{'TYPE'}, "modem", "serial")) {
		my @comports = (
			[ "ttyS0", "COM1" ],
			[ "ttyS1", "COM2" ],
			[ "ttyS2", "COM3" ],
			[ "ttyS3", "COM4" ],
			[ "ttyS4", "COM5" ],
			(map { "ttyUSB$_" } (0 .. 9)),
			[ "rfcomm0", "rfcomm0 (bluetooth)" ],
			[ "rfcomm1", "rfcomm1 (bluetooth)" ],
		);

		if ($pppsettings{'TYPE'} ne 'serial' ) {
			push(@comports, map { "ttyACM$_" } (0 .. 9));
		}

		$form->select("COMPORT", _('Interface:'), options => \@comports);

		$form->select("MONPORT", _('Monitor Interface:'), options => [
			[ "", "---" ],
			(map { "ttyUSB$_" } (0 .. 9)),
			[ "rfcomm0", "rfcomm0 (bluetooth)" ],
			[ "rfcomm1", "rfcomm1 (bluetooth)" ],
			(map { "ttyACM$_" } (0 .. 9)),
		]);

		$form->select("DTERATE", _('Computer to Modem Rate:'), options => [
			9600, 19200, 38400, 57600, 115200, 230400, 460800, 921600,
		]);

		if ($pppsettings{'TYPE'} =~ /^(modem)$/ ) {
			$form->text("TELEPHONE", _('Number:'), mark_required => 1);

			if ($pppsettings{'TYPE'} eq 'modem' ) {
				$form->checkbox("SPEAKER", _('Modem Speaker On:'));
			}
		}
	}

	if ($pppsettings{'TYPE'} eq 'modem') {
		$form->select("DIALMODE", _('Dialing Mode:'), options => [
			[ "T", _('Tone') ],
			[ "P", _('Pulse') ],
		]);

		foreach my $i (1 .. 3) {
			$form->text("ADD_AT$i", _('optional AT command') . " $i");
		}

		$form->checkbox("SENDCR", _('ISP Requires Carriage Return:'));
	}

	if ($pppsettings{'TYPE'} ne "qmi") {
		$form->text("TIMEOUT", _('Idle Timeout (mins; 0 to disable):'), mark_required => 1);
		$form->checkbox("DEBUG", _('Connection Debugging:'));

		$form->heading(_('Reconnection'));

		$form->radio("RECONNECTION", undef, options => [
			[ "dialondemand", _('Dial on Demand') ],
			[ "persistent",   _('Persistent') ],
		]);
		$form->select("BACKUPPROFILE", _('In case reconnection fails, switch to profile:'), options => \@profiles);
		$form->checkbox("DIALONDEMANDDNS", _('Dial on Demand for DNS:'));
		$form->text("HOLDOFF", _('Holdoff Time (in seconds):'), mark_required => 1);
		$form->text("MAXRETRIES", _('Maximum Retries:'), mark_required => 1);
	}

	if ($pppsettings{'TYPE'} eq 'pptp') {
		$form->heading(_('Additional PPTP Settings'));

		$form->text("PPTP_PEER", _('Peer:'), mark_required => 1);
		$form->text("PPTP_NICCFG", _('My Net Config:'), mark_required => 1);
		$form->text("PPTP_ROUTE", _('PPTP Route:'));
	}

	if (&General::is_one_of($pppsettings{'TYPE'}, "pppoeatm", "pptpatm")) {
		$form->heading(_('ATM Settings'));

		$form->text("ATM_DEV", _('Device:'));
		$form->select("ENCAP", _('Encapsulation:'), options => [
			[ "0", "LLC" ],
			[ "1", "VCmux" ],
		]);
		$form->text("VPI", _('VPI Number:'));
		$form->text("VCI", _('VCI Number:'));
	}

	if (&General::is_one_of($pppsettings{'TYPE'}, "pppoe", "vdsl", "pppoeatm")) {
		$form->heading("IPTV/VLAN:");

		if ( -e '/opt/pakfire/db/installed/meta-igmpproxy') {
			$form->radio("IPTV", undef, options => [
				[ "enable",  _('on') ],
				[ "disable", _('Off') ],
			]);
			$form->textarea("IPTVSERVERS", undef, cols => 16);
			$form->number("INET_VLAN", "INET_VLAN");
			$form->number("IPTV_VLAN", "IPTV_VLAN");
		} else {
			$form->row(undef, "No IPTV possible install addon igmpproxy");

			if ($pppsettings{'TYPE'} eq 'vdsl') {
				$form->number("INET_VLAN", "INET_VLAN");
			}
		}
	}

	if (&General::is_one_of($pppsettings{'TYPE'}, "pppoe", "pppoeatm", "vdsl")) {
		$form->heading(_('Additional PPPoE Settings'));

		$form->text("SERVICENAME", _('Service Name:'));
		$form->text("CONCENTRATORNAME", _('Concentrator Name:'));
	}

	$form->heading(_('Authentication'));

	# Ask for the APN for QMI
	if ($pppsettings{'TYPE'} eq 'qmi') {
		$form->text("APN", _('Access Point Name'), mark_required => 1);
	}

	$form->text("USERNAME", _('Username:'), mark_required => 1);
	$form->password("PASSWORD", _('Password:'), value => $pppsettings{'PASSWORD'});

	my @auth = (
		[ "pap-or-chap", _('PAP or CHAP') ],
		[ "pap",         "PAP" ],
		[ "chap",        "CHAP" ],
	);

	if ($pppsettings{'TYPE'} eq 'modem') {
		push(@auth,
			[ "standard-login-script", _('Standard Login Script') ],
			[ "demon-login-script",    _('Daemon Login Script') ],
			[ "other-login-script",    _('Other Login Script') ],
		);
	}

	$form->select("AUTH", _('Method:'), options => \@auth);
	$form->text("LOGINSCRIPT", _('Script Name:'));

	$form->heading("MTU/MRU");

	$form->text("MTU", "MTU:");
	$form->text("MRU", "MRU:");

	$form->section(undef);

	$form->text("PROFILENAME", _('Profile Name:'), mark_required => 1);
	$form->row(_('Legend:'), &Header::required() . " " . &Header::escape(_('Required Field')));

	$form->submit(_('Save'));
}

print $form->fields();

&Header::closebox();

print $form->end();


&Header::closepage();

sub updatesettings
{
        # make a link from the selected profile to the "default" one.
        unlink("${General::swroot}/ppp/settings");
        link("${General::swroot}/ppp/settings-$pppsettings{'PROFILE'}",
                "${General::swroot}/ppp/settings");

	# Write updatesettings file.
	&General::touch("${General::swroot}/ppp/updatesettings");
}

sub initprofile
{
        $pppsettings{'PROFILENAME'} = _('Unnamed');
        $pppsettings{'COMPORT'} = 'ttyS0';
        $pppsettings{'MONPORT'} = '';
        $pppsettings{'DTERATE'} = 115200;
        $pppsettings{'SPEAKER'} = 'off';
        $pppsettings{'RECONNECTION'} = 'persistent';
        $pppsettings{'DIALONDEMANDDNS'} = 'off';
        $pppsettings{'AUTOCONNECT'} = 'on';
        $pppsettings{'SENDCR'} = 'off';
        $pppsettings{'USEIBOD'} = 'off';
        $pppsettings{'USEDOV'} = 'off';
        $pppsettings{'MODEM'} = 'PCIST';
        $pppsettings{'LINE'} = 'WO';
        $pppsettings{'ENCAP'} = '0';
        $pppsettings{'VPI'} = '1';
        $pppsettings{'VCI'} = '32';
        $pppsettings{'ATM_DEV'} = '0';
        $pppsettings{'PPTP_PEER'} = '10.0.0.138';
	$pppsettings{'PPTP_NICCFG'} = '10.0.0.140/24 broadcast 10.0.0.255';
	$pppsettings{'PPTP_ROUTE'} = '';
        $pppsettings{'PROTOCOL'} = 'RFC2364';
        $pppsettings{'MTU'} = '';
        $pppsettings{'MRU'} = '';
        $pppsettings{'DIALMODE'} = 'T';
        $pppsettings{'MAXRETRIES'} = 5;
        $pppsettings{'HOLDOFF'} = 30;
        $pppsettings{'TIMEOUT'} = 15;
        $pppsettings{'MODULATION'} = 'AUTO';
        $pppsettings{'AUTH'} = 'pap-or-chap';
        $pppsettings{'DEBUG'} = 'off';
        $pppsettings{'BACKUPPROFILE'} = $pppsettings{'PROFILE'};
        $pppsettings{'IPTVSERVERS'} = '192.168.2.51/32';
        $pppsettings{'IPTV'} = 'disable';
        $pppsettings{'INET_VLAN'} = '7';
        $pppsettings{'IPTV_VLAN'} = '8';

	if ( -e '/usr/local/bin/igmpproxy'){
	        $pppsettings{'IPTV'} = 'enable';
	}

        # Get PPPoE settings so we can see if PPPoE is enabled or not.
        &General::readhash("${General::swroot}/ethernet/settings", \%netsettings);

        # empty profile partial pre-initialization
        if (&General::is_one_of($netsettings{'CONFIG_TYPE'}, "1", "2", "3", "4")) {
                $pppsettings{'TYPE'}=lc($netsettings{'RED_TYPE'});
        } else {
                $pppsettings{'TYPE'}='modem';
        }
}

