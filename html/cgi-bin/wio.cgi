#!/usr/bin/perl
#
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2017-2025 IPFire Team  <info@ipfire.org>                      #
# All Rights Reserved.                                                        #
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
#
# Version: 2021/02/16 21:32:23
#
# This wio.cgi is based on the code from the IPCop WIO Addon
# and is extremly adapted to work with IPFire.
#
# Autor: Stephan Feddersen
# Co-Autor: Alexander Marx
# Co-Autor: Frank Mainz (for some code for the IPCop WIO Addon)
#

use strict;

# enable only the following on debugging purpose
#use warnings;
#no warnings 'once';
#use CGI::Carp 'fatalsToBrowser';

my $debug = 0;

use Socket;
use POSIX qw(strftime);
use File::Copy;

require '/var/ipfire/general-functions.pl';
require '/var/ipfire/network-functions.pl';
require '/var/ipfire/lang.pl';
require '/var/ipfire/header.pl';
require '/var/ipfire/http-client-functions.pl';
require '/usr/lib/wio/wio-lib.pl';
require '/usr/lib/wio/wio-graphs.pl';

use UI::Form;
use UI::Table;
use UI::Validate;

my $logdir = "/var/log/wio";

my ( %mainsettings, %mailsettings, %wiosettings, %cgiparams, %netsettings, %ipshash, %vpnsettings,
	 %vpnconfighash, %ovpnconfighash, %ovpnccdconfhash, %ovpnsettings ) = ();

&General::readhash('/var/ipfire/main/settings', \%mainsettings);
&General::readhash('/var/ipfire/ethernet/settings', \%netsettings);
&General::readhash('/var/ipfire/dma/mail.conf', \%mailsettings);
&General::readhash('/var/ipfire/wio/wio.conf', \%wiosettings);
&General::readhasharray('/var/ipfire/ovpn/ovpnconfig', \%ovpnconfighash);
&General::readhash('/var/ipfire/ovpn/settings', \%ovpnsettings);
&General::readhasharray('/var/ipfire/ovpn/ccd.conf', \%ovpnccdconfhash);
&General::readhasharray('/var/ipfire/vpn/config', \%vpnconfighash);
&General::readhash('/var/ipfire/vpn/settings', \%vpnsettings);

my $ipadrfile    = "$logdir/wioips";
my $onoffip      = "$logdir/wioscip";
my $wiosettings  = "/var/ipfire/wio/wio.conf";
my $dyndnsconfig = "/var/ipfire/ddns/config";
my $importfile   = "$logdir/importfile";
my $wiofile      = "$logdir/wiofile";
my $editfile     = "$logdir/editfile";
my $hostfile     = "/var/ipfire/main/hosts";
my $dhcpfile     = "/var/ipfire/dhcp/fixleases";
my $imgstatic    = "/images/wio";
my $rrddir       = "/var/log/rrd/wio";
my $refreshbox   = '<meta http-equiv="refresh" content="0;url=/cgi-bin/wio.cgi">';
my $sortstring   = '^(IPADR|HOST)\z';
my $ovpnaddon    = "/var/ipfire/ovpn";
my $ovpnpid      = "/var/run/openvpn-rw.pid";
my $vpnpid       = "/var/run/charon.pid";
my $redactive    = "/var/ipfire/red/active";
my $redip        = '-';

if ( -e $redactive ) {
	($redip) = &General::read_file("/var/ipfire/red/local-ipaddress");
}

my $i = 0;
my $idarp = 0;
my $iddyndns = 0;
my $idvpn = 0;
my $idovpn = 0;
my $idsort = 0;
my $nr = 0;
my $count = 0;
my $showcount = 0;

my $arpbuttontext = _('Show Table');
my $clientimportbuttontext = _('Show Table');
my $networksearchbuttontext = _('Show Table');

my ( $message, $infomessage, $errormessage, $importmessage );

# Set if the settings have been rejected (their form is shown again with the input)
my $settings_rejected = 0;

my ( $buttontext, $host, $timestamp, $ipadr, $on, $remark, $dyndns, $dyndnsip, $sendemailon, $net, $dev, $iprange, $output, $write, $webinterface,
	 $sendemailoff, $pingmethode, $online, $color, $exitcode, $id, $line, $interface, $counter, $edc,
	 $edd, $wmon, $wmoff, $ipfqdn, $http, $wioscan, $statustxt, $status, $key, $ic, $text, $image ) = (); 

my ( @temp, @dates, @ipaddresses, @names, @remark, @sendemailon, @sendemailoff, @current, @ddns, @match, @webinterface, @arpcache, @arpadd, @line,
	 @hosts, @vpnstatus, @activ, @dyndns, @pingmethode, @status, @id, @write, @log );

my @nosaved = ('ACTION','ID','CLIENTID','TIMESTAMP','IPADR','HOST','REMARK','DYNDNS','SENDEMAILON','SENDEMAILOFF','PINGMETHODE','ONLINE','WEBINTERFACE');

my @devs_color = ('GREEN','BLUE','ORANGE','RED');
my @devs_net   = ('green0','blue0','orange0','red0');
my @devs_img   = ('green.png','blue.png','orange.png','red.png');
my @devs_alt   = (_('GREEN'),_('BLUE'),_('ORANGE'),_('Internet'));

my %ifacecolor = ( GREEN => 'wio_run_green', BLUE => 'wio_run_blue', ORANGE => 'wio_run_orange');

# The rules for clients, which are stored in a comma-separated file
my @client_rules = (
	"IPADR"        => { type => "ip_address", message => _('Invalid IP address.') },
	"HOST"         => { type => "domainname", message => _('Invalid hostname.') },
	(map { $_ => { type => "one_of", choices => [ "on" ], message => _('Invalid Input') } }
		('EN', 'DYNDNS', 'SENDEMAILON', 'SENDEMAILOFF')),
	"PINGMETHODE"  => { type => "one_of", choices => [ "ip", "fqdn" ], required => 1, message => _('Invalid Input') },
	"ONLINE"       => { type => "one_of", choices => [ "on", "off" ], message => _('Invalid Input') },
	"WEBINTERFACE" => { type => "one_of", choices => [ "----", "HTTP", "HTTPS" ], message => _('Invalid Input') },
	"CLIENTID"     => { type => "number", message => _('Invalid Input') },
	"TIMESTAMP"    => { type => "pattern", pattern => '[^,\r\n]*', message => _('Invalid Input') },
	"REMARK"       => { type => "pattern", pattern => '[^\r\n]*', message => _('Invalid characters in remark.') },
);

# The rules for the settings - the settings file is sourced by a shell script,
# so only allow the values that can be selected
my @settings_rules = (
	(map { $_ => { type => "one_of", choices => [ "on", "off" ], required => 1, message => _('Invalid Input') } }
		('ENABLE', 'LOGGING', 'CLIENTREMARK', 'MAILREMARK', 'OVPNRWMAIL')),
	"MAILSTYLE" => { type => "one_of", choices => [ "smail", "email" ], required => 1, message => _('Invalid Input') },
	"SORT"      => { type => "one_of", choices => [ "IPADR", "IPADRRev", "HOST", "HOSTRev" ], required => 1,
		message => _('Invalid Input') },
	"CRON"      => { type => "number", min => 5, max => 60, required => 1, message => _('Invalid Input') },
	(map { $_ => { type => "number", min => 1, max => 15, required => 1, message => _('Invalid Input') } }
		('TIMEOUT', 'OVPNCRON')),
);


&loadips();

## some wio settings

$wiosettings{'ACTION'} = '';
$wiosettings{'COUNT'} = '';
$wiosettings{'ID'} = '';
$wiosettings{'CLIENTID'} = '';
$wiosettings{'SORT'} = 'IPADR';
$wiosettings{'HOST'} = '';
$wiosettings{'IPADR'} = '';
$wiosettings{'EN'} = '';
$wiosettings{'REMARK'} = '';
$wiosettings{'DYNDNS'} = '';
$wiosettings{'CLIENTREMARK'} = 'off';
$wiosettings{'SENDEMAILON'} = '';
$wiosettings{'SENDEMAILOFF'} = '';
$wiosettings{'PINGMETHODE'} = 'ip';
$wiosettings{'WEBINTERFACE'} = '----';
$wiosettings{'TIMEOUT'} = '1';
$wiosettings{'TIMESTAMP'} = '';
$wiosettings{'ONLINE'} = 'off';
$wiosettings{'CRON'} = '15';
$wiosettings{'OVPNCRON'} = '5';
$wiosettings{'ENABLE'} = 'off';
$wiosettings{'LOGGING'} = 'off';
$wiosettings{'MAILREMARK'} = 'off';
$wiosettings{'MAILSTYLE'} = 'email';
$wiosettings{'OVPNRWMAIL'} = 'off';
$wiosettings{'WIOGUISHOWARPTABLE'} = '';
$wiosettings{'WIOGUISHOWCLIENTIMPORTTABLE'} = '';
$wiosettings{'WIOGUISHOWNETWORKSEARCHTABLE'} = '';

&Header::getcgihash(\%wiosettings);

# The column to sort by (never stored with the settings)
my $sort_column = delete $wiosettings{'SORT_COLUMN'} // "";

if ( $mailsettings{'USEMAIL'} eq 'on' ) { $wiosettings{'SENDEMAIL'} = 'on'; }
else { $wiosettings{'SENDEMAIL'} = 'off'; }

if ( -e $wiofile ) { goto WIOSCAN; }

## get network ips
foreach (@devs_color) {
	if ( $netsettings{"${_}_DEV"} ne '' ) {
		$wiosettings{"${_}_IPLOW"} = &Network::find_next_ip_address($netsettings{"${_}_NETADDRESS"}, 1);

		my $broadcast = &Network::get_broadcast($netsettings{"${_}_NETADDRESS"} . "/" . $netsettings{"${_}_NETMASK"});
		$wiosettings{"${_}_IPHIGH"} = &Network::find_next_ip_address($broadcast, -1);
	}
}

## validate the client index (for the network scan, the ID is the device)

if ( $wiosettings{'ACTION'} !~ /^wio_run_/ ) {
	my @idactions = (_('Enable or Disable Client'), _('Enable or Disable DynDNS Host'), _('Enable or Disable Online Email'),
		_('Enable or Disable Offline Email'), _('Send Ping to IP Enabled (click to enable FQDN)'), _('Send Ping to FQDN Enabled (click to enable IP)'),
		_('Update Client Now'), _('DynDNS Host IP Update'), _('Edit'), _('Remove Client'), _('Add Client'));

	if ( $wiosettings{'ID'} ne '' || grep { $_ eq $wiosettings{'ACTION'} } @idactions ) {
		# Entries from the ARP table are not in the client list
		if ( !&General::is_number($wiosettings{'ID'}) || ( $wiosettings{'ACTION'} ne _('Add Client') && $wiosettings{'ID'} >= @current ) ) {
			$errormessage = _('Invalid Input');
			map ($wiosettings{$_} = '' ,@nosaved);
		}
	}
}

if ( $wiosettings{'COUNT'} ne '' && !&General::is_number($wiosettings{'COUNT'}) ) {
	$errormessage = _('Invalid Input');
	map ($wiosettings{$_} = '' ,@nosaved);
}

## save wio settings

if ( $wiosettings{'ACTION'} eq _('Save').'1' ) {
	if (my ($error) = &UI::Validate::check(\%wiosettings, \@settings_rules)) {
		$errormessage = $error;
	}

	# The interval must be a multiple of five minutes
	if ( $wiosettings{'CRON'} % 5 != 0 ) {
		$errormessage = _('Invalid Input');
		&UI::Validate::mark("CRON");
	}

	$settings_rejected = 1 if ($errormessage);
}

if ( $wiosettings{'ACTION'} eq _('Save').'1' && !$errormessage ) {
	unless ( &General::find_pids("wio.pl") ) {
		$cgiparams{'SORT'} = $wiosettings{'SORT'};
		$cgiparams{'CRON'} = $wiosettings{'CRON'};
		$cgiparams{'OVPNCRON'} = $wiosettings{'OVPNCRON'};
		$cgiparams{'ENABLE'} = $wiosettings{'ENABLE'};
		$cgiparams{'LOGGING'} = $wiosettings{'LOGGING'};
		$cgiparams{'TIMEOUT'} = $wiosettings{'TIMEOUT'};
		$cgiparams{'ACTION'} = $wiosettings{'ACTION'};
		$cgiparams{'CLIENTREMARK'} = $wiosettings{'CLIENTREMARK'};
		$cgiparams{'MAILREMARK'} = $wiosettings{'MAILREMARK'};
		$cgiparams{'MAILSTYLE'} = $wiosettings{'MAILSTYLE'};
		$cgiparams{'OVPNRWMAIL'} = $wiosettings{'OVPNRWMAIL'};

		&General::writehash($wiosettings, \%cgiparams);
		&General::readhash($wiosettings, \%wiosettings);

		if ( $wiosettings{'ENABLE'} eq 'off' ) {
			&WIO::clearfile($ipadrfile);
			unlink glob "$rrddir/*";
		}
	}
	else {
		$infomessage = _('This function is temporarily unavailable, because in the background client states are being updated (active/inactive).');
	}
}

## save imported clients

if ( $wiosettings{'ACTION'} eq _('Save').'2' ) {
	unless ( &General::find_pids("wio.pl") ) {
		while ( $count < $wiosettings{'COUNT'} ) {
			if ( defined($wiosettings{"USE$count"}) && $wiosettings{"USE$count"} eq 'on' ) {
				$wiosettings{'CLIENTID'} = $wiosettings{"CLIENTID$count"};
				$wiosettings{'TIMESTAMP'} = $wiosettings{"TIMESTAMP$count"};
				$wiosettings{'IPADR'} = $wiosettings{"IPADR$count"};
				$wiosettings{'HOST'} = $wiosettings{"HOST$count"};
				$wiosettings{'EN'} = $wiosettings{"EN$count"};
				$wiosettings{'REMARK'} = $wiosettings{"REMARK$count"};
				$wiosettings{'DYNDNS'} = $wiosettings{"DYNDNS$count"};
				$wiosettings{'SENDEMAILON'} = $wiosettings{"SENDEMAILON$count"};
				$wiosettings{'SENDEMAILOFF'} = $wiosettings{"SENDEMAILOFF$count"};
				$wiosettings{'PINGMETHODE'} = $wiosettings{"PINGMETHODE$count"};
				$wiosettings{'ONLINE'} = $wiosettings{"ONLINE$count"};
				$wiosettings{'WEBINTERFACE'} = $wiosettings{"WEBINTERFACE$count"};

				&validSave();

				if ($errormessage) {
					&General::append_file($editfile, "$wiosettings{'CLIENTID'},$wiosettings{'TIMESTAMP'},$wiosettings{'IPADR'},$wiosettings{'HOST'},$wiosettings{'EN'},$wiosettings{'REMARK'},$wiosettings{'DYNDNS'},$wiosettings{'SENDEMAILON'},$wiosettings{'SENDEMAILOFF'},$wiosettings{'PINGMETHODE'},$wiosettings{'ONLINE'},$wiosettings{'WEBINTERFACE'}\n")
						or die "Unable to open $editfile: $!";
					$importmessage = $errormessage;
				}
				else {
					$wiosettings{'CLIENTID'} = &General::findhasharraykey (\%ipshash);
					unshift (@current, "$wiosettings{'CLIENTID'},$wiosettings{'TIMESTAMP'},$wiosettings{'IPADR'},$wiosettings{'HOST'},$wiosettings{'EN'},$wiosettings{'REMARK'},$wiosettings{'DYNDNS'},$wiosettings{'SENDEMAILON'},$wiosettings{'SENDEMAILOFF'},$wiosettings{'PINGMETHODE'},$wiosettings{'ONLINE'},$wiosettings{'WEBINTERFACE'}\n");
					&General::sort_csv_file($ipadrfile, \@current, [ "CLIENTID", "TIMESTAMP", "IPADR", "HOST", "EN", "REMARK", "DYNDNS", "SENDEMAILON", "SENDEMAILOFF", "PINGMETHODE", "ONLINE", "WEBINTERFACE" ], $wiosettings{'SORT'}, { "ip_column" => "IPADR" });
					&loadips();
				}
			}
			$count++;
		}

		map ($wiosettings{$_} = '' ,@nosaved);
		unlink ($importfile);
		if ( -e "$editfile" ) { goto EDIT; }
	}
	else {
		$infomessage = _('This function is temporarily unavailable, because in the background client states are being updated (active/inactive).');
	}
}

## add or update client

if ( $wiosettings{'ACTION'} eq _('Use Settings') ) {
	unless ( &General::find_pids("wio.pl") ) {
		&validSave();

		unless ($errormessage) {
			if ( $wiosettings{'ID'} eq '' && $wiosettings{'ACTION'} ne _('Edit') ) {
				$wiosettings{'CLIENTID'} = &General::findhasharraykey (\%ipshash);
				unshift (@current, "$wiosettings{'CLIENTID'},$wiosettings{'TIMESTAMP'},$wiosettings{'IPADR'},$wiosettings{'HOST'},$wiosettings{'EN'},$wiosettings{'REMARK'},$wiosettings{'DYNDNS'},$wiosettings{'SENDEMAILON'},$wiosettings{'SENDEMAILOFF'},$wiosettings{'PINGMETHODE'},$wiosettings{'ONLINE'},$wiosettings{'WEBINTERFACE'}\n");
			}
			else {
				@current[$wiosettings{'ID'}] = "$wiosettings{'CLIENTID'},$wiosettings{'TIMESTAMP'},$wiosettings{'IPADR'},$wiosettings{'HOST'},$wiosettings{'EN'},$wiosettings{'REMARK'},$wiosettings{'DYNDNS'},$wiosettings{'SENDEMAILON'},$wiosettings{'SENDEMAILOFF'},$wiosettings{'PINGMETHODE'},$wiosettings{'ONLINE'},$wiosettings{'WEBINTERFACE'}\n";
			}
		}
		else { goto ERROR; }

		map ($wiosettings{$_} = '' ,@nosaved);
		&General::sort_csv_file($ipadrfile, \@current, [ "CLIENTID", "TIMESTAMP", "IPADR", "HOST", "EN", "REMARK", "DYNDNS", "SENDEMAILON", "SENDEMAILOFF", "PINGMETHODE", "ONLINE", "WEBINTERFACE" ], $wiosettings{'SORT'}, { "ip_column" => "IPADR" });
		&loadips();
	}
	else {
		$infomessage = _('This function is temporarily unavailable, because in the background client states are being updated (active/inactive).');
	}
}

## show / hide arptable

if ( $wiosettings{'WIOGUISHOWARPTABLE'} eq 'arptable' ) {
	unless ( &General::find_pids("wio.pl") ) {
		if ( $wiosettings{'ACTION'} eq _('Hide Table') ) {
			$wiosettings{'WIOGUISHOWARPTABLE'} = 'off';
			$arpbuttontext = _('Show Table');
		}
		else {
			$wiosettings{'WIOGUISHOWARPTABLE'} = 'on';
			$arpbuttontext = _('Hide Table');
		}
	}
	else {
		$infomessage = _('This function is temporarily unavailable, because in the background client states are being updated (active/inactive).');
	}
}

## show / hide clientimporttable

if ( $wiosettings{'WIOGUISHOWCLIENTIMPORTTABLE'} eq 'clientimport' ) {
	unless ( &General::find_pids("wio.pl") ) {
		if ( $wiosettings{'ACTION'} eq _('Hide Table') ) {
			$wiosettings{'WIOGUISHOWCLIENTIMPORTTABLE'} = 'off';
			$clientimportbuttontext = _('Show Table');
		}
		else {
			$wiosettings{'WIOGUISHOWCLIENTIMPORTTABLE'} = 'on';
			$clientimportbuttontext = _('Hide Table');
		}
	}
	else {
		$infomessage = _('This function is temporarily unavailable, because in the background client states are being updated (active/inactive).');
	}
}

## show / hide networksearchtable

if ( $wiosettings{'WIOGUISHOWNETWORKSEARCHTABLE'} eq 'networksearch' ) {
	unless ( &General::find_pids("wio.pl") ) {
		if ( $wiosettings{'ACTION'} eq _('Hide Table') ) {
			$wiosettings{'WIOGUISHOWNETWORKSEARCHTABLE'} = 'off';
			$networksearchbuttontext = _('Show Table');
		}
		else {
			$wiosettings{'WIOGUISHOWNETWORKSEARCHTABLE'} = 'on';
			$networksearchbuttontext = _('Hide Table');
		}
	}
	else {
		$infomessage = _('This function is temporarily unavailable, because in the background client states are being updated (active/inactive).');
	}
}

## add arp client

if ( $wiosettings{'ACTION'} eq _('Add Client') ) {
	unless ( &General::find_pids("wio.pl") ) {
		@arpadd = &General::read_file("$logdir/.arpcache");

		@temp = split (/\,/, @arpadd[$wiosettings{'ID'}]);

		$wiosettings{'CLIENTID'} = &General::findhasharraykey (\%ipshash);
		$wiosettings{'IPADR'} = $temp[1];
		$wiosettings{'HOST'} = $temp[2];
		$wiosettings{'EN'} = 'on';

		$wiosettings{'PINGMETHODE'} = 'ip';
		$wiosettings{'ONLINE'} = 'off';

		&General::append_file($editfile, "$wiosettings{'CLIENTID'},$wiosettings{'TIMESTAMP'},$wiosettings{'IPADR'},$wiosettings{'HOST'},$wiosettings{'EN'},$wiosettings{'REMARK'},$wiosettings{'DYNDNS'},$wiosettings{'SENDEMAILON'},$wiosettings{'SENDEMAILOFF'},$wiosettings{'PINGMETHODE'},$wiosettings{'ONLINE'},$wiosettings{'WEBINTERFACE'}\n")
			or die "Unable to open $editfile: $!";

		goto EDIT;
	}
	else {
		undef($wiosettings{'ID'});
		$infomessage = _('This function is temporarily unavailable, because in the background client states are being updated (active/inactive).');
	}
}

## enable / disable client || enable / disable dyndns || enable / disable sendemailon || enable / disable sendemailoff || change ip / fqdn

if ( $wiosettings{'ACTION'} eq _('Enable or Disable Client') ) { $edc = 'on'; }
if ( $wiosettings{'ACTION'} eq _('Enable or Disable DynDNS Host') ) { $edd = 'on'; }
if ( $wiosettings{'ACTION'} eq _('Enable or Disable Online Email') ) { $wmon = 'on'; }
if ( $wiosettings{'ACTION'} eq _('Enable or Disable Offline Email') ) { $wmoff = 'on'; }
if (( $wiosettings{'ACTION'} eq _('Send Ping to IP Enabled (click to enable FQDN)') ) || ( $wiosettings{'ACTION'} eq _('Send Ping to FQDN Enabled (click to enable IP)') )) { $ipfqdn = 'on'; }

if ( defined($edc) || defined($edd) || defined($wmon) || defined($wmoff) || defined($ipfqdn) ) {
	unless ( &General::find_pids("wio.pl") ) {
		chomp(@current[$wiosettings{'ID'}]);
		@temp = split (/\,/, @current[$wiosettings{'ID'}]);

		if ( $edc eq 'on' ) {
			$temp[4] = $temp[4] ne '' ? '' : 'on';
			$temp[10] = '';
			$temp[11] = '';
			$temp[1] = '';
			unlink "$rrddir/$temp[0].rrd";
		}
		elsif ( $edd eq 'on' ) { $temp[6] = $temp[6] ne '' ? '' : 'on'; }
		elsif ( $wmon eq 'on' ) { $temp[7] = $temp[7] ne '' ? '' : 'on'; }
		elsif ( $wmoff eq 'on' ) { $temp[8] = $temp[8] ne '' ? '' : 'on'; }
		elsif ( $ipfqdn eq 'on' ) { $temp[9] = $temp[9] eq 'fqdn' ? 'ip' : 'fqdn'; }

		@current[$wiosettings{'ID'}] = join (',', @temp)."\n";
		undef($wiosettings{'ID'});

		&writeips();
	}
	else {
		undef($wiosettings{'ID'});
		$infomessage = _('This function is temporarily unavailable, because in the background client states are being updated (active/inactive).');
	}
}

## refresh wio status || refresh single client status

if ( $wiosettings{'ACTION'} eq _('Update All Clients Now') || $wiosettings{'ACTION'} eq _('Update Client Now') ) {

unless ( &General::find_pids("wio.pl") ) {

	if ( $wiosettings{'ACTION'} eq _('Update Client Now') ) {
		&General::write_file($onoffip, @current[$wiosettings{'ID'}]) or die "Unable to open $onoffip: $!";

		undef($wiosettings{'ID'});
	}

&Header::showhttpheaders();
&Header::openpage(_('Who Is Online?'), 1, $refreshbox);
&Header::openbox('100%', 'left', _('Message'));

print"
<p class='has-text-centered'>@{[ _('Condition of the examining client(s) are updated ...') ]}</p>
<p class='has-text-centered'>@{[ &Header::icon('busy', title => '') ]}</p>
";

&Header::closebox();
&Header::closepage();

while ( system("/usr/local/bin/wiohelper", "&") ) {}

exit 0;
}
else {
	$infomessage = _('This check is already running!');
	unlink($onoffip);
}

}

## refresh dyndns ip

if ( $wiosettings{'ACTION'} eq _('DynDNS Host IP Update') ) {
	unless ( &General::find_pids("wio.pl") ) {
		chomp(@current[$wiosettings{'ID'}]);
		@temp = split (/\,/, @current[$wiosettings{'ID'}]);

		($temp[2], $infomessage) = &WIO::getdyndnsip($temp[2], $temp[3]);

		@current[$wiosettings{'ID'}] = join (',', @temp)."\n";

		&writeips();

		undef($wiosettings{'ID'});
	}
	else {
		$infomessage = _('This function is temporarily unavailable, because in the background client states are being updated (active/inactive).');
	}
}

## edit client

if ( $wiosettings{'ACTION'} eq _('Edit') ) {
	unless ( &General::find_pids("wio.pl") ) {
		chomp(@current[$wiosettings{'ID'}]);
		@temp = split (/\,/, @current[$wiosettings{'ID'}]);

		$wiosettings{'CLIENTID'} = $temp[0];
		$wiosettings{'TIMESTAMP'} = $temp[1];
		$wiosettings{'IPADR'} = $temp[2];
		$wiosettings{'HOST'} = $temp[3];
		$wiosettings{'EN'} = $temp[4];
		$wiosettings{'REMARK'} = $temp[5];
		$wiosettings{'DYNDNS'} = $temp[6];
		$wiosettings{'SENDEMAILON'} = $temp[7];
		$wiosettings{'SENDEMAILOFF'} = $temp[8];
		$wiosettings{'PINGMETHODE'} = $temp[9];
		$wiosettings{'ONLINE'} = $temp[10];
		$wiosettings{'WEBINTERFACE'} = $temp[11];
	}
	else {
		undef($wiosettings{'ACTION'});
		$infomessage = _('This function is temporarily unavailable, because in the background client states are being updated (active/inactive).');
	}
}

## remove client

if ( $wiosettings{'ACTION'} eq _('Remove Client') ) {
	unless ( &General::find_pids("wio.pl") ) {
		chomp(@current[$wiosettings{'ID'}]);

		@temp = split (/\,/, @current[$wiosettings{'ID'}]);

		unlink "$rrddir/$temp[0].rrd";

		splice (@current,$wiosettings{'ID'},1);

		&writeips();

		undef($wiosettings{'ID'});
	}
	else {
		undef($wiosettings{'ID'});
		$infomessage = _('This function is temporarily unavailable, because in the background client states are being updated (active/inactive).');
	}
}

## remove all clients

if ( $wiosettings{'ACTION'} eq _('Remove All Clients') ) {
	unless ( &General::find_pids("wio.pl") ) {
		&WIO::clearfile($ipadrfile);
		unlink glob "$rrddir/*";
		undef(@current);
	}
	else {
		$infomessage = _('This function is temporarily unavailable, because in the background client states are being updated (active/inactive).');
	}
}

## back function

if ( $wiosettings{'ACTION'} eq _('Back') ) {
	if ( -e "$importfile" ) { unlink ($importfile); }
	map ($wiosettings{$_} = '' ,@nosaved);
	undef($errormessage);
}

## import hosts, fixleases or csv file || scan networks (green/blue/orange)

if ( $wiosettings{'ACTION'} eq 'wio_run_green'  ||
	 $wiosettings{'ACTION'} eq 'wio_run_blue'   ||
	 $wiosettings{'ACTION'} eq 'wio_run_red'   ||
	 $wiosettings{'ACTION'} eq 'wio_run_orange') { $wioscan = 'on'; }

# Only scan the configured zones
if ( defined($wioscan) && ! grep { $netsettings{"${_}_DEV"} ne '' && $netsettings{"${_}_DEV"} eq $wiosettings{'ID'} } keys(%ifacecolor) ) {
	$errormessage = _('Invalid Input');
	undef($wioscan);
}

if ( $wiosettings{'ACTION'} eq _('Importing').'1' ||
	 $wiosettings{'ACTION'} eq _('Importing').'2' ||
	 $wiosettings{'ACTION'} eq _('Importing').'3' ||
	 defined($wioscan) || defined($importmessage) ) {

unless ( &General::find_pids("wio.pl") ) {
	if ( $wiosettings{'ACTION'} eq _('Importing').'1' && $importmessage eq '' ) {

		&Header::getcgihash(\%wiosettings, {'wantfile' => 1, 'filevar' => 'CSVFILE'});

		if ( $wiosettings{'CSVFILE'} eq '' ) {
			$errormessage = _('No File selected!');
			$message = 2; goto ERROR;
		}

		if ( $wiosettings{'CSVFILE'} =~ /[^a-z0-9A-Z\ \.\-\_\:\\]+/ ) {
			$errormessage = _('Please do not use special characters or blanks in the filename.');
			$message = 2; goto ERROR;
		}

		if ( !($wiosettings{'CSVFILE'} =~ /.csv$/) ) {
			$errormessage = _('File has not the extension .csv');
			$message = 2; goto ERROR;
		}

		if (copy($wiosettings{'CSVFILE'}, "$logdir/importfile") != 1) {
			$errormessage = $!;
			$message = 2; goto ERROR;
		}
	}

EDIT:

&General::readhash($wiosettings, \%wiosettings);

&Header::showhttpheaders();
&Header::openpage(_('Who Is Online?'), 1, '');

&Header::errorbox($importmessage);

if ( -e "$editfile" ) {
	@hosts = &General::read_file($editfile); }
elsif ( $wiosettings{'ACTION'} eq _('Importing').'1' ) {
	@hosts = &General::read_file($importfile); }
elsif ( $wiosettings{'ACTION'} eq _('Importing').'2' ) {
	@hosts = &General::read_file($hostfile); }
elsif ( $wiosettings{'ACTION'} eq _('Importing').'3' ) {
	@hosts = &General::read_file($dhcpfile); }
elsif ( $wioscan eq 'on' ) {

	foreach (keys(%ifacecolor)) {
		if ( $netsettings{"${_}_DEV"} eq $wiosettings{'ID'} ) {
			$dev = $netsettings{"${_}_DEV"};
			$iprange = $wiosettings{"${_}_IPLOW"} . "-" . $wiosettings{"${_}_IPHIGH"};

			# The colour is the CSS class of the zone
			$color = lc($_);

			if ( $_ eq 'GREEN' ) { $net = _('Green'); }
			elsif ( $_ eq 'BLUE' ) { $net = _('Blue'); }
			elsif ( $_ eq 'RED' ) { $net = _('Red'); }
			else { $net = _('Orange'); }
		}
	}

&Header::openbox('100%', 'left', _('Message'));
	print"<p class='has-text-centered'>@{[ sprintf(_('The %s interface is being examined.'), qq{<strong class='has-text-zone $color'>$net</strong>}) ]} @{[ _('One moment please ...') ]}</p>
		  <p class='has-text-centered'>@{[ &Header::icon('busy', title => '') ]}</p>";
&Header::closebox();

	@hosts = &General::system_output({ stderr => 0 }, "/usr/local/bin/wioscan", "-wsa", $dev, $iprange);

}

if ( $wioscan ne 'on' && ! -e $wiofile ) { @hosts = sort @hosts; }
else {
	&General::write_file($wiofile, @hosts) or die "Unable to open $wiofile: $!";

	print"<meta http-equiv=\"refresh\" content=\"0; URL=$ENV{'SCRIPT_NAME'}\">";
	exit 0;
}

WIOSCAN:

if ( -e $wiofile ) {
	@hosts = &General::read_file($wiofile);

	&General::readhash($wiosettings, \%wiosettings);

	&Header::showhttpheaders();
	&Header::openpage(_('Who Is Online?'), 1, '');
}

# All clients are imported with one form which spans all boxes
my $importform = UI::Form->new(upload => 1,
	hidden => { ACTION => _('Save') . '2', COUNT => $count + scalar(@hosts) });

foreach (@hosts) {
	chomp;

	@line = split (/\,/, $_);

	if ( -e $editfile || -e $importfile ) {
		$wiosettings{'CLIENTID$count'} = $line[0];
		$wiosettings{'TIMESTAMP$count'} = $line[1];
		$wiosettings{'IPADR$count'} = $line[2];
		$wiosettings{'HOST$count'} = $line[3];
		$wiosettings{'EN$count'} = $line[4];
		$wiosettings{'REMARK$count'} = $line[5];
		$wiosettings{'DYNDNS$count'} = $line[6];
		$wiosettings{'SENDEMAILON$count'} = $line[7];
		$wiosettings{'SENDEMAILOFF$count'} = $line[8];
		$wiosettings{'PINGMETHODE$count'} = $line[9];
		$wiosettings{'ONLINE$count'} = $line[10];
		$wiosettings{'WEBINTERFACE$count'} = $line[11];
		$wiosettings{'USE$count'} = 'on';
	}
	else {
		$wiosettings{'IPADR$count'} = $line[1];
		$wiosettings{'EN$count'} = 'on';
		$wiosettings{'PINGMETHODE$count'} = 'ip';
		$wiosettings{'USE$count'} = 'on';

		if ( $wiosettings{'ACTION'} eq _('Importing').'2' ) {
			$wiosettings{'HOST$count'} = $line[2];
			$wiosettings{'DOM$count'} = $line[3];
			$wiosettings{'REMARK$count'} = '';
		}
		elsif ( $wioscan eq 'on' || -e $wiofile ) {
			$wiosettings{'HOST$count'} = gethostbyaddr(inet_aton($line[1]), AF_INET);
			if ($wiosettings{'HOST$count'} eq '') { $wiosettings{'HOST$count'} = $line[1]; }
			$wiosettings{'REMARK$count'} = '';
		}
		else {
			$wiosettings{'HOST$count'} = $line[7];
			$wiosettings{'REMARK$count'} = $line[6];
		}
	}

if (! &WIO::checkinto($wiosettings{'IPADR$count'}, $wiosettings{'HOST$count'}, @current) ) {

unless ( $showcount ) {
	print $importform->start();
}

if ( $importmessage ) {
	&Header::openbox('100%', 'left', sprintf(_('Correct Import Settings for %s:'), "'$wiosettings{'HOST$count'}'"));
} 
elsif ( $wiosettings{'ACTION'} eq _('Importing').'1' || $wioscan eq 'on' || -e $wiofile || -e $editfile ) {
	&Header::openbox('100%', 'left', sprintf(_('Import Settings for %s:'), "'$wiosettings{'HOST$count'}'"));
}
elsif ( $wiosettings{'ACTION'} eq _('Importing').'2' ) {
	&Header::openbox('100%', 'left', sprintf(_('Import Settings for %s:'), "'$wiosettings{'HOST$count'}.$wiosettings{'DOM$count'}'"));
}
else {
	&Header::openbox('100%', 'left', _('Import Settings'));
}

$importform->hidden("ONLINE$count", $wiosettings{'ONLINE$count'} // "");

$importform->checkbox("USE$count", _('Import these settings?'), checked => ($wiosettings{'USE$count'} ne ''));
$importform->checkbox("EN$count", _('Enable Host?'), checked => ($wiosettings{'EN$count'} ne ''));
$importform->text("IPADR$count", _('Host IP Address:'), value => $wiosettings{'IPADR$count'}, size => 18);

if ( $wiosettings{'ACTION'} eq _('Importing').'2' ) {
	$importform->text("HOST$count", _('Hostname:'), value => "$wiosettings{'HOST$count'}.$wiosettings{'DOM$count'}", size => 18);
}
else {
	$importform->text("HOST$count", _('Hostname:'), value => $wiosettings{'HOST$count'}, size => 18);
}

$importform->text("REMARK$count", _('Remark:'), value => $wiosettings{'REMARK$count'} =~ s/&#44;/,/gr, size => 18);

$importform->radio("PINGMETHODE$count", _('Send Ping To:'), inline => 1, value => $wiosettings{'PINGMETHODE$count'}, options => [
	[ "ip",   "IP" ],
	[ "fqdn", "FQDN" ],
]);

$importform->checkbox("DYNDNS$count", _('DynDNS:'), checked => ($wiosettings{'DYNDNS$count'} ne ''));

if ( $wiosettings{'SENDEMAIL'} eq 'on' ) {
	$importform->group(_('Send Email:'), [
		{ type => "checkbox", name => "SENDEMAILON$count",  label_after => _('Online'),  checked => ($wiosettings{'SENDEMAILON$count'} ne '') },
		{ type => "checkbox", name => "SENDEMAILOFF$count", label_after => _('Offline'), checked => ($wiosettings{'SENDEMAILOFF$count'} ne '') },
	]);
}

$importform->select("WEBINTERFACE$count", _('Open Link Via:'), value => $wiosettings{'WEBINTERFACE$count'},
	options => [ "----", "HTTP", "HTTPS" ]);

print $importform->fields();

&Header::closebox();
$showcount++;
}
$count++;
}

if ( $showcount gt 0 ) {
&Header::openbox('100%', 'left', _('Import Settings'));

unless ($importmessage) {
	$importform->html("<p class='has-text-info'>@{[ &Header::escape(_('NOTE: Only Data records with marked \"Import these settings?\" are considered by importing! If data records with double IP addresses or Hostnames should occur, only the first data record will be imported and the other data records (with the double IP addresses or Hostnames) will not be considered!')) ]}</p>");
}

$importform->submit(_('Save'), name => 'SUBMIT');

# The Back button submits the empty form below
$importform->submit(_('Back'), form => 'wio-back');

print $importform->fields();

&Header::closebox();

print $importform->end();

print "<form method='post' action='$ENV{'SCRIPT_NAME'}' enctype='multipart/form-data' id='wio-back'>" . &Header::csrf_field() . "</form>\n";
&Header::closepage();
}
else {
	print"<meta http-equiv=\"refresh\" content=\"0; URL=$ENV{'SCRIPT_NAME'}?INFO\">";
}

if ( -e "$editfile" ) { unlink ($editfile); }
if ( -e "$wiofile" ) { unlink($wiofile); }
exit 0;
}
else {
	$infomessage = _('This function is temporarily unavailable, because in the background client states are being updated (active/inactive).');
}
}

## skript function

if ($sort_column =~ /$sortstring/ ) {
	my $string = $sort_column;

	if ( $string eq 'INFO' ) {
		$infomessage = _('There are no new settings to import!');
	}
	else {
		&General::readhash($wiosettings, \%wiosettings);

		my $actual = $wiosettings{'SORT'};

		if ($actual =~ $string) {
			my $Rev = '';
			if ($actual !~ 'Rev') { $Rev = 'Rev'; }
			$string.=$Rev;
		}

		# Only change how the clients are being sorted
		my %savedsettings = ();
		&General::readhash($wiosettings, \%savedsettings);
		$savedsettings{'SORT'} = $string;
		&General::writehash($wiosettings, \%savedsettings);

		$wiosettings{'SORT'} = $string;
		map ($wiosettings{$_} = '' ,@nosaved);
		&General::sort_csv_file($ipadrfile, \@current, [ "CLIENTID", "TIMESTAMP", "IPADR", "HOST", "EN", "REMARK", "DYNDNS", "SENDEMAILON", "SENDEMAILOFF", "PINGMETHODE", "ONLINE", "WEBINTERFACE" ], $wiosettings{'SORT'}, { "ip_column" => "IPADR" });
		&loadips();
	}
}

## main part

ERROR:

# (but not if the settings have been rejected, then the input is shown)
unless($message == 1 || $settings_rejected) { &General::readhash($wiosettings, \%wiosettings); }

&Header::showhttpheaders();
&Header::openpage(_('Who Is Online?'), 1, "<meta http-equiv='expires' content='-1'><meta http-equiv='cache-control' content='no-store, no-cache, must-revalidate'><meta http-equiv='pragma' content='no-cache'>");

## DEBUG / ERROR / INFO / UPDATE

if ( $debug ) {
	&Header::openbox('100%', 'left', 'DEBUG', 'warning');

		print"errormessage: $errormessage<br />\n";
		print"infomessage: $infomessage<br />\n";

		&hrline();

		my $wiodebug = 0;
		foreach (sort keys %wiosettings) {
			print"@{[ &Header::escape($_) ]} = @{[ &Header::escape($wiosettings{$_}) ]}<br />\n";
			$wiodebug++;
		}

		&hrline();

		my $netdebug = 0;
		foreach (sort keys %netsettings) {
			print"@{[ &Header::escape($_) ]} = @{[ &Header::escape($netsettings{$_}) ]}<br />\n";
			$netdebug++;
		}
	&Header::closebox();
}

&Header::errorbox($errormessage);
&Header::warningbox($infomessage);

## wio configuration

if ( $wiosettings{'ACTION'} eq _('Edit').'1' || $message == 1 || $settings_rejected || $wiosettings{'ENABLE'} eq 'off' ) {

# The Back button is only shown if the addon has been enabled (before)
my %stored_settings = ();
&General::readhash($wiosettings, \%stored_settings);

&Header::openbox('100%', 'left', _('Configuration'));

my $form = UI::Form->new(values => \%wiosettings, upload => 1, rules => \@settings_rules,
	hidden => { ACTION => _('Save') . '1' });

$form->html("<p><strong>@{[ &Header::escape(_('Here you have to set some values to get the addon started.')) ]}</strong></p>");

# Disabling resets all settings and must be confirmed
if ( $wiosettings{'ENABLE'} eq 'on' ) {
	$form->row(_('Enable?'), "<input type='checkbox' data-confirm='@{[ &Header::escape(_('Attention! It will reset all settings including the client to be checked!')) ]}' name='ENABLE' checked='checked' />");
}
else {
	$form->checkbox("ENABLE", _('Enable?'));
}

$form->select("CRON", _('Time Interval for Checking:'), help => _('Minute(s)'),
	options => [ map { sprintf("%02s", $_ * 5) } (1 .. 12) ]);

$form->select("TIMEOUT", _('Ping Timeout:'), help => _('Second(s)'),
	options => [ map { sprintf("%02s", $_) } (1 .. 15) ]);

$form->checkbox("LOGGING", _('Activate logging (/var/log/messages)?'));
$form->checkbox("CLIENTREMARK", _('Show remark?'));

if ( $wiosettings{'SENDEMAIL'} eq 'on' ) {
	$form->radio("MAILSTYLE", _('Send WIO Client Status Mails As:'), inline => 1, options => [
		[ "smail", _('Collected Mail') ],
		[ "email", _('Single Emails') ],
	]);

	$form->checkbox("MAILREMARK", _('Add Remark from client to mail body?'));
}

if ( -e "$ovpnaddon" || ! -z "/var/ipfire/vpn/config" ) {
	$form->checkbox("OVPNRWMAIL", _('Enable OpenVPN RW and IPsec Status Mails?'));

	$form->select("OVPNCRON", _('Time interval for checking the OpenVPN RW and IPsec Status:'), help => _('Minute(s)'),
		options => [ map { sprintf("%02s", $_) } (1 .. 15) ]);
}

$form->submit(_('Save'), name => "submit");

if ( ($stored_settings{'ENABLE'} // 'off') ne 'off' ) {
	# The Back button submits the empty form below to open the main page
	$form->submit(_('Back'), name => undef, form => "wio-return");
}

print $form->render();
print "<form method='get' action='/cgi-bin/wio.cgi' id='wio-return'></form>\n";

&Header::closebox();
&Header::closepage();
exit 0;
}

## wio client status

if ( $wiosettings{'ENABLE'} eq 'on') {
	if ( !$errormessage && $wiosettings{'ACTION'} ne _('Edit') || $message == 2 ) {
		&Header::openbox('100%', 'left', _('Current condition(s)'));

		foreach (@current) {
			chomp;

			($id,$timestamp,$ipadr,$host,$on,$remark,$dyndns,$sendemailon,$sendemailoff,$pingmethode,$online,$webinterface) = split (/\,/, $_);

			if ( defined($dyndns) && ( $dyndns =~ 'on' ) ) {
				($dyndnsip, $infomessage) = &WIO::getdyndnsip($ipadr, $host);

				if ( $dyndnsip ne $ipadr  ) {
					$ipadr = $dyndnsip;
					$write = 'on';
				}
			}

			push (@id,($id));

			if ( $on eq 'on' ) { push (@dates,($timestamp)); }
			else { push (@dates,('-')); }

			push (@ipaddresses,($ipadr));
			push (@names,($host));
			push (@activ,($on));
			push (@remark,($remark));
			push (@dyndns,($dyndns));
			push (@sendemailon,($sendemailon));
			push (@sendemailoff,($sendemailoff));
			push (@pingmethode,($pingmethode));
			push (@status,($online));
			push (@webinterface,($webinterface));

			push (@write, "$id,$timestamp,$ipadr,$host,$on,$remark,$dyndns,$sendemailon,$sendemailoff,$pingmethode,$online,$webinterface\n");

			$nr++;
		}

		if ( defined($write) ) { &writeips(); }

## wan connection

print "<h6>@{[ &Header::escape(_('WAN - Connection:')) ]}</h6>\n";

my $wantable = UI::Table->new(
	columns => [
		{ title => _('#'), align => 'center' },
		{ title => _('IP Address'), align => 'center' },
		{ title => _('Network'), align => 'center', html => 1 },
		{ title => _('LAN Hostname'), align => 'center' },
		{ title => _('WAN Hostname'), align => 'center' },
		{ title => _('DynDNS Name(s)'), align => 'center', html => 1 },
		{ title => _('Condition') },
		{ title => _('Connected Since'), align => 'center' },
	],
);

my @dyndnsnames = ();

if ( -s "$dyndnsconfig" ) {
	@ddns = &General::read_file($dyndnsconfig);

	# May have to be fetched from a server: only do it once
	my $ddnsip;

	foreach (@ddns) {
		chomp;
		@temp = split (/\,/, $_);

		my $class = "has-text-info";

		if ( $temp[7] eq "on" ) {
			$ddnsip //= &HTTPClient::GetDyndnsRedIP();
			$class = ( &HTTPClient::DyndnsServiceSync ($ddnsip,$temp[1],$temp[2]) ? "has-text-success" : "has-text-danger" );
		}

		push(@dyndnsnames, "<span class='$class'>@{[ &Header::escape($temp[1]) ]}.@{[ &Header::escape($temp[2]) ]}</span>");
	}
}

$wantable->add_row([
	"01",
	{ text => $redip, class => "has-text-zone red" },
	&Header::icon($imgstatic . '/red.png', title => ( $netsettings{"RED_TYPE"} eq 'PPPOE' ) ? _('INTERNET') : _('RED')),
	{ text => "$mainsettings{'HOSTNAME'}.$mainsettings{'DOMAINNAME'}", class => "has-text-zone green" },
	{ text => ( $redip ne '-' ? (gethostbyaddr(pack("C4", split (/\./, $redip)), 2))[0] : '-' ), class => "has-text-zone red" },
	@dyndnsnames ? join("<br />\n", @dyndnsnames) : "-",
	( -e $redactive ) ? { text => _('CONNECTED'), class => "status is-connected" } : { text => _('NOT CONNECTED'), class => "status is-disconnected" },
	{ text => ( -e "$redactive" ? &General::age("$redactive") : '-' ), class => "has-text-zone red" },
]);

print $wantable->render();

&hrline();

## vpn connection(s)

if ( -e "$vpnpid" ) {

@vpnstatus = &General::system_output("/usr/local/bin/ipsecctrl", "I");

print "<h6>@{[ &Header::escape(_('IPsec - Connection(s):')) ]}</h6>\n";

# The remarks are shown in an extra row below each connection
my $vpntable = UI::Table->new(
	columns => [
		{ title => _('#'), align => 'center' },
		{ title => _('Last Checked') },
		{ title => _('Name'), align => 'center' },
		{ title => _('Type'), align => 'center', html => 1 },
		{ title => _('Remote Subnet/RW IP'), align => 'center' },
		{ title => _('Condition') },
		{ title => _('Connected Since'), align => 'center' },
	],
);

foreach $key (sort SortByTunnelName (keys(%vpnconfighash))) {

my ( $vpnclient, $vpnclientip, $vpnrwnet, $vpnn2nnet, $vpntime, $vpncheck ) = '';

$status = "is-disconnected";
$statustxt = _('DISCONNECTED');
$vpnclient = $vpnconfighash{$key}[1];

my ($ip,$sub) = split(/\//,$vpnsettings{'RW_NET'});
my @ip = split( /\./, $ip);
$vpnrwnet = join( '.', ( $ip[0], $ip[1], $ip[2], ) );

	if ($vpnconfighash{$key}[0] eq 'off') {
		$status = "is-disabled";
		$statustxt = _('DISCONNECTED');
		$vpnn2nnet = '-';
	}
	else {
		$vpnn2nnet = $vpnconfighash{$key}[11];
	}

	foreach (@vpnstatus) {
		if ($_ =~ /\Q$vpnclient\E.*ESTABLISHED/) {
			$status = "is-connected";
			$statustxt = _('CONNECTED');
			$vpntime = join(" ", (split(/ /, $_ =~ s/^[ \t]*//r))[2..3]);
			$vpntime = &WIO::contime($vpntime, "ipsec");
			foreach my $vpnline (@vpnstatus) {
				next unless ($vpnline =~ /\Q$vpnclient\E.*\Q$vpnrwnet\E/);
				$vpnclientip = (split(/\//, (split(/ /, $vpnline =~ s/^[ \t]*//r))[5]))[0];
				last;
			}
			$vpncheck = strftime("%d.%m.%Y - %H:%M:%S",localtime);
			last;
		}
	}

	# Both rows of a connection have the same colour
	my $class = ( $idvpn % 2 ) ? "is-even" : "is-odd";

	$vpntable->add_row([
		sprintf("%02d", $idvpn + 1),
		( $vpncheck ne '' ? $vpncheck : "-" ),
		$vpnclient,
		( $vpnconfighash{$key}[3] eq 'host' ? &Header::icon("$imgstatic/vpnrw.png", title => _('Host-to-Net Connection')) : &Header::icon("$imgstatic/vpnn2n.png", title => _('Net-to-Net Connection')) ),
		( $vpnconfighash{$key}[3] eq 'host' ? (defined($vpnclientip) ? $vpnclientip : "-") : $vpnconfighash{$key}[3] eq 'net' ? $vpnn2nnet : "-" ),
		{ text => $statustxt, class => "status $status" },
		( $vpntime ne '' ? $vpntime : "-" ),
	], class => $class);

	if ($wiosettings{'CLIENTREMARK'} eq 'on') {
		$vpntable->add_row([ "", { text => ($vpnconfighash{$key}[25] ne '' ? $vpnconfighash{$key}[25] : "-"), colspan => 6 } ], class => $class);
	}

	$idvpn++
}

print $vpntable->render();

&hrline();
}

## openvpn connection(s)

if ( -e "$ovpnpid" ) {

my %ovpnstatus = ();

if ( -r "/var/run/openvpn-rw.log" ) {
	%ovpnstatus = &General::parse_openvpn_status(&General::read_file("/var/run/openvpn-rw.log"));
}

print "<h6>@{[ &Header::escape(_('OpenVPN - Connection(s):')) ]}</h6>\n";

# The remarks are shown in an extra row below each connection
my $ovpntable = UI::Table->new(
	columns => [
		{ title => _('#'), align => 'center' },
		{ title => _('Last Checked') },
		{ title => _('Name'), align => 'center' },
		{ title => _('Type'), align => 'center', html => 1 },
		{ title => _('Remote Subnet/RW IP'), align => 'center' },
		{ title => _('Condition') },
		{ title => _('Connected Since'), align => 'center' },
	],
);

foreach $key (keys %ovpnconfighash) {

	my ( $ovpncheck, $ovpntime, $ovpnclt, $ovpnrwip ) = '';

	if ($ovpnconfighash{$key}[3] eq 'net') {
		$image = "$imgstatic/ovpnn2n.png";
		$text = _('Net-to-Net Connection');
	}
	else {
		$image = "$imgstatic/ovpnrw.png";
		$text = _('Host-to-Net Connection');
	}

	if ( $ovpnconfighash{$key}[0] eq 'off' ) {
		$status = "is-disabled";
		$statustxt = _('DISCONNECTED');
		$ovpncheck = "-";
	}
	else {
		if ($ovpnconfighash{$key}[3] eq 'net') {
			if (-e "/var/run/$ovpnconfighash{$key}[1]n2n.pid") {
				my @tustate = &General::openvpn_state($ovpnconfighash{$key}[1]);
				if (@tustate) {
					$ovpntime = &WIO::contime(scalar localtime($tustate[0]), "ovpn");
					$ovpncheck = strftime("%d.%m.%Y - %H:%M:%S", localtime);

					if (($tustate[1] eq 'CONNECTED')) {
						$status = "is-connected";
						$statustxt = _('CONNECTED');
						$ovpnrwip = $ovpnconfighash{$key}[11];
					}
					else {
						$status = "is-disconnected";
						$statustxt = $tustate[1];
					}
				}
			}
		}
		else {
			foreach my $client (@{ $ovpnstatus{'clients'} }) {
				(my $name = $client->{'Common Name'}) =~ s/[_]/ /g;
				next unless ($name eq $ovpnconfighash{$key}[2]);

				$ovpnclt = $name;
				$ovpntime = &WIO::contime(scalar localtime($client->{'Connected Since (time_t)'}), "ovpn");

				foreach my $route (@{ $ovpnstatus{'routes'} }) {
					next unless ($route->{'Common Name'} eq $client->{'Common Name'});

					$ovpnrwip = $route->{'Virtual Address'};
					$ovpncheck = &WIO::statustime(scalar localtime($route->{'Last Ref (time_t)'}));
				}
			}

			if ( $ovpnclt eq $ovpnconfighash{$key}[2] ) {
				$status = "is-connected";
				$statustxt = _('CONNECTED');
			}
			else {
				$status = "is-disconnected";
				$statustxt = _('DISCONNECTED');
			}
		}
	}

# Both rows of a connection have the same colour
my $class = ( $idovpn % 2 ) ? "is-even" : "is-odd";

$ovpntable->add_row([
	sprintf("%02d", $idovpn + 1),
	( defined($ovpncheck) ? $ovpncheck : "-" ),
	( $ovpnconfighash{$key}[2] eq '%auth-dn' ? $ovpnconfighash{$key}[9] : ($ovpnconfighash{$key}[4] eq 'cert' ? $ovpnconfighash{$key}[1] : "-") ),
	&Header::icon($image, title => $text),
	( $ovpnrwip ne '' ? $ovpnrwip : "-" ),
	{ text => $statustxt, class => "status $status" },
	( defined($ovpntime) ? $ovpntime : "-" ),
], class => $class);

if ($wiosettings{'CLIENTREMARK'} eq 'on') {
	$ovpntable->add_row([ "", { text => ($ovpnconfighash{$key}[25] ne '' ? $ovpnconfighash{$key}[25] : "-"), colspan => 6 } ], class => $class);
}

$idovpn++
}

print $ovpntable->render();

&hrline();
}

## client status

print "<h6>@{[ &Header::escape(_('Clients:')) ]}</h6>\n";

# The remarks are shown in an extra row below each client
my $clienttable = UI::Table->new(
	columns => [
		{ title => _('#'), align => 'center' },
		{ title => _('Active'), html => 1 },
		{ title => _('Check'), align => 'center', html => 1 },
		{ title => _('Last Checked'), align => 'center' },
		{ title => _('LINK'), align => 'center', html => 1 },
		{ title => _('IP Address'), sort => 'IPADR', align => 'center', html => 1 },
		{ title => _('Network'), align => 'center', html => 1 },
		{ title => _('Hostname or FQDN'), sort => 'HOST', align => 'center', html => 1 },
		{ title => _('Condition') },
		{ title_html => &Header::action_button(action => _('Update All Clients Now'), image => $imgstatic . '/refresh.png'), class => 'action', html => 1 },
		{ title => _('DynDNS'), header_span => 2, class => 'action', html => 1 },
		{ class => 'action', html => 1 },
		{ title => _('Action'), header_span => 4, class => 'action', html => 1 },
		{ class => 'action', html => 1 },
		{ class => 'action', html => 1 },
		{ class => 'action', html => 1 },
		{ title_html => &Header::action_button(action => _('Remove All Clients'), image => 'remove', title => _('Remove All Clients'),
			confirm => _('Are you sure to delete all the clients?')), class => 'action', html => 1 },
	],
	sorted_by => $wiosettings{'SORT'},
);

for (my $a=0; $a<$nr; $a++) {

my $gif = 'off';
my $gdesc = _('Client Disabled (click to enable)');
my $dyndnsimg = 'on';
my $dyndnsimgtxt = _('DynDNS Host Enabled (click to disable)');
my $mailonimg = 'wio/mailgreenon.png';
my $mailonimgtxt = _('Online Email Enabled (click to disable)');
my $mailoffimg = 'wio/mailredon.png';
my $mailoffimgtxt = _('Offline Email Enabled (click to disable)');
my $pingimg = '';
my $pingtxt = '';
my $webimg = '';

if ( $activ[$a] eq 'on' ) {
	$gif = 'on';
	$gdesc = _('Client Enabled (click to disable)');
}

if ( $dyndns[$a] ne 'on' ) {
	$dyndnsimg = 'off';
	$dyndnsimgtxt = _('DynDNS Host Disabled (click to enable)');
}

if ( $sendemailon[$a] ne 'on' ) {
	$mailonimg = 'wio/mailgreenoff.png';
	$mailonimgtxt = _('Online Email Disabled (click to enable)');
}

if ( $sendemailoff[$a] ne 'on' ) {
	$mailoffimg = 'wio/mailredoff.png';
	$mailoffimgtxt = _('Offline Email Disabled (click to enable)');
}

if ( $webinterface[$a] eq 'HTTP' ) {
	$webimg = 'wio/http.png';
}
elsif ( $webinterface[$a] eq 'HTTPS' ) {
	$webimg = 'wio/https.png';
}
else {
	$webimg = 'wio/none.png';
}

$status = $status[$a] eq "on" ? "is-connected" : ($status[$a] eq "off" && $dates[$a] eq "") ? "is-disabled" : "is-disconnected";
$statustxt = $status[$a] eq "on" ? _('Active') : ($status[$a] eq "off" && $dates[$a] eq "") ? _('NO STATUS') : _('Inactive');

my @cells = ();

push(@cells, sprintf("%02d", $a+1));

push(@cells, &Header::action_button(action => _('Enable or Disable Client'), image => $gif, title => $gdesc, hidden => { ID => $a }));

if ( $pingmethode[$a] eq 'ip') {
	push(@cells, &Header::action_button(action => _('Send Ping to IP Enabled (click to enable FQDN)'), image => 'network', hidden => { ID => $a }));
}
else {
	push(@cells, &Header::action_button(action => _('Send Ping to FQDN Enabled (click to enable IP)'), image => 'globe', hidden => { ID => $a }));
}

push(@cells, $dates[$a]);

push(@cells, &Header::icon('/images/' . $webimg));

if ( $webinterface[$a] eq 'HTTP' ) {
	push(@cells, "<a title=\"@{[ _('Follow Link') ]}\" href=\"http://@{[ &Header::escape($ipaddresses[$a]) ]}\" target=\"_blank\">@{[ &Header::escape($ipaddresses[$a]) ]}</a>");
}
elsif ( $webinterface[$a] eq 'HTTPS' ) {
	push(@cells, "<a title=\"@{[ _('Follow Link') ]}\" href=\"https://@{[ &Header::escape($ipaddresses[$a]) ]}\" target=\"_blank\">@{[ &Header::escape($ipaddresses[$a]) ]}</a>");
}
else {
	push(@cells, &Header::escape($ipaddresses[$a]));
}

	SWITCH: {
		foreach (@devs_color) {
			my $in = 0;
			$ic = "${_}";

			foreach $interface (@devs_net) {
			next if ( $netsettings{"$ic"."_DEV"} eq 'red0' && $netsettings{"RED_TYPE"} eq 'PPPOE');
				if ( $netsettings{"$ic"."_DEV"} eq $interface ) {
					if ( &Network::ip_address_in_network($ipaddresses[$a], $netsettings{"$ic"."_NETADDRESS"} . "/" . $netsettings{"$ic"."_NETMASK"}) ) {
						if ( $netsettings{"$ic"."_DEV"} eq 'red0' ) {
							push(@cells, &Header::icon($imgstatic . '/' . $devs_img[$in], title => _('RED')));
						}
						else {
							push(@cells, &Header::icon($imgstatic . '/' . $devs_img[$in], title => $devs_alt[$in]));
						}
					last SWITCH;
					}
				}
			$in++;
			}
		}

		if ( -e "$vpnpid" ) {
			foreach $key (keys(%vpnconfighash)) {
				next unless ($vpnconfighash{$key}[3] eq 'net');

					# The remote subnets of a tunnel are separated by |
					if ( grep { &Network::check_subnet($_) && &Network::ip_address_in_network($ipaddresses[$a], $_) } split(/\|/, $vpnconfighash{$key}[11]) ) {
						push(@cells, &Header::icon($imgstatic . '/vpn.png', title => 'IPsec'));
						last SWITCH;
					}
			}
		}

		if ( $ovpnsettings{'DOVPN_SUBNET'} ne '' ) {
			@match = split ("/", $ovpnsettings{'DOVPN_SUBNET'});

			if ( &Network::ip_address_in_network($ipaddresses[$a], "$match[0]/$match[1]") ) {
				push(@cells, &Header::icon($imgstatic . '/ovpn.png', title => 'OpenVPN'));
				last SWITCH;
			}
		}

		if ( %ovpnccdconfhash ne '' ) {
			foreach $key (keys(%ovpnccdconfhash)) {

				if ( &Network::check_subnet($ovpnccdconfhash{$key}[1]) && &Network::ip_address_in_network($ipaddresses[$a], $ovpnccdconfhash{$key}[1]) ) {
					push(@cells, &Header::icon($imgstatic . '/ovpn.png', title => 'OpenVPN'));
					last SWITCH;
				}
			}
		}

		if ( $netsettings{"RED_TYPE"} eq 'PPPOE' ) {
			push(@cells, &Header::icon($imgstatic . '/red.png', title => _('INTERNET')));
			last SWITCH;

		}
		else {
				push(@cells, &Header::icon($imgstatic . '/white.png', title => _('UNKNOWN')));
				last SWITCH;
		}
	}

if ( $webinterface[$a] eq 'HTTP' ) {
	push(@cells, "<a title=\"@{[ _('Follow Link') ]}\" href=\"http://@{[ &Header::escape($names[$a]) ]}\" target=\"_blank\">@{[ &Header::escape($names[$a]) ]}</a>");
}
elsif ( $webinterface[$a] eq 'HTTPS' ) {
	push(@cells, "<a title=\"@{[ _('Follow Link') ]}\" href=\"https://@{[ &Header::escape($names[$a]) ]}\" target=\"_blank\">@{[ &Header::escape($names[$a]) ]}</a>");
}
else {
	push(@cells, &Header::escape($names[$a]));
}

push(@cells, { text => $statustxt, class => "status $status" });

push(@cells, &Header::action_button(action => _('Update Client Now'), image => $imgstatic . '/refresh.png', hidden => { ID => $a }));

push(@cells, &Header::action_button(action => _('Enable or Disable DynDNS Host'), image => $dyndnsimg, title => $dyndnsimgtxt, hidden => { ID => $a }));

if ( defined($dyndns[$a]) && ($dyndns[$a] eq 'on') ) {
	push(@cells, &Header::action_button(action => _('DynDNS Host IP Update'), image => 'reload', hidden => { ID => $a }));
}
else {
	push(@cells, "-");
}

if ( -e "/var/log/rrd/wio/$id[$a].rrd" ) {
	push(@cells, &Header::action_button(action => _('Show Graphs'), image => "$imgstatic/graph.png",
		url => '/cgi-bin/wiographs.cgi', hidden => { HOSTID => $id[$a], HOSTNAME => $names[$a] }));
}
else {
	push(@cells, &Header::icon($imgstatic . '/no_graph.png', title => _('No Graphs Available')));
}

if ( $wiosettings{'SENDEMAIL'} eq 'on') {
	push(@cells, &Header::action_button(action => _('Enable or Disable Online Email'), image => '/images/' . $mailonimg, title => $mailonimgtxt, hidden => { ID => $a }));
	push(@cells, &Header::action_button(action => _('Enable or Disable Offline Email'), image => '/images/' . $mailoffimg, title => $mailoffimgtxt, hidden => { ID => $a }));
}
else {
	push(@cells, "-", "-");
}

push(@cells, &Header::action_button(action => _('Edit'), image => 'edit', hidden => { ID => $a }));

# Removing a client must be confirmed
push(@cells, &Header::action_button(action => _('Remove Client'), image => 'remove', title => _('Remove Client'),
	hidden => { ID => $a }, confirm => _('Are you sure to delete the client?')));

# Both rows of a client have the same colour
my $class = ( $a % 2 ) ? "is-even" : "is-odd";

$clienttable->add_row(\@cells, class => $class);

if ($wiosettings{'CLIENTREMARK'} eq 'on') {
	$clienttable->add_row([ "", { text => ($remark[$a] ne '' ? $remark[$a] =~ s/&#44;/,/gr : "-"), colspan => 16 } ], class => $class);
}
}

print $clienttable->render();

&Header::closebox();

}

## add / modify client

if (! defined($errormessage) && $wiosettings{'ACTION'} ne _('Edit') ) {
	$wiosettings{'PINGMETHODE'} = 'ip';
	$wiosettings{'EN'} = 'on';
}

$buttontext = _('Use Settings');

if ( $wiosettings{'ACTION'} eq _('Edit') || defined($errormessage)  && ! defined($message) ) {
	&Header::openbox('100%', 'left', _('Edit Client'));
	$buttontext = _('Update');
}
else {
	&Header::openbox('100%', 'left', _('Add Client'));
}

my $form = UI::Form->new(values => \%wiosettings, rules => \@client_rules,
	title  => (! defined($errormessage) && $wiosettings{'ACTION'} ne _('Edit')) ? _('Add Client') : undef,
	hidden => {
		ID        => $wiosettings{'ID'},
		CLIENTID  => $wiosettings{'CLIENTID'},
		ONLINE    => $wiosettings{'ONLINE'},
		TIMESTAMP => $wiosettings{'TIMESTAMP'},
		ACTION    => _('Use Settings'),
	},
);

$form->checkbox("EN", _('Enable Host?'), checked => ($wiosettings{'EN'} ne ''));
$form->text("IPADR", _('IP Address:'), size => 18);
$form->text("HOST", _('Hostname or FQDN:'), size => 18);
$form->text("REMARK", _('Remark:'), size => 18, value => $wiosettings{'REMARK'} =~ s/&#44;/,/gr);

$form->radio("PINGMETHODE", _('Send Ping To:'), inline => 1, options => [
	[ "ip",   "IP" ],
	[ "fqdn", "FQDN" ],
]);

$form->checkbox("DYNDNS", _('DynDNS:'));

if ( $wiosettings{'SENDEMAIL'} eq 'on' ) {
	$form->group(_('Send Email:'), [
		{ type => "checkbox", name => "SENDEMAILON",  label_after => _('Online') },
		{ type => "checkbox", name => "SENDEMAILOFF", label_after => _('Offline') },
	]);
}

$form->select("WEBINTERFACE", _('Open Link Via:'), options => [ "----", "HTTP", "HTTPS" ]);

$form->submit($buttontext, name => "SUBMIT");

if ( $buttontext eq _('Update') && ( defined($errormessage) || $wiosettings{'ACTION'} eq _('Edit')) && ! defined($message) ) {
	# The Back button submits the empty form below to open the main page
	$form->submit(_('Back'), name => undef, form => "wio-return");
}

print $form->render();
print "<form method='get' action='/cgi-bin/wio.cgi' id='wio-return'></form>\n";

if ( $wiosettings{'ENABLE'} eq 'on' && !$errormessage && $wiosettings{'ACTION'} ne _('Edit') || $message == 2 ) {

&hrline();

## arp table entries

print "<h6>@{[ &Header::escape(_('Add Client From ARP-Table:')) ]}</h6>\n";

print UI::Form::button_bar(
	{ label => $arpbuttontext, hidden => { WIOGUISHOWARPTABLE => 'arptable' } },
);

if ( $wiosettings{'WIOGUISHOWARPTABLE'} eq 'on' ) {

my $arptable = UI::Table->new(
	columns => [
		{ title => _('#'), align => 'center' },
		{ title => _('Hardware Address'), align => 'center', html => 1 },
		{ title => _('IP Address'), align => 'center', html => 1 },
		{ title => _('Network'), align => 'center', html => 1 },
		{ title => _('Hostname or FQDN'), align => 'center' },
		{ title => _('Interface'), align => 'center', html => 1 },
		{ title => _('Action'), class => 'action', html => 1 },
	],
);

$output = join("", &General::system_output("/sbin/ip", "neigh", "list"));
$output = &Header::escape($output);

my $arpcnt = 0;

foreach $line (split(/\n/, $output))
{
	if ($line =~ m/^(.*) dev ([^ ]+) lladdr ([0-9a-f:]*) (.*)$/) {
		my $arphost = gethostbyaddr(inet_aton($1), AF_INET);
		if ( $arphost eq 'localhost' ) { $arphost = ''; }
		push (@arpcache, "$3,$1,$arphost,$2\n");
	}
	elsif ($line =~ m/^(.*) dev ([^ ]+)  (.*)$/) {
		my $arphost = gethostbyaddr(inet_aton($1), AF_INET);
		if ( $arphost eq 'localhost' ) { $arphost = ''; }
		push (@arpcache, ",$1,$arphost,$2\n");
	}

	$arpcnt++;
}

@arpcache = &General::sort_csv_file("$logdir/.arpcache", \@arpcache, [ "MAC", "IPADR", "HOST", "REMARK", "IFACE", "HW" ], $wiosettings{'SORT'}, { "ip_column" => "IPADR" });

foreach (@arpcache) {
	chomp;

	@line = split (/\,/, $_);

	# The output of ip has already been escaped
	my @cells = (sprintf("%02d", $idarp+1), $line[0], $line[1]);

	my $network = "";

SWITCH: {

	foreach (@devs_color) {
		my $in = 0;
		$ic = "${_}";

		foreach $interface (@devs_net) {
			next if ( $netsettings{"$ic"."_DEV"} eq 'red0' && ($netsettings{"RED_TYPE"} eq 'DHCP' || $netsettings{"RED_TYPE"} eq 'PPPOE'));

			if ($netsettings{"$ic"."_DEV"} eq $interface) {
				if ( &Network::ip_address_in_network($line[1], $netsettings{"$ic"."_NETADDRESS"} . "/" . $netsettings{"$ic"."_NETMASK"}) ) {
					$network = &Header::icon($imgstatic . '/' . $devs_img[$in], title => $devs_alt[$in]);
					last SWITCH;
				}
			}

			$in++;
		}
	}

			if ($netsettings{"RED_TYPE"} eq 'DHCP' || $netsettings{"RED_TYPE"} eq 'PPPOE' || $netsettings{"RED_TYPE"} eq 'STATIC') {
			my ($redipadr) = map { (split(" ", $_))[1] } grep { /red0/ && /inet/ } &General::system_output("/sbin/ip", "addr");
			my @rednet = split ("/", $redipadr);
			chomp ($rednet[1]);
			my $red_netmask = Network::get_netmask("$rednet[0]/$rednet[1]");
			my $red_netaddress = Network::get_netaddress("$rednet[0]/$red_netmask");

			if ( &Network::ip_address_in_network($line[1], "$red_netaddress/$red_netmask") ) {
				$network = &Header::icon($imgstatic . '/red.png', title => _('INTERNET'));
				last SWITCH;
			}
			else {
				$network = &Header::icon($imgstatic . '/white.png', title => _('UNKNOWN'));
				last SWITCH;
			}
		}
}

	push(@cells, $network, $line[2], &WIO::color_devices($line[3]));

	unless (&WIO::checkinto($line[1], '', @current)) {
		push(@cells, &Header::action_button(action => _('Add Client'), image => 'add', hidden => { ID => $idarp }));
	}
	else {
		push(@cells, &Header::icon($imgstatic . '/add.png', title => _('Client is available')));
	}

	$arptable->add_row(\@cells);

$idarp++
}

print $arptable->render();
}

&hrline();

print "<h6>@{[ &Header::escape(_('Import client(s) From:')) ]}</h6>\n";

print UI::Form::button_bar(
	{ label => $clientimportbuttontext, hidden => { WIOGUISHOWCLIENTIMPORTTABLE => 'clientimport' } },
);

if ( $wiosettings{'WIOGUISHOWCLIENTIMPORTTABLE'} eq 'on' ) {

my $form = UI::Form->new(action => '/cgi-bin/wio.cgi', upload => 1, hidden => { ACTION => _('Importing') . '1' });
$form->file('CSVFILE', _('CSV File:'));
$form->submit(_('Importing'), name => 'SUBMIT');
print $form->render();

$form = UI::Form->new(action => '/cgi-bin/wio.cgi', upload => 1, hidden => { ACTION => _('Importing') . '2' });
$form->row(_('Hosts configuration (var/ipfire/main/hosts)?'), $form->button(_('Importing'), name => 'SUBMIT'));
print $form->render();

$form = UI::Form->new(action => '/cgi-bin/wio.cgi', upload => 1, hidden => { ACTION => _('Importing') . '3' });
$form->row(_('DHCP configuration (var/ipfire/dhcp/fixleases)?'), $form->button(_('Importing'), name => 'SUBMIT'));
print $form->render();

}

&hrline();

print "<h6>@{[ &Header::escape(_('Scan network(s):')) ]}</h6>\n";

print UI::Form::button_bar(
	{ label => $networksearchbuttontext, hidden => { WIOGUISHOWNETWORKSEARCHTABLE => 'networksearch' } },
);

if ( $wiosettings{'WIOGUISHOWNETWORKSEARCHTABLE'} eq 'on' ) {

foreach (sort keys(%ifacecolor)) {
	if ( $_ eq 'GREEN' ) { $net = _('Green', 'network'); }
	elsif ( $_ eq 'BLUE' ) { $net = _('Blue', 'network'); }
	elsif ( $_ eq 'RED' ) { $net = _('Red', 'network'); }
	else { $net = _('Orange'); }

	if ( $netsettings{"${_}_DEV"} eq 'disabled' || $netsettings{"${_}_DEV"} eq '' || $netsettings{"${_}_ADDRESS"} eq '' ) { next; }
	else {
		my $zone = lc($_);

		my $form = UI::Form->new(values => \%wiosettings, upload => 1,
			hidden => { ACTION => $ifacecolor{$_}, ID => $netsettings{"${_}_DEV"} });

		$form->group(undef, [
				{ type => 'text', name => "${_}_IPLOW", class => "zone $zone" },
				"-",
				{ type => 'text', name => "${_}_IPHIGH", class => "zone $zone" },
			],
			label_html => &Header::escape(_('Scan')) . " <strong class='has-text-zone $zone'>" . &Header::escape($net) . "</strong> " . &Header::escape(_('Network')),
		);

		$form->submit(_('Start'), name => 'SUBMIT');

		print $form->render();
	}
}
}
&Header::closebox();
}

if ( $wiosettings{'ENABLE'} eq 'on' && !$errormessage && $wiosettings{'ACTION'} ne _('Edit') || $message == 2 ) {

&Header::openbox('100%', 'left', _('Service'));

my @buttons = ();

if ( $wiosettings{'LOGGING'} eq 'on' ) {
	push(@buttons, { label => _('System Logs'), name => 'SUBMIT', action => '/cgi-bin/logs.cgi/log.dat', hidden => { SECTION => 'wio' } });
}

push(@buttons, { label => _('Configuration'), name => 'SUBMIT', hidden => { ACTION => _('Edit') . '1' } });

print UI::Form::button_bar(@buttons);

print "<p class='has-text-right'><small>wio-1.3.2-12</small></p>\n";
}

&Header::closebox();
}

&Header::closepage();

############################################################################################################################

sub hrline { 

print "<hr />\n";

}

############################################################################################################################

sub loadips {

&General::readhasharray($ipadrfile, \%ipshash);

-e $ipadrfile or die "Unable to open $ipadrfile";
@current = &General::read_file($ipadrfile, { keep_newlines => 1 });

}

############################################################################################################################

sub writeips {

if ( defined($write) ) { &General::write_file($ipadrfile, @write) or die "Unable to open $ipadrfile: $!"; }
else { &General::write_file($ipadrfile, @current) or die "Unable to open $ipadrfile: $!"; }

}

############################################################################################################################

sub SortByTunnelName {

	if ($vpnconfighash{$a}[1] lt $vpnconfighash{$b}[1]) {
		return -1;
	}
	elsif ($vpnconfighash{$a}[1] gt $vpnconfighash{$b}[1]) {
		return 1;
	}
	else {
		return 0;
	}

}

############################################################################################################################

sub validSave {

	if ( $wiosettings{'IPADR'} eq '' && $wiosettings{'PINGMETHODE'} eq 'ip' && $wiosettings{'DYNDNS'} eq '' ) {
		$errormessage = _('No IP address was registered!');
		&UI::Validate::mark("IPADR");
	}

	if ( $wiosettings{'HOST'} eq '' && $wiosettings{'PINGMETHODE'} eq 'fqdn' ) {
		$errormessage = _('No hostname was registered!');
		&UI::Validate::mark("HOST");
	}

	# The last error is shown
	my @errors = &UI::Validate::check(\%wiosettings, \@client_rules);
	$errormessage = $errors[-1] if (@errors);

	if ( $wiosettings{'DYNDNS'} eq 'on' && (! defined($errormessage)) ) {
		unless(&Network::check_fqdn($wiosettings{'HOST'})) { $errormessage = _('Invalid Fully Qualified Domain Name (FQDN)! Please do not use special characters or blanks in the FQDN.'); &UI::Validate::mark("HOST"); }
		( $wiosettings{'IPADR'}, $infomessage ) = &WIO::getdyndnsip($wiosettings{'IPADR'}, $wiosettings{'HOST'});
		$wiosettings{'PINGMETHODE'} = 'fqdn';
	}

	if ( $wiosettings{'ID'} eq '' && ! defined($errormessage) ) {
		$errormessage = &WIO::checkinto($wiosettings{'IPADR'}, $wiosettings{'HOST'}, @current);

		# Either the IP address or the hostname is used already
		if ( defined($errormessage) ) {
			&UI::Validate::mark($errormessage eq _('IP address is already used.') ? "IPADR" : "HOST");
		}
	}

	if ( $wiosettings{'REMARK'} ne '' ) { $wiosettings{'REMARK'} =~ s/,/&#44;/g; }

}
