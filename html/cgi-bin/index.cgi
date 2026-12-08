#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2007-2026  IPFire Team  <info@ipfire.org>                     #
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
use Sort::Naturally;

# enable only the following on debugging purpose
#use warnings;
#use CGI::Carp 'fatalsToBrowser';

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";
require "${General::swroot}/wireguard-functions.pl";
require "${General::swroot}/ovpn-functions.pl";
require "/opt/pakfire/lib/functions.pl";

my %cgiparams=();
my %pppsettings=();
my %modemsettings=();
my %netsettings=();
my %ddnssettings=();
my %proxysettings=();
my %vpnsettings=();
my %vpnconfig=();
my %ovpnconfig=();
my $warnmessage = '';
my $refresh = "";
my $ipaddr='';
my $showbox=0;
my $showipsec=0;
my $showovpn=0;

&Header::showhttpheaders();

$cgiparams{'ACTION'} = '';
&Header::getcgihash(\%cgiparams);
$pppsettings{'VALID'} = '';
$pppsettings{'PROFILENAME'} = 'None';
&General::readhash("${General::swroot}/ppp/settings", \%pppsettings);
&General::readhash("${General::swroot}/modem/settings", \%modemsettings);
&General::readhash("${General::swroot}/ethernet/settings", \%netsettings);
&General::readhash("${General::swroot}/ddns/settings", \%ddnssettings);
&General::readhash("${General::swroot}/proxy/advanced/settings", \%proxysettings);
&General::readhash("${General::swroot}/vpn/settings", \%vpnsettings);

# Returns the names of all enabled IPsec connections that use IKEv1
sub ikev1_connections() {
	my @names = ();

	# There is nothing to warn about if IPsec is disabled
	return @names unless ($vpnsettings{'ENABLED'} eq 'on' || $vpnsettings{'ENABLED_BLUE'} eq 'on');

	foreach my $key (sort { ncmp($vpnconfig{$a}[1], $vpnconfig{$b}[1]) } keys %vpnconfig) {
		next unless ($vpnconfig{$key}[0] eq 'on');

		# Connections without an IKE version default to IKEv1
		next if ($vpnconfig{$key}[29] eq 'ikev2');

		push(@names, $vpnconfig{$key}[1]);
	}

	return @names;
}

my %color = ();
my %mainsettings = ();
&General::readhash("${General::swroot}/main/settings", \%mainsettings);
&General::readhash("/srv/web/ipfire/html/themes/ipfire/include/colors.txt", \%color);

my $connstate = &Header::connectionstatus();

if ($connstate =~ /@{[ _('Connecting...') ]}/ || /@{[ _('Not connected...') ]}/ ){
	$refresh = "<meta http-equiv='refresh' content='5;'>";
} elsif ($connstate =~ /@{[ _('Dial on Demand Waiting') ]}/ || -e "${General::swroot}/main/refreshindex") {
	$refresh = "<meta http-equiv='refresh' content='30;'>";
}

if ($cgiparams{'ACTION'} eq _('Connect With Profile'))
{
	my $profile = $cgiparams{'PROFILE'};
	my %tempcgiparams = ();
	$tempcgiparams{'PROFILE'} = '';
	&General::readhash("${General::swroot}/ppp/settings-$cgiparams{'PROFILE'}",
		\%tempcgiparams);

	# make a link from the selected profile to the "default" one.
	unlink("${General::swroot}/ppp/settings");
	link("${General::swroot}/ppp/settings-$cgiparams{'PROFILE'}",
		"${General::swroot}/ppp/settings");
	open (TMP, ">${General::swroot}/ppp/updatesettings");
	close TMP;
	# read in the new params "early".
	%cgiparams = ();
	&General::readhash("${General::swroot}/ppp/settings", \%cgiparams);
	$cgiparams{'PROFILE'} = $profile;
	$cgiparams{'BACKUPPROFILE'} = $profile;
	&General::writehash("${General::swroot}/ppp/settings-$cgiparams{'PROFILE'}",
		\%cgiparams);

	&General::log("@{[ _('Profile Made Current:') ]} $tempcgiparams{'PROFILENAME'}");
	$cgiparams{'ACTION'} = _('Connect');
}

if ($cgiparams{'ACTION'} eq _('Connect')) {
	&General::system('/usr/local/bin/redctrl', 'start') == 0
	or &General::log("Dial failed: $?"); sleep 1;
}elsif ($cgiparams{'ACTION'} eq _('Disconnect')) {
	&General::system('/usr/local/bin/redctrl', 'stop') == 0
	or &General::log("Hangup failed: $?"); sleep 1;
}

my $c;
my $maxprofiles = 5;
my @profilenames = ();

for ($c = 1; $c <= $maxprofiles; $c++)
{
	my %temppppsettings = ();
	$temppppsettings{'PROFILENAME'} = '';
	&General::readhash("${General::swroot}/ppp/settings-$c", \%temppppsettings);
	$profilenames[$c] = $temppppsettings{'PROFILENAME'};
}
my %selected;
for ($c = 1; $c <= $maxprofiles; $c++) {
	$selected{'PROFILE'}{$c} = '';
}
$selected{'PROFILE'}{$pppsettings{'PROFILE'}} = "selected='selected'";
my $dialButtonDisabled = "disabled='disabled'";

&Header::openpage(_('Main Page'), 1, $refresh);
&Header::openbigbox('', 'center');

# Warn about IPsec connections that still use IKEv1 which will be removed from strongSwan
&General::readhasharray("${General::swroot}/vpn/config", \%vpnconfig);
my @ikev1 = &ikev1_connections();
if (@ikev1) {
	&Header::warningbox(sprintf(
		_('Support for IKEv1 will be removed from strongSwan in a future release. Please migrate the following IPsec connections to IKEv2: %s'),
		join(", ", map { &Header::escape($_) } @ikev1)
	));
}

if (open(IPADDR,"${General::swroot}/red/local-ipaddress")) {
	    $ipaddr = <IPADDR>;
	    close IPADDR;
	    chomp ($ipaddr);
	}

&Header::opensection();
if ( ( $pppsettings{'VALID'} eq 'yes' && $modemsettings{'VALID'} eq 'yes' ) || ( $netsettings{'CONFIG_TYPE'} =~ /^(1|2|3|4)$/ && $netsettings{'RED_TYPE'} =~ /^(DHCP|STATIC)$/ )) {
	if (open(IPADDR,"${General::swroot}/ddns/ipcache")) {
   	    $ipaddr = <IPADDR>;
    	    close IPADDR;
    	    chomp ($ipaddr);
	}
	if (open(IPADDR,"${General::swroot}/red/local-ipaddress")) {
	    $ipaddr = <IPADDR>;
	    close IPADDR;
	    chomp ($ipaddr);
	}
} elsif ($modemsettings{'VALID'} eq 'no') {
	print "@{[ _('Modem settings have errors') ]}\n </b></font>\n";
} else {
	print "@{[ _('Profile has errors') ]}\n </b></font>\n";
}

print <<END;
<!-- Table of networks -->
<table class='tbl'>
  <tr>
        <th>@{[ _('Network') ]}</th>
        <th>@{[ _('IP Address') ]}</th>
        <th>@{[ _('Status') ]}</th>
  </tr>
  <tr>
        <td style='width:25%; text-align:center; background-color:$Header::colourred;'><a href='/cgi-bin/pppsetup.cgi' style='color:white;'><b>@{[ _('INTERNET') ]}</b></a><br/></td>
        <td style='width:30%; text-align:center;'>$ipaddr </td>
        <td style='width:45%; text-align:center;'>$connstate </td>
  </tr>
END
	my $HOSTNAME = (gethostbyaddr(pack("C4", split(/\./, $ipaddr)), 2))[0];
	if ( "$HOSTNAME" ne "" ) {
		print <<END;
	<tr><td><b>@{[ _('Hostname:') ]}</b><td style='text-align:center;'>$HOSTNAME</td><td></td>
END
	}

	if ( -e "${General::swroot}/red/remote-ipaddress" ) {
		open (TMP, "<${General::swroot}/red/remote-ipaddress");
		my $GATEWAY = <TMP>;
		chomp($GATEWAY);
		close TMP;
		print <<END;
	<tr><td><b>@{[ _('Gateway:') ]}</b><td style='text-align:center;'>$GATEWAY</td><td></td></tr>
END
	}

	if (&Network::is_red_wireless()) {
		my $iface = $netsettings{"RED_DEV"} || "red0";

		my $essid        = &Network::wifi_get_essid($iface);
		my $frequency    = &Network::wifi_get_frequency($iface);
		my $access_point = &Network::wifi_get_access_point($iface);
		my $bit_rate     = &Network::wifi_get_bit_rate($iface);
		my $signal_level = &Network::wifi_get_signal_level($iface);

		print <<END;
			<tr>
				<td>
					<strong>@{[ _('WiFi Network:') ]}</strong>
				</td>
				<td style="text-align: center">
					$essid
				</td>
				<td style="text-align: center">
					$access_point @ $frequency
				</td>
			</tr>
			<tr>
				<td>
					<strong>
						@{[ _('Uplink Bit Rate:') ]}
					</strong>
				</td>
				<td style="text-align: center">
					$bit_rate
				</td>
				<td style="text-align: center">
					$signal_level
				</td>
			</tr>
END
	}

	print <<END;
		</table>
END

#Dial profiles
if ( $netsettings{'RED_TYPE'} ne "STATIC" && $netsettings{'RED_TYPE'} ne "DHCP" ){
	if ( ( $pppsettings{'VALID'} eq 'yes' ) || ( $netsettings{'CONFIG_TYPE'} =~ /^(1|2|3|4)$/ && $netsettings{'RED_TYPE'} =~ /^(DHCP|STATIC)$/ ) ) {
		print <<END;
		<br/>
		<table>
		<tr><td>
		<form method='post' action='$ENV{'SCRIPT_NAME'}'>@{[ _('Profile:') ]}
			<select name='PROFILE'>
END
		for ($c = 1; $c <= $maxprofiles; $c++)
		{
			if ($profilenames[$c] ne '') {
				$dialButtonDisabled = "";
				print "<option value='$c' $selected{'PROFILE'}{$c}>$c. $profilenames[$c]</option>";
			}
		}
		$dialButtonDisabled = "disabled='disabled'" if (-e '/var/run/ppp-ipfire.pid' || -e "${General::swroot}/red/active");
		print <<END;
			</select>
			<input type='submit' name='ACTION' value='@{[ _('Connect With Profile') ]}' $dialButtonDisabled />
		</form>
		</td>
		<td style='text-align:center;'>
			<table style='width:100%;'>
				<tr>
				<td style='width=50%; text-align:right;'>
					<form method='post' action='$ENV{'SCRIPT_NAME'}'>
						<input type='submit' name='ACTION' value='@{[ _('Connect') ]}'>
					</form>
				</td>
				<td style='width=50%; text-align:left;'>
					<form method='post' action='$ENV{'SCRIPT_NAME'}'>
						<input type='submit' name='ACTION' value='@{[ _('Disconnect') ]}'>
					</form>
				</td>
				</tr>
			</table>
		</td>
		</tr>
		</table>
END
	} else {
		print "<br/><span style='color:red;'>@{[ _('Profile has errors') ]}</span><br/>";
	}
}


print <<END;
<br/>
<table class='tbl'>
<tr>
	<th>@{[ _('Network') ]}</th>
	<th>@{[ _('IP Address') ]}</th>
	<th>@{[ _('Status') ]}</th>
</tr>
END

if ( $netsettings{'GREEN_DEV'} ) {
		my $sub=&Network::convert_netmask2prefix($netsettings{'GREEN_NETMASK'});
		print <<END;
		<tr>
			<td style='width:25%; text-align:center; background-color:$Header::colourgreen;'>
				<a href='/cgi-bin/dhcp.cgi' style='color:white'><b>@{[ _('LAN') ]}</b></a>
			</td>
			<td style='width:30%; text-align:center;'>$netsettings{'GREEN_ADDRESS'}/$sub</td>
			<td style='width:45%; text-align:center;'>
END
		if ( $proxysettings{'ENABLE'} eq 'on' ) {
			print _('Proxy On');
			if ( $proxysettings{'TRANSPARENT'} eq 'on' ) { print " (transparent)"; }
		}	else { print _('Proxy Off');  }
		print '</td>';
		print '</tr>';
	}
if (&Network::is_zone_available("blue")) {
		my $sub=&Network::convert_netmask2prefix($netsettings{'BLUE_NETMASK'});
		print <<END;
		<tr>
			<td style='width:25%; text-align:center; background-color:$Header::colourblue;'>
				<a href='/cgi-bin/wireless.cgi' style='color:white'><b>@{[ _('Wireless') ]}</b></a>
			</td>
			<td style='width:30%; text-align:center;'>$netsettings{'BLUE_ADDRESS'}/$sub
			<td style='width:45%; text-align:center;'>
END
		if ( $proxysettings{'ENABLE_BLUE'} eq 'on' ) {
			print _('Proxy On');
			if ( $proxysettings{'TRANSPARENT_BLUE'} eq 'on' ) { print " (transparent)"; }
		}	else { print _('Proxy Off');  }
		print '</td>';
		print '</tr>';
	}
if (&Network::is_zone_available("orange")) {
		my $sub=&Network::convert_netmask2prefix($netsettings{'ORANGE_NETMASK'});
		print <<END;
		<tr>
			<td style='width:25%; text-align:center; background-color:$Header::colourorange;'>
				<a href='/cgi-bin/firewall.cgi' style='color:white'><b>@{[ _('DMZ') ]}</b></a>
			</td>
			<td style='width:30%; text-align:center;'>$netsettings{'ORANGE_ADDRESS'}/$sub</td>
			<td style='width:45%; text-align:center; color:$Header::colourgreen;'>@{[ _('Online') ]}</td>
		</tr>
END
	}
#check if IPSEC is running
if ( $vpnsettings{'ENABLED'} eq 'on' || $vpnsettings{'ENABLED_BLUE'} eq 'on' ) {
print<<END;
		<tr>
			<td style='width:25%; text-align:center; background-color:$Header::colourvpn;'>
				<a href='/cgi-bin/vpnmain.cgi' style='color:white'><b>@{[ _('IPsec') ]}</b></a>
			</td>
			<td style='width:30%; text-align:center;'></td>
			<td style='width:45%; text-align:center; color:$Header::colourgreen;'>@{[ _('Online') ]}</td>
		</tr>
END
}

#check if OpenVPN is running
my %confighash=();
&General::readhash("${General::swroot}/ovpn/settings", \%confighash);

if (($confighash{'ENABLED'} eq "on") ||
    ($confighash{'ENABLED_BLUE'} eq "on") ||
    ($confighash{'ENABLED_ORANGE'} eq "on")) {
	my ($ovpnip,$sub) = split("/",$confighash{'DOVPN_SUBNET'});
	$sub=&Network::get_prefix($confighash{'DOVPN_SUBNET'});
	$ovpnip="$ovpnip/$sub";
print <<END;
	<tr>
		<td style='width:25%; text-align:center; background-color:$Header::colourovpn;'>
			<a href='/cgi-bin/ovpnmain.cgi' style='color:white'><b>OpenVPN</b></a>
		</td>
		<td style='width:30%; text-align:center;'>$ovpnip</td>
		<td style='width:45%; text-align:center; color:$Header::colourgreen;'>@{[ _('Online') ]}</td>
	</tr>
END
}

# Show WireGuard status
if (&Wireguard::is_enabled()) {
	my $network = $Wireguard::settings{'CLIENT_POOL'};

	print<<END;
		<tr>
			<td style='width:25%; text-align:center; background-color:$Header::colourwg;'>
				<a href='/cgi-bin/wireguard.cgi' style='color:white'><b>@{[ _('WireGuard') ]}</b></a>
			</td>
			<td style='width:30%; text-align:center;'>$network</td>
			<td style='width:45%; text-align:center; color:$Header::colourgreen;'>@{[ _('Online') ]}</td>
		</tr>
END
}

print"</table>";
&Header::closesection();

#Check if there are any vpns configured (ipsec and openvpn)
foreach my $key (sort { ncmp($vpnconfig{$a}[1],$vpnconfig{$b}[1]) } keys %vpnconfig) {
	if ($vpnconfig{$key}[0] eq 'on' && $vpnconfig{$key}[3] ne 'host'){
		$showipsec=1;
		$showbox=1;
		last;
	}
}
&General::readhasharray("${General::swroot}/ovpn/ovpnconfig", \%ovpnconfig);
foreach my $dkey (sort { ncmp($ovpnconfig{$a}[1],$ovpnconfig{$b}[1])} keys %ovpnconfig) {
	if (($ovpnconfig{$dkey}[3] eq 'net') && (-e "/var/run/$ovpnconfig{$dkey}[1]n2n.pid")){
		$showbox=1;
		$showovpn=1;
		last;
	}
}

if ($showbox){
# Start of Box wich contains all vpn connections
	&Header::opensection();

	#show ipsec connectiontable
	if ( $showipsec ) {
		my $ipsecip = $vpnsettings{'VPN_IP'};
		my @status = `/usr/local/bin/ipsecctrl I`;
		my %confighash = ();
		my $id = 0;
		my $gif;
		my $col="";
		my $count=0;
		print <<END;
		<table class='tbl'>
		<tr>
			<th style='width:40%;'>@{[ _('IPsec Network') ]}</th>
			<th style='width:30%;'>@{[ _('IP Address') ]}</th>
			<th style='width:30%;'>@{[ _('Status') ]}</th>
		</tr>
END
		foreach my $key (sort { uc($vpnconfig{$a}[1]) cmp uc($vpnconfig{$b}[1]) } keys %vpnconfig) {
			if ($vpnconfig{$key}[0] eq 'on' && $vpnconfig{$key}[3] ne 'host') {
				$count++;

				my @n = ();

				my @networks = split(/\|/, $vpnconfig{$key}[11]);
				foreach my $network (@networks) {
					my ($vpnip, $vpnsub) = split("/", $network);
					$vpnsub = &Network::convert_netmask2prefix($vpnsub) || $vpnsub;
					push(@n, "$vpnip/$vpnsub");
				}

				if ($count % 2){
					$col = $color{'color22'};
				}else{
					$col = $color{'color20'};
				}
				print "<tr>";
				print "<td style='text-align:left; color:white; background-color:$Header::colourvpn;'>$vpnconfig{$key}[1]</td>";
				print "<td style='text-align:center; background-color:$col'>" . join("<br>", @n) . "</td>";

				my $activecolor = $Header::colourred;
				my $activestatus = _('DISCONNECTED');
				if ($vpnconfig{$key}[33] eq "add") {
					$activecolor = ${Header::colourorange};
					$activestatus = _('WAITING');
				}
				if ($vpnconfig{$key}[0] eq 'off') {
					$activecolor = $Header::colourblue;
					$activestatus = _('DISCONNECTED');
				} else {
					foreach my $line (@status) {
						if (($line =~ /\"$vpnconfig{$key}[1]\".*IPsec SA established/) || ($line =~/$vpnconfig{$key}[1]\{.*INSTALLED/ )){
							$activecolor = $Header::colourgreen;
							$activestatus = _('CONNECTED');
							last;
						} elsif ($line =~ /$vpnconfig{$key}[1]\[.*CONNECTING/) {
							$activecolor = $Header::colourorange;
							$activestatus = _('CONNECTING');
						} elsif ($line =~ /$vpnconfig{$key}[1]\{.*ROUTED/) {
							$activecolor = $Header::colourorange;
							$activestatus = _('ON-DEMAND');
						}
					}
				}
				print "<td style='text-align:center; color:white; background-color:$activecolor;'><b>$activestatus</b></td>";
				print "</tr>";
			}
		}
		print "</table>";
	}

	# Check if there is any OpenVPN connection configured.
	if ( $showovpn ){
		print <<END;
		<br/>
		<table class='tbl'>
		<tr>
			<th style='width:40%;'>@{[ _('OpenVPN Networks') ]}</th>
			<th style='width:30%;'>@{[ _('IP Address') ]}</th>
			<th style='width:30%;'>@{[ _('Status') ]}</th>
END

		# Check if the OpenVPN server for Road Warrior Connections is running and display status information.
		my $active;
		my $count=0;
		# Print the OpenVPN N2N connection status.
		if ( -d "${General::swroot}/ovpn/n2nconf") {
			my $col="";
			foreach my $dkey (sort { ncmp ($ovpnconfig{$a}[1],$ovpnconfig{$b}[1])} keys %ovpnconfig) {
				if (($ovpnconfig{$dkey}[3] eq 'net') && (-e "/var/run/$ovpnconfig{$dkey}[1]n2n.pid")){
					$count++;
					my $display = _('DISCONNECTED');
					my $display_colour = $Header::colourred;
					if (&OpenVPN::n2n_status($ovpnconfig{$dkey}[1]) eq "CONNECTED") {
						$display_colour = $Header::colourgreen;
						$display = _('CONNECTED');
					}
					if ($count %2){
						$col = $color{'color22'};
					}else{
						$col = $color{'color20'};
					}
					$active='off';
					#make cidr from ip
					my ($vpnip,$vpnsub) = split("/",$ovpnconfig{$dkey}[11]);
					my $vpnsub=&Network::get_prefix($ovpnconfig{$dkey}[11]);
					my $vpnip="$vpnip/$vpnsub";
					print <<END;
					<tr>
						<td style='text-align:left; color:white; background-color:$Header::colourovpn;'>$ovpnconfig{$dkey}[1]</td>
						<td style='text-align:center; background-color:$col'>$vpnip</td>
						<td style='text-align:center; color:white; background-color:$display_colour' ><b>$display</b></td>
					</tr>
END
				}
			}
		}
		if ($active ne 'off'){
			print "<tr><td colspan='3' style='text-align:center;'>@{[ _('No Active OpenVPN Connections') ]}</td></tr>";
		}
		print"</table>";
	}

	&Header::closesection();
}

my @warnings = ();

# Fireinfo
if ( ! -e "/var/ipfire/main/send_profile") {
	push(@warnings, "<a href='fireinfo.cgi'>@{[ _('Please enable the fireinfo service.') ]}</a>");
}

# Diskspace usage warning
my @temp=();
my $temp2=();
my @df = `/bin/df -B M -P -x rootfs`;
foreach my $line (@df) {
	next if $line =~ m/^Filesystem/;
	next if $line =~ m/^efivarfs/;
	if ($line =~ m/root/ ) {
		$line =~ m/^.* (\d+)M.*$/;
		@temp = split(/ +/,$line);
		if ($1<5) {
			# available:plain value in MB, and not %used as 10% is too much to waste on small disk
			# and root size should not vary during time
			push(@warnings, sprintf(_('Filesystem Full: %s <b>Free=%s</b>'), $temp[0], "$1M"));
		}

	} else {
		# $line =~ m/^.* (\d+)m.*$/;
		$line =~ m/^.* (\d+)\%.*$/;
		if ($1>90) {
			@temp = split(/ /,$line);
			$temp2=int(100-$1);
			push(@warnings, sprintf(_('Filesystem Full: %s <b>Free=%s</b>'), $temp[0], "$temp2%"));
		}
	}
}

# S.M.A.R.T. health warning
foreach my $file (glob("/var/run/smartctl_out_hddtemp-*")) {
	my ($disk) = ($file =~ m/^[^-]*-([^-]*)/);

	open(my $fh, "<", $file) or next;
	if (grep { /SAVE ALL DATA/ } <$fh>) {
		push(@warnings, sprintf(_('Device: %s reports S.M.A.R.T. error'), "/dev/$disk"));
	}
	close($fh);
}

my %coredb = &Pakfire::coredbinfo();
if (defined $coredb{'AvailableRelease'}) {
	push(@warnings, "<a href='pakfire.cgi'>@{[ sprintf(_('<strong>Notice:</strong> There is a core update from %s to %s available.'), $coredb{'Release'}, $coredb{'AvailableRelease'}) ]}</a>");
}

# Don't ask for a restart while pakfire is still running
if ( -e "/var/run/need_reboot" && !&Pakfire::is_locked() ) {
	push(@warnings, _('An Update Requires a Restart'));
}

# Show any warnings
&Header::warningbox(@warnings);

&Header::closebigbox();
&Header::closepage();

