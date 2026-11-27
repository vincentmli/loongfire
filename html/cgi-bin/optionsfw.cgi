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


my %checked =();     # Checkbox manipulations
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
&Header::openbigbox('100%', 'left', '', $errormessage);
&General::readhash($filename, \%settings);
if ($errormessage) {
        &Header::openbox('100%', 'left', _('Warning Messages'));
        print "<font color='red'>$errormessage&nbsp;</font>";
        &Header::closebox();
}

# Set new defaults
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

$checked{'DROPNEWNOTSYN'}{'off'} = '';
$checked{'DROPNEWNOTSYN'}{'on'} = '';
$checked{'DROPNEWNOTSYN'}{$settings{'DROPNEWNOTSYN'}} = "checked='checked'";
$checked{'DROPINPUT'}{'off'} = '';
$checked{'DROPINPUT'}{'on'} = '';
$checked{'DROPINPUT'}{$settings{'DROPINPUT'}} = "checked='checked'";
$checked{'DROPFORWARD'}{'off'} = '';
$checked{'DROPFORWARD'}{'on'} = '';
$checked{'DROPFORWARD'}{$settings{'DROPFORWARD'}} = "checked='checked'";
$checked{'DROPOUTGOING'}{'off'} = '';
$checked{'DROPOUTGOING'}{'on'} = '';
$checked{'DROPOUTGOING'}{$settings{'DROPOUTGOING'}} = "checked='checked'";
$checked{'DROPPORTSCAN'}{'off'} = '';
$checked{'DROPPORTSCAN'}{'on'} = '';
$checked{'DROPPORTSCAN'}{$settings{'DROPPORTSCAN'}} = "checked='checked'";
$checked{'DROPWIRELESSINPUT'}{'off'} = '';
$checked{'DROPWIRELESSINPUT'}{'on'} = '';
$checked{'DROPWIRELESSINPUT'}{$settings{'DROPWIRELESSINPUT'}} = "checked='checked'";
$checked{'DROPWIRELESSFORWARD'}{'off'} = '';
$checked{'DROPWIRELESSFORWARD'}{'on'} = '';
$checked{'DROPWIRELESSFORWARD'}{$settings{'DROPWIRELESSFORWARD'}} = "checked='checked'";
$checked{'DROPSPOOFEDMARTIAN'}{'off'} = '';
$checked{'DROPSPOOFEDMARTIAN'}{'on'} = '';
$checked{'DROPSPOOFEDMARTIAN'}{$settings{'DROPSPOOFEDMARTIAN'}} = "checked='checked'";
$checked{'DROPHOSTILE'}{'off'} = '';
$checked{'DROPHOSTILE'}{'on'} = '';
$checked{'DROPHOSTILE'}{$settings{'DROPHOSTILE'}} = "checked='checked'";
$checked{'LOGDROPHOSTILEIN'}{'off'} = '';
$checked{'LOGDROPHOSTILEIN'}{'on'} = '';
$checked{'LOGDROPHOSTILEIN'}{$settings{'LOGDROPHOSTILEIN'}} = "checked='checked'";
$checked{'LOGDROPHOSTILEOUT'}{'off'} = '';
$checked{'LOGDROPHOSTILEOUT'}{'on'} = '';
$checked{'LOGDROPHOSTILEOUT'}{$settings{'LOGDROPHOSTILEOUT'}} = "checked='checked'";
$checked{'LOGDROPCTINVALID'}{'off'} = '';
$checked{'LOGDROPCTINVALID'}{'on'} = '';
$checked{'LOGDROPCTINVALID'}{$settings{'LOGDROPCTINVALID'}} = "checked='checked'";
$checked{'DROPPROXY'}{'off'} = '';
$checked{'DROPPROXY'}{'on'} = '';
$checked{'DROPPROXY'}{$settings{'DROPPROXY'}} = "checked='checked'";
$checked{'DROPSAMBA'}{'off'} = '';
$checked{'DROPSAMBA'}{'on'} = '';
$checked{'DROPSAMBA'}{$settings{'DROPSAMBA'}} = "checked='checked'";
$checked{'SHOWCOLORS'}{'off'} = '';
$checked{'SHOWCOLORS'}{'on'} = '';
$checked{'SHOWCOLORS'}{$settings{'SHOWCOLORS'}} = "checked='checked'";
$checked{'SHOWREMARK'}{'off'} = '';
$checked{'SHOWREMARK'}{'on'} = '';
$checked{'SHOWREMARK'}{$settings{'SHOWREMARK'}} = "checked='checked'";
$checked{'SHOWTABLES'}{'off'} = '';
$checked{'SHOWTABLES'}{'on'} = '';
$checked{'SHOWTABLES'}{$settings{'SHOWTABLES'}} = "checked='checked'";
$checked{'SHOWDROPDOWN'}{'off'} = '';
$checked{'SHOWDROPDOWN'}{'on'} = '';
$checked{'SHOWDROPDOWN'}{$settings{'SHOWDROPDOWN'}} = "checked='checked'";
$selected{'FWPOLICY'}{$settings{'FWPOLICY'}}= 'selected';
$selected{'FWPOLICY1'}{$settings{'FWPOLICY1'}}= 'selected';
$selected{'FWPOLICY2'}{$settings{'FWPOLICY2'}}= 'selected';
$selected{'MASQUERADE_GREEN'}{'off'} = '';
$selected{'MASQUERADE_GREEN'}{'on'} = '';
$selected{'MASQUERADE_GREEN'}{$settings{'MASQUERADE_GREEN'}} = 'selected="selected"';
$selected{'MASQUERADE_ORANGE'}{'off'} = '';
$selected{'MASQUERADE_ORANGE'}{'on'} = '';
$selected{'MASQUERADE_ORANGE'}{$settings{'MASQUERADE_ORANGE'}} = 'selected="selected"';
$selected{'MASQUERADE_BLUE'}{'off'} = '';
$selected{'MASQUERADE_BLUE'}{'on'} = '';
$selected{'MASQUERADE_BLUE'}{$settings{'MASQUERADE_BLUE'}} = 'selected="selected"';
$selected{'FWBRIDGEMODE'}{'off'} = '';
$selected{'FWBRIDGEMODE'}{'on'} = '';
$selected{'FWBRIDGEMODE'}{$settings{'FWBRIDGEMODE'}} = 'selected="selected"';
$selected{'BRIDGENETFILTER'}{'off'} = '';
$selected{'BRIDGENETFILTER'}{'on'} = '';
$selected{'BRIDGENETFILTER'}{$settings{'BRIDGENETFILTER'}} = 'selected="selected"';

&Header::openbox('100%', 'center',);
print "<form method='post' action='$ENV{'SCRIPT_NAME'}'>";

print <<END;
<form method='post' action='$ENV{'SCRIPT_NAME'}'>
        <table width='95%' cellspacing='0'>
                <tr bgcolor='$color{'color20'}'>
                        <td colspan='2' align='left'><b>@{[ _('Firewall Mode') ]}</b></td>
                </tr>
                <tr>
                        <td align='left' width='60%'>@{[ _('Firewall Bridge Mode') ]}</td>
                        <td>
                                <select name='FWBRIDGEMODE'>
                                        <option value='off' $selected{'FWBRIDGEMODE'}{'off'}>@{[ _('Firewall Bridge Mode Disabled') ]}</option>
                                        <option value='on' $selected{'FWBRIDGEMODE'}{'on'}>@{[ _('Firewall Bridge Mode Enabled') ]}</option>
                                </select>
                        </td>
                </tr>
                <tr>
                        <td align='left' width='60%'>@{[ _('Firewall Bridge IP') ]}</td>
                        <td>
                                <input type='text' name='FWBRIDGEIP' value='$settings{'FWBRIDGEIP'}'/>
                        </td>
                </tr>
                <tr>
                        <td align='left' width='60%'>@{[ _('Firewall Bridge Mask') ]}</td>
                        <td>
                                <input type='text' name='FWBRIDGEMASK' value='$settings{'FWBRIDGEMASK'}'/>
                        </td>
                </tr>
                <tr>
                        <td align='left' width='60%'>@{[ _('Firewall Bridge Netfilter') ]}</td>
                        <td>
                                <select name='BRIDGENETFILTER'>
                                        <option value='off' $selected{'BRIDGENETFILTER'}{'off'}>@{[ _('Firewall Bridge Netfilter Disabled') ]}</option>
                                        <option value='on' $selected{'BRIDGENETFILTER'}{'on'}>@{[ _('Firewall Bridge Netfilter Enabled') ]}</option>
                                </select>
                        </td>
                </tr>
        </table>

	<br>

	<table width='95%' cellspacing='0'>
		<tr bgcolor='$color{'color20'}'>
			<td colspan='2' align='left'><b>@{[ _('Masquerading') ]}</b></td>
		</tr>
		<tr>
			<td align='left' width='60%'>@{[ _('Masquerade GREEN') ]}</td>
			<td>
				<select name='MASQUERADE_GREEN'>
					<option value='on' $selected{'MASQUERADE_GREEN'}{'on'}>@{[ _('Masquerading Enabled') ]}</option>
					<option value='off' $selected{'MASQUERADE_GREEN'}{'off'}>@{[ _('Masquerading Disabled') ]}</option>
				</select>
			</td>
		</tr>
END

	if (&Network::is_zone_available("orange")) {
		print <<END;
			<tr>
				<td align='left' width='60%'>@{[ _('Masquerade ORANGE') ]}</td>
				<td>
					<select name='MASQUERADE_ORANGE'>
						<option value='on' $selected{'MASQUERADE_ORANGE'}{'on'}>@{[ _('Masquerading Enabled') ]}</option>
						<option value='off' $selected{'MASQUERADE_ORANGE'}{'off'}>@{[ _('Masquerading Disabled') ]}</option>
					</select>
				</td>
			</tr>
END
	}

	if (&Network::is_zone_available("blue")) {
		print <<END;
			<tr>
				<td align='left' width='60%'>@{[ _('Masquerade BLUE') ]}</td>
				<td>
					<select name='MASQUERADE_BLUE'>
						<option value='on' $selected{'MASQUERADE_BLUE'}{'on'}>@{[ _('Masquerading Enabled') ]}</option>
						<option value='off' $selected{'MASQUERADE_BLUE'}{'off'}>@{[ _('Masquerading Disabled') ]}</option>
					</select>
				</td>
			</tr>
END
	}

	print <<END
	</table>

	<br>

<table width='95%' cellspacing='0'>
	<tr bgcolor='$color{'color20'}'>
		<td colspan='2' align='left'><b>@{[ _('Firewall Options for RED Interface') ]}</b></td>
	</tr>
	<tr>
		<td align='left' width='60%'>@{[ _('Drop packets from and to hostile networks (listed at <a href="https://www.spamhaus.org/blocklists/do-not-route-or-peer/" target="_blank">Spamhaus DROP</a>, etc.)') ]}</td>
		<td align='left'>
			@{[ _('on') ]} <input type='radio' name='DROPHOSTILE' value='on' $checked{'DROPHOSTILE'}{'on'} />/
			<input type='radio' name='DROPHOSTILE' value='off' $checked{'DROPHOSTILE'}{'off'} /> @{[ _('Off') ]}
		</td>
	</tr>
</table>
<br>

<table width='95%' cellspacing='0'>
<tr bgcolor='$color{'color20'}'><td colspan='2' align='left'><b>@{[ _('Firewall Options for BLUE Interface') ]}</b></td></tr>
<tr><td align='left' width='60%'>@{[ _('Drop all packets not addressed to proxy') ]}</td><td align='left'>@{[ _('on') ]} <input type='radio' name='DROPPROXY' value='on' $checked{'DROPPROXY'}{'on'} />/
																						<input type='radio' name='DROPPROXY' value='off' $checked{'DROPPROXY'}{'off'} /> @{[ _('Off') ]}</td></tr>
<tr><td align='left' width='60%'>@{[ _('Drop All Microsoft Ports 135,137,138,139,445,1025') ]}</td><td align='left'>@{[ _('on') ]} <input type='radio' name='DROPSAMBA' value='on' $checked{'DROPSAMBA'}{'on'} />/
																						<input type='radio' name='DROPSAMBA' value='off' $checked{'DROPSAMBA'}{'off'} /> @{[ _('Off') ]}</td></tr>
</table>
<br>

<table width='95%' cellspacing='0'>
	<tr bgcolor='$color{'color20'}'>
		<td colspan='2' align='left'><b>@{[ _('Firewall Logging') ]}</b></td>
	</tr>
	<tr>
		<td align='left' width='60%'>@{[ _('Log dropped new not SYN packets') ]}</td>
		<td align='left'>
			@{[ _('on') ]} <input type='radio' name='DROPNEWNOTSYN' value='on' $checked{'DROPNEWNOTSYN'}{'on'} />/
			<input type='radio' name='DROPNEWNOTSYN' value='off' $checked{'DROPNEWNOTSYN'}{'off'} /> @{[ _('Off') ]}
		</td>
	</tr>
	<tr>
		<td align='left' width='60%'>@{[ _('Log dropped packets classified as INVALID by connection tracking') ]}</td>
		<td align='left'>
			@{[ _('on') ]} <input type='radio' name='LOGDROPCTINVALID' value='on' $checked{'LOGDROPCTINVALID'}{'on'} />/
			<input type='radio' name='LOGDROPCTINVALID' value='off' $checked{'LOGDROPCTINVALID'}{'off'} /> @{[ _('Off') ]}
		</td>
	</tr>
	<tr>
		<td align='left' width='60%'>@{[ _('Log Dropped Input Packets') ]}</td>
		<td align='left'>
			@{[ _('on') ]} <input type='radio' name='DROPINPUT' value='on' $checked{'DROPINPUT'}{'on'} />/
			<input type='radio' name='DROPINPUT' value='off' $checked{'DROPINPUT'}{'off'} /> @{[ _('Off') ]}
		</td>
	</tr>
	<tr>
		<td align='left' width='60%'>@{[ _('Log Dropped Forward Packets') ]}</td>
		<td align='left'>
			@{[ _('on') ]} <input type='radio' name='DROPFORWARD' value='on' $checked{'DROPFORWARD'}{'on'} />/
			<input type='radio' name='DROPFORWARD' value='off' $checked{'DROPFORWARD'}{'off'} /> @{[ _('Off') ]}
		</td>
	</tr>
	<tr>
		<td align='left' width='60%'>@{[ _('Log Dropped Outgoing Packets') ]}</td>
		<td align='left'>
			@{[ _('on') ]} <input type='radio' name='DROPOUTGOING' value='on' $checked{'DROPOUTGOING'}{'on'} />/
			<input type='radio' name='DROPOUTGOING' value='off' $checked{'DROPOUTGOING'}{'off'} /> @{[ _('Off') ]}
		</td>
	</tr>
	<tr>
		<td align='left' width='60%'>@{[ _('Log Dropped Portscan Packets') ]}</td>
		<td align='left'>
			@{[ _('on') ]} <input type='radio' name='DROPPORTSCAN' value='on' $checked{'DROPPORTSCAN'}{'on'} />/
			<input type='radio' name='DROPPORTSCAN' value='off' $checked{'DROPPORTSCAN'}{'off'} /> @{[ _('Off') ]}
		</td>
	</tr>
	<tr>
		<td align='left' width='60%'>@{[ _('Log Dropped Wireless Input Packets') ]}</td>
		<td align='left'>
			@{[ _('on') ]} <input type='radio' name='DROPWIRELESSINPUT' value='on' $checked{'DROPWIRELESSINPUT'}{'on'} />/
			<input type='radio' name='DROPWIRELESSINPUT' value='off' $checked{'DROPWIRELESSINPUT'}{'off'} /> @{[ _('Off') ]}
		</td>
	</tr>
	<tr>
		<td align='left' width='60%'>@{[ _('Log Dropped Wireless Forward Packets') ]}</td>
		<td align='left'>
			@{[ _('on') ]} <input type='radio' name='DROPWIRELESSFORWARD' value='on' $checked{'DROPWIRELESSFORWARD'}{'on'} />/
			<input type='radio' name='DROPWIRELESSFORWARD' value='off' $checked{'DROPWIRELESSFORWARD'}{'off'} /> @{[ _('Off') ]}
		</td>
	</tr>
	<tr>
		<td align='left' width='60%'>@{[ _('Log Dropped Spoofed Packets and Martians') ]}</td>
		<td align='left'>
			@{[ _('on') ]} <input type='radio' name='DROPSPOOFEDMARTIAN' value='on' $checked{'DROPSPOOFEDMARTIAN'}{'on'} />/
			<input type='radio' name='DROPSPOOFEDMARTIAN' value='off' $checked{'DROPSPOOFEDMARTIAN'}{'off'} /> @{[ _('Off') ]}
		</td>
	</tr>
	<tr>
		<td align='left' width='60%'>@{[ _('Log Dropped Packets FROM Hostile Networks') ]}</td>
		<td align='left'>
			@{[ _('on') ]} <input type='radio' name='LOGDROPHOSTILEIN' value='on' $checked{'LOGDROPHOSTILEIN'}{'on'} />/
			<input type='radio' name='LOGDROPHOSTILEIN' value='off' $checked{'LOGDROPHOSTILEIN'}{'off'} /> @{[ _('Off') ]}
		</td>
	</tr>
	<tr>
		<td align='left' width='60%'>@{[ _('Log Dropped Packets TO Hostile Networks') ]}</td>
		<td align='left'>
			@{[ _('on') ]} <input type='radio' name='LOGDROPHOSTILEOUT' value='on' $checked{'LOGDROPHOSTILEOUT'}{'on'} />/
			<input type='radio' name='LOGDROPHOSTILEOUT' value='off' $checked{'LOGDROPHOSTILEOUT'}{'off'} /> @{[ _('Off') ]}
		</td>
	</tr>
</table>
<br/>

<table width='95%' cellspacing='0'>
<tr bgcolor='$color{'color20'}'><td colspan='2' align='left'><b>@{[ _('Firewall Settings') ]}</b></td></tr>
<tr><td align='left' width='60%'>@{[ _('Show Colors in Rule Table') ]}</td><td align='left'>@{[ _('on') ]} <input type='radio' name='SHOWCOLORS' value='on' $checked{'SHOWCOLORS'}{'on'} />/
																						<input type='radio' name='SHOWCOLORS' value='off' $checked{'SHOWCOLORS'}{'off'} /> @{[ _('Off') ]}</td></tr>
<tr><td align='left' width='60%'>@{[ _('Show Remarks in Rule Table') ]}</td><td align='left'>@{[ _('on') ]} <input type='radio' name='SHOWREMARK' value='on' $checked{'SHOWREMARK'}{'on'} />/
																						<input type='radio' name='SHOWREMARK' value='off' $checked{'SHOWREMARK'}{'off'} /> @{[ _('Off') ]}</td></tr>
<tr><td align='left' width='60%'>@{[ _('Show Empty Rule Tables') ]}</td><td align='left'>@{[ _('on') ]} <input type='radio' name='SHOWTABLES' value='on' $checked{'SHOWTABLES'}{'on'} />/
																						<input type='radio' name='SHOWTABLES' value='off' $checked{'SHOWTABLES'}{'off'} /> @{[ _('Off') ]}</td></tr>
<tr><td align='left' width='60%'>@{[ _('Show All Networks on Rule Creation Site') ]}</td><td align='left'>@{[ _('on') ]} <input type='radio' name='SHOWDROPDOWN' value='on' $checked{'SHOWDROPDOWN'}{'on'} />/
																						<input type='radio' name='SHOWDROPDOWN' value='off' $checked{'SHOWDROPDOWN'}{'off'} /> @{[ _('Off') ]}</td></tr>
</table>

<br />
<table width='95%' cellspacing='0'>
<tr bgcolor='$color{'color20'}'><td colspan='2' align='left'><b>@{[ _('Firewall Policy') ]}</b></td></tr>
<tr><td align='left' width='60%'>@{[ _('Default behaviour of (forward) firewall in mode "Blocked"') ]}</td><td><select name='FWPOLICY'>
<option value='DROP' $selected{'FWPOLICY'}{'DROP'}>DROP</option>
<option value='REJECT' $selected{'FWPOLICY'}{'REJECT'}>REJECT</option></select>
</td></tr>
<tr><td align='left' width='60%'>@{[ _('Default behaviour of (outgoing) firewall in mode "Blocked"') ]}</td><td><select name='FWPOLICY1'>
<option value='DROP' $selected{'FWPOLICY1'}{'DROP'}>DROP</option>
<option value='REJECT' $selected{'FWPOLICY1'}{'REJECT'}>REJECT</option></select>
</td></tr>
<tr><td align='left' width='60%'>@{[ _('Default Behaviour of (input) Firewall') ]}</td><td><select name='FWPOLICY2'>
<option value='DROP' $selected{'FWPOLICY2'}{'DROP'}>DROP</option>
<option value='REJECT' $selected{'FWPOLICY2'}{'REJECT'}>REJECT</option></select>
</td></tr>
</table>

<br />
<table width='100%' cellspacing='0'>
<tr><td align='right'><form method='post' action='$ENV{'SCRIPT_NAME'}'>
<input type='submit' name='ACTION' value='@{[ _('Save') ]}' />
</form></td></tr>
</table>
</form>
END
;
&Header::closebox();

&Header::openbox('100%', 'center', _('Default Firewall Behaviour'));
	if ($fwdfwsettings{'POLICY'} eq 'MODE1'){ $selected{'POLICY'}{'MODE1'} = 'selected'; } else { $selected{'POLICY'}{'MODE1'} = ''; }
	if ($fwdfwsettings{'POLICY'} eq 'MODE2'){ $selected{'POLICY'}{'MODE2'} = 'selected'; } else { $selected{'POLICY'}{'MODE2'} = ''; }
	if ($fwdfwsettings{'POLICY1'} eq 'MODE1'){ $selected{'POLICY1'}{'MODE1'} = 'selected'; } else { $selected{'POLICY1'}{'MODE1'} = ''; }
	if ($fwdfwsettings{'POLICY1'} eq 'MODE2'){ $selected{'POLICY1'}{'MODE2'} = 'selected'; } else { $selected{'POLICY1'}{'MODE2'} = ''; }
print <<END;
	<form method='post' action='$ENV{'SCRIPT_NAME'}'>
	<table width='100%' border='0'>
		<tr><td colspan='3' style='font-weight:bold;color:red;' align='left'>FORWARD </td></tr>
		<tr><td colspan='3' align='left'>@{[ _('Sets the default firewall behaviour for connections from local networks. You may either allow all new connections or block them by default. Connections between the local networks are also blocked in the latter mode.') ]}</td></tr>
		<tr><td colspan='3'><hr /></td></tr>
		<tr><td width='15%' align='left'>	<select name='POLICY' style="width: 100px">
		<option value='MODE1' $selected{'POLICY'}{'MODE1'}>@{[ _('Blocked') ]}</option>
		<option value='MODE2' $selected{'POLICY'}{'MODE2'}>@{[ _('Allowed') ]}</option></select>
	    <input type='submit' name='ACTION' value='@{[ _('Save') ]}' /><input type='hidden' name='defpol' value='1'></td>
END
	print "</tr></table></form>";
	print"<br><br>";
	print <<END;
	<form method='post' action='$ENV{'SCRIPT_NAME'}'>
	<table width='100%' border='0'>
		<tr><td colspan='3' style='font-weight:bold;color:red;' align='left'>OUTGOING </td></tr>
		<tr><td colspan='3' align='left'>@{[ _('Sets the default firewall behaviour for connections initiated by the firewall itself. Attention! You may lock yourself out.') ]}</td></tr>
		<tr><td colspan='3'><hr /></td></tr>
		<tr><td width='15%' align='left'>	<select name='POLICY1' style="width: 100px">
		<option value='MODE1' $selected{'POLICY1'}{'MODE1'}>@{[ _('Blocked') ]}</option>
		<option value='MODE2' $selected{'POLICY1'}{'MODE2'}>@{[ _('Allowed') ]}</option></select>
	    <input type='submit' name='ACTION' value='@{[ _('Save') ]}' /><input type='hidden' name='defpol' value='1'></td>
END
	print "</tr></table></form>";
	&Header::closebox();

&Header::closebigbox();
&Header::closepage();
