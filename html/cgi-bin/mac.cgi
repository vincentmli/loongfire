#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2007  Michael Tremer & Christian Schmidt                      #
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

my %macsettings=();
my $errormessage = '';

&Header::showhttpheaders();

&General::readhash("${General::swroot}/mac/settings", \%macsettings);

&Header::getcgihash(\%macsettings);

&Header::openpage(_('Assign MAC Address'), 1, );

&Header::openbigbox('100%', 'left', '', $errormessage);

if ($macsettings{'ACTION'} eq _('Save')) {
	$macsettings{'MAC'} =~ s/\-/:/g;
	my @mac = split(/:/,$macsettings{"MAC"});
	if ($#mac == 5) {
		foreach (@mac) {
			unless ($_ =~ /^[a-fA-F0-9]{1,2}$/) {
					$errormessage = _('MAC addresse not valid!');
					last;
			}
		}
	} else {
		$errormessage = _('MAC addresse not valid!');
	}
	$macsettings{'MAC1'} =~ s/\-/:/g;
	if ( not ($macsettings{'MAC1'} eq "" )) {
		my @mac = split(/:/,$macsettings{"MAC1"});
		if ($#mac == 5) {
			foreach (@mac) {
				unless ($_ =~ /^[a-fA-F0-9]{1,2}$/) {
						$errormessage = _('MAC addresse not valid!');
						last;
				}
			}
		} else {
			$errormessage = _('MAC addresse not valid!');
		}
	}
	$macsettings{'MAC2'} =~ s/\-/:/g;
	if ( not ($macsettings{'MAC2'} eq "" )) {
		my @mac = split(/:/,$macsettings{"MAC2"});
		if ($#mac == 5) {
			foreach (@mac) {
				unless ($_ =~ /^[a-fA-F0-9]{1,2}$/) {
						$errormessage = _('MAC addresse not valid!');
						last;
				}
			}
		} else {
			$errormessage = _('MAC addresse not valid!');
		}
	}
	if ($errormessage eq "") {
		$macsettings{'MAC'} =~ s/\:/-/g;
		$macsettings{'MAC1'} =~ s/\:/-/g;
		$macsettings{'MAC2'} =~ s/\:/-/g;
		&General::writehash("${General::swroot}/mac/settings", \%macsettings);
		&Header::openbox('100%', 'left', _('Successfully saved!'));
		print "<font class='base'>@{[ _('The MAC address has been successfully saved, but changes will only take effect after reboot or reconnection.') ]}</font>\n";
		&Header::closebox();
	}
}
if ($macsettings{'ACTION'} eq _('Reconnect')) {
	&General::system_background("/usr/local/bin/redctrl", "restart");
	&Header::openbox('100%', 'left', _('Trying to reconnect!') );
	print "<font class='base'>@{[ _('The MAC address settings are going to be saved.') ]}</font>\n";
	&Header::closebox();
}
if ($macsettings{'ACTION'} eq _('Delete') ) {
	# Empty the settings file
	open(FILE, ">${General::swroot}/mac/settings");
	close(FILE);
	&Header::openbox('100%', 'left', _('Successfully deleted!') );
	print "<font class='base'>@{[ _('The MAC address has been successfully deleted, but changes will only take effect after <strong>reboot</strong>.') ]}</font>\n";
	&Header::closebox();
}
if ($macsettings{'ACTION'} eq _('Reboot')) {
	&General::log(_('Rebooting IPFire'));
	&General::system("/usr/local/bin/ipfirereboot", "boot");
	&Header::openbox('100%', 'left', _('Rebooting IPFire') );
	print "&nbsp;&nbsp;<img src='/images/indicator.gif' /><br /><br />";
	print "<meta http-equiv='refresh' content='120;'>";
	&Header::closebox();
}

# DPC move error message to top so it is seen!
if ($errormessage) {
	&Header::openbox('100%', 'left', _('Error Messages'));
	print "<font class='base'>$errormessage&nbsp;</font>\n";
	&Header::closebox();
}

print "<form method='post' action='$ENV{'SCRIPT_NAME'}'>\n";

&Header::openbox('100%', 'left', _('MAC Address on red0'));
print <<END

<table border="0"  width='100%'>
  <tr>
    <td colspan="2"><font class='base'>@{[ _('Here you are able to change the MAC address on red0. The address must be entered in hexadecimal (0-9,a-f), a valid entry is <br />e.g. 00-01-02-0e-b8-d6 or 00:01:02:0e:b8:d6.') ]}</font></td>
  </tr>
  <tr>
    <td colspan="2">&nbsp;</td>
  </tr>
  <tr>
    <td width="25%"><font class='base'>@{[ _('new MAC address:') ]}&nbsp;<img src='/blob.gif' alt='*' /></font></td><td>
END
;
if ($macsettings{'ACTION'} eq _('Delete') ) {
print <<END
      <input type="text" name="MAC" maxlength="17" value=''/></td>
END
;
} else {
print <<END
      <input type="text" name="MAC" maxlength="17" value='$macsettings{"MAC"}'/></td>
END
;
}
print <<END
  </tr>
    <tr>
    <td>&nbsp;</td>
  </tr>
  <tr>
    <td><font class='base'>@{[ _('new MAC address 1 (vdsl-inet):') ]}&nbsp;</font></td><td>
END
;
if ($macsettings{'ACTION'} eq _('Delete') ) {
print <<END
      <input type="text" name="MAC1" maxlength="17" value=''/></td>
END
;
} else {
print <<END
      <input type="text" name="MAC1" maxlength="17" value='$macsettings{"MAC1"}'/></td>
END
;
}
print <<END
  </tr>
    <tr>
    <td>&nbsp;</td>
  </tr>
  <tr>
    <td><font class='base'>@{[ _('new MAC address 2 (vdsl-iptv):') ]}&nbsp;</font></td><td>
END
;
if ($macsettings{'ACTION'} eq _('Delete') ) {
print <<END
      <input type="text" name="MAC2" maxlength="17" value=''/></td>
END
;
} else {
print <<END
      <input type="text" name="MAC2" maxlength="17" value='$macsettings{"MAC2"}'/></td>
END
;
}

print <<END
  </tr>
    <tr>
    <td colspan="2"><br><hr /></td>
  </tr>
  <tr>
    <td align='left'><img src='/blob.gif' alt='*' />&nbsp;@{[ _('Required Field') ]}</td><div align="right"></td>
    <td align='right'>
END
;
if ($macsettings{'ACTION'} eq _('Delete') ) {
print <<END
      <input type='submit' name='ACTION' value='@{[ _('Save') ]}' />
      &nbsp;&nbsp;&nbsp;&nbsp;
      <input type='submit' name='ACTION' value='@{[ _('Delete') ]}' />
      &nbsp;&nbsp;&nbsp;&nbsp;
      <input type='submit' name='ACTION' value='@{[ _('Reboot') ]}' />
END
;
} elsif ($macsettings{'ACTION'} eq _('Save') && $errormessage eq "") {
print <<END
      <input type='submit' name='ACTION' value='@{[ _('Save') ]}' />
      &nbsp;&nbsp;&nbsp;&nbsp;
      <input type='submit' name='ACTION' value='@{[ _('Delete') ]}' />
      &nbsp;&nbsp;&nbsp;&nbsp;
      <input type='submit' name='ACTION' value='@{[ _('Reconnect') ]}' />
END
;
} elsif ($macsettings{'ACTION'} eq _('Save')) {
print <<END
      <input type='submit' name='ACTION' value='@{[ _('Save') ]}' />
END
;
} else {
print <<END
      <input type='submit' name='ACTION' value='@{[ _('Save') ]}' />
      &nbsp;&nbsp;&nbsp;&nbsp;
      <input type='submit' name='ACTION' value='@{[ _('Delete') ]}' />
END
;
}
print <<END
    </div></td>
  </tr>
</table>

END
;
&Header::closebox();

print "</form>\n";

&Header::closebigbox();

&Header::closepage();

