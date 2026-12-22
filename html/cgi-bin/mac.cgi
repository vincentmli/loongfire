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

use UI::Form;
use UI::Validate;

my %macsettings=();
my $errormessage = '';

&Header::showhttpheaders();

&General::readhash("${General::swroot}/mac/settings", \%macsettings);

&Header::getcgihash(\%macsettings);

# The other MAC addresses are optional
my @rules = (
	"MAC"  => { label => _('MAC Address'), type => "mac", required => 1,
		message => _('This is not a valid MAC address. It has six pairs of the digits 0-9 and the letters a-f, like 00:01:02:0e:b8:d6 or 00-01-02-0e-b8-d6.') },
	"MAC1" => { label => _('MAC Address for VDSL Internet'), type => "mac",
		message => _('This is not a valid MAC address. It has six pairs of the digits 0-9 and the letters a-f, like 00:01:02:0e:b8:d6 or 00-01-02-0e-b8-d6.') },
	"MAC2" => { label => _('MAC Address for VDSL TV'), type => "mac",
		message => _('This is not a valid MAC address. It has six pairs of the digits 0-9 and the letters a-f, like 00:01:02:0e:b8:d6 or 00-01-02-0e-b8-d6.') },
);

&Header::openpage(_('Assign MAC Address'), 1, );


if ($macsettings{'ACTION'} eq _('Save')) {
	foreach my $key ("MAC", "MAC1", "MAC2") {
		$macsettings{$key} =~ s/\-/:/g;
	}

	$errormessage = (&UI::Validate::check(\%macsettings, \@rules))[0] // "";

	if ($errormessage eq "") {
		$macsettings{'MAC'} =~ s/\:/-/g;
		$macsettings{'MAC1'} =~ s/\:/-/g;
		$macsettings{'MAC2'} =~ s/\:/-/g;

		# Only save the MAC addresses, because the file is read into the
		# environment of the red initscript (after the network settings)
		my %savedsettings = (
			'MAC'  => $macsettings{'MAC'},
			'MAC1' => $macsettings{'MAC1'},
			'MAC2' => $macsettings{'MAC2'},
		);
		&General::writehash("${General::swroot}/mac/settings", \%savedsettings);
		&Header::openbox('100%', 'left', _('MAC Address Saved'));
		print "<p>@{[ _('The MAC address has been saved. It will be used after the connection has been reconnected or the system has been restarted.') ]}</p>\n";
		&Header::closebox();
	}
}
if ($macsettings{'ACTION'} eq _('Reconnect')) {
	&General::system_background("/usr/local/bin/redctrl", "restart");
	&Header::openbox('100%', 'left', _('Reconnecting') );
	print "<p>@{[ _('The connection is being restarted with the new MAC address.') ]}</p>\n";
	&Header::closebox();
}
if ($macsettings{'ACTION'} eq _('Delete') ) {
	# Empty the settings file
	&General::write_file("${General::swroot}/mac/settings");
	&Header::openbox('100%', 'left', _('MAC Address Removed') );
	print "<p>@{[ _('The MAC address has been removed. The network card will use its own address again after the system has been restarted.') ]}</p>\n";
	&Header::closebox();
}
if ($macsettings{'ACTION'} eq _('Reboot')) {
	&General::log(_('Rebooting IPFire'));
	&General::system("/usr/local/bin/ipfirereboot", "boot");
	&Header::openbox('100%', 'left', _('Rebooting IPFire') );
	print "<p>" . &Header::icon("busy") . "</p>\n";
	print "<meta http-equiv='refresh' content='120;'>";
	&Header::closebox();
}

# DPC move error message to top so it is seen!
&Header::errorbox($errormessage);

&Header::openbox('100%', 'left', _('MAC Address of the RED Interface'));

# Show empty fields after the addresses have been deleted
my $form = UI::Form->new(values => ($macsettings{'ACTION'} eq _('Delete')) ? {} : \%macsettings,
	rules => \@rules);

$form->row(undef, &Header::escape(_('Some internet providers only accept a device that they know. Here you can set the MAC address that the RED interface uses, for example the one of the router that you have replaced.')));

$form->text("MAC", _('MAC Address'), maxlength => 17,
	help => _('The new address of the RED interface.'));
$form->text("MAC1", _('MAC Address for VDSL Internet'), maxlength => 17,
	help => _('Optional. Only for VDSL connections that need a different address for the internet connection.'));
$form->text("MAC2", _('MAC Address for VDSL TV'), maxlength => 17,
	help => _('Optional. Only for VDSL connections that need a different address for television (IPTV).'));

$form->submit(_('Save'));

if ($macsettings{'ACTION'} eq _('Delete') ) {
	$form->submit(_('Delete'), formnovalidate => 1);
	$form->submit(_('Reboot'), formnovalidate => 1);
} elsif ($macsettings{'ACTION'} eq _('Save') && $errormessage eq "") {
	$form->submit(_('Delete'), formnovalidate => 1);
	$form->submit(_('Reconnect'), formnovalidate => 1);
} elsif ($macsettings{'ACTION'} ne _('Save')) {
	$form->submit(_('Delete'), formnovalidate => 1);
}

print $form->render();

&Header::closebox();


&Header::closepage();

