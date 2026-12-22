#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2021  IPFire Development Team                                 #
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

my %cgiparams=();
my $death = 0;
my $rebirth = 0;

&Header::showhttpheaders();

$cgiparams{'ACTION'} = '';
&Header::getcgihash(\%cgiparams);

if ($cgiparams{'ACTION'} eq "SHUTDOWN") {
	$death = 1;
	&General::log(_('Shutting Down IPFire'));
	&General::system('/usr/local/bin/ipfirereboot', 'down');
} elsif ($cgiparams{'ACTION'} eq "REBOOT") {
	$rebirth = 1;
	&General::log(_('Rebooting IPFire'));
	&General::system('/usr/local/bin/ipfirereboot', 'boot');
} elsif ($cgiparams{'ACTION'} eq "REBOOT_FSCK") {
	$rebirth = 1;
	&General::log(_('Rebooting IPFire, forcing filesystem check'));
	&General::system('/usr/local/bin/ipfirereboot', 'bootfs');
}

if ($death == 0 && $rebirth == 0) {

	&Header::openpage(_('Shutdown Control'), 1, '');

	&Header::openbox('100%', 'left');

	print UI::Form::button_bar(
		{ label => _('Shutdown'), name => undef, hidden => { ACTION => "SHUTDOWN" } },
		{ label => _('Reboot'),   name => undef, hidden => { ACTION => "REBOOT" } },
		{ label => _('Reboot and Check the File System'), name => undef, hidden => { ACTION => "REBOOT_FSCK" } },
	);

	&Header::closebox();

} else {
	my $message='';
	my $title='';
	my $refresh = "<meta http-equiv='refresh' content='5; URL=/cgi-bin/index.cgi' />";
	if ($death) {
		$title = _('Shutting Down');
		$message = _('IPFire is shutting down now.');
	} else {
		$title = _('Rebooting');
		$message = _('IPFire is rebooting now.');
	}
	&Header::openpage($title, 0, $refresh);

	print <<END
<div class='has-text-centered'>
	<p>@{[ &Header::icon("ipfire") ]}</p>

	<h2>$message</h2>
</div>
END
	;
}

&Header::closepage();

