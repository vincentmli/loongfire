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
use File::Copy ();

# enable only the following on debugging purpose
#use warnings;
#use CGI::Carp 'fatalsToBrowser';

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";

use UI::Form;
use UI::Validate;

my %modemsettings=();
my $errormessage = '';

&Header::showhttpheaders();

$modemsettings{'ACTION'} = '';
$modemsettings{'VALID'} = '';

&Header::getcgihash(\%modemsettings);

my @rules = (
	"TIMEOUT" => { label => _('Connect Timeout:'), type => "number", required => 1,
		message => _('Timeout must be a number.') },
);

if ($modemsettings{'ACTION'} eq _('Save'))
{
	$errormessage = (&UI::Validate::check(\%modemsettings, \@rules))[0] // "";
	goto ERROR if ($errormessage);

	# The AT commands are passed to chat in single quotes
	foreach my $key ("INIT", "HANGUP", "SPEAKER_ON", "SPEAKER_OFF", "TONE_DIAL", "PULSE_DIAL") {
		if ($modemsettings{$key} =~ /['\r\n]/) {
			$errormessage = _('Invalid Input');
			&UI::Validate::mark($key);
			goto ERROR;
		}
	}
ERROR:
        if ($errormessage) {
                $modemsettings{'VALID'} = 'no'; }
        else {
                $modemsettings{'VALID'} = 'yes';

		&General::writehash("${General::swroot}/modem/settings", \%modemsettings);
	}
}

if ($modemsettings{'ACTION'} eq _('Restore Defaults'))
{
	File::Copy::copy("${General::swroot}/modem/defaults", "${General::swroot}/modem/settings");
}

# After an error the form shows what has been entered
&General::readhash("${General::swroot}/modem/settings", \%modemsettings)
	unless ($errormessage);

&Header::openpage(_('Modem Configuration'), 1, '');


&Header::errorbox($errormessage);

&Header::openbox('100%', 'left', _('Modem Configuration'));

my $form = UI::Form->new(values => \%modemsettings, rules => \@rules);

$form->text("INIT", _('Init:'));
$form->text("HANGUP", _('Hangup:'));
$form->text("SPEAKER_ON", _('Speaker On:'));
$form->text("SPEAKER_OFF", _('Speaker Off:'));
$form->text("TONE_DIAL", _('Tone Dial:'));
$form->text("PULSE_DIAL", _('Pulse Dial:'));
$form->text("TIMEOUT", _('Connect Timeout:'));

$form->submit(_('Restore Defaults'), formnovalidate => 1);
$form->submit(_('Save'));

print $form->render();

&Header::closebox();


&Header::closepage();
