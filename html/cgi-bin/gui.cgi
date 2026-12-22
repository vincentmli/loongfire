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

my %cgiparams=();
my %mainsettings=();
my $errormessage='';


$cgiparams{'SPEED'} = 'off';
$cgiparams{'WINDOWWITHHOSTNAME'} = 'off';
$cgiparams{'REFRESHINDEX'} = 'off';
$cgiparams{'PPPUPDOWNBEEP'} = 'off';
$cgiparams{'THEME'} = 'auto';
$cgiparams{'ACTION'} = '';
&Header::getcgihash(\%cgiparams);

my @rules = (
	"lang" => { label => _('Select the language you wish IPFire to display in:'), type => "one_of",
		choices => [ map { $_->[0] } @Lang::locales ], required => 1, message => _('Invalid Input') },

	"THEME" => { label => _('Theme:'), type => "one_of", choices => [ "auto", "light", "dark" ],
		required => 1, message => _('Invalid Input') },

	# All other settings are checkboxes
	map { $_ => { type => "one_of", choices => [ "on", "off" ], required => 1, message => _('Invalid Input') } }
		('WINDOWWITHHOSTNAME', 'PPPUPDOWNBEEP', 'SPEED', 'REFRESHINDEX'),
);

&Header::showhttpheaders();
&General::readhash("${General::swroot}/main/settings",\%mainsettings);
if ($cgiparams{'ACTION'} eq _('Save'))
{
	my ($error) = &UI::Validate::check(\%cgiparams, \@rules);

	if ($error) {
		$errormessage = "<p>@{[ &Header::escape($error) ]}</p>";
		goto SAVE_ERROR;
	}

        # Set flag if index page is to refresh whilst ppp is up.
        # Default is NO refresh.
        if ($cgiparams{'REFRESHINDEX'} ne 'off') {
            &General::touch("${General::swroot}/main/refreshindex");
        } else {
            unlink "${General::swroot}/main/refreshindex";
        }

        # Beep on ip-up or ip-down. Default is ON.
        if ($cgiparams{'PPPUPDOWNBEEP'} ne 'on') {
            $cgiparams{'PPPUPDOWNBEEP'} = 'off';
            &General::touch("${General::swroot}/red/nobeeps");
        } else {
            unlink "${General::swroot}/red/nobeeps";
        }

        # write cgi vars to the file.
	$mainsettings{'LANGUAGE'} = "$cgiparams{'lang'}.UTF-8";
	$mainsettings{'WINDOWWITHHOSTNAME'} = $cgiparams{'WINDOWWITHHOSTNAME'};
	$mainsettings{'PPPUPDOWNBEEP'} = $cgiparams{'PPPUPDOWNBEEP'};
	$mainsettings{'SPEED'} = $cgiparams{'SPEED'};
	$mainsettings{'REFRESHINDEX'} = $cgiparams{'REFRESHINDEX'};
	$mainsettings{'THEME'} = $cgiparams{'THEME'};
	&General::writehash("${General::swroot}/main/settings", \%mainsettings);
	&Lang::reload($cgiparams{'lang'});

	# The header has read the old settings, but this page is shown with the new ones
	&General::readhash("${General::swroot}/main/settings", \%Header::settings);
	SAVE_ERROR:
} else {
	if ($mainsettings{'WINDOWWITHHOSTNAME'}) {
		$cgiparams{'WINDOWWITHHOSTNAME'} = $mainsettings{'WINDOWWITHHOSTNAME'};
	} else {
		$cgiparams{'WINDOWWITHHOSTNAME'} = 'on';
	}

	if ($mainsettings{'PPPUPDOWNBEEP'}) {
		$cgiparams{'PPPUPDOWNBEEP'} = $mainsettings{'PPPUPDOWNBEEP'};
	} else {
		$cgiparams{'PPPUPDOWNBEEP'} = 'on';
	}

	if($mainsettings{'REFRESHINDEX'}) {
		$cgiparams{'REFRESHINDEX'} = $mainsettings{'REFRESHINDEX'};
	} else {
		$cgiparams{'REFRESHINDEX'} = 'off';
	}
	if($mainsettings{'SPEED'}) {
		$cgiparams{'SPEED'} = $mainsettings{'SPEED'};
	} else {
	# if var is not defined it will be set to on because after installation var
	# is not set and the speedmeter should be displayed, it can only be deactivated
	# by manually setting the var to off
		$cgiparams{'SPEED'} = 'on';
	}

	$cgiparams{'THEME'} = $mainsettings{'THEME'} || 'auto';
}

# Default settings
if ($cgiparams{'ACTION'} eq _('Restore Defaults'))
{
	$cgiparams{'WINDOWWITHHOSTNAME'} = 'on';
	$cgiparams{'PPPUPDOWNBEEP'} = 'on';
	$cgiparams{'REFRESHINDEX'} = 'off';
	$cgiparams{'SPEED'} = 'on';
}

&Header::openpage(_('GUI Settings'), 1, '');

&Header::errorbox($errormessage);

&Header::openbox('100%', 'left', '');

# Older versions have only stored the language (e.g. de)
my ($locale) = split(/\./, &Lang::FindLocale($mainsettings{'LANGUAGE'}));

# After an error the form shows the language that has been selected
$locale = $cgiparams{'lang'} if ($errormessage);

my $form = UI::Form->new(values => \%cgiparams, title => _('Display'), rules => \@rules);

$form->checkbox("WINDOWWITHHOSTNAME", _('Display Hostname in Window Title'));
$form->checkbox("REFRESHINDEX", _('Refresh the Home Page Every 30 Seconds'));
$form->checkbox("SPEED", _('Show the Speed of the Internet Connection'));
$form->select("lang", _('Select the language you wish IPFire to display in:'),
	selected => $locale,
	options  => [ map { [ $_->[0], "$_->[1] ($_->[2])" ] } @Lang::locales ],
);
$form->select("THEME", _('Theme:'), options => [
	[ "auto",  _('Automatic (as set in the browser)') ],
	[ "light", _('Light') ],
	[ "dark",  _('Dark') ],
]);

$form->section(_('Sound'));

$form->checkbox("PPPUPDOWNBEEP", _('Beep When IPFire Connects or Disconnects'));

$form->submit(_('Restore Defaults'));
$form->submit(_('Save'));

print $form->render();

&Header::closebox();
&Header::closepage();



