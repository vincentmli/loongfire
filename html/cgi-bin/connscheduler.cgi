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

require '/var/ipfire/connscheduler/lib.pl';

use UI::Form;
use UI::Table;
use UI::Validate;

my %mainsettings = ();
&General::readhash("${General::swroot}/main/settings", \%mainsettings);

my $buttontext = _('Add');
my $hiddenvalue = 'add';
my %temppppsettings=();
my @profilenames=();


#
# defaults for settings
#
my $selected_hour = '00';
my $selected_minute = '00';
my $selected_action = '';
my $selected_profile = 1;
my $selected_daystype = 'days';
my $selected_daystart = 1;
my $selected_dayend = 31;
my $selected_weekdays = 'Mon Tue Wed Thu Fri Sat Sun';
my $comment = '';

my %cgiparams = ();

# The action of a form that has been rejected (its input is shown again)
my $rejected = '';

$cgiparams{'ACTION'} = '';              # add/edit/update/remove/wakeup
$cgiparams{'ACTION_ACTION'} = '';       # CONNECT/PROFILE
$cgiparams{'ACTION_CONNECT'} = '';      # connect/disconnect/reconnect
$cgiparams{'ACTION_PROFILENR'} = 0;
$cgiparams{'ACTION_HOUR'} = '';
$cgiparams{'ACTION_MINUTE'} = '';
$cgiparams{'ACTION_DAYSTYPE'} = '';
$cgiparams{'ACTION_DAYSTART'} = 1;
$cgiparams{'ACTION_DAYEND'} = 31;
$cgiparams{'Mon'} = '';
$cgiparams{'Tue'} = '';
$cgiparams{'Wed'} = '';
$cgiparams{'Thu'} = '';
$cgiparams{'Fri'} = '';
$cgiparams{'Sat'} = '';
$cgiparams{'Sun'} = '';
$cgiparams{'ACTION_COMMENT'} = '';

&Header::getcgihash(\%cgiparams);


# read the profile names
my $i=0;
for ($i = 1; $i <= $CONNSCHED::maxprofiles; $i++)
{
  %temppppsettings = ();
  $temppppsettings{'PROFILENAME'} = _('This field may be left blank');
  &General::readhash("${General::swroot}/ppp/settings-$i", \%temppppsettings);
  $profilenames[$i] = $temppppsettings{'PROFILENAME'};
}

&Header::showhttpheaders();
&Header::openpage(_('Connection Scheduler'), 1, '');


# Found this usefull piece of code in BlockOutTraffic AddOn  8-)
#   fwrules.cgi
###############
# DEBUG DEBUG
#&Header::openbox('100%', 'left', 'DEBUG');
#my $debugCount = 0;
#foreach my $line (sort keys %cgiparams) {
#  print "$line = $cgiparams{$line}<br />\n";
#  $debugCount++;
#}
#print "&nbsp;Count: $debugCount\n";
#&Header::closebox();
# DEBUG DEBUG
###############


my $errormessage = '';

# Entries are referenced by their index in the configuration
if ( &General::is_one_of($cgiparams{'ACTION'}, 'toggle', 'edit', 'remove', 'down', 'up')
  && !&General::is_number($cgiparams{'ID'}, 0, $#CONNSCHED::config) )
{
  $errormessage = _('Invalid Input');
  $cgiparams{'ACTION'} = '';
}

if ( ($cgiparams{'ACTION'} eq 'update')
  && !&General::is_number($cgiparams{'UPDATE_ID'}, 0, $#CONNSCHED::config) )
{
  $errormessage = _('Invalid Input');
  $cgiparams{'ACTION'} = '';
}

# Only accept the values that the form offers
if ( ($cgiparams{'ACTION'} eq 'add') || ($cgiparams{'ACTION'} eq 'update') )
{
  my @errors = &UI::Validate::check(\%cgiparams, [
    "ACTION_HOUR"     => { type => "pattern", pattern => '[01][0-9]|2[0-3]', required => 1,
      message => _('Invalid Input') },
    "ACTION_MINUTE"   => { type => "pattern", pattern => '[0-5][0-9]', required => 1,
      message => _('Invalid Input') },
    "ACTION_DAYSTYPE" => { type => "one_of", choices => [ 'DAYS', 'WEEKDAYS' ], required => 1,
      message => _('Invalid Input') },
    # Line breaks would break the configuration file
    "ACTION_COMMENT"  => { type => "pattern", pattern => '[^\r\n]*', message => _('Invalid Input') },
  ]);
  $errormessage = $errors[-1] if (@errors);

  if ( $cgiparams{'ACTION_ACTION'} eq 'PROFILE' )
  {
    unless ( &General::is_number($cgiparams{'ACTION_PROFILENR'}, 1, $CONNSCHED::maxprofiles) )
    {
      $errormessage = _('Invalid Input');
      &UI::Validate::mark("ACTION_PROFILENR");
    }
  }
  elsif ( !&General::is_one_of($cgiparams{'ACTION_CONNECT'}, 'reconnect', 'dial', 'hangup', 'reboot', 'shutdown', 'ipsecstart', 'ipsecstop') )
  {
    $errormessage = _('Invalid Input');
    &UI::Validate::mark("ACTION_CONNECT");
  }

  if ( $cgiparams{'ACTION_DAYSTYPE'} eq 'DAYS' )
  {
    foreach my $key ('ACTION_DAYSTART', 'ACTION_DAYEND')
    {
      unless ( &General::is_number($cgiparams{$key}, 1, 31) )
      {
        $errormessage = _('Invalid Input');
        &UI::Validate::mark($key);
      }
    }
  }

  if ($errormessage)
  {
    $rejected = $cgiparams{'ACTION'};
    $cgiparams{'ACTION'} = '';
  }
}

&Header::errorbox($errormessage);

if ( $cgiparams{'ACTION'} eq 'toggle' )
{
  if ( $CONNSCHED::config[$cgiparams{'ID'}]{'ACTIVE'} eq 'on' )
  {
    $CONNSCHED::config[$cgiparams{'ID'}]{'ACTIVE'} = 'off';
  }
  else
  {
    $CONNSCHED::config[$cgiparams{'ID'}]{'ACTIVE'} = 'on';
  }

  &CONNSCHED::WriteConfig;
}

if ( ($cgiparams{'ACTION'} eq 'add') || ($cgiparams{'ACTION'} eq 'update') )
{
  my $l_action = $cgiparams{'ACTION_CONNECT'};
  my $l_profilenr = '';
  my $l_days = '';
  my $l_weekdays = '';

  if ( $cgiparams{'ACTION'} eq 'add' )
  {
    $i = $#CONNSCHED::config + 1;
    $CONNSCHED::config[$i]{'ACTIVE'} = 'on';
  }
  else
  {
    $i = $cgiparams{'UPDATE_ID'};
  }

  if ( $cgiparams{'ACTION_ACTION'} eq 'PROFILE')
  {
    $l_action = 'select profile';
    $l_profilenr = $cgiparams{'ACTION_PROFILENR'};
  }

  if ( $cgiparams{'ACTION_DAYSTYPE'} eq 'WEEKDAYS' )
  {
    if ( $cgiparams{'Mon'} eq 'on' ) { $l_weekdays .= 'Mon '; }
    if ( $cgiparams{'Tue'} eq 'on' ) { $l_weekdays .= 'Tue '; }
    if ( $cgiparams{'Wed'} eq 'on' ) { $l_weekdays .= 'Wed '; }
    if ( $cgiparams{'Thu'} eq 'on' ) { $l_weekdays .= 'Thu '; }
    if ( $cgiparams{'Fri'} eq 'on' ) { $l_weekdays .= 'Fri '; }
    if ( $cgiparams{'Sat'} eq 'on' ) { $l_weekdays .= 'Sat '; }
    if ( $cgiparams{'Sun'} eq 'on' ) { $l_weekdays .= 'Sun '; }
  }
  else
  {
    $l_days = "$cgiparams{'ACTION_DAYSTART'} - $cgiparams{'ACTION_DAYEND'}";
  }

  $CONNSCHED::config[$i]{'ACTION'} = $l_action;
  $CONNSCHED::config[$i]{'PROFILENR'} = $l_profilenr;
  $CONNSCHED::config[$i]{'TIME'} = "$cgiparams{'ACTION_HOUR'}:$cgiparams{'ACTION_MINUTE'}";
  $CONNSCHED::config[$i]{'DAYSTYPE'} = lc($cgiparams{'ACTION_DAYSTYPE'});
  $CONNSCHED::config[$i]{'DAYS'} = $l_days;
  $CONNSCHED::config[$i]{'WEEKDAYS'} = $l_weekdays;
  $CONNSCHED::config[$i]{'COMMENT'} = $cgiparams{'ACTION_COMMENT'};

  &CONNSCHED::WriteConfig;
}

if ( $cgiparams{'ACTION'} eq 'edit' )
{
  $i = $cgiparams{'ID'};

  $selected_hour = substr($CONNSCHED::config[$i]{'TIME'},0,2);
  $selected_minute = substr($CONNSCHED::config[$i]{'TIME'},3,2);

  if ( $CONNSCHED::config[$i]{'ACTION'} eq 'select profile' )
  {
    $selected_action = 'select profile';
    $selected_profile = $CONNSCHED::config[$i]{'PROFILENR'};
  }
  else
  {
    $selected_action = $CONNSCHED::config[$i]{'ACTION'};
  }

  if ( $CONNSCHED::config[$i]{'DAYSTYPE'} eq 'days' )
  {
    my @temp = split(/-/,$CONNSCHED::config[$i]{'DAYS'},2);

    $selected_daystart = substr($temp[0], 0, -1);
    $selected_dayend = substr($temp[1], 1);
  }
  else
  {
    $selected_daystype = 'weekdays';
    $selected_weekdays = $CONNSCHED::config[$i]{'WEEKDAYS'};
  }

  $comment = $CONNSCHED::config[$cgiparams{'ID'}]{'COMMENT'};

  $buttontext = _('Update');
  $hiddenvalue = 'update';
}

if ( $cgiparams{'ACTION'} eq 'remove' )
{
  # simply set ACTIVE to empty, WriteConfig will handle the gory details
  $CONNSCHED::config[$cgiparams{'ID'}]{'ACTIVE'} = '';
  &CONNSCHED::WriteConfig;
}
if ( ($cgiparams{'ACTION'} eq 'down') || ($cgiparams{'ACTION'} eq 'up') )
{
  my $action = @CONNSCHED::config[$cgiparams{'ID'}];
  my $newpos = 0;

  splice(@CONNSCHED::config, $cgiparams{'ID'}, 1);

  if ( ($cgiparams{'ACTION'} eq 'down') )
  {
    $newpos = $cgiparams{'ID'} + 1;
  }
  else
  {
    $newpos = $cgiparams{'ID'} - 1;
  }

  splice(@CONNSCHED::config, $newpos, 0, $action);

  &CONNSCHED::WriteConfig;
}


# After an error the input is shown again
my $selected_connect = $selected_action;
my $update_id = $cgiparams{'ID'} // "";

if ( $rejected ne '' )
{
  $selected_hour = $cgiparams{'ACTION_HOUR'};
  $selected_minute = $cgiparams{'ACTION_MINUTE'};
  $selected_action = ($cgiparams{'ACTION_ACTION'} eq 'PROFILE') ? 'select profile' : $cgiparams{'ACTION_CONNECT'};
  $selected_connect = $cgiparams{'ACTION_CONNECT'};
  $selected_profile = $cgiparams{'ACTION_PROFILENR'};
  $selected_daystype = (lc($cgiparams{'ACTION_DAYSTYPE'}) eq 'weekdays') ? 'weekdays' : 'days';
  $selected_daystart = $cgiparams{'ACTION_DAYSTART'};
  $selected_dayend = $cgiparams{'ACTION_DAYEND'};
  $selected_weekdays = join(" ", grep { $cgiparams{$_} eq 'on' } ('Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'));
  $comment = $cgiparams{'ACTION_COMMENT'};

  if ( $rejected eq 'update' )
  {
    $update_id = $cgiparams{'UPDATE_ID'};
    $buttontext = _('Update');
    $hiddenvalue = 'update';
  }
}

#
# Box with List of events
#

my %actions = (
  'reconnect'      => _('Reconnect'),
  'dial'           => _('Connect'),
  'hangup'         => _('Disconnect'),
  'reboot'         => _('Reboot', 'action'),
  'shutdown'       => _('Shutdown', 'action'),
  'ipsecstart'     => _('IPsec (re)Start'),
  'ipsecstop'      => _('IPsec Stop'),
  'select profile' => _('Select Profile'),
);

my $table = UI::Table->new(
	columns => [
		{ title => _('Time'), align => "center" },
		{ title => "" },
		{ title => _('Days') },
		{ title => _('Remark') },
	],
);

for my $id ( 0 .. $#CONNSCHED::config )
{
	my $event = $CONNSCHED::config[$id];

	$table->add_row([
		$event->{'TIME'},
		"$actions{$event->{'ACTION'}} $event->{'PROFILENR'}",
		"$event->{'DAYS'}$event->{'WEEKDAYS_PR'}",
		$event->{'COMMENT'},
	],
		actions => [
			{ action => "toggle", image => $event->{'ACTIVE'}, title => _('Enable or Disable'), hidden => { "ID" => $id } },
			{ action => "edit",   image => "edit",   hidden => { "ID" => $id } },
			{ action => "remove", image => "remove", hidden => { "ID" => $id } },
			{ action => "up",     image => "up",   hidden => { "ID" => $id } },
			{ action => "down",   image => "down", hidden => { "ID" => $id } },
		],
		highlight => (($cgiparams{'ACTION'} eq 'edit') && ($id == $cgiparams{'ID'})),
	);
}

# There is nothing to show without any actions
if ($table->rows()) {
	&Header::openbox('100%', 'left', _('Scheduled Actions'));
	print $table->render();
	&Header::closebox();
}

#
# Add / Edit Box
#

&Header::openbox('100%', 'left', _('Add Action'));

my $form = UI::Form->new(
	name   => "addevent",
	hidden => {
		ACTION    => $hiddenvalue,
		UPDATE_ID => $update_id,
	},
);

# Time
$form->group(_('Time:'), [
	{ type => "select", name => "ACTION_HOUR", value => $selected_hour,
		options => [ map { sprintf("%02d", $_) } (0 .. 23) ] },
	":",
	{ type => "select", name => "ACTION_MINUTE", value => $selected_minute,
		options => [ map { sprintf("%02d", $_ * 5) } (0 .. 11) ] },
]);

# Action
$form->radio("ACTION_ACTION", _('Action:'), value => ($selected_action eq 'select profile') ? "PROFILE" : "CONNECT",
	options => [
		[ "CONNECT", "", fields => [
			{ type => "select", name => "ACTION_CONNECT", value => $selected_connect, options => [
				[ "reconnect",  _('Reconnect') ],
				[ "dial",       _('Connect') ],
				[ "hangup",     _('Disconnect') ],
				[ "reboot",     _('Reboot', 'action') ],
				[ "shutdown",   _('Shutdown', 'action') ],
				[ "ipsecstart", _('IPsec (re)Start') ],
				[ "ipsecstop",  _('IPsec Stop') ],
			] },
		] ],
		[ "PROFILE", _('Change to Profile:'), fields => [
			{ type => "select", name => "ACTION_PROFILENR", value => int($selected_profile),
				options => [ map { [ $_, "$_. $profilenames[$_]" ] } (1 .. $CONNSCHED::maxprofiles) ] },
		] ],
	],
);

# Days
$form->radio("ACTION_DAYSTYPE", _('Days:'), value => ($selected_daystype eq 'days') ? "DAYS" : "WEEKDAYS",
	options => [
		[ "DAYS", "", fields => [
			{ type => "select", name => "ACTION_DAYSTART", value => int($selected_daystart), options => [ 1 .. 31 ] },
			"-",
			{ type => "select", name => "ACTION_DAYEND", value => int($selected_dayend), options => [ 1 .. 31 ] },
		] ],
		[ "WEEKDAYS", _('Days of the Week:'), fields => [
			map {
				my ($name, $label) = @$_;

				({ type => "break" }, { type => "checkbox", name => $name, label_after => $label,
					checked => (index($selected_weekdays, $name) != -1) });
			} (
				[ "Mon", _('Monday') ],
				[ "Tue", _('Tuesday') ],
				[ "Wed", _('Wednesday') ],
				[ "Thu", _('Thursday') ],
				[ "Fri", _('Friday') ],
				[ "Sat", _('Saturday') ],
				[ "Sun", _('Sunday') ],
			),
		] ],
	],
);

$form->text("ACTION_COMMENT", _('Remark:'), value => $comment);

$form->submit($buttontext, name => "SUBMIT");

if ( $hiddenvalue eq 'update' )
{
	# The Back button submits the empty form below to open the main page
	$form->submit(_('Back'), name => undef, form => "connscheduler-return", formnovalidate => 1);
}

print $form->render();
print "<form method='get' action='/cgi-bin/connscheduler.cgi' id='connscheduler-return'></form>\n";

&Header::closebox();

&Header::closepage();
