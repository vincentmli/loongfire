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
use UI::Table;
use UI::Validate;

# remove comment from next line to get wakeup info in seperate page
my $refresh = 'yes';
# remove comment from next line to get wakeup info as inline box
#my $refresh = '';

my $line;
my $i;

my @wol_devices = ();
#configfile
our $datafile = "/var/ipfire/wakeonlan/clients.conf";
&ReadConfig;

my %mainsettings = ();
&General::readhash("${General::swroot}/main/settings", \%mainsettings);

my %netsettings = ();
&General::readhash("${General::swroot}/ethernet/settings", \%netsettings);
my %cgiparams = ();

$cgiparams{'ACTION'} = '';    # add/edit/update/remove/wakeup
$cgiparams{'ID'} = '';        # points to record for ACTION (edit/update/remove)
$cgiparams{'CLIENT_MAC'} = '';
$cgiparams{'CLIENT_IFACE'} = '';
$cgiparams{'CLIENT_COMMENT'} = '';
&Header::getcgihash(\%cgiparams);

&Header::showhttpheaders();

my $errormessage = "";

# The rules to check a device (the last error is shown)
my $device_rules = [
  # The interface must be one of the zones that can be selected
  "CLIENT_IFACE"   => { type => "one_of", required => 1, message => _('Invalid Input'),
    choices => [ "green", grep { &Network::is_zone_available($_) } ("blue", "orange") ] },

  # The comment is the last field of a line in the configuration file
  "CLIENT_COMMENT" => { type => "pattern", pattern => qr/[^\r\n]*/, message => _('Invalid characters in remark.') },

  "CLIENT_MAC"     => { type => "mac", message => _('Invalid MAC Address') },
];

# The ID is the index of a device
if ( &General::is_one_of($cgiparams{'ACTION'}, "edit", "update", "remove", "wakeup") )
{
  if ( !&General::is_number($cgiparams{'ID'}) || $cgiparams{'ID'} > $#wol_devices )
  {
    $errormessage = _('Invalid Input');
    $cgiparams{'ACTION'} = '';
    $cgiparams{'ID'} = '';
  }
}

if ( $cgiparams{'ACTION'} eq 'add' || $cgiparams{'ACTION'} eq 'update' )
{
  $cgiparams{'CLIENT_MAC'} =~ tr/-/:/;

  my @errors = &UI::Validate::check(\%cgiparams, $device_rules);

  # Show the last error
  $errormessage = $errors[-1] if (@errors);
}

if ( $cgiparams{'ACTION'} eq 'add' )
{
  # add a device, check for valid and non-duplicate MAC
  if ( $cgiparams{'CLIENT_MAC'} eq '' )
  {
    goto ADDEXIT;
  }

  for $i ( 0 .. $#wol_devices )
  {
    if ( lc($cgiparams{'CLIENT_MAC'}) eq lc($wol_devices[$i]{'MAC'}) )
    {
      $errormessage = _('Duplicate MAC Address Entered');
      &UI::Validate::mark("CLIENT_MAC");
      goto ADDEXIT;
    }
  }

  unless ( $errormessage )
  {
    push @wol_devices, { MAC => uc($cgiparams{'CLIENT_MAC'}), IFace => $cgiparams{'CLIENT_IFACE'}, Comment => $cgiparams{'CLIENT_COMMENT'} };
    &WriteConfig;
    undef %cgiparams;
  }

ADDEXIT:
# jump here to keep cgiparams!
}

if ( $cgiparams{'ACTION'} eq 'update' )
{
  # update a device, check for valid and non-duplicate MAC
  if ( $cgiparams{'CLIENT_MAC'} eq '' )
  {
    goto UPDATEEXIT;
  }

  for $i ( 0 .. $#wol_devices )
  {
    if ( $i == $cgiparams{'ID'} ) { next; }
    if ( lc($cgiparams{'CLIENT_MAC'}) eq lc($wol_devices[$i]{'MAC'}) )
    {
      $errormessage = _('Duplicate MAC Address Entered');
      &UI::Validate::mark("CLIENT_MAC");
      goto UPDATEEXIT;
    }
  }

  unless ( $errormessage )
  {
    $wol_devices[$cgiparams{'ID'}]{'MAC'} = $cgiparams{'CLIENT_MAC'};
    $wol_devices[$cgiparams{'ID'}]{'IFace'} = $cgiparams{'CLIENT_IFACE'};
    $wol_devices[$cgiparams{'ID'}]{'Comment'} = $cgiparams{'CLIENT_COMMENT'};
    &WriteConfig;
    undef %cgiparams;
  }

UPDATEEXIT:
# jump here to keep cgiparams!
}

if ( $cgiparams{'ACTION'} eq 'remove' )
{
  # simply set MAC to empty, WriteConfig will handle the gory details
  $wol_devices[$cgiparams{'ID'}]{'MAC'} = '';
  &WriteConfig;
}

if ( ($cgiparams{'ACTION'} ne 'wakeup') || ($refresh ne 'yes') )
{
  &Header::openpage(_('Wake On LAN'), 1, '');
}

if ( $cgiparams{'ACTION'} eq 'wakeup' )
{
  # wakey wakey
  my $mac = $wol_devices[$cgiparams{'ID'}]{'MAC'};
  my $iface = uc($wol_devices[$cgiparams{'ID'}]{'IFace'}).'_DEV';
  $iface = $netsettings{"$iface"};

  undef %cgiparams;

  &General::system("/usr/sbin/etherwake", "-i", "$iface", "$mac");

  # make a box with info, 'refresh' to normal screen after 3 seconds
  if ( $refresh eq 'yes' )
  {
    &Header::openpage(_('Wake On LAN'), 1, "<meta http-equiv='refresh' content='3; url=/cgi-bin/wakeonlan.cgi'>");
  }
  &Header::openbox('100%', 'left', _('Wake On LAN'));
  print "<p>@{[ _('Magic Packet Send To:') ]} @{[ &Header::escape($mac) ]} (@{[ &Header::escape($iface) ]})</p>";
  &Header::closebox();

  if ( $refresh eq 'yes' )
  {
    &Header::closepage();
    # that's all folks
    exit;
  }
}

#print "Action: $cgiparams{'ACTION'}<br />";
#print "ID: $cgiparams{'ID'}<br />";
#print "MAC: $cgiparams{'CLIENT_MAC'}<br />";
#print "IFace: $cgiparams{'CLIENT_IFACE'}<br />";
#print "Rem: $cgiparams{'CLIENT_COMMENT'}<br />";

# some error from add / update
&Header::errorbox($errormessage);

#######################################
#
# now list already configured devivces
#
#######################################
my %iface_names = (
	'green'  => _('GREEN'),
	'blue'   => _('BLUE'),
	'orange' => _('ORANGE'),
	'red'    => _('Internet'),
);

my $table = UI::Table->new(
	columns => [
		{ title => _('MAC Address'), align => "center" },
		{ title => _('Interface'),   align => "center" },
		{ title => _('Remark') },
	],
);

for $i ( 0 .. $#wol_devices )
{
  my $wol_iface = $wol_devices[$i]{'IFace'};

  # The configured interface might (momentarily) not be available
  my $available = !( (($wol_iface eq 'blue') && ! &Network::is_zone_available("blue"))
    || (($wol_iface eq 'orange') && ! &Network::is_zone_available("orange")) );

  $table->add_row([ $wol_devices[$i]{'MAC'}, $iface_names{$wol_iface}, $wol_devices[$i]{'Comment'} ],
    actions => [
      $available ? { action => "wakeup", image => "wakeup", title => _('WakeUp'), hidden => { ID => $i } } : undef,
      { action => "edit",   image => "edit",   hidden => { ID => $i } },
      { action => "remove", image => "remove", hidden => { ID => $i } },
    ],
    highlight => ((($cgiparams{'ACTION'} eq 'edit') || ($cgiparams{'ACTION'} eq 'update')) && ($i == $cgiparams{'ID'})),
  );
}

# There is nothing to show without any devices
if ($table->rows()) {
	&Header::openbox('100%', 'left', _('Current Devices'));
	print $table->render();
	&Header::closebox();
}

my $buttontext = _('Add');
if ( $cgiparams{'ACTION'} eq 'edit' )
{
  &Header::openbox('100%', 'left', _('Edit Device'));
  $buttontext = _('Update');
  $cgiparams{'CLIENT_MAC'} = $wol_devices[$cgiparams{'ID'}]{'MAC'};
  $cgiparams{'CLIENT_IFACE'} = $wol_devices[$cgiparams{'ID'}]{'IFace'};
  $cgiparams{'CLIENT_COMMENT'} = $wol_devices[$cgiparams{'ID'}]{'Comment'};
}
elsif ( $cgiparams{'ACTION'} eq 'update' )
{
  &Header::openbox('100%', 'left', _('Edit Device'));
  $buttontext = _('Update');
}
else
{
  &Header::openbox('100%', 'left', _('Add Device'));
}

my %hidden = ( ACTION => 'add' );

if ( ($cgiparams{'ACTION'} eq 'edit') || ($cgiparams{'ACTION'} eq 'update') )
{
  %hidden = ( ID => $cgiparams{'ID'}, ACTION => 'update' );
}

my @ifaces = ( [ 'green', _('GREEN') ] );
push(@ifaces, [ 'blue', _('BLUE') ]) if (&Network::is_zone_available("blue"));
push(@ifaces, [ 'orange', _('ORANGE') ]) if (&Network::is_zone_available("orange"));

my $form = UI::Form->new(values => \%cgiparams, hidden => \%hidden, rules => $device_rules);

$form->text("CLIENT_MAC", _('MAC Address:'), required => 1);
$form->select("CLIENT_IFACE", _('Interface:'), options => \@ifaces);
$form->text("CLIENT_COMMENT", _('Remark:'));

$form->submit($buttontext, name => "SUBMIT");

if ( ($cgiparams{'ACTION'} eq 'edit') || ($cgiparams{'ACTION'} eq 'update') )
{
  # The Back button submits the empty form below to open the main page
  $form->submit(_('Back'), name => undef, form => "wakeonlan-return", formnovalidate => 1);
}

print $form->render();
print "<form method='get' action='/cgi-bin/wakeonlan.cgi' id='wakeonlan-return'></form>\n";

&Header::closebox();

&Header::closepage();

#
# load the configuration file
#
sub ReadConfig
{
  # datafileformat:
  #   ID,MAC,IFACE,,Comment
  #
  my @tmpfile = &General::read_file($datafile);

  @wol_devices = ();

  # populate devices list
  foreach $line ( @tmpfile )
  {
    my @temp = split(/\,/,$line,5);
    if ( $temp[1] eq '' ) { next; }
    unless(&Network::valid_mac($temp[1])) { next; }

    push @wol_devices, { ID => $temp[0], MAC => $temp[1], IFace => $temp[2], Comment => $temp[4] };
  }
}

#
# write the configuration file
#
sub WriteConfig
{
  my @temp;

  my @tmp_clients;

  for $i ( 0 .. $#wol_devices )
  {
    unless(&Network::valid_mac($wol_devices[$i]{'MAC'})) { next; }
    unshift (@tmp_clients, uc($wol_devices[$i]{'MAC'}).",$wol_devices[$i]{'IFace'},,$wol_devices[$i]{'Comment'}");
  }

  # sort tmp_clients on MAC
  @tmp_clients = sort ( @tmp_clients );

  my $count = 0;
  &General::write_file($datafile, map { $count++ . ",$_\n" } @tmp_clients) or die 'hosts datafile error';

  &ReadConfig;
}
