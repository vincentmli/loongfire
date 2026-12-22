#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2007-2019  IPFire Team  <info@ipfire.org>                     #
#                                                                             #
# This program is free software you can redistribute it and/or modify         #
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

# Files used
my $setting = "${General::swroot}/main/settings";
our $datafile = "${General::swroot}/main/hosts";		#(our: used in subroutine)

my %mainsettings = ();
&General::readhash("${General::swroot}/main/settings", \%mainsettings);

our %settings = ();
#Settings1
# removed

#Settings2 for editing the multi-line list
#Must not be saved !
$settings{'EN'} = '';			# reuse for dummy field in position zero
$settings{'IP'} = '';
$settings{'HOST'} = '';
$settings{'DOM'} = '';
$settings{'PTR'} = '';
my @nosaved=('EN','IP','HOST','DOM','PTR');	# List here ALL setting2 fields. Mandatory

$settings{'ACTION'} = '';		# add/edit/remove
$settings{'KEY1'} = '';			# point record for ACTION

#Define each field that can be used to sort columns
my $sortstring='^(IP|HOST|DOM)\z';
$settings{'SORT_HOSTSLIST'} = 'HOST';
my $errormessage = '';
my $warnmessage = '';

&Header::showhttpheaders();

#Get GUI values
&Header::getcgihash(\%settings);

# The column to sort by (never stored with the settings)
my $sort_column = delete $settings{'SORT_COLUMN'} // "";

# Load multiline data
our @current = &General::read_file($datafile, { keep_newlines => 1 });

# KEY1 is the index of a line in @current
if (($settings{'KEY1'} eq '' && grep { $_ eq $settings{'ACTION'} } (_('Enable or Disable'), _('Edit'), _('Remove'))) ||
    ($settings{'KEY1'} ne '' && !&General::is_number($settings{'KEY1'}, 0, $#current))) {
    $errormessage = _('Invalid key.');
    $settings{'ACTION'} = '';
    $settings{'KEY1'} = '';
}

## Settings1 Box not used...
&General::readhash("${General::swroot}/main/settings", \%settings);

# Set PTR to off if filed was not received
if ($settings{'PTR'} eq '') {
	$settings{'PTR'} = 'off';
}

## Now manipulate the multi-line list with Settings2
# Basic actions are:
#	toggle the check box
#	add/update a new line
#	begin editing a line
#	remove a line


# Toggle enable/disable field.  Field is in second position
if ($settings{'ACTION'} eq _('Enable or Disable')) {
    #move out new line
    chomp(@current[$settings{'KEY1'}]);
    my @temp = split(/\,/,@current[$settings{'KEY1'}]);

    $temp[0] = $temp[0] ne '' ? '' : 'on';		# Toggle the field
    @current[$settings{'KEY1'}] = join (',',@temp)."\n";
    $settings{'KEY1'} = ''; 				# End edit mode

    &General::log(_('Hosts Config Changed'));

    #Save current
    &General::write_file($datafile, @current) or die 'hosts datafile error';

    # Rebuild configuration file
    &BuildConfiguration;
}

my @rules = (
	"IP"   => { type => "ip_address", required => 1, message => _('Invalid Fixed IP Address') },
	"HOST" => { type => "hostname", required => 1, message => _('Invalid hostname.') },
	"DOM"  => { type => "domainname", message => _('Invalid domain name.') },

	# Checkboxes (PTR is set to off if it was not received)
	"EN"   => { type => "one_of", choices => [ "on" ], message => _('Invalid Input') },
	"PTR"  => { type => "one_of", choices => [ "on", "off" ], message => _('Invalid Input') },
);

if ($settings{'ACTION'} eq _('Add')) {
    # Validate inputs
    my @errors = &UI::Validate::check(\%settings, \@rules);
    $errormessage = $errors[-1] if (@errors);

    unless ($errormessage) {
	if ($settings{'KEY1'} eq '') { #add or edit ?
	    unshift (@current, "$settings{'EN'},$settings{'IP'},$settings{'HOST'},$settings{'DOM'},$settings{'PTR'}\n");
	    &General::log(_('Hosts Config Added'));
	} else {
	    @current[$settings{'KEY1'}] = "$settings{'EN'},$settings{'IP'},$settings{'HOST'},$settings{'DOM'},$settings{'PTR'}\n";
	    $settings{'KEY1'} = '';       # End edit mode
	    &General::log(_('Hosts Config Changed'));
	}

        # Sort the entries and write them to the config file
        @current = &General::sort_csv_file($datafile, \@current, [ "EN", "IP", "HOST", "DOM", "PTR" ], $settings{'SORT_HOSTSLIST'}, { "ip_column" => "IP" });
        &BuildConfiguration;			# then re-build new host

	#map ($settings{$_}='' ,@nosaved);	# Clear fields
    }
}

if ($settings{'ACTION'} eq _('Edit')) {
    #move out new line
    my $line = @current[$settings{'KEY1'}];	# KEY1 is the index in current
    chomp($line);
    my @temp = split(/\,/, $line);
    $settings{'EN'}=$temp[0];			# Prepare the screen for editing
    $settings{'IP'}=$temp[1];
    $settings{'HOST'}=$temp[2];
    $settings{'DOM'}=$temp[3];
    if ($temp[4] eq '') {
	$settings{'PTR'} = 'on';
    } else {
	$settings{'PTR'}=$temp[4];
    }
}

if ($settings{'ACTION'} eq _('Remove')) {
    splice (@current,$settings{'KEY1'},1);		# Delete line
    &General::write_file($datafile, @current) or die 'hosts datafile error';
    $settings{'KEY1'} = '';				# End remove mode
    &General::log(_('Hosts Config Changed'));

    &BuildConfiguration;				# then re-build conf which use new data
}



##  Check if sorting is asked
# If same column clicked, reverse the sort.
if ($sort_column =~ /$sortstring/ ) {
    my $newsort=$sort_column;
    my $actual=$settings{'SORT_HOSTSLIST'};
    #Reverse actual sort ?
    if ($actual =~ $newsort) {
	my $Rev='';
	if ($actual !~ 'Rev') {
	    $Rev='Rev';
	}
	$newsort.=$Rev;
    }
    $settings{'SORT_HOSTSLIST'}=$newsort;

    # Only change the sort order in the main settings
    my %savedsettings = ();
    &General::readhash($setting, \%savedsettings);
    $savedsettings{'SORT_HOSTSLIST'} = $newsort;
    &General::writehash($setting, \%savedsettings);
    @current = &General::sort_csv_file($datafile, \@current, [ "EN", "IP", "HOST", "DOM", "PTR" ], $settings{'SORT_HOSTSLIST'}, { "ip_column" => "IP" });
    $settings{'ACTION'} = 'SORT';			# Create an 'ACTION'
    map ($settings{$_} = '' ,@nosaved,'KEY1');		# and reinit vars to empty
}

if ($settings{'ACTION'} eq '' ) { # First launch from GUI
    # Place here default value when nothing is initialized
    $settings{'EN'} = 'on';
    $settings{'DOM'} = $settings{'DOMAINNAME'};
    $settings{'PTR'} = 'on';
}

&Header::openpage(_('Hostname'), 1, '');

&Header::errorbox($errormessage);

#
# The first box shows the list, in columns
#
# Columns headers may content a link. In this case it must be named in $sortstring
#
my $table = UI::Table->new(
	columns => [
		{ title => _('Host IP Address'), sort => "IP", align => "center" },
		{ title => _('Hostname'),        sort => "HOST", align => "center" },
		{ title => _('Domain Name'),     sort => "DOM", align => "center" },
		{ title => _('PTR'), align => "center" },
	],
	sorted_by => $settings{'SORT_HOSTSLIST'},
);

my $key = 0;
foreach my $line (@current) {
	chomp($line);
	my @temp = split(/\,/, $line);

	# The PTR is enabled unless it has been disabled
	my $ptr = ($temp[4] // '') eq 'off' ? _('No') : _('Yes');

	$table->add_row([ $temp[1], $temp[2], $temp[3], $ptr ],
		actions => [
			{ action => _('Enable or Disable'), image => ($temp[0] ne '' ? "on" : "off"), hidden => { KEY1 => $key } },
			{ action => _('Edit'),   image => "edit",   hidden => { KEY1 => $key } },
			{ action => _('Remove'), image => "remove", hidden => { KEY1 => $key } },
		],
		highlight => ($settings{'KEY1'} eq $key),
	);

	$key++;
}

# Do not show an empty box if nothing has been configured
if ($table->rows()) {
	&Header::openbox('100%', 'left', _('Current Hosts'));
	print $table->render();
	&Header::closebox();
}

#
# The second box is for editing the list
#
my $buttontext = _('Add');
if ($settings{'KEY1'} ne '') {
    $buttontext = _('Update');
    &Header::openbox('100%', 'left', _('Edit an Existing Host'));
} else {
    &Header::openbox('100%', 'left', _('Add a Host'));
}

#Edited line number (KEY1) passed until cleared by 'save' or 'remove' or 'new sort order'
my $form = UI::Form->new(values => \%settings,
	hidden => { KEY1 => $settings{'KEY1'}, ACTION => _('Add') }, rules => \@rules);

$form->checkbox("EN", _('Enabled:'), checked => ($settings{'EN'} ne ''));
$form->text("IP", _('Host IP Address:'), mark_required => 1);
$form->text("HOST", _('Hostname:'), mark_required => 1);
$form->text("DOM", _('Domain Name:'));
$form->checkbox("PTR", _('Generate PTR:'), checked => ($settings{'PTR'} ne 'off'),
	help => _('Also answer reverse DNS lookups (PTR records) for this IP address with the hostname. Disable this if the IP address is used by more than one host name, so that it resolves to one name only.'));
$form->row(undef, &Header::required() . " " . &Header::escape(_('Required Field')));

$form->submit($buttontext, name => "SUBMIT");

# The Back button submits its own form to return to the list
if ($settings{'KEY1'} ne '') {
	$form->submit_html(UI::Form->button(_('Back'), name => undef, form => "back", formnovalidate => 1));
}

print $form->render();

if ($settings{'KEY1'} ne '') {
	print "<form method='post' id='back'>@{[ &Header::csrf_field() ]}</form>\n";
}
&Header::closebox();

&Header::closepage();

## Ouf it's the end !

#
# Build the configuration file
#
sub BuildConfiguration {
    &General::system('/usr/local/bin/rebuildhosts');

    # Reload DNS
    &General::system_background("/usr/local/bin/dnsctrl", "reload");
}
