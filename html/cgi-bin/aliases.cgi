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
#
# this cgi is base on IPCop CGI - aliases.cgi
#

# to fully troubleshot your code, uncomment diagnostics, Carp and cluck lines
#use diagnostics; # need to add the file /usr/lib/perl5/5.8.x/pods/perldiag.pod before to work
# next look at /var/log/httpd/error_log , http://www.perl.com/pub/a/2002/05/07/mod_perl.html may help
#use warnings;
use strict;
#use Carp ();
#local $SIG{__WARN__} = \&Carp::cluck;

require '/var/ipfire/general-functions.pl';	# replace /var/ipcop with /var/ipcop in case of manual install
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";
require "${General::swroot}/ids-functions.pl";
require "${General::swroot}/network-functions.pl";

use UI::Form;
use UI::Table;
use UI::Validate;

my $configfwdfw		= "${General::swroot}/firewall/config";
my $configinput		= "${General::swroot}/firewall/input";
my $configoutgoing	= "${General::swroot}/firewall/outgoing";
my %input=();
my %forward=();
my %output=();

# Files used
my $setting = "${General::swroot}/ethernet/settings";
our $datafile = "${General::swroot}/ethernet/aliases";

# Fetch the name of the main RED interface
my $RED_INTERFACE = &Network::get_red_interface();

# Fetch all RED interfaces
my @RED_INTERFACES = &Network::get_red_interfaces();

our %settings=();
#Settings1

#Settings2 for editing the multi-line list
#Must not be saved !
$settings{'IP'} = '';
$settings{'ENABLED'} = 'off';		# Every check box must be set to off
$settings{'NAME'} = '';
$settings{'INTERFACE'} = '';
my @nosaved=('IP','ENABLED','NAME','INTERFACE');	# List here ALL setting2 fields. Mandatory

$settings{'ACTION'} = '';		# add/edit/remove
$settings{'KEY1'} = '';			# point record for ACTION

#Define each field that can be used to sort columns
my $sortstring='^(IP|NAME)\z';
my $errormessage = '';
my $warnmessage = '';

&Header::showhttpheaders();

# Read needed Ipcop netsettings
my %netsettings=();
$netsettings{'SORT_ALIASES'} = 'NAME'; 	# default sort
&General::readhash($setting, \%netsettings);

#Get GUI values
&Header::getcgihash(\%settings);

# The column to sort by (never stored with the settings)
my $sort_column = delete $settings{'SORT_COLUMN'} // "";

# Load multiline data
our @current = &General::read_file($datafile, { keep_newlines => 1 });

# KEY1 is the index of an existing line in @current
if ((($settings{'ACTION'} eq _('Enable or Disable')) || ($settings{'ACTION'} eq _('Edit'))
	|| ($settings{'ACTION'} eq _('Remove')) || (($settings{'ACTION'} eq _('Add')) && ($settings{'KEY1'} ne '')))
	&& !&General::is_number($settings{'KEY1'}, 0, scalar(@current) - 1)) {
    $errormessage = _('Invalid Input');
    $settings{'ACTION'} = '';
    $settings{'KEY1'} = '';
}

#
# Check Settings1 first because they are needed before working on @current
#
# Remove if no Setting1 needed
#
if ($settings{'ACTION'} eq _('Save')) {

    #
    #Validate static Settings1 here
    #
    unless ($errormessage) {					# Everything is ok, save settings
	#map (delete ($settings{$_}) ,(@nosaved,'ACTION','KEY1'));# Must never be saved
	#&General::writehash($setting, \%settings);		# Save good settings
	#$settings{'ACTION'} = _('Save');		# Recreate  'ACTION'
	#map ($settings{$_}= '',(@nosaved,'KEY1'));		# and reinit var to empty

	# Rebuild configuration file if needed
	&BuildConfiguration;

	# Handle suricata related actions.
	&HandleSuricata();
    }

    ERROR:						# Leave the faulty field untouched
} else {
    #&General::readhash($setting, \%settings);  	# Get saved settings and reset to good if needed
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
    $temp[1] = $temp[1] eq 'on' ? 'off' : 'on';		# Toggle the field
    $temp[2] = '' if ( $temp[2] eq '' );
    @current[$settings{'KEY1'}] = join (',',@temp)."\n";
    $settings{'KEY1'} = ''; 				# End edit mode

    &General::log(_('External IP Alias Changed'));

    #Save current
    &General::write_file($datafile, @current) or die 'Unable to open aliases file.';

    # Rebuild configuration file
    &BuildConfiguration;

    # Handle Suricata related actions.
    &HandleSuricata();
}

if ($settings{'ACTION'} eq _('Add')) {
    # Validate inputs
    my @errors = &UI::Validate::check(\%settings, [
	"IP"        => { type => "ip_address", required => 1, message => "invalid ip" },
	"ENABLED"   => { type => "one_of", choices => [ "on", "off" ], required => 1, message => _('Invalid Input') },
	"INTERFACE" => { type => "one_of", choices => \@RED_INTERFACES, message => _('Invalid Input') },
    ]);
    $errormessage = $errors[-1] if (@errors);

    # Make sure we haven't duplicated an alias or RED
    my $spacer='';
    if ($settings{'IP'} eq $netsettings{'RED_ADDRESS'}) {
	$errormessage = _('Duplicate IP Address Entered') . ' (RED)';
	&UI::Validate::mark("IP");
        $spacer=" & ";
    }
    # Check the name (a hostname or an FQDN)
    my ($name_error) = &UI::Validate::check(\%settings, [
	"NAME" => { type => "hostname_or_fqdn", required => 1, zero_is_empty => 1,
		empty_message => _('Empty name.'), message => _('Invalid hostname.') },
    ]);
    $errormessage = $name_error if ($name_error);
    my $idx=0;
    foreach my $line (@current) {
        chomp ($line);
        my @temp = split (/\,/, $line);
        if ( ($settings{'KEY1'} eq '')||(($settings{'KEY1'} ne '') && ($settings{'KEY1'} != $idx))) { # update
	    if ($temp[0] eq $settings{'IP'}) {
	        $errormessage .= $spacer._('Duplicate IP Address Entered');
		&UI::Validate::mark("IP");
	        $spacer=" & ";
	    }
	    if ($temp[2] eq $settings{'NAME'} && $temp[2] ne '') {
		$errormessage .= $spacer._('That name is already being used, please choose another.');
		&UI::Validate::mark("NAME");
		$spacer=" & ";
		}
	}
	$idx++;
    }
	#Take the old name and IP address from the alias that is being edited
	if ($settings{'KEY1'} ne '') {
		my @old = split(/\,/, $current[$settings{'KEY1'}]);
		$settings{'OLDNAME'} = $old[2];
		$settings{'OLDIP'} = $old[0];
	} else {
		$settings{'OLDNAME'} = '';
		$settings{'OLDIP'} = '';
	}
	#Update firewallrules if aliasname is changed
	if (!$errormessage && $settings{'OLDNAME'} ne $settings {'NAME'}){
		&General::readhasharray("$configfwdfw", \%forward);
		&General::readhasharray("$configinput", \%input);
		&General::readhasharray("$configoutgoing", \%output);
		#Check FORWARD
		foreach my $forwardkey (sort keys %forward){
			if ($forward{$forwardkey}[29] eq $settings{'OLDNAME'}){
				$forward{$forwardkey}[29] = $settings {'NAME'};
			}
		}
		&General::writehasharray($configfwdfw, \%forward);
		#Check INPUT
		foreach my $inputkey (sort keys %input){
			if ($input{$inputkey}[6] eq $settings{'OLDNAME'}){
				$input{$inputkey}[6] = $settings {'NAME'};
			}
		}
		&General::writehasharray($configinput, \%input);
		#Check OUTPUT
		foreach my $outputkey (sort keys %output){
			if ($output{$outputkey}[4] eq $settings{'OLDNAME'}){
				$output{$outputkey}[4] = $settings {'NAME'};
			}
		}
		&General::writehasharray($configoutgoing, \%output);
		&General::firewall_config_changed;
	}
	#If Alias IP has changed, set firewall_config_changed
	if(!$errormessage && $settings{'OLDIP'} ne $settings{'IP'} && $settings{'OLDIP'}){
		&General::firewall_config_changed;
	}
    unless ($errormessage) {
	if ($settings{'KEY1'} eq '') { #add or edit ?
	    unshift (@current, "$settings{'IP'},$settings{'ENABLED'},$settings{'NAME'},$settings{'INTERFACE'}\n");
	    &General::log(_('External IP Alias Added'));
	} else {
	    @current[$settings{'KEY1'}] = "$settings{'IP'},$settings{'ENABLED'},$settings{'NAME'},$settings{'INTERFACE'}\n";
	    $settings{'KEY1'} = '';       # End edit mode
	    &General::log(_('External IP Alias Changed'));
	}

	# Sort the entries and write them to the config file
	@current = &General::sort_csv_file($datafile, \@current, [ "IP", "ENABLED", "NAME", "INTERFACE" ], $netsettings{'SORT_ALIASES'}, { "ip_column" => "IP" });

	&BuildConfiguration;			# then re-build conf which use new data

	# Handle Suricata related actions.
	&HandleSuricata();

##
## if entering data line is repetitive, choose here to not erase fields between each addition
##
	map ($settings{$_}='' ,@nosaved);	# Clear fields
    }
}

if ($settings{'ACTION'} eq _('Edit')) {
    #move out new line
    my $line = @current[$settings{'KEY1'}];	# KEY1 is the index in current
    chomp($line);
    my @temp = split(/\,/, $line);

##
## move data fields to Setting2 for edition
##
    $settings{'IP'}=$temp[0];			# Prepare the screen for editing
    $settings{'ENABLED'}=$temp[1];
    $settings{'NAME'}=$temp[2];
    $settings{'INTERFACE'}=$temp[3];
}

if ($settings{'ACTION'} eq _('Remove')) {
    splice (@current,$settings{'KEY1'},1);		# Delete line
    &General::write_file($datafile, @current) or die 'Unable to open aliases file.';
    $settings{'KEY1'} = '';				# End remove mode
    &General::log(_('External IP Alias Removed'));

    &BuildConfiguration;				# then re-build conf which use new data

    # Handle Suricata related actions.
    &HandleSuricata();
}



##  Check if sorting is asked
# If same column clicked, reverse the sort.
if ($sort_column =~ /$sortstring/ ) {
    my $newsort=$sort_column;
    my $actual=$netsettings{'SORT_ALIASES'};
    #Reverse actual sort ?
    if ($actual =~ $newsort) {
	my $Rev='';
	if ($actual !~ 'Rev') {
	    $Rev='Rev';
	}
	$newsort.=$Rev;
    }
    $netsettings{'SORT_ALIASES'}=$newsort;
    &General::writehash($setting, \%netsettings);
    @current = &General::sort_csv_file($datafile, \@current, [ "IP", "ENABLED", "NAME", "INTERFACE" ], $netsettings{'SORT_ALIASES'}, { "ip_column" => "IP" });
    $settings{'ACTION'} = 'SORT';			# Recreate  'ACTION'
}

# Default initial value
if ($settings{'ACTION'} eq '' ) { # First launch from GUI
    $settings{'ENABLED'} ='on';
}

&Header::openpage(_('External Aliases Configuration'), 1, '');

&Header::errorbox($errormessage);

unless (&General::is_one_of($netsettings{'CONFIG_TYPE'}, 1, 2, 3, 4) && ($netsettings{'RED_TYPE'} eq 'STATIC'))
{
    &Header::warningbox(_('Aliases will not be active unless your RED interface is STATIC'));
}

#
# The first box shows the list, in columns
#
my $table = UI::Table->new(
	columns => [
		{ title => _('Name'),     sort => "NAME", align => "center" },
		{ title => _('Alias IP'), sort => "IP",   align => "center" },
	],
	sorted_by => $netsettings{'SORT_ALIASES'},
);

my $key = 0;
foreach my $line (@current) {
	chomp($line);
	my @temp = split(/\,/, $line);

	my $address = $temp[0];

	if (($temp[3] // "") ne "") {
		$address .= " @ $temp[3]";
	}

	$table->add_row([ $temp[2], $address ],
		actions => [
			{ action => _('Enable or Disable'), image => (($temp[1] eq "on") ? "on" : "off"), hidden => { KEY1 => $key } },
			{ action => _('Edit'),   image => "edit",   hidden => { KEY1 => $key } },
			{ action => _('Remove'), image => "remove", hidden => { KEY1 => $key } },
		],
		highlight => ($settings{'KEY1'} eq $key),
	);

	$key++;
}

# Do not show an empty box if nothing has been configured
if ($table->rows()) {
	&Header::openbox('100%', 'left', _('Current Aliases'));
	print $table->render();
	&Header::closebox();
}

my $buttontext = _('Add');
if ($settings{'KEY1'} ne '') {
    $buttontext = _('Update');
    &Header::openbox('100%', 'left', _('Edit an Existing Alias'));
} else {
    &Header::openbox('100%', 'left', _('Add a New Alias'));
}

#Edited line number (KEY1) passed until cleared by 'save' or 'remove' or 'new sort order'
my $form = UI::Form->new(
	values => \%settings,
	hidden => {
		KEY1    => $settings{'KEY1'},
		OLDNAME => $settings{'NAME'},
		OLDIP   => $settings{'IP'},
		ACTION  => _('Add'),
	},
);

$form->checkbox("ENABLED", _('Enabled:'));
$form->text("NAME", _('Name:'), size => 32, required => 1);
$form->text("IP", _('Alias IP:'), size => 16, required => 1);

if (scalar @RED_INTERFACES >= 2) {
	# An option for each RED interface except the default one
	$form->select("INTERFACE", _('Interface:'), options => [
		[ "", _('- Default Interface -') ],
		grep { $_ ne $RED_INTERFACE } @RED_INTERFACES,
	]);
}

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
# Build the configuration file for application aliases
#
sub BuildConfiguration {
    # Restart service associated with this
    &General::system('/usr/local/bin/setaliases');

    # Reload the firewall for REDNAT rules
    &General::firewall_reload();
}

#
## Handle Suricata related actions.
#
sub HandleSuricata() {
	# Check if suricata is running.
	if(&IDS::ids_is_running()) {
		# Re-generate file which contains the HOME_NET declaration.
		&IDS::generate_home_net_file();

		# Call suricatactrl to perform a restart of suricata.
		&IDS::call_suricatactrl("restart");
	}
}
