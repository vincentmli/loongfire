#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2007-2011  IPFire Team  <info@ipfire.org>                     #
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

# Files used
my $setting = "${General::swroot}/main/settings";
our $datafile = "${General::swroot}/main/routing";		#(our: used in subroutine)

my %mainsettings = ();
&General::readhash("${General::swroot}/main/settings", \%mainsettings);

our %settings = ();

$settings{'EN'} = '';			# reuse for dummy field in position zero
$settings{'IP'} = '';
$settings{'GATEWAY'} = '';
$settings{'REMARK'} = '';
my @nosaved=('EN','IP','GATEWAY','REMARK');	# List here ALL setting2 fields. Mandatory

$settings{'ACTION'} = '';		# add/edit/remove
$settings{'KEY1'} = '';			# point record for ACTION

#Define each field that can be used to sort columns
my $sortstring='^(IP|GATEWAY|REMARK)\z';
$settings{'SORT_GATEWAYLIST'} = 'GATEWAY';
my $errormessage = '';
my $warnmessage = '';

&Header::showhttpheaders();

#Get GUI values
&Header::getcgihash(\%settings);

# The column to sort by (never stored with the settings)
my $sort_column = delete $settings{'SORT_COLUMN'} // "";

###############
# DEBUG DEBUG
#&Header::openbox('100%', 'left', 'DEBUG');
#my $debugCount = 0;
#foreach my $line (sort keys %settings) {
#print "$line = $settings{$line}<br />\n";
# $debugCount++;
#}
#print "&nbsp;Count: $debugCount\n";
#&Header::closebox();
# DEBUG DEBUG
###############

# Load multiline data
our @current = &General::read_file($datafile, { keep_newlines => 1 });

## Settings1 Box not used...
&General::readhash("${General::swroot}/main/settings", \%settings);

# KEY1 is the index of an existing line in @current
if ((($settings{'ACTION'} eq _('Enable or Disable')) || ($settings{'ACTION'} eq _('Edit'))
	|| ($settings{'ACTION'} eq _('Remove')) || (($settings{'ACTION'} eq _('Add')) && ($settings{'KEY1'} ne '')))
	&& (!&General::is_number($settings{'KEY1'}) || ($settings{'KEY1'} >= scalar(@current)))) {
    $errormessage = _('Invalid Input');
    $settings{'ACTION'} = '';
    $settings{'KEY1'} = '';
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

    &General::log(_('Routing Config Changed'));

    #Save current
    &General::write_file($datafile, @current) or die 'routing datafile error';

    # Rebuild configuration file
    &BuildConfiguration;
}

my @rules = (
	"GATEWAY" => { type => "ip_address", required => 1,
		message => _('Invalid IP Address'). " - "._('Gateway IP') },
	"EN"      => { type => "one_of", choices => [ "on" ], message => _('Invalid Input') },
	# Commas and line breaks would break the routing file
	"REMARK"  => { type => "pattern", pattern => '[^,\r\n]*', message => _('Invalid characters in remark.') },
);

if ($settings{'ACTION'} eq _('Add')) {
	# Validate inputs
	if (!&Network::check_subnet($settings{'IP'})){
		$errormessage = _('Invalid IP Address')." / "._('Invalid Netmask');
		&UI::Validate::mark("IP");
	}else{
		#set networkip if not already correctly defined
		my($ip,$cidr) = split(/\//,$settings{'IP'});
		$cidr = &Network::get_prefix($settings{'IP'});
		my $netip=&Network::get_netaddress("$ip/$cidr");
		$settings{'IP'} = "$netip/$cidr";
	}

	if ($settings{'IP'} =~ /^0\.0\.0\.0/){
	$errormessage = _('Invalid IP Address')." - 0.0.0.0";
	&UI::Validate::mark("IP");
	}

	my @errors = &UI::Validate::check(\%settings, \@rules);
	$errormessage = $errors[-1] if (@errors);

	#set networkip if not already correctly defined (but keep what has been entered if it is invalid)
	if (&Network::check_subnet($settings{'IP'})) {
		my($ip,$cidr) = split(/\//,$settings{'IP'});
		my $netip=&Network::get_netaddress("$ip/$cidr");
		$settings{'IP'} = "$netip/$cidr";
	}

	#Check for already existing routing entry
	foreach my $line (@current) {
		chomp($line);				# remove newline
		my @temp=split(/\,/,$line);
		$temp[2] ='' unless defined $temp[2]; # not always populated
		$temp[3] ='' unless defined $temp[2]; # not always populated
		#Same ip already used?
		if($temp[1] eq $settings{'IP'} && $settings{'KEY1'} eq ''){
			$errormessage = _('This route is already in use.');
			&UI::Validate::mark("IP");
			last;
		}
	}

	#Is the network part of an internal network?
	my $internal = &General::check_net_internal_exact($settings{'IP'});
	if ($internal) {
		$errormessage .= $internal;
		&UI::Validate::mark("IP");
	}

    unless ($errormessage) {
	if ($settings{'KEY1'} eq '') { #add or edit ?
	    unshift (@current, "$settings{'EN'},$settings{'IP'},$settings{'GATEWAY'},$settings{'REMARK'}\n");
	    &General::log(_('Routing Config Added'));
	} else {
	    @current[$settings{'KEY1'}] = "$settings{'EN'},$settings{'IP'},$settings{'GATEWAY'},$settings{'REMARK'}\n";
	    $settings{'KEY1'} = '';       # End edit mode
	    &General::log(_('Routing Config Changed'));
	}

        # Sort the entries and write them to the config file
        @current = &General::sort_csv_file($datafile, \@current, [ "EN", "IP", "GATEWAY", "REMARK" ], $settings{'SORT_GATEWAYLIST'}, { "ip_column" => "IP" });
        &BuildConfiguration;			# then re-build routing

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
    $settings{'GATEWAY'}=$temp[2];
    $settings{'REMARK'}=$temp[3];
    &BuildConfiguration;
}

if ($settings{'ACTION'} eq _('Remove')) {
    splice (@current,$settings{'KEY1'},1);		# Delete line
    &General::write_file($datafile, @current) or die 'route datafile error';
    $settings{'KEY1'} = '';				# End remove mode
    &General::log(_('Routing Config Changed'));

    &BuildConfiguration;				# then re-build conf which use new data
}

##  Check if sorting is asked
# If same column clicked, reverse the sort.
if ($sort_column =~ /$sortstring/ ) {
    my $newsort=$sort_column;
    my $actual=$settings{'SORT_GATEWAYLIST'};
    #Reverse actual sort ?
    if ($actual =~ $newsort) {
	my $Rev='';
	if ($actual !~ 'Rev') {
	    $Rev='Rev';
	}
	$newsort.=$Rev;
    }
    $settings{'SORT_GATEWAYLIST'}=$newsort;
    map (delete ($settings{$_}) ,(@nosaved,'ACTION','KEY1'));# Must never be saved
    # Only save the sort order, but not any other values from the form
    $mainsettings{'SORT_GATEWAYLIST'}=$newsort;
    &General::writehash($setting, \%mainsettings);
    @current = &General::sort_csv_file($datafile, \@current, [ "EN", "IP", "GATEWAY", "REMARK" ], $settings{'SORT_GATEWAYLIST'}, { "ip_column" => "IP" });
    $settings{'ACTION'} = 'SORT';			# Create an 'ACTION'
    map ($settings{$_} = '' ,@nosaved,'KEY1');		# and reinit vars to empty
}

if ($settings{'ACTION'} eq '' ) { # First launch from GUI
    # Place here default value when nothing is initialized
    $settings{'EN'} = 'on';
    $settings{'GATEWAY'} = '';
    $settings{'IP'} = '';
}

&Header::openpage(_('Routing Table Entries'), 1, '');

&Header::errorbox($errormessage);

my $table = UI::Table->new(
	columns => [
		{ title => _('Host IP Address') . " / " . _('Network'), sort => "IP", align => "center" },
		{ title => _('Gateway'), sort => "GATEWAY", align => "center" },
		{ title => _('Remark'),  sort => "REMARK", align => "center" },
	],
	sorted_by => $settings{'SORT_GATEWAYLIST'},
);

my $key = 0;
foreach my $line (@current) {
	chomp($line);
	my @temp = split(/\,/, $line);

	$table->add_row([ $temp[1], $temp[2], $temp[3] ],
		actions => [
			{ action => _('Enable or Disable'), image => ($temp[0] ne '' ? "on" : "off"), hidden => { KEY1 => $key } },
			{ action => _('Edit'),   image => "edit",   hidden => { KEY1 => $key } },
			{ action => _('Remove'), image => "remove", hidden => { KEY1 => $key } },
		],
		highlight => ($settings{'KEY1'} eq $key),
	);

	$key++;
}

if ($table->rows()) {
	&Header::openbox('100%', 'left', _('Routing Table'));

	print $table->render();

	&Header::closebox();
}

my $buttontext = _('Add');
if ($settings{'KEY1'} ne '') {
    $buttontext = _('Update');
    &Header::openbox('100%', 'left', _('Edit an Existing Route'));
} else {
    &Header::openbox('100%', 'left', _('Add a Route'));
}

#Edited line number (KEY1) passed until cleared by 'save' or 'remove' or 'new sort order'
my $form = UI::Form->new(
	values => \%settings,
	hidden => { KEY1 => $settings{'KEY1'}, ACTION => _('Add') },
	rules => \@rules,
);

$form->checkbox("EN", _('Enabled:'), checked => ($settings{'EN'} ne ''));
$form->text("IP", _('Host IP Address') . " / " . _('Network:'), size => 25, required => 1,
	placeholder => "192.168.10.0/24",
	help => _('The destination: a single IP address or a network with its netmask or prefix length.'));
$form->text("GATEWAY", _('Gateway:'), size => 25,
	placeholder => "192.168.1.254",
	help => _('The IP address of the router that traffic for this destination is sent to. It must be reachable directly from this system.'));
$form->text("REMARK", _('Remark:'), size => 25,
	help => _('A note for yourself. Commas are not allowed.'));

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

my $output = join("", &General::system_output({ stderr => 0 }, "/sbin/ip", "route", "show", "table", "static"));

if ( $output != "" ) {
	&Header::openbox('100%', 'left', _('Routing Table Entries'));
	&Header::pre($output);
	&Header::closebox();
}

&Header::closepage();

## Ouf it's the end !

#
# Build the configuration file
#
sub BuildConfiguration {
    &General::system('/usr/local/bin/rebuildroutes');
}
