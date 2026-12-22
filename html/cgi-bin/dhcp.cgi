#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2007-2024  IPFire Team  <info@ipfire.org>                     #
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
use MIME::Base64;
use Time::Local;
use experimental 'smartmatch';

# enable only the following on debugging purpose
#use warnings;
#use CGI::Carp 'fatalsToBrowser';

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";

use UI::Form;
use UI::Table;
use UI::Validate;

our %dhcpsettings=();
our %netsettings=();
my %mainsettings=();
my %timesettings=();
my $setting = "${General::swroot}/dhcp/settings";
our $filename1 = "${General::swroot}/dhcp/advoptions"; 	# Field separator is TAB in this file (comma is standart)
									# because we need commas in the some data
our $filename2 = "${General::swroot}/dhcp/fixleases";
our $filename3 = "${General::swroot}/dhcp/advoptions-list";	# Describe the allowed syntax for dhcp options
my $errormessage = '';
my $warnNTPmessage = '';
my @nosaved=();

#Basic syntax allowed for new Option definition. Not implemented: RECORDS & array of RECORDS
our $OptionTypes = 'boolean|((un)?signed )?integer (8|16|32)|ip-address|text|string|encapsulate \w+|array of (ip-address|integer (8|16|32))';

&Header::showhttpheaders();
our @ITFs=('GREEN');
if (&Network::is_zone_available("blue")){push(@ITFs,'BLUE');}

#Settings1 for the first screen box
foreach my $itf (@ITFs) {
    $dhcpsettings{"ENABLE_${itf}"} = 'off';
    $dhcpsettings{"ENABLEBOOTP_${itf}"} = 'off';
    $dhcpsettings{"START_ADDR_${itf}"} = '';
    $dhcpsettings{"END_ADDR_${itf}"} = '';
    $dhcpsettings{"DOMAIN_NAME_${itf}"} = '';
    $dhcpsettings{"DEFAULT_LEASE_TIME_${itf}"} = '';
    $dhcpsettings{"MAX_LEASE_TIME_${itf}"} = '';
    $dhcpsettings{"WINS1_${itf}"} = '';
    $dhcpsettings{"WINS2_${itf}"} = '';
    $dhcpsettings{"DNS1_${itf}"} = '';
    $dhcpsettings{"DNS2_${itf}"} = '';
    $dhcpsettings{"NTP1_${itf}"} = '';
    $dhcpsettings{"NTP2_${itf}"} = '';
    $dhcpsettings{"NEXT_${itf}"} = '';
    $dhcpsettings{"FILE_${itf}"} = '';
    $dhcpsettings{"DNS_UPDATE_KEY_NAME_${itf}"} = '';
    $dhcpsettings{"DNS_UPDATE_KEY_SECRET_${itf}"} = '';
    $dhcpsettings{"DNS_UPDATE_KEY_ALGO_${itf}"} = '';
    $dhcpsettings{"DENY_KNOWN_CLIENTS_${itf}"} = 'off';
}

$dhcpsettings{'SORT_FLEASELIST'} = 'FIPADDR';
$dhcpsettings{'SORT_LEASELIST'} = 'IPADDR';

# DNS Update settings
$dhcpsettings{'DNS_UPDATE_ENABLED'} = 'off';

# Only these keys are saved, because the settings file is read into the
# environment of the dhcp initscript (after the network settings)
my %settingskeys = map { $_ => 1 } keys %dhcpsettings;

#Settings2 for editing the multi-line list
#Must not be saved with writehash !
$dhcpsettings{'FIX_MAC'} = '';
$dhcpsettings{'FIX_ADDR'} = '';
$dhcpsettings{'FIX_ENABLED'} = 'off';
$dhcpsettings{'FIX_NEXTADDR'} = '';
$dhcpsettings{'FIX_FILENAME'} = '';
$dhcpsettings{'FIX_ROOTPATH'} = '';
$dhcpsettings{'FIX_HOSTNAME'} = '';
$dhcpsettings{'FIX_REMARK'} = '';
$dhcpsettings{'ACTION'} = '';
$dhcpsettings{'KEY1'} = '';
$dhcpsettings{'KEY2'} = '';
@nosaved=('FIX_MAC','FIX_ADDR','FIX_ENABLED','FIX_NEXTADDR',
	    'FIX_FILENAME','FIX_ROOTPATH','FIX_HOSTNAME','FIX_REMARK');

$dhcpsettings{'ADVOPT_ENABLED'} = '';
$dhcpsettings{'ADVOPT_NAME'} = '';
$dhcpsettings{'ADVOPT_DATA'} = '';
unshift (@nosaved,'ADVOPT_ENABLED','ADVOPT_NAME','ADVOPT_DATA');
foreach my $itf (@ITFs) {
    $dhcpsettings{"ADVOPT_SCOPE_${itf}"} = 'off';
    unshift (@nosaved, "ADVOPT_SCOPE_${itf}");
}

# Read Ipcop settings
&General::readhash("${General::swroot}/ethernet/settings", \%netsettings);
&General::readhash("${General::swroot}/main/settings", \%mainsettings);
&General::readhash("${General::swroot}/time/settings", \%timesettings);

#Get GUI values
&Header::getcgihash(\%dhcpsettings);

# Back leaves the editor of an option or fixed lease without saving anything
if ($dhcpsettings{'SUBMIT'} eq _('Back')) {
    $dhcpsettings{'SUBMIT'} = '';
    $dhcpsettings{'ACTION'} = '';
    map ($dhcpsettings{$_} = '', @nosaved, 'KEY1', 'KEY2');
}

# The column to sort by (never stored with the settings)
my $sort_column = delete $dhcpsettings{'SORT_COLUMN'} // "";

-e $filename1 or die 'Unable to open dhcp advanced options file.';
our @current1 = &General::read_file($filename1, { keep_newlines => 1 });
# Extract OptionDefinition
foreach my $line (@current1) {
    #chomp($line);   # remove newline        #don't know why, but this remove newline in @current1 .... !
    my @temp = split(/\t/,$line);
    AddNewOptionDefinition ($temp[1] . ' ' . $temp[2]);
}

-e $filename2 or die 'Unable to open fixed leases file.';
our @current2 = &General::read_file($filename2, { keep_newlines => 1 });

# Regenerate the configuration when this script is run from the command line (e.g. by an update)
if (!defined $ENV{'REQUEST_METHOD'}) {
    &General::readhash($setting, \%dhcpsettings);
    &buildconf;
    exit 0;
}

# Read-in the file which contains the list of allowed advanced options.
-e $filename3 or die "Could not open $filename3. $!\n";
my @advoptions_list = &General::read_file($filename3, { keep_newlines => 1 });

# KEY1 and KEY2 are line numbers in the advanced options and fixed leases files
foreach my $list (['1', \@current1], ['2', \@current2]) {
    my ($n, $lines) = @$list;

    if (($dhcpsettings{"KEY$n"} eq '' && grep { $_ eq $dhcpsettings{'ACTION'} } (_('Enable or Disable').$n, _('Edit').$n, _('Remove').$n)) ||
	($dhcpsettings{"KEY$n"} ne '' && (!&General::is_number($dhcpsettings{"KEY$n"}) || $dhcpsettings{"KEY$n"} >= @$lines))) {
	$errormessage = _('Invalid key.');
	$dhcpsettings{'ACTION'} = '';
	$dhcpsettings{"KEY$n"} = '';
    }
}

# Check Settings1 first because they are needed by &buildconf
if ($dhcpsettings{'ACTION'} eq _('Save')) {
    # These are written into dhcpd.conf
    my @rules = (
	(map {
	    my $itf = $_;

	    (
		(map { $_ => { type => "one_of", choices => [ "on", "off" ], required => 1,
		    message => "DHCP on ${itf}: " . _('Invalid Input') } }
		    ("ENABLE_${itf}", "ENABLEBOOTP_${itf}", "DENY_KNOWN_CLIENTS_${itf}")),
		"DOMAIN_NAME_${itf}" => { type => "domainname",
		    message => "DHCP on ${itf}: " . _('Invalid domain name.') },
		"FILE_${itf}" => { type => "pattern", pattern => '[^"\\\\[:cntrl:]]*',
		    message => "filename on ${itf}: " . _('Invalid Input') },
		"DNS_UPDATE_KEY_NAME_${itf}" => { type => "pattern", pattern => '[A-Za-z0-9._-]*',
		    message => "DHCP on ${itf}: " . _('Invalid Input') },
		"DNS_UPDATE_KEY_SECRET_${itf}" => { type => "pattern", pattern => '[A-Za-z0-9+\/=]*',
		    message => "DHCP on ${itf}: " . _('Invalid Input') },
		"DNS_UPDATE_KEY_ALGO_${itf}" => { type => "one_of",
		    choices => [ "hmac-md5", "hmac-sha1", "hmac-sha224", "hmac-sha256", "hmac-sha384", "hmac-sha512" ],
		    message => "DHCP on ${itf}: " . _('Invalid Input') },
	    );
	} @ITFs),
	"DNS_UPDATE_ENABLED" => { type => "one_of", choices => [ "on", "off" ], required => 1,
	    message => _('Invalid Input') },
    );

    if (my ($error) = &UI::Validate::check(\%dhcpsettings, \@rules)) {
	$errormessage = $error;
	goto ERROR;
    }

    foreach my $itf (@ITFs) {
	if ($dhcpsettings{"ENABLE_${itf}"} eq 'on' ) {
	    my @rules = (
		"START_ADDR_${itf}" => { type => "ip_address",
		    message => "DHCP on ${itf}: " . _('Invalid start address.') },
		"END_ADDR_${itf}" => { type => "ip_address",
		    message => "DHCP on ${itf}: " . _('Invalid end address.') },
		"DEFAULT_LEASE_TIME_${itf}" => { type => "number", required => 1,
		    message => "DHCP on ${itf}: " . _('Invalid default lease time.') },
		"MAX_LEASE_TIME_${itf}" => { type => "number", required => 1,
		    message => "DHCP on ${itf}: " . _('Invalid max lease time.') },
		"DNS1_${itf}" => { type => "ip_address",
		    message => "DHCP on ${itf}: " . _('Invalid primary DNS.') },
		"DNS2_${itf}" => { type => "ip_address",
		    message => "DHCP on ${itf}: " . _('Invalid secondary DNS.') },
		"WINS1_${itf}" => { type => "ip_address",
		    message => "DHCP on ${itf}: " . _('Invalid WINS server address.') },
		"WINS2_${itf}" => { type => "ip_address",
		    message => "DHCP on ${itf}: " . _('Invalid WINS server address.') },
		"NEXT_${itf}" => { type => "ip_address",
		    message => "next-server on ${itf}: " . _('Invalid IP Address') },
		"NTP1_${itf}" => { type => "ip_address",
		    message => "DHCP on ${itf}: " . _('Invalid Primary NTP Server Address') },
		"NTP2_${itf}" => { type => "ip_address",
		    message => "DHCP on ${itf}: " . _('Invalid Secondary NTP Server Address') },
	    );

	    if (my ($error) = &UI::Validate::check(\%dhcpsettings, \@rules)) {
		$errormessage = $error;
		goto ERROR;
	    }

	    # "Start" is defined, need "End" and vice versa
	    if ($dhcpsettings{"START_ADDR_${itf}"}) {
		if (!$dhcpsettings{"END_ADDR_${itf}"}) {
		    $errormessage = "DHCP on ${itf}: " . _('Invalid end address.');
		    &UI::Validate::mark("END_ADDR_${itf}");
		    goto ERROR;
		}
		if (! &Network::ip_address_in_network($dhcpsettings{"START_ADDR_${itf}"}, $netsettings{"${itf}_NETADDRESS"} . "/" . $netsettings{"${itf}_NETMASK"})) {
		    $errormessage = "DHCP on ${itf}: " . _('Invalid start address.');
		    &UI::Validate::mark("START_ADDR_${itf}");
		    goto ERROR;
		}
	    }

	    if ($dhcpsettings{"END_ADDR_${itf}"}) {
		if (!$dhcpsettings{"START_ADDR_${itf}"}) {
		    $errormessage = "DHCP on ${itf}: " . _('Invalid start address.');
		    &UI::Validate::mark("START_ADDR_${itf}");
		    goto ERROR;
		}
		if (! &Network::ip_address_in_network($dhcpsettings{"END_ADDR_${itf}"}, $netsettings{"${itf}_NETADDRESS"} . "/" . $netsettings{"${itf}_NETMASK"})) {
		    $errormessage = "DHCP on ${itf}: " . _('Invalid end address.');
		    &UI::Validate::mark("END_ADDR_${itf}");
		    goto ERROR;
		}
		#swap if necessary! (support 255.255.0.0 range, I doubt we need more) GE
		my @startoct = split (/\./, $dhcpsettings{"START_ADDR_${itf}"});
		my @endoct   = split (/\./, $dhcpsettings{"END_ADDR_${itf}"});
		if ( $endoct[2]*256+$endoct[3] < $startoct[2]*256+$startoct[3] ) {
		    ($dhcpsettings{"START_ADDR_${itf}"},$dhcpsettings{"END_ADDR_${itf}"}) =
			($dhcpsettings{"END_ADDR_${itf}"},$dhcpsettings{"START_ADDR_${itf}"});
		}
	    }

	    if ($dhcpsettings{"DENY_KNOWN_CLIENTS_${itf}"} eq 'on') {
		if (($dhcpsettings{"START_ADDR_${itf}"}) eq '' && ($dhcpsettings{"END_ADDR_${itf}"}) eq '') {
			$errormessage = "DHCP on ${itf}: " . _('A valid range is required when "Deny Known Clients" is checked');
			&UI::Validate::mark("START_ADDR_${itf}", "END_ADDR_${itf}");
			goto ERROR;
		}
	    }

	    if ($dhcpsettings{"DNS2_${itf}"} && ! $dhcpsettings{"DNS1_${itf}"}) {
		$errormessage = "DHCP on ${itf}: " . _('Cannot specify secondary DNS without specifying primary.');
		&UI::Validate::mark("DNS2_${itf}");
		goto ERROR;
	    }

	    if ($dhcpsettings{"WINS2_${itf}"} && ! $dhcpsettings{"WINS1_${itf}"}) {
		$errormessage = "DHCP on ${itf}: " . _('Cannot specify secondary WINS without specifying primary.');
		&UI::Validate::mark("WINS2_${itf}");
		goto ERROR;
	    }

	    foreach my $ntp ("NTP1_${itf}", "NTP2_${itf}") {
		if ($dhcpsettings{$ntp} && $dhcpsettings{$ntp} eq $netsettings{"${itf}_ADDRESS"} && ($timesettings{'ENABLECLNTP'} ne 'on')) {
		    $warnNTPmessage = "DHCP on ${itf}: " . _('Local NTP server specified but not enabled');
		}
	    }

	    if ($dhcpsettings{"NTP2_${itf}"} && ! $dhcpsettings{"NTP1_${itf}"}) {
		$errormessage = "DHCP on ${itf}: " . _('Cannot specify Secondary NTP server without specifying Primary');
		&UI::Validate::mark("NTP2_${itf}");
		goto ERROR;
	    }
	} # enabled
    }#loop interface verify

    map (delete ($dhcpsettings{$_}) ,@nosaved,'ACTION','KEY1','KEY2','q');	# Must not be saved
    &General::writehash($setting, { map { $_ => $dhcpsettings{$_} } grep { $settingskeys{$_} } keys %dhcpsettings });		# Save good settings
    $dhcpsettings{'ACTION'} = _('Save');		# create an 'ACTION'
    map ($dhcpsettings{$_} = '',@nosaved,'KEY1','KEY2');	# and reinit vars to empty
    &buildconf;
    ERROR:   							# Leave the faulty field untouched
} else {
    &General::readhash($setting, \%dhcpsettings);   		# Get saved settings and reset to good if needed
}

## Sorting of fixed leases
if ($sort_column =~ /^(FETHER|FIPADDR)\z/ ) {
    my $newsort=$sort_column;
    my $act=$dhcpsettings{'SORT_FLEASELIST'};
    #Reverse actual sort ?
    if ($act =~ $newsort) {
	my $Rev='';
	if ($act !~ 'Rev') {
	    $Rev='Rev';
	}
	$newsort.=$Rev;
    }
    $dhcpsettings{'SORT_FLEASELIST'}=$newsort;
    map (delete ($dhcpsettings{$_}) ,@nosaved,'ACTION','KEY1','KEY2', 'q');	# Must never be saved
    &General::writehash($setting, { map { $_ => $dhcpsettings{$_} } grep { $settingskeys{$_} } keys %dhcpsettings });
    @current2 = &General::sort_csv_file($filename2, \@current2, [ "FETHER", "FIPADDR", "FENABLED", "FNEXTADDR", "FFILENAME", "FROOTPATH", "FHOSTNAME", "FREMARK" ], $dhcpsettings{'SORT_FLEASELIST'}, { "ip_column" => "FIPADDR", "unique" => [ "FETHER", "FIPADDR" ] });
    $dhcpsettings{'ACTION'} = 'SORT';			# create an 'ACTION'
    map ($dhcpsettings{$_} = '',@nosaved,'KEY1','KEY2');# and reinit vars to empty
}

#Sorting of allocated leases
&CheckSortOrder();


## Now manipulate the two multi-line list with Settings2.
#  '1' suffix is for ADVANCED OPTIONS
#  '2' suffix is for FIXED LEASES

# Toggle enable/disable field on specified options.

if ($dhcpsettings{'ACTION'} eq _('Enable or Disable').'1') {
    #move out new line
    chomp(@current1[$dhcpsettings{'KEY1'}]);
    my @temp = split(/\t/,@current1[$dhcpsettings{'KEY1'}]);		#use TAB separator !
    $temp[0] = $temp[0] eq 'on' ? '' : 'on';    # Toggle the field
    @current1[$dhcpsettings{'KEY1'}] = join ("\t",@temp)."\n";
    $dhcpsettings{'KEY1'} = ''; # End edit mode
    &General::log(_('DHCP Option Modified'));
    &General::write_file($filename1, @current1) or die 'Unable to open dhcp advanced options file.';

    #Write changes to dhcpd.conf.
    &buildconf;
}



# Name and value of options are written as "option NAME VALUE;" into
# dhcpd.conf and stored TAB-separated, so they must not break out of that
# statement
my @advopt_rules = (
    "ADVOPT_NAME"    => { type => "pattern", pattern => '[\w-]+', required => 1,
	message => _('DHCP option name not recognized:') . ' %s' },
    "ADVOPT_DATA"    => { type => "pattern", pattern => '[^;{}[:cntrl:]]*', required => 1,
	empty_message => _('DHCP Option value cannot be empty.'), message => _('Invalid Input') },
    "ADVOPT_ENABLED" => { type => "one_of", choices => [ "on" ], message => _('Invalid Input') },
);

if ($dhcpsettings{'ACTION'} eq _('Add').'1' &&
	$dhcpsettings{'SUBMIT'} ne _('Show Available Options')) {
    $dhcpsettings{'ADVOPT_NAME'} =~ s/[^ \w-]//g;  	# prevent execution of code by removing everything except letters/space
    $dhcpsettings{'ADVOPT_DATA'} =~ s/`//g;		# back tik ` ? not allowed !

    # Test for a new option definition string (join field name & data)
    if (ExistNewOptionDefinition ($dhcpsettings{'ADVOPT_NAME'} . ' ' . $dhcpsettings{'ADVOPT_DATA'})) {
	#only edit permitted if option definition exists
	$errormessage = _('Definition option already exists. You can only edit or remove it.') if ($dhcpsettings{'KEY1'} eq '');
	&UI::Validate::mark("ADVOPT_NAME") if ($dhcpsettings{'KEY1'} eq '');
	$dhcpsettings{'ADVOPT_ENABLED'} = 'on';			# force active
	map ($dhcpsettings{"ADVOPT_SCOPE_$_"} = 'off', @ITFs);	# force global
    } elsif (AddNewOptionDefinition ($dhcpsettings{'ADVOPT_NAME'} . ' ' . $dhcpsettings{'ADVOPT_DATA'})) {
	#was a new option definition
	$dhcpsettings{'ADVOPT_ENABLED'} = 'on';			# force active
	map ($dhcpsettings{"ADVOPT_SCOPE_$_"} = 'off', @ITFs);	# force global
    } elsif (ValidNewOption ($dhcpsettings{'ADVOPT_NAME'} . ' ' . $dhcpsettings{'ADVOPT_DATA'})) {
	#was a new option
    } elsif (! grep(/^option \Q$dhcpsettings{'ADVOPT_NAME'}\E /, @advoptions_list)) {
	$errormessage=_('DHCP option name not recognized:').' '.&Header::escape($dhcpsettings{'ADVOPT_NAME'});
	&UI::Validate::mark("ADVOPT_NAME");
    }

    # The last error is shown
    my @errors = &UI::Validate::check(\%dhcpsettings, \@advopt_rules);
    $errormessage = $errors[-1] if (@errors);

    unless ($errormessage) {

	my $scope = '';
	foreach my $itf (@ITFs) {  # buils "RED,GREEN,ORANGE,... based on selection
	    $scope .= $dhcpsettings{"ADVOPT_SCOPE_${itf}"} eq 'on' ? "\t$itf" : "\toff" ;
	}
	if ($dhcpsettings{'KEY1'} eq '') { #add or edit ?  TAB separator !
	    unshift (@current1, "$dhcpsettings{'ADVOPT_ENABLED'}\t$dhcpsettings{'ADVOPT_NAME'}\t$dhcpsettings{'ADVOPT_DATA'}$scope\n");
	    &General::log(_('DHCP Option Added'));
	} else {
	    @current1[$dhcpsettings{'KEY1'}] = "$dhcpsettings{'ADVOPT_ENABLED'}\t$dhcpsettings{'ADVOPT_NAME'}\t$dhcpsettings{'ADVOPT_DATA'}$scope\n";
	    $dhcpsettings{'KEY1'} = '';       # End edit mode
	    &General::log(_('DHCP Option Modified'));
	}

        #Write changes to dhcpd.conf.
        &sortcurrent1;    # sort newly added/modified entry
        &buildconf;       # before calling buildconf which use fixed lease file !
    }
}

if ($dhcpsettings{'ACTION'} eq _('Edit').'1') {
    #move out new line
    my $line = @current1[$dhcpsettings{'KEY1'}];
    chomp($line);
    my @temp = split(/\t/, $line);
    $dhcpsettings{'ADVOPT_ENABLED'}=$temp[0];
    $dhcpsettings{'ADVOPT_NAME'}=$temp[1];
    $dhcpsettings{'ADVOPT_DATA'}=$temp[2];

    # read next fields which are the name (color) of an interface if this interface is scoped
    for (my $key=0; $key<@ITFs; $key++) {
	my $itf = $temp[3+$key];
	if ($itf ne 'off') # Only is an interface name is read
	{
	    $dhcpsettings{"ADVOPT_SCOPE_${itf}"} = 'on';
	}
    }
}

if ($dhcpsettings{'ACTION'} eq _('Remove').'1') {
    splice (@current1,$dhcpsettings{'KEY1'},1);
    &General::write_file($filename1, @current1) or die 'Unable to open dhcp advanced options file.';
    $dhcpsettings{'KEY1'} = '';				# End remove mode
    &General::log(_('DHCP Option Removed'));
    #Write changes to dhcpd.conf.
    &buildconf;
}
#end KEY1


# Toggle enable/disable field on specified lease.
if ($dhcpsettings{'ACTION'} eq _('Enable or Disable').'2') {
    #move out new line
    chomp(@current2[$dhcpsettings{'KEY2'}]);
    my @temp = split(/\,/,@current2[$dhcpsettings{'KEY2'}]);
    $temp[2] = $temp[2] eq 'on' ? '' : 'on';    # Toggle the field
    @current2[$dhcpsettings{'KEY2'}] = join (',',@temp)."\n";
    $dhcpsettings{'KEY2'} = ''; # End edit mode
    &General::log(_('Fixed IP Lease Modified'));
    &General::write_file($filename2, @current2) or die 'Unable to open fixed leases file.';

    #Write changes to dhcpd.conf.
    &buildconf;
}

# The fixed leases are stored comma-separated and written into dhcpd.conf
# (the remark as a comment, filename and root path as quoted strings)
my @fixlease_rules = (
    "FIX_ADDR"     => { type => "ip_address", required => 1, message => _('Invalid Fixed IP Address') },
    "FIX_MAC"      => { type => "mac", required => 1, message => _('Invalid Fixed MAC Address') },
    "FIX_NEXTADDR" => { type => "ip_address", message => _('Invalid Fixed IP Address') },
    "FIX_HOSTNAME" => { type => "hostname", message => _('Invalid hostname.') },
    "FIX_ENABLED"  => { type => "one_of", choices => [ "on", "off" ], message => _('Invalid Input') },
    "FIX_REMARK"   => { type => "pattern", pattern => '[^,[:cntrl:]]*', message => _('Invalid characters in remark.') },
    "FIX_FILENAME" => { type => "pattern", pattern => '[^,"\\\\[:cntrl:]]*', message => "filename: " . _('Invalid Input') },
    "FIX_ROOTPATH" => { type => "pattern", pattern => '[^,"\\\\[:cntrl:]]*', message => "root path: " . _('Invalid Input') },
);

if ($dhcpsettings{'ACTION'} eq _('Add').'2') {
    $dhcpsettings{'FIX_MAC'} =~ tr/-/:/;

    my $key = 0;
    CHECK:foreach my $line (@current2) {
        my @temp = split(/\,/,$line);
        if($dhcpsettings{'KEY2'} ne $key) {
 	    # same MAC is OK on different subnets. This test is not complete because
	    # if ip are not inside a known subnet, I don't warn.
	    # Also it may be needed to put duplicate fixed lease in their right subnet definition..
	    foreach my $itf (@ITFs) {
		my $scoped = &Network::ip_address_in_network($dhcpsettings{'FIX_ADDR'}, $netsettings{"${itf}_NETADDRESS"} . "/" . $netsettings{"${itf}_NETMASK"}) &&
						  $dhcpsettings{"ENABLE_${itf}"} eq 'on';
		if ( $scoped &&
		    (lc($dhcpsettings{'FIX_MAC'}) eq lc($temp[0])) &&
		    &Network::ip_address_in_network($temp[1], $netsettings{"${itf}_NETADDRESS"} . "/" . $netsettings{"${itf}_NETMASK"})) {
		    $errormessage = "@{[ _('MAC address already in use') ]} @{[ &Header::escape($dhcpsettings{'FIX_MAC'}) ]}";
		    &UI::Validate::mark("FIX_MAC");
		    last CHECK;
		}
	    }
	}
	$key++;
    }

    # The last error is shown
    my @errors = &UI::Validate::check(\%dhcpsettings, \@fixlease_rules);
    $errormessage = $errors[-1] if (@errors);

    unless ($errormessage) {
	$dhcpsettings{'FIX_HOSTNAME'} = &Header::escape($dhcpsettings{'FIX_HOSTNAME'});
	# The remark is free text and is therefore stored base64 encoded
	my $remark = &encode_base64($dhcpsettings{'FIX_REMARK'}, '');
	if ($dhcpsettings{'KEY2'} eq '') { #add or edit ?
	    unshift (@current2, "$dhcpsettings{'FIX_MAC'},$dhcpsettings{'FIX_ADDR'},$dhcpsettings{'FIX_ENABLED'},$dhcpsettings{'FIX_NEXTADDR'},$dhcpsettings{'FIX_FILENAME'},$dhcpsettings{'FIX_ROOTPATH'},$dhcpsettings{'FIX_HOSTNAME'},$remark\n");
	    &General::write_file($filename2, @current2) or die 'Unable to open fixed lease file.';
	    &General::log(_('Fixed IP Lease Added'));

	    # Enter edit mode
	    $dhcpsettings{'KEY2'} = 0;
	} else {
	    @current2[$dhcpsettings{'KEY2'}] = "$dhcpsettings{'FIX_MAC'},$dhcpsettings{'FIX_ADDR'},$dhcpsettings{'FIX_ENABLED'},$dhcpsettings{'FIX_NEXTADDR'},$dhcpsettings{'FIX_FILENAME'},$dhcpsettings{'FIX_ROOTPATH'},$dhcpsettings{'FIX_HOSTNAME'},$remark\n";
	    $dhcpsettings{'KEY2'} = '';       # End edit mode
	    &General::log(_('Fixed IP Lease Modified'));

	    # sort newly added/modified entry
	    @current2 = &General::sort_csv_file($filename2, \@current2, [ "FETHER", "FIPADDR", "FENABLED", "FNEXTADDR", "FFILENAME", "FROOTPATH", "FHOSTNAME", "FREMARK" ], $dhcpsettings{'SORT_FLEASELIST'}, { "ip_column" => "FIPADDR", "unique" => [ "FETHER", "FIPADDR" ] });
	}

        #Write changes to dhcpd.conf.
        &buildconf;       # before calling buildconf which use fixed lease file !
    }
}

if ($dhcpsettings{'ACTION_ALL'} eq '+') {
    my $news = 0;
    foreach (keys %dhcpsettings) {
        if (/^(\d+\.\d+\.\d+\.\d+)-([0-9a-fA-F:]+)$/) {     # checked names are index of the line
            my $ip=$1;
            my $mac=$2;
            if (!grep (/$2/,@current2)) {
                unshift (@current2, "$mac,$ip,on,,,,," . &encode_base64("imported", "") . "\n");
                $news++;
            }
        }
    }
    if ($news) {
        #Write changes to dhcpd.conf.
        $warnNTPmessage = _('Fixed IP Lease Added')."($news)";
        &General::log($warnNTPmessage);
        # sort newly added/modified entry
        @current2 = &General::sort_csv_file($filename2, \@current2, [ "FETHER", "FIPADDR", "FENABLED", "FNEXTADDR", "FFILENAME", "FROOTPATH", "FHOSTNAME", "FREMARK" ], $dhcpsettings{'SORT_FLEASELIST'}, { "ip_column" => "FIPADDR", "unique" => [ "FETHER", "FIPADDR" ] });
        &buildconf;       # before calling buildconf which use fixed lease file !
    }
}

if ($dhcpsettings{'ACTION'} eq _('Edit').'2') {
    #move out new line
    my $line = @current2[$dhcpsettings{'KEY2'}];
    chomp($line);
    my @temp = split(/\,/, $line);
    $dhcpsettings{'FIX_MAC'}=$temp[0];
    $dhcpsettings{'FIX_ADDR'}=$temp[1];
    $dhcpsettings{'FIX_ENABLED'}=$temp[2];
    $dhcpsettings{'FIX_NEXTADDR'}=$temp[3];
    $dhcpsettings{'FIX_FILENAME'}=$temp[4];
    $dhcpsettings{'FIX_ROOTPATH'}=$temp[5];
    $dhcpsettings{'FIX_HOSTNAME'}=$temp[6];
    $dhcpsettings{'FIX_REMARK'}=&decode_base64($temp[7] // '');
}

if ($dhcpsettings{'ACTION'} eq _('Remove').'2') {
    splice (@current2,$dhcpsettings{'KEY2'},1);
    &General::write_file($filename2, @current2) or die 'Unable to open fixed lease file.';
    $dhcpsettings{'KEY2'} = '';				# End remove mode
    &General::log(_('Fixed IP Lease Removed'));
    #Write changes to dhcpd.conf.
    &buildconf;
}
#end KEY2 defined




if ($dhcpsettings{'ACTION'} eq '' ) { # First launch from GUI

    # Set default DHCP values only if blank and disabled
    foreach my $itf (@ITFs) {
	if ($dhcpsettings{"ENABLE_${itf}"} ne 'on' ) {
	    $dhcpsettings{"DNS1_${itf}"} = $netsettings{"${itf}_ADDRESS"};
	    $dhcpsettings{"DEFAULT_LEASE_TIME_${itf}"} = '60';
	    $dhcpsettings{"MAX_LEASE_TIME_${itf}"} = '120';
	    $dhcpsettings{"DOMAIN_NAME_${itf}"} = $mainsettings{'DOMAINNAME'};
	}
    }
    $dhcpsettings{'FIX_ENABLED'} = 'on';
    $dhcpsettings{'ADVOPT_ENABLED'} = 'on';
    }

### START PAGE ###
&Header::openpage(_('DHCP Configuration'), 1, '');

&Header::errorbox($errormessage);
&Header::openbox('100%', 'left', 'DHCP');

my @dns_update_domains = ();

# The names of the zones (the tabs show a zone each)
my %zone_names = (
	'GREEN' => _('GREEN'),
	'BLUE'  => _('BLUE'),
);

# One form around all tabs, so that all zones are saved together
my $form = UI::Form->new(values => \%dhcpsettings);

print $form->start();

&Header::tabs(map {
    my $itf = $_;

    [ $zone_names{$itf}, sub {
	# Show only defined interface
	return if ($netsettings{"${itf}_DEV"} eq '');

	$form->checkbox("ENABLE_${itf}", _('Enabled'),
		help => _('Hand out IP addresses to the devices in this network.'));
	$form->row(_('IP Address'), &Header::escape($netsettings{"${itf}_ADDRESS"}));
	$form->row(_('Netmask'), &Header::escape($netsettings{"${itf}_NETMASK"}));

	$form->heading(_('Address Range'));

	$form->text("START_ADDR_${itf}", _('Start Address'), mark_required => 1,
		help => _('The first address that is handed out.'));
	$form->text("END_ADDR_${itf}", _('End Address'), mark_required => 1,
		help => _('The last address that is handed out.'));
	$form->checkbox("DENY_KNOWN_CLIENTS_${itf}", _('Deny Known Clients'),
		help => _('Do not hand out addresses from the range to devices that have a fixed lease.'));
	$form->text("DEFAULT_LEASE_TIME_${itf}", _('Default Lease Time (mins)'), mark_required => 1,
		help => _('How long a device may use its address if it does not ask for a time.'));
	$form->text("MAX_LEASE_TIME_${itf}", _('Max Lease Time (mins)'), mark_required => 1,
		help => _('The longest time a device may use its address before it has to renew it.'));

	$form->heading(_('Settings for the Devices'));

	$form->text("DOMAIN_NAME_${itf}", _('Domain Name Suffix'),
		help => _('The domain that is appended to host names without one.'));
	$form->text("DNS1_${itf}", _('Primary DNS'), mark_required => 1,
		help => _('The DNS server the devices should use.'));
	$form->text("DNS2_${itf}", _('Secondary DNS'));
	$form->text("NTP1_${itf}", _('Primary NTP Server'),
		help => _('The server the devices should get the time from.'));
	$form->text("NTP2_${itf}", _('Secondary NTP Server'));
	$form->text("WINS1_${itf}", _('Primary WINS Server Address'),
		help => _('Only needed for old Windows networks.'));
	$form->text("WINS2_${itf}", _('Secondary WINS Server Address'));

	$form->heading(_('Network Boot (PXE)'));
	$form->row(undef, &Header::escape(_('Devices can load their operating system over the network. Leave empty unless you use this.')));

	$form->checkbox("ENABLEBOOTP_${itf}", _('Allow Bootp Clients'),
		help => _('Also answer requests of the older BOOTP protocol that some devices use to boot.'));
	$form->text("NEXT_${itf}", _('Boot Server (next-server)'),
		help => _('The address of the server that provides the boot file.'));
	$form->text("FILE_${itf}", _('Boot File (filename)'),
		help => _('The name of the file the devices load from the boot server.'));

	# DHCP DNS update keys (one set for each domain)
	if ($dhcpsettings{"ENABLE_${itf}"} eq 'on' && !grep { $_ eq $dhcpsettings{"DOMAIN_NAME_${itf}"} } @dns_update_domains) {
		$form->heading(sprintf(_('DNS Update for %s'), $dhcpsettings{"DOMAIN_NAME_${itf}"}));

		$form->text("DNS_UPDATE_KEY_NAME_${itf}", _('Key Name'));
		$form->password("DNS_UPDATE_KEY_SECRET_${itf}", _('Secret'),
			value => $dhcpsettings{"DNS_UPDATE_KEY_SECRET_${itf}"});
		$form->select("DNS_UPDATE_KEY_ALGO_${itf}", _('Algorithm'), options => [
			# [ "hmac-sha1", "HMAC-SHA1" ],
			[ "hmac-md5", "HMAC-MD5" ],
		]);
	}

	# Store configured domain based on the interface
	push(@dns_update_domains, $dhcpsettings{"DOMAIN_NAME_${itf}"});

	print $form->fields();
    } ];
} @ITFs);

# DHCP DNS update support (RFC2136) is switched on for all zones
$form->section(_('DNS Update'));

$form->checkbox("DNS_UPDATE_ENABLED", _('Enable DNS Update (RFC2136)'),
	help => _('Register the names of the devices in DNS. The keys are set in the tabs of the zones.'));

$form->row(undef, &Header::required() . " " . &Header::escape(_('Required Field')));

if ($warnNTPmessage) {
    $form->row(undef, "<strong class='has-text-danger'>@{[ &Header::escape(_('WARNING')) ]}</strong>: "
	. &Header::escape($warnNTPmessage));
}

$form->submit(_('Save'));

print $form->fields();
print $form->end();

&Header::closebox();

&Header::openbox('100%', 'left', _('Additional DHCP Options'));

print "<p>" . &Header::escape(_('Advanced settings for experts: further DHCP options that are sent to the devices (for example the address of a proxy configuration). Most networks do not need any.')) . "</p>\n";

my $buttontext = _('Add');
my $title = _('Add a DHCP Option');
if ($dhcpsettings{'KEY1'} ne '') {
    $buttontext = _('Update');
    $title = _('Edit a DHCP Option');
}

#search if the 'option' is in the list and print the syntax model
my $opt;

# Check if a advanced option name is set.
if ($dhcpsettings{'ADVOPT_NAME'}) {
	# Check if the name is part of the list and grab syntax.
	my @opt = grep(/^option \Q$dhcpsettings{'ADVOPT_NAME'}\E /, @advoptions_list);

	# Assign array element to variable.
	$opt = @opt[0];

	# Remove newlines.
	chomp($opt);
}

if ($opt ne '') {
   $opt =~ s/option \Q$dhcpsettings{'ADVOPT_NAME'}\E/Syntax:/;  # "option xyz abc" => "syntax: abc"
   $opt =~ s/;//;
}

$form = UI::Form->new(values => \%dhcpsettings, title => $title, rules => \@advopt_rules,
    hidden => { ACTION => _('Add') . "1", KEY1 => $dhcpsettings{'KEY1'} });

$form->text("ADVOPT_NAME", _('Option Name'),
    help => _('The name of the option, for example "domain-search". "Show Available Options" lists them.'));
$form->text("ADVOPT_DATA", _('Option Value'),
    help => _('The value that is sent to the devices.'));
$form->row(undef, &Header::escape($opt)) if ($opt ne '');
$form->checkbox("ADVOPT_ENABLED", _('Enabled'),
    help => _('Only enabled options are sent to the devices.'));

# Put a checkbox for each interface. Checkbox visible disabled if interface is disabled
my $scope_label = _('Applies to');
foreach my $itf (@ITFs) {
    $form->checkbox("ADVOPT_SCOPE_${itf}", $scope_label, label_after => $zone_names{$itf},
	disabled => ($dhcpsettings{"ENABLE_${itf}"} ne 'on'));

    $scope_label = "";
}

$form->row(undef, &Header::escape(_('The option is sent to all zones unless you select the zones that it applies to.')));

# The form is shown first while an option is edited (or has been rejected)
my $option_first = ($dhcpsettings{'KEY1'} ne '' || ($dhcpsettings{'ACTION'} eq _('Add') . "1" && $errormessage));

$form->submit($buttontext, name => "SUBMIT");
$form->submit(_('Back'), name => "SUBMIT", formnovalidate => 1)
    if ($option_first || $dhcpsettings{'SUBMIT'} eq _('Show Available Options'));
$form->submit(_('Show Available Options'), name => "SUBMIT", formnovalidate => 1);

# The form is shown above the list while an option is edited
my $option_form = $form->render();

#Edited line number (KEY1) passed until cleared by 'save' or 'remove' or 'new sort order'

# print help taken from the file describing options
my $option_help = "";
if ($dhcpsettings{'SUBMIT'} eq _('Show Available Options')) {
    my $table = UI::Table->new(
	columns => [
	    { title => _('Option Name'),  align => "left" },
	    { title => _('Option Value'), align => "left" },
	],
    );

    foreach my $line (&General::read_file($filename3)) {
	$line =~ /option ([a-z0-9-]+) (.*);/;
	$table->add_row([ $1, $2 ]);
    }

    $option_help .= $table->render();

    # The syntax of the types
    $table = UI::Table->new(
	columns => [
	    { align => "left" },
	    { align => "left" },
	],
	header => 0,
    );

    $table->add_row([ "string type",       '"quoted string" or 00:01:FF...' ]);
    $table->add_row([ "ip-address type",   "10.0.0.1 | www.dot.com" ]);
    $table->add_row([ "domain-list type",  '"example.com", "eng.example.com", "sales.example.com"' ]);
    $table->add_row([ "int,uint types",    "numbers" ]);
    $table->add_row([ "flag type",         "on | off" ]);

    $option_help .= $table->render();

    $table = UI::Table->new(
	columns => [
	    { title => _('Your custom option definition'), align => "left" },
	    { title => _('Option Value'),                  align => "left" },
	],
    );

    $table->add_row([ "any-name", "code NNN=$OptionTypes" ]);
    $table->add_row([ "a-string", "code 100=string" ]);
    $table->add_row([ "a-number", "code 101=signed integer 8" ]);
    $table->add_row([ "wpad",     "code 252=text" ]);
    $table->add_row([ "wpad",     '"http://www.server.fr/path-to/proxy.pac"' ]);

    $option_help .= $table->render();
}

my $table = UI::Table->new(
    columns => [
	{ title => _('Option Name'),  align => "center" },
	{ title => _('Option Value'), align => "center" },
	{ title => _('Applies to'),   align => "center" },
    ],
);

my $key = 0;
foreach my $line (@current1) {
    chomp($line);   # remove newline
    my @temp = split(/\t/,$line);

    # Prepare a global flag to make easy reading
    my $global = '';
    my $disabledTogle = 0;
    my $disabledEditRemove = 0;
    if ( ExistNewOptionDefinition ($temp[1] . ' ' . $temp[2]) ) {
	$global = _('Definition');
	$disabledTogle = 1;
	# Search if it is a used NewOptionDefinition to also disable edit & delete
	$disabledEditRemove = 1 if (IsUsedNewOptionDefinition ($temp[1], $temp[2]));
    } else {
	$global = _('All Zones');
    }

    # Show each checked interface
    my $scope = '';
    for (my $key=0; $key<@ITFs; $key++) {
	my $itf = $temp[3+$key];
	if ($itf ne 'off') {	# Only if an interface name is read
	    $scope .= $itf;
	    $global='';		# fall to local scope !
	}
    }

    $table->add_row([ $temp[1], $temp[2], "$scope$global" ],
	actions => [
	    { action => _('Enable or Disable') . "1", image => ($temp[0] eq "on") ? "on" : "off", hidden => { "KEY1" => $key }, disabled => $disabledTogle },
	    { action => _('Edit') . "1",   image => "edit",   hidden => { "KEY1" => $key }, disabled => $disabledEditRemove },
	    { action => _('Remove') . "1", image => "remove", hidden => { "KEY1" => $key }, disabled => $disabledEditRemove },
	],
	highlight => ($dhcpsettings{'KEY1'} eq $key),
    );

    $key++;
}

my $option_list = $table->rows() ? $table->render()
    : "<p>" . &Header::escape(_('No additional DHCP options have been added yet.')) . "</p>\n";

# While an option is edited (or has been rejected) the form comes first
if ($option_first) {
    print $option_form . $option_help . $option_list;
} else {
    print $option_list . $option_form . $option_help;
}

&Header::closebox();

&Header::openbox('100%', 'left', _('Fixed Leases'));

print "<p>" . &Header::escape(_('A fixed lease gives a device (found by its MAC address) always the same IP address.')) . "</p>\n";

$buttontext = _('Add');
$title = _('Add a Fixed Lease');

if ($dhcpsettings{'KEY2'} ne '') {
    $buttontext = _('Update');
    $title = _('Edit a Fixed Lease');
}

$form = UI::Form->new(values => \%dhcpsettings, title => $title, rules => \@fixlease_rules,
    hidden => { ACTION => _('Add') . "2", KEY2 => $dhcpsettings{'KEY2'} });

$form->text("FIX_MAC", _('MAC Address'), placeholder => "00:11:22:33:44:55",
    help => _('The hardware address of the device.'));
$form->text("FIX_ADDR", _('IP Address'), placeholder => "192.168.1.10",
    help => _('The address the device always gets. It must not be used by another device.'));
$form->text("FIX_HOSTNAME", _('Hostname'),
    help => _('The name the device gets from the DHCP server.'));
$form->text("FIX_REMARK", _('Remark'),
    help => _('A note to recognise the device, for example its name.'));
$form->checkbox("FIX_ENABLED", _('Enabled'),
    help => _('Only enabled fixed leases are used.'));

$form->heading(_('Network Boot (PXE)'));
$form->row(undef, &Header::escape(_('Optional: let this device load its operating system over the network.')));

$form->text("FIX_NEXTADDR", _('Boot Server (next-server)'),
    help => _('The address of the server that provides the boot file.'));
$form->text("FIX_FILENAME", _('Boot File (filename)'),
    help => _('The name of the file the device loads from the boot server.'));
$form->text("FIX_ROOTPATH", _('Root Path'),
    help => _('The path of the root file system on the boot server.'));

# The form is shown first while a lease is edited (or has been rejected)
my $lease_first = ($dhcpsettings{'KEY2'} ne '' || ($dhcpsettings{'ACTION'} eq _('Add') . "2" && $errormessage));

$form->submit($buttontext, name => "SUBMIT");
$form->submit(_('Back'), name => "SUBMIT", formnovalidate => 1) if ($lease_first);

# The form is shown above the list while a lease is edited
my $lease_form = $form->render();

#Edited line number (KEY2) passed until cleared by 'save' or 'remove' or 'new sort order'

# Search for static leases
my $search_query = $dhcpsettings{'q'};

my $lease_search = "";
if (scalar @current2 >= 10) {
	$lease_search .= "<a id='search'></a>\n";

	$form = UI::Form->new(action => "#search");

	$form->text("q", undef, value => $search_query);
	$form->submit(_('Search'), name => undef);

	$lease_search .= $form->render();
}

$table = UI::Table->new(
    columns => [
	{ title => _('MAC Address'), sort => "FETHER",  align => "center", html => 1 },
	{ title => _('IP Address'),  sort => "FIPADDR", align => "center", html => 1 },
	{ title => _('Hostname'),    align => "center" },
	{ title => _('Remark'),      align => "center" },
	{ title => _('Boot Server'),  align => "center" },
	{ title => _('Boot File'),    align => "center" },
	{ title => _('Root Path'),    align => "center" },
    ],
    sorted_by => $dhcpsettings{'SORT_FLEASELIST'},

    # The legend is printed below together with the colours
    legend => 0,
);

my $ipdup = 0;
my %ipinuse = ();
my %macdupl = (); # Duplicate MACs have to be on different subnets
my %ipoutside = ();
my %ipinrange = ();

# mark duplicate IP, duplicate MAC or IP in dynamic range
foreach my $line (@current2) {
    my @temp = split(/\,/,$line);
    $macdupl{$temp[0]} += 1;
    if ($macdupl{$temp[0]} > 1) {
	$ipdup = 1; 	# Flag up duplicates for use later
    }
    $ipinuse{$temp[1]} += 1;
    if ($ipinuse{$temp[1]} > 1) {
	$ipdup = 1; 	# Flag up duplicates for use later
    }
    $ipoutside{$temp[1]} = 1;
    $ipinrange{$temp[1]} = 0;
    foreach my $itf (@ITFs) {
    # Mark IP addresses outwith known subnets
            	if ( &Network::ip_address_in_network($temp[1], $netsettings{"${itf}_NETADDRESS"} . "/" . $netsettings{"${itf}_NETMASK"})) {
            	   $ipoutside{$temp[1]} = 0;
        	}
    # Mark IP addresses that overlap with dynamic range
	    	if (&Network::ip_address_in_range($temp[1],
		        $dhcpsettings{"START_ADDR_${itf}"},
		        $dhcpsettings{"END_ADDR_${itf}"})) {
            	   $ipinrange{$temp[1]} = 1;
        	}        
    }
}

$key = 0;
foreach my $line (@current2) {
    chomp($line);   # remove newline
    my @temp = split(/\,/,$line);

    # Skip all entries that do not match the search query
    if ($search_query ne "") {
	if (!grep(/\Q$search_query\E/, @temp)) {
		$key++;
		next;
	}
    }

    my $mac = &Header::escape($temp[0]);
    my $ip = &Header::escape($temp[1]);

    # Duplicate addresses are shown in bold
    $ip = "<strong>$ip</strong>" if ($ipinuse{$temp[1]} > 1);
    $mac = "<strong>$mac</strong>" if ($macdupl{$temp[0]} > 1);

    my $ip_class;
    if ($dhcpsettings{'KEY2'} ne $key) {
	$ip_class = "zone orange" if ($ipoutside{$temp[1]} > 0);
	$ip_class = "zone red" if ($ipinrange{$temp[1]} > 0);
    }

    $table->add_row([ $mac, { html => $ip, class => $ip_class }, $temp[6], &decode_base64($temp[7] // ''), $temp[3], $temp[4], $temp[5] ],
	actions => [
	    { action => _('Enable or Disable') . "2", image => ($temp[2] eq "on") ? "on" : "off", hidden => { "KEY2" => $key } },
	    { action => _('Edit') . "2",   image => "edit",   hidden => { "KEY2" => $key } },
	    { action => _('Remove') . "2", image => "remove", hidden => { "KEY2" => $key } },
	],
	highlight => ($dhcpsettings{'KEY2'} eq $key),
    );

    $key++;
}

my $lease_list = "";

if ($table->rows()) {
    $lease_list = $lease_search . $table->render();
} elsif ($search_query ne "") {
    $lease_list = $lease_search . "<p>" . &Header::escape(_('No fixed lease matches the search.')) . "</p>\n";
} else {
    $lease_list = "<p>" . &Header::escape(_('No fixed leases have been added yet.')) . "</p>\n";
}

# If the fixed lease file contains entries, explain the icons and colours
if ($key) {
    $lease_list .= &Header::legend("on", "off", "edit", "remove",
	{ class => "zone orange", description => _('The IP address is not in any of the networks') },
	{ class => "zone red",    description => _('The IP address is inside the dynamic range') },
    );

    $lease_list .= "<p>@{[ _('Duplicate MAC or IP addresses are shown in <strong>bold</strong>') ]}</p>\n" if ($ipdup);
}

# While a lease is edited (or has been rejected) the form comes first
if ($lease_first) {
    print $lease_form . $lease_list;
} else {
    print $lease_list . $lease_form;
}

&Header::closebox();

foreach my $itf (@ITFs) {
    if ($dhcpsettings{"ENABLE_${itf}"} eq 'on') {
	# display leases with a list of actions to do with the global select checkbox.
	&PrintActualLeases();
	last; 			#Print one time only for all interfaces
    };
}

&Header::closepage();

## Ouf it's the end !

sub CheckSortOrder {
#Sorting of allocated leases
    if ($sort_column =~ /^(IPADDR|ETHER|HOSTNAME|ENDTIME)\z/ ) {
        my $newsort=$sort_column;
        my %settings = ();
        &General::readhash($setting, \%settings);
        my $act=$settings{'SORT_LEASELIST'};
        #Reverse actual ?
        if ($act =~ $newsort) {
            if ($act !~ 'Rev') {$newsort.='Rev'};
        };

        $settings{'SORT_LEASELIST'}=$newsort;
        &General::writehash($setting, \%settings);

        # Sort the list that is about to be shown
        $dhcpsettings{'SORT_LEASELIST'}=$newsort;
    }

}

sub PrintActualLeases
{
    &Header::openbox('100%', 'left', _('Current Dynamic Leases'));

    print "<p>" . &Header::escape(_('The devices that have received an address from the DHCP server. Use Add to give a device always the same address.')) . "</p>\n";

    my $table = UI::Table->new(
	columns => [
	    { title => _('IP Address'),  sort => "IPADDR",   align => "center" },
	    { title => _('MAC Address'), sort => "ETHER",    align => "center" },
	    { title => _('Hostname'),    sort => "HOSTNAME", align => "center" },
	    { title => _('Lease Expires') . " (local time d/m/y)", sort => "ENDTIME", align => "center" },
	],
	sorted_by => $dhcpsettings{'SORT_LEASELIST'},
    );

    our %entries = ();
    my (@temp, $ip, $endtime, $endtime_print, $expired, $ether, $hostname);

    open(LEASES,"/var/state/dhcp/dhcpd.leases") or die "Can't open dhcpd.leases";
	while (my $line = <LEASES>) {
		next if( $line =~ /^\s*#/ );
		chomp($line);
		@temp = split (' ', $line);

		if ($line =~ /^\s*lease/) {
			$ip = $temp[1];
			#All field are not necessarily read. Clear everything
			$endtime = 0;
			$endtime_print = "";
			$expired = 0;
			$ether = "";
			$hostname = "";
		}

		if ($line =~ /^\s*ends \d (\d+)\/(\d+)\/(\d+) (\d+):(\d+):(\d+)/) {
			$endtime = timegm($6, $5, $4, $3, $2 - 1, $1 - 1900);
			my ($sec, $min, $hour, $mday, $mon, $year, $wday, $yday, $dst) = localtime($endtime);
			$endtime_print = sprintf ("%02d/%02d/%d %02d:%02d:%02d",$mday,$mon+1,$year+1900,$hour,$min,$sec);
			$expired = $endtime < time();

		} elsif ($line =~ /^\s*ends never/) {
			$endtime = 0;
			$endtime_print = _('Never');
			$expired = 0;
		}

		if ($line =~ /^\s*hardware ethernet/) {
			$ether = $temp[2];
			$ether =~ s/;//g;
		}

		if ($line =~ /^\s*client-hostname/) {
			$hostname = "$temp[1] $temp[2] $temp[3]";
			$hostname =~ s/\"|[;\s]+?$//g; # remove quotes, trim semicolon and white space
		}

		if ($line eq "}") {
			my @record = ('IPADDR',$ip,'ENDTIME',$endtime,'ETHER',$ether,'HOSTNAME',$hostname,'endtime_print',$endtime_print,'expired',$expired);
			my $record = {};								# create a reference to empty hash
			%{$record} = @record;						# populate that hash with @record
			$entries{$record->{'IPADDR'}} = $record;	# add this to a hash of hashes
		}
    }
    close(LEASES);

    foreach my $key (sort leasesort keys %entries) {
	# Expired leases are struck through and separated from the active ones
	$table->add_row([
		$entries{$key}->{IPADDR},
		$entries{$key}->{ETHER},
		$entries{$key}->{HOSTNAME},
		$entries{$key}->{endtime_print},
	    ],
	    actions => [
		# Add the lease as a fixed lease
		{
		    action => _('Add') . "2",
		    label  => _('Add'),
		    title  => _('Add to Fix Leases'),
		    hidden => {
			FIX_ADDR    => $entries{$key}->{IPADDR},
			FIX_MAC     => $entries{$key}->{ETHER},
			FIX_HOSTNAME => $entries{$key}->{HOSTNAME},
			FIX_ENABLED => "on",
			SUBMIT      => _('Add'),
		    },
		},
	    ],
	    class => ($entries{$key}->{expired} ? "is-expired" : undef),
	);
    }

    if ($table->rows()) {
	print $table->render();
    } else {
	print "<p>" . &Header::escape(_('There are no dynamic leases at the moment.')) . "</p>\n";
    }

    &Header::closebox();
}

# This sub is used during display of actives leases
sub leasesort {
	our %entries;
	my $qs;

	if (rindex ($dhcpsettings{'SORT_LEASELIST'},'Rev') != -1)
	{
		$qs=substr ($dhcpsettings{'SORT_LEASELIST'},0,length($dhcpsettings{'SORT_LEASELIST'})-3);
		if ($qs eq 'IPADDR') {
			$entries{$a}->{'expired'} <=> $entries{$b}->{'expired'} || # always sort by expiration first
			&Network::compare_ip_addresses($entries{$b}->{$qs}, $entries{$a}->{$qs});
		} else {
			$entries{$a}->{'expired'} <=> $entries{$b}->{'expired'} ||
			$entries{$b}->{$qs} cmp $entries{$a}->{$qs};
		}
	}
	else #not reverse
	{
		$qs=$dhcpsettings{'SORT_LEASELIST'};
		if ($qs eq 'IPADDR') {
			$entries{$a}->{'expired'} <=> $entries{$b}->{'expired'} ||
			&Network::compare_ip_addresses($entries{$a}->{$qs}, $entries{$b}->{$qs});
		} else {
			$entries{$a}->{'expired'} <=> $entries{$b}->{'expired'} ||
			$entries{$a}->{$qs} cmp $entries{$b}->{$qs};
		}
	}
}

sub sortcurrent1  # by now, do not sort, just write
{
    &General::write_file($filename1, @current1) or die 'Unable to open dhcp advanced options file.';
}


# Build the configuration file mixing  settings, fixed leases and advanced options
sub buildconf {
    my $fh = &General::open_for_writing("/${General::swroot}/dhcp/dhcpd.conf") or die "Unable to write dhcpd.conf file";

    # Global settings
    print $fh "deny bootp;	#default\n";
    print $fh "authoritative;\n";

    # DNS Update settings
    if ($dhcpsettings{'DNS_UPDATE_ENABLED'} eq 'on') {
        print $fh "ddns-updates           on;\n";
        print $fh "ddns-update-style      interim;\n";
        print $fh "ddns-ttl               60; # 1 min\n";
        print $fh "ignore                 client-updates;\n";
        print $fh "update-static-leases   on;\n";
    } else {
        print $fh "ddns-update-style none;\n";
    }

    # Write first new option definition
    foreach my $line (@current1) {
	chomp($line);   # remove newline
	my @temp = split(/\t/,$line);
        if (ExistNewOptionDefinition ($temp[1] . ' ' . $temp[2])) {
		print $fh "option $temp[1] $temp[2];\n";
	}
    }
    # Write other global options
    foreach my $line (@current1) {
	chomp($line);   # remove newline
	my @temp = split(/\t/,$line);

	if ($temp[0] eq 'on' && !ExistNewOptionDefinition ($temp[1] . ' ' . $temp[2])){ # active & !definition
	    my $global=1;
	    for (my $key=0; $key<@ITFs; $key++) {
		my $itf = $temp[3+$key];
		if ($itf ne 'off') # Only if an interface name is read
		{
		    $global=0;
		}
	    }
	    if ($global) {
		print $fh "option $temp[1] $temp[2];\n";
	    }
	}# on
    }# foreach line
    print $fh "\n";

    #Subnet range definition
    foreach my $itf (@ITFs) {
	my $lc_itf=lc($itf);
	if ($dhcpsettings{"ENABLE_${itf}"} eq 'on' ){
	    print $fh "subnet " . $netsettings{"${itf}_NETADDRESS"} . " netmask ". $netsettings{"${itf}_NETMASK"} . " #$itf\n";
	    print $fh "{\n";
	    if ($dhcpsettings{"START_ADDR_${itf}"}) {
		print $fh "pool {\n";
		print $fh "\trange " . $dhcpsettings{"START_ADDR_${itf}"} . ' ' . $dhcpsettings{"END_ADDR_${itf}"}.";\n";
		print $fh "\tdeny known-clients;\n" if ($dhcpsettings{"DENY_KNOWN_CLIENTS_${itf}"} eq 'on');
		print $fh "     }\n"; # pool
	    }
	    print $fh "\toption subnet-mask "   . $netsettings{"${itf}_NETMASK"} . ";\n";
	    print $fh "\toption domain-name \"" . $dhcpsettings{"DOMAIN_NAME_${itf}"} . "\";\n";
	    print $fh "\toption routers " . $netsettings{"${itf}_ADDRESS"} . ";\n";
	    print $fh "\toption domain-name-servers " . $dhcpsettings{"DNS1_${itf}"}  if ($dhcpsettings{"DNS1_${itf}"});
	    print $fh ", " . $dhcpsettings{"DNS2_${itf}"}                             if ($dhcpsettings{"DNS2_${itf}"});
	    print $fh ";\n"                                                           if ($dhcpsettings{"DNS1_${itf}"});
	    print $fh "\toption ntp-servers " . $dhcpsettings{"NTP1_${itf}"}          if ($dhcpsettings{"NTP1_${itf}"});
	    print $fh ", " . $dhcpsettings{"NTP2_${itf}"}                             if ($dhcpsettings{"NTP2_${itf}"});
	    print $fh ";\n"                                                           if ($dhcpsettings{"NTP1_${itf}"});
	    print $fh "\toption netbios-name-servers " . $dhcpsettings{"WINS1_${itf}"}     if ($dhcpsettings{"WINS1_${itf}"});
	    print $fh ", " . $dhcpsettings{"WINS2_${itf}"}                            if ($dhcpsettings{"WINS2_${itf}"});
	    print $fh ";\n"                                                           if ($dhcpsettings{"WINS1_${itf}"});
	    print $fh "\tnext-server " . $dhcpsettings{"NEXT_${itf}"} . ";\n" if ($dhcpsettings{"NEXT_${itf}"});
	    print $fh "\tfilename \"" . &EscapeFilename($dhcpsettings{"FILE_${itf}"}) . "\";\n" if ($dhcpsettings{"FILE_${itf}"});
	    print $fh "\tdefault-lease-time " . ($dhcpsettings{"DEFAULT_LEASE_TIME_${itf}"} * 60). ";\n";
	    print $fh "\tmax-lease-time "     . ($dhcpsettings{"MAX_LEASE_TIME_${itf}"} * 60)    . ";\n";
	    print $fh "\tallow bootp;\n" if ($dhcpsettings{"ENABLEBOOTP_${itf}"} eq 'on');



	    # Write scoped options
	    foreach my $line (@current1) {
		chomp($line);   # remove newline
		my @temp = split(/\t/,$line);		# Use TAB separator !

		if ($temp[0] eq 'on'){
		    for (my $key=0; $key<@ITFs; $key++) {
			if ($itf eq $temp[3+$key]) # Only is an interface name is read
			{
			    print $fh "\toption $temp[1] $temp[2];\n";
			}
		    }
		}# on
	    }# foreach line
	    print $fh "} #$itf\n\n";

	    if (($dhcpsettings{"DNS_UPDATE_ENABLED"} eq "on") && ($dhcpsettings{"DNS_UPDATE_KEY_NAME_${itf}"} ne "")) {
	        print $fh "key " . $dhcpsettings{"DNS_UPDATE_KEY_NAME_${itf}"} . " {\n";
	        print $fh "\talgorithm " . $dhcpsettings{"DNS_UPDATE_KEY_ALGO_${itf}"} . ";\n";
	        print $fh "\tsecret \"" . $dhcpsettings{"DNS_UPDATE_KEY_SECRET_${itf}"} . "\";\n";
	        print $fh "};\n\n";

	        print $fh "zone " . $dhcpsettings{"DOMAIN_NAME_${itf}"} . ". {\n";
	        print $fh "\tkey " . $dhcpsettings{"DNS_UPDATE_KEY_NAME_${itf}"} . ";\n";
		print $fh "}\n\n";
	    }

	    &General::touch("${General::swroot}/dhcp/enable_${lc_itf}");
	    &General::log("DHCP on ${itf}: " . _('DHCP server enabled. Restarting.'))
	} else {
	    unlink "${General::swroot}/dhcp/enable_${lc_itf}";
	    &General::log("DHCP on ${itf}: " . _('DHCP server disabled. Stopped.'))
	}
    }

	# Add event handlers
	print $fh <<EOF;
on commit {
	set ClientAddress = concat(
		"ADDRESS=",
		binary-to-ascii(10, 8, ".", leased-address)
	);
	set ClientHostName = pick-first-value(config-option host-name, option host-name, client-name, "");
	set ClientDomainName = concat(
		"DOMAINNAME=",
		pick-first-value(config-option domain-name, "")
	);
	set ClientLeaseTime = concat(
		"LEASETIME=",
		binary-to-ascii(10, 32, "", encode-int(lease-time, 32))
	);

	if (ClientHostName = "") {
		# Nothing to do
	} else {
		execute("/usr/sbin/dhcp-lease", "commit", ClientAddress, concat("HOSTNAME=", ClientHostName), ClientDomainName, ClientLeaseTime);
	}
}

on release {
	set ClientAddress = concat(
		"ADDRESS=",
		binary-to-ascii(10, 8, ".", leased-address)
	);
	set ClientHostName = pick-first-value(config-option host-name, option host-name, client-name, "");
	set ClientDomainName = concat(
		"DOMAINNAME=",
		pick-first-value(config-option domain-name, "")
	);

	if (ClientHostName = "") {
		# Nothing to do
	} else {
		execute("/usr/sbin/dhcp-lease", "release", ClientAddress, concat("HOSTNAME=", ClientHostName), ClientDomainName);
	}
}

on expiry {
	set ClientAddress = concat(
		"ADDRESS=",
		binary-to-ascii(10, 8, ".", leased-address)
	);

	execute("/usr/sbin/dhcp-lease", "expiry", ClientAddress);
}

EOF

    #write fixed leases if any. Does not handle duplicates to write them elsewhere than the global scope.
    my $key = 0;
    foreach my $line (@current2) {
	chomp($line);
	my @temp = split(/\,/,$line);
	if ($temp[2] eq "on") {
	    my $remark = &decode_base64($temp[7] // "");
	    $remark =~ s/[\r\n]+/ /g;
	    print $fh "\nhost fix$key # $remark\n";
	    print $fh "{\n";
	    print $fh "\thardware ethernet $temp[0];\n";
	    print $fh "\tfixed-address $temp[1];\n";
	    print $fh "\toption host-name \"$temp[6]\";\n" if ($temp[6] && &Network::check_hostname($temp[6]));
	    print $fh "\tnext-server $temp[3];\n"          if ($temp[3]);
	    print $fh "\tfilename \"" . &EscapeFilename($temp[4]) . "\";\n" if ($temp[4]);
	    print $fh "\toption root-path \"$temp[5]\";\n" if ($temp[5]);
	    print $fh "}\n";
	    $key++;
	}
    }
    print $fh "include \"${General::swroot}/dhcp/dhcpd.conf.local\";\n";
    &General::close_file($fh) or die "Unable to write dhcpd.conf file";
    if (grep { $dhcpsettings{"ENABLE_${_}"} eq 'on' } @ITFs) {&General::system('/usr/local/bin/dhcpctrl', 'enable');}
    else {&General::system('/usr/local/bin/dhcpctrl', 'disable');}
    &General::system_background('/usr/local/bin/dhcpctrl', 'restart');
}

#
# Receive a string and if it match model for a new option,
# add it to the list %newOptions
#
my %NewOptions = ();

sub AddNewOptionDefinition {
    my ($line) = @_;
    if ( $line =~ /^([-\w]+)( code \d+=($OptionTypes))/ ) {
	$NewOptions{$1} = $2;
	#&General::log ("new:<$1><$2>");
	return 1;
    }
    return 0;
}

#
# Check existence of definition for a new option
#
sub ExistNewOptionDefinition {
    my ($line) = @_;

    if ( $line =~ /^([-\w]+)( code \d+=($OptionTypes))/ ) {
	return defined $NewOptions{$1};
    }
    return 0;
}

#
# Check if it is a new option (definition must exist)
# "code=" test eliminate a false response when definition exists
# but this string is a definition with bad $OptionTypes.
sub ValidNewOption {
    my ($line) = @_;
    if ($line =~ /^([-\w]+) (.*)/ ) {
	return defined ( $NewOptions{$1} ) && $2 !~ /code=/;
    }
    return 0;
}

#
# Check if the new option $opt is used, except the definition of itself!
#
sub IsUsedNewOptionDefinition {
    my ($opt,$val) = @_;

    foreach my $line (@current1) {
	#chomp($line);   # remove newline        #don't know why, but this remove newline in @current1 .... !
	my @temp = split(/\t/,$line);
	# if we find something "opt value" & value != "code nnn=" it's ok.
	return 1 if ( ($opt eq $temp[1]) && ($temp[2] !~ /code \d+=/) );
    }
    return 0;
}

sub EscapeFilename($) {
	my $filename = shift;

	# Replace all single / by \/
	$filename =~ s/\//\\\//g;

	return $filename;
}
