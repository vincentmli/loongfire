#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2013-2025  IPFire Team  <info@ipfire.org>                     #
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
use Sort::Naturally;
use utf8;
use feature 'unicode_strings';

no warnings 'uninitialized';

# enable only the following on debugging purpose
#use warnings;
#use CGI::Carp 'fatalsToBrowser';

require '/var/ipfire/general-functions.pl';
require '/var/ipfire/network-functions.pl';
require '/var/ipfire/wireguard-functions.pl';
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";
require "${General::swroot}/location-functions.pl";
require "/usr/lib/firewall/firewall-lib.pl";

use UI::Form;
use UI::Table;
use UI::Validate;

unless (-d "${General::swroot}/firewall")			{ mkdir("${General::swroot}/firewall"); }
unless (-e "${General::swroot}/firewall/settings")	{ &General::touch("${General::swroot}/firewall/settings"); }
unless (-e "${General::swroot}/firewall/config")	{ &General::touch("${General::swroot}/firewall/config"); }
unless (-e "${General::swroot}/firewall/input")		{ &General::touch("${General::swroot}/firewall/input"); }
unless (-e "${General::swroot}/firewall/outgoing")	{ &General::touch("${General::swroot}/firewall/outgoing"); }

my %fwdfwsettings=();
my %defaultNetworks=();
my %netsettings=();
my %customhost=();
my %customgrp=();
my %customlocationgrp=();
my %customnetworks=();
my %customservice=();
my %customservicegrp=();
my %ccdnet=();
my %customnetwork=();
my %ccdhost=();
my %configfwdfw=();
my %configinputfw=();
my %configoutgoingfw=();
my %ipsecconf=();
my %mainsettings=();
my %icmptypes=();
my %ovpnsettings=();
my %ipsecsettings=();
my %aliases=();
my %optionsfw=();
my %ifaces=();
my %rulehash=();

my @PROTOCOLS = ("TCP", "UDP", "ICMP", "IGMP", "AH", "ESP", "GRE","IPv6","IPIP");

# Rules for the options of a firewall rule
my @rule_options = (
	(map { $_ => { type => "one_of", choices => [ "ON" ], message => _('Invalid Input') } }
		('ACTIVE', 'LOG', 'TIME', 'USE_NAT', 'USE_SRC_PORT', 'USESRV', 'LIMIT_CON_CON', 'RATE_LIMIT', 'SYN_FLOOD_PROTECTION', 'XDP_SYNPROXY_ACCELERATION')),
	(map { $_ => { type => "one_of", choices => [ "on" ], message => _('Invalid Input') } }
		('TIME_MON', 'TIME_TUE', 'TIME_WED', 'TIME_THU', 'TIME_FRI', 'TIME_SAT', 'TIME_SUN')),
	(map { $_ => { type => "pattern", pattern => '([01]\d|2[0-3]):[0-5]\d', message => _('Invalid Input') } }
		('TIME_FROM', 'TIME_TO')),
	"RATETIME" => { type => "one_of", choices => [ "second", "minute", "hour" ], message => _('Invalid Input') },
	"PROT"     => { type => "one_of", choices => [ "template", @PROTOCOLS ], message => _('Invalid Input') },
);

# Rules for the position of a firewall rule
my @rule_position = (
	"rulepos"       => { type => "number", message => _('Invalid Input') },
	"oldrulenumber" => { type => "number", message => _('Invalid Input') },
);

my $confignet		= "${General::swroot}/fwhosts/customnetworks";
my $confighost		= "${General::swroot}/fwhosts/customhosts";
my $configgrp 		= "${General::swroot}/fwhosts/customgroups";
my $configlocationgrp	= "${General::swroot}/fwhosts/customlocationgrp";
my $configsrv 		= "${General::swroot}/fwhosts/customservices";
my $configsrvgrp	= "${General::swroot}/fwhosts/customservicegrp";
my $configccdnet 	= "${General::swroot}/ovpn/ccd.conf";
my $configccdhost	= "${General::swroot}/ovpn/ovpnconfig";
my $configipsec		= "${General::swroot}/vpn/config";
my $configipsecrw	= "${General::swroot}/vpn/settings";
my $configfwdfw		= "${General::swroot}/firewall/config";
my $configinput		= "${General::swroot}/firewall/input";
my $configoutgoing	= "${General::swroot}/firewall/outgoing";
my $configovpn		= "${General::swroot}/ovpn/settings";
my $fwoptions 		= "${General::swroot}/optionsfw/settings";
my $ifacesettings	= "${General::swroot}/ethernet/settings";
my $errormessage='';
my $hint='';
my $ipgrp="${General::swroot}/outgoing/groups";
my $tdcolor='';
my $checkorange='';
my @protocols;
&General::readhash("${General::swroot}/firewall/settings", \%fwdfwsettings);
&General::readhash("${General::swroot}/main/settings", \%mainsettings);
&General::readhash($fwoptions, \%optionsfw);
&General::readhash($ifacesettings, \%ifaces);
&General::readhash("$configovpn", \%ovpnsettings);
&General::readhash("$configipsecrw", \%ipsecsettings);
&General::readhasharray("$configipsec", \%ipsecconf);
&Header::showhttpheaders();
&Header::getcgihash(\%fwdfwsettings);

# The select boxes of the source and the destination submit the kind and the
# object in one value (e.g. "std_net_src|GREEN"). Split them into the kind
# (grp1 or grp2) and the parameter of the kind that the rest of the CGI uses.
# Only the kinds of the side are accepted. The address is typed in its own
# field, so that only the kind is submitted for it.
foreach my $side (
	[ "src_object", "grp1", "src_addr", "ipfire_src", map { "${_}_src" } qw(std_net cust_net cust_host cust_grp cust_location wg_peer ovpn_net ovpn_host ovpn_n2n ipsec_net) ],
	[ "tgt_object", "grp2", "tgt_addr", "ipfire",     map { "${_}_tgt" } qw(std_net cust_net cust_host cust_grp cust_location wg_peer ovpn_net ovpn_host ovpn_n2n ipsec_net) ],
) {
	my ($name, $grp, @kinds) = @$side;

	next unless (defined $fwdfwsettings{$name});

	my ($kind, $object) = split(/\|/, delete $fwdfwsettings{$name}, 2);

	if (defined $kind && grep { $_ eq $kind } @kinds) {
		$fwdfwsettings{$grp} = $kind;
		$fwdfwsettings{$kind} = $object if (defined $object && $kind ne $kinds[0]);
	} else {
		$errormessage = _('Invalid Input');
		$fwdfwsettings{'ACTION'} = '';
	}
}

# The select box of the services submits the kind and the name (e.g.
# "cust_srv|HTTP") which are split into grp3 and the parameter of the kind.
if (defined $fwdfwsettings{'srv_object'}) {
	my ($kind, $object) = split(/\|/, delete $fwdfwsettings{'srv_object'}, 2);

	if (defined $kind && defined $object && ($kind eq 'cust_srv' || $kind eq 'cust_srvgrp')) {
		$fwdfwsettings{'grp3'} = $kind;
		$fwdfwsettings{$kind} = $object;
	} else {
		$errormessage = _('Invalid Input');
		$fwdfwsettings{'ACTION'} = '';
	}

# Without any service the select box is empty, but the kind has always been submitted
} elsif (($fwdfwsettings{'PROT'} // '') eq 'template' && ($fwdfwsettings{'grp3'} // '') eq '') {
	$fwdfwsettings{'grp3'} = 'cust_srv';
}

# Only allow the rule files of this page as configuration file
if ($fwdfwsettings{'config'} ne '' && !grep { $_ eq $fwdfwsettings{'config'} } ($configfwdfw, $configinput, $configoutgoing)) {
	$errormessage = _('Invalid Input');
	$fwdfwsettings{'config'} = '';
	$fwdfwsettings{'ACTION'} = '';
}

# Rules are referenced by their key which must exist in the configuration file
if (grep { $fwdfwsettings{'ACTION'} eq $_ } (_('Activate or Deactivate'), _('Activate or Deactivate Logging'), 'editrule', 'deleterule', 'moveup', 'movedown', 'copyrule')) {
	my %rules = ();
	&General::readhasharray($fwdfwsettings{'config'}, \%rules) if ($fwdfwsettings{'config'} ne '');
	unless (&General::is_number($fwdfwsettings{'key'}) && exists $rules{$fwdfwsettings{'key'}}) {
		$errormessage = _('Invalid key.');
		$fwdfwsettings{'ACTION'} = '';
	}
}

# When a rule is updated, it must exist in the configuration file of its old chain
if ($fwdfwsettings{'ACTION'} eq 'saverule' && $fwdfwsettings{'updatefwrule'} eq 'on') {
	my %oldconfigs = ('FORWARDFW' => $configfwdfw, 'INPUTFW' => $configinput, 'OUTGOINGFW' => $configoutgoing);
	my %rules = ();
	&General::readhasharray($oldconfigs{$fwdfwsettings{'oldruletype'}}, \%rules) if (exists $oldconfigs{$fwdfwsettings{'oldruletype'}});
	unless (&General::is_number($fwdfwsettings{'key'}) && exists $rules{$fwdfwsettings{'key'}}) {
		$errormessage = _('Invalid key.');
		$fwdfwsettings{'ACTION'} = '';
	}
}
&Header::openpage(_('Firewall Rules'), 1, '');

####  ACTION  #####

if ($fwdfwsettings{'ACTION'} eq 'saverule')
{
	&General::readhasharray("$configfwdfw", \%configfwdfw);
	&General::readhasharray("$configinput", \%configinputfw);
	&General::readhasharray("$configoutgoing", \%configoutgoingfw);
	&General::readhash("/var/ipfire/ethernet/settings", \%netsettings);
	my $maxkey;
	#Set Variables according to the JQuery code in protocol section
	if ($fwdfwsettings{'PROT'} eq 'TCP' || $fwdfwsettings{'PROT'} eq 'UDP')
	{
		if ($fwdfwsettings{'SRC_PORT'} ne '')
		{
			$fwdfwsettings{'USE_SRC_PORT'} = 'ON';
		}
		if ($fwdfwsettings{'TGT_PORT'} ne '')
		{
			$fwdfwsettings{'USESRV'} = 'ON';
			$fwdfwsettings{'grp3'} = 'TGT_PORT';
		}
	}
	if ($fwdfwsettings{'PROT'} eq 'template')
	{
		$fwdfwsettings{'USESRV'} = 'ON';
	}

	# Check if a manual target IP is one of the IPFire's addresses.
	if ($fwdfwsettings{'grp2'} eq 'tgt_addr') {
		# Grab all available network zones.
		my @network_zones = &Network::get_available_network_zones();

		# Loop through the array of network zones.
		foreach my $zone (@network_zones) {
			# Skip red network zone.
			next if $zone eq "red";

			# Convert current zone name into upper case.
			$zone = uc($zone);

			# Generate key to access the required data from the netsettings hash.
			my $key = $zone . "_ADDRESS";

			# Obtain the configured address for the current zone from the netsettings hash.
			my $zone_address = $netsettings{$key};

			# Check if the given address and the current processed zone address are the same.
			if ($fwdfwsettings{$fwdfwsettings{'grp2'}} eq $zone_address) {
				# Map the type and target.
				$fwdfwsettings{'grp2'} = 'ipfire';
				$fwdfwsettings{$fwdfwsettings{'grp2'}} = $zone;

				# End loop.
				last;
			}
		}
	}

	# Check the source, destination, service and NAT address
	$errormessage=&checkobjects;

	if(!$errormessage){$errormessage=&checksource;}
	if(!$errormessage){&checktarget;}
	if(!$errormessage){&checkrule;}

	#check if manual ip (source) is orange network
	if ($fwdfwsettings{'grp1'} eq 'src_addr'){
		my ($sip,$scidr) = split("/",$fwdfwsettings{$fwdfwsettings{'grp1'}});
		if ( &Network::ip_address_in_network($sip, "$netsettings{'ORANGE_ADDRESS'}/$netsettings{'ORANGE_NETMASK'}")){
			$checkorange='on';
		}
	}
	#check if we try to break rules
	if(	$fwdfwsettings{'grp1'} eq 'ipfire_src' && $fwdfwsettings{'grp2'} eq 'ipfire'){
		$errormessage=_('Source and destination are identical.');
		&UI::Validate::mark($fwdfwsettings{'grp1'}, $fwdfwsettings{'grp2'});
	}
	# INPUT part
	if ($fwdfwsettings{'grp2'} eq 'ipfire') {
		$fwdfwsettings{'config'}=$configinput;
		$fwdfwsettings{'chain'} = 'INPUTFW';
		$maxkey=&General::findhasharraykey(\%configinputfw);
		%rulehash=%configinputfw;
	}elsif ($fwdfwsettings{'grp1'} eq 'ipfire_src' ){
	# OUTGOING PART
		$fwdfwsettings{'config'}=$configoutgoing;
		$fwdfwsettings{'chain'} = 'OUTGOINGFW';
		$maxkey=&General::findhasharraykey(\%configoutgoingfw);
		%rulehash=%configoutgoingfw;
	}else {
	# FORWARD PART
		$fwdfwsettings{'config'}=$configfwdfw;
		$fwdfwsettings{'chain'} = 'FORWARDFW';
		$maxkey=&General::findhasharraykey(\%configfwdfw);
		%rulehash=%configfwdfw;
	}
	#check if we have an identical rule already
	if($fwdfwsettings{'oldrulenumber'} eq $fwdfwsettings{'rulepos'}){
		foreach my $key (sort keys %rulehash){
			if (   "$fwdfwsettings{'RULE_ACTION'},$fwdfwsettings{'ACTIVE'},$fwdfwsettings{'grp1'},$fwdfwsettings{$fwdfwsettings{'grp1'}},$fwdfwsettings{'grp2'},$fwdfwsettings{$fwdfwsettings{'grp2'}},$fwdfwsettings{'USE_SRC_PORT'},$fwdfwsettings{'PROT'},$fwdfwsettings{'ICMP_TYPES'},$fwdfwsettings{'SRC_PORT'},$fwdfwsettings{'USESRV'},$fwdfwsettings{'TGT_PROT'},$fwdfwsettings{'ICMP_TGT'},$fwdfwsettings{'grp3'},$fwdfwsettings{$fwdfwsettings{'grp3'}},$fwdfwsettings{'ruleremark'},$fwdfwsettings{'LOG'},$fwdfwsettings{'TIME'},$fwdfwsettings{'TIME_MON'},$fwdfwsettings{'TIME_TUE'},$fwdfwsettings{'TIME_WED'},$fwdfwsettings{'TIME_THU'},$fwdfwsettings{'TIME_FRI'},$fwdfwsettings{'TIME_SAT'},$fwdfwsettings{'TIME_SUN'},$fwdfwsettings{'TIME_FROM'},$fwdfwsettings{'TIME_TO'},$fwdfwsettings{'USE_NAT'},$fwdfwsettings{$fwdfwsettings{'nat'}},$fwdfwsettings{'dnatport'},$fwdfwsettings{'nat'},$fwdfwsettings{'LIMIT_CON_CON'},$fwdfwsettings{'concon'},$fwdfwsettings{'RATE_LIMIT'},$fwdfwsettings{'ratecon'},$fwdfwsettings{'RATETIME'},$fwdfwsettings{'SYN_FLOOD_PROTECTION'},$fwdfwsettings{'XDP_SYNPROXY_ACCELERATION'}"
				eq "$rulehash{$key}[0],$rulehash{$key}[2],$rulehash{$key}[3],$rulehash{$key}[4],$rulehash{$key}[5],$rulehash{$key}[6],$rulehash{$key}[7],$rulehash{$key}[8],$rulehash{$key}[9],$rulehash{$key}[10],$rulehash{$key}[11],$rulehash{$key}[12],$rulehash{$key}[13],$rulehash{$key}[14],$rulehash{$key}[15],$rulehash{$key}[16],$rulehash{$key}[17],$rulehash{$key}[18],$rulehash{$key}[19],$rulehash{$key}[20],$rulehash{$key}[21],$rulehash{$key}[22],$rulehash{$key}[23],$rulehash{$key}[24],$rulehash{$key}[25],$rulehash{$key}[26],$rulehash{$key}[27],$rulehash{$key}[28],$rulehash{$key}[29],$rulehash{$key}[30],$rulehash{$key}[31],$rulehash{$key}[32],$rulehash{$key}[33],$rulehash{$key}[34],$rulehash{$key}[35],$rulehash{$key}[36],$rulehash{$key}[37],$rulehash{$key}[38]"){
					$errormessage.=_('This rule already exists.');
					if($fwdfwsettings{'oldruleremark'} ne $fwdfwsettings{'ruleremark'} && $fwdfwsettings{'updatefwrule'} eq 'on' && $fwdfwsettings{'ruleremark'} ne '' && !&General::validremark($fwdfwsettings{'ruleremark'}, 1)){
						$errormessage=_('Invalid characters in remark.')."<br>";
					}
					if($fwdfwsettings{'oldruleremark'} ne $fwdfwsettings{'ruleremark'} && $fwdfwsettings{'updatefwrule'} eq 'on' && $fwdfwsettings{'ruleremark'} ne '' && &General::validremark($fwdfwsettings{'ruleremark'}, 1)){
						$errormessage='';
					}
					if ($fwdfwsettings{'oldruleremark'} eq $fwdfwsettings{'ruleremark'}){
						$fwdfwsettings{'nosave'} = 'on';
					}
			}
		}
	}
	#check Rulepos on new Rule
	if($fwdfwsettings{'rulepos'} > 0 && !$fwdfwsettings{'oldrulenumber'}){
		$fwdfwsettings{'oldrulenumber'}=$maxkey;
		foreach my $key (sort keys %rulehash){
			if (   "$fwdfwsettings{'RULE_ACTION'},$fwdfwsettings{'ACTIVE'},$fwdfwsettings{'grp1'},$fwdfwsettings{$fwdfwsettings{'grp1'}},$fwdfwsettings{'grp2'},$fwdfwsettings{$fwdfwsettings{'grp2'}},$fwdfwsettings{'USE_SRC_PORT'},$fwdfwsettings{'PROT'},$fwdfwsettings{'ICMP_TYPES'},$fwdfwsettings{'SRC_PORT'},$fwdfwsettings{'USESRV'},$fwdfwsettings{'TGT_PROT'},$fwdfwsettings{'ICMP_TGT'},$fwdfwsettings{'grp3'},$fwdfwsettings{$fwdfwsettings{'grp3'}},$fwdfwsettings{'TIME'},$fwdfwsettings{'TIME_MON'},$fwdfwsettings{'TIME_TUE'},$fwdfwsettings{'TIME_WED'},$fwdfwsettings{'TIME_THU'},$fwdfwsettings{'TIME_FRI'},$fwdfwsettings{'TIME_SAT'},$fwdfwsettings{'TIME_SUN'},$fwdfwsettings{'TIME_FROM'},$fwdfwsettings{'TIME_TO'},$fwdfwsettings{'USE_NAT'},$fwdfwsettings{$fwdfwsettings{'nat'}},$fwdfwsettings{'dnatport'},$fwdfwsettings{'nat'},$fwdfwsettings{'LIMIT_CON_CON'},$fwdfwsettings{'concon'},$fwdfwsettings{'RATE_LIMIT'},$fwdfwsettings{'ratecon'},$fwdfwsettings{'RATETIME'},$fwdfwsettings{'XDP_SYNPROXY_ACCELERATION'}"
				eq "$rulehash{$key}[0],$rulehash{$key}[2],$rulehash{$key}[3],$rulehash{$key}[4],$rulehash{$key}[5],$rulehash{$key}[6],$rulehash{$key}[7],$rulehash{$key}[8],$rulehash{$key}[9],$rulehash{$key}[10],$rulehash{$key}[11],$rulehash{$key}[12],$rulehash{$key}[13],$rulehash{$key}[14],$rulehash{$key}[15],$rulehash{$key}[18],$rulehash{$key}[19],$rulehash{$key}[20],$rulehash{$key}[21],$rulehash{$key}[22],$rulehash{$key}[23],$rulehash{$key}[24],$rulehash{$key}[25],$rulehash{$key}[26],$rulehash{$key}[27],$rulehash{$key}[28],$rulehash{$key}[29],$rulehash{$key}[30],$rulehash{$key}[31],$rulehash{$key}[32],$rulehash{$key}[33],$rulehash{$key}[34],$rulehash{$key}[35],$rulehash{$key}[36],$rulehash{$key}[38]"){
					$errormessage.=_('This rule already exists.');
			}
		}
	}
	#check if we just close a rule
	if( $fwdfwsettings{'oldgrp1a'} eq  $fwdfwsettings{'grp1'} && $fwdfwsettings{'oldgrp1b'} eq $fwdfwsettings{$fwdfwsettings{'grp1'}} && $fwdfwsettings{'oldgrp2a'} eq  $fwdfwsettings{'grp2'} && $fwdfwsettings{'oldgrp2b'} eq $fwdfwsettings{$fwdfwsettings{'grp2'}} &&  $fwdfwsettings{'oldgrp3a'} eq $fwdfwsettings{'grp3'} && $fwdfwsettings{'oldgrp3b'} eq  $fwdfwsettings{$fwdfwsettings{'grp3'}} && $fwdfwsettings{'oldusesrv'} eq $fwdfwsettings{'USESRV'} && $fwdfwsettings{'oldruleremark'} eq $fwdfwsettings{'ruleremark'} && $fwdfwsettings{'oldruletype'} eq $fwdfwsettings{'chain'}){
		if($fwdfwsettings{'nosave'} eq 'on' && $fwdfwsettings{'updatefwrule'} eq 'on'){
			$fwdfwsettings{'nosave2'} = 'on';
			$errormessage='';
		}
	}
	#check max concurrent connections per ip address
	if ($fwdfwsettings{'LIMIT_CON_CON'} eq 'ON'){
		$errormessage .= join("", &UI::Validate::check(\%fwdfwsettings, {
			"concon" => { type => "number", required => 1, message => _('Invalid Number for Concurrent Connections') },
		}));
	}else{
		$fwdfwsettings{'concon'}='';
	}
	#check ratelimit value
	if ($fwdfwsettings{'RATE_LIMIT'} eq 'ON'){
		$errormessage .= join("", &UI::Validate::check(\%fwdfwsettings, {
			"ratecon" => { type => "number", required => 1, message => _('Invalid Value for Connections in Rate-Limit') },
		}));
	}else{
		$fwdfwsettings{'ratecon'}='';
	}
	#check rule position
	my @errors = &UI::Validate::check(\%fwdfwsettings, \@rule_position);
	$errormessage .= $errors[0] if (@errors);
	#increase counters
	if (!$errormessage){
		if ($fwdfwsettings{'nosave2'} ne 'on'){
			&saverule(\%rulehash,$fwdfwsettings{'config'});
		}
	}
	if ($errormessage){
		&newrule;
	}else{
		if($fwdfwsettings{'nosave2'} ne 'on'){
			&General::firewall_config_changed();
		}
		&base;
	}
}
if ($fwdfwsettings{'ACTION'} eq _('New Rule'))
{
	&newrule;
}
if ($fwdfwsettings{'ACTION'} eq _('Activate or Deactivate'))
{
	my %togglehash=();
	&General::readhasharray($fwdfwsettings{'config'}, \%togglehash);
	foreach my $key (sort keys %togglehash){
		if ($key eq $fwdfwsettings{'key'}){
			if ($togglehash{$key}[2] eq 'ON'){$togglehash{$key}[2]='';}else{$togglehash{$key}[2]='ON';}
		}
	}
	&General::writehasharray($fwdfwsettings{'config'}, \%togglehash);
	&General::firewall_config_changed();
	&base;
}
if ($fwdfwsettings{'ACTION'} eq _('Activate or Deactivate Logging'))
{
	my %togglehash=();
	&General::readhasharray($fwdfwsettings{'config'}, \%togglehash);
	foreach my $key (sort keys %togglehash){
		if ($key eq $fwdfwsettings{'key'}){
			if ($togglehash{$key}[17] eq 'ON'){$togglehash{$key}[17]='';}else{$togglehash{$key}[17]='ON';}
		}
	}
	&General::writehasharray($fwdfwsettings{'config'}, \%togglehash);
	&General::firewall_config_changed();
	&base;
}
if ($fwdfwsettings{'ACTION'} eq _('Apply Changes'))
{
	&General::firewall_reload();
	&base;
}
if ($fwdfwsettings{'ACTION'} eq 'editrule')
{
	$fwdfwsettings{'updatefwrule'}='on';
	&newrule;
}
if ($fwdfwsettings{'ACTION'} eq 'deleterule')
{
	&deleterule;
}
if ($fwdfwsettings{'ACTION'} eq 'moveup')
{
	&pos_up;
	&base;
}
if ($fwdfwsettings{'ACTION'} eq 'movedown')
{
	&pos_down;
	&base;
}
if ($fwdfwsettings{'ACTION'} eq 'copyrule')
{
	$fwdfwsettings{'copyfwrule'}='on';
	&newrule;
}
if ($fwdfwsettings{'ACTION'} eq '' or $fwdfwsettings{'ACTION'} eq 'reset')
{
	&base;
}
###  Functions  ####
sub addrule
{
	&Header::errorbox($errormessage);

	&Header::opensection();

	my @buttons = ({ label => _('New Rule') });

	if (&General::firewall_needs_reload()) {
		push(@buttons, { label => _('Apply Changes'), style => "danger" });
	}

	print UI::Form::button_bar(@buttons);

	&Header::closesection();
	&viewtablerule;
}
sub base
{
	&Header::warningbox($hint);
	&addrule;
}
sub changerule
{
	my $oldchain=shift;
	$fwdfwsettings{'updatefwrule'}='';
	$fwdfwsettings{'config'}=$oldchain;
	$fwdfwsettings{'nobase'}='on';
	&deleterule;
}
sub checksource
{
	my ($ip,$subnet);
	#check ip-address if manual
	if ($fwdfwsettings{'src_addr'} eq $fwdfwsettings{$fwdfwsettings{'grp1'}} && $fwdfwsettings{'src_addr'} ne ''){
		#check if ip with subnet
		if ($fwdfwsettings{'src_addr'} =~ /^(.*?)\/(.*?)$/) {
			($ip,$subnet)=split (/\//,$fwdfwsettings{'src_addr'});
			$subnet = &Network::get_prefix("$ip/$subnet");
			$fwdfwsettings{'isip'}='on';
		}
		#check if only ip
		if($fwdfwsettings{'src_addr'}=~/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/){
			$ip=$fwdfwsettings{'src_addr'};
			$subnet = '32';
			$fwdfwsettings{'isip'}='on';
		}

		if ($fwdfwsettings{'isip'} ne 'on'){
			if (&Network::valid_mac($fwdfwsettings{'src_addr'})){
				$fwdfwsettings{'ismac'}='on';
			}
		}
		if ($fwdfwsettings{'isip'} eq 'on'){
			#remove leading zero
			$ip = &Network::ip_remove_zero($ip);

			##check if ip is valid
			if (! &Network::check_ip_address($ip)){
				$errormessage.=_('Invalid source MAC/IP address.')."<br>";
				&UI::Validate::mark("src_addr");
				return $errormessage;
			}
			#check and form valid IP
			$ip=&Network::ip2bin($ip);
			$ip=&Network::bin2ip($ip);
			#check if net or broadcast
			$fwdfwsettings{'src_addr'}="$ip/$subnet";
			if(!&Network::check_subnet($fwdfwsettings{'src_addr'})){
				$errormessage.=_('Invalid source MAC/IP address.')."<br>";
				&UI::Validate::mark("src_addr");
				return $errormessage;
			}
		}
		if ($fwdfwsettings{'isip'} ne 'on' && $fwdfwsettings{'ismac'} ne 'on'){
			$errormessage.=_('Invalid source MAC/IP address.')."<br>";
			&UI::Validate::mark("src_addr");
			return $errormessage;
		}
	}elsif($fwdfwsettings{'src_addr'} eq $fwdfwsettings{$fwdfwsettings{'grp1'}} && $fwdfwsettings{'src_addr'} eq ''){
		$fwdfwsettings{'grp1'}='std_net_src';
		$fwdfwsettings{$fwdfwsettings{'grp1'}} = 'ALL';
	}

	#check empty fields
	if ($fwdfwsettings{$fwdfwsettings{'grp1'}} eq ''){ $errormessage.=_('No source selected.')."<br>"; &UI::Validate::mark($fwdfwsettings{'grp1'}); }
	if($fwdfwsettings{'USE_SRC_PORT'} eq 'ON' && ($fwdfwsettings{'PROT'} eq 'TCP' || $fwdfwsettings{'PROT'} eq 'UDP' || $fwdfwsettings{'PROT'} eq 'template') && $fwdfwsettings{'SRC_PORT'} ne ''){
		my @parts=split(",",$fwdfwsettings{'SRC_PORT'});
		my @values=();
		foreach (@parts){
			chomp($_);
			if ($_ =~ /^(\d+)\-(\d+)$/ || $_ =~ /^(\d+)\:(\d+)$/) {
				my $check;
				#change dashes with :
				$_=~ tr/-/:/;
				if ($_ eq "*") {
					push(@values,"1:65535");
					$check='on';
				}
				if ($_ =~ /^(\D)\:(\d+)$/ || $_ =~ /^(\D)\-(\d+)$/) {
					push(@values,"1:$2");
					$check='on';
				}
				if ($_ =~ /^(\d+)\:(\D)$/ || $_ =~ /^(\d+)\-(\D)$/ ) {
					push(@values,"$1:65535");
					$check='on'
				}
				if (my $error = &General::validportrange($_, 'destination')) {
					$errormessage .= $error;
					&UI::Validate::mark("SRC_PORT");
				}
				if(!$check){
					push (@values,$_);
				}
			}else{
				if (&Network::check_port($_)){
					push (@values,$_);
				}else{
					$errormessage .= _('Source port must be a valid port number or port range.')."<br>";
					&UI::Validate::mark("SRC_PORT");
				}
			}
		}
		# Keep what has been entered if it is invalid
		unless (&UI::Validate::invalid("SRC_PORT")) {
			$fwdfwsettings{'SRC_PORT'}=join("|",@values);
		}
	}
	return $errormessage;
}
sub checktarget
{
	my ($ip,$subnet);
	&General::readhasharray("$configsrv", \%customservice);
	#check DNAT settings (has to be single Host and single Port or portrange)
	if ($fwdfwsettings{'USE_NAT'} eq 'ON' && $fwdfwsettings{'nat'} eq 'dnat'){
		if($fwdfwsettings{'grp2'} eq 'tgt_addr' || $fwdfwsettings{'grp2'} eq 'cust_host_tgt' || $fwdfwsettings{'grp2'} eq 'ovpn_host_tgt'){
			# Check if a manual entered IP is a single Host (if set)
			if ($fwdfwsettings{'grp2'} eq 'tgt_addr') {
				# Split input into address and prefix (if provided).
				my ($address, $subnet) = split ('/', $fwdfwsettings{$fwdfwsettings{'grp2'}});

				# Check if a subnet is given.
				if ($subnet) {
					# Check if the prefix or subnetmask is for a single host.
					unless ($subnet eq "32" || $subnet eq "255.255.255.255") {
						# Set error message.
						$errormessage=_('You have to select a single host for DNAT. Groups or networks are not allowed.')."<br>";
						&UI::Validate::mark($fwdfwsettings{'grp2'});

						# Return the error.
						return $errormessage;
					}
				}
			}

			#check if Port is a single Port or portrange
			if ($fwdfwsettings{'nat'} eq 'dnat' &&  $fwdfwsettings{'grp3'} eq 'TGT_PORT'){
				if(($fwdfwsettings{'PROT'} ne 'TCP'|| $fwdfwsettings{'PROT'} ne 'UDP') && $fwdfwsettings{'TGT_PORT'} eq ''){
					$errormessage=_('Destination:')." "._('You have to select a single port or port range (tcp/udp) for NAT')."<br>";
					&UI::Validate::mark("TGT_PORT");
					return $errormessage;
				}
				if (($fwdfwsettings{'PROT'} eq 'TCP'|| $fwdfwsettings{'PROT'} eq 'UDP') && $fwdfwsettings{'TGT_PORT'} ne '' && !&check_natport($fwdfwsettings{'TGT_PORT'})){
					$errormessage=_('Destination:')." "._('You have to select a single port or port range (tcp/udp) for NAT')."<br>";
					&UI::Validate::mark("TGT_PORT");
					return $errormessage;
				}
			}
		}else{
			if ($fwdfwsettings{'grp2'} ne 'ipfire'){
				$errormessage=_('You have to select a single host for DNAT. Groups or networks are not allowed.')."<br>";
				&UI::Validate::mark($fwdfwsettings{'grp2'});
				return $errormessage;
			}
		}
	}
	if ($fwdfwsettings{'tgt_addr'} eq $fwdfwsettings{$fwdfwsettings{'grp2'}} && $fwdfwsettings{'tgt_addr'} ne ''){
		#check if ip with subnet
		if ($fwdfwsettings{'tgt_addr'} =~ /^(.*?)\/(.*?)$/) {
			($ip,$subnet)=split (/\//,$fwdfwsettings{'tgt_addr'});
			$subnet = &Network::get_prefix("$ip/$subnet");
		}

		#check if only ip
		if($fwdfwsettings{'tgt_addr'}=~/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/){
			$ip=$fwdfwsettings{'tgt_addr'};
			$subnet='32';
		}
		#remove leading zero
		$ip = &Network::ip_remove_zero($ip);

		#check if ip is valid
		if (! &Network::check_ip_address($ip)){
			$errormessage.=_('Invalid destination IP address.')."<br>";
			&UI::Validate::mark("tgt_addr");
			return $errormessage;
		}
		#check and form valid IP
		$ip=&Network::ip2bin($ip);
		$ip=&Network::bin2ip($ip);
		$fwdfwsettings{'tgt_addr'}="$ip/$subnet";
		if(!&Network::check_subnet($fwdfwsettings{'tgt_addr'})){
			$errormessage.=_('Invalid destination IP address.')."<br>";
			&UI::Validate::mark("tgt_addr");
			return $errormessage;
		}
	}elsif($fwdfwsettings{'tgt_addr'} eq $fwdfwsettings{$fwdfwsettings{'grp2'}} && $fwdfwsettings{'tgt_addr'} eq ''){
		$fwdfwsettings{'grp2'}='std_net_tgt';
		$fwdfwsettings{$fwdfwsettings{'grp2'}} = 'ALL';
	}
	#check for mac in targetgroup
	if ($fwdfwsettings{'grp2'} eq 'cust_grp_tgt'){
		&General::readhasharray("$configgrp", \%customgrp);
		&General::readhasharray("$confighost", \%customhost);
		foreach my $grpkey (sort keys %customgrp){
			foreach my $hostkey (sort keys %customhost){
				if ($customgrp{$grpkey}[2] eq $customhost{$hostkey}[0] && $customgrp{$grpkey}[0] eq $fwdfwsettings{$fwdfwsettings{'grp2'}} && $customhost{$hostkey}[1] eq 'mac'){
					$hint=_('The destination group contains MAC addresses, which will be skipped during rule creation.');
					return $hint;
				}
			}
		}
	}
	#check empty fields
	if ($fwdfwsettings{$fwdfwsettings{'grp2'}} eq ''){ $errormessage.=_('No destination selected.')."<br>"; &UI::Validate::mark($fwdfwsettings{'grp2'}); }
	#check tgt services
	if ($fwdfwsettings{'USESRV'} eq 'ON'){
		if ($fwdfwsettings{'grp3'} eq 'cust_srv'){
			$fwdfwsettings{'TGT_PROT'}='';
			$fwdfwsettings{'ICMP_TGT'}='';
			$fwdfwsettings{'TGT_PORT'}='';
		}
		if ($fwdfwsettings{'grp3'} eq 'cust_srvgrp'){
			$fwdfwsettings{'TGT_PROT'}='';
			$fwdfwsettings{'ICMP_TGT'}='';
			$fwdfwsettings{'TGT_PORT'}='';
			#check target service
			if($fwdfwsettings{$fwdfwsettings{'grp3'}} eq ''){
				$errormessage.=_('The destination service group is empty');
				&UI::Validate::mark("cust_srvgrp", "srv_object");
			}
		}
		if ($fwdfwsettings{'grp3'} eq 'TGT_PORT'){
			if ($fwdfwsettings{'PROT'} eq 'TCP' || $fwdfwsettings{'PROT'} eq 'UDP'){
				if ($fwdfwsettings{'TGT_PORT'} ne ''){
					if ($fwdfwsettings{'TGT_PORT'} =~ "," && $fwdfwsettings{'USE_NAT'} && $fwdfwsettings{'nat'} eq 'dnat') {
						$errormessage=_('You have to select a single port or port range (tcp/udp) for NAT')."<br>";
						&UI::Validate::mark("TGT_PORT");
						return $errormessage;
					}
					my @parts=split(",",$fwdfwsettings{'TGT_PORT'});
					my @values=();
					foreach (@parts){
						chomp($_);
						if ($_ =~ /^(\d+)\-(\d+)$/ || $_ =~ /^(\d+)\:(\d+)$/) {
							my $check;
							#change dashes with :
							$_=~ tr/-/:/;
							if ($_ eq "*") {
								push(@values,"1:65535");
								$check='on';
							}
							if ($_ =~ /^(\D)\:(\d+)$/ || $_ =~ /^(\D)\-(\d+)$/) {
								push(@values,"1:$2");
								$check='on';
							}
							if ($_ =~ /^(\d+)\:(\D)$/ || $_ =~ /^(\d+)\-(\D)$/) {
								push(@values,"$1:65535");
								$check='on'
							}
							if (my $error = &General::validportrange($_, 'destination')) {
								$errormessage .= $error;
								&UI::Validate::mark("TGT_PORT");
							}
							if(!$check){
								push (@values,$_);
							}
						}else{
							if (&Network::check_port($_)){
								push (@values,$_);
							}else{
								$errormessage=_('Invalid destination port.');
								&UI::Validate::mark("TGT_PORT");
								return $errormessage;
							}
						}
					}
					# Keep what has been entered if it is invalid
					unless (&UI::Validate::invalid("TGT_PORT")) {
						$fwdfwsettings{'TGT_PORT'}=join("|",@values);
					}
				}
			}elsif ($fwdfwsettings{'PROT'} eq 'GRE'){
					$fwdfwsettings{$fwdfwsettings{'grp3'}} = '';
					$fwdfwsettings{'TGT_PORT'} = '';
					$fwdfwsettings{'ICMP_TGT'} = '';
			}elsif ($fwdfwsettings{'PROT'} eq 'ESP'){
					$fwdfwsettings{$fwdfwsettings{'grp3'}} = '';
					$fwdfwsettings{'TGT_PORT'} = '';
					$fwdfwsettings{'ICMP_TGT'}='';
			}elsif ($fwdfwsettings{'PROT'} eq 'AH'){
					$fwdfwsettings{$fwdfwsettings{'grp3'}} = '';
					$fwdfwsettings{'TGT_PORT'} = '';
					$fwdfwsettings{'ICMP_TGT'}='';
			}elsif ($fwdfwsettings{'PROT'} eq 'ICMP'){
				$fwdfwsettings{$fwdfwsettings{'grp3'}} = '';
				$fwdfwsettings{'TGT_PORT'} = '';
			}
		}
	}
	#check targetport
	if ($fwdfwsettings{'USESRV'} ne 'ON'){
		$fwdfwsettings{'grp3'}='';
		$fwdfwsettings{$fwdfwsettings{'grp3'}}='';
		$fwdfwsettings{'ICMP_TGT'}='';
	}
	#check timeframe
	if($fwdfwsettings{'TIME'} eq 'ON'){
		if($fwdfwsettings{'TIME_MON'} eq '' && $fwdfwsettings{'TIME_TUE'} eq '' && $fwdfwsettings{'TIME_WED'} eq '' && $fwdfwsettings{'TIME_THU'} eq '' && $fwdfwsettings{'TIME_FRI'} eq '' && $fwdfwsettings{'TIME_SAT'} eq '' && $fwdfwsettings{'TIME_SUN'} eq ''){
			$errormessage=_('You have to select at least one day.');
			&UI::Validate::mark("TIME");
			return $errormessage;
		}
	}
	return $errormessage;
}
sub check_natport
{
	my $val=shift;
	if($fwdfwsettings{'USE_NAT'} eq 'ON' && $fwdfwsettings{'nat'} eq 'dnat' && $fwdfwsettings{'dnatport'} ne ''){
		if ($fwdfwsettings{'dnatport'} =~ /^(\d+)\-(\d+)$/) {
			$fwdfwsettings{'dnatport'} =~ tr/-/:/;
			if ($fwdfwsettings{'dnatport'} eq "*") {
				$fwdfwsettings{'dnatport'}="1:65535";
			}
			if ($fwdfwsettings{'dnatport'} =~ /^(\D)\:(\d+)$/) {
				$fwdfwsettings{'dnatport'} = "1:$2";
			}
			if ($fwdfwsettings{'dnatport'} =~ /^(\d+)\:(\D)$/) {
				$fwdfwsettings{'dnatport'} ="$1:65535";
			}
		}
		return 1;
	}
	if ($val =~ "," || $val>65536 || $val<0){
		return 0;
	}
	return 1;
}
sub checkrule
{
	#check rule options (the action is always ACCEPT with NAT)
	my @errors = &UI::Validate::check(\%fwdfwsettings, [
		($fwdfwsettings{'USE_NAT'} ne 'ON')
			? ("RULE_ACTION" => { type => "one_of", choices => [ "ACCEPT", "DROP", "REJECT" ], required => 1, message => _('Invalid Input') }) : (),
		@rule_options,
	]);
	if (@errors) {
		$errormessage=$errors[0]."<br>";
		return;
	}
	#check valid port for NAT
	if($fwdfwsettings{'USE_NAT'} eq 'ON'){
		#RULE_ACTION must be ACCEPT if we use NAT
		$fwdfwsettings{'RULE_ACTION'} = 'ACCEPT';

		#if no dnat or snat selected errormessage
		if ($fwdfwsettings{'nat'} eq ''){
			$errormessage=_('Please pick Source NAT or Destination NAT from the NAT section.');
			&UI::Validate::mark("nat");
			return;
		}

		#if using snat, the external port has to be empty
		if ($fwdfwsettings{'nat'} eq 'snat' && $fwdfwsettings{'dnatport'} ne ''){
			$errormessage=_('The external port has to be empty when using Source NAT rules.');
			&UI::Validate::mark("dnatport");
			return;
		}
		#if no dest port is given in nat area, take target host port
		if($fwdfwsettings{'nat'} eq 'dnat' && $fwdfwsettings{'grp3'} eq 'TGT_PORT' && $fwdfwsettings{'dnatport'} eq ''){$fwdfwsettings{'dnatport'}=$fwdfwsettings{'TGT_PORT'};}
		if($fwdfwsettings{'TGT_PORT'} eq '' && $fwdfwsettings{'dnatport'} ne '' && ($fwdfwsettings{'PROT'} eq 'TCP' || $fwdfwsettings{'PROT'} eq 'UDP')){
			$errormessage=_('Cannot use external port (NAT) when no destination port is defined.');
			&UI::Validate::mark("dnatport", "TGT_PORT");
			return;
		}
		#check if port given in nat area is a single valid port or portrange
		if($fwdfwsettings{'nat'} eq 'dnat' && $fwdfwsettings{'TGT_PORT'} ne '' && !&check_natport($fwdfwsettings{'dnatport'})){
			$errormessage=_('Destination:')." "._('You have to select a single port or port range (tcp/udp) for NAT')."<br>";
			&UI::Validate::mark("dnatport");
		}elsif($fwdfwsettings{'USESRV'} eq 'ON' && $fwdfwsettings{'grp3'} eq 'cust_srv'){
			my $custsrvport;
			#get service Protocol and Port
			foreach my $key (sort keys %customservice){
				if($fwdfwsettings{$fwdfwsettings{'grp3'}} eq $customservice{$key}[0]){
					if ($customservice{$key}[2] ne 'TCP' && $customservice{$key}[2] ne 'UDP'){
						$errormessage=_('Destination:')." "._('You have to select a single port or port range (tcp/udp) for NAT')."<br>";
						&UI::Validate::mark("cust_srv", "srv_object");
					}
					$custsrvport= $customservice{$key}[1];
				}
			}
			if($fwdfwsettings{'nat'} eq 'dnat' && $fwdfwsettings{'dnatport'} eq ''){$fwdfwsettings{'dnatport'}=$custsrvport;}
		}
		#check if DNAT port is multiple
		if($fwdfwsettings{'nat'} eq 'dnat' && $fwdfwsettings{'dnatport'} ne ''){
			my @parts=split(",",$fwdfwsettings{'dnatport'});
					my @values=();
					foreach (@parts){
						chomp($_);
						if ($_ =~ /^(\d+)\-(\d+)$/ || $_ =~ /^(\d+)\:(\d+)$/) {
							my $check;
							#change dashes with :
							$_=~ tr/-/:/;
							if ($_ eq "*") {
								push(@values,"1:65535");
								$check='on';
							}
							if ($_ =~ /^(\D)\:(\d+)$/ || $_ =~ /^(\D)\-(\d+)$/) {
								push(@values,"1:$2");
								$check='on';
							}
							if ($_ =~ /^(\d+)\:(\D)$/ || $_ =~ /^(\d+)\-(\D)$/) {
								push(@values,"$1:65535");
								$check='on'
							}
							if (my $error = &General::validportrange($_, 'destination')) {
								$errormessage .= $error;
								&UI::Validate::mark("dnatport");
							}
							if(!$check){
								push (@values,$_);
							}
						}else{
							if (&Network::check_port($_)){
								push (@values,$_);
							}else{
								$errormessage .= _('Destination port must be a valid port number or port range.')."<br>";
								&UI::Validate::mark("dnatport");
							}
						}
					}
					# Keep what has been entered if it is invalid
					unless (&UI::Validate::invalid("dnatport")) {
						$fwdfwsettings{'dnatport'}=join("|",@values);
					}
		}
		#check if a rule with prot tcp or udp and ports is edited and now prot is "all", then delete all ports
		if($fwdfwsettings{'PROT'} eq ''){
			$fwdfwsettings{'dnatport'}='';
		}
	}else{
		#the external port is only used with NAT
		$fwdfwsettings{'dnatport'}='';
	}
	#check valid remark
	if ($fwdfwsettings{'ruleremark'} ne '' && !&General::validremark($fwdfwsettings{'ruleremark'}, 1)){
		$errormessage.=_('Invalid characters in remark.')."<br>";
		&UI::Validate::mark("ruleremark");
	}
	#check if source and target identical
	if ($fwdfwsettings{$fwdfwsettings{'grp1'}} eq $fwdfwsettings{$fwdfwsettings{'grp2'}} && $fwdfwsettings{$fwdfwsettings{'grp1'}} ne 'ALL' && $fwdfwsettings{'grp2'} ne 'ipfire'){
		$errormessage=_('Source and destination are identical.');
		&UI::Validate::mark($fwdfwsettings{'grp1'}, $fwdfwsettings{'grp2'});
		return $errormessage;
	}
	#get source and targetip address if possible
	my ($sip,$scidr,$tip,$tcidr);
	($sip,$scidr)=&get_ip("src","grp1");
	($tip,$tcidr)=&get_ip("tgt","grp2");
	#check same iprange in source and target
	if ($sip ne '' && $scidr ne '' && $tip ne '' && $tcidr ne ''){
		my $networkip1=&Network::get_netaddress("$sip/$scidr");
		my $networkip2=&Network::get_netaddress("$tip/$tcidr");
		if ($scidr gt $tcidr){
			if ( &Network::ip_address_in_network($networkip1, "$tip/$tcidr")){
				$errormessage.=_('Source and destination IP addresses are from the same subnet.');
				&UI::Validate::mark($fwdfwsettings{'grp1'}, $fwdfwsettings{'grp2'});
			}
		}elsif($scidr eq $tcidr && $scidr eq '32'){
			my ($sbyte1,$sbyte2,$sbyte3,$sbyte4)=split(/\./,$networkip1);
			my ($tbyte1,$tbyte2,$tbyte3,$tbyte4)=split(/\./,$networkip2);
				if ($sbyte1 eq $tbyte1 && $sbyte2 eq $tbyte2 && $sbyte3 eq $tbyte3){
					$hint=_('The last generated rule may never match, because source and destination subnets may overlap.')."<br>";
					$hint.=_('Please double-check if this rule makes sense:')." Source: " . &Header::escape("$networkip1/$scidr") . " Target: " . &Header::escape("$networkip2/$tcidr") . "<br>";
				}
		}else{
			if ( &Network::ip_address_in_network($networkip2, "$sip/$scidr") ){
			$errormessage.=_('Source and destination IP addresses are from the same subnet.') . &Header::escape($fwdfwsettings{'grp1'}) .&Header::escape($fwdfwsettings{$fwdfwsettings{'grp1'}}) . &Header::escape($fwdfwsettings{'grp2'}) . &Header::escape($fwdfwsettings{$fwdfwsettings{'grp2'}});
			&UI::Validate::mark($fwdfwsettings{'grp1'}, $fwdfwsettings{'grp2'});
			}
		}
	}
	#when icmp selected, no source and targetport allowed
	if (($fwdfwsettings{'PROT'} ne '' && $fwdfwsettings{'PROT'} ne 'TCP' && $fwdfwsettings{'PROT'} ne 'UDP' && $fwdfwsettings{'PROT'} ne 'template') && ($fwdfwsettings{'USESRV'} eq 'ON' || $fwdfwsettings{'USE_SRC_PORT'} eq 'ON')){
		$errormessage.=_('Source- or target port are not allowed with selected protocol');
		&UI::Validate::mark("PROT");
		return;
	}
	#change protocol if prot not equal dest single service
	if ($fwdfwsettings{'grp3'} eq 'cust_srv'){
		foreach my $key (sort keys %customservice){
			if($customservice{$key}[0] eq $fwdfwsettings{$fwdfwsettings{'grp3'}}){
				if ($customservice{$key}[2] ne $fwdfwsettings{'PROT'}){
					$fwdfwsettings{'PROT'} = $customservice{$key}[2];
					last;
				}
			}
		}
	}
	#check source and destination protocol if source manual and dest servicegroup
	if ($fwdfwsettings{'grp3'} eq 'cust_srvgrp'){
		$fwdfwsettings{'PROT'} = '';
	}
	#ATTENTION: $fwdfwsetting{'TGT_PROT'} deprecated since 30.09.2013
	$fwdfwsettings{'TGT_PROT'}=''; #Set field empty (deprecated)
	#Check ICMP Types
	if ($fwdfwsettings{'PROT'} eq 'ICMP'){
		$fwdfwsettings{'USE_SRC_PORT'}='';
		$fwdfwsettings{'SRC_PORT'}='';
		#$fwdfwsettings{'USESRV'}='';
		$fwdfwsettings{'TGT_PORT'}='';
		&General::readhasharray("${General::swroot}/fwhosts/icmp-types", \%icmptypes);
		foreach my $key (keys %icmptypes){
			if($fwdfwsettings{'ICMP_TYPES'} eq "$icmptypes{$key}[0] ($icmptypes{$key}[1])"){
				$fwdfwsettings{'ICMP_TYPES'}="$icmptypes{$key}[0]";
			}
		}
		#check if the ICMP type exists
		if ($fwdfwsettings{'ICMP_TYPES'} ne '' && $fwdfwsettings{'ICMP_TYPES'} ne 'All ICMP-Types' && !grep { $icmptypes{$_}[0] eq $fwdfwsettings{'ICMP_TYPES'} } keys %icmptypes){
			$errormessage=_('Invalid Input')."<br>";
			&UI::Validate::mark("ICMP_TYPES");
			return;
		}
	}elsif($fwdfwsettings{'PROT'} eq 'GRE'){
		$fwdfwsettings{'USE_SRC_PORT'}='';
		$fwdfwsettings{'SRC_PORT'}='';
		$fwdfwsettings{'ICMP_TYPES'}='';
		$fwdfwsettings{'USESRV'}='';
		$fwdfwsettings{'TGT_PORT'}='';
	}elsif($fwdfwsettings{'PROT'} eq 'ESP'){
		$fwdfwsettings{'USE_SRC_PORT'}='';
		$fwdfwsettings{'SRC_PORT'}='';
		$fwdfwsettings{'ICMP_TYPES'}='';
		$fwdfwsettings{'USESRV'}='';
		$fwdfwsettings{'TGT_PORT'}='';
	}elsif($fwdfwsettings{'PROT'} eq 'AH'){
		$fwdfwsettings{'USE_SRC_PORT'}='';
		$fwdfwsettings{'SRC_PORT'}='';
		$fwdfwsettings{'ICMP_TYPES'}='';
		$fwdfwsettings{'USESRV'}='';
		$fwdfwsettings{'TGT_PORT'}='';
	}elsif($fwdfwsettings{'PROT'} eq 'IGMP'){
		$fwdfwsettings{'USE_SRC_PORT'}='';
		$fwdfwsettings{'SRC_PORT'}='';
		$fwdfwsettings{'ICMP_TYPES'}='';
		$fwdfwsettings{'USESRV'}='';
		$fwdfwsettings{'TGT_PORT'}='';
	}elsif($fwdfwsettings{'PROT'} eq 'IPv6'){
		$fwdfwsettings{'USE_SRC_PORT'}='';
		$fwdfwsettings{'SRC_PORT'}='';
		$fwdfwsettings{'ICMP_TYPES'}='';
		$fwdfwsettings{'USESRV'}='';
		$fwdfwsettings{'TGT_PORT'}='';
	}elsif($fwdfwsettings{'PROT'} eq 'IPIP'){
		$fwdfwsettings{'USE_SRC_PORT'}='';
		$fwdfwsettings{'SRC_PORT'}='';
		$fwdfwsettings{'ICMP_TYPES'}='';
		$fwdfwsettings{'USESRV'}='';
		$fwdfwsettings{'TGT_PORT'}='';
	}elsif($fwdfwsettings{'PROT'} ne 'TCP' && $fwdfwsettings{'PROT'} ne 'UDP'){
		$fwdfwsettings{'ICMP_TYPES'}='';
		$fwdfwsettings{'SRC_PORT'}='';
		$fwdfwsettings{'TGT_PORT'}='';
	}elsif($fwdfwsettings{'PROT'} ne 'ICMP'){
		$fwdfwsettings{'ICMP_TYPES'}='';
	}
}
sub checkvpn
{
	my $ip=shift;
	#Test if manual IP is part of static OpenVPN networks
	&General::readhasharray("$configccdnet", \%ccdnet);
	foreach my $key (sort keys %ccdnet){
		my ($vpnip,$vpnsubnet) = split ("/",$ccdnet{$key}[1]);
		if (&Network::ip_address_in_network($ip, "$vpnip/$vpnsubnet")){
			return 0;
		}
	}
	# A Test if manual ip is part of dynamic openvpn subnet is made in getcolor
	# because if one creates a custom host with the ip, we need to check the color there!
	# It does not make sense to check this here

	# Test if manual IP is part of an OpenVPN N2N subnet does also not make sense here
	# Is also checked in getcolor

	# Test if manual ip is part of an IPsec Network is also checked in getcolor
	return 1;
}
sub checkvpncolor
{

}
sub deleterule
{
	my %delhash=();
	&General::readhasharray($fwdfwsettings{'config'}, \%delhash);
	foreach my $key (sort {$a <=> $b} keys %delhash){
		if ($key >= $fwdfwsettings{'key'}) {
			my $next = $key + 1;
			if (exists $delhash{$next}) {
				# Replace the whole rule, so that no fields of the old rule are left behind
				$delhash{$key} = [ @{$delhash{$next}} ];
			}
		}
	}
	# Remove the very last entry.
	my $last_key = (sort {$a <=> $b} keys %delhash)[-1];
	delete $delhash{$last_key};

	&General::writehasharray($fwdfwsettings{'config'}, \%delhash);
	&General::firewall_config_changed();

	if($fwdfwsettings{'nobase'} ne 'on'){
		&base;
	}
}
sub disable_rule
{
	my $key1=shift;
	&General::readhasharray("$configfwdfw", \%configfwdfw);
	foreach my $key (sort keys %configfwdfw){
			if ($key eq $key1 ){
			if ($configfwdfw{$key}[2] eq 'ON'){$configfwdfw{$key}[2]='';}
		}
	}
	&General::writehasharray("$configfwdfw", \%configfwdfw);
	&General::firewall_config_changed();
}
sub fillselect
{
	my %hash=%{(shift)};

	return map { $hash{$_}[0] } sort { ncmp($hash{$a}[0],$hash{$b}[0]) } keys %hash;
}
# Returns the radio buttons to select a network, host, group, location or VPN
# as source or destination. Each one has a select box with the same name as
# its value and ID (the JavaScript checks the radio button when the select
# box is changed).
sub gen_dd_block
{
	my $srctgt = shift;
	my $grp=shift;
	my $helper='';
	my @options = ();

	# The currently selected object
	my $selected = $fwdfwsettings{$fwdfwsettings{$grp}} // "";

	# Standard networks
	my @networks = ();
	foreach my $network (sort keys %defaultNetworks)
		{
			next if($defaultNetworks{$network}{'NAME'} eq "IPFire");

			my $defnet="$defaultNetworks{$network}{'NAME'}_NETADDRESS";
			my $defsub="$defaultNetworks{$network}{'NAME'}_NETMASK";
			my $defsub1=&Network::convert_netmask2prefix($ifaces{$defsub});
			$ifaces{$defnet}='' if ($defaultNetworks{$network}{'NAME'} eq 'RED');
			if ($ifaces{$defnet}){
				push(@networks, [ $defaultNetworks{$network}{'NAME'}, "$network ($ifaces{$defnet}/$defsub1)" ]);
			}else{
				push(@networks, [ $defaultNetworks{$network}{'NAME'}, $network ]);
			}
		}
	push(@options, [ "std_net_$srctgt", _('Standard Networks:'), id => "std_net_$srctgt", fields => [
		{ type => "select", name => "std_net_$srctgt", options => \@networks,
			selected => ($fwdfwsettings{$grp} =~ /std_net_/) ? $selected : "" },
	] ]);

	#custom networks
	if (! -z $confignet || $optionsfw{'SHOWDROPDOWN'} eq 'on'){
		push(@options, [ "cust_net_$srctgt", _('Networks'), id => "cust_net_$srctgt", fields => [
			{ type => "select", name => "cust_net_$srctgt", options => [ &fillselect(\%customnetwork) ], selected => $selected },
		] ]);
	}
	#custom hosts
	if (! -z $confighost || $optionsfw{'SHOWDROPDOWN'} eq 'on'){
		push(@options, [ "cust_host_$srctgt", _('Hosts'), id => "cust_host_$srctgt", fields => [
			{ type => "select", name => "cust_host_$srctgt", options => [ &fillselect(\%customhost) ], selected => $selected },
		] ]);
	}
	#custom groups
	if (! -z $configgrp || $optionsfw{'SHOWDROPDOWN'} eq 'on'){
		my @groups = ();
		foreach my $key (sort { ncmp($customgrp{$a}[0],$customgrp{$b}[0]) } keys %customgrp) {
			# Skip empty groups unless the rule uses one
			if($helper ne $customgrp{$key}[0] && ($customgrp{$key}[2] ne 'none'
					|| ($fwdfwsettings{$grp} eq "cust_grp_$srctgt" && $customgrp{$key}[0] eq $selected))){
				push(@groups, $customgrp{$key}[0]);
			}
			$helper=$customgrp{$key}[0];
		}
		push(@options, [ "cust_grp_$srctgt", _('Network/Host Groups'), id => "cust_grp_$srctgt", fields => [
			{ type => "select", name => "cust_grp_$srctgt", options => \@groups, selected => $selected },
		] ]);
	}
	# Locations / groups.
	my @locations = ();

	# Add Location groups to dropdown.
	if (!-z $configlocationgrp) {
		my @groups = ();
		foreach my $key (sort { ncmp($customlocationgrp{$a}[0],$customlocationgrp{$b}[0]) } keys %customlocationgrp) {
			# Only show a group once and group with elements (or the one the rule uses).
			if($helper ne $customlocationgrp{$key}[0] && ($customlocationgrp{$key}[2] ne 'none'
					|| ($fwdfwsettings{$grp} eq "cust_location_$srctgt" && "group:$customlocationgrp{$key}[0]" eq $selected))) {
				push(@groups, [ "group:$customlocationgrp{$key}[0]", $customlocationgrp{$key}[0] ]);
			}
			$helper=$customlocationgrp{$key}[0];
		}
		push(@locations, { group => _('Location Groups'), options => \@groups });
	}

	# Add locations.
	push(@locations, { group => _('Location'), options => [
		map { [ $_, "$_ - " . &Location::Functions::get_full_country_name($_) ] } &Location::Functions::get_locations()
	] });

	push(@options, [ "cust_location_$srctgt", _('Location'), id => "cust_location_$srctgt", fields => [
		{ type => "select", name => "cust_location_$srctgt", options => \@locations, selected => $selected },
	] ]);

	# WireGuard Peers
	if (%Wireguard::peers || $optionsfw{'SHOWDROPDOWN'} eq 'on') {
		# Sort peers by name
		my @peers = map { &Wireguard::load_peer($_)->{'NAME'} }
			sort { $Wireguard::peers{$a}[2] cmp $Wireguard::peers{$b}[2] } keys %Wireguard::peers;

		push(@options, [ "wg_peer_$srctgt", _('WireGuard Peers'), id => "wg_peer_$srctgt", fields => [
			{ type => "select", name => "wg_peer_$srctgt", options => \@peers, selected => $selected },
		] ]);
	}

	# CCD networks
	if( ! -z $configccdnet || $optionsfw{'SHOWDROPDOWN'} eq 'on'){
		push(@options, [ "ovpn_net_$srctgt", _('OpenVPN Networks:'), id => "ovpn_net_$srctgt", fields => [
			{ type => "select", name => "ovpn_net_$srctgt", options => [ &fillselect(\%ccdnet) ], selected => $selected },
		] ]);
	}
	#OVPN CCD Hosts
	my @hosts = map { $ccdhost{$_}[1] } grep { $ccdhost{$_}[33] ne '' } sort { ncmp($ccdhost{$a}[0],$ccdhost{$b}[0]) } keys %ccdhost;
	if (@hosts || $optionsfw{'SHOWDROPDOWN'} eq 'on'){
		push(@options, [ "ovpn_host_$srctgt", _('OpenVPN Clients:'), id => "ovpn_host_$srctgt", fields => [
			{ type => "select", name => "ovpn_host_$srctgt", options => \@hosts, selected => $selected },
		] ]);
	}
	#OVPN N2N
	my @n2n = map { $ccdhost{$_}[1] } grep { $ccdhost{$_}[3] eq 'net' } sort { ncmp($ccdhost{$a}[1],$ccdhost{$b}[1]) } keys %ccdhost;
	if (@n2n || $optionsfw{'SHOWDROPDOWN'} eq 'on'){
		push(@options, [ "ovpn_n2n_$srctgt", @n2n ? _('OpenVPN Net-to-Net:') : _('OpenVPN Net-to-Net'), id => "ovpn_n2n_$srctgt", fields => [
			{ type => "select", name => "ovpn_n2n_$srctgt", options => \@n2n, selected => $selected },
		] ]);
	}
	#IPsec netze
	my @ipsec = ();
	foreach my $key (sort { ncmp($ipsecconf{$a}[1],$ipsecconf{$b}[1]) } keys %ipsecconf) {
		if ($ipsecconf{$key}[3] eq 'net' || ($optionsfw{'SHOWDROPDOWN'} eq 'on' && $ipsecconf{$key}[3] ne 'host')){
			#Check if we have more than one REMOTE subnet in config
			my @arr1 = split /\|/, $ipsecconf{$key}[11];
			my $cnt1 += @arr1;

			#If this Conenction has more than one subnet, print one option for all subnets
			if ($cnt1 > 1){
				push(@ipsec, [ $ipsecconf{$key}[1], "$ipsecconf{$key}[1] (@{[ _('All Subnets') ]})" ]);

				foreach my $val (@arr1){
					#normalize subnet to cidr notation
					my ($val1,$val2) = split /\//, $val;
					my $val3 = &Network::get_prefix($val);
					push(@ipsec, [ "$ipsecconf{$key}[1]|$val1/$val3", "$ipsecconf{$key}[1] ($val1/$val3)" ]);
				}
			}else{
				push(@ipsec, [ $ipsecconf{$key}[1] ]);
			}
		}
	}
	if (@ipsec || $optionsfw{'SHOWDROPDOWN'} eq 'on'){
		push(@options, [ "ipsec_net_$srctgt", _('IPsec Networks:'), id => "ipsec_net_$srctgt", fields => [
			{ type => "select", name => "ipsec_net_$srctgt", options => \@ipsec, selected => $selected },
		] ]);
	}

	return @options;
}
sub get_ip
{
	my $val=shift;
	my $grp =shift;
	my $a;
	my $b;
	&General::readhash("/var/ipfire/ethernet/settings", \%netsettings);
	if ($fwdfwsettings{$grp} ne _('Any')){
		if ($fwdfwsettings{$grp} eq $val.'_addr'){
			($a,$b)   = split (/\//, $fwdfwsettings{$fwdfwsettings{$grp}});
		}elsif($fwdfwsettings{$grp} eq 'std_net_'.$val){
			if ($fwdfwsettings{$fwdfwsettings{$grp}} eq "GREEN"){
				$a=$netsettings{'GREEN_NETADDRESS'};
				$b=&Network::convert_netmask2prefix($netsettings{'GREEN_NETMASK'});
			}elsif($fwdfwsettings{$fwdfwsettings{$grp}} eq "ORANGE"){
				$a=$netsettings{'ORANGE_NETADDRESS'};
				$b=&Network::convert_netmask2prefix($netsettings{'ORANGE_NETMASK'});
			}elsif($fwdfwsettings{$fwdfwsettings{$grp}} eq "BLUE"){
				$a=$netsettings{'BLUE_NETADDRESS'};
				$b=&Network::convert_netmask2prefix($netsettings{'BLUE_NETMASK'});
			}elsif($fwdfwsettings{$fwdfwsettings{$grp}} eq "OpenVPN-Dyn"){
				&General::readhash("$configovpn",\%ovpnsettings);
				($a,$b)   = split (/\//, $ovpnsettings{'DOVPN_SUBNET'});
				$b=&Network::get_prefix("$a/$b");

			# WireGuard
			} elsif ($fwdfwsettings{$fwdfwsettings{$grp}} eq "WGRW") {
				return $Wireguard::settings{'CLIENT_POOL'};
			}
		}elsif($fwdfwsettings{$grp} eq 'cust_net_'.$val){
			&General::readhasharray("$confignet", \%customnetwork);
			foreach my $key (keys %customnetwork){
				if($customnetwork{$key}[0] eq $fwdfwsettings{$fwdfwsettings{$grp}}){
					$a=$customnetwork{$key}[1];
					$b=&Network::get_prefix("$a/$customnetwork{$key}[2]");
				}
			}
		}elsif($fwdfwsettings{$grp} eq 'cust_host_'.$val){
			&General::readhasharray("$confighost", \%customhost);
			foreach my $key (keys %customhost){
				if($customhost{$key}[0] eq $fwdfwsettings{$fwdfwsettings{$grp}}){
					if ($customhost{$key}[1] eq 'ip'){
						($a,$b)=split (/\//,$customhost{$key}[2]);
						$b=&Network::get_prefix("$a/$b");
					}else{
						if ($grp eq 'grp2'){
							$errormessage=_('A MAC addresses cannot be used as destination.');
			&UI::Validate::mark($fwdfwsettings{'grp2'});
						}
					}
				}
			}
		}
	}
	return $a,$b;
}
sub getsrcport
{
	my %hash=%{(shift)};
	my $key=shift;
	if($hash{$key}[7] eq 'ON' && $hash{$key}[10]){
		$hash{$key}[10]=~ s/\|/,/g;
		return ": " . &Header::escape($hash{$key}[10]);
	}elsif($hash{$key}[7] eq 'ON' && $hash{$key}[8] eq 'ICMP'){
		return ": <br>" . &Header::escape($hash{$key}[9]);
	}
	return "";
}
sub gettgtport
{
	my %hash=%{(shift)};
	my $key=shift;
	my $service;
	my $prot;
	if($hash{$key}[11] eq 'ON' && $hash{$key}[12] ne 'ICMP'){
		if($hash{$key}[14] eq 'cust_srv'){
			&General::readhasharray("$configsrv", \%customservice);
			foreach my $i (sort keys %customservice){
				if($customservice{$i}[0] eq $hash{$key}[15]){
					$service = $customservice{$i}[0];
				}
			}
		}elsif($hash{$key}[14] eq 'cust_srvgrp'){
			$service=$hash{$key}[15];
		}elsif($hash{$key}[14] eq 'TGT_PORT'){
			$hash{$key}[15]=~ s/\|/,/g;
			$service=$hash{$key}[15];
		}
		if($service){
			return ": " . &Header::escape($service);
		}
	}
	return "";
}
sub get_serviceports
{
	my $type=shift;
	my $name=shift;
	&General::readhasharray("$configsrv", \%customservice);
	&General::readhasharray("$configsrvgrp", \%customservicegrp);
	@protocols=();
	my @specprot=("IPIP","IPV6","IGMP","GRE","AH","ESP");
	if($type eq 'service'){
		foreach my $key (sort { ncmp($customservice{$a}[0],$customservice{$b}[0]) } keys %customservice){
			if ($customservice{$key}[0] eq $name){
				push (@protocols,$customservice{$key}[2]);
			}
		}
	}elsif($type eq 'group'){
		foreach my $key (sort { ncmp($customservicegrp{$a}[0],$customservicegrp{$b}[0]) } keys %customservicegrp){
			if ($customservicegrp{$key}[0] eq $name){
				if (&General::is_one_of($customservicegrp{$key}[2], @specprot)){
					push (@protocols," ".$customservicegrp{$key}[2]);
				}else{
					foreach my $key1 (sort { ncmp($customservice{$a}[0],$customservice{$b}[0]) } keys %customservice){
						if ($customservice{$key1}[0] eq $customservicegrp{$key}[2]){
							if (!grep(/$customservice{$key1}[2]/, @protocols)){
								push (@protocols,$customservice{$key1}[2]);}
						}
					}
				}
			}
		}
	}

	# Sort protocols alphabetically.
	@protocols = sort(@protocols);

	return @protocols;
}
sub getcolor
{
	my $nettype=shift;
	my $val=shift;
	my $hash=shift;
	if($optionsfw{'SHOWCOLORS'} eq 'on'){
		# Don't colourise MAC addresses
		if (&Network::valid_mac($val)) {
			$tdcolor = "";
			return;
		}

		#custom Hosts
		if ($nettype eq 'cust_host_src' || $nettype eq 'cust_host_tgt'){
			foreach my $key (sort keys %$hash){
				if ($$hash{$key}[0] eq $val){
					$val=$$hash{$key}[2];
				}
			}
		}
		#standard networks
		if ($val eq 'GREEN'){
			$tdcolor="zone green";
			return;
		}elsif ($val eq 'ORANGE'){
			$tdcolor="zone orange";
			return;
		}elsif ($val eq 'BLUE'){
			$tdcolor="zone blue";
			return;
		}elsif ($val eq 'RED' ||$val eq 'RED1' ){
			$tdcolor="zone red";
			return;
		}elsif ($val eq 'IPFire' ){
			$tdcolor="zone red";
			return;
		}elsif ($val eq 'OpenVPN-Dyn' ){
			$tdcolor="zone openvpn";
			return;
		}elsif ($val eq 'IPsec RW' ){
			$tdcolor="zone ipsec";
			return;
		}elsif ($val eq "WGRW") {
			$tdcolor="zone wireguard";
			return;
		}elsif($val =~ /^(.*?)\/(.*?)$/){
			my ($sip,$scidr) = split ("/",$val);
			if ( &Network::is_zone_available("orange") && &Network::ip_address_in_network($sip, "$netsettings{'ORANGE_ADDRESS'}/$netsettings{'ORANGE_NETMASK'}")){
				$tdcolor="zone orange";
				return;
			}
			if ( &Network::ip_address_in_network($sip, "$netsettings{'GREEN_ADDRESS'}/$netsettings{'GREEN_NETMASK'}")){
				$tdcolor="zone green";
				return;
			}
			if ( &Network::is_zone_available("blue") && &Network::ip_address_in_network($sip, "$netsettings{'BLUE_ADDRESS'}/$netsettings{'BLUE_NETMASK'}")){
				$tdcolor="zone blue";
				return;
			}
		}elsif ($val eq 'Default IP'){
			$tdcolor="zone red";
			return;
		}
		#Check if a manual IP or custom host is part of a VPN
		if ($nettype eq 'src_addr' || $nettype eq 'tgt_addr' || $nettype eq 'cust_host_src' || $nettype eq 'cust_host_tgt'){
			#Check if IP is part of OpenVPN dynamic subnet
			my ($a,$b) = split("/",$ovpnsettings{'DOVPN_SUBNET'});
			my ($c,$d) = split("/",$val);
			if (&Network::ip_address_in_network($c, "$a/$b")){
				$tdcolor="zone openvpn";
				return;
			}
			#Check if IP is part of OpenVPN static subnet
			foreach my $key (sort keys %ccdnet){
				my ($a,$b) = split("/",$ccdnet{$key}[1]);
				if (&Network::ip_address_in_network($c, "$a/$b")){
					$tdcolor="zone openvpn";
					return;
				}
			}
			#Check if IP is part of OpenVPN N2N subnet
			foreach my $key (sort keys %ccdhost){
				if ($ccdhost{$key}[3] eq 'net'){
					my ($a,$b) = split("/",$ccdhost{$key}[11]);
					if (&Network::ip_address_in_network($c, "$a/$b")){
						$tdcolor="zone openvpn";
						return;
					}
				}
			}
			#Check if IP is part of IPsec RW network
			if ($ipsecsettings{'RW_NET'} ne ''){
				my ($a,$b) = split("/",$ipsecsettings{'RW_NET'});
				if (&Network::ip_address_in_network($c, "$a/$b")){
					$tdcolor="zone ipsec";
					return;
				}
			}
			#Check if IP is part of a IPsec N2N network
			foreach my $key (sort keys %ipsecconf){
				if ($ipsecconf{$key}[11]){
					my ($a,$b) = split("/",$ipsecconf{$key}[11]);
					if (&Network::ip_address_in_network($c, "$a/$b")){
						$tdcolor="zone ipsec";
						return;
					}
				}
			}

			# WireGuard Roadwarrior
			if ($Wireguard::settings{'CLIENT_POOL'}) {
				if (&Network::ip_address_in_network($c, $Wireguard::settings{'CLIENT_POOL'})) {
					$tdcolor="zone wireguard";
					return;
				}
			}
		}
		#VPN networks
		if ($nettype eq 'wg_peer_src' || $nettype eq 'wg_peer_tgt'){
			$tdcolor="zone wireguard";
			return;
		}
		if ($nettype eq 'ovpn_n2n_src' || $nettype eq 'ovpn_n2n_tgt' || $nettype eq 'ovpn_net_src' || $nettype eq 'ovpn_net_tgt'|| $nettype eq 'ovpn_host_src' || $nettype eq 'ovpn_host_tgt'){
			$tdcolor="zone openvpn";
			return;
		}
		if ($nettype eq 'ipsec_net_src' || $nettype eq 'ipsec_net_tgt'){
			$tdcolor="zone ipsec";
			return;
		}

		#ALIASE
		foreach my $alias (sort keys %aliases)
		{
			if ($val eq $alias){
				$tdcolor="zone red";
				return;
			}
		}
	}
	$tdcolor='';
	return;
}
sub newrule
{
	&Header::errorbox($errormessage);
	&General::setup_default_networks(\%defaultNetworks);
	&General::readhash("/var/ipfire/ethernet/settings", \%netsettings);
	#read all configfiles
	&General::readhasharray("$configccdnet", \%ccdnet);
	&General::readhasharray("$confignet", \%customnetwork);
	&General::readhasharray("$configccdhost", \%ccdhost);
	&General::readhasharray("$confighost", \%customhost);
	&General::readhasharray("$configccdhost", \%ccdhost);
	&General::readhasharray("$configgrp", \%customgrp);
	&General::readhasharray("$configlocationgrp", \%customlocationgrp);
	&General::readhasharray("$configipsec", \%ipsecconf);
	&Network::get_aliases(\%aliases);

	my $helper;
	my $sum=0;
	if($fwdfwsettings{'config'} eq ''){$fwdfwsettings{'config'}=$configfwdfw;}
	my $config=$fwdfwsettings{'config'};

	# After an error, the rules are counted in the chain the rule has been in
	my %chains = ('FORWARDFW' => $configfwdfw, 'INPUTFW' => $configinput, 'OUTGOINGFW' => $configoutgoing);
	if ($fwdfwsettings{'updatefwrule'} eq 'on' && $errormessage && exists $chains{$fwdfwsettings{'oldruletype'}}) {
		$config = $chains{$fwdfwsettings{'oldruletype'}};
	}
	my %hash=();
	#Get Red IP-ADDRESS
	my $redip = &Network::grab_address_from_file("${General::swroot}/red/local-ipaddress");
	if (! $fwdfwsettings{'RULE_ACTION'} && $fwdfwsettings{'POLICY'} eq 'MODE2'){
		$fwdfwsettings{'RULE_ACTION'}='DROP';
	}elsif(! $fwdfwsettings{'RULE_ACTION'} && $fwdfwsettings{'POLICY'} eq 'MODE1'){
		$fwdfwsettings{'RULE_ACTION'}='ACCEPT';
	}
	#check if update and get values (after an error, the submitted values are kept)
	if($fwdfwsettings{'updatefwrule'} eq 'on' || $fwdfwsettings{'copyfwrule'} eq 'on' && !$errormessage){
		&General::readhasharray("$config", \%hash);
		foreach my $key (sort keys %hash){
			$sum++;
			if ($key eq $fwdfwsettings{'key'} && !$errormessage){
				$fwdfwsettings{'oldrulenumber'}			= $fwdfwsettings{'key'};
				$fwdfwsettings{'RULE_ACTION'}			= $hash{$key}[0];
				$fwdfwsettings{'chain'}					= $hash{$key}[1];
				$fwdfwsettings{'ACTIVE'}				= $hash{$key}[2];
				$fwdfwsettings{'grp1'}					= $hash{$key}[3];
				$fwdfwsettings{$fwdfwsettings{'grp1'}}	= $hash{$key}[4];
				$fwdfwsettings{'grp2'}					= $hash{$key}[5];
				$fwdfwsettings{$fwdfwsettings{'grp2'}}	= $hash{$key}[6];
				$fwdfwsettings{'USE_SRC_PORT'}			= $hash{$key}[7];
				$fwdfwsettings{'PROT'}					= $hash{$key}[8];
			    $fwdfwsettings{'ICMP_TYPES'}			= $hash{$key}[9];
			    $fwdfwsettings{'SRC_PORT'}				= $hash{$key}[10];
			    $fwdfwsettings{'USESRV'}				= $hash{$key}[11];
			    $fwdfwsettings{'TGT_PROT'}				= $hash{$key}[12];
			    $fwdfwsettings{'ICMP_TGT'}				= $hash{$key}[13];
			    $fwdfwsettings{'grp3'}					= $hash{$key}[14];
			    $fwdfwsettings{$fwdfwsettings{'grp3'}}	= $hash{$key}[15];
			    $fwdfwsettings{'ruleremark'}			= $hash{$key}[16];
			    $fwdfwsettings{'LOG'}					= $hash{$key}[17];
			    $fwdfwsettings{'TIME'}					= $hash{$key}[18];
				$fwdfwsettings{'TIME_MON'}				= $hash{$key}[19];
				$fwdfwsettings{'TIME_TUE'}				= $hash{$key}[20];
				$fwdfwsettings{'TIME_WED'}				= $hash{$key}[21];
				$fwdfwsettings{'TIME_THU'}				= $hash{$key}[22];
				$fwdfwsettings{'TIME_FRI'}				= $hash{$key}[23];
				$fwdfwsettings{'TIME_SAT'}				= $hash{$key}[24];
				$fwdfwsettings{'TIME_SUN'}				= $hash{$key}[25];
				$fwdfwsettings{'TIME_FROM'}				= $hash{$key}[26];
				$fwdfwsettings{'TIME_TO'}				= $hash{$key}[27];
				$fwdfwsettings{'USE_NAT'}				= $hash{$key}[28];
				$fwdfwsettings{'nat'}					= $hash{$key}[31]; #changed order
				$fwdfwsettings{$fwdfwsettings{'nat'}}	= $hash{$key}[29];
				#Fix BUG 12479
				#When copying a DNAT Rule, the sourceport has to be empty at this point.
				if($hash{$key}[14] eq 'cust_srv' and $hash{$key}[31] eq 'dnat'){
					$hash{$key}[30] = '';
				}
				$fwdfwsettings{'dnatport'}				= $hash{$key}[30];
				$fwdfwsettings{'LIMIT_CON_CON'}			= $hash{$key}[32];
				$fwdfwsettings{'concon'}				= $hash{$key}[33];
				$fwdfwsettings{'RATE_LIMIT'}			= $hash{$key}[34];
				$fwdfwsettings{'ratecon'}				= $hash{$key}[35];
				$fwdfwsettings{'RATETIME'}				= $hash{$key}[36];
				$fwdfwsettings{'SYN_FLOOD_PROTECTION'}			= $hash{$key}[37];
				$fwdfwsettings{'XDP_SYNPROXY_ACCELERATION'}             = $hash{$key}[38];
			}
		}
		# The original values come with the form after an error
		unless ($errormessage) {
			$fwdfwsettings{'oldgrp1a'}=$fwdfwsettings{'grp1'};
			$fwdfwsettings{'oldgrp1b'}=$fwdfwsettings{$fwdfwsettings{'grp1'}};
			$fwdfwsettings{'oldgrp2a'}=$fwdfwsettings{'grp2'};
			$fwdfwsettings{'oldgrp2b'}=$fwdfwsettings{$fwdfwsettings{'grp2'}};
			$fwdfwsettings{'oldgrp3a'}=$fwdfwsettings{'grp3'};
			$fwdfwsettings{'oldgrp3b'}=$fwdfwsettings{$fwdfwsettings{'grp3'}};
			$fwdfwsettings{'oldusesrv'}=$fwdfwsettings{'USESRV'};
			$fwdfwsettings{'oldruleremark'}=$fwdfwsettings{'ruleremark'};
			$fwdfwsettings{'oldnat'}=$fwdfwsettings{'USE_NAT'};
			$fwdfwsettings{'oldruletype'}=$fwdfwsettings{'chain'};
			$fwdfwsettings{'oldconcon'}=$fwdfwsettings{'LIMIT_CON_CON'};
			$fwdfwsettings{'olduseratelimit'}=$fwdfwsettings{'RATE_LIMIT'};
			$fwdfwsettings{'olduseratelimitamount'}=$fwdfwsettings{'ratecon'};
			$fwdfwsettings{'oldratelimittime'}=$fwdfwsettings{'RATETIME'};

			#check if manual ip (source) is orange network
			if ($fwdfwsettings{'grp1'} eq 'src_addr'){
				my ($sip,$scidr) = split("/",$fwdfwsettings{$fwdfwsettings{'grp1'}});
				if ( &Network::ip_address_in_network($sip, "$netsettings{'ORANGE_ADDRESS'}/$netsettings{'ORANGE_NETMASK'}")){
					$fwdfwsettings{'oldorange'} ='on';
				}
			}
		}
	}else{
		# Defaults for a new rule (the submitted values are kept after an error)
		unless ($errormessage) {
			$fwdfwsettings{'ACTIVE'}='ON';
			$fwdfwsettings{'nat'} = 'dnat';
		}
		$fwdfwsettings{'oldgrp1a'}=$fwdfwsettings{'grp1'};
		$fwdfwsettings{'oldgrp1b'}=$fwdfwsettings{$fwdfwsettings{'grp1'}};
		$fwdfwsettings{'oldgrp2a'}=$fwdfwsettings{'grp2'};
		$fwdfwsettings{'oldgrp2b'}=$fwdfwsettings{$fwdfwsettings{'grp2'}};
		$fwdfwsettings{'oldgrp3a'}=$fwdfwsettings{'grp3'};
		$fwdfwsettings{'oldgrp3b'}=$fwdfwsettings{$fwdfwsettings{'grp3'}};
		$fwdfwsettings{'oldusesrv'}=$fwdfwsettings{'USESRV'};
		$fwdfwsettings{'oldruleremark'}=$fwdfwsettings{'ruleremark'};
		$fwdfwsettings{'oldnat'}=$fwdfwsettings{'USE_NAT'};
		$fwdfwsettings{'oldconcon'}=$fwdfwsettings{'LIMIT_CON_CON'};
		#check if manual ip (source) is orange network
		if ($fwdfwsettings{'grp1'} eq 'src_addr'){
			my ($sip,$scidr) = split("/",$fwdfwsettings{$fwdfwsettings{'grp1'}});
			if ( &Network::ip_address_in_network($sip, "$netsettings{'ORANGE_ADDRESS'}/$netsettings{'ORANGE_NETMASK'}")){
				$fwdfwsettings{'oldorange'} ='on';
			}
		}
	}
	# Split manual source and target address and delete the subnet
	my ($sip,$scidr) = split("/",$fwdfwsettings{$fwdfwsettings{'grp1'}});
	if ($scidr eq '32'){$fwdfwsettings{$fwdfwsettings{'grp1'}}=$sip;}
	my ($dip,$dcidr) = split("/",$fwdfwsettings{$fwdfwsettings{'grp2'}});
	if ($dcidr eq '32'){$fwdfwsettings{$fwdfwsettings{'grp2'}}=$dip;}
	# Hidden fields
	my %hidden = ("ACTION" => "saverule");

	if ($fwdfwsettings{'updatefwrule'} eq 'on') {
		$hidden{'rulenumber'} = $fwdfwsettings{'rulepos'};

		foreach my $name ('updatefwrule', 'key', 'oldgrp1a', 'oldgrp1b', 'oldgrp2a', 'oldgrp2b', 'oldgrp3a', 'oldgrp3b',
				'oldusesrv', 'oldrulenumber', 'oldruleremark', 'oldorange', 'oldnat', 'oldruletype', 'oldconcon') {
			$hidden{$name} = $fwdfwsettings{$name};
		}
	} else {
		$hidden{'config'} = $config;

		# New rules are active
		$hidden{'ACTIVE'} = 'ON';
	}

	# The form spans all boxes
	my $form = UI::Form->new(
		id     => "fw-rule",
		values => \%fwdfwsettings,
		hidden => \%hidden,
		rules  => [ @rule_options, @rule_position ],
	);

	print $form->start();

	# The action of the rule comes first, so that the rule reads source,
	# destination, action (it is always ACCEPT with NAT, see the JavaScript)
	print "<div class='segmented" . (&UI::Validate::invalid("RULE_ACTION") ? " is-invalid" : "") . "' id='actions'"
		. " role='radiogroup' aria-label='" . &Header::escape(_('Action')) . "'>\n";

	foreach (
		[ "ACCEPT", _('ACCEPT'), "is-allowed" ],
		[ "DROP",   _('DROP'),   "is-blocked" ],
		[ "REJECT", _('REJECT'), "is-rejected" ],
	) {
		my ($action, $label, $class) = @$_;

		print "<input type='radio' name='RULE_ACTION' value='$action' id='action-" . lc($action) . "' "
			. &Header::checked(($fwdfwsettings{'RULE_ACTION'} // "") eq $action) . " />\n"
			. "<label for='action-" . lc($action) . "' class='$class'>" . &Header::escape($label) . "</label>\n";
	}

	print "</div>\n";

	# The addresses of the firewall
	my @firewall = ([ "ALL", _('All') ]);
	push(@firewall, [ "GREEN", "@{[ _('GREEN') ]} ($ifaces{'GREEN_ADDRESS'})" ]) if $ifaces{'GREEN_ADDRESS'};
	push(@firewall, [ "ORANGE", "@{[ _('ORANGE') ]} ($ifaces{'ORANGE_ADDRESS'})" ]) if (&Network::is_zone_available("orange"));
	push(@firewall, [ "BLUE", "@{[ _('BLUE') ]} ($ifaces{'BLUE_ADDRESS'})" ]) if (&Network::is_zone_available("blue"));
	push(@firewall, [ "RED1", "@{[ _('RED') ]} ($redip)" ]) if ($redip);
	if (! -z "${General::swroot}/ethernet/aliases"){
		foreach my $alias (sort keys %aliases)
		{
			push(@firewall, [ $alias, "$alias ($aliases{$alias}{'IPT'})" ]);
		}
	}

	#------SOURCE-------------------------------------------------------
	my @sources = (
		[ "src_addr", _('Source Address (MAC/IP address or network):'), fields => [
			{ type => "text", name => "src_addr", size => 16, maxlength => 18 },
		] ],
		[ "ipfire_src", "Firewall", fields => [
			{ type => "select", name => "ipfire_src", options => \@firewall,
				selected => ($fwdfwsettings{'grp1'} eq 'ipfire_src') ? $fwdfwsettings{'ipfire_src'} : "" },
		] ],
		&gen_dd_block('src','grp1'),
	);

	#---TARGET------------------------------------------------------
	my @targets = (
		[ "tgt_addr", _('Destination Address (IP address or network):'), fields => [
			{ type => "text", name => "tgt_addr", size => 16, maxlength => 18 },
		] ],
		[ "ipfire", "Firewall", fields => [
			{ type => "select", name => "ipfire", options => \@firewall,
				selected => ($fwdfwsettings{'grp2'} eq 'ipfire') ? $fwdfwsettings{'ipfire'} : "" },
		] ],
		&gen_dd_block('tgt','grp2'),
	);

	# The NAT addresses
	my @dnat = (
		[ "AUTO", "- @{[ _('Automatic') ]} -" ],
		[ "Default IP", "@{[ _('RED') ]} ($redip)" ],
	);
	my @snat = (
		[ "RED", "@{[ _('RED') ]} ($redip)" ],
	);

	foreach my $alias (sort keys %aliases) {
		push(@dnat, [ $alias, "$alias ($aliases{$alias}{'IPT'})" ]);
		push(@snat, [ $alias, "$alias ($aliases{$alias}{'IPT'})" ]);
	}

	foreach my $network (sort keys %defaultNetworks) {
		if ($defaultNetworks{$network}{'NAME'} eq 'BLUE'||$defaultNetworks{$network}{'NAME'} eq 'GREEN' ||$defaultNetworks{$network}{'NAME'} eq 'ORANGE'){
			push(@dnat, [ $defaultNetworks{$network}{'NAME'}, "$network ($defaultNetworks{$network}{'NET'})" ]);
			push(@snat, [ $defaultNetworks{$network}{'NAME'}, "$network ($defaultNetworks{$network}{'NET'})" ]);
		}
	}

	# Source and destination are next to each other. Each has one select box with
	# all objects in groups. Its values are the kind and the object (e.g.
	# "std_net_src|GREEN"), which are split into the parameters of the rule at
	# the top of the CGI. The address is typed in a field that the JavaScript
	# shows when the address is selected.
	print "<div class='fw-sides'>\n";

	foreach (
		[ "grp1", "src_object", _('Source'),      \@sources, "src_addr" ],
		[ "grp2", "tgt_object", _('Destination'), \@targets, "tgt_addr" ],
	) {
		my ($grp, $name, $title, $kinds, $address) = @$_;

		&Header::openbox('100%', 'left', $title, "fw-side");

		my @choices = ();

		foreach my $kind (@$kinds) {
			my ($type, $label, %o) = @$kind;

			# The address comes first
			if ($type eq $address) {
				push(@choices, [ $type, _('Address (IP address, network or MAC)') ]);
				next;
			}

			# Every kind is a group of its own (locations have two)
			my @groups = ({ group => $label =~ s/:\s*$//r, options => [] });

			foreach my $option (@{ $o{'fields'}->[0]->{'options'} }) {
				if (ref $option eq "HASH") {
					push(@groups, { group => $option->{'group'}, options => [
						map { ref $_ eq "ARRAY" ? [ "$type|$_->[0]", $_->[1] // $_->[0] ] : [ "$type|$_", $_ ] }
							@{ $option->{'options'} } ] });
				} else {
					push(@{ $groups[0]->{'options'} }, ref $option eq "ARRAY"
						? [ "$type|$option->[0]", $option->[1] // $option->[0] ] : [ "$type|$option", $option ]);
				}
			}

			# The group of the kind is empty if it only has locations
			push(@choices, grep { @{ $_->{'options'} } } @groups);
		}

		# The countries are by far the longest list, so they are at the very end
		my @countries = grep { ref $_ eq "HASH" && $_->{'group'} eq _('Location') } @choices;

		@choices = ((grep { !(ref $_ eq "HASH" && $_->{'group'} eq _('Location')) } @choices), @countries);

		# The selected object is the one of the kind of the rule
		my $kind = $fwdfwsettings{$grp} // "";
		my $selected = ($kind eq "" || $kind eq $address) ? $address : "$kind|" . ($fwdfwsettings{$kind} // "");

		$form->select($name, undef, id => $name, value => $selected, options => \@choices, title => $title);

		$form->text($address, undef, row_id => "$name-address", maxlength => 18, title => _('Address (IP address, network or MAC)'));

		print $form->fields();

		&Header::closebox();
	}

	print "</div>\n";

	#---SNAT / DNAT ------------------------------------------------
	&Header::openbox('100%', 'left', 'NAT');

	$form->checkbox("USE_NAT", undef, id => "USE_NAT", submitted_value => "ON",
		label_after => _('Use Network Address Translation (NAT)'));

	print $form->fields();

	# The rows of DNAT and SNAT are shown by the JavaScript
	$form->radio("nat", undef, options => [ [ "dnat", _('Destination NAT (Port forwarding)') ] ]);
	$form->select("dnat", _('Firewall Interface:'), options => \@dnat, row_class => "dnat");
	$form->radio("nat", undef, options => [ [ "snat", _('Source NAT') ] ]);
	$form->select("snat", _('New Source IP Address:'), options => \@snat, row_class => "snat");

	print "<div class='NAT'>\n" . $form->fields() . "</div>\n";

	&Header::closebox();

	#---PROTOCOL------------------------------------------------------
	$fwdfwsettings{'SRC_PORT'} =~ s/\|/,/g;
	$fwdfwsettings{'TGT_PORT'} =~ s/\|/,/g;
	$fwdfwsettings{'dnatport'} =~ tr/|/,/;

	# The dnatport may be empty, if it matches TGT_PORT
	if ($fwdfwsettings{'dnatport'} eq $fwdfwsettings{'TGT_PORT'}) {
		$fwdfwsettings{'dnatport'} = "";
	}

	&Header::openbox('100%', 'left', _('Protocol'));
	#Fix Protocol for JQuery
	if ($fwdfwsettings{'grp3'} eq 'cust_srv' || $fwdfwsettings{'grp3'} eq 'cust_srvgrp'){
		$fwdfwsettings{'PROT'} = 'template';
	}

	# Presets are only selected with a service (group)
	$form->select("PROT", undef, id => "protocol", class => "inline", options => [
		[ "", _('All') ],
		[ "template", "- @{[ _('Preset') ]} -" ],
		map { [ $_, ($_ eq "IPv6") ? _('IPv6 Encapsulation (Protocol 41)') : $_ ] } @PROTOCOLS
	], selected => ($fwdfwsettings{'PROT'} eq 'template' && $fwdfwsettings{'grp3'} ne 'cust_srv' && $fwdfwsettings{'grp3'} ne 'cust_srvgrp') ? "" : $fwdfwsettings{'PROT'});

	# The protocol is on the left, the presets (services) and the ports on the right
	my $protocol = $form->fields();

	# ICMP types
	&General::readhasharray("${General::swroot}/fwhosts/icmp-types", \%icmptypes);

	my @icmptypes = ([ "All ICMP-Types", _('All ICMP Types') ]);
	my $icmptype = "";

	foreach my $key (sort { ncmp($icmptypes{$a}[0],$icmptypes{$b}[0]) }keys %icmptypes){
		push(@icmptypes, "$icmptypes{$key}[0] ($icmptypes{$key}[1])");

		# The type is submitted with its description, but stored without
		$icmptype = "$icmptypes{$key}[0] ($icmptypes{$key}[1])"
			if (grep { $fwdfwsettings{'ICMP_TYPES'} eq $_ } ($icmptypes{$key}[0], "$icmptypes{$key}[0] ($icmptypes{$key}[1])"));
	}

	$form->select("ICMP_TYPES", _('ICMP Type:'), options => \@icmptypes, selected => $icmptype);

	my $icmp = "<div id='PROTOCOL_ICMP_TYPES'>\n" . $form->fields() . "</div>\n";

	# Ports
	$form->text("SRC_PORT", _('Source Port:'), maxlength => 20, size => 18);
	$form->text("TGT_PORT", _('Destination Port:'), maxlength => 20, size => 18);
	$form->text("dnatport", _('External Port (NAT):'), maxlength => 20, size => 18, row_class => "NAT");

	my $ports = "<div id='PROTOCOL_PORTS'>\n" . $form->fields() . "</div>\n";

	# XDP SYNPROXY acceleration (TCP only, shown by the JavaScript)
	$form->checkbox("XDP_SYNPROXY_ACCELERATION", undef, submitted_value => "ON",
		label_after => _('Use SYNPROXY'));
	my $xdpsynproxy = "<div id='XDP_SYNPROXY'>\n" . $form->fields() . "</div>\n";

	# Services and service groups
	&General::readhasharray("$configsrv", \%customservice);
	my @services = map { $customservice{$_}[0] } sort { ncmp($customservice{$a}[0],$customservice{$b}[0]) } keys %customservice;

	&General::readhasharray("$configsrvgrp", \%customservicegrp);
	my @servicegroups = ();
	my $helper;
	foreach my $key (sort { ncmp($customservicegrp{$a}[0],$customservicegrp{$b}[0]) } keys %customservicegrp){
		# Skip empty groups unless the rule uses one
		if ($helper ne $customservicegrp{$key}[0] && ($customservicegrp{$key}[2] ne 'none'
				|| ($fwdfwsettings{'grp3'} eq 'cust_srvgrp' && $customservicegrp{$key}[0] eq ($fwdfwsettings{'cust_srvgrp'} // "")))){
			push(@servicegroups, $customservicegrp{$key}[0]);
		}
		$helper=$customservicegrp{$key}[0];
	}

	my $service = $fwdfwsettings{$fwdfwsettings{'grp3'}} // "";

	# Services and service groups in one select box
	my @presets = ();

	push(@presets, { group => _('Services', 'firewall'), options => [ map { [ "cust_srv|$_", $_ ] } @services ] }) if (@services);
	push(@presets, { group => _('Service Groups'), options => [ map { [ "cust_srvgrp|$_", $_ ] } @servicegroups ] }) if (@servicegroups);

	$form->select("srv_object", _('Preset'), id => "srv_object", options => \@presets,
		value => (grep { $_ eq ($fwdfwsettings{'grp3'} // "") } ("cust_srv", "cust_srvgrp")) ? "$fwdfwsettings{'grp3'}|$service" : "");

	my $template = "<div id='PROTOCOL_TEMPLATE'>\n" . $form->fields() . "</div>\n";

	print "<div class='fw-protocol'>\n<div>\n$protocol</div>\n<div>\n$template$icmp$xdpsynproxy$ports</div>\n</div>\n";

	&Header::closebox;

	#---Options-----------------------------------------------------
	&Header::openbox('100%', 'left', _('Options'));

	$form->text("ruleremark", _('Remark:'), maxlength => 255);

	if($fwdfwsettings{'updatefwrule'} eq 'on'){
		$form->select("rulepos", _('Rule Position:'), options => [ 1 .. $sum ],
			selected => ($errormessage ? $fwdfwsettings{'rulepos'} : $fwdfwsettings{'oldrulenumber'}));
	}elsif($fwdfwsettings{'copyfwrule'} eq 'on'){
		# A copy can also be added after the last rule
		$form->select("rulepos", _('Rule Position:'), options => [ 1 .. $sum + 1 ],
			selected => ($errormessage ? $fwdfwsettings{'rulepos'} : $fwdfwsettings{'oldrulenumber'}));
	}else{
		$form->text("rulepos", _('Rule Position:'), size => 2);
	}

	print $form->fields();

	# The options are in two columns
	print "<div class='fw-options'>\n<div>\n";

	if ($fwdfwsettings{'updatefwrule'} eq 'on') {
		$form->checkbox("ACTIVE", undef, submitted_value => "ON", label_after => _('Activate Rule'));
	}

	$form->checkbox("LOG", undef, submitted_value => "ON", label_after => _('Log Rule'));
	$form->checkbox("SYN_FLOOD_PROTECTION", undef, submitted_value => "ON",
		label_after => _('Enable SYN Flood Protection (TCP only)'));

	# Limit concurrent connections per ip (shown by the JavaScript)
	$form->checkbox("LIMIT_CON_CON", undef, id => "USE_LIMIT_CONCURRENT_CONNECTIONS_PER_IP", submitted_value => "ON",
		label_after => _('Limit Concurrent Connections per IP Address'));
	$form->text("concon", _('Max. Concurrent Connections:'), size => 2, row_class => "LIMIT_CON");

	print $form->fields() . "</div>\n<div>\n";

	# Time constraints (shown by the JavaScript)
	my @times = ();
	for (my $i=0;$i<=23;$i++) {
		for (my $j=0;$j<=45;$j+=15) {
			push(@times, sprintf("%02d:%02d", $i, $j));
		}
	}

	$form->checkbox("TIME", undef, id => "USE_TIME_CONSTRAINTS", submitted_value => "ON",
		label_after => _('Use Time Constraints'));
	$form->group(undef, [
		map { { type => "checkbox", name => "TIME_$_->[0]", submitted_value => "on", label_after => $_->[1] } }
			([ "MON", _('Mon') ], [ "TUE", _('Tue') ], [ "WED", _('Wed') ], [ "THU", _('Thu') ],
			 [ "FRI", _('Fri') ], [ "SAT", _('Sat') ], [ "SUN", _('Sun') ])
	], row_class => "TIME_CONSTRAINTS");
	$form->group(undef, [
		{ type => "select", name => "TIME_FROM", options => \@times },
		"-",
		{ type => "select", name => "TIME_TO", options => \@times },
	], row_class => "TIME_CONSTRAINTS");

	# Rate-limit new connections (shown by the JavaScript)
	$form->checkbox("RATE_LIMIT", undef, id => "USE_RATELIMIT", submitted_value => "ON",
		label_after => _('Rate-Limit New Connections'));
	$form->group(_('Number of Connections:'), [
		{ type => "text", name => "ratecon", size => 2 },
		"/",
		{ type => "select", name => "RATETIME", options => [
			[ "second", _('Second') ],
			[ "minute", _('Minute') ],
			[ "hour",   _('Hour') ],
		] },
	], row_class => "RATELIMIT");

	print $form->fields() . "</div>\n</div>\n";

	#---ACTION------------------------------------------------------
	$form->submit(($fwdfwsettings{'updatefwrule'} eq 'on') ? _('Update') : _('Add'), name => undef);

	# The Back button submits its own form below
	$form->submit_html(UI::Form->button(_('Back'), name => undef, form => "fwback"));

	print $form->fields();

	&Header::closebox();

	print $form->end();

	# The form of the Back button
	print <<END;
	<form method='post' id='fwback'>
		@{[ &Header::csrf_field() ]}
		<input type='hidden' name='ACTION' value='reset' />
	</form>
END
}
sub pos_up
{
	my %uphash=();
	&General::readhasharray($fwdfwsettings{'config'}, \%uphash);
	foreach my $key (sort keys %uphash){
		if ($key eq $fwdfwsettings{'key'}) {
			my $last = $key -1;
			if (exists $uphash{$last}){
				# Swap the rules as a whole, because they do not have to have the same number
				# of fields (older rules have less) and no field must be left behind
				($uphash{$last}, $uphash{$key}) = ($uphash{$key}, $uphash{$last});
			}
		}
	}
	&General::writehasharray($fwdfwsettings{'config'}, \%uphash);
	&General::firewall_config_changed();
}
sub pos_down
{
	my %downhash=();
	&General::readhasharray($fwdfwsettings{'config'}, \%downhash);
	foreach my $key (sort keys %downhash){
		if ($key eq $fwdfwsettings{'key'}) {
			my $next = $key + 1;
			if (exists $downhash{$next}){
				# Swap the rules as a whole, because they do not have to have the same number
				# of fields (older rules have less) and no field must be left behind
				($downhash{$next}, $downhash{$key}) = ($downhash{$key}, $downhash{$next});
			}
		}
	}
	&General::writehasharray($fwdfwsettings{'config'}, \%downhash);
	&General::firewall_config_changed();
}
sub saverule
{
	my $hash=shift;
	my $config=shift;
	&General::readhasharray("$config", $hash);
	if (!$errormessage){
		################################################################
		#check if we change an INPUT rule to a OUTGOING
		if($fwdfwsettings{'oldruletype'} eq 'INPUTFW'  && $fwdfwsettings{'chain'} eq 'OUTGOINGFW'  ){
			&changerule($configinput);
			#print"1";
		}
		#check if we change an INPUT rule to a FORWARD
		elsif($fwdfwsettings{'oldruletype'} eq 'INPUTFW'  && $fwdfwsettings{'chain'} eq 'FORWARDFW'  ){
			&changerule($configinput);
			#print"2";
		}
		################################################################
		#check if we change an OUTGOING rule to an INPUT
		elsif($fwdfwsettings{'oldruletype'} eq 'OUTGOINGFW'  && $fwdfwsettings{'chain'} eq 'INPUTFW'  ){
			&changerule($configoutgoing);
			#print"3";
		}
		#check if we change an OUTGOING rule to a FORWARD
		elsif($fwdfwsettings{'oldruletype'} eq 'OUTGOINGFW'  && $fwdfwsettings{'chain'} eq 'FORWARDFW'  ){
			&changerule($configoutgoing);
			#print"4";
		}
		################################################################
		#check if we change a FORWARD rule to an INPUT
		elsif($fwdfwsettings{'oldruletype'} eq 'FORWARDFW'  && $fwdfwsettings{'chain'} eq 'INPUTFW'){
			&changerule($configfwdfw);
			#print"5";
		}
		#check if we change a FORWARD rule to an OUTGOING
		elsif($fwdfwsettings{'oldruletype'} eq 'FORWARDFW'  && $fwdfwsettings{'chain'} eq 'OUTGOINGFW'){
			&changerule($configfwdfw);
			#print"6";
		}
		$fwdfwsettings{'ruleremark'}=~ s/,/;/g;
		if ($fwdfwsettings{'updatefwrule'} ne 'on'){
			my $key = &General::findhasharraykey ($hash);

			# A rule that has been moved to another chain is added at the end of that chain.
			# Its old number belongs to the old chain, so it has to be moved from there.
			if ($fwdfwsettings{'oldruletype'} ne '' && $fwdfwsettings{'oldruletype'} ne $fwdfwsettings{'chain'}){
				$fwdfwsettings{'oldrulenumber'} = $key;
			}
			$$hash{$key}[0]  = $fwdfwsettings{'RULE_ACTION'};
			$$hash{$key}[1]  = $fwdfwsettings{'chain'};
			$$hash{$key}[2]  = $fwdfwsettings{'ACTIVE'};
			$$hash{$key}[3]  = $fwdfwsettings{'grp1'};
			$$hash{$key}[4]  = $fwdfwsettings{$fwdfwsettings{'grp1'}};
			$$hash{$key}[5]  = $fwdfwsettings{'grp2'};
			$$hash{$key}[6]  = $fwdfwsettings{$fwdfwsettings{'grp2'}};
			$$hash{$key}[7]  = $fwdfwsettings{'USE_SRC_PORT'};
			$$hash{$key}[8]  = $fwdfwsettings{'PROT'};
			$$hash{$key}[9]  = $fwdfwsettings{'ICMP_TYPES'};
			$$hash{$key}[10] = $fwdfwsettings{'SRC_PORT'};
			$$hash{$key}[11] = $fwdfwsettings{'USESRV'};
			$$hash{$key}[12] = $fwdfwsettings{'TGT_PROT'};
			$$hash{$key}[13] = $fwdfwsettings{'ICMP_TGT'};
			$$hash{$key}[14] = $fwdfwsettings{'grp3'};
			$$hash{$key}[15] = $fwdfwsettings{$fwdfwsettings{'grp3'}};
			$$hash{$key}[16] = $fwdfwsettings{'ruleremark'};
			$$hash{$key}[17] = $fwdfwsettings{'LOG'};
			$$hash{$key}[18] = $fwdfwsettings{'TIME'};
			$$hash{$key}[19] = $fwdfwsettings{'TIME_MON'};
			$$hash{$key}[20] = $fwdfwsettings{'TIME_TUE'};
			$$hash{$key}[21] = $fwdfwsettings{'TIME_WED'};
			$$hash{$key}[22] = $fwdfwsettings{'TIME_THU'};
			$$hash{$key}[23] = $fwdfwsettings{'TIME_FRI'};
			$$hash{$key}[24] = $fwdfwsettings{'TIME_SAT'};
			$$hash{$key}[25] = $fwdfwsettings{'TIME_SUN'};
			$$hash{$key}[26] = $fwdfwsettings{'TIME_FROM'};
			$$hash{$key}[27] = $fwdfwsettings{'TIME_TO'};
			$$hash{$key}[28] = $fwdfwsettings{'USE_NAT'};
			$$hash{$key}[29] = $fwdfwsettings{$fwdfwsettings{'nat'}};
			$$hash{$key}[30] = $fwdfwsettings{'dnatport'};
			$$hash{$key}[31] = $fwdfwsettings{'nat'};
			$$hash{$key}[32] = $fwdfwsettings{'LIMIT_CON_CON'};
			$$hash{$key}[33] = $fwdfwsettings{'concon'};
			$$hash{$key}[34] = $fwdfwsettings{'RATE_LIMIT'};
			$$hash{$key}[35] = $fwdfwsettings{'ratecon'};
			$$hash{$key}[36] = $fwdfwsettings{'RATETIME'};
			$$hash{$key}[37] = $fwdfwsettings{'SYN_FLOOD_PROTECTION'};
			$$hash{$key}[38] = $fwdfwsettings{'XDP_SYNPROXY_ACCELERATION'};
			&General::writehasharray("$config", $hash);
		}else{
			foreach my $key (sort {$a <=> $b} keys %$hash){
				if($key eq $fwdfwsettings{'key'}){
					$$hash{$key}[0]  = $fwdfwsettings{'RULE_ACTION'};
					$$hash{$key}[1]  = $fwdfwsettings{'chain'};
					$$hash{$key}[2]  = $fwdfwsettings{'ACTIVE'};
					$$hash{$key}[3]  = $fwdfwsettings{'grp1'};
					$$hash{$key}[4]  = $fwdfwsettings{$fwdfwsettings{'grp1'}};
					$$hash{$key}[5]  = $fwdfwsettings{'grp2'};
					$$hash{$key}[6]  = $fwdfwsettings{$fwdfwsettings{'grp2'}};
					$$hash{$key}[7]  = $fwdfwsettings{'USE_SRC_PORT'};
					$$hash{$key}[8]  = $fwdfwsettings{'PROT'};
					$$hash{$key}[9]  = $fwdfwsettings{'ICMP_TYPES'};
					$$hash{$key}[10] = $fwdfwsettings{'SRC_PORT'};
					$$hash{$key}[11] = $fwdfwsettings{'USESRV'};
					$$hash{$key}[12] = $fwdfwsettings{'TGT_PROT'};
					$$hash{$key}[13] = $fwdfwsettings{'ICMP_TGT'};
					$$hash{$key}[14] = $fwdfwsettings{'grp3'};
					$$hash{$key}[15] = $fwdfwsettings{$fwdfwsettings{'grp3'}};
					$$hash{$key}[16] = $fwdfwsettings{'ruleremark'};
					$$hash{$key}[17] = $fwdfwsettings{'LOG'};
					$$hash{$key}[18] = $fwdfwsettings{'TIME'};
					$$hash{$key}[19] = $fwdfwsettings{'TIME_MON'};
					$$hash{$key}[20] = $fwdfwsettings{'TIME_TUE'};
					$$hash{$key}[21] = $fwdfwsettings{'TIME_WED'};
					$$hash{$key}[22] = $fwdfwsettings{'TIME_THU'};
					$$hash{$key}[23] = $fwdfwsettings{'TIME_FRI'};
					$$hash{$key}[24] = $fwdfwsettings{'TIME_SAT'};
					$$hash{$key}[25] = $fwdfwsettings{'TIME_SUN'};
					$$hash{$key}[26] = $fwdfwsettings{'TIME_FROM'};
					$$hash{$key}[27] = $fwdfwsettings{'TIME_TO'};
					$$hash{$key}[28] = $fwdfwsettings{'USE_NAT'};
					$$hash{$key}[29] = $fwdfwsettings{$fwdfwsettings{'nat'}};
					$$hash{$key}[30] = $fwdfwsettings{'dnatport'};
					$$hash{$key}[31] = $fwdfwsettings{'nat'};
					$$hash{$key}[32] = $fwdfwsettings{'LIMIT_CON_CON'};
					$$hash{$key}[33] = $fwdfwsettings{'concon'};
					$$hash{$key}[34] = $fwdfwsettings{'RATE_LIMIT'};
					$$hash{$key}[35] = $fwdfwsettings{'ratecon'};
					$$hash{$key}[36] = $fwdfwsettings{'RATETIME'};
					$$hash{$key}[37] = $fwdfwsettings{'SYN_FLOOD_PROTECTION'};
					$$hash{$key}[38] = $fwdfwsettings{'XDP_SYNPROXY_ACCELERATION'};
					last;
				}
			}
		}
		&General::writehasharray("$config", $hash);
		if($fwdfwsettings{'oldrulenumber'} > $fwdfwsettings{'rulepos'}){
			my $val=$fwdfwsettings{'oldrulenumber'}-$fwdfwsettings{'rulepos'};
			for (my $z=0;$z<$val;$z++){
				foreach my $key (sort {$a <=> $b} keys %$hash){
					if ($key eq $fwdfwsettings{'oldrulenumber'}) {
						my $last = $key -1;
						if (exists $$hash{$last}){
							# Swap the rules as a whole, because they do not have to have the same number
							# of fields (older rules have less) and no field must be left behind
							($$hash{$last}, $$hash{$key}) = ($$hash{$key}, $$hash{$last});
						}
					}
				}
				$fwdfwsettings{'oldrulenumber'}--;
			}
			&General::writehasharray("$config", $hash);
			&General::firewall_config_changed();
		}elsif($fwdfwsettings{'rulepos'} > $fwdfwsettings{'oldrulenumber'}){
			my $val=$fwdfwsettings{'rulepos'}-$fwdfwsettings{'oldrulenumber'};
				for (my $z=0;$z<$val;$z++){
					foreach my $key (sort {$a <=> $b} keys %$hash){
					if ($key eq $fwdfwsettings{'oldrulenumber'}) {
						my $next = $key + 1;
						if (exists $$hash{$next}){
							# Swap the rules as a whole, because they do not have to have the same number
							# of fields (older rules have less) and no field must be left behind
							($$hash{$next}, $$hash{$key}) = ($$hash{$key}, $$hash{$next});
						}
					}
				}
				$fwdfwsettings{'oldrulenumber'}++;
			}
			&General::writehasharray("$config", $hash);
			&General::firewall_config_changed();
		}
	}
}
sub checkobjects
{
	my %aliases = ();
	&Network::get_aliases(\%aliases);

	# Source
	if ($fwdfwsettings{'grp1'} ne 'src_addr' && ($fwdfwsettings{'grp1'} !~ /_src\z/ || !&validobject($fwdfwsettings{'grp1'}, $fwdfwsettings{$fwdfwsettings{'grp1'}}))) {
		&UI::Validate::mark($fwdfwsettings{'grp1'});
		return _('Invalid source MAC/IP address.')."<br>";
	}

	# Destination
	if ($fwdfwsettings{'grp2'} ne 'tgt_addr' && (($fwdfwsettings{'grp2'} !~ /_tgt\z/ && $fwdfwsettings{'grp2'} ne 'ipfire') || !&validobject($fwdfwsettings{'grp2'}, $fwdfwsettings{$fwdfwsettings{'grp2'}}))) {
		&UI::Validate::mark($fwdfwsettings{'grp2'});
		return _('Invalid destination IP address.')."<br>";
	}

	# Service
	if ($fwdfwsettings{'USESRV'} eq 'ON' && $fwdfwsettings{'grp3'} ne 'TGT_PORT') {
		my %services = ();

		if ($fwdfwsettings{'grp3'} eq 'cust_srv') {
			&General::readhasharray($configsrv, \%services);
		} elsif ($fwdfwsettings{'grp3'} eq 'cust_srvgrp') {
			&General::readhasharray($configsrvgrp, \%services);
		}

		unless (grep { $services{$_}[0] eq $fwdfwsettings{$fwdfwsettings{'grp3'}} } keys %services) {
			&UI::Validate::mark($fwdfwsettings{'grp3'}, "srv_object");
			return _('Invalid destination port.')."<br>";
		}
	}

	# NAT
	if ($fwdfwsettings{'nat'} ne '') {
		my $address = $fwdfwsettings{$fwdfwsettings{'nat'}};

		unless (($fwdfwsettings{'nat'} eq 'dnat' && ($address eq 'AUTO' || $address eq 'Default IP'))
				|| ($fwdfwsettings{'nat'} eq 'snat' && $address eq 'RED')
				|| (($fwdfwsettings{'nat'} eq 'dnat' || $fwdfwsettings{'nat'} eq 'snat')
					&& ($address eq 'GREEN' || $address eq 'BLUE' || $address eq 'ORANGE' || exists $aliases{$address}))) {
			&UI::Validate::mark($fwdfwsettings{'nat'});
			return _('Invalid Input')."<br>";
		}
	}

	return;
}
sub validobject
{
	my $type = shift;
	my $value = shift;
	my %hash = ();

	return 0 if ($value eq '');

	# The firewall itself
	if ($type eq 'ipfire_src' || $type eq 'ipfire') {
		my %aliases = ();
		&Network::get_aliases(\%aliases);

		return 1 if (&General::is_one_of($value, 'ALL', 'GREEN', 'ORANGE', 'BLUE', 'RED', 'RED1'));
		return exists $aliases{$value};
	}

	# Remove the direction
	$type =~ s/_(src|tgt)\z//;

	if ($type eq 'std_net') {
		my %networks = ();
		&General::setup_default_networks(\%networks);

		return grep { $networks{$_}{'NAME'} eq $value } keys %networks;

	} elsif ($type eq 'cust_net') {
		&General::readhasharray($confignet, \%hash);
		return grep { $hash{$_}[0] eq $value } keys %hash;

	} elsif ($type eq 'cust_host') {
		&General::readhasharray($confighost, \%hash);
		return grep { $hash{$_}[0] eq $value } keys %hash;

	} elsif ($type eq 'cust_grp') {
		&General::readhasharray($configgrp, \%hash);
		return grep { $hash{$_}[0] eq $value } keys %hash;

	} elsif ($type eq 'cust_location') {
		if ($value =~ /^group:(.*)\z/s) {
			my $group = $1;

			&General::readhasharray($configlocationgrp, \%hash);
			return grep { $hash{$_}[0] eq $group } keys %hash;
		}

		return grep { $_ eq $value } &Location::Functions::get_locations();

	} elsif ($type eq 'wg_peer') {
		my $peer = &Wireguard::get_peer_by_name($value);
		return defined $peer;

	} elsif ($type eq 'ovpn_net') {
		&General::readhasharray($configccdnet, \%hash);
		return grep { $hash{$_}[0] eq $value } keys %hash;

	} elsif ($type eq 'ovpn_host') {
		&General::readhasharray($configccdhost, \%hash);
		return grep { $hash{$_}[1] eq $value } keys %hash;

	} elsif ($type eq 'ovpn_n2n') {
		&General::readhasharray($configccdhost, \%hash);
		return grep { $hash{$_}[1] eq $value && $hash{$_}[3] eq 'net' } keys %hash;

	} elsif ($type eq 'ipsec_net') {
		# The value can also select a single subnet of a connection
		my ($name, $subnet) = split(/\|/, $value, 2);

		&General::readhasharray($configipsec, \%hash);
		foreach my $key (keys %hash) {
			next unless ($hash{$key}[1] eq $name);
			return 1 unless (defined $subnet);

			foreach my $net (split(/\|/, $hash{$key}[11])) {
				my ($ip, $mask) = split(/\//, $net);
				return 1 if ($subnet eq "$ip/" . &Network::get_prefix($net));
			}
		}
	}

	return 0;
}
sub viewtablerule
{
	&General::readhash("/var/ipfire/ethernet/settings", \%netsettings);

	&viewtablenew(\%configfwdfw, $configfwdfw, _('Firewall Rules'));
	&viewtablenew(\%configinputfw, $configinput, _('Incoming Firewall Access'));
	&viewtablenew(\%configoutgoingfw, $configoutgoing, _('Outgoing Firewall Access'));
}
sub viewtablenew
{
	my $hash=shift;
	my $config=shift;
	my $title=shift;
	my $go='';

	my $show_box = (! -z $config) || ($optionsfw{'SHOWTABLES'} eq 'on');
	return if (!$show_box);

	&Network::get_aliases(\%aliases);
	&General::readhasharray("$confighost", \%customhost);
	&General::readhasharray("$config", $hash);
	&General::readhasharray("$configccdnet", \%ccdnet);
	&General::readhasharray("$configccdhost", \%ccdhost);
	&General::readhasharray("$configgrp", \%customgrp);
	&General::readhasharray("$configsrvgrp", \%customservicegrp);

	&Header::openbox('100%', 'left', $title);

	my $table = UI::Table->new(
		columns => [
			{ title => "#" },
			{ title => _('Protocol'),    align => "center", html => 1 },
			{ title => _('Source'),      align => "center", html => 1 },
			{ title => _('Log'),         align => "center", html => 1 },
			{ title => _('Destination'), align => "center", html => 1 },
		],
		empty  => ($optionsfw{'SHOWTABLES'} eq 'on') ? _('No Rules Defined') : undef,
		header => (! -z $config),
		legend => 0,
	);

	if (! -z $config) {
		my $rulecolor;
		my $tooltip;
		my @tmpsrc=();
		my @tmptgt=();
		my $coloryellow='';

		foreach my $key (sort  {$a <=> $b} keys %$hash){
			$tdcolor='';
			@tmpsrc=();
			@tmptgt=();
			#check if vpn hosts/nets have been deleted
			if($$hash{$key}[3] =~ /ipsec/i || $$hash{$key}[3] =~ /^wg_/ || $$hash{$key}[3] =~ /ovpn/i){
				push (@tmpsrc,$$hash{$key}[4]);
			}
			if($$hash{$key}[5] =~ /ipsec/i || $$hash{$key}[5] =~ /^wg_/ || $$hash{$key}[5] =~ /ovpn/i){
				push (@tmptgt,$$hash{$key}[6]);
			}
			foreach my $host (@tmpsrc){
				if($$hash{$key}[3] eq  'ipsec_net_src'){
					if(&fwlib::get_ipsec_net_ip($host,11) eq ''){
						$coloryellow='on';
					}
				}elsif($$hash{$key}[3] eq  'ovpn_net_src'){
					if(&fwlib::get_ovpn_net_ip($host,1) eq ''){
						$coloryellow='on';
					}
				}elsif($$hash{$key}[3] eq  'ovpn_n2n_src'){
					if(&fwlib::get_ovpn_n2n_ip($host,27) eq ''){
						$coloryellow='on';
					}
				}elsif($$hash{$key}[3] eq  'ovpn_host_src'){
					if(&fwlib::get_ovpn_host_ip($host,33) eq ''){
						$coloryellow='on';
					}
				} elsif ($$hash{$key}[3] eq 'wg_peer_src') {
					if (!defined &Wireguard::get_peer_by_name($host)) {
						$coloryellow = 'on';
					}
				}
			}
			foreach my $host (@tmptgt){
				if($$hash{$key}[5] eq 'ipsec_net_tgt'){
					if(&fwlib::get_ipsec_net_ip($host,11) eq ''){
						$coloryellow='on';
					}
				}elsif($$hash{$key}[5] eq 'ovpn_net_tgt'){
					if(&fwlib::get_ovpn_net_ip($host,1) eq ''){
						$coloryellow='on';
					}
				}elsif($$hash{$key}[5] eq 'ovpn_n2n_tgt'){
					if(&fwlib::get_ovpn_n2n_ip($host,27) eq ''){
						$coloryellow='on';
					}
				}elsif($$hash{$key}[5] eq 'ovpn_host_tgt'){
					if(&fwlib::get_ovpn_host_ip($host,33) eq ''){
						$coloryellow='on';
					}
				} elsif ($$hash{$key}[3] eq 'wg_peer_tgt') {
					if (!defined &Wireguard::get_peer_by_name($host)) {
						$coloryellow = 'on';
					}
				}
			}
			#check if networkgroups or servicegroups are empty
			foreach my $netgroup (sort keys %customgrp){
				if(($$hash{$key}[4] eq $customgrp{$netgroup}[0] || $$hash{$key}[6] eq $customgrp{$netgroup}[0]) && $customgrp{$netgroup}[2] eq 'none'){
					$coloryellow='on';
				}
			}
			foreach my $srvgroup (sort keys %customservicegrp){
				if($$hash{$key}[15] eq $customservicegrp{$srvgroup}[0] && $customservicegrp{$srvgroup}[2] eq 'none'){
					$coloryellow='on';
				}
			}
			$$hash{'ACTIVE'}=$$hash{$key}[2];

			# Rules with objects that don't exist (any more) are highlighted
			my $warning = ($coloryellow eq 'on');
			$coloryellow='';

			#RULETYPE (A,R,D)
			if ($$hash{$key}[0] eq 'ACCEPT'){
				$tooltip='ACCEPT';
				$rulecolor="policy is-allowed";
			}elsif($$hash{$key}[0] eq 'DROP'){
				$tooltip='DROP';
				$rulecolor="policy is-blocked";
			}elsif($$hash{$key}[0] eq 'REJECT'){
				$tooltip='REJECT';
				$rulecolor="policy is-rejected";
			}

			#Get Protocol
			if ($$hash{$key}[8]){
				if ($$hash{$key}[8] eq "IPv6"){
					push (@protocols,_('IPv6 Encap'))
				}else{
					push (@protocols,$$hash{$key}[8]);
				}
			}elsif($$hash{$key}[14] eq 'cust_srv'){
				&get_serviceports("service",$$hash{$key}[15]);
			}elsif($$hash{$key}[14] eq 'cust_srvgrp'){
				&get_serviceports("group",$$hash{$key}[15]);
			}else{
				push (@protocols,_('All'));
			}

			my $protz=join(", ",@protocols);
			my $protocol = { html => &Header::escape($protz) };
			if($protz eq 'ICMP' && $$hash{$key}[9] ne 'All ICMP-Types' && $$hash{$key}[14] ne 'cust_srvgrp'){
				&General::readhasharray("${General::swroot}/fwhosts/icmp-types", \%icmptypes);
				foreach my $keyicmp (sort { ncmp($icmptypes{$a}[0],$icmptypes{$b}[0]) }keys %icmptypes){
					if($$hash{$key}[9] eq "$icmptypes{$keyicmp}[0]"){
						$protocol = { html => "<strong>@{[ &Header::escape($protz) ]} (@{[ &Header::escape($icmptypes{$keyicmp}[1]) ]})</strong>", title => $icmptypes{$keyicmp}[0] };
						last;
					}
				}
			}elsif($#protocols gt '3'){
				$protocol = { text => _('Many'), title => $protz };
			}
			@protocols=();
			#SOURCE
			my $ipfireiface;
			my $source = "";
			&getcolor($$hash{$key}[3],$$hash{$key}[4],\%customhost);
			my $sourcecolor = $tdcolor;
			# Check SRC Host and replace "|" with space
			if ($$hash{$key}[4] =~ /\|/){
				$$hash{$key}[4] =~ s/\|/ (/g;
				$$hash{$key}[4] = $$hash{$key}[4].")";
			}
			if ($$hash{$key}[3] eq 'ipfire_src'){
				$ipfireiface=_('Interface');
			}
			if ($$hash{$key}[3] eq 'std_net_src'){
				$source .= &Header::escape(&General::get_default_network_name($$hash{$key}[4]));
			}elsif ($$hash{$key}[3] eq 'src_addr'){
				my ($split1,$split2) = split("/",$$hash{$key}[4]);
				if ($split2 eq '32'){
					$source .= &Header::escape($split1);
				}else{
					$source .= &Header::escape($$hash{$key}[4]);
				}
			}elsif ($$hash{$key}[3] eq 'cust_location_src') {
				my ($split1,$split2) = split(":", $$hash{$key}[4]);
				if ($split2) {
					$source .= &Header::escape($split2);
				}else{
					$source .= "@{[ _('Location:') ]} @{[ &Header::escape($$hash{$key}[4]) ]}";
				}
			}elsif ($$hash{$key}[4] eq 'RED1'){
				$source .= "$ipfireiface @{[ _('RED') ]}";
			}elsif ($$hash{$key}[4] eq 'ALL'){
				$source .= "$ipfireiface @{[ _('All') ]}";
			}else{
				if ($$hash{$key}[4] eq 'GREEN' || $$hash{$key}[4] eq 'ORANGE' || $$hash{$key}[4] eq 'BLUE' || $$hash{$key}[4] eq 'RED'){
					my %zone_names = (
						'GREEN'  => _('GREEN'),
						'BLUE'   => _('BLUE'),
						'ORANGE' => _('ORANGE'),
						'RED'    => _('Internet'),
					);
					$source .= "$ipfireiface $zone_names{$$hash{$key}[4]}";
				}else{
					$source .= "$ipfireiface @{[ &Header::escape($$hash{$key}[4]) ]}";
				}
			}
			$tdcolor='';
			#SOURCEPORT
			$source .= &getsrcport(\%$hash,$key);
			#Is this a SNAT rule?
			if ($$hash{$key}[31] eq 'snat' && $$hash{$key}[28] eq 'ON'){
				my $net=&General::get_default_network_name($$hash{$key}[29]);
				if ( ! $net){ $net=$$hash{$key}[29];}
				$source .= "<br>-&gt;@{[ &Header::escape($net) ]}";
				if ($$hash{$key}[30] ne ''){
					$source .= ": @{[ &Header::escape($$hash{$key}[30]) ]}";
				}
			}
			#TARGET
			my $target = "";
			&getcolor($$hash{$key}[5],$$hash{$key}[6],\%customhost);
			my $targetcolor = $tdcolor;
			# Check TGT Host and replace "|" with space
			if ($$hash{$key}[6] =~ /\|/){
				$$hash{$key}[6] =~ s/\|/ (/g;
				$$hash{$key}[6] = $$hash{$key}[6].")";
			}
			#Is this a DNAT rule?
			my $natstring;
			if ($$hash{$key}[31] eq 'dnat' && $$hash{$key}[28] eq 'ON'){
				if ($$hash{$key}[29] eq 'Default IP'){$$hash{$key}[29]=_('RED');}
				if ($$hash{$key}[29] eq 'AUTO'){
					my @src_addresses=&fwlib::get_addresses(\%$hash,$key,'src');
					my @nat_ifaces;
					foreach my $val (@src_addresses){
						push (@nat_ifaces,&fwlib::get_nat_address($$hash{$key}[29],$val));
					}
					@nat_ifaces=&General::uniq(@nat_ifaces);
					$natstring = "";
				}else{
					$natstring = "(" . &Header::escape($$hash{$key}[29]) . ")";
				}
				$target .= "@{[ _('Firewall') ]} $natstring";
				if($$hash{$key}[30] ne ''){
					$$hash{$key}[30]=~ tr/|/,/;
					$target .= ": @{[ &Header::escape($$hash{$key}[30]) ]}";
				}
				$target .= "<br>-&gt;";
			}
			if ($$hash{$key}[5] eq 'std_net_tgt' || $$hash{$key}[5] eq 'ipfire'){
				if ($$hash{$key}[6] eq 'RED1'){
					$target .= _('RED');
				}elsif ($$hash{$key}[6] eq 'GREEN' || $$hash{$key}[6] eq 'ORANGE' || $$hash{$key}[6] eq 'BLUE'|| $$hash{$key}[6] eq 'ALL' || $$hash{$key}[6] eq 'RED')
				{
					$target .= &Header::escape(&General::get_default_network_name($$hash{$key}[6]));
				}else{
					$target .= &Header::escape($$hash{$key}[6]);
				}
			}elsif ($$hash{$key}[5] eq 'cust_location_tgt') {
				my ($split1,$split2) = split(":", $$hash{$key}[6]);
				if ($split2) {
					$target .= &Header::escape($split2);
				}else{
					$target .= "@{[ _('Location:') ]} @{[ &Header::escape($$hash{$key}[6]) ]}";
				}
			}elsif ($$hash{$key}[5] eq 'tgt_addr'){
				my ($split1,$split2) = split("/",$$hash{$key}[6]);
				if ($split2 eq '32'){
					$target .= &Header::escape($split1);
				}else{
					$target .= &Header::escape($$hash{$key}[6]);
				}
			}else{
				$target .= &Header::escape($$hash{$key}[6]);
			}
			$tdcolor='';
			#TARGETPORT
			$target .= &gettgtport(\%$hash,$key);

			my @details = ();

			#REMARK
			if ($optionsfw{'SHOWREMARK'} eq 'on' && $$hash{$key}[16] ne ''){
				push(@details, { html => "<em>@{[ &Header::escape($$hash{$key}[16]) ]}</em>" });
			}

			#TIMEFRAME
			if ($$hash{$key}[18] eq 'ON'){
				my @days=();
				if($$hash{$key}[19] ne ''){push (@days,_('Mon'));}
				if($$hash{$key}[20] ne ''){push (@days,_('Tue'));}
				if($$hash{$key}[21] ne ''){push (@days,_('Wed'));}
				if($$hash{$key}[22] ne ''){push (@days,_('Thu'));}
				if($$hash{$key}[23] ne ''){push (@days,_('Fri'));}
				if($$hash{$key}[24] ne ''){push (@days,_('Sat'));}
				if($$hash{$key}[25] ne ''){push (@days,_('Sun'));}
				my $weekdays=join(",",@days);
				if (@days){
					push(@details, "$weekdays $$hash{$key}[26] - $$hash{$key}[27]");
				}
			}

			my %hidden = ("key" => $key, "config" => $config);

			$table->add_row([
				{ text => $key, class => $rulecolor, title => $tooltip },
				$protocol,
				{ html => $source, class => $sourcecolor },
				&Header::action_button(action => _('Activate or Deactivate Logging'), image => ($$hash{$key}[17] eq 'ON') ? "on" : "off", title => _('Activate or Deactivate Logging'), hidden => \%hidden),
				{ html => $target, class => $targetcolor },
			], actions => [
				{ action => _('Activate or Deactivate'), image => ($$hash{$key}[2] eq 'ON') ? "on" : "off", title => _('Activate or Deactivate'), hidden => \%hidden },
				{ action => "editrule", image => "edit", hidden => \%hidden },
				{ action => "copyrule", image => "copy", title => _('Copy'), hidden => \%hidden },
				{ action => "deleterule", image => "delete", hidden => \%hidden },
				(exists $$hash{$key-1}) ? { action => "moveup", image => "up", title => _('Move Up'), hidden => \%hidden } : undef,
				(exists $$hash{$key+1}) ? { action => "movedown", image => "down", title => _('Move Down'), hidden => \%hidden } : undef,
			], class => $warning ? "is-warning" : undef, details => \@details);
		}
	}

	print $table->render();

	#SHOW FINAL RULE
	my @available_zones = &Network::get_available_network_zones();

	my $policy = UI::Table->new(
		columns => [ map { +{} } @available_zones ],
		header  => 0,
		legend  => 0,
	);

	my $message;
	my $colour = "policy is-allowed";

	if (($config eq '/var/ipfire/firewall/config') && ($fwdfwsettings{'POLICY'} ne 'MODE1')) {
		my $orange = &Network::is_zone_available("orange");
		my $blue   = &Network::is_zone_available("blue");

		# GREEN
		$policy->add_row([
			{ text => _('GREEN') . " >", class => "intf green" },
			{ text => _('Internet') . " (" . _('Allowed') . ")", class => "intf red" },
			$orange ? { text => _('ORANGE') . " (" . _('Allowed') . ")", class => "intf orange" } : (),
			$blue   ? { text => _('BLUE') . " (" . _('Allowed') . ")", class => "intf blue" } : (),
		]);

		# ORANGE
		if ($orange) {
			$policy->add_row([
				{ text => _('ORANGE') . " >", class => "intf orange" },
				{ text => _('Internet') . " (" . _('Allowed') . ")", class => "intf red" },
				{ text => _('GREEN') . " (" . _('Blocked') . ")", class => "intf green" },
				$blue ? { text => _('BLUE') . " (" . _('Blocked') . ")", class => "intf blue" } : (),
			]);
		}

		# BLUE
		if ($blue) {
			$policy->add_row([
				{ text => _('BLUE') . " >", class => "intf blue" },
				{ text => _('Internet') . " (" . _('Allowed') . ")", class => "intf red" },
				$orange ? { text => _('ORANGE') . " (" . _('Blocked') . ")", class => "intf orange" } : (),
				{ text => _('GREEN') . " (" . _('Blocked') . ")", class => "intf green" },
			]);
		}

		$message = _('Allowed');

	} elsif ($config eq '/var/ipfire/firewall/outgoing' && ($fwdfwsettings{'POLICY1'} ne 'MODE1')) {
		$message = _('Allowed');
	} else {
		$message = _('Blocked');
		$colour = "policy is-blocked";
	}

	$policy->add_row([
		{ text => _('Policy:') . " " . $message, class => $colour, colspan => scalar @available_zones },
	]);

	print $policy->render();

	&Header::closebox();
}

&Header::closepage();
