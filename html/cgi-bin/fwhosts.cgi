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

# only enable the following for debugging purposes
#use warnings;
#use CGI::Carp 'fatalsToBrowser';

use Sort::Naturally;
no warnings 'uninitialized';
require '/var/ipfire/general-functions.pl';
require '/var/ipfire/network-functions.pl';
require "/var/ipfire/location-functions.pl";
require "/usr/lib/firewall/firewall-lib.pl";
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";

use UI::Form;
use UI::Table;
use UI::Validate;

my %fwhostsettings=();
my %customnetwork=();
my %customhost=();
my %customgrp=();
my %customservice=();
my %customservicegrp=();
my %customlocationgrp=();
my %ccdnet=();
my %ccdhost=();
my %ipsecconf=();
my %icmptypes=();
my %defaultNetworks=();
my %mainsettings=();
my %ownnet=();
my %ipsecsettings=();
my %fwfwd=();
my %fwinp=();
my %fwout=();
my %ovpnsettings=();
my %netsettings=();
my %optionsfw=();

my $errormessage;
my $hint;
my $update=0;
my $confignet		= "${General::swroot}/fwhosts/customnetworks";
my $confighost		= "${General::swroot}/fwhosts/customhosts";
my $configgrp 		= "${General::swroot}/fwhosts/customgroups";
my $configccdnet 	= "${General::swroot}/ovpn/ccd.conf";
my $configccdhost	= "${General::swroot}/ovpn/ovpnconfig";
my $configipsec		= "${General::swroot}/vpn/config";
my $configsrv		= "${General::swroot}/fwhosts/customservices";
my $configsrvgrp	= "${General::swroot}/fwhosts/customservicegrp";
my $configlocationgrp	= "${General::swroot}/fwhosts/customlocationgrp";
my $fwconfigfwd		= "${General::swroot}/firewall/config";
my $fwconfiginp		= "${General::swroot}/firewall/input";
my $fwconfigout		= "${General::swroot}/firewall/outgoing";
my $fwoptions 		= "${General::swroot}/optionsfw/settings";
my $configovpn		= "${General::swroot}/ovpn/settings";
my $configipsecrw	= "${General::swroot}/vpn/settings";

# Rules to validate the editors (missing fields are reported first)
my $netrules = [
	"HOSTNAME"  => { required => 1, message => _('Please fill in all input fields') },
	"IP"        => { required => 1, message => _('Please fill in all input fields') },
	"SUBNET"    => { required => 1, message => _('Please fill in all input fields') },
	"NETREMARK" => { type => "remark", message => _('Invalid remark. Allowed characters: Upper- and lowercase letters, digits, space, dash, braces, semicolon, pipe and dot.') },
];

my $hostrules = [
	"HOSTNAME"   => { required => 1, message => _('Please fill in all input fields') },
	"IP"         => { required => 1, message => _('Please fill in all input fields') },
	"HOSTREMARK" => { type => "remark", message => _('Invalid remark. Allowed characters: Upper- and lowercase letters, digits, space, dash, braces, semicolon, pipe and dot.') },
];

my $servicerules = [
	"PROT" => { type => "one_of", choices => [ "TCP", "UDP", "ICMP" ], required => 1, message => _('Invalid Input') },
];

# The protocols (without ports) which can be added to a group of services
my @SERVICEGROUP_PROTOCOLS = ("GRE", "AH", "ESP", "IGMP", "IPIP", "IPV6");

my $servicegrouprules = [
	"SRVGRP_REMARK" => { type => "remark", message => _('Invalid remark. Allowed characters: Upper- and lowercase letters, digits, space, dash, braces, semicolon, pipe and dot.') },
];

unless (-e $confignet)    { &General::touch($confignet); }
unless (-e $confighost)   { &General::touch($confighost); }
unless (-e $configgrp)    { &General::touch($configgrp); }
unless (-e $configsrv)    { &General::touch($configsrv); }
unless (-e $configsrvgrp) { &General::touch($configsrvgrp); }
unless (-e $configlocationgrp) { &General::touch($configlocationgrp); }

&General::readhash("${General::swroot}/main/settings", \%mainsettings);
&General::readhash("${General::swroot}/ethernet/settings", \%ownnet);
&General::readhash("$configovpn", \%ovpnsettings);
&General::readhasharray("$configipsec", \%ipsecconf);
&General::readhash("$configipsecrw", \%ipsecsettings);
&General::readhash("/var/ipfire/ethernet/settings", \%netsettings);
&General::readhash($fwoptions, \%optionsfw);

&Header::getcgihash(\%fwhostsettings);

# This is only set below when an existing network or host is being updated
$fwhostsettings{'actualize'} = '';
&Header::showhttpheaders();
&Header::openpage(_('Firewall Groups'), 1, '');


## ACTION ####
# Update
if ($fwhostsettings{'ACTION'} eq 'updatenet' )
{
	my $found = 0;
	&General::readhasharray("$confignet", \%customnetwork);
	foreach my $key (keys %customnetwork)
	{
		if($customnetwork{$key}[0] eq $fwhostsettings{'orgname'})
		{
			$fwhostsettings{'orgname'} 		= $customnetwork{$key}[0];
			$fwhostsettings{'orgip'} 		= $customnetwork{$key}[1];
			$fwhostsettings{'orgsub'} 		= $customnetwork{$key}[2];
			$fwhostsettings{'netremark'}	= $customnetwork{$key}[3];
			$fwhostsettings{'orgnetremark'}	= $customnetwork{$key}[3];
			$fwhostsettings{'count'} 		= $customnetwork{$key}[4];
			delete $customnetwork{$key};
			$found = 1;
		}
	}
	&General::writehasharray("$confignet", \%customnetwork);
	# Only restore the old network on error if it actually existed
	if ($found) {
		$fwhostsettings{'actualize'} = 'on';
		$fwhostsettings{'newnet'} = '';
	}
	$fwhostsettings{'ACTION'} = 'savenet';
}
if ($fwhostsettings{'ACTION'} eq 'updatehost')
{
	my ($ip,$subnet);
	# The old values must only come from the stored host
	$fwhostsettings{'orgip'} = '';
	&General::readhasharray("$confighost", \%customhost);
	foreach my $key (keys %customhost)
	{
		if($customhost{$key}[0] eq $fwhostsettings{'orgname'})
		{
			if ($customhost{$key}[1] eq 'ip'){
				($ip,$subnet) = split (/\//,$customhost{$key}[2]);
			}else{
				$ip = $customhost{$key}[2];
			}
			$fwhostsettings{'orgip'} = $ip;
			$fwhostsettings{'orgtype'} = $customhost{$key}[1];
			$fwhostsettings{'orgremark'} = $customhost{$key}[3];
			$fwhostsettings{'newhost'} = '';
			$fwhostsettings{'count'} = $customhost{$key}[4];
			delete $customhost{$key};
			&General::writehasharray("$confighost", \%customhost);
		}
	}
	$fwhostsettings{'actualize'} = 'on';
	if($fwhostsettings{'orgip'}){
	$fwhostsettings{'ACTION'} = 'savehost';
	}else{
		$fwhostsettings{'ACTION'} = _('Hosts');
	}
}
if ($fwhostsettings{'ACTION'} eq 'updateservice')
{
	my $count=0;
	my $needrules=0;
	$errormessage=&checkports(\%customservice);
	if ($fwhostsettings{'oldsrvname'} ne $fwhostsettings{'SRV_NAME'} && !&checkgroup($fwhostsettings{'SRV_NAME'})){
		$errormessage=_('A group with the same name already exists');
		&UI::Validate::mark("SRV_NAME");
	}
	if ($fwhostsettings{'oldsrvname'} ne $fwhostsettings{'SRV_NAME'} && !&checkservice($fwhostsettings{'SRV_NAME'})){
		$errormessage=_('A service with the same name already exists');
		&UI::Validate::mark("SRV_NAME");
	}
	if (&checkservice($fwhostsettings{'oldsrvname'})){
		$errormessage=_('Invalid Input');
	}
	if (!$errormessage){
		&General::readhasharray("$configsrv", \%customservice);
		foreach my $key (keys %customservice)
		{
			if ($customservice{$key}[0] eq $fwhostsettings{'oldsrvname'})
			{
				delete $customservice{$key};
				&General::writehasharray("$configsrv", \%customservice);
				last;
			}
		}
		if ($fwhostsettings{'PROT'} ne 'ICMP'){
			$fwhostsettings{'ICMP_TYPES'}='BLANK';
		}
		my $key1 = &General::findhasharraykey(\%customservice);
		#find out short ICMP-TYPE
		&General::readhasharray("${General::swroot}/fwhosts/icmp-types", \%icmptypes);
		foreach my $key (keys %icmptypes){
			if ("$icmptypes{$key}[0] ($icmptypes{$key}[1])" eq $fwhostsettings{'ICMP_TYPES'}){
					$fwhostsettings{'ICMP_TYPES'}=$icmptypes{$key}[0];
			}
		}
		foreach my $i (0 .. 4) { $customservice{$key1}[$i] = "";}
		$customservice{$key1}[0] = $fwhostsettings{'SRV_NAME'};
		$customservice{$key1}[1] = $fwhostsettings{'SRV_PORT'};
		$customservice{$key1}[2] = $fwhostsettings{'PROT'};
		$customservice{$key1}[3] = $fwhostsettings{'ICMP_TYPES'};
		&General::writehasharray("$configsrv", \%customservice);
		#check if we need to update firewallrules
		if ($fwhostsettings{'SRV_NAME'} ne $fwhostsettings{'oldsrvname'}){
			if ( ! -z $fwconfigfwd ){
				&General::readhasharray("$fwconfigfwd", \%fwfwd);
				foreach my $key (sort keys %fwfwd){
					if ($fwfwd{$key}[15] eq $fwhostsettings{'oldsrvname'}){
						$fwfwd{$key}[15] = $fwhostsettings{'SRV_NAME'};
					}
				}
				&General::writehasharray("$fwconfigfwd", \%fwfwd);
			}
			if ( ! -z $fwconfiginp ){
				&General::readhasharray("$fwconfiginp", \%fwinp);
				foreach my $line (sort keys %fwinp){
					if ($fwfwd{$line}[15] eq $fwhostsettings{'oldsrvname'}){
						$fwfwd{$line}[15] = $fwhostsettings{'SRV_NAME'};
					}
				}
				&General::writehasharray("$fwconfiginp", \%fwinp);
			}
			if ( ! -z $fwconfigout ){
				&General::readhasharray("$fwconfigout", \%fwout);
				foreach my $line (sort keys %fwout){
					if ($fwout{$line}[15] eq $fwhostsettings{'oldsrvname'}){
						$fwout{$line}[15] = $fwhostsettings{'SRV_NAME'};
					}
				}
				&General::writehasharray("$fwconfigout", \%fwout);
			}
			#check if we need to update groups
			&General::readhasharray("$configsrvgrp", \%customservicegrp);
			foreach my $key (sort keys %customservicegrp){
				if($customservicegrp{$key}[2] eq $fwhostsettings{'oldsrvname'}){
					$customservicegrp{$key}[2] = $fwhostsettings{'SRV_NAME'};
					&checkrulereload($customservicegrp{$key}[0]);
				}
			}
			&General::writehasharray("$configsrvgrp", \%customservicegrp);
		}
		&checkrulereload($fwhostsettings{'SRV_NAME'});
		$fwhostsettings{'SRV_NAME'}	= '';
		$fwhostsettings{'SRV_PORT'}	= '';
		$fwhostsettings{'PROT'}		= '';
		$fwhostsettings{'ICMP'}		= '';
		$fwhostsettings{'oldsrvicmp'} = '';
		$fwhostsettings{'updatesrv'} = '';
	}else{
		$fwhostsettings{'updatesrv'}= 'on';
	}
	&addservice;
}
# save
if ($fwhostsettings{'ACTION'} eq 'savenet' )
{
	my $needrules=0;
	if ($fwhostsettings{'orgname'} eq ''){$fwhostsettings{'orgname'}=$fwhostsettings{'HOSTNAME'};}
	my @errors = &UI::Validate::check(\%fwhostsettings, $netrules);
	#check if all fields are set
	if (@errors && $errors[0] eq _('Please fill in all input fields'))
	{
		$errormessage .= "<br>$errors[0]";
		&addnet;
	}else{
		#convert ip if leading '0' exists
		$fwhostsettings{'IP'} = &Network::ip_remove_zero($fwhostsettings{'IP'});

		#check valid ip
		if (!&Network::check_subnet($fwhostsettings{'IP'}."/".$fwhostsettings{'SUBNET'}))
		{
			$errormessage .= "<br>"._('Invalid IP Address or Subnet');
			&UI::Validate::mark("IP", "SUBNET");
			$fwhostsettings{'BLK_HOST'}	='readonly';
			$fwhostsettings{'NOCHECK'}	='false';
			$fwhostsettings{'error'}	='on';
		}
		#check remark (the only other rule)
		if (@errors){
			$errormessage=$errors[0];
			$fwhostsettings{'error'}	='on';
		}
		#check if subnet is sigle host
		if(&Network::get_prefix("$fwhostsettings{'IP'}/$fwhostsettings{'SUBNET'}") eq '32')
		{
			$errormessage .= "<br>"._('Please add a network, not a single host');
			&UI::Validate::mark("SUBNET");
		}
		if($fwhostsettings{'error'} ne 'on'){
				my $fullip="$fwhostsettings{'IP'}/".&Network::get_prefix("$fwhostsettings{'IP'}/$fwhostsettings{'SUBNET'}");
				if (my $error = &General::checksubnets($fwhostsettings{'HOSTNAME'},$fullip,"","exact")) { $errormessage .= "<br>$error"; &UI::Validate::mark("IP", "SUBNET"); }
		}
		#only check plausi when no error till now
		if (!$errormessage){
			&plausicheck("editnet");
		}
		if($fwhostsettings{'actualize'} eq 'on' && $fwhostsettings{'newnet'} ne 'on' && $errormessage)
		{
			$fwhostsettings{'actualize'} = '';
			my $key = &General::findhasharraykey (\%customnetwork);
			foreach my $i (0 .. 3) { $customnetwork{$key}[$i] = "";}
			$customnetwork{$key}[0] = $fwhostsettings{'orgname'} ;
			$customnetwork{$key}[1] = $fwhostsettings{'orgip'} ;
			$customnetwork{$key}[2] = $fwhostsettings{'orgsub'};
			$customnetwork{$key}[3] = $fwhostsettings{'orgnetremark'};
			&General::writehasharray("$confignet", \%customnetwork);
			undef %customnetwork;
		}
		if (!$errormessage){
			&General::readhasharray("$confignet", \%customnetwork);
			if ($fwhostsettings{'ACTION'} eq 'updatenet'){
				if ($fwhostsettings{'update'} == '0'){
					foreach my $key (keys %customnetwork) {
						if($customnetwork{$key}[0] eq $fwhostsettings{'orgname'}){
							delete $customnetwork{$key};
							last;
						}
					}
				}
			}
			#get count if actualize is 'on'
			if($fwhostsettings{'actualize'} eq 'on'){
				$fwhostsettings{'actualize'} = '';
				#check if we need to reload rules
				if($fwhostsettings{'orgip'}  ne $fwhostsettings{'IP'}){
					$needrules='on';
				}
				if ($fwhostsettings{'orgname'} ne $fwhostsettings{'HOSTNAME'}){
					#check if we need to update groups
					&General::readhasharray("$configgrp", \%customgrp);
					foreach my $key (sort keys %customgrp){
						if($customgrp{$key}[2] eq $fwhostsettings{'orgname'}){
							$customgrp{$key}[2]=$fwhostsettings{'HOSTNAME'};
							last;
						}
					}
					&General::writehasharray("$configgrp", \%customgrp);
					#check if we need to update firewallrules
					if ( ! -z $fwconfigfwd ){
						&General::readhasharray("$fwconfigfwd", \%fwfwd);
						foreach my $line (sort keys %fwfwd){
							if ($fwfwd{$line}[4] eq $fwhostsettings{'orgname'}){
								$fwfwd{$line}[4] = $fwhostsettings{'HOSTNAME'};
							}
							if ($fwfwd{$line}[6] eq $fwhostsettings{'orgname'}){
								$fwfwd{$line}[6] = $fwhostsettings{'HOSTNAME'};
							}
						}
						&General::writehasharray("$fwconfigfwd", \%fwfwd);
					}
					if ( ! -z $fwconfiginp ){
						&General::readhasharray("$fwconfiginp", \%fwinp);
						foreach my $line (sort keys %fwinp){
							if ($fwfwd{$line}[4] eq $fwhostsettings{'orgname'}){
								$fwfwd{$line}[4] = $fwhostsettings{'HOSTNAME'};
							}
						}
						&General::writehasharray("$fwconfiginp", \%fwinp);
					}
				}
			}
			my $key = &General::findhasharraykey (\%customnetwork);
			foreach my $i (0 .. 3) { $customnetwork{$key}[$i] = "";}
			$fwhostsettings{'SUBNET'}	= &Network::get_prefix("$fwhostsettings{'IP'}/$fwhostsettings{'SUBNET'}");
			$customnetwork{$key}[0] 	= $fwhostsettings{'HOSTNAME'};
			$customnetwork{$key}[1] 	= &Network::get_netaddress("$fwhostsettings{'IP'}/$fwhostsettings{'SUBNET'}") ;
			$customnetwork{$key}[2] 	= &Network::get_netmask("$fwhostsettings{'IP'}/$fwhostsettings{'SUBNET'}") ;
			$customnetwork{$key}[3] 	= $fwhostsettings{'NETREMARK'};
			&General::writehasharray("$confignet", \%customnetwork);
			$fwhostsettings{'IP'}=$fwhostsettings{'IP'}."/".&Network::get_netmask("$fwhostsettings{'IP'}/$fwhostsettings{'SUBNET'}");
			undef %customnetwork;
			$fwhostsettings{'HOSTNAME'}='';
			$fwhostsettings{'IP'}='';
			$fwhostsettings{'SUBNET'}='';
			$fwhostsettings{'NETREMARK'}='';
			#check if an edited net affected groups and need to reload rules
			if ($needrules eq 'on'){
				&General::firewall_config_changed();
			}
			&addnet;
		}else{
			&addnet;
		}
	}
}
if ($fwhostsettings{'ACTION'} eq 'savehost')
{
	my $needrules=0;
	if ($fwhostsettings{'orgname'} eq ''){$fwhostsettings{'orgname'}=$fwhostsettings{'HOSTNAME'};}
	$fwhostsettings{'SUBNET'}='32';
	my @errors = &UI::Validate::check(\%fwhostsettings, $hostrules);
	#check if all fields are set
	if (@errors && $errors[0] eq _('Please fill in all input fields'))
	{
		$errormessage .= "<br>$errors[0]";
		$fwhostsettings{'ACTION'} = 'edithost';
	}else{
		if($fwhostsettings{'IP'}=~/^([0-9a-fA-F]{1,2}:){5}[0-9a-fA-F]{1,2}$/){
			$fwhostsettings{'type'} = 'mac';
		}elsif($fwhostsettings{'IP'}=~/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/){
			$fwhostsettings{'type'} = 'ip';
		}else{
			$fwhostsettings{'type'} = '';
			$errormessage=_('IP/MAC Address Invalid');
			&UI::Validate::mark("IP");
		}
		#check remark (the only other rule)
		if (@errors){
			$errormessage=$errors[0];
		}
		#CHECK IP-PART
		if ($fwhostsettings{'type'} eq 'ip'){
			#convert ip if leading '0' exists
			$fwhostsettings{'IP'} = &Network::ip_remove_zero($fwhostsettings{'IP'});

			#check for subnet
			if (rindex($fwhostsettings{'IP'},'/') eq '-1' ){
				if($fwhostsettings{'type'} eq 'ip' && !&Network::check_subnet($fwhostsettings{'IP'}."/32"))
					{
						$errormessage .= "<br>"._('IP Address Invalid');
						&UI::Validate::mark("IP");
						$fwhostsettings{'error'}='on';
					}
			}elsif(rindex($fwhostsettings{'IP'},'/') ne '-1' ){
				$errormessage .= "<br>"._('Please provide only an IP address (without subnet mask)');
				&UI::Validate::mark("IP");
				$fwhostsettings{'error'}='on';
			}
			#check if net or broadcast
			my @tmp= split (/\./,$fwhostsettings{'IP'});
			if (($tmp[3] eq "0") || ($tmp[3] eq "255")){
				$errormessage=_('IP Address Invalid');
				&UI::Validate::mark("IP");
			}
		}
		#only check plausi when no error till now
		if (!$errormessage){
			&plausicheck("edithost");
		}
		if($fwhostsettings{'actualize'} eq 'on' && $fwhostsettings{'newhost'} ne 'on' && $errormessage){
			$fwhostsettings{'actualize'} = '';
			my $key = &General::findhasharraykey (\%customhost);
			foreach my $i (0 .. 3) { $customhost{$key}[$i] = "";}
			$customhost{$key}[0] = $fwhostsettings{'orgname'} ;
			$customhost{$key}[1] = $fwhostsettings{'orgtype'} ;
			if($customhost{$key}[1] eq 'ip'){
				$customhost{$key}[2] = $fwhostsettings{'orgip'}."/".&Network::get_netmask("$fwhostsettings{'orgip'}/$fwhostsettings{'SUBNET'}");
			}else{
				$customhost{$key}[2] = $fwhostsettings{'orgip'};
			}
			$customhost{$key}[3] = $fwhostsettings{'orgremark'};
			&General::writehasharray("$confighost", \%customhost);
			undef %customhost;
		}
		if (!$errormessage){
			#get count if host was edited
			if($fwhostsettings{'actualize'} eq 'on'){
				if($fwhostsettings{'orgip'} ne $fwhostsettings{'IP'}){
					$needrules='on';
				}
				if($fwhostsettings{'orgname'} ne $fwhostsettings{'HOSTNAME'}){
					#check if we need to update groups
					&General::readhasharray("$configgrp", \%customgrp);
					foreach my $key (sort keys %customgrp){
						if($customgrp{$key}[2] eq $fwhostsettings{'orgname'}){
							$customgrp{$key}[2]=$fwhostsettings{'HOSTNAME'};
						}
					}
					&General::writehasharray("$configgrp", \%customgrp);
					#check if we need to update firewallrules
					if ( ! -z $fwconfigfwd ){
						&General::readhasharray("$fwconfigfwd", \%fwfwd);
						foreach my $line (sort keys %fwfwd){
							if ($fwfwd{$line}[4] eq $fwhostsettings{'orgname'}){
								$fwfwd{$line}[4] = $fwhostsettings{'HOSTNAME'};
							}
							if ($fwfwd{$line}[6] eq $fwhostsettings{'orgname'}){
								$fwfwd{$line}[6] = $fwhostsettings{'HOSTNAME'};
							}
						}
						&General::writehasharray("$fwconfigfwd", \%fwfwd);
					}
					if ( ! -z $fwconfiginp ){
						&General::readhasharray("$fwconfiginp", \%fwinp);
						foreach my $line (sort keys %fwinp){
							if ($fwfwd{$line}[4] eq $fwhostsettings{'orgname'}){
								$fwfwd{$line}[4] = $fwhostsettings{'HOSTNAME'};
							}
						}
						&General::writehasharray("$fwconfiginp", \%fwinp);
					}
				}
			}
			my $key = &General::findhasharraykey (\%customhost);
			foreach my $i (0 .. 3) { $customhost{$key}[$i] = "";}
			$customhost{$key}[0] = $fwhostsettings{'HOSTNAME'} ;
			$customhost{$key}[1] = $fwhostsettings{'type'} ;
			if ($fwhostsettings{'type'} eq 'ip'){
				$customhost{$key}[2] = $fwhostsettings{'IP'}."/".&Network::get_netmask("$fwhostsettings{'IP'}/$fwhostsettings{'SUBNET'}");
			}else{
				$customhost{$key}[2] = $fwhostsettings{'IP'};
			}
			$customhost{$key}[3] = $fwhostsettings{'HOSTREMARK'};
			&General::writehasharray("$confighost", \%customhost);
			undef %customhost;
			$fwhostsettings{'HOSTNAME'}='';
			$fwhostsettings{'IP'}='';
			$fwhostsettings{'type'}='';
			 $fwhostsettings{'HOSTREMARK'}='';
			#check if we need to update rules while host was edited
			if($needrules eq 'on'){
				&General::firewall_config_changed();
			}
			&addhost;
		}else{
			&addhost;
		}
	}
}
if ($fwhostsettings{'ACTION'} eq 'savegrp')
{
	my $grp=$fwhostsettings{'grp_name'};
	my $rem=$fwhostsettings{'remark'};
	my $count;
	my $type;
	my $updcounter='off';
	my @target;
	my @newgrp;
	# The select boxes of the members
	my %memberfields = (
		std_net    => 'DEFAULT_SRC_ADR',
		cust_net   => 'CUST_SRC_NET',
		cust_host  => 'CUST_SRC_HOST',
		wg_peer    => 'WG_PEER',
		ovpn_net   => 'OVPN_CCD_NET',
		ovpn_host  => 'OVPN_CCD_HOST',
		ovpn_n2n   => 'OVPN_N2N',
		ipsec_host => 'IPSEC_HOST',
		ipsec_net  => 'IPSEC_NET',
	);
	&General::readhasharray("$configgrp", \%customgrp);
	&General::readhasharray("$confignet", \%customnetwork);
	&General::readhasharray("$confighost", \%customhost);
	&General::readhasharray("$fwconfigfwd", \%fwfwd);
	&General::readhasharray("$fwconfiginp", \%fwinp);
	&General::readhasharray("$fwconfigout", \%fwout);
	#check name
	if (!&validhostname($grp)){$errormessage .= "<br>"._('Invalid name. Allowed characters: Upper- and lowercase letters, digits, space and dash.'); &UI::Validate::mark("grp_name", "grp");}
	#check existing name
	if (!&checkgroup($grp) && $fwhostsettings{'update'} ne 'on'){$errormessage .= "<br>"._('A group with the same name already exists'); &UI::Validate::mark("grp_name", "grp");}
	#check remark (an unchanged remark of an existing group is accepted as it is)
	if ($rem ne '' && !&General::validremark($rem) && !($fwhostsettings{'update'} eq 'on' && grep { $customgrp{$_}[0] eq $grp && $customgrp{$_}[1] eq $rem } keys %customgrp)){
		$errormessage .= "<br>"._('Invalid remark. Allowed characters: Upper- and lowercase letters, digits, space, dash, braces, semicolon, pipe and dot.');
		&UI::Validate::mark("remark", "newrem");
	}
	if ($fwhostsettings{'update'} eq 'on'){
		#check standard networks
		if ($fwhostsettings{'grp2'} eq 'std_net'){
			@target=$fwhostsettings{'DEFAULT_SRC_ADR'};
			$type='Standard Network';
		}
		#check custom networks
		if ($fwhostsettings{'grp2'} eq 'cust_net' && $fwhostsettings{'CUST_SRC_NET'} ne ''){
			@target=$fwhostsettings{'CUST_SRC_NET'};
			$updcounter='net';
			$type='Custom Network';
		}elsif($fwhostsettings{'grp2'} eq 'cust_net' && $fwhostsettings{'CUST_SRC_NET'} eq ''){
			$errormessage=_('The selected group is empty')."<br>";
			&UI::Validate::mark($memberfields{$fwhostsettings{'grp2'}});
		}
		#check custom addresses
		if ($fwhostsettings{'grp2'} eq 'cust_host' && $fwhostsettings{'CUST_SRC_HOST'} ne ''){
			@target=$fwhostsettings{'CUST_SRC_HOST'};
			$updcounter='host';
			$type='Custom Host';
		}elsif($fwhostsettings{'grp2'} eq 'cust_host' && $fwhostsettings{'CUST_SRC_HOST'} eq ''){
			$errormessage=_('The selected group is empty')."<br>";
			&UI::Validate::mark($memberfields{$fwhostsettings{'grp2'}});
		}
		# Fetch the address from a WireGuard Peer
		if ($fwhostsettings{'grp2'} eq 'wg_peer' && $fwhostsettings{'WG_PEER'} ne ''){
			@target=$fwhostsettings{'WG_PEER'};
			$type='wg_peer';
		}elsif ($fwhostsettings{'grp2'} eq 'wg_peer' && $fwhostsettings{'WG_PEER'} eq ''){
			$errormessage=_('The selected group is empty');
			&UI::Validate::mark($memberfields{$fwhostsettings{'grp2'}});
		}
		#get address from  ovpn ccd static net
		if ($fwhostsettings{'grp2'} eq 'ovpn_net' && $fwhostsettings{'OVPN_CCD_NET'} ne ''){
			@target=$fwhostsettings{'OVPN_CCD_NET'};
			$type='OpenVPN static network';
		}elsif($fwhostsettings{'grp2'} eq 'ovpn_net' && $fwhostsettings{'OVPN_CCD_NET'} eq ''){
			$errormessage=_('The selected group is empty');
			&UI::Validate::mark($memberfields{$fwhostsettings{'grp2'}});
		}
		#get address from ovpn ccd static host
		if ($fwhostsettings{'grp2'} eq 'ovpn_host' && $fwhostsettings{'OVPN_CCD_HOST'} ne ''){
			@target=$fwhostsettings{'OVPN_CCD_HOST'};
			$type='OpenVPN static host';
		}elsif ($fwhostsettings{'grp2'} eq 'ovpn_host' && $fwhostsettings{'OVPN_CCD_HOST'} eq ''){
			$errormessage=_('The selected group is empty');
			&UI::Validate::mark($memberfields{$fwhostsettings{'grp2'}});
		}
		#get address from ovpn ccd Net-2-Net
		if ($fwhostsettings{'grp2'} eq 'ovpn_n2n' && $fwhostsettings{'OVPN_N2N'} ne ''){
			@target=$fwhostsettings{'OVPN_N2N'};
			$type='OpenVPN N-2-N';
		}elsif ($fwhostsettings{'grp2'} eq 'ovpn_n2n' && $fwhostsettings{'OVPN_N2N'} eq ''){
			$errormessage=_('The selected group is empty');
			&UI::Validate::mark($memberfields{$fwhostsettings{'grp2'}});
		}
		#get address from IPSEC HOST
		if ($fwhostsettings{'grp2'} eq 'ipsec_host' && $fwhostsettings{'IPSEC_HOST'} ne ''){
			@target=$fwhostsettings{'IPSEC_HOST'};
			$type='IpSec Host';
		}elsif ($fwhostsettings{'grp2'} eq 'ipsec_host' && $fwhostsettings{'IPSEC_HOST'} eq ''){
			$errormessage=_('The selected group is empty');
			&UI::Validate::mark($memberfields{$fwhostsettings{'grp2'}});
		}
		#get address from IPSEC NETWORK
		if ($fwhostsettings{'grp2'} eq 'ipsec_net' && $fwhostsettings{'IPSEC_NET'} ne ''){
			@target=$fwhostsettings{'IPSEC_NET'};
			$type='IpSec Network';
		}elsif ($fwhostsettings{'grp2'} eq 'ipsec_net' && $fwhostsettings{'IPSEC_NET'} eq ''){
			$errormessage=_('The selected group is empty');
			&UI::Validate::mark($memberfields{$fwhostsettings{'grp2'}});
		}
		#check if the selected host/net exists
		if (!$errormessage && @target && !&validmember($type, $target[0])){
			$errormessage=_('Invalid Input');
			&UI::Validate::mark($memberfields{$fwhostsettings{'grp2'}});
		}
		#check if host/net exists in grp

		my $test="$grp,$fwhostsettings{'oldremark'},@target,$type";
		foreach my $key (keys %customgrp) {
			my $test1="$customgrp{$key}[0],$customgrp{$key}[1],$customgrp{$key}[2],$customgrp{$key}[3]";
			if ($test1 eq $test){
				$errormessage=_('This entry already exists in the group');
				&UI::Validate::mark($memberfields{$fwhostsettings{'grp2'}});
				$fwhostsettings{'update'} = 'on';
			}
		}
	}

	if (!$errormessage){
		#on first save, we have an empty @target, so fill it with nothing
		my $targetvalues=@target;
		if ($targetvalues == '0'){
			@target="none";
		}
		#on update, we have to delete the dummy entry
		foreach my $key (keys %customgrp){
			if ($customgrp{$key}[0] eq $grp && $customgrp{$key}[2] eq "none"){
				delete $customgrp{$key};
				last;
			}
		}
		&General::writehasharray("$configgrp", \%customgrp);
		&General::readhasharray("$configgrp", \%customgrp);
		#create array with new lines
		foreach my $line (@target){
			push (@newgrp,"$grp,$rem,$line");
		}
		#append new entries
		my $key = &General::findhasharraykey (\%customgrp);
		foreach my $line (@newgrp){
			foreach my $i (0 .. 3) { $customgrp{$key}[$i] = "";}
			my ($a,$b,$c,$d) = split (",",$line);
			$customgrp{$key}[0] = $a;
			$customgrp{$key}[1] = $b;
			$customgrp{$key}[2] = $c;
			$customgrp{$key}[3] = $type;
		}
		&General::writehasharray("$configgrp", \%customgrp);
		#update counter in Host/Net
		$fwhostsettings{'update'}='on';
	}
		#check if ruleupdate is needed
		my $netgrpcount=0;
		$netgrpcount=&getnetcount($grp);
		if($netgrpcount > 0 )
		{
			&General::firewall_config_changed();
		}
		&addgrp;
}
if ($fwhostsettings{'ACTION'} eq 'savelocationgrp')
{
	my $grp=$fwhostsettings{'grp_name'};
	my $rem=$fwhostsettings{'remark'};
	my $count;
	my $type;
	my @target;
	my @newgrp;
	&General::readhasharray("$configlocationgrp", \%customlocationgrp);
	&General::readhasharray("$fwconfigfwd", \%fwfwd);
	&General::readhasharray("$fwconfiginp", \%fwinp);
	&General::readhasharray("$fwconfigout", \%fwout);

	# Check name
	if (!&validhostname($grp)){$errormessage .= "<br>"._('Invalid name. Allowed characters: Upper- and lowercase letters, digits, space and dash.'); &UI::Validate::mark("grp_name", "grp");}

	if ($fwhostsettings{'COUNTRY_CODE'} ne ''){
		unless (&Location::Functions::validcc($fwhostsettings{'COUNTRY_CODE'})) {
			$errormessage = _('Invalid Country Code');
			&UI::Validate::mark("COUNTRY_CODE");
		}
	}

	# Check for existing group name.
	if (!&checkgroup($grp) && $fwhostsettings{'update'} ne 'on'){
		$errormessage = _('A group with the same name already exists');
		&UI::Validate::mark("grp_name", "grp");
	}

	# Check remark (an unchanged remark of an existing group is accepted as it is).
	if ($rem ne '' && !&General::validremark($rem) && !($fwhostsettings{'update'} eq 'on' && grep { $customlocationgrp{$_}[0] eq $grp && $customlocationgrp{$_}[1] eq $rem } keys %customlocationgrp)){
		$errormessage = _('Invalid remark. Allowed characters: Upper- and lowercase letters, digits, space, dash, braces, semicolon, pipe and dot.');
		&UI::Validate::mark("remark", "newrem");
	}

	if ($fwhostsettings{'update'} eq 'on'){
		@target = $fwhostsettings{'COUNTRY_CODE'};
		$type='Location Group';

		#check if host/net exists in grp
		my $test="$grp,$fwhostsettings{'oldremark'},@target";
		foreach my $key (keys %customlocationgrp) {
			my $test1="$customlocationgrp{$key}[0],$customlocationgrp{$key}[1],$customlocationgrp{$key}[2]";
			if ($test1 eq $test){
				$errormessage=_('This entry already exists in the group');
				&UI::Validate::mark("COUNTRY_CODE");
				$fwhostsettings{'update'} = 'on';
			}
		}
	}

	if (!$errormessage){
		#on first save, we have an empty @target, so fill it with nothing
		my $targetvalues=@target;
		if ($targetvalues == '0'){
			@target="none";
		}
		#on update, we have to delete the dummy entry
		foreach my $key (keys %customlocationgrp){
			if ($customlocationgrp{$key}[0] eq $grp && $customlocationgrp{$key}[2] eq "none"){
				delete $customlocationgrp{$key};
				last;
			}
		}
		&General::writehasharray("$configlocationgrp", \%customlocationgrp);
		&General::readhasharray("$configlocationgrp", \%customlocationgrp);
		#create array with new lines
		foreach my $line (@target){
			push (@newgrp,"$grp,$rem,$line");
		}
		#append new entries
		my $key = &General::findhasharraykey (\%customlocationgrp);
		foreach my $line (@newgrp){
			foreach my $i (0 .. 3) { $customlocationgrp{$key}[$i] = "";}
			my ($a,$b,$c,$d) = split (",",$line);
			$customlocationgrp{$key}[0] = $a;
			$customlocationgrp{$key}[1] = $b;
			$customlocationgrp{$key}[2] = $c;
			$customlocationgrp{$key}[3] = $type;
		}
		&General::writehasharray("$configlocationgrp", \%customlocationgrp);
		#update counter in Host/Net
		$fwhostsettings{'update'}='on';
	}
		#check if ruleupdate is needed
		my $locationgrpcount=0;
		$locationgrpcount=&getlocationcount($grp);
		if($locationgrpcount > 0 )
		{
			&General::firewall_config_changed();
		}
		&addlocationgrp;
}
if ($fwhostsettings{'ACTION'} eq 'saveservice')
{
	my $ICMP;
	&General::readhasharray("$configsrv", \%customservice );
	&General::readhasharray("$configgrp", \%customgrp);
	$errormessage=&checkports(\%customservice);
	if ($fwhostsettings{'PROT'} eq 'ICMP'){
		&General::readhasharray("${General::swroot}/fwhosts/icmp-types", \%icmptypes);
		foreach my $key (keys %icmptypes){
			if ("$icmptypes{$key}[0] ($icmptypes{$key}[1])" eq $fwhostsettings{'ICMP_TYPES'}){
					$ICMP=$icmptypes{$key}[0];
			}
		}
	}
	if($ICMP eq ''){$ICMP=$fwhostsettings{'ICMP_TYPES'};}
	if ($fwhostsettings{'PROT'} ne 'ICMP'){$ICMP='BLANK';}
	#Check if a group with the same name already exists
	if (!&checkgroup($fwhostsettings{'SRV_NAME'})){
		$errormessage = _('A group with the same name already exists');
		&UI::Validate::mark("SRV_NAME");
	}
	if (!$errormessage){
		my $key = &General::findhasharraykey (\%customservice);
		foreach my $i (0 .. 4) { $customservice{$key}[$i] = "";}
		$customservice{$key}[0] = $fwhostsettings{'SRV_NAME'};
		$customservice{$key}[1] = $fwhostsettings{'SRV_PORT'};
		$customservice{$key}[2] = $fwhostsettings{'PROT'};
		$customservice{$key}[3] = $ICMP;
		&General::writehasharray("$configsrv", \%customservice );
		#reset fields
		$fwhostsettings{'SRV_NAME'}='';
		$fwhostsettings{'SRV_PORT'}='';
		$fwhostsettings{'PROT'}='';
		$fwhostsettings{'ICMP_TYPES'}='';
	}
	&addservice;
}
if ($fwhostsettings{'ACTION'} eq 'saveservicegrp')
{
	&General::readhasharray("$configsrvgrp", \%customservicegrp );
	&General::readhasharray("$configsrv", \%customservice );
	$errormessage=&checkservicegroup;
	#check remark
	$errormessage .= "<br>$_" foreach (&UI::Validate::check(\%fwhostsettings, $servicegrouprules));
	&UI::Validate::mark("newsrvrem") if (&UI::Validate::invalid("SRVGRP_REMARK"));
	#Check if there is already a service with the same name
	if(!&checkservice($fwhostsettings{'SRVGRP_NAME'})){
		$errormessage .= "<br>"._('A service with the same name already exists');
		&UI::Validate::mark("SRVGRP_NAME", "srvgrp");
	}
	if (!$errormessage){
		#on first save, we have to enter a dummy value
		if ($fwhostsettings{'CUST_SRV'} eq ''){
			$fwhostsettings{'CUST_SRV'}='none';
		}
		#on update, we have to delete the dummy entry
		foreach my $key (keys %customservicegrp){
			if ($customservicegrp{$key}[2] eq 'none' && $customservicegrp{$key}[0] eq $fwhostsettings{'SRVGRP_NAME'}){
				delete $customservicegrp{$key};
				last;
			}
		}
		&General::writehasharray("$configsrvgrp", \%customservicegrp );
		#check if remark has also changed
		if ($fwhostsettings{'SRVGRP_REMARK'} ne $fwhostsettings{'oldsrvgrpremark'} && $fwhostsettings{'updatesrvgrp'} eq 'on')
		{
			foreach my $key (keys %customservicegrp)
			{
				if($customservicegrp{$key}[0] eq $fwhostsettings{'SRVGRP_NAME'} && $customservicegrp{$key}[1] eq $fwhostsettings{'oldsrvgrpremark'})
				{
					$customservicegrp{$key}[1]='';
					$customservicegrp{$key}[1]=$fwhostsettings{'SRVGRP_REMARK'};
				}
			}
		}
		my $key = &General::findhasharraykey (\%customservicegrp);
		foreach my $i (0 .. 2) { $customservice{$key}[$i] = "";}
		$customservicegrp{$key}[0] = $fwhostsettings{'SRVGRP_NAME'};
		$customservicegrp{$key}[1] = $fwhostsettings{'SRVGRP_REMARK'};
		$customservicegrp{$key}[2] = $fwhostsettings{'CUST_SRV'};
		&General::writehasharray("$configsrvgrp", \%customservicegrp );
		$fwhostsettings{'updatesrvgrp'}='on';
	}
	&checkrulereload($fwhostsettings{'SRVGRP_NAME'});
	&addservicegrp;
}
# edit
if ($fwhostsettings{'ACTION'} eq 'editnet')
{
	&addnet;
}
if ($fwhostsettings{'ACTION'} eq 'edithost')
{
	&addhost;
}
if ($fwhostsettings{'ACTION'} eq 'editgrp')
{
	$fwhostsettings{'update'}='on';
	&addgrp;
}
if ($fwhostsettings{'ACTION'} eq 'editlocationgrp')
{
	$fwhostsettings{'update'}='on';
	&addlocationgrp;
}
if ($fwhostsettings{'ACTION'} eq 'editservice')
{
	$fwhostsettings{'updatesrv'}='on';
	&addservice;
}
if ($fwhostsettings{'ACTION'} eq 'editservicegrp')
{
	$fwhostsettings{'updatesrvgrp'} = 'on';
	&addservicegrp;
}
# reset
if ($fwhostsettings{'ACTION'} eq 'resetnet')
{
	$fwhostsettings{'HOSTNAME'} ="";
	$fwhostsettings{'IP'} 		="";
	$fwhostsettings{'SUBNET'}	="";
	&showmenu;
}
if ($fwhostsettings{'ACTION'} eq 'resethost')
{
	$fwhostsettings{'HOSTNAME'} ="";
	$fwhostsettings{'IP'} 		="";
	$fwhostsettings{'type'} 	="";
	&showmenu;
}
if ($fwhostsettings{'ACTION'} eq 'resetgrp')
{
	$fwhostsettings{'grp_name'} ="";
	$fwhostsettings{'remark'} 	="";
	&showmenu;
}
if ($fwhostsettings{'ACTION'} eq 'resetlocationgrp')
{
	$fwhostsettings{'grp_name'} ="";
	$fwhostsettings{'remark'} 	="";
	&showmenu;
}
# Things that are still in use cannot be deleted. The buttons to do so are hidden, but
# nothing stops a request which asks for it anyway.
if ($fwhostsettings{'ACTION'} =~ m/^del(net|host|grp|locationgrp|service|servicegrp)\z/)
{
	&General::readhasharray("$configgrp", \%customgrp);
	&General::readhasharray("$configsrvgrp", \%customservicegrp);
	&General::readhasharray("$fwconfigfwd", \%fwfwd);
	&General::readhasharray("$fwconfiginp", \%fwinp);
	&General::readhasharray("$fwconfigout", \%fwout);

	my %used = (
		delnet         => sub { &getnetcount($fwhostsettings{'key'}) },
		delhost        => sub { &gethostcount($fwhostsettings{'key'}) },
		delgrp         => sub { &getnetcount($fwhostsettings{'grp_name'}) },
		dellocationgrp => sub { &getlocationcount($fwhostsettings{'grp_name'}) },
		delservice     => sub { &getsrvcount($fwhostsettings{'SRV_NAME'}) },
		delservicegrp  => sub { &getsrvcount($fwhostsettings{'SRVGRP_NAME'}) },
	);

	my %pages = (
		delnet         => \&addnet,
		delhost        => \&addhost,
		delgrp         => \&addgrp,
		dellocationgrp => \&addlocationgrp,
		delservice     => \&addservice,
		delservicegrp  => \&addservicegrp,
	);

	if ($used{$fwhostsettings{'ACTION'}}->()) {
		$errormessage = _('This entry is still in use and cannot be deleted');

		# Show the page without deleting anything
		$pages{$fwhostsettings{'ACTION'}}->();
		&Header::closepage();
		exit(0);
	}
}

# delete
if ($fwhostsettings{'ACTION'} eq 'delnet')
{
	&General::readhasharray("$confignet", \%customnetwork);
	foreach my $key (keys %customnetwork) {
		if($fwhostsettings{'key'} eq $customnetwork{$key}[0]){
			delete $customnetwork{$key};
			&General::writehasharray("$confignet", \%customnetwork);
			last;
		}
	}
	&addnet;
}
if ($fwhostsettings{'ACTION'} eq 'delhost')
{
	&General::readhasharray("$confighost", \%customhost);
	foreach my $key (keys %customhost) {
		if($fwhostsettings{'key'} eq $customhost{$key}[0]){
			delete $customhost{$key};
			&General::writehasharray("$confighost", \%customhost);
			last;
		}
	}
	&addhost;
}
if ($fwhostsettings{'ACTION'} eq 'deletegrphost')
{
	my $grpremark;
	my $grpname;
	&General::readhasharray("$configgrp", \%customgrp);
	foreach my $key (keys %customgrp){
		if($customgrp{$key}[0].",".$customgrp{$key}[1].",".$customgrp{$key}[2].",".$customgrp{$key}[3] eq $fwhostsettings{'delhost'}){
			$grpname=$customgrp{$key}[0];
			$grpremark=$customgrp{$key}[1];
			#check if we delete the last entry, then generate dummy
			if ($fwhostsettings{'last'} eq 'on'){
				$customgrp{$key}[1] = '';
				$customgrp{$key}[2] = 'none';
				$customgrp{$key}[3] = '';
				$fwhostsettings{'last'}='';
				last;
			}else{
				delete $customgrp{$key};
			}
		}
	}
	&General::writehasharray("$configgrp", \%customgrp);
	&General::firewall_config_changed();
	if ($fwhostsettings{'update'} eq 'on'){
		$fwhostsettings{'remark'}= $grpremark;
		$fwhostsettings{'grp_name'}=$grpname;
	}
	&addgrp;
}
if ($fwhostsettings{'ACTION'} eq 'deletelocationgrpentry')
{
        my $grpremark;
        my $grpname;
        &General::readhasharray("$configlocationgrp", \%customlocationgrp);
        foreach my $key (keys %customlocationgrp){
                if($customlocationgrp{$key}[0].",".$customlocationgrp{$key}[1].",".$customlocationgrp{$key}[2].",".$customlocationgrp{$key}[3] eq $fwhostsettings{'delentry'}){
                        $grpname=$customlocationgrp{$key}[0];
                        $grpremark=$customlocationgrp{$key}[1];
                        #check if we delete the last entry, then generate dummy
                        if ($fwhostsettings{'last'} eq 'on'){
                                $customlocationgrp{$key}[1] = '';
                                $customlocationgrp{$key}[2] = 'none';
                                $customlocationgrp{$key}[3] = '';
                                $fwhostsettings{'last'}='';
                                last;
                        }else{
                                delete $customlocationgrp{$key};
                        }
                }
        }
        &General::writehasharray("$configlocationgrp", \%customlocationgrp);
        &General::firewall_config_changed();
        if ($fwhostsettings{'update'} eq 'on'){
                $fwhostsettings{'remark'}= $grpremark;
                $fwhostsettings{'grp_name'}=$grpname;
        }
        &addlocationgrp;
}

if ($fwhostsettings{'ACTION'} eq 'delgrp')
{
	&General::readhasharray("$configgrp", \%customgrp);
	&decrease($fwhostsettings{'grp_name'});
	foreach my $key (sort keys %customgrp)
	{
		if($customgrp{$key}[0] eq $fwhostsettings{'grp_name'})
		{
			delete $customgrp{$key};
		}
	}
	&General::writehasharray("$configgrp", \%customgrp);
	$fwhostsettings{'grp_name'}='';
	&addgrp;
}
if ($fwhostsettings{'ACTION'} eq 'dellocationgrp')
{
	&General::readhasharray("$configlocationgrp", \%customlocationgrp);
	&decrease($fwhostsettings{'grp_name'});
	foreach my $key (sort keys %customlocationgrp)
	{
		if($customlocationgrp{$key}[0] eq $fwhostsettings{'grp_name'})
		{
			delete $customlocationgrp{$key};
		}
	}
	&General::writehasharray("$configlocationgrp", \%customlocationgrp);
	$fwhostsettings{'grp_name'}='';
	&addlocationgrp;
}
if ($fwhostsettings{'ACTION'} eq 'delservice')
{
	&General::readhasharray("$configsrv", \%customservice);
	foreach my $key (keys %customservice) {
		if($customservice{$key}[0] eq $fwhostsettings{'SRV_NAME'}){
			delete $customservice{$key};
			&General::writehasharray("$configsrv", \%customservice);
			last;
		}
	}
	$fwhostsettings{'SRV_NAME'}='';
	$fwhostsettings{'SRV_PORT'}='';
	$fwhostsettings{'PROT'}='';
	&addservice;
}
if ($fwhostsettings{'ACTION'} eq 'delservicegrp')
{
	&General::readhasharray("$configsrvgrp", \%customservicegrp);
	&decreaseservice($fwhostsettings{'SRVGRP_NAME'});
	foreach my $key (sort keys %customservicegrp)
	{
		if($customservicegrp{$key}[0] eq $fwhostsettings{'SRVGRP_NAME'})
		{
			delete $customservicegrp{$key};
		}
	}
	&General::writehasharray("$configsrvgrp", \%customservicegrp);
	$fwhostsettings{'SRVGRP_NAME'}='';
	&addservicegrp;
}
if ($fwhostsettings{'ACTION'} eq 'delgrpservice')
{
	my $grpname;
	my $grpremark;
	&General::readhasharray("$configsrvgrp", \%customservicegrp);
	foreach my $key (keys %customservicegrp){
		if($customservicegrp{$key}[0].",".$customservicegrp{$key}[1].",".$customservicegrp{$key}[2] eq $fwhostsettings{'delsrvfromgrp'})
		{
			$grpname=$customservicegrp{$key}[0];
			$grpremark=$customservicegrp{$key}[1];
			if($fwhostsettings{'last'} eq 'on'){
				$customservicegrp{$key}[2] = 'none';
				$fwhostsettings{'last'} = '';
				last;
			}else{
				delete $customservicegrp{$key};
			}
		}
	}
	&General::writehasharray("$configsrvgrp", \%customservicegrp);
	&General::firewall_config_changed();
	if ($fwhostsettings{'updatesrvgrp'} eq 'on'){
		$fwhostsettings{'SRVGRP_NAME'}=$grpname;
		$fwhostsettings{'SRVGRP_REMARK'}=$grpremark;
	}
	&addservicegrp;
}
if ($fwhostsettings{'ACTION'} eq _('Networks'))
{
	&addnet;
}
if ($fwhostsettings{'ACTION'} eq _('Hosts'))
{
	&addhost;
}
if ($fwhostsettings{'ACTION'} eq _('Network/Host Groups'))
{
	&addgrp;
}
if ($fwhostsettings{'ACTION'} eq _('Location Groups'))
{
	&addlocationgrp;
}
if ($fwhostsettings{'ACTION'} eq _('Services', 'firewall'))
{
	&addservice;
}
if ($fwhostsettings{'ACTION'} eq _('Service Groups'))
{
	&addservicegrp;
}
if ($fwhostsettings{'ACTION'} eq 'changegrpremark')
{
	&General::readhasharray("$configgrp", \%customgrp);
	if ($fwhostsettings{'oldrem'} ne $fwhostsettings{'newrem'} && (&General::validremark($fwhostsettings{'newrem'}) || $fwhostsettings{'newrem'} eq '')){
		foreach my $key (sort keys %customgrp)
			{
				if($customgrp{$key}[0] eq $fwhostsettings{'grp'} && $customgrp{$key}[1] eq $fwhostsettings{'oldrem'})
				{
					$customgrp{$key}[1]='';
					$customgrp{$key}[1]=$fwhostsettings{'newrem'};
				}
			}
			&General::writehasharray("$configgrp", \%customgrp);
			$fwhostsettings{'update'}='on';
			$fwhostsettings{'remark'}=$fwhostsettings{'newrem'};
	}else{
		$errormessage=_('Invalid remark. Allowed characters: Upper- and lowercase letters, digits, space, dash, braces, semicolon, pipe and dot.');
		&UI::Validate::mark("newrem");
		$fwhostsettings{'remark'}=$fwhostsettings{'oldrem'};
		$fwhostsettings{'grp_name'}=$fwhostsettings{'grp'};
		$fwhostsettings{'update'} = 'on';
	}
	$fwhostsettings{'grp_name'}=$fwhostsettings{'grp'};
	&addgrp;
}
if ($fwhostsettings{'ACTION'} eq 'changelocationgrpremark')
{
	&General::readhasharray("$configlocationgrp", \%customlocationgrp);
	if ($fwhostsettings{'oldrem'} ne $fwhostsettings{'newrem'} && (&General::validremark($fwhostsettings{'newrem'}) || $fwhostsettings{'newrem'} eq '')){
		foreach my $key (sort keys %customlocationgrp)
			{
				if($customlocationgrp{$key}[0] eq $fwhostsettings{'grp'} && $customlocationgrp{$key}[1] eq $fwhostsettings{'oldrem'})
				{
					$customlocationgrp{$key}[1]='';
					$customlocationgrp{$key}[1]=$fwhostsettings{'newrem'};
				}
			}
			&General::writehasharray("$configlocationgrp", \%customlocationgrp);
			$fwhostsettings{'update'}='on';
			$fwhostsettings{'remark'}=$fwhostsettings{'newrem'};
	}else{
		$errormessage=_('Invalid remark. Allowed characters: Upper- and lowercase letters, digits, space, dash, braces, semicolon, pipe and dot.');
		&UI::Validate::mark("newrem");
		$fwhostsettings{'remark'}=$fwhostsettings{'oldrem'};
		$fwhostsettings{'grp_name'}=$fwhostsettings{'grp'};
		$fwhostsettings{'update'} = 'on';
	}
	$fwhostsettings{'grp_name'}=$fwhostsettings{'grp'};
	&addlocationgrp;
}
if ($fwhostsettings{'ACTION'} eq 'changesrvgrpremark')
{
	&General::readhasharray("$configsrvgrp", \%customservicegrp );
	if ($fwhostsettings{'oldsrvrem'} ne $fwhostsettings{'newsrvrem'} && (&General::validremark($fwhostsettings{'newsrvrem'}) || $fwhostsettings{'newsrvrem'} eq '')){
		foreach my $key (sort keys %customservicegrp)
			{
				if($customservicegrp{$key}[0] eq $fwhostsettings{'srvgrp'} && $customservicegrp{$key}[1] eq $fwhostsettings{'oldsrvrem'})
				{
					$customservicegrp{$key}[1]='';
					$customservicegrp{$key}[1]=$fwhostsettings{'newsrvrem'};
				}
			}
			&General::writehasharray("$configsrvgrp", \%customservicegrp);
			$fwhostsettings{'updatesrvgrp'}='on';
			$fwhostsettings{'SRVGRP_REMARK'}=$fwhostsettings{'newsrvrem'};
	}elsif($fwhostsettings{'oldsrvrem'} eq $fwhostsettings{'newsrvrem'}){
		&addservicegrp;
	}else{
		$errormessage=_('Invalid remark. Allowed characters: Upper- and lowercase letters, digits, space, dash, braces, semicolon, pipe and dot.');
		&UI::Validate::mark("newsrvrem");
		$fwhostsettings{'SRVGRP_REMARK'}=$fwhostsettings{'oldsrvrem'};
		$fwhostsettings{'SRVGRP_NAME'}=$fwhostsettings{'srvgrp'};
		$fwhostsettings{'updatesrvgrp'} = 'on';
	}
	$fwhostsettings{'SRVGRP_NAME'}=$fwhostsettings{'srvgrp'};
	&addservicegrp;
}
if ($fwhostsettings{'ACTION'} eq 'changesrvgrpname')
{
	&General::readhasharray("$configsrvgrp", \%customservicegrp );
	if ($fwhostsettings{'oldsrvgrpname'} ne $fwhostsettings{'srvgrp'}){
		#Check new groupname
		if (!&validhostname($fwhostsettings{'srvgrp'})){
			$errormessage.=_('Invalid name. Allowed characters: Upper- and lowercase letters, digits, space and dash.')."<br>";
			&UI::Validate::mark("srvgrp");
		}
		if (grep { $customservicegrp{$_}[0] eq $fwhostsettings{'srvgrp'} } keys %customservicegrp){
			$errormessage.=_('A group with the same name already exists')."<br>";
			&UI::Validate::mark("srvgrp");
		}
		if (!grep { $customservicegrp{$_}[0] eq $fwhostsettings{'oldsrvgrpname'} } keys %customservicegrp){
			$errormessage.=_('Invalid Input')."<br>";
		}
		if (!$errormessage){
			#Rename group in customservicegroup
			foreach my $key (keys %customservicegrp) {
				if($customservicegrp{$key}[0] eq $fwhostsettings{'oldsrvgrpname'}){
					$customservicegrp{$key}[0]=$fwhostsettings{'srvgrp'};
				}
			}
			&General::writehasharray("$configsrvgrp", \%customservicegrp );
			#change name in FW Rules
			&changenameinfw($fwhostsettings{'oldsrvgrpname'},$fwhostsettings{'srvgrp'},15);
		}
	}
	if ($errormessage) {
		$fwhostsettings{'SRVGRP_NAME'} = $fwhostsettings{'oldsrvgrpname'};
		$fwhostsettings{'updatesrvgrp'} = 'on';
	}
	&addservicegrp;
}
if ($fwhostsettings{'ACTION'} eq 'changegrpname')
{
	&General::readhasharray("$configgrp", \%customgrp );
	if ($fwhostsettings{'oldgrpname'} ne $fwhostsettings{'grp'}){
		#Check new groupname
		if (!&validhostname($fwhostsettings{'grp'})){
			$errormessage.=_('Invalid name. Allowed characters: Upper- and lowercase letters, digits, space and dash.')."<br>";
			&UI::Validate::mark("grp");
		}
		if (grep { $customgrp{$_}[0] eq $fwhostsettings{'grp'} } keys %customgrp){
			$errormessage.=_('A group with the same name already exists')."<br>";
			&UI::Validate::mark("grp");
		}
		if (!grep { $customgrp{$_}[0] eq $fwhostsettings{'oldgrpname'} } keys %customgrp){
			$errormessage.=_('Invalid Input')."<br>";
		}
		if (!$errormessage){
			#Rename group in customservicegroup
			foreach my $key (keys %customgrp) {
				if($customgrp{$key}[0] eq $fwhostsettings{'oldgrpname'}){
					$customgrp{$key}[0]=$fwhostsettings{'grp'};
				}
			}
			&General::writehasharray("$configgrp", \%customgrp );
			#change name in FW Rules
			&changenameinfw($fwhostsettings{'oldgrpname'},$fwhostsettings{'grp'},4);
			&changenameinfw($fwhostsettings{'oldgrpname'},$fwhostsettings{'grp'},6);
		}
	}
	if ($errormessage) {
		$fwhostsettings{'grp_name'} = $fwhostsettings{'oldgrpname'};
		$fwhostsettings{'update'} = 'on';
	}
	&addgrp;
}
if ($fwhostsettings{'ACTION'} eq 'changelocationgrpname')
{
	&General::readhasharray("$configlocationgrp", \%customlocationgrp );
	if ($fwhostsettings{'oldgrpname'} ne $fwhostsettings{'grp'}){
		#Check new groupname
		if (!&validhostname($fwhostsettings{'grp'})){
			$errormessage.=_('Invalid name. Allowed characters: Upper- and lowercase letters, digits, space and dash.')."<br>";
			&UI::Validate::mark("grp");
		}
		if (grep { $customlocationgrp{$_}[0] eq $fwhostsettings{'grp'} } keys %customlocationgrp){
			$errormessage.=_('A group with the same name already exists')."<br>";
			&UI::Validate::mark("grp");
		}
		if (!grep { $customlocationgrp{$_}[0] eq $fwhostsettings{'oldgrpname'} } keys %customlocationgrp){
			$errormessage.=_('Invalid Input')."<br>";
		}
		if (!$errormessage){
			# Rename group.
			foreach my $key (keys %customlocationgrp) {
				if($customlocationgrp{$key}[0] eq $fwhostsettings{'oldgrpname'}){
					$customlocationgrp{$key}[0]=$fwhostsettings{'grp'};
				}
			}
			&General::writehasharray("$configlocationgrp", \%customlocationgrp );
			#change name in FW Rules
			&changenameinfw($fwhostsettings{'oldgrpname'},$fwhostsettings{'grp'},4,"location");
			&changenameinfw($fwhostsettings{'oldgrpname'},$fwhostsettings{'grp'},6,"location");
		}
	}
	if ($errormessage) {
		$fwhostsettings{'grp_name'} = $fwhostsettings{'oldgrpname'};
		$fwhostsettings{'update'} = 'on';
	}
	&addlocationgrp;
}
###  VIEW  ###
if($fwhostsettings{'ACTION'} eq '')
{
	&showmenu;
}
###  FUNCTIONS  ###
sub showmenu {
	&Header::openbox('100%', 'left',);
	print "<p>" . &Header::escape(_('Over here, you can group single hosts, networks and services together, which will creating new rules more easy and faster.')) . "</p>\n";

	print UI::Form::button_bar(
		map { +{ label => $_ } } (
			_('Networks'),
			_('Hosts'),
			_('Network/Host Groups'),
			_('Location Groups'),
			_('Services', 'firewall'),
			_('Service Groups'),
		)
	);

	&Header::closebox();
}
# Add
sub addnet
{
	&Header::errorbox($errormessage);
	&showmenu;
	# The original values (they must not be replaced by what has been entered)
	if ($fwhostsettings{'orgname'} eq '') {
		$fwhostsettings{'orgname'}=$fwhostsettings{'HOSTNAME'};
	}
	if ($fwhostsettings{'orgnetremark'} eq '') {
		$fwhostsettings{'orgnetremark'}=$fwhostsettings{'NETREMARK'};
	}

	&viewtablenet;

	&Header::openbox('100%', 'left', _('Add New Network'));

	my $form = UI::Form->new(values => \%fwhostsettings, rules => $netrules);

	$form->text("HOSTNAME", _('Name:'), autofocus => 1,
		readonly => ($fwhostsettings{'BLK_HOST'} eq 'readonly'));
	$form->text("IP", _('Network Address:'), maxlength => 15,
		readonly => ($fwhostsettings{'BLK_IP'} eq 'readonly'));
	$form->text("SUBNET", _('Netmask:'), maxlength => 15,
		readonly => ($fwhostsettings{'BLK_IP'} eq 'readonly'));
	$form->text("NETREMARK", _('Remark:'));

	if ($fwhostsettings{'ACTION'} eq 'editnet' || $fwhostsettings{'error'} eq 'on')
	{
		$form->hidden("ACTION", "updatenet");
		$form->hidden("orgnetremark", $fwhostsettings{'orgnetremark'});
		$form->hidden("orgname", $fwhostsettings{'orgname'});
		$form->hidden("update", "on");
		$form->hidden("newnet", $fwhostsettings{'newnet'});

		$form->submit(_('Update'), name => undef);
	}else{
		$form->hidden("ACTION", "savenet");
		$form->hidden("newnet", "on");

		$form->submit(_('Save'), name => undef);
	}

	$form->submit_to(_('Back'), hidden => { ACTION => "resetnet" });

	print $form->render();

	&Header::closebox();
}
sub addhost
{
	&Header::errorbox($errormessage);
	&showmenu;
	# The original values (they must not be replaced by what has been entered)
	if ($fwhostsettings{'orgname'} eq '') {
		$fwhostsettings{'orgname'}=$fwhostsettings{'HOSTNAME'};
	}
	if ($fwhostsettings{'orgremark'} eq '') {
		$fwhostsettings{'orgremark'}=$fwhostsettings{'HOSTREMARK'};
	}

	&viewtablehost;

	&Header::openbox('100%', 'left', _('Add New Host'));

	my $form = UI::Form->new(values => \%fwhostsettings, rules => $hostrules);

	$form->text("HOSTNAME", _('Name:'), autofocus => 1,
		readonly => ($fwhostsettings{'BLK_HOST'} eq 'readonly'));
	$form->text("IP", "IP/MAC:", maxlength => 17,
		readonly => ($fwhostsettings{'BLK_IP'} eq 'readonly'));
	$form->text("HOSTREMARK", _('Remark:'));

	if ($fwhostsettings{'ACTION'} eq 'edithost' || $fwhostsettings{'error'} eq 'on')
	{
		$form->hidden("ACTION", "updatehost");
		$form->hidden("orgremark", $fwhostsettings{'orgremark'});
		$form->hidden("orgname", $fwhostsettings{'orgname'});
		$form->hidden("update", "on");
		$form->hidden("newhost", $fwhostsettings{'newhost'});

		$form->submit(_('Update'), name => undef);
	}else{
		$form->hidden("ACTION", "savehost");
		$form->hidden("newhost", "on");

		$form->submit(_('Save'), name => "savehost");
	}

	$form->submit_to(_('Back'), hidden => { ACTION => "resethost" });

	print $form->render();

	&Header::closebox();
}
sub addgrp
{
	&Header::warningbox($hint);
	&Header::errorbox($errormessage);
	&showmenu;
	&viewtablegrp;
	&Header::openbox('100%', 'left', _('Add New Network/Host Group'));
	&General::setup_default_networks(\%defaultNetworks);
	&General::readhasharray("$configccdnet", \%ccdnet);
	&General::readhasharray("$confignet", \%customnetwork);
	&General::readhasharray("$configccdhost", \%ccdhost);
	&General::readhasharray("$confighost", \%customhost);
	&General::readhasharray("$configipsec", \%ipsecconf);

	$fwhostsettings{'oldremark'}=$fwhostsettings{'remark'};
	$fwhostsettings{'oldgrpname'}=$fwhostsettings{'grp_name'};
	my $grp=$fwhostsettings{'grp_name'};
	my $rem=$fwhostsettings{'remark'};

	my %hidden = (
		oldremark => $fwhostsettings{'oldremark'},
		update    => $fwhostsettings{'update'},
		ACTION    => "savegrp",
	);

	my $form;

	if ($fwhostsettings{'update'} eq ''){
		$form = UI::Form->new(id => "fwhosts-members", values => \%fwhostsettings, hidden => \%hidden);

		$form->text("grp_name", _('Group Name:'));
		$form->text("remark", _('Remark:'));
	}else{
		# Rename the group
		$form = UI::Form->new(hidden => {
			oldgrpname => $fwhostsettings{'oldgrpname'},
			ACTION     => "changegrpname",
		});

		$form->text("grp", _('Group Name:'),
			value => ($errormessage && $fwhostsettings{'ACTION'} eq 'changegrpname' ? $fwhostsettings{'grp'} : $fwhostsettings{'grp_name'}),
			help_html => $form->button(_('Modify'), name => undef));

		print $form->render();

		# Change the remark
		$form = UI::Form->new(hidden => {
			grp    => $fwhostsettings{'grp_name'},
			oldrem => $fwhostsettings{'oldremark'},
			ACTION => "changegrpremark",
		});

		$form->text("newrem", _('Remark:'),
			value => ($errormessage && $fwhostsettings{'ACTION'} eq 'changegrpremark' ? $fwhostsettings{'newrem'} : $fwhostsettings{'remark'}),
			help_html => $form->button(_('Modify'), name => undef));

		print $form->render();

		# Add members to the group: Each kind of member has a radio button
		# and a select box with all members of this kind. The radio buttons
		# have the name of their select box as ID so that changing the select
		# box checks its radio button.
		my @members = ();

		# Standard networks
		my @networks = ();

		foreach my $network (sort keys %defaultNetworks)
		{
			next if($defaultNetworks{$network}{'LOCATION'} eq "IPCOP");
			next if($defaultNetworks{$network}{'NAME'} eq "IPFire");
			my $defnet="$defaultNetworks{$network}{'NAME'}_NETADDRESS";
			my $defsub="$defaultNetworks{$network}{'NAME'}_NETMASK";
			my $defsub1=&Network::convert_netmask2prefix($ownnet{$defsub});
			$ownnet{$defnet}='' if ($defaultNetworks{$network}{'NAME'} eq 'RED');
			if ($ownnet{$defnet}){
				push(@networks, [ $defaultNetworks{$network}{'NAME'}, "$network ($ownnet{$defnet}/$defsub1)" ]);
			}else{
				push(@networks, [ $defaultNetworks{$network}{'NAME'}, $network ]);
			}
		}

		push(@members, {
			value    => "std_net",
			name     => "DEFAULT_SRC_ADR",
			label    => _('Standard Networks:'),
			options  => \@networks,
			selected => $fwhostsettings{'DEFAULT_SRC_ADR'},
		});

		if (! -z $confignet){
			push(@members, {
				value   => "cust_net",
				name    => "CUST_SRC_NET",
				label   => _('Networks:'),
				options => [ map { $customnetwork{$_}[0] }
					sort { ncmp($customnetwork{$a}[0],$customnetwork{$b}[0]) } keys %customnetwork ],
			});
		}

		if (! -z $confighost){
			push(@members, {
				value   => "cust_host",
				name    => "CUST_SRC_HOST",
				label   => _('Hosts:'),
				options => [ map { $customhost{$_}[0] }
					sort { ncmp($customhost{$a}[0],$customhost{$b}[0]) } keys %customhost ],
			});
		}

		# WireGuard Peers
		if (%Wireguard::peers) {
			push(@members, {
				value   => "wg_peer",
				name    => "WG_PEER",
				label   => _('WireGuard Peers'),
				options => [ map { &Wireguard::load_peer($_)->{"NAME"} }
					sort { $Wireguard::peers{$a}[2] cmp $Wireguard::peers{$b}[2] } keys %Wireguard::peers ],
			});
		}

		#OVPN networks
		if (! -z $configccdnet){
			push(@members, {
				value   => "ovpn_net",
				name    => "OVPN_CCD_NET",
				label   => _('OpenVPN Networks:'),
				options => [ map { $ccdnet{$_}[0] }
					sort { ncmp($ccdnet{$a}[0],$ccdnet{$b}[0]) } keys %ccdnet ],
			});
		}

		#OVPN clients
		my @ovpn_clients = map { $ccdhost{$_}[1] } grep { $ccdhost{$_}[33] ne '' }
			sort { ncmp($ccdhost{$a}[0],$ccdhost{$b}[0]) } keys %ccdhost;

		if (@ovpn_clients){
			push(@members, {
				value   => "ovpn_host",
				name    => "OVPN_CCD_HOST",
				label   => _('OpenVPN Clients:'),
				options => \@ovpn_clients,
			});
		}

		#OVPN n2n networks
		my @OVPN_N2N = map { $ccdhost{$_}[1] } grep { $ccdhost{$_}[3] eq 'net' }
			sort { ncmp($ccdhost{$a}[1],$ccdhost{$b}[1]) } keys %ccdhost;

		if (@OVPN_N2N){
			push(@members, {
				value   => "ovpn_n2n",
				name    => "OVPN_N2N",
				label   => _('OpenVPN Net-to-Net:'),
				options => \@OVPN_N2N,
			});
		}

		#IPsec networks
		my @ipsec_networks = ();

		foreach my $key (sort { ncmp($ipsecconf{$a}[0],$ipsecconf{$b}[0]) } keys %ipsecconf) {
			if ($ipsecconf{$key}[3] eq 'net' || ($optionsfw{'SHOWDROPDOWN'} eq 'on' && $ipsecconf{$key}[3] ne 'host')){
				#Check if we have more than one REMOTE subnet in config
				my @arr1 = split /\|/, $ipsecconf{$key}[11];
				my $cnt1 += @arr1;

				#If this Conenction has more than one subnet, print one option for all subnets
				if ($cnt1 > 1){
					push(@ipsec_networks, [ $ipsecconf{$key}[1], "$ipsecconf{$key}[1] (@{[ _('All Subnets') ]})" ]);

					foreach my $val (@arr1){
						#normalize subnet to cidr notation
						my ($val1,$val2) = split /\//, $val;
						my $val3 = &Network::get_prefix($val);

						push(@ipsec_networks, [ "$ipsecconf{$key}[1]|$val1/$val3", "$ipsecconf{$key}[1] ($val1/$val3)" ]);
					}
				}else{
					push(@ipsec_networks, $ipsecconf{$key}[1]);
				}
			}
		}

		if (@ipsec_networks){
			push(@members, {
				value   => "ipsec_net",
				name    => "IPSEC_NET",
				label   => _('IPsec Networks:'),
				options => \@ipsec_networks,
			});
		}

		# Keep the selected members after an error
		if ($errormessage) {
			$_->{'selected'} = $fwhostsettings{$_->{'name'}} foreach (@members);
		}

		$form = UI::Form->new(id => "fwhosts-members", hidden => { %hidden, remark => $rem, grp_name => $grp });

		# Check the submitted kind of members or the standard networks
		my $checked = (grep { $_->{'value'} eq $fwhostsettings{'grp2'} } @members)
			? $fwhostsettings{'grp2'} : "std_net";

		$form->radio("grp2", undef, value => $checked, options => [
			map { [ $_->{'value'}, $_->{'label'}, id => $_->{'name'}, fields => [
				{ type => "select", name => $_->{'name'}, options => $_->{'options'},
					selected => $_->{'selected'} // "" },
			] ] } @members
		]);
	}

	$form->submit(_('Add'), name => undef);

	$form->submit_to(_('Back'), hidden => { ACTION => "resetgrp" });

	print $form->render();

	&Header::closebox();
}
sub addlocationgrp
{
	&Header::warningbox($hint);
	&Header::errorbox($errormessage);
	&showmenu;
	&viewtablelocationgrp;
	&Header::openbox('100%', 'left', ($fwhostsettings{'update'} eq '') ? _('Add New Location Group') : _('Edit Location Group'));

	$fwhostsettings{'oldremark'}=$fwhostsettings{'remark'};
	$fwhostsettings{'oldgrpname'}=$fwhostsettings{'grp_name'};
	my $grp=$fwhostsettings{'grp_name'};
	my $rem=$fwhostsettings{'remark'};

	my %hidden = (
		oldremark => $fwhostsettings{'oldremark'},
		update    => $fwhostsettings{'update'},
		ACTION    => "savelocationgrp",
	);

	my $form;

	if ($fwhostsettings{'update'} eq ''){
		$form = UI::Form->new(values => \%fwhostsettings, hidden => \%hidden);

		$form->text("grp_name", _('Group Name:'));
		$form->text("remark", _('Remark:'));
	} else {
		# Rename the group
		$form = UI::Form->new(hidden => {
			oldgrpname => $fwhostsettings{'oldgrpname'},
			ACTION     => "changelocationgrpname",
		});

		$form->text("grp", _('Group Name:'),
			value => ($errormessage && $fwhostsettings{'ACTION'} eq 'changelocationgrpname' ? $fwhostsettings{'grp'} : $fwhostsettings{'grp_name'}),
			help_html => $form->button(_('Modify'), name => undef));

		print $form->render();

		# Change the remark
		$form = UI::Form->new(hidden => {
			grp    => $fwhostsettings{'grp_name'},
			oldrem => $fwhostsettings{'oldremark'},
			ACTION => "changelocationgrpremark",
		});

		$form->text("newrem", _('Remark:'),
			value => ($errormessage && $fwhostsettings{'ACTION'} eq 'changelocationgrpremark' ? $fwhostsettings{'newrem'} : $fwhostsettings{'remark'}),
			help_html => $form->button(_('Modify'), name => undef));

		print $form->render();

		# Add locations to the group
		my @locations = ();

		foreach my $location (&Location::Functions::get_locations()) {
			# Get full country name.
			my $fullname = &Location::Functions::get_full_country_name($location);

			push(@locations, [ $location, "$location - $fullname" ]);
		}

		# Keep the selected location after an error
		$form = UI::Form->new(hidden => { %hidden, remark => $rem, grp_name => $grp },
			values => ($errormessage ? \%fwhostsettings : {}));

		$form->select("COUNTRY_CODE", _('Add Country'), options => \@locations);
	}

	$form->submit(_('Add'), name => undef);

	$form->submit_to(_('Back'), hidden => { ACTION => "resetlocationgrp" });

	print $form->render();

	&Header::closebox();
}
sub addservice
{
	&Header::errorbox($errormessage);
	&showmenu;
	&viewtableservice;
	&Header::openbox('100%', 'left', _('Add Service'));
	# The original values come with the form when the input has been rejected
	if ($fwhostsettings{'updatesrv'} eq 'on' && $fwhostsettings{'oldsrvname'} eq '')
	{
		$fwhostsettings{'oldsrvname'} = $fwhostsettings{'SRV_NAME'};
		$fwhostsettings{'oldsrvport'} = $fwhostsettings{'SRV_PORT'};
		$fwhostsettings{'oldsrvprot'} = $fwhostsettings{'PROT'};
		$fwhostsettings{'oldsrvicmp'} = $fwhostsettings{'ICMP'};
	}

	&General::readhasharray("${General::swroot}/fwhosts/icmp-types", \%icmptypes);

	# The ICMP types are submitted with their description
	my @icmp_types = ([ "All ICMP-Types", _('All ICMP Types') ]);
	my $icmp_type = "";

	foreach my $key (sort { ncmp($icmptypes{$a}[0],$icmptypes{$b}[0]) }keys %icmptypes){
		my $type = "$icmptypes{$key}[0] ($icmptypes{$key}[1])";

		push(@icmp_types, $type);

		$icmp_type = $type if ($icmptypes{$key}[0] eq $fwhostsettings{'oldsrvicmp'});
	}

	my $form = UI::Form->new(id => "fwhosts-service", values => \%fwhostsettings);

	$form->text("SRV_NAME", _('Service Name:'), autofocus => 1);
	$form->select("PROT", _('Protocol:'), id => "protocol", options => [ "TCP", "UDP", "ICMP" ]);
	$form->select("ICMP_TYPES", _('ICMP Type:'), options => \@icmp_types,
		selected => ($errormessage ? undef : $icmp_type),
		row_class => "icmp-type");
	$form->text("SRV_PORT", _('Port(s):'), maxlength => 11, row_class => "port");

	if ($fwhostsettings{'updatesrv'} eq 'on')
	{
		$form->hidden("ACTION", "updateservice");
		$form->hidden("oldsrvname", $fwhostsettings{'oldsrvname'});
		$form->hidden("oldsrvport", $fwhostsettings{'oldsrvport'});
		$form->hidden("oldsrvprot", $fwhostsettings{'oldsrvprot'});
		$form->hidden("oldsrvicmp", $fwhostsettings{'oldsrvicmp'});

		$form->submit(_('Update'), name => undef);
	}else{
		$form->hidden("ACTION", "saveservice");

		$form->submit(_('Save'), name => undef);
	}

	$form->submit_to(_('Back'));

	print $form->render();

	&Header::closebox();
}
sub addservicegrp
{
	&Header::warningbox($hint);
	&Header::errorbox($errormessage);
	&showmenu;
	&viewtableservicegrp;
	&Header::openbox('100%', 'left', _('Add New Service Group'));
	$fwhostsettings{'oldsrvgrpremark'}=$fwhostsettings{'SRVGRP_REMARK'};
	$fwhostsettings{'oldsrvgrpname'}=$fwhostsettings{'SRVGRP_NAME'};

	my $form;

	if ($fwhostsettings{'updatesrvgrp'} eq ''){
		$form = UI::Form->new(values => \%fwhostsettings, hidden => {
			updatesrvgrp    => $fwhostsettings{'updatesrvgrp'},
			oldsrvgrpremark => $fwhostsettings{'oldsrvgrpremark'},
			ACTION          => "saveservicegrp",
		});

		$form->text("SRVGRP_NAME", _('Group Name:'));
		$form->text("SRVGRP_REMARK", _('Remark:'));
	}else{
		# Rename the group
		$form = UI::Form->new(hidden => {
			oldsrvgrpname => $fwhostsettings{'oldsrvgrpname'},
			ACTION        => "changesrvgrpname",
		});

		$form->text("srvgrp", _('Group Name:'),
			value => ($errormessage && $fwhostsettings{'ACTION'} eq 'changesrvgrpname' ? $fwhostsettings{'srvgrp'} : $fwhostsettings{'SRVGRP_NAME'}),
			help_html => $form->button(_('Modify'), name => undef));

		print $form->render();

		# Change the remark
		$form = UI::Form->new(hidden => {
			oldsrvrem => $fwhostsettings{'oldsrvgrpremark'},
			srvgrp    => $fwhostsettings{'SRVGRP_NAME'},
			ACTION    => "changesrvgrpremark",
		});

		$form->text("newsrvrem", _('Remark:'),
			value => ($errormessage && $fwhostsettings{'ACTION'} eq 'changesrvgrpremark' ? $fwhostsettings{'newsrvrem'} : $fwhostsettings{'SRVGRP_REMARK'}),
			help_html => $form->button(_('Modify'), name => undef));

		print $form->render();

		# Add services and protocols to the group
		&General::readhasharray("$configsrv", \%customservice);

		my @services = map { $customservice{$_}[0] }
			sort { ncmp($customservice{$a}[0],$customservice{$b}[0]) } keys %customservice;

		# Keep the selected service after an error
		$form = UI::Form->new(values => ($errormessage ? \%fwhostsettings : {}), hidden => {
			SRVGRP_REMARK   => $fwhostsettings{'SRVGRP_REMARK'},
			SRVGRP_NAME     => $fwhostsettings{'SRVGRP_NAME'},
			updatesrvgrp    => $fwhostsettings{'updatesrvgrp'},
			oldsrvgrpremark => $fwhostsettings{'oldsrvgrpremark'},
			ACTION          => "saveservicegrp",
		});

		#Protocols for use in servicegroups
		$form->select("CUST_SRV", _('Add:'), options => [
			{ group => _('Services', 'firewall'), options => \@services },
			{ group => _('Protocol'), options => [ map { ($_ eq "IPV6") ? [ $_, "IPv6 encap" ] : $_ } @SERVICEGROUP_PROTOCOLS ] },
		]);
	}

	$form->submit(_('Add'), name => undef);

	$form->submit_to(_('Back'));

	print $form->render();

	&Header::closebox();
}
# View
sub viewtablenet
{
	if(! -z $confignet){
		&Header::openbox('100%', 'left', _('Networks'));
		&General::readhasharray("$confignet", \%customnetwork);
		&General::readhasharray("$configgrp", \%customgrp);
		&General::readhasharray("$fwconfigfwd", \%fwfwd);
		&General::readhasharray("$fwconfiginp", \%fwinp);
		&General::readhasharray("$fwconfigout", \%fwout);

		my $table = UI::Table->new(
			columns => [
				{ title => _('Name') },
				{ title => _('Network Address'), align => "center", html => 1 },
				{ title => _('Remark') },
				{ title => _('Used'), align => "center", html => 1 },
			],
			empty => _('No Rules Defined'),
		);

		foreach my $key (sort {ncmp($a,$b)} keys %customnetwork) {
			my $colnet="$customnetwork{$key}[1]/".&Network::convert_netmask2prefix($customnetwork{$key}[2]);
			my $netcount=&getnetcount($customnetwork{$key}[0]);
			my $netusedin=&getusedin($customnetwork{$key}[0]);

			my @actions = ({ action => "editnet", image => "edit", hidden => {
				HOSTNAME  => $customnetwork{$key}[0],
				IP        => $customnetwork{$key}[1],
				SUBNET    => $customnetwork{$key}[2],
				NETREMARK => $customnetwork{$key}[3],
			} });

			if($netcount == '0')
			{
				push(@actions, { action => 'delnet', image => 'delete', hidden => { key => $customnetwork{$key}[0] } });
			}

			$table->add_row([
				$customnetwork{$key}[0],
				&getcolor(&Header::escape($colnet)),
				$customnetwork{$key}[3],
				"<span title='$netusedin'>$netcount x</span>",
			], actions => \@actions,
				highlight => ($fwhostsettings{'ACTION'} eq 'editnet' && $fwhostsettings{'orgname'} eq $customnetwork{$key}[0]));
		}

		print $table->render();

		&Header::closebox();
	}

}
sub getcolor
{
		my $c=shift;
		my $sip;
		my $scidr;
		my $tdcolor='';
		#Check if MAC
		if (&Network::valid_mac($c)){ return $c;}

		#Check if we got a full IP with subnet then split it
		if($c =~ /^(.*?)\/(.*?)$/){
			($sip,$scidr) = split ("/",$c);
		}else{
			$sip=$c;
		}

		#Now check if IP is part of ORANGE,BLUE or GREEN
		if ( &Network::is_zone_available("orange") && &Network::ip_address_in_network($sip, "$netsettings{'ORANGE_ADDRESS'}/$netsettings{'ORANGE_NETMASK'}")){
			$tdcolor="<span class='has-text-zone orange'>$c</span>";
			return $tdcolor;
		}
		if ( &Network::ip_address_in_network($sip, "$netsettings{'GREEN_ADDRESS'}/$netsettings{'GREEN_NETMASK'}")){
			$tdcolor="<span class='has-text-zone green'>$c</span>";
			return $tdcolor;
		}
		if ( &Network::is_zone_available("blue") && &Network::ip_address_in_network($sip, "$netsettings{'BLUE_ADDRESS'}/$netsettings{'BLUE_NETMASK'}")){
			$tdcolor="<span class='has-text-zone blue'>$c</span>";
			return $tdcolor;
		}
		if ("$sip/$scidr" eq "0.0.0.0/0"){
			$tdcolor="<span class='has-text-zone red'>$c</span>";
			return $tdcolor;
		}

		# WireGuard Roadwarrior
		if ($Wireguard::settings{'CLIENT_POOL'}) {
			if (&Network::ip_address_in_network($sip, $Wireguard::settings{'CLIENT_POOL'})) {
				return "<span class='has-text-zone wireguard'>$c</span>"
			}
		}

		#Check if IP is part of OpenVPN N2N subnet
		foreach my $key (sort keys %ccdhost){
			if ($ccdhost{$key}[3] eq 'net'){
				my ($a,$b) = split("/",$ccdhost{$key}[11]);
				if (&Network::ip_address_in_network($sip, "$a/$b")){
					$tdcolor="<span class='has-text-zone openvpn'>$c</span>";
					return $tdcolor;
				}
			}
		}

		#Check if IP is part of OpenVPN dynamic subnet
		my ($a,$b) = split("/",$ovpnsettings{'DOVPN_SUBNET'});
		if (&Network::ip_address_in_network($sip, "$a/$b")){
			$tdcolor="<span class='has-text-zone openvpn'>$c</span>";
			return $tdcolor;
		}

		#Check if IP is part of OpenVPN static subnet
		foreach my $key (sort keys %ccdnet){
			my ($a,$b) = split("/",$ccdnet{$key}[1]);
			if (&Network::ip_address_in_network($sip, "$a/$b")){
				$tdcolor="<span class='has-text-zone openvpn'>$c</span>";
				return $tdcolor;
			}
		}

		#Check if IP is part of IPsec RW network
		if ($ipsecsettings{'RW_NET'} ne ''){
			my ($a,$b) = split("/",$ipsecsettings{'RW_NET'});
			if (&Network::ip_address_in_network($sip, "$a/$b")){
				$tdcolor="<span class='has-text-zone ipsec'>$c</span>";
				return $tdcolor;
			}
		}

		#Check if IP is part of a IPsec N2N network
		foreach my $key (sort keys %ipsecconf){
			if ($ipsecconf{$key}[11]){
				foreach my $ipsecsubitem (split(/\|/, $ipsecconf{$key}[11])) {
					my ($a,$b) = split("/",$ipsecsubitem);
					if (&Network::ip_address_in_network($sip, "$a/$b")){
						$tdcolor="<span class='has-text-zone ipsec'>$c</span>";
						return $tdcolor;
					}
				}
			}
		}
		return "$c";
}
sub viewtablehost
{
	if (! -z $confighost){
		&Header::openbox('100%', 'left', _('Hosts'));
		&General::readhasharray("$confighost", \%customhost);
		&General::readhasharray("$configccdnet", \%ccdnet);
		&General::readhasharray("$configccdhost", \%ccdhost);
		&General::readhasharray("$fwconfigfwd", \%fwfwd);
		&General::readhasharray("$fwconfiginp", \%fwinp);
		&General::readhasharray("$fwconfigout", \%fwout);
		&General::readhasharray("$configgrp", \%customgrp);

		my $table = UI::Table->new(
			columns => [
				{ title => _('Name') },
				{ title => _('IP/MAC Address'), align => "center", html => 1 },
				{ title => _('Remark') },
				{ title => _('Used'), align => "center", html => 1 },
			],
			empty => _('No Rules Defined'),
		);

		foreach my $key (sort { ncmp ($customhost{$a}[0],$customhost{$b}[0])} keys %customhost) {
			my ($ip,$sub)=split(/\//,$customhost{$key}[2]);
			$customhost{$key}[4]=~s/\s+//g;
			my $hostcount=0;
			$hostcount=&gethostcount($customhost{$key}[0]);
			my $hostusedin=&getusedin($customhost{$key}[0]);

			my @actions = ({ action => "edithost", image => "edit", hidden => {
				HOSTNAME   => $customhost{$key}[0],
				IP         => $ip,
				type       => $customhost{$key}[1],
				HOSTREMARK => $customhost{$key}[3],
			} });

			if($hostcount == '0')
			{
				push(@actions, { action => 'delhost', image => 'delete', hidden => { key => $customhost{$key}[0] } });
			}

			$table->add_row([
				$customhost{$key}[0],
				&getcolor(&Header::escape($ip)),
				$customhost{$key}[3],
				"<span title=\"$hostusedin\">$hostcount x</span>",
			], actions => \@actions,
				highlight => (($fwhostsettings{'ACTION'} eq 'edithost' || $fwhostsettings{'error'}) && $fwhostsettings{'orgname'} eq $customhost{$key}[0]));
		}

		print $table->render();

		&Header::closebox();
	}
}
sub viewtablegrp
{
	if(! -z "$configgrp"){
	&Header::openbox('100%', 'left', _('Network/Host Groups'));
	&General::readhasharray("$configgrp", \%customgrp);
	&General::readhasharray("$configipsec", \%ipsecconf);
	&General::readhasharray("$configccdhost", \%ccdhost);
	&General::readhasharray("$configccdnet", \%ccdnet);
	&General::readhasharray("$confighost", \%customhost);
	&General::readhasharray("$confignet", \%customnetwork);
	&General::readhasharray("$fwconfigfwd", \%fwfwd);
	&General::readhasharray("$fwconfiginp", \%fwinp);
	&General::readhasharray("$fwconfigout", \%fwout);
	my $helper='';
	my $grpname;
	my $remark;
	my $delflag;
	my @counter;
	my %hash;
	my $table;
	my %types = (
		'Standard Network'              => _('Standard Network'),
		'Custom Network'                => _('Network'),
		'Custom Host'                   => _('Host'),
		'OpenVPN static network'        => _('OpenVPN Static Network'),
		'OpenVPN static host'           => _('OpenVPN Static Host'),
		'OpenVPN N-2-N'                 => _('OpenVPN Net-to-Net'),
		'IpSec Host'                    => _('IPsec Host'),
		'IpSec Network'                 => _('IPsec Network'),
	);
	if (!keys %customgrp)
	{
		print "<p class='has-text-centered'><strong>@{[ _('No entries in this group') ]}</strong></p>";
	}else{
		#get all groups in a hash
		foreach my $key (sort { ncmp($customgrp{$a}[0],$customgrp{$b}[0]) } sort { ncmp($customgrp{$a}[2],$customgrp{$b}[2]) } keys %customgrp){
			push (@counter,$customgrp{$key}[0]);
		}
		foreach my $key1 (@counter) {
			$hash{$key1}++ ;
		}
		foreach my $key (sort { ncmp($customgrp{$a}[0],$customgrp{$b}[0]) } sort { ncmp($customgrp{$a}[2],$customgrp{$b}[2]) } keys %customgrp){
			if ($helper ne $customgrp{$key}[0]){
				$delflag='0';
				foreach my $key1 (sort { ncmp($customgrp{$a}[0],$customgrp{$b}[0]) } sort { ncmp($customgrp{$a}[2],$customgrp{$b}[2]) } keys %customgrp){
					if ($customgrp{$key}[0] eq $customgrp{$key1}[0])
					{
						$delflag++;
					}
					if($delflag > 1){
						last;
					}
				}
				if ($customgrp{$key}[2] eq "none"){$customgrp{$key}[2]=_('No entries in this group');}
				$grpname=$customgrp{$key}[0];
				$remark="$customgrp{$key}[1]";

				# Show the members of the previous group
				print $table->render() if ($table);

				my $netgrpcount=&getnetcount($grpname);
				my $groupusedin=&getusedin($grpname);

				my @actions = ({ action => "editgrp", image => "edit", hidden => {
					grp_name => $grpname,
					remark   => $remark,
				} });

				if($netgrpcount == '0')
				{
					push(@actions, { action => "delgrp", image => "delete", hidden => { grp_name => $grpname } });
				}

				# Show the name, remark and usage of the group
				my $group = UI::Table->new(columns => [ { html => 1 }, { html => 1 } ], header => 0, legend => 0);

				$group->add_row([
					"<strong>@{[ &Header::escape($grpname) ]}</strong> <span class='has-text-muted' title='@{[ &Header::escape($groupusedin) ]}'>@{[ sprintf(_('Used %s x'), $netgrpcount) ]}</span>",
					($remark ne '' ? "<strong>@{[ _('Remark:') ]}</strong> @{[ &Header::escape($remark) ]}" : ""),
				], actions => \@actions);

				print $group->render();

				$table = UI::Table->new(
					columns => [
						{ title => _('Name') },
						{ title => _('IP/MAC Address'), align => "center", html => 1 },
						{ title => _('Type'), align => "center" },
					],
					legend => 0,
				);
			}
			my $ip=&getipforgroup($customgrp{$key}[2],$customgrp{$key}[3]);

			my $name;
			if($customgrp{$key}[3] eq 'Standard Network'){
				$name = &General::get_default_network_name($customgrp{$key}[2]);
			}elsif($customgrp{$key}[3] eq "IpSec Network" && $customgrp{$key}[2] =~ /\|/){
				my ($a,$b) = split /\|/, $customgrp{$key}[2];
				$name = $a;
			}else{
				$name = $customgrp{$key}[2];
			}

			my $address;
			if ($ip eq '' && $customgrp{$key}[2] ne _('No entries in this group')){
				$address = &Header::escape(_('Deleted'));
			}else{
				$address = &getcolor(join("<br>", map { &Header::escape($_) } split(/<br>/, $ip, -1)));
			}

			my @actions = ();
			if ($delflag > 0 && $ip ne ''){
				my %hidden = (
					update  => $fwhostsettings{'update'},
					delhost => "$grpname,$remark,$customgrp{$key}[2],$customgrp{$key}[3]",
				);

				#check if this group has only one entry
				$hidden{'last'} = 'on' if ($hash{$customgrp{$key}[0]} < 2);

				push(@actions, { action => "deletegrphost", image => "delete", hidden => \%hidden });
			}

			# Highlight the group that is being edited and deleted members
			$table->add_row([ $name, $address, $types{$customgrp{$key}[3]} ], actions => \@actions,
				highlight => ((($fwhostsettings{'ACTION'} eq 'editgrp' || $fwhostsettings{'update'} ne '') && $fwhostsettings{'grp_name'} eq $customgrp{$key}[0]) || $ip eq ''));

			$helper=$customgrp{$key}[0];
		}
		print $table->render();
		print &Header::legend("edit", "delete");
	}
	&Header::closebox();
}

}
sub viewtablelocationgrp
{
	# If our filesize is "zero" there is nothing to read-in.
	if (-z "$configlocationgrp") {
		return;
	}

	&Header::openbox('100%', 'left', _('Location Groups'));
	&General::readhasharray("$configlocationgrp", \%customlocationgrp);
	&General::readhasharray("$fwconfigfwd", \%fwfwd);
	&General::readhasharray("$fwconfiginp", \%fwinp);
	&General::readhasharray("$fwconfigout", \%fwout);
	my $helper='';
	my $country_code;
	my $grpname;
	my $remark;
	my $delflag;
	my @counter;
	my %hash;
	my $table;

	# If there are no groups we are finished here.
	if (!keys %customlocationgrp) {
		print "<p class='has-text-centered'><strong>@{[ _('No entries in this group') ]}</strong></p>";
		&Header::closebox();
		return;
	}

	# Put all groups in a hash.
	foreach my $key (sort { ncmp($customlocationgrp{$a}[0],$customlocationgrp{$b}[0]) }
			 sort { ncmp($customlocationgrp{$a}[2],$customlocationgrp{$b}[2]) } keys %customlocationgrp) {
				push (@counter,$customlocationgrp{$key}[0]);
	}

	# Increase current used key.
	foreach my $key1 (@counter) {
		$hash{$key1}++ ;
	}

	# Sort hash.
	foreach my $key (sort { ncmp($customlocationgrp{$a}[0],$customlocationgrp{$b}[0]) }
			 sort { ncmp($customlocationgrp{$a}[2],$customlocationgrp{$b}[2]) } keys %customlocationgrp) {
		if ($helper ne $customlocationgrp{$key}[0]) {
			$delflag='0';

			foreach my $key1 (sort { ncmp($customlocationgrp{$a}[0],$customlocationgrp{$b}[0]) }
					  sort { ncmp($customlocationgrp{$a}[2],$customlocationgrp{$b}[2]) } keys %customlocationgrp) {

				if ($customlocationgrp{$key}[0] eq $customlocationgrp{$key1}[0])
				{
					$delflag++;
				}
				if($delflag > 1){
					last;
				}
			}

			# Groupname.
			$grpname=$customlocationgrp{$key}[0];

			# Group remark.
			$remark="$customlocationgrp{$key}[1]";

			# Country code.
			$country_code="$customlocationgrp{$key}[2]";

			# Show the members of the previous group
			print $table->render() if ($table);

			# Get group count.
			my $locationgrpcount=&getlocationcount($grpname);
			my $locationusedin=&getlocusedin($grpname);

			# Icon for group editing.
			my @actions = ({ action => "editlocationgrp", image => "edit", hidden => {
				grp_name => $grpname,
				remark   => $remark,
			} });

			# Only display delete icon, if the group is not used by a firewall rule.
			if($locationgrpcount == '0') {
				push(@actions, { action => "dellocationgrp", image => "delete", hidden => { grp_name => $grpname } });
			}

			# Display groups header.
			my $group = UI::Table->new(columns => [ { html => 1 }, { html => 1 } ], header => 0, legend => 0);

			$group->add_row([
				"<strong>@{[ &Header::escape($grpname) ]}</strong> <span class='has-text-muted' title='@{[ &Header::escape($locationusedin) ]}'>@{[ sprintf(_('Used %s x'), $locationgrpcount) ]}</span>",
				($remark ne '' ? "<strong>@{[ _('Remark:') ]}</strong> @{[ &Header::escape($remark) ]}" : ""),
			], actions => \@actions);

			print $group->render();

			# Display headlines if the group contains any entries.
			$table = UI::Table->new(
				columns => [
					{ title => _('Flag'), align => "center", html => 1 },
					{ title => _('Code'), align => "center" },
					{ title => _('Country') },
				],
				header => ($country_code ne "none"),
				empty  => _('No entries in this group'),
				legend => 0,
			);
		}

		# Check if our group contains any entries.
		if ($country_code ne "none") {
			# Get country flag.
			my $icon = &Location::Functions::get_flag_icon($customlocationgrp{$key}[2]);

			# Print column with flag icon.
			my $col_content;
			if ($icon) {
				$col_content = &Header::icon($icon, title => $customlocationgrp{$key}[2]);
			} else {
				$col_content = "<strong>N/A</strong>";
			}

			# Get the full country name.
			my $country_name = &Location::Functions::get_full_country_name($customlocationgrp{$key}[2]);

			# Generate the button for removing entries from a group.
			my @actions = ();

			if ($delflag > 0){
				my %hidden = (
					update   => $fwhostsettings{'update'},
					delentry => "$grpname,$remark,$customlocationgrp{$key}[2],$customlocationgrp{$key}[3]",
				);

				# Check if this group only has a single entry.
				$hidden{'last'} = 'on' if ($hash{$customlocationgrp{$key}[0]} < 2);

				push(@actions, { action => "deletelocationgrpentry", image => "delete", hidden => \%hidden });
			}

			# Highlight the group that is being edited
			$table->add_row([ $col_content, $customlocationgrp{$key}[2], $country_name ], actions => \@actions,
				highlight => (($fwhostsettings{'ACTION'} eq 'editlocationgrp' || $fwhostsettings{'update'} ne '')
					&& $fwhostsettings{'grp_name'} eq $customlocationgrp{$key}[0]));
		}

		$helper=$customlocationgrp{$key}[0];
	}

	print $table->render();
	print &Header::legend("edit", "delete");

	&Header::closebox();
}
sub viewtableservice
{
	my $srvcount;
	if(! -z "$configsrv")
	{
		&Header::openbox('100%', 'left', _('Services'));
		&General::readhasharray("$configsrv", \%customservice);
		&General::readhasharray("$configsrvgrp", \%customservicegrp);
		&General::readhasharray("$fwconfigfwd", \%fwfwd);
		&General::readhasharray("$fwconfiginp", \%fwinp);
		&General::readhasharray("$fwconfigout", \%fwout);

		my $table = UI::Table->new(
			columns => [
				{ title => _('Service Name') },
				{ title => _('Protocol'), align => "center" },
				{ title => _('Port(s)'), align => "center" },
				{ title => "ICMP", align => "center" },
				{ title => _('Used'), align => "center", html => 1 },
			],
		);

		foreach my $key (sort { ncmp($customservice{$a}[0],$customservice{$b}[0])} keys %customservice)
		{
			#Neuer count
			$srvcount=&getsrvcount($customservice{$key}[0]);
			my $serviceusedin=&getsrvusedin($customservice{$key}[0]);

			my $icmp = "";
			if($customservice{$key}[3] eq 'All ICMP-Types'){$icmp = _('All ICMP Types');}
			elsif($customservice{$key}[3] ne 'BLANK'){$icmp = $customservice{$key}[3];}

			my @actions = ({ action => "editservice", image => "edit", hidden => {
				SRV_NAME => $customservice{$key}[0],
				SRV_PORT => $customservice{$key}[1],
				PROT     => $customservice{$key}[2],
				ICMP     => $customservice{$key}[3],
			} });

			if ($srvcount eq '0')
			{
				push(@actions, { action => 'delservice', image => 'delete', hidden => { SRV_NAME => $customservice{$key}[0] } });
			}

			$table->add_row([
				$customservice{$key}[0],
				$customservice{$key}[2],
				$customservice{$key}[1],
				$icmp,
				"<span title='$serviceusedin'>$srvcount x</span>",
			], actions => \@actions,
				highlight => (($fwhostsettings{'updatesrv'} eq 'on' || $fwhostsettings{'error'}) && $fwhostsettings{'SRV_NAME'} eq $customservice{$key}[0]));
		}

		print $table->render();

		&Header::closebox();
	}
}
sub viewtableservicegrp
{
	my $grpname;
	my $remark;
	my $helper;
	my $port;
	my $protocol;
	my $delflag;
	my $grpcount=0;
	my @counter;
	my %hash;
	my $table;
	if (! -z $configsrvgrp){
		&Header::openbox('100%', 'left', _('Service Groups'));
		&General::readhasharray("$configsrvgrp", \%customservicegrp);
		&General::readhasharray("$configsrv", \%customservice);
		&General::readhasharray("$fwconfigfwd", \%fwfwd);
		&General::readhasharray("$fwconfiginp", \%fwinp);
		&General::readhasharray("$fwconfigout", \%fwout);
		foreach my $key (sort { ncmp($customservicegrp{$a}[0],$customservicegrp{$b}[0]) } sort { ncmp($customservicegrp{$a}[2],$customservicegrp{$b}[2]) }keys %customservicegrp){
			push (@counter,$customservicegrp{$key}[0]);
		}
		foreach my $key1 (@counter) {
			$hash{$key1}++ ;
		}
		foreach my $key (sort { ncmp($customservicegrp{$a}[0],$customservicegrp{$b}[0]) } sort { ncmp($customservicegrp{$a}[2],$customservicegrp{$b}[2]) }keys %customservicegrp){
			if ($helper ne $customservicegrp{$key}[0]){
				#Get used groupcounter
				$grpcount=&getsrvcount($customservicegrp{$key}[0]);
				$delflag=0;
				foreach my $key1 (sort { ncmp($customservicegrp{$a}[0],$customservicegrp{$b}[0]) } sort { ncmp($customservicegrp{$a}[2],$customservicegrp{$b}[2]) } keys %customservicegrp){
					if ($customservicegrp{$key}[0] eq $customservicegrp{$key1}[0])
					{
						$delflag++;
					}
					if($delflag > 1){
						last;
					}
				}
				$grpname=$customservicegrp{$key}[0];
				if ($customservicegrp{$key}[2] eq "none"){
					$customservicegrp{$key}[2]=_('No entries in this group');
					$port='';
					$protocol='';
				}
				$remark="$customservicegrp{$key}[1]";

				# Show the members of the previous group
				print $table->render() if ($table);

				my $srvgrpusedin=&getsrvusedin($customservicegrp{$key}[0]);

				my @actions = ({ action => "editservicegrp", image => "edit", hidden => {
					SRVGRP_NAME   => $grpname,
					SRVGRP_REMARK => $remark,
				} });

				if($grpcount == '0')
				{
					push(@actions, { action => "delservicegrp", image => "delete", hidden => { SRVGRP_NAME => $grpname } });
				}

				# Show the name, remark and usage of the group
				my $group = UI::Table->new(columns => [ { html => 1 }, { html => 1 } ], header => 0, legend => 0);

				$group->add_row([
					"<strong>@{[ &Header::escape($grpname) ]}</strong> <span class='has-text-muted' title='@{[ &Header::escape($srvgrpusedin) ]}'>@{[ sprintf(_('Used %s x'), $grpcount) ]}</span>",
					($remark ne '' ? "<strong>@{[ _('Remark:') ]}</strong> @{[ &Header::escape($remark) ]}" : ""),
				], actions => \@actions);

				print $group->render();

				$table = UI::Table->new(
					columns => [
						{ title => "Name" },
						{ title => _('Port'), align => "center" },
						{ title => _('Protocol'), align => "center" },
					],
					legend => 0,
				);
			}
			#Set fields if we use protocols in servicegroups
			if ($customservicegrp{$key}[2] ne 'TCP' || $customservicegrp{$key}[2] ne 'UDP' || $customservicegrp{$key}[2] ne 'ICMP'){
				$port='-';
			}
			if ($customservicegrp{$key}[2] eq 'GRE'){$protocol='GRE';$customservicegrp{$key}[2]="@{[ _('Protocol') ]} GRE";}
			if ($customservicegrp{$key}[2] eq 'ESP'){$protocol='ESP';$customservicegrp{$key}[2]="@{[ _('Protocol') ]} ESP";}
			if ($customservicegrp{$key}[2] eq 'AH'){$protocol='AH';$customservicegrp{$key}[2]="@{[ _('Protocol') ]} AH";}
			if ($customservicegrp{$key}[2] eq 'IGMP'){$protocol='IGMP';$customservicegrp{$key}[2]="@{[ _('Protocol') ]} IGMP";}
			if ($customservicegrp{$key}[2] eq 'IPIP'){$protocol='IPIP';$customservicegrp{$key}[2]="@{[ _('Protocol') ]} IPIP";}
			if ($customservicegrp{$key}[2] eq 'IPV6'){$protocol='IPV6';$customservicegrp{$key}[2]="@{[ _('Protocol') ]} IPv6 encapsulation";}
			foreach my $srv (sort keys %customservice){
				if ($customservicegrp{$key}[2] eq $customservice{$srv}[0]){
					$protocol=$customservice{$srv}[2];
					$port=$customservice{$srv}[1];
					last;
				}
			}

			my @actions = ();
			if ($delflag gt '0' && $customservicegrp{$key}[2] ne _('No entries in this group')){
				my %hidden = (updatesrvgrp => $fwhostsettings{'updatesrvgrp'});

				#check if this group has only one entry
				$hidden{'last'} = 'on' if ($hash{$customservicegrp{$key}[0]} < 2);

				if($protocol eq 'TCP' || $protocol eq 'UDP' || $protocol eq 'ICMP'){
					$hidden{'delsrvfromgrp'} = "$grpname,$remark,$customservicegrp{$key}[2]";
				}else{
					$hidden{'delsrvfromgrp'} = "$grpname,$remark,$protocol";
				}

				push(@actions, { action => "delgrpservice", image => "delete", hidden => \%hidden });
			}

			# Highlight the group that is being edited and dummy entries
			$table->add_row([ $customservicegrp{$key}[2], $port, $protocol ], actions => \@actions,
				highlight => ($fwhostsettings{'SRVGRP_NAME'} eq $customservicegrp{$key}[0] || $customservicegrp{$key}[2] eq _('No entries in this group')));

			$helper=$customservicegrp{$key}[0];
		}
		print $table->render() if ($table);
		print &Header::legend("edit", "delete");
		&Header::closebox();
	}
}
# Check
sub checkname
{
	my %hash=%{(shift)};
	foreach my $key (keys %hash) {
		if($hash{$key}[0] eq $fwhostsettings{'HOSTNAME'}){
			return 0;
		}
	}
	return 1;

}
sub checkgroup
{
	&General::readhasharray("$configgrp", \%customgrp );
	my $name=shift;
	foreach my $key (keys %customservicegrp) {
		if($customservicegrp{$key}[0] eq $name){
			return 0;
		}
	}
	return 1;
}
sub checkservice
{
	&General::readhasharray("$configsrv", \%customservice );
	my $name=shift;
	foreach my $key (keys %customservice) {
		if($customservice{$key}[0] eq $name){
			return 0;
		}
	}
	return 1;
}
sub checkip
{

	my %hash=%{(shift)};
	my $a=shift;
	foreach my $key (keys %hash) {
		if($hash{$key}[$a] eq $fwhostsettings{'IP'}."/".&Network::get_netmask("$fwhostsettings{'IP'}/$fwhostsettings{'SUBNET'}")){
			return 0;
		}
	}
	return 1;
}
sub checkservicegroup
{
	&General::readhasharray("$configsrvgrp", \%customservicegrp);
	#check name
	if ( ! &validhostname($fwhostsettings{'SRVGRP_NAME'}))
	{
		$errormessage.=_('Invalid name. Allowed characters: Upper- and lowercase letters, digits, space and dash.')."<br>";
		&UI::Validate::mark("SRVGRP_NAME", "srvgrp");
		return $errormessage;
	}
	#check empty selectbox
	if (keys %customservice lt 1)
	{
		$errormessage.=_('The selected group is empty')."<br>";
		&UI::Validate::mark("CUST_SRV");
	}
	#check if name already exists
	if ($fwhostsettings{'updatesrvgrp'} ne 'on'){
		foreach my $key (keys %customservicegrp) {
			if( $customservicegrp{$key}[0] eq $fwhostsettings{'SRVGRP_NAME'} ){
				$errormessage.=_('A group with the same name already exists')."<br>";
				&UI::Validate::mark("SRVGRP_NAME", "srvgrp");

			}
		}
	}
	#check if the selected service or protocol exists
	if ($fwhostsettings{'CUST_SRV'} ne '' && !&General::is_one_of($fwhostsettings{'CUST_SRV'}, @SERVICEGROUP_PROTOCOLS)
			&& !grep { $customservice{$_}[0] eq $fwhostsettings{'CUST_SRV'} } keys %customservice){
		$errormessage.=_('Invalid Input')."<br>";
		&UI::Validate::mark("CUST_SRV");
	}
	#check if service already exists in group
	foreach my $key (keys %customservicegrp) {
		if($customservicegrp{$key}[0] eq $fwhostsettings{'SRVGRP_NAME'} && $customservicegrp{$key}[2] eq $fwhostsettings{'CUST_SRV'} ){
			$errormessage.=_('This service already exists in the group')."<br>";
			&UI::Validate::mark("CUST_SRV");
		}
	}
	return $errormessage;
}
sub checkrulereload
{
	my $search=shift;
	&General::readhasharray("$fwconfigfwd", \%fwfwd);
	&General::readhasharray("$fwconfiginp", \%fwinp);
	&General::readhasharray("$fwconfigout", \%fwout);

	#check if service or servicegroup is used in rules
	foreach my $key (keys %fwfwd){
		if($search eq $fwfwd{$key}[15]){
			&General::firewall_config_changed();
			return;
		}
	}
	foreach my $key (keys %fwinp){
		if($search eq $fwinp{$key}[15]){
			&General::firewall_config_changed();
			return;
		}
	}
	foreach my $key (keys %fwout){
		if($search eq $fwout{$key}[15]){
			&General::firewall_config_changed();
			return;
		}
	}
}
sub gethostcount
{
	my $searchstring=shift;
	my $srvcounter=0;
	#Count services used in servicegroups
	foreach my $key (keys %customgrp) {
		if($customgrp{$key}[2] eq $searchstring){
			$srvcounter++;
		}
	}
	#Count services used in firewall - config
	foreach my $key1 (keys %fwfwd) {
		if($fwfwd{$key1}[4] eq $searchstring){
			$srvcounter++;
		}
		if($fwfwd{$key1}[6] eq $searchstring){
			$srvcounter++;
		}
	}
	#Count services used in firewall - input
	foreach my $key2 (keys %fwinp) {
		if($fwinp{$key2}[4] eq $searchstring){
			$srvcounter++;
		}
		if($fwinp{$key2}[6] eq $searchstring){
			$srvcounter++;
		}
	}
	#Count services used in firewall - outgoing
	foreach my $key3 (keys %fwout) {
		if($fwout{$key3}[4] eq $searchstring){
			$srvcounter++;
		}
		if($fwout{$key3}[6] eq $searchstring){
			$srvcounter++;
		}
	}
	return $srvcounter;
}
sub getlocationcount
{
	my $groupname=shift;
	my $counter=0;

	# Location groups are stored as "group:groupname" in the
	# firewall settings files.
	my $searchstring = join(':', "group",$groupname);

	# Count services used in firewall - forward
	foreach my $key1 (keys %fwfwd) {
		if($fwfwd{$key1}[4] eq $searchstring){
			$counter++;
		}
		if($fwfwd{$key1}[6] eq $searchstring){
			$counter++;
		}
	}
	#Count services used in firewall - input
	foreach my $key2 (keys %fwinp) {
		if($fwinp{$key2}[4] eq $searchstring){
			$counter++;
		}
		if($fwinp{$key2}[6] eq $searchstring){
			$counter++;
		}
	}
	#Count services used in firewall - outgoing
	foreach my $key3 (keys %fwout) {
		if($fwout{$key3}[4] eq $searchstring){
			$counter++;
		}
		if($fwout{$key3}[6] eq $searchstring){
			$counter++;
		}
	}
	return $counter;
}
sub getlocusedin
{
	my $groupname=shift;
	my $titletext="";

	# Location groups are stored as "group:groupname" in the
	# firewall settings files.
	my $searchstring = join(':', "group",$groupname);

	#Count services used in firewall - config
	my $fwfwtext="";
	# first set title if found
	foreach my $key1 (keys %fwfwd) {
		if($fwfwd{$key1}[4] eq $searchstring){
			$fwfwtext = "@{[ _('Firewall Rules:') ]}";
		}
		if($fwfwd{$key1}[6] eq $searchstring){
			$fwfwtext = "@{[ _('Firewall Rules:') ]}";
		}
	}
	# then add rule numbers
	my @fwfwrules = ();
	foreach my $key1 (keys %fwfwd) {
		if($fwfwd{$key1}[4] eq $searchstring){
			push(@fwfwrules, $key1);
		}
		if($fwfwd{$key1}[6] eq $searchstring){
			push(@fwfwrules, $key1);
		}
	}
	my @fwfwarraysorted = sort { $a <=> $b } @fwfwrules;
	foreach my $rule (@fwfwarraysorted)
	{
    	$fwfwtext .= "&#010- $rule";
	}
	#Count services used in firewall - input
	my $fwintext="";
	foreach my $key2 (keys %fwinp) {
		if($fwinp{$key2}[4] eq $searchstring){
			$fwintext = "@{[ _('Incoming Firewall Access:') ]}";
		}
		if($fwinp{$key2}[6] eq $searchstring){
			$fwintext = "@{[ _('Incoming Firewall Access:') ]}";
		}
	}
	my @fwinrules = ();
	foreach my $key2 (keys %fwinp) {
		if($fwinp{$key2}[4] eq $searchstring){
			push(@fwinrules, $key2);
		}
		if($fwinp{$key2}[6] eq $searchstring){
			push(@fwinrules, $key2);
		}
	}
	my @fwinarraysorted = sort { $a <=> $b } @fwinrules;
	foreach my $rule (@fwinarraysorted)
	{
    	$fwintext .= "&#010- $rule";
	}
	#Count services used in firewall - outgoing
	my $fwouttext="";
	foreach my $key3 (keys %fwout) {
		if($fwout{$key3}[4] eq $searchstring){
			$fwouttext = "@{[ _('Outgoing Firewall Access:') ]}";
		}
		if($fwout{$key3}[6] eq $searchstring){
			$fwouttext = "@{[ _('Outgoing Firewall Access:') ]}";
		}
	}
	my @fwoutrules = ();
	foreach my $key3 (keys %fwout) {
		if($fwout{$key3}[4] eq $searchstring){
			push(@fwoutrules, $key3);
		}
		if($fwout{$key3}[6] eq $searchstring){
			push(@fwoutrules, $key3);
		}
	}
	my @fwoutarraysorted = sort { $a <=> $b } @fwoutrules;
	foreach my $rule (@fwoutarraysorted)
	{
    	$fwouttext .= "&#010- $rule";
	}
	if ($fwfwtext) {
		$titletext .= "$fwfwtext"
	}
	if ($fwintext) {
		if ($titletext) {
			$titletext .= "&#010 "
		}
		$titletext .= "$fwintext"
	}
	if ($fwouttext) {
		if ($titletext) {
			$titletext .= "&#010 "
		}
		$titletext .= "$fwouttext"
	}
	return $titletext;
}
sub getnetcount
{
	my $searchstring=shift;
	my $srvcounter=0;
	#Count services used in servicegroups
	foreach my $key (keys %customgrp) {
		if($customgrp{$key}[2] eq $searchstring){
			$srvcounter++;
		}
	}
	#Count services used in firewall - config
	foreach my $key1 (keys %fwfwd) {
		if($fwfwd{$key1}[4] eq $searchstring){
			$srvcounter++;
		}
		if($fwfwd{$key1}[6] eq $searchstring){
			$srvcounter++;
		}
	}
	#Count services used in firewall - input
	foreach my $key2 (keys %fwinp) {
		if($fwinp{$key2}[4] eq $searchstring){
			$srvcounter++;
		}
		if($fwinp{$key2}[6] eq $searchstring){
			$srvcounter++;
		}
	}
	#Count services used in firewall - outgoing
	foreach my $key3 (keys %fwout) {
		if($fwout{$key3}[4] eq $searchstring){
			$srvcounter++;
		}
		if($fwout{$key3}[6] eq $searchstring){
			$srvcounter++;
		}
	}
	return $srvcounter;
}
sub getusedin
{
	my $searchstring=shift;
	my $titletext="";
	my $groups=();
	my $rules=();

	#Count services used in Network/Host group
	my $servicegrouptext="";
	foreach my $key (keys %customgrp) {
		if($customgrp{$key}[2] eq $searchstring){
			$servicegrouptext = "@{[ _('Network/Host Groups:') ]}";
		}
	}
	foreach my $key (keys %customgrp) {
		if($customgrp{$key}[2] eq $searchstring){
			$servicegrouptext .= "&#010- " . &Header::escape($customgrp{$key}[0]);
		}
	}
	#Count services used in firewall - config
	my $fwfwtext="";
	# first set title if found
	foreach my $key1 (keys %fwfwd) {
		if($fwfwd{$key1}[4] eq $searchstring){
			$fwfwtext = "@{[ _('Firewall Rules:') ]}";
		}
		if($fwfwd{$key1}[6] eq $searchstring){
			$fwfwtext = "@{[ _('Firewall Rules:') ]}";
		}
	}
	# then add rule numbers
	my @fwfwrules = ();
	foreach my $key1 (keys %fwfwd) {
		if($fwfwd{$key1}[4] eq $searchstring){
			push(@fwfwrules, $key1);
		}
		if($fwfwd{$key1}[6] eq $searchstring){
			push(@fwfwrules, $key1);
		}
	}
	my @fwfwarraysorted = sort { $a <=> $b } @fwfwrules;
	foreach my $rule (@fwfwarraysorted)
	{
    	$fwfwtext .= "&#010- $rule";
	}
	#Count services used in firewall - input
	my $fwintext="";
	foreach my $key2 (keys %fwinp) {
		if($fwinp{$key2}[4] eq $searchstring){
			$fwintext = "@{[ _('Incoming Firewall Access:') ]}";
		}
		if($fwinp{$key2}[6] eq $searchstring){
			$fwintext = "@{[ _('Incoming Firewall Access:') ]}";
		}
	}
	my @fwinrules = ();
	foreach my $key2 (keys %fwinp) {
		if($fwinp{$key2}[4] eq $searchstring){
			push(@fwinrules, $key2);
		}
		if($fwinp{$key2}[6] eq $searchstring){
			push(@fwinrules, $key2);
		}
	}
	my @fwinarraysorted = sort { $a <=> $b } @fwinrules;
	foreach my $rule (@fwinarraysorted)
	{
    	$fwintext .= "&#010- $rule";
	}
	#Count services used in firewall - outgoing
	my $fwouttext="";
	foreach my $key3 (keys %fwout) {
		if($fwout{$key3}[4] eq $searchstring){
			$fwouttext = "@{[ _('Outgoing Firewall Access:') ]}";
		}
		if($fwout{$key3}[6] eq $searchstring){
			$fwouttext = "@{[ _('Outgoing Firewall Access:') ]}";
		}
	}
	my @fwoutrules = ();
	foreach my $key3 (keys %fwout) {
		if($fwout{$key3}[4] eq $searchstring){
			push(@fwoutrules, $key3);
		}
		if($fwout{$key3}[6] eq $searchstring){
			push(@fwoutrules, $key3);
		}
	}
	my @fwoutarraysorted = sort { $a <=> $b } @fwoutrules;
	foreach my $rule (@fwoutarraysorted)
	{
    	$fwouttext .= "&#010- $rule";
	}
	if ($servicegrouptext) {
		$titletext .= "$servicegrouptext"
	}
	if ($fwfwtext) {
		if ($titletext) {
			$titletext .= "&#010 "
		}
		$titletext .= "$fwfwtext"
	}
	if ($fwintext) {
		if ($titletext) {
			$titletext .= "&#010 "
		}
		$titletext .= "$fwintext"
	}
	if ($fwouttext) {
		if ($titletext) {
			$titletext .= "&#010 "
		}
		$titletext .= "$fwouttext"
	}
	return $titletext
}
sub getsrvcount
{
	my $searchstring=shift;
	my $srvcounter=0;
	#Count services used in servicegroups
	foreach my $key (keys %customservicegrp) {
		if($customservicegrp{$key}[2] eq $searchstring){
			$srvcounter++;
		}
	}
	#Count services used in firewall - config
	foreach my $key1 (keys %fwfwd) {
		if($fwfwd{$key1}[15] eq $searchstring){
			$srvcounter++;
		}
	}
	#Count services used in firewall - input
	foreach my $key2 (keys %fwinp) {
		if($fwinp{$key2}[15] eq $searchstring){
			$srvcounter++;
		}
	}
	#Count services used in firewall - outgoing
	foreach my $key3 (keys %fwout) {
		if($fwout{$key3}[15] eq $searchstring){
			$srvcounter++;
		}
	}
	return $srvcounter;
}
sub getsrvusedin
{
	my $searchstring=shift;
	my $titletext="";
	#Count services used in servicegroups
	my $servicegrouptext="";
	foreach my $key (keys %customservicegrp) {
		if($customservicegrp{$key}[2] eq $searchstring){
			$servicegrouptext = "@{[ _('Outgoing Firewall Access:') ]}";
		}
	}
	foreach my $key (keys %customservicegrp) {
		if($customservicegrp{$key}[2] eq $searchstring){
			$servicegrouptext .= "&#010- " . &Header::escape($customservicegrp{$key}[0]);
		}
	}
	my $fwfwtext="";
	# first set title if found
	foreach my $key1 (keys %fwfwd) {
		if($fwfwd{$key1}[15] eq $searchstring){
			$fwfwtext = "@{[ _('Firewall Rules:') ]}";
		}
	}
	# then add rule numbers
	my @fwfwrules = ();
	foreach my $key1 (keys %fwfwd) {
		if($fwfwd{$key1}[15] eq $searchstring){
			push(@fwfwrules, $key1);
		}
	}
	my @fwfwarraysorted = sort { $a <=> $b } @fwfwrules;
	foreach my $rule (@fwfwarraysorted)
	{
    	$fwfwtext .= "&#010- $rule";
	}
	#Count services used in firewall - input
	my $fwintext="";
	foreach my $key2 (keys %fwinp) {
		if($fwinp{$key2}[15] eq $searchstring){
			$fwintext = "@{[ _('Incoming Firewall Access:') ]}";
		}
	}
	my @fwinrules = ();
	foreach my $key2 (keys %fwinp) {
		if($fwinp{$key2}[15] eq $searchstring){
			push(@fwinrules, $key2);
		}
	}
	my @fwinarraysorted = sort { $a <=> $b } @fwinrules;
	foreach my $rule (@fwinarraysorted)
	{
    	$fwintext .= "&#010- $rule";
	}
	#Count services used in firewall - outgoing
	my $fwouttext="";
	foreach my $key3 (keys %fwout) {
		if($fwout{$key3}[15] eq $searchstring){
			$fwouttext = "@{[ _('Outgoing Firewall Access:') ]}";
		}
	}
	my @fwoutrules = ();
	foreach my $key3 (keys %fwout) {
		if($fwout{$key3}[15] eq $searchstring){
			push(@fwoutrules, $key3);
		}
	}
	my @fwoutarraysorted = sort { $a <=> $b } @fwoutrules;
	foreach my $rule (@fwoutarraysorted)
	{
    	$fwouttext .= "&#010- $rule";
	}
	if ($servicegrouptext ne '') {
		$titletext .= "$servicegrouptext";
	}
	if ($fwfwtext ne '') {
		if ($titletext) {
			$titletext .= "&#010 ";
		}
		$titletext .= "$fwfwtext";
	}
	if ($fwintext ne '') {
		if ($titletext) {
			$titletext .= "&#010 ";
		}
		$titletext .= "$fwintext";
	}
	if ($fwouttext) {
		if ($titletext ne '') {
			$titletext .= "&#010 ";
		}
		$titletext .= "$fwouttext";
	}
	return $titletext
}
sub deletefromgrp
{
	my $target=shift;
	my $config=shift;
	my %hash=();
	&General::readhasharray("$config",\%hash);
	foreach my $key (keys %hash) {
		if($hash{$key}[2] eq $target){
			delete $hash{$key};
		}
	}
	&General::writehasharray("$config",\%hash);

}
sub plausicheck
{
	my $edit=shift;
	#check hostname
	if (!&validhostname($fwhostsettings{'HOSTNAME'}))
	{
		$errormessage .= "<br>"._('Invalid name. Allowed characters: Upper- and lowercase letters, digits, space and dash.');
		&UI::Validate::mark("HOSTNAME");
		$fwhostsettings{'BLK_IP'}='readonly';
		if ($fwhostsettings{'update'} eq 'on'){$fwhostsettings{'ACTION'}=$edit;}
	}
	#check if name collides with CCD Netname
	&General::readhasharray("$configccdnet", \%ccdnet);
	foreach my $key (keys %ccdnet) {
		if($ccdnet{$key}[0] eq $fwhostsettings{'HOSTNAME'}){
			$errormessage .= "<br>"._('This name is already used by an OpenVPN network');;
			&UI::Validate::mark("HOSTNAME");
			if ($fwhostsettings{'update'} eq 'on'){$fwhostsettings{'ACTION'}=$edit;}
			last;
		}
	}
	#check if IP collides with CCD NetIP
	if ($fwhostsettings{'type'} ne 'mac'){
		&General::readhasharray("$configccdnet", \%ccdnet);
		foreach my $key (keys %ccdnet) {
			my $test=(&Network::get_netaddress("$fwhostsettings{'IP'}/$fwhostsettings{'SUBNET'}"))."/".$fwhostsettings{'SUBNET'};
			if($ccdnet{$key}[1] eq $test){
				$errormessage .= "<br>"._('This IP address is already used by an OpenVPN network connection');
				&UI::Validate::mark("IP");
				if ($fwhostsettings{'update'} eq 'on'){$fwhostsettings{'ACTION'}=$edit;}
				last;
			}
		}
	}
	#check if name collides with CCD Hostname
	&General::readhasharray("$configccdhost", \%ccdhost);
	foreach my $key (keys %ccdhost) {
		my ($ip,$sub)=split(/\//,$ccdhost{$key}[33]);
		if($ip eq $fwhostsettings{'IP'}){
			$errormessage=_('This IP address is already used by an OpenVPN client connection');
			&UI::Validate::mark("IP");
			if ($fwhostsettings{'update'} eq 'on'){$fwhostsettings{'ACTION'}=$edit;}
			last;
		}
	}
	#check if IP collides with CCD HostIP (only hosts)
	if ($edit eq 'edithost')
	{
		foreach my $key (keys %ccdhost) {
			if($ccdhost{$key}[1] eq $fwhostsettings{'HOSTNAME'}){
				$errormessage=_('This name is already used by an OpenVPN client connection');
				&UI::Validate::mark("HOSTNAME");
				if ($fwhostsettings{'update'} eq 'on'){$fwhostsettings{'ACTION'}=$edit;}
				last;
			}
		}
	}
	#check if network with this name already exists
	&General::readhasharray("$confignet", \%customnetwork);
	if (!&checkname(\%customnetwork))
	{
		$errormessage=$errormessage."<br>"._('A network with the same name already exists');
		&UI::Validate::mark("HOSTNAME");
		if ($fwhostsettings{'update'} eq 'on'){$fwhostsettings{'ACTION'}=$edit;}
	}
	#check if network ip already exists
	if (!&checkip(\%customnetwork,1))
	{
		$errormessage=$errormessage."<br>"._('Network/IP address already exists');
		&UI::Validate::mark("IP");
		if ($fwhostsettings{'update'} eq 'on'){$fwhostsettings{'ACTION'}=$edit;}
	}
	#check if host with this name already exists
	&General::readhasharray("$confighost", \%customhost);
	if (!&checkname(\%customhost))
	{
		$errormessage.="<br>"._('A host with the same name already exists');
		&UI::Validate::mark("HOSTNAME");
		if ($fwhostsettings{'update'} eq 'on'){$fwhostsettings{'ACTION'}=$edit;}
	}
	#check if host with this ip already exists
	if (!&checkip(\%customhost,2))
	{
		$errormessage=$errormessage."<br>"._('This IP address is already in use');
		&UI::Validate::mark("IP");
	}
	return;
}
sub getipforgroup
{
	my $name=$_[0],
	my $type=$_[1];
	my $value;

	#get address from IPSEC NETWORK
	if ($type eq 'IpSec Network'){
		foreach my $key (keys %ipsecconf) {
			if ($ipsecconf{$key}[1] eq $name){
				if ($ipsecconf{$key}[11] =~ /\|/) {
					my $string;
					my @parts = split /\|/ , $ipsecconf{$key}[11];
					foreach my $key1 (@parts){
						my ($val1,$val2) = split (/\//, $key1);
						my $val3 = &Network::convert_netmask2prefix($val2) || $val2;
						$string .= "$val1/$val3<br>";
					}
					return $string;
				}else{
					return $ipsecconf{$key}[11];
				}
			}else{
				if ($name =~ /\|/) {
					my ($a,$b) = split /\|/, $name;
					return $b;
				}
			}
		}
		&deletefromgrp($name,$configgrp);
	}

	#get address from IPSEC HOST
	if ($type eq 'IpSec Host'){
		foreach my $key (keys %ipsecconf) {
			if ($ipsecconf{$key}[1] eq $name){
				return $ipsecconf{$key}[10];
			}
		}
		&deletefromgrp($name,$configgrp);
	}

	# WireGuard Peers
	if ($type eq "wg_peer") {
		my $peer = &Wireguard::get_peer_by_name($name);

		if (defined $peer) {
			my @addresses = ();

			if ($peer->{"TYPE"} eq "host") {
				push(@addresses, @{ $peer->{"CLIENT_ADDRESS"} });
			} elsif ($peer->{"TYPE"} eq "net") {
				push(@addresses, @{ $peer->{"REMOTE_SUBNETS"} });
			}

			return join(", ", @addresses);
		}
	}

	#get address from ovpn ccd Net-2-Net
	if ($type eq 'OpenVPN N-2-N'){
		foreach my $key (keys %ccdhost) {
			if($ccdhost{$key}[1] eq $name){
				my ($a,$b) = split ("/",$ccdhost{$key}[11]);
				$b=&Network::convert_netmask2prefix($b) || ($b);
				return "$a/$b";
			}
		}
		&deletefromgrp($name,$configgrp);
	}

	#get address from ovpn ccd static host
	if ($type eq 'OpenVPN static host'){
		foreach my $key (keys %ccdhost) {
			if($ccdhost{$key}[1] eq $name){
				my ($a,$b) = split (/\//,$ccdhost{$key}[33]);
				$b=&Network::convert_netmask2prefix($b) || ($b) ;
				return "$a/$b";
			}
		}
		&deletefromgrp($name,$configgrp);
	}

	#get address from  ovpn ccd static net
	if ($type eq 'OpenVPN static network'){
		foreach my $key (keys %ccdnet) {
			if ($ccdnet{$key}[0] eq $name){
				my ($a,$b) = split (/\//,$ccdnet{$key}[1]);
				$b=&Network::convert_netmask2prefix($b) || ($b);
				return "$a/$b";
			}
		}
	}

	#check custom addresses
	if ($type eq 'Custom Host'){
		foreach my $key (keys %customhost) {
			if ($customhost{$key}[0] eq $name){
				my ($ip,$sub) = split("/",$customhost{$key}[2]);
				return $ip;
			}
		}
	}

	##check custom networks
	if ($type eq 'Custom Network'){
		foreach my $key (keys %customnetwork) {
			if($customnetwork{$key}[0] eq $name){
				return $customnetwork{$key}[1]."/".&Network::convert_netmask2prefix($customnetwork{$key}[2]) || $customnetwork{$key}[2];
			}
		}
	}

	#check standard networks
	if ($type eq 'Standard Network'){
		if ($name =~ /OpenVPN/i){
			my %ovpn=();
			&General::readhash("${General::swroot}/ovpn/settings",\%ovpn);
			return $ovpn{'DOVPN_SUBNET'};
		}
		if ($name eq 'GREEN'){
			my %hash=();
			&General::readhash("${General::swroot}/ethernet/settings",\%hash);
			return $hash{'GREEN_NETADDRESS'}."/".&Network::convert_netmask2prefix($hash{'GREEN_NETMASK'}) || $hash{'GREEN_NETMASK'};
		}
		if ($name eq 'BLUE'){
			my %hash=();
			&General::readhash("${General::swroot}/ethernet/settings",\%hash);
			return $hash{'BLUE_NETADDRESS'}."/".&Network::convert_netmask2prefix($hash{'BLUE_NETMASK'}) || $hash{'BLUE_NETMASK'};
		}
		if ($name eq 'ORANGE'){
			my %hash=();
			&General::readhash("${General::swroot}/ethernet/settings",\%hash);
			return $hash{'ORANGE_NETADDRESS'}."/".&Network::convert_netmask2prefix($hash{'ORANGE_NETMASK'}) || $hash{'ORANGE_NETMASK'};
		}
		if ($name eq "WGRW") {
			return $Wireguard::settings{'CLIENT_POOL'};
		}
		if ($name eq 'ALL'){
			return "0.0.0.0/0";
		}
		if ($name =~ /IPsec/i){
			my %hash=();
			&General::readhash("${General::swroot}/vpn/settings",\%hash);
			return $hash{'RW_NET'};
		}
		if ($name eq 'RED'){
			return "0.0.0.0/0";
		}
	}
}
sub decrease
{
	my $grp=$_[0];
	&General::readhasharray("$confignet", \%customnetwork);
	&General::readhasharray("$confighost", \%customhost);
	foreach my $key (sort keys %customgrp ){
		if ( ($customgrp{$key}[0] eq $grp) && ($customgrp{$key}[3] eq 'Custom Network')){
			foreach my $key1 (sort keys %customnetwork){
				if ($customnetwork{$key1}[0] eq $customgrp{$key}[2]){
					$customnetwork{$key1}[4]=$customnetwork{$key1}[4]-1;
					last;
				}
			}
		}

		if (($customgrp{$key}[0] eq $grp) && ($customgrp{$key}[3] eq 'Custom Host')){
			foreach my $key2 (sort keys %customhost){
				if ($customhost{$key2}[0] eq $customgrp{$key}[2]){
					$customhost{$key2}[4]=$customhost{$key2}[4]-1;
					last;
				}
			}

		}
	}
	&General::writehasharray("$confignet", \%customnetwork);
	&General::writehasharray("$confighost", \%customhost);
}
sub decreaseservice
{
	my $grp=$_[0];
	&General::readhasharray("$configsrv", \%customservice);
	&General::readhasharray("$configsrvgrp", \%customservicegrp);

	foreach my $key (sort keys %customservicegrp){
		if ($customservicegrp{$key}[0] eq $grp ){
			foreach my $key2 (sort keys %customservice){
				if ($customservice{$key2}[0] eq $customservicegrp{$key}[2]){
					$customservice{$key2}[4]--;
				}
			}
		}
	}
	&General::writehasharray("$configsrv", \%customservice);

}
sub changenameinfw
{
	my $old=shift;
	my $new=shift;
	my $fld=shift;
	my $type=shift;

	if ($type eq 'location'){
		$old="group:$old";
		$new="group:$new";
	}
	&General::readhasharray("$fwconfigfwd", \%fwfwd);
	&General::readhasharray("$fwconfiginp", \%fwinp);
	&General::readhasharray("$fwconfigout", \%fwout);
	#Rename group in Firewall-CONFIG
	foreach my $key1 (keys %fwfwd) {
		if($fwfwd{$key1}[$fld] eq $old){
			$fwfwd{$key1}[$fld]=$new;
		}
	}
	&General::writehasharray("$fwconfigfwd", \%fwfwd );
	#Rename group in Firewall-INPUT
	foreach my $key2 (keys %fwinp) {
		if($fwinp{$key2}[$fld] eq $old){
			$fwinp{$key2}[$fld]=$new;
		}
	}
	&General::writehasharray("$fwconfiginp", \%fwinp );
	#Rename group in Firewall-OUTGOING
	foreach my $key3 (keys %fwout) {
		if($fwout{$key3}[$fld] eq $old){
			$fwout{$key3}[$fld]=$new;
		}
	}
	&General::writehasharray("$fwconfigout", \%fwout );
}
sub checkports
{

	my %hash=%{(shift)};
	#check empty fields
	if ($fwhostsettings{'SRV_NAME'} eq '' ){
		$errormessage=_('Empty name.');
		&UI::Validate::mark("SRV_NAME");
	}
	if ($fwhostsettings{'SRV_PORT'} eq '' && $fwhostsettings{'PROT'} ne 'ICMP'){
		$errormessage=_('Port is empty');
		&UI::Validate::mark("SRV_PORT");
	}
	#check valid name
	if (! &validhostname($fwhostsettings{'SRV_NAME'})){
		$errormessage="<br>"._('Invalid name. Allowed characters: Upper- and lowercase letters, digits, space and dash.');
		&UI::Validate::mark("SRV_NAME");
	}
	#change dashes with :
	$fwhostsettings{'SRV_PORT'}=~ tr/-/:/;

	if ($fwhostsettings{'SRV_PORT'} eq "*") {
		$fwhostsettings{'SRV_PORT'} = "1:65535";
	}
	if ($fwhostsettings{'SRV_PORT'} =~ /^(\D)\:(\d+)$/) {
		$fwhostsettings{'SRV_PORT'} = "1:$2";
	}
	if ($fwhostsettings{'SRV_PORT'} =~ /^(\d+)\:(\D)$/) {
		$fwhostsettings{'SRV_PORT'} = "$1:65535";
	}
	if($fwhostsettings{'PROT'} ne 'ICMP'){
		if (my $error = &General::validportrange($fwhostsettings{'SRV_PORT'}, 'src')) { $errormessage .= "<br>$error"; &UI::Validate::mark("SRV_PORT"); }
	}else{
		#ICMP has no ports
		$fwhostsettings{'SRV_PORT'} = '';
	}
	#check protocol
	$errormessage .= "<br>$_" foreach (&UI::Validate::check(\%fwhostsettings, $servicerules));
	#check ICMP type
	if ($fwhostsettings{'PROT'} eq 'ICMP' && $fwhostsettings{'ICMP_TYPES'} ne 'All ICMP-Types'){
		my %types=();
		&General::readhasharray("${General::swroot}/fwhosts/icmp-types", \%types);
		if (!grep { "$types{$_}[0] ($types{$_}[1])" eq $fwhostsettings{'ICMP_TYPES'} } keys %types){
			$errormessage .= "<br>"._('Invalid Input');
			&UI::Validate::mark("ICMP_TYPES");
		}
	}
	# a new service has to have a different name
	foreach my $key (keys %hash){
		if ($hash{$key}[0] eq $fwhostsettings{'SRV_NAME'}){
			$errormessage = "<br>"._('A service with the same name already exists');
			&UI::Validate::mark("SRV_NAME");
			last;
		}
	}
	return $errormessage;
}
sub validmember
{
	# Checks if a network or host that is added to a group exists
	my $type = shift;
	my $value = shift;
	my %hash = ();

	if ($type eq 'Standard Network') {
		my %networks = ();
		&General::setup_default_networks(\%networks);
		return grep { $networks{$_}{'NAME'} eq $value } keys %networks;

	} elsif ($type eq 'Custom Network') {
		&General::readhasharray($confignet, \%hash);
		return grep { $hash{$_}[0] eq $value } keys %hash;

	} elsif ($type eq 'Custom Host') {
		&General::readhasharray($confighost, \%hash);
		return grep { $hash{$_}[0] eq $value } keys %hash;

	} elsif ($type eq 'wg_peer') {
		my $peer = &Wireguard::get_peer_by_name($value);
		return defined $peer;

	} elsif ($type eq 'OpenVPN static network') {
		&General::readhasharray($configccdnet, \%hash);
		return grep { $hash{$_}[0] eq $value } keys %hash;

	} elsif ($type eq 'OpenVPN static host') {
		&General::readhasharray($configccdhost, \%hash);
		return grep { $hash{$_}[1] eq $value && $hash{$_}[33] ne '' } keys %hash;

	} elsif ($type eq 'OpenVPN N-2-N') {
		&General::readhasharray($configccdhost, \%hash);
		return grep { $hash{$_}[1] eq $value && $hash{$_}[3] eq 'net' } keys %hash;

	} elsif ($type eq 'IpSec Host') {
		&General::readhasharray($configipsec, \%hash);
		return grep { $hash{$_}[1] eq $value && $hash{$_}[3] eq 'host' } keys %hash;

	} elsif ($type eq 'IpSec Network') {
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
sub validhostname
{
	# Checks a hostname against RFC1035
        my $hostname = $_[0];

	# Each part should be at least two characters in length
	# but no more than 63 characters
	if (length ($hostname) < 1 || length ($hostname) > 63) {
		return 0;}
	# Only valid characters are a-z, A-Z, 0-9 and -
	if ($hostname !~ /^[a-zA-ZäöüÖÄÜ0-9-_.;()\/ ]*\z/) {
		return 0;}
	# First character can only be a letter or a digit
	if (substr ($hostname, 0, 1) !~ /^[a-zA-ZöäüÖÄÜ0-9]*\z/) {
		return 0;}
	# Last character can only be a letter or a digit
	if (substr ($hostname, -1, 1) !~ /^[a-zA-ZöäüÖÄÜ0-9()]*\z/) {
		return 0;}
	return 1;
}
&Header::closepage();
