#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2014  IPFire Team  <alexander.marx@ipfire.org>                #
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


use Time::Local;
use File::Find;
use File::Path;
use GD::Graph::area;
use GD::Graph::bars;
use LWP::UserAgent;
use POSIX;
use locale;
use UI::Form;
use UI::Table;

# enable only the following on debugging purpose
#use warnings;
#use CGI::Carp 'fatalsToBrowser';

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";
require "${General::swroot}/accounting/acct-lib.pl";

unless (-e "${General::swroot}/accounting/settings.conf")	{ open(FILE, ">>${General::swroot}/accounting/settings.conf"); close(FILE); }

my $settingsfile="${General::swroot}/accounting/settings.conf";
my $proxyenabled="${General::swroot}/proxy/enable";
my $logopath="/srv/web/ipfire/html/accounting/logo";

# The name of a billing group is a directory name for its logo and its bills
my $groupname = qr/\A[^\/\x00-\x1f.][^\/\x00-\x1f]*\z/;
my %settings=();
my %mainsettings;
my %cgiparams=();
my ($sec,$min,$hour,$mday,$mon,$year,$wday,$ydat,$isdst)=localtime();
my $dbh;
my %checked=();
my $errormessage='';
my @ips;
my $count=0;
my $col;
my $proxlog=_('STOPPED');
my $proxsrv=_('STOPPED');
my $mailfile="${General::swroot}/dma/mail.conf";

&Header::getcgihash(\%cgiparams);
&General::readhash("${General::swroot}/main/settings", \%mainsettings);
&General::readhash("$settingsfile", \%settings) if(-f $settingsfile);

if ( -f $mailfile){
	&General::readhash($mailfile, \%mail);
}

#Find out which lang is set (used later to set decimal separator correctly)
my $uplang=uc($mainsettings{'LANGUAGE'});
setlocale LC_NUMERIC,"$mainsettings{'LANGUAGE'}_$uplang";

if ($cgiparams{'BILLVIEW'} eq "show"){
	# Only send bills that are in the database (and never any other files)
	my ($bill) = grep { $_->[0] eq $cgiparams{'no'} } @{ &ACCT::getbills($cgiparams{'grp'}) };
	die "Unknown bill\n" unless ($bill);

	my (undef, $path, $name) = @$bill;
	my $file = "$path/$name";

	open(my $fh, "<", $file) or die "Unable to open $file: $!";
	binmode($fh);
	my @fileholder = <$fh>;
	close($fh);

	# The name must not end the header
	$name =~ s/["\\\r\n]//g;

	print "Content-Type:application/pdf\n";
	my @fileinfo = stat($file);
	print "Content-Length:$fileinfo[7]\n";
	print "Content-Disposition:attachment;filename=\"$name\"\n\n";
	binmode(STDOUT);
	print @fileholder;
	exit (0);
}
if ($cgiparams{'BILLACTION'} eq "open_preview"){ 
	#Generate preview Bill
	my $rggrp=$cgiparams{'txt_billgroup'};
	my $address_cust = &ACCT::getTaAddress($rggrp,'CUST');
	my $address_host = &ACCT::getTaAddress($rggrp,'HOST');
	my $billpos		= &ACCT::getextrabillpos($rggrp);
	my $mwst=$settings{'MWST'};
	my $cur = $settings{'CURRENCY'};
	my @now = localtime(time);
	$now[5] = $now[5] + 1900;
	my $actmonth = $now[4]+1;
	my $actyear  = $now[5];
	my ($from,$till)=&ACCT::getmonth($actmonth,$actyear);
	my @billar = &ACCT::GetTaValues($from,$till,$rggrp);
	my $tempfile=&ACCT::pdf2(\@billar,$actmonth,$actyear,$mwst,$address_cust,$address_host,$billpos,$rggrp,$cur,"on");
	#Show PDF preview
	open(DLFILE, "<$tempfile") or die "Unable to open tmp.pdf: $!";
	my @fileholder = <DLFILE>;
	print "Content-Type:application/pdf\n";
	my @fileinfo = stat($tempfile);
	print "Content-Length:$fileinfo[7]\n";
	print "Content-Disposition:attachment;filename='tmp.pdf';\n\n";
	print @fileholder;
	unlink ($tempfile);
	exit (0);
}

&Header::showhttpheaders();

if ($cgiparams{'ACTION'} eq _('Configuration')){ #ConfigButton from Menu
	&configsite;
}
if ($cgiparams{'ACTION'} eq _('Address Management')){ #AddressmgmntButton from Menu
	&addressmgmnt;
}
if ($cgiparams{'ACTION'} eq _('Billing Groups')){ #BillgroupButton from Menu
	&billgroupsite;
}
if ($cgiparams{'ACTION'} eq _('Maintenance')){ #MaintenanceButton from Menu
	&expertsite;
}
if ($cgiparams{'ACTION'} eq _('Save')){ #SaveButton on configsite
	my @val=split('\r\n',$cgiparams{'txt_skipurls'});
	my $skipurls;
	foreach my $line (@val){
		$skipurls.="|".$line;
	}
	$skipurls=$skipurls."|";
	$skipurls=~ s/\|\|/\|/g;
	my @txt=split('\r\n',$cgiparams{'txt_mailtxt'});
	my $mailtxt;
	foreach my $txt (@txt){
		$mailtxt.="|".$txt;
	}
	#Check fields
	if ($cgiparams{'USEMAIL'} eq 'on'){
		$errormessage=&checkmailsettings;
	}elsif($cgiparams{'USEMAIL'} ne 'on'){
		$cgiparams{'txt_mailsender'}='';
		$cgiparams{'txt_mailsubject'}='';
		$mailtxt='';
	}
	if(!$errormessage){
		open (TXT, ">$settingsfile") or die("Die Datei konnte nicht geöffnet werden: $!\n");
		close TXT;
		$settings{'LOG'}		= $cgiparams{'logging'};
		$settings{'EXPERT'}		= $cgiparams{'expert'};
		$settings{'MULTIUSER'}	= $cgiparams{'multiuser'};
		$settings{'MWST'}		= $cgiparams{'txt_mwst'};
		$settings{'CURRENCY'}	= $cgiparams{'txt_currency'};
		$settings{'SKIPURLS'}	= $skipurls;
		$settings{'USEMAIL'}	= $cgiparams{'USEMAIL'};
		$settings{'MAILSENDER'}	= $cgiparams{'txt_mailsender'};
		$settings{'MAILSUB'}	= $cgiparams{'txt_mailsubject'};
		$settings{'MAILTXT'}	= $mailtxt;
		&General::writehash("$settingsfile", \%settings);
	}else{
		$cgiparams{'update'}='on';
		&configsite;
	}
}
if ($cgiparams{'ACTION'} eq _('Show')){ #If special month and year is given on mainsite
	&mainsite($cgiparams{'month'},$cgiparams{'year'});
	exit 0;
}
if ($cgiparams{'ACTION'} eq _('Execute')){ #Maintenance function 
	&ACCT::logger($settings{'LOG'},"Clear DB (all data) committed).\n");
	&ACCT::cleardbtraf;
	&expertsite;
}
if ($cgiparams{'ACTION2'} eq _('Execute')){ #Maintenance function 
	&ACCT::logger($settings{'LOG'},"Clear DB (only traffic data) committed).\n");
	&ACCT::cleardb;
	&expertsite;
}
if ($cgiparams{'ACTION1'} eq _('Execute')){ #Maintenance Function
	#Get Timestamp
	my ($a,$b)=&ACCT::getmonth($cgiparams{'expmonth'},$cgiparams{'expyear'});
	&ACCT::delbefore(($a-1));
	&expertsite;
}
if ($cgiparams{'ACTION'} eq "viewgraph"){ #Graph icon on hosttable (viewhosttable)
	&graphsite($cgiparams{'month'},$cgiparams{'year'},$cgiparams{'host'});
}
if ($cgiparams{'ACTION1'} eq _('Save')){ #SaveButton when adding Address
	$errormessage=&checkaddress;
	
	if ($errormessage){
		&addressmgmnt($errormessage);
	}else{
		&ACCT::writeaddr(
					$cgiparams{'txt_company'},
					$cgiparams{'rdo_companytype'},
					$cgiparams{'txt_name1'},
					$cgiparams{'txt_str'},
					$cgiparams{'txt_str_nr'},
					$cgiparams{'txt_plz'},
					$cgiparams{'txt_city'},
					$cgiparams{'txt_bank'},
					$cgiparams{'txt_iban'},
					$cgiparams{'txt_bic'},
					$cgiparams{'txt_blz'},
					$cgiparams{'txt_kto'},
					$cgiparams{'txt_email'},
					$cgiparams{'txt_inet'},
					$cgiparams{'txt_hrb'},
					$cgiparams{'txt_ustid'},
					$cgiparams{'txt_tel'},
					$cgiparams{'txt_fax'},
					);
		&ACCT::logger($settings{'LOG'},"Created new address $cgiparams{'txt_company'} as $cgiparams{'rdo_companytype'}.\n");
		%cgiparams=();
	}
	&addressmgmnt;
}
if ($cgiparams{'ACTION'} eq "edit_addr"){ #Pencil icon in Address overwiev on Addressmgmnt site
	$cgiparams{'update'} = 'on';
	$cgiparams{'oldcompname'}=$cgiparams{'txt_company'};
	&addressmgmnt;
}
if ($cgiparams{'ACTION'} eq _('Update')){ #UpdateButton when editing Address
	$cgiparams{'update'} = 'on';
	$errormessage=&checkaddress;
	if ($errormessage){
		&addressmgmnt($errormessage);
	}else{
		&ACCT::updateaddr(
					$cgiparams{'rdo_companytype'},
					$cgiparams{'txt_company'},
					$cgiparams{'txt_name1'},
					$cgiparams{'txt_str'},
					$cgiparams{'txt_str_nr'},
					$cgiparams{'txt_plz'},
					$cgiparams{'txt_city'},
					$cgiparams{'txt_bank'},
					$cgiparams{'txt_iban'},
					$cgiparams{'txt_bic'},
					$cgiparams{'txt_blz'},
					$cgiparams{'txt_kto'},
					$cgiparams{'txt_email'},
					$cgiparams{'txt_inet'},
					$cgiparams{'txt_hrb'},
					$cgiparams{'txt_ustid'},
					$cgiparams{'txt_tel'},
					$cgiparams{'txt_fax'},
					$cgiparams{'oldcompname'}
					);
		my $res=&ACCT::getbillgroups;
		foreach my $line (@$res){
			my($name,$host,$cust)=@$line;
			if($host eq $cgiparams{'oldcompname'}){
				&ACCT::updatebillgrouphost($cgiparams{'oldcompname'},$cgiparams{'txt_company'});
			}elsif ($cust eq $cgiparams{'oldcompname'}){
				&ACCT::updatebillgroupcust($cgiparams{'oldcompname'},$cgiparams{'txt_company'});
			}
		}
		
		&ACCT::logger($settings{'LOG'},"Edited address $cgiparams{'oldcompname'}.\n");
		%cgiparams=();
	}
	&addressmgmnt;
}
if ($cgiparams{'ACTION'} eq "del_addr"){ #Trash icon in Address overview on Addressmgmnt site
	my $res=&ACCT::checkbillgrp;
	foreach my $line (@$res){
		my ($grp,$host,$cust) = @$line;
		if ($cgiparams{'txt_company'} eq $host){
			$errormessage="@{[ _('Address cannot be deleted. It is defined as provider in a Bill group - Bill group') ]} @{[ &Header::escape($grp) ]}";
		}
		if ($cgiparams{'txt_company'} eq $cust){
			$errormessage="@{[ _('Address cannot be deleted. It is defined as customer in a Bill group - Bill group') ]} @{[ &Header::escape($grp) ]}";
		}
	}
	if (! $errormessage){
		&ACCT::deladdr($cgiparams{'txt_company'});
		&ACCT::logger($settings{'LOG'},"Deleted address $cgiparams{'txt_company'}.\n");
	}
	$cgiparams{'txt_company'}='';
	&addressmgmnt;
}
if ($cgiparams{'BILLACTION'} eq _('Save')){ #SaveButton when adding BillingGroups
	#check if a group with the same name already exists in DB
	my $res=&ACCT::getbillgroups;
	foreach my $row (@$res) {
		my ($group)=@$row;
		if ($group eq $cgiparams{'txt_billgroup'}){
			$errormessage.="@{[ _('A billing group with this name already exists') ]}<br>";
		}
	}
	#Check if a selected user is in another group already
	if ($settings{'MULTIUSER'} ne 'on'){
		#split hosts into array
		my @user=split(/\|/,$cgiparams{'sel_hosts'});
		my $res=&ACCT::checkusergrp;
		foreach my $val (@$res){
			my ($grp,$usr)=@$val;
			foreach my $wanted (@user){
				if($usr eq $wanted){
					$errormessage.="@{[ sprintf(_('%s is already in group %s'), &Header::escape($usr), &Header::escape($grp)) ]}<br>";
				}
			}
		}
	}
	#validate namefield
	if(!&validtextfield($cgiparams{'txt_billgroup'}) || $cgiparams{'txt_billgroup'} !~ $groupname){
		$errormessage.="@{[ sprintf(_('Invalid value for %s'), _('Name')) ]}<br>";
	}
	#FIXME: Validate CENT amount (num with .)
	#if used colon, replace with .
	$cgiparams{'txt_cent'} =~ tr/,/./;
	if(!&validnumfield($cgiparams{'txt_cent'})){
		$errormessage.="@{[ sprintf(_('Invalid value for %s'), _('Price/MB (e.g. 0.003)')) ]}<br>";
	}
	#fill array
	my @ips=split (/\|/,$cgiparams{'sel_hosts'});

	#Check if we use extra bill positions
	if($cgiparams{'txt_amount'} || $cgiparams{'txt_name'}|| $cgiparams{'txt_price'}){
		if (!$cgiparams{'txt_amount'} || !$cgiparams{'txt_name'} || !$cgiparams{'txt_price'}){
			$errormessage.="@{[ _('You have to fill in all fields for fixed bill positions') ]}<br>";
		}
		#check all fields
		if (!$errormessage){
			if(! &validnumfield($cgiparams{'txt_amount'})){
				$errormessage.="@{[ sprintf(_('Invalid value for %s'), _('Amount')) ]}<br>";
			}elsif(! &validtextfield($cgiparams{'txt_name'})){
				$errormessage.="@{[ sprintf(_('Invalid value for %s'), _('Description')) ]}<br>";
			}elsif(! &validnumfield($cgiparams{'txt_price'})){
				$errormessage.="@{[ sprintf(_('Invalid value for %s'), _('Unit Price')) ]}<br>";
			}
		}
	}

	if ($errormessage){
		&billgroupsite($errormessage);
	}else{
		#check if we use extra positions
		if ($cgiparams{'txt_amount'}){
			&ACCT::savebillpos(
						$cgiparams{'txt_posbillgroup'},
						$cgiparams{'txt_amount'},
						$cgiparams{'txt_name'},
						$cgiparams{'txt_price'});
			&ACCT::logger($settings{'LOG'},"Saved new fixed billposition $cgiparams{'txt_name'} into billgroup $cgiparams{'txt_posbillgroup'} .\n");
		}
		
		#save new group
		&ACCT::savebillgroup(
					$cgiparams{'txt_billgroup'},
					$cgiparams{'txt_billtext1'},
					$cgiparams{'dd_host'},
					$cgiparams{'dd_cust'},
					$cgiparams{'txt_cent'},
					\@ips);
		&ACCT::logger($settings{'LOG'},"Saved new billgroup $cgiparams{'txt_billgroup'}.\n");
		%cgiparams=();
	}
	&billgroupsite;
}
if ($cgiparams{'BILLACTION'} eq _('Update')){ #UpdateButton when editing BillingGroups


	my $filename=$cgiparams{'uploaded_file'};

	#The logo is stored in the directory of an existing billing group
	if($filename && (($cgiparams{'logo_grp'} !~ $groupname) || !grep { $_->[0] eq $cgiparams{'logo_grp'} } @{ &ACCT::getbillgroups })){
		$errormessage.="@{[ sprintf(_('Invalid value for %s'), _('Name')) ]}<br>";
		$filename="";
	}
	if($filename){
		#First check if logo dir exists
		if (! -d "$logopath/$cgiparams{'logo_grp'}"){
			mkpath("$logopath/$cgiparams{'logo_grp'}",0,01777);
		}
		#Save File
		my ($filehandle) = CGI::upload('uploaded_file');
		open (UPLOADFILE, ">$logopath/$cgiparams{'logo_grp'}/logo.png");
		binmode $filehandle;
		while ( <$filehandle> ) {
			print UPLOADFILE;
		}
		close (UPLOADFILE);

		#Check dimensions of uploaded file
		open (PNG , "<$logopath/$cgiparams{'logo_grp'}/logo.png") ;
		local $/;
		my $PNG1=<PNG> ;
		close(PNG) ;
		my ($width,$height)=&ACCT::pngsize($PNG1) ;

		if (! &validnumfield($width)){
			$errormessage.="@{[ _('Invalid PNG File') ]}<br>";
			unlink("$logopath/$cgiparams{'logo_grp'}/logo.png");
		}elsif($width > 400 || $height > 150){
			$errormessage.="@{[ _('Invalid PNG Size') ]} width: $width   height: $height<br>";
			unlink("$logopath/$cgiparams{'logo_grp'}/logo.png");
		}

	}
	#Check if a group with the same name already exists in DB
	my $res=&ACCT::getbillgroups;
	foreach my $row (@$res) {
		my ($group)=@$row;
		if (($group eq $cgiparams{'txt_billgroup'}) && ($cgiparams{'oldname'} ne $cgiparams{'txt_billgroup'})){
			$errormessage.="@{[ _('A billing group with this name already exists') ]}<br>";
		}
	}
	#Check if a selected user is in another group already
	if ($settings{'MULTIUSER'} ne 'on'){
		#split hosts into array
		my @user=split(/\|/,$cgiparams{'sel_hosts'});
		my $res=&ACCT::checkusergrp;
		foreach my $val (@$res){
			my ($grp,$usr)=@$val;
			foreach my $wanted (@user){
				if($usr eq $wanted && $grp ne $cgiparams{'txt_billgroup'}){
					$errormessage.="@{[ sprintf(_('%s is already in group %s'), &Header::escape($usr), &Header::escape($grp)) ]}<br>";
				}
			}
		}
	}
	#Validate namefield
	if(!&validtextfield($cgiparams{'txt_billgroup'}) || $cgiparams{'txt_billgroup'} !~ $groupname){
		$errormessage.="@{[ sprintf(_('Invalid value for %s'), _('Name')) ]}<br>";
	}
	#The old name is used for the directories that are renamed
	if($cgiparams{'oldname'} ne $cgiparams{'txt_billgroup'} && $cgiparams{'oldname'} !~ $groupname){
		$errormessage.="@{[ sprintf(_('Invalid value for %s'), _('Name')) ]}<br>";
	}
	#Validate CENT amount (num with .)
	#if used colon, replace with .
	$cgiparams{'txt_cent'} =~ tr/,/./;
	if(!&validnumfield($cgiparams{'txt_cent'})){
		$errormessage.="@{[ sprintf(_('Invalid value for %s'), _('Price/MB (e.g. 0.003)')) ]}<br>";
	}

	#Fill array
	my @ips=split ( /\|/,$cgiparams{'sel_hosts'});

	#Check if we use extra bill positions
	if($cgiparams{'txt_amount'} || $cgiparams{'txt_name'}|| $cgiparams{'txt_price'}){
		if (!$cgiparams{'txt_amount'} || !$cgiparams{'txt_name'} || !$cgiparams{'txt_price'}){
			$errormessage.="@{[ _('You have to fill in all fields for fixed bill positions') ]}<br>";
		}
		#Check all fields
		if (!$errormessage){
			if(! &validnumfield($cgiparams{'txt_amount'})){
				$errormessage.="@{[ sprintf(_('Invalid value for %s'), _('Amount')) ]}<br>";
			}elsif(! &validtextfield($cgiparams{'txt_name'})){
				$errormessage.="@{[ sprintf(_('Invalid value for %s'), _('Description')) ]}<br>";
			}elsif(! &validnumfield($cgiparams{'txt_price'})){
				$errormessage.="@{[ sprintf(_('Invalid value for %s'), _('Unit Price')) ]}<br>";
			}
		}
	}
	#Check if we added some CC mail recipients
	if($cgiparams{'txt_ccmail'}){
		$cgiparams{'txt_ccmail'}=~ s/ //g;
		#Split line into single addresses and check each one
		my @ccaddr = split(",",$cgiparams{'txt_ccmail'});
		foreach my $cc (@ccaddr){
			if (! &General::validemail($cc)){
				$errormessage.="@{[ sprintf(_('Invalid value for %s'), _('Email CC-Addresses')) ]} @{[ &Header::escape($cc) ]}<br>";
			}
		}
	}
	if ($errormessage){
		$cgiparams{'update'} = 'on';
		&billgroupsite();
	}else{
		#update fixedbillpositions if defined
		if ($cgiparams{'oldname'} ne $cgiparams{'txt_billgroup'}){
			&ACCT::updatebillpos($cgiparams{'oldname'},$cgiparams{'txt_billgroup'});
		}
		#Check if we use extra positions
		if ($cgiparams{'txt_amount'}){
			&ACCT::savebillpos(
						$cgiparams{'txt_billgroup'},
						$cgiparams{'txt_amount'},
						$cgiparams{'txt_name'},
						$cgiparams{'txt_price'});
		}
		#Check if we have NEW cc Mails
		if($cgiparams{'txt_ccmail'} ne $cgiparams{'oldccmail'}){
			&ACCT::updateccaddr($cgiparams{'txt_ccmail'},$cgiparams{'dd_cust'});
		}
		&ACCT::deletebillgroup($cgiparams{'oldname'}); 
		&ACCT::savebillgroup(
					$cgiparams{'txt_billgroup'},
					$cgiparams{'txt_billtext1'},
					$cgiparams{'dd_host'},
					$cgiparams{'dd_cust'},
					$cgiparams{'txt_cent'},
					\@ips);
		%cgiparams=();
	}
	&billgroupsite;
}
if ($cgiparams{'BILLACTION'} eq "edit_billgroup"){ #Pencil icon in Billgroup table
	$cgiparams{'update'} = 'on';
	&billgroupsite;
}
if ($cgiparams{'BILLACTION'} eq "delete_billgroup"){ #Trash icon in Billgroup table
	&deletefiles($cgiparams{'txt_billgroup'});
	&ACCT::delbillpos($cgiparams{'txt_billgroup'});
	&ACCT::deletebillgroup($cgiparams{'txt_billgroup'});
	&ACCT::logger($settings{'LOG'},"Deleted billgroup $cgiparams{'txt_billgroup'}.\n");
	&billgroupsite;
}
if ($cgiparams{'BILLACTION'} eq "open_billgroup"){ #Folder icon on billgrouptable (viewtablebillgroup)
	&billoverview($cgiparams{'txt_billgroup'});
}
if ($cgiparams{'BILLPOS'} eq "delpos"){ #Trash icon in Billpos table
	$cgiparams{'update'} = 'on';
	&ACCT::delbillpos_single($cgiparams{'txt_billpos'},$cgiparams{'txt_billgroup'});
	&ACCT::logger($settings{'LOG'},"Deleted fixed billposition  $cgiparams{'txt_billpos'} from billgroup $cgiparams{'txt_billgroup'}.\n");
	&billgroupsite;
}
if ($cgiparams{'BILLPOS'} eq _('Save')){ #Savebutton in Billpos table
	$cgiparams{'update'}='on';
	#Check if we use extra bill positions
	if($cgiparams{'txt_amount'} || $cgiparams{'txt_name'}|| $cgiparams{'txt_price'}){
		if (!$cgiparams{'txt_amount'} || !$cgiparams{'txt_name'} || !$cgiparams{'txt_price'}){
			$errormessage.="@{[ _('You have to fill in all fields for fixed bill positions') ]}<br>";
		}
		#check all fields
		if (!$errormessage){
			#if used colon, replace with .
			$cgiparams{'txt_price'} =~ tr/,/./;
			if(! &validnumfield($cgiparams{'txt_amount'})){
				$errormessage.="@{[ sprintf(_('Invalid value for %s'), _('Amount')) ]}<br>";
			}elsif(! &validtextfield($cgiparams{'txt_name'})){
				$errormessage.="@{[ sprintf(_('Invalid value for %s'), _('Description')) ]}<br>";
			}elsif(! &validnumfield($cgiparams{'txt_price'})){
				$errormessage.="@{[ sprintf(_('Invalid value for %s'), _('Unit Price')) ]}<br>";
			}
		}
	}
	if ($errormessage){
		&billgroupsite($errormessage);
	}else{
		#check if we use extra positions
		if ($cgiparams{'txt_amount'}){
			&ACCT::savebillpos(
						$cgiparams{'txt_billgroup'},
						$cgiparams{'txt_amount'},
						$cgiparams{'txt_name'},
						$cgiparams{'txt_price'});
		}
		&ACCT::logger($settings{'LOG'},"Added fixed billposition  $cgiparams{'txt_amount'} $cgiparams{'txt_name'} with price $cgiparams{'txt_price'} to billgroup $cgiparams{'txt_billgroup'}.\n");
	}
	%cgiparams=();
	&billgroupsite;
}


#Check if we already have settings
if ( -z $settingsfile){
	&configsite;
}else{
	&mainsite(($mon+1),($year+1900));
	exit 0;
}

sub configsite{
	my $proxymessage='';
	my $blockactivation='';
	#If update set fieldvalues new
	if($cgiparams{'update'} eq 'on'){
		$settings{'USEMAIL'} = 'on';
		$settings{'MAILSUB'} = $cgiparams{'txt_mailsubject'};
		$settings{'MAILTXT'} = $cgiparams{'txt_mailtxt'};
	}
	#Open site
	&Header::openpage(_('Proxy Accounting Settings'), 1, '');
	&error;
	&Header::openbox('100%', 'left', _('Configuration'));

	$settings{'SKIPURLS'} =~ tr/|/\r\n/;
	$settings{'MAILTXT'} =~ tr/|/\r\n/;

	my $form = UI::Form->new();

	$form->checkbox("logging", _('Activate Logging (/var/log/accounting.log)'), checked => ($settings{'LOG'} eq 'on'));
	$form->checkbox("expert", _('Activate Maintenance Area'), checked => ($settings{'EXPERT'} eq 'on'));
	$form->checkbox("multiuser", _('User can be in multiple groups'), checked => ($settings{'MULTIUSER'} eq 'on'));
	$form->text("txt_mwst", _('Tax Rate'), value => $settings{'MWST'});
	$form->text("txt_currency", _('Currency (EUR,USD)'), value => $settings{'CURRENCY'});
	$form->textarea("txt_skipurls", _('Skip these URLs (Intranet)'), value => $settings{'SKIPURLS'}, cols => 20, rows => 6);

	if ($mail{'USEMAIL'} eq 'on'){
		if (!$settings{'MAILSENDER'}){
			$settings{'MAILSENDER'} = $mail{'SENDER'};
		}

		$form->checkbox("USEMAIL", _('Send Bills via Mail'), id => "accounting-usemail", checked => ($settings{'USEMAIL'} eq 'on'));
	}

	# The settings for mails are only shown when bills are sent by mail
	my $hidden = ($mail{'USEMAIL'} eq 'on' && $settings{'USEMAIL'} eq 'on') ? "" : " class='is-hidden'";
	$form->html("<div id='accounting-mail'$hidden>");
	$form->text("txt_mailsender", _('Email Sender'), value => $settings{'MAILSENDER'});
	$form->text("txt_mailsubject", _('Subject'), value => $settings{'MAILSUB'});
	$form->textarea("txt_mailtxt", _('Text for Bill Mail'), value => $settings{'MAILTXT'}, cols => 34, rows => 6);
	$form->html("</div>");

	$form->submit(_('Save'));

	print $form->render();

	&Header::closebox();
#BackButton
	print UI::Form::button_bar({ label => _('Back') });
	&Header::closepage();
	exit 0;
}

sub deletefiles{
	my $grp=shift;
	#Never delete anything outside of the directories of the groups
	return unless ($grp =~ $groupname);
	rmtree ("$logopath/$grp");
	rmtree ("${General::swroot}/accounting/bill/$grp");
}

sub mainsite{
	my $mon=$_[0];
	my $year=$_[1];
	if ($_[0]){$mon=$_[0];}
	&Header::openpage(_('Proxy Accounting'), 1, '');
	&checkproxy;
	&statusbox;
	&menu;
	&viewtablehosts(($mon),$year);
	&Header::closepage();
}

sub expertsite{
	&Header::openpage(_('Maintenance'), 1, '');

	#Get size of Databasefile
	my $sizedb= -s "/var/ipfire/accounting/acct.db";
	$sizedb = &General::format_bytes($sizedb);
	#Get size of Directory, where all bills are stored
	my $sizerrd = 0;
	find(sub { $sizerrd += -s if -f $_ }, "${General::swroot}/accounting/bill");
	$sizerrd = &General::format_bytes($sizerrd);

	&ACCT::connectdb;
	#Get latest and earliest entry of DB
	my  ($min,$max) = &ACCT::getminmax;
	$min=&getdate($min);
	$max=&getdate($max);
	#Print status table
	&Header::openbox('100%', 'left', _('Status'));

	my $status = UI::Table->new(
		columns => [
			{ title => _('Name'),  align => "left" },
			{ title => _('Value'), align => "left" },
		],
	);

	$status->add_row([ _('Database Size'), $sizedb ]);
	$status->add_row([ _('Size of Bill Directory'), $sizerrd ]);
	$status->add_row([ _('Fist DB Entry'), $min ]);
	$status->add_row([ _('Last DB Entry'), $max ]);

	print $status->render();

	&Header::closebox();
	#print Database maintenance table
	&Header::openbox('100%', 'left', _('Database Maintenance'));

	my $months = join("", map { "<option>$_</option>" } (1 .. 12));
	my $years  = join("", map { "<option>$_</option>" } (2014 .. ($year + 1900)));

	my $tasks = UI::Table->new(
		columns => [
			{ title => _('Task') },
			{ title => _('Parameter'), html => 1 },
			{ title => _('Action'),    html => 1 },
		],
	);

	$tasks->add_row([ _('Erase Database (all data)'), "",
		"<input type='submit' name='ACTION2' value='@{[ &Header::escape(_('Execute')) ]}'>" ]);
	$tasks->add_row([ _('Erase Database (only traffic data)'), "",
		"<input type='submit' name='ACTION' value='@{[ &Header::escape(_('Execute')) ]}'>" ]);
	$tasks->add_row([ _('Delete All Entries Before') . " (ACCT,ACCT_HIST)",
		"<select name='expmonth'>$months</select><select name='expyear'>$years</select>",
		"<input type='submit' name='ACTION1' value='@{[ &Header::escape(_('Execute')) ]}'>" ]);

	print "<form method='post' action='$ENV{'SCRIPT_NAME'}'>@{[ &Header::csrf_field() ]}\n";
	print $tasks->render();
	print "</form>\n";

	&Header::closebox();
#BackButton
	print UI::Form::button_bar({ label => _('Back') });


	&Header::closepage();
	&ACCT::closedb;
	exit 0;
}

sub getdate{
	#GET  : Timestamp in seconds since 1.1.1970
	#GIVES: Date in Format dd.mm.yyyy HH:MM:SS 
	my $val = $_[0];
	my $y=sprintf("%02d",(localtime($val))[5]-100);
	my $Y=sprintf("%04d",(localtime($val))[5]+1900);
	my $m=sprintf("%02d",(localtime($val))[4]+1);
	my $d=sprintf("%02d",(localtime($val))[3]);
	my $H=sprintf("%02d",(localtime($val))[2]);
	my $M=sprintf("%02d",(localtime($val))[1]);
	my $S=sprintf("%02d",(localtime($val))[0]);
	
	return "$d.$m.$Y $H:$M:$S";
}

sub menu{
	my @buttons = (
		{ label => _('Configuration') },
		{ label => _('Address Management') },
		{ label => _('Billing Groups') },
	);

	if ($settings{'EXPERT'} eq 'on'){
		push(@buttons, { label => _('Maintenance') });
	}

	&Header::openbox('100%', 'left', _('Menu'));
	print UI::Form::button_bar(@buttons);
	&Header::closebox();
}

sub graphsite{
	my $grmon=$_[0];
	my $gryear=$_[1];
	my $grhost=$_[2];

	&Header::openpage("@{[ _('Host Details') ]} @{[ &Header::escape($grhost) ]}", 1, '');

	&generatemonthgraph($grmon,$gryear,$grhost);

	&Header::closepage();
	exit 0;
}

sub generatemonthgraph{
	my $grmon=$_[0];
	my $gryear=$_[1];
	my $grhost=$_[2];
	my ($from,$till) = &ACCT::getmonth($grmon,$gryear);
	my @values=();
	my $sth;
	my $cnt=0;
	#If we want to show Data from within last 2 months, get DATA from ACCT
	if ( $grmon == ($mon)+1 && $gryear == ($year+1900)){
		$sth=&ACCT::getmonthgraphdata("ACCT",$from,$till,$grhost);
	}else{
		#If we want to show data from a date older than last two months, use ACCT_HIST
		$sth=&ACCT::getmonthgraphdata("ACCT_HIST",$from,$till,$grhost);
	}
	foreach( @$sth ) {
		$cnt++;
		foreach my $i (0..$#$_) {
				push (@{$values[$i]},($_->[$i]));
		}
	}

	for my $graph (GD::Graph::area->new(600,200))
	{
		my $name = $cgiparams{'host'};
		$graph->set(
			bgclr => 'white',
			fgclr => 'black',
			boxclr => '#eeeeee',
			accentclr => 'dblue',
			valuesclr => '#ffff77',
			labelclr => 'black',
			axislabelcl =>'black',
			legendclr =>'black',
			valuesclr =>'black',
			textclr =>'black',
			dclrs => [qw(lgreen lred)],
			x_label => _('Date'),
			y_label => _('MB'),
			title => $name,
			y_long_ticks => 1,
			#x_label_skip => 3, #skip every 3 x-axis title 
			x_label_position => 0,
			transparent => 0,
		);

		$graph->set_legend(_('Traffic'));
		$graph->set(x_labels_vertical => 1, values_vertical => 1);
		my $gd=$graph->plot(\@values);
		open(IMG, '>/srv/web/ipfire/html/accounting/tmpgraph.png') or die $!;
		binmode IMG;
		print IMG $gd->png;
	}
	#Show Box with monthly graph for this host
	&Header::openbox('100%', 'left', _('Monthly Data Volume'));
	print "<p class='has-text-centered'><img src='/accounting/tmpgraph.png' alt='@{[ &Header::escape($grhost) ]}'></p>";
	print "<p><strong>@{[ &Header::escape($cgiparams{'traffic'}) ]}</strong></p>";
	&Header::closebox();
	print UI::Form::button_bar({ label => _('Back') });
}

sub statusbox{
	my $status1='is-running';
	my $status2='is-running';
	my @messages = ();
	if ($proxsrv eq _('STOPPED')){
		$status1='is-stopped';
		push(@messages, _('Please activate proxy first'));
	}
	if ($proxlog eq _('STOPPED')){
		$status2='is-stopped';
		push(@messages, _('Please activate the proxy log first'));
	}
	&Header::openbox('100%', 'left', );

	my $table = UI::Table->new(
		columns => [
			{ title => _('Service') },
			{ title => _('Status') },
		],
	);

	$table->add_row([ _('Proxy'),   { text => $proxsrv, class => "status $status1" } ]);
	$table->add_row([ _('Logging'), { text => $proxlog, class => "status $status2" } ]);

	if (@messages){
		$table->add_row([ { html => join("<br>", map { &Header::escape($_) } (@messages, _('No Data Available'))),
			class => "has-text-danger", colspan => 2 } ]);
	}

	print $table->render();
	&Header::closebox();
}

sub calcbytes{
	#GET:   Value (bytes)
	#GIVES: Value (in MB,GB,TB) With Type ("MB","GB","TB")
	my $val=$_[0];
	my $type;
	if (($val/1024) < 1024){
		#Calc KB
		$val=sprintf "%.2f",$val/1024;
		$type=_('KB');
	}elsif (($val/(1024*1024)) < 1024){ 
		#Calc MB
		$val=sprintf "%.2f",$val/(1024*1024);
		$type=_('MB');
	}elsif(($val/(1024*1024*1024)) < 1024){
		#Calc GB 
		$val=sprintf "%.2f",$val/(1024*1024*1024);
		$type=_('GB');
	}elsif(($val/(1024*1024*1024*1024)) < 1024){
		#Calc TB
		$val=sprintf "%.2f",$val/(1024*1024*1024*1024);
		$type=_('TB');
	}
	return ($val,$type);
}

sub addressmgmnt{
	#This function shows the site "address management"
	&Header::openpage(_('Address Management'), 1, '');
	&error;
	#Get all Addresses from DB
	my $res = &ACCT::getaddresses;

&Header::openbox('100%', 'left',_('Add / Edit') );

#When no address preselected, set COMPANYTYPE to "CUST"
if ($cgiparams{'rdo_companytype'} eq ''){
	$cgiparams{'rdo_companytype'} = 'CUST';
}

# The bank details are required for providers
# TODO: when the type changes, the page needs to be reloaded to mark them
my $provider = ($cgiparams{'rdo_companytype'} eq 'HOST');

#NEW AddressBox
my $form = UI::Form->new(values => \%cgiparams);

$form->radio("rdo_companytype", _('Type'), inline => 1, options => [
	[ "CUST", _('Customer') ],
	[ "HOST", _('Provider') ],
]);
$form->text("txt_company", _('Company'), mark_required => 1);
$form->text("txt_name1", _('Name 1'));
$form->text("txt_str", _('Street'), mark_required => 1);
$form->text("txt_str_nr", _('No.'), mark_required => 1);
$form->text("txt_plz", _('Postcode'), mark_required => 1);
$form->text("txt_city", _('City'), mark_required => 1);

$form->section(_('Has only to be filled when type "provider":'));

$form->text("txt_bank", _('Bank'), mark_required => $provider);
$form->text("txt_iban", _('IBAN'));
$form->text("txt_bic", _('BIC'), maxlength => 8);
$form->text("txt_blz", _('Bank Code'), maxlength => 8, mark_required => $provider);
$form->text("txt_kto", _('Account Number'), mark_required => $provider);
$form->text("txt_email", _('Email'), mark_required => 1);
$form->text("txt_inet", _('Internet'));
$form->text("txt_hrb", _('HRB-No'));
$form->text("txt_ustid", _('USt-ID'));
$form->text("txt_tel", _('Telephone'));
$form->text("txt_fax", _('Fax'));

$form->row(undef, &Header::required() . " " . &Header::escape(_('These fields are required')));

if($cgiparams{'update'} eq 'on'){
	$form->hidden("oldcompname", $cgiparams{'oldcompname'});
	$form->submit(_('Update'));
}else{
	$form->submit(_('Save'), name => "ACTION1");
}

print $form->render();
&Header::closebox();
#Upper BackButton
print UI::Form::button_bar({ label => _('Back') });
#Show the HOSTER and CUSTOMER Addresses
my @providers = ();
my @customers = ();
foreach my $row (@$res) {
	my ($gr,$comp,$type,$name1,$str,$nr,$plz,$city,$bank,$iban,$bic,$blz,$kto,$email,$inet,$hrb,$ustid,$tel,$fax) = @$row;

	my $edit = &Header::action_button(action => "edit_addr", image => "edit", hidden => {
		rdo_companytype => $type,
		txt_company     => $comp,
		txt_name1       => $name1,
		txt_str         => $str,
		txt_str_nr      => $nr,
		txt_plz         => $plz,
		txt_city        => $city,
		txt_bank        => $bank,
		txt_iban        => $iban,
		txt_bic         => $bic,
		txt_blz         => $blz,
		txt_kto         => $kto,
		txt_email       => $email,
		txt_inet        => $inet,
		txt_hrb         => $hrb,
		txt_ustid       => $ustid,
		txt_tel         => $tel,
		txt_fax         => $fax,
	});
	my $delete = &Header::action_button(action => "del_addr", image => "delete", hidden => { txt_company => $comp });

	#Highlight the address that is being edited
	my $highlight = ($cgiparams{'oldcompname'} eq $comp);
	my $company = { html => "<strong>" . &Header::escape($comp) . "</strong>" };

	if ($type eq 'HOST'){
		my $table = UI::Table->new(
			columns => [
				{ title => _('Company'), align => "left" },
				{ title => _('Bank'),    align => "left" },
				{ title => "" },
				{ title_html => $edit,   class => "action" },
				{ title_html => $delete, class => "action" },
			],
		);

		$table->add_row([ $company, "", { text => "", colspan => 3 } ], highlight => $highlight);
		$table->add_row([ $name1, _('Bank'), { text => $bank, colspan => 3 } ], highlight => $highlight);
		$table->add_row([ "", _('IBAN'), { text => $iban, colspan => 3 } ], highlight => $highlight);
		$table->add_row([ "$str $nr", _('BIC'), { text => $bic, colspan => 3 } ], highlight => $highlight);
		$table->add_row([ "$plz $city", _('Bank Code'), { text => $blz, colspan => 3 } ], highlight => $highlight);
		$table->add_row([ "", _('Account Number'), { text => $kto, colspan => 3 } ], highlight => $highlight);

		push(@providers, $table->render());
	}
	if ($type eq 'CUST'){
		my $table = UI::Table->new(
			columns => [
				{ title => _('Company'), align => "left" },
				{ title_html => $edit,   class => "action" },
				{ title_html => $delete, class => "action" },
			],
		);

		$table->add_row([ { %$company, colspan => 3 } ], highlight => $highlight);
		$table->add_row([ { text => $name1, colspan => 3 } ], highlight => $highlight);
		$table->add_row([ { text => "$str $nr", colspan => 3 } ], highlight => $highlight);
		$table->add_row([ { text => "$plz $city", colspan => 3 } ], highlight => $highlight);

		push(@customers, $table->render());
	}
}
	#EXISTING HOST BOX
	&Header::openbox('100%', 'left',_('Provider Addresses') );
	if (@providers){
		print "<div class='accounting-addresses'>\n@providers</div>\n";
	}else{
		print _('No Provider Addresses Defined');
	}
	&Header::closebox();
	#EXISTING CUSTOMER BOX
	&Header::openbox('100%', 'left',_('Customer Addresses') );
	if (@customers){
		print "<div class='accounting-addresses is-customers'>\n@customers</div>\n";
	}else{
		print _('No Customer Addresses Defined');
	}
	&Header::closebox();
	&Header::closepage();
	exit 0;
}

sub checkfield{
	my $field=$_[0];
	my $fieldvalue=$_[1];
	my $errormessage=$_[2];
	
	if (!&validtextfield($fieldvalue)){
		if(!$fieldvalue){
			$errormessage.="@{[ sprintf(_('Field must not be empty: %s'), $field) ]}<br>";
		}else{
			$errormessage.="@{[ sprintf(_('Invalid value for %s'), $field) ]}<br>";
		}
	}
	return $errormessage;
}

sub checkaddress{
	#Check if an address with the same name alread exists
	if ($cgiparams{'update'} ne 'on'){
		my $res=&ACCT::getaddresses;
		foreach my $row (@$res) {
			my ($anz,$name)=@$row;
			if ($name eq $cgiparams{'txt_company'}){
				$errormessage.="@{[ _('A Company with this name already exists') ]}<br>";
			}
		}
	}
	#Check Companyfield
	$errormessage=&checkfield(_('Company'),$cgiparams{'txt_company'},$errormessage);

	#Check Name1
	if($cgiparams{'txt_name1'}){
		$errormessage=&checkfield(_('Name 1'),$cgiparams{'txt_name1'},$errormessage);
	}

	#Check Name2
	if($cgiparams{'txt_name2'}){
		$errormessage=&checkfield(_('Name 2'),$cgiparams{'txt_name2'},$errormessage);
	}

	#Check STREET
	$errormessage=&checkfield(_('Street'),$cgiparams{'txt_str'},$errormessage);

	#Check STREET-NR
	if (! $cgiparams{'txt_str_nr'}){
		$errormessage.="@{[ sprintf(_('Field must not be empty: %s'), _('No.')) ]}<br>";
	}else{
		if(! &validalphanumfield($cgiparams{'txt_str_nr'})){
			$errormessage.="@{[ sprintf(_('Invalid value for %s'), _('No.')) ]}<br>";
		}
	}

	#Check POSTAL-CODE
	if (! $cgiparams{'txt_plz'}){
		$errormessage.="@{[ sprintf(_('Field must not be empty: %s'), _('Postcode')) ]}<br>";
	}else{
		if(! &validalphanumfield($cgiparams{'txt_plz'})){
			$errormessage.="@{[ sprintf(_('Invalid value for %s'), _('Postcode')) ]}<br>";
		}
	}

	#Check CITY
	$errormessage=&checkfield(_('City'),$cgiparams{'txt_city'},$errormessage);

	#Check E-MAIL
	if(! $cgiparams{'txt_email'}){
		$errormessage.="@{[ sprintf(_('Field must not be empty: %s'), _('Email')) ]}<br>";
	}else{
		if (! &General::validemail($cgiparams{'txt_email'})){
			$errormessage.="@{[ sprintf(_('Invalid value for %s'), _('Email')) ]}<br>";
		}
	}

	#Check all fields required for companytype "HOST"
	if ($cgiparams{'rdo_companytype'} eq 'HOST'){
		#Check BANK
		$errormessage=&checkfield(_('Bank'),$cgiparams{'txt_bank'},$errormessage);
		
		#Check IBAN - optional
		if($cgiparams{'txt_iban'}){
			if(!&validalphanumfield($cgiparams{'txt_iban'})){
				$errormessage.="@{[ sprintf(_('Invalid value for %s'), _('IBAN')) ]}<br>";
			}
		}
		if($cgiparams{'txt_bic'}){
			if(!&validalphanumfield($cgiparams{'txt_bic'})){
				$errormessage.="@{[ sprintf(_('Invalid value for %s'), _('BIC')) ]}<br>";
			}
		}
		if(($cgiparams{'txt_iban'} && $cgiparams{'txt_blz'})||(!$cgiparams{'txt_iban'} && $cgiparams{'txt_blz'})){
			#Check BLZ
			if(! &validalphanumfield($cgiparams{'txt_blz'})){
				$errormessage.="@{[ sprintf(_('Invalid value for %s'), _('Bank Code')) ]}<br>";
			}
			#Check BANKACCOUNT
			if($cgiparams{'txt_kto'}){
				if(! &validnumfield($cgiparams{'txt_kto'})){
					$errormessage.="@{[ sprintf(_('Invalid value for %s'), _('Account Number')) ]}<br>";
				}
			}elsif(!$cgiparams{'txt_kto'}){
				$errormessage.="@{[ sprintf(_('Field must not be empty: %s'), _('Account Number')) ]}<br>";
			}
		}elsif(!$cgiparams{'txt_iban'} && !$cgiparams{'txt_blz'}){
			$errormessage.="@{[ sprintf(_('Field must not be empty: %s'), _('Bank Code')) ]}<br>";
			#Check BANKACCOUNT
			if($cgiparams{'txt_kto'}){
				if(! &validnumfield($cgiparams{'txt_kto'})){
					$errormessage.="@{[ sprintf(_('Invalid value for %s'), _('Account Number')) ]}<br>";
				}
			}elsif(!$cgiparams{'txt_kto'}){
				$errormessage.="@{[ sprintf(_('Field must not be empty: %s'), _('Account Number')) ]}<br>";
			}
		}

		#Check Internet
		if($cgiparams{'txt_inet'}){
			if ($cgiparams{'txt_inet'} =~ m/([a-z]+:\/\/)??([a-z0-9\-]+\.){1}(([a-z0-9\-]+\.){0,})([a-z0-9\-]+){1}/o) {
					$cgiparams{'txt_inet'}=$2.$3.$5;
				} else {
					$errormessage.="@{[ sprintf(_('Invalid value for %s'), _('Internet')) ]}<br>";
				}
		}
		#Check Hrb
		if($cgiparams{'txt_hrb'}){
			$errormessage=&checkfield(_('HRB-No'),$cgiparams{'txt_hrb'},$errormessage);
		}
		
	}

	#Check Phone
	if($cgiparams{'txt_tel'}){
			if (!&validphonefield($cgiparams{'txt_tel'})){
				$errormessage.="@{[ sprintf(_('Invalid value for %s'), _('Telephone')) ]}<br>";
			}
	}

	return $errormessage;
}

sub checkproxy{
	if(-f "${General::swroot}/proxy/enable"){
		$proxsrv=_('RUNNING');
	}else{
		$proxsrv=_('STOPPED');
	}
	my $srce = "${General::swroot}/proxy/squid.conf";
	my $string1 = 'access\.log';
	open(FH, $srce);
	while(my $line = <FH>) {
		if($line =~ m/$string1/) {
			$proxlog=_('RUNNING');
		}
	}
	close FH;
	return;
}

sub validtextfield{
	#GET: Input from a Textfield
	#GIVES: True if valid, false if not valid
	my $remark = $_[0];

	# Each part should be at least two characters in length
	# but no more than 63 characters
	if (length ($remark) < 1 || length ($remark) > 255) {
		return 0;}
	# Only valid characters are a-z, A-Z, 0-9 and -
	if ($remark !~ /^[a-zäöüA-ZÖÄÜ0-9-.:;\&\|\ß_()\/\s]*$/) {
		return 0;}
	# First character can only be a letter or a digit
	if (substr ($remark, 0, 1) !~ /^[a-zäöüA-ZÖÄÜ0-9(]*$/) {
		return 0;}
	# Last character can only be a letter or a digit
	if (substr ($remark, -1, 1) !~ /^[a-zöäüA-ZÖÄÜ0-9.:;_)]*$/) {
		return 0;}
	return 1;
}

sub validnumfield{
	#GET: Input from a numeric field
	#GIVES: True if valid, false if not valid
	my $num = $_[0];

	# Each part should be at least two characters in length
	# but no more than 63 characters
	if (length ($num) < 1 || length ($num) > 255) {
		return 0;}
	# Only valid characters are a-z, A-Z, 0-9 and -
	if ($num !~ /^[0-9.]*$/) {
		return 0;}
	# First character can only be a letter or a digit
	if (substr ($num, 0, 1) !~ /^[0-9]*$/) {
		return 0;}
	# Last character can only be a letter or a digit
	if (substr ($num, -1, 1) !~ /^[0-9]*$/) {
		return 0;}
	return 1;
}

sub validphonefield{
	#GET: Input from a numeric field
	#GIVES: True if valid, false if not valid
	my $num = $_[0];

	# Each part should be at least two characters in length
	# but no more than 63 characters
	if (length ($num) < 1 || length ($num) > 255) {
		return 0;}
	# Only valid characters are a-z, A-Z, 0-9 and -
	if ($num !~ /^[0-9-()\+ ]*$/) {
		return 0;}
	# First character can only be a letter or a digit
	if (substr ($num, 0, 1) !~ /^[0-9(\+]*$/) {
		return 0;}
	# Last character can only be a digit
	if (substr ($num, -1, 1) !~ /^[0-9]*$/) {
		return 0;}
	return 1;
}

sub validalphanumfield{
	#GET: Input from an alphanumeric field
	#GIVES: True if valid, false if not valid
	my $remark = $_[0];

	# Each part should be at least two characters in length
	# but no more than 63 characters
	if (length ($remark) < 1 || length ($remark) > 255) {
		return 0;}
	# Only valid characters are a-z, A-Z, 0-9 - and space
	if ($remark !~ /^[0-9a-zA-Z- ]*$/) {
		return 0;}
	# First character can only be a letter or a digit
	if (substr ($remark, 0, 1) !~ /^[0-9A-Za-z]*$/) {
		return 0;}
	# Last character can only be a letter or a digit
	if (substr ($remark, -1, 1) !~ /^[0-9a-zA-Z]*$/) {
		return 0;}
	return 1;
}

sub error{
	# Show each message (they are separated by <br>) on its own line
	&Header::errorbox($errormessage);
}

sub billgroupsite{
	&Header::openpage(_('Billing Groups'), 1, '');
	&error;
	my $host;
	my $cust;
	my @oldhosts;
	my $grp;
	my $mailrcpt;
	my $ccmailrcpt;
	#Get addresses from DB
	my $res = &ACCT::getaddresses;
	#Check if we need to show NEW-BillGROUP-BOX or Hint
	foreach my $row (@$res) {
		my ($gr,$comp,$type,$name1,$str,$nr,$plz,$city,$bank,$iban,$bic,$blz,$kto,$email,$inet,$hrb,$ust,$tel,$fax,$ccmail) = @$row;
		$grp=$gr;
		$mailrcpt=$email;
		$ccmailrcpt=$ccmail;
		if ($type eq 'HOST'){
			$host=1;
		}
		if ($type eq 'CUST'){
			$cust=1;
		}
	}
if ($host && $cust){
	#Fill CCMAIL
	if (!$cgiparams{'txt_ccmail'}){
		$cgiparams{'txt_ccmail'}=$ccmailrcpt;
	}
	&Header::openbox('100%', 'left',_('Add / Edit') );

	my $form = UI::Form->new(values => \%cgiparams, upload => 1);

	$form->text("txt_billgroup", _('Name'), mark_required => 1);
	$form->textarea("txt_billtext1", _('Bill Text'), cols => 40, rows => 5, maxlength => 300);

	#Print Dropdown Menu for HOSTER and CUSTOMER
	my @providers = map { $_->[1] } grep { $_->[2] eq 'HOST' } @$res;
	my @customers = map { $_->[1] } grep { $_->[2] eq 'CUST' } @$res;

	$form->select("dd_host", _('Provider'), options => \@providers);
	$form->select("dd_cust", _('Customer'), options => \@customers);

	#Print multiselectbox for hosts/users which should be part of this group
	my $hosts=&ACCT::gethosts;
	#If update, split $cgiparams{'sel_hosts'} and preselect values from selectbox
	if($cgiparams{'update'} eq 'on'){
		$cgiparams{'oldname'}=$cgiparams{'txt_billgroup'};
		@oldhosts=split(/\|/,$cgiparams{'sel_hosts'});
	}
	$form->select("sel_hosts", _('Members'), options => [ map { $_->[0] } @$hosts ],
		selected => \@oldhosts, multiple => 1, size => 8);

	#set right decimal seperator for cent value
	setlocale(LC_NUMERIC,"$mainsettings{'LANGUAGE'}_$uplang");
	my $val=sprintf"%.3f",$cgiparams{'txt_cent'};
	$form->group(_('Price/MB (e.g. 0.003)'), [
		{ type => "text", name => "txt_cent", value => $val, size => 3 },
		$settings{'CURRENCY'},
	]);
	#Optional note
	$form->row(undef, &Header::required() . " " . &Header::escape(_('Required Field')));

	#LOGO Upload if update eq 'on'
	if ($cgiparams{'update'} eq 'on'){
		$form->hidden("logo_grp", $cgiparams{'txt_billgroup'});
		$form->file("uploaded_file", _('Upload Logo (PNG, max. 400x150)'), size => 30, maxlength => 80);

		#Show Logo in webinterface with 1/2 size if set
		if (-f "$logopath/$cgiparams{'txt_billgroup'}/logo.png"){
			$form->row(_('Actual Logo'), "<img src='/accounting/logo/@{[ &Header::escape($cgiparams{'txt_billgroup'}) ]}/logo.png' alt='@{[ &Header::escape($logopath . '/' . $cgiparams{'txt_billgroup'} . '/logo.png') ]}' width='25%' height='25%' />");
		}else{
			$form->row(_('Actual Logo'), &Header::escape(_('No')));
		}
		#Show optional CC Mailadresses
		$form->row(_('Email Recipient'), &Header::escape($mailrcpt));
		$form->text("txt_ccmail", _('Email CC-Addresses'));
	}
	#Print SAVE or EDIT Button
	if($cgiparams{'update'} eq 'on'){
		$form->hidden("oldname", $cgiparams{'oldname'});
		$form->hidden("oldccmail", $ccmailrcpt);
		$form->submit(_('Update'), name => "BILLACTION");
	}else{
		$form->submit(_('Save'), name => "BILLACTION");
	}
	print $form->render();
	&Header::closebox();
#BackButton
	print UI::Form::button_bar({ label => _('Back') });
	#Show Box for fixed positions if update
	if ($cgiparams{'update'} eq 'on'){
		&viewtablebillpos($cgiparams{'txt_billgroup'});
	}
	if($grp >0){
		&viewtablebillgroups;
	}

}else{
	&Header::openbox('100%', 'left',_('Hint:') );
	print _('You have to define a provider and a customer address first');
	&Header::closebox();
	#BackButton
	print UI::Form::button_bar({ label => _('Back') });
}
	&Header::closepage();
	exit 0;
}

sub viewtablebillgroups{
	$count=0;
	&Header::openbox('100%', 'left',_('Billing Groups') );
	#Get DATA from table BILLINGGRP
	my $res = &ACCT::getbillgroups;

	#Print table billinggroup
	my $table = UI::Table->new(
		columns => [
			{ title => _('Name'),     align => "left" },
			{ title => _('Provider'), align => "left" },
			{ title => _('Customer'), align => "left" },
			{ title => _('Members'),  align => "left" },
		],
	);

	foreach my $line (@$res){
		$count++;
		my ($name,$host,$cust,$txt,$amount,$cent) = @$line;
		my $members=&ACCT::listhosts($name);
		my @mem=split(/\|/,$members);
		my $msg;
		foreach my $m (@mem){
			$msg.=$m."\n";
		}

		$table->add_row([ $name, $host, $cust, $amount ],
			actions => [
				{ html => &Header::icon("computer", title => $msg, alt => _('Members')) },
				{ field => "BILLACTION", action => "edit_billgroup", image => "edit", hidden => {
					txt_billgroup => $name,
					txt_billtext1 => $txt,
					dd_host       => $host,
					dd_cust       => $cust,
					sel_hosts     => $members,
					txt_cent      => $cent,
				} },
				{ field => "BILLACTION", action => "open_billgroup", image => "folder",
					title => _('Bill Archive'), hidden => { txt_billgroup => $name } },
				{ field => "BILLACTION", action => "open_preview", image => "new",
					title => _('Bill Preview'), hidden => { txt_billgroup => $name } },
				{ field => "BILLACTION", action => "delete_billgroup", image => "delete",
					hidden => { txt_billgroup => $name } },
			],
		);
	}

	print $table->render();
	&ACCT::closedb;
	&Header::closebox();
}

sub viewtablehosts{
	$dbh=&ACCT::connectdb;
	&Header::openbox('100%', 'left', _('Host Overview'));
	my $mon1=$_[0];
	my $year1=$_[1];
	my ($from,$till)=&ACCT::getmonth($mon1,$year1);
	$count=0;
	#Menu to display another month
	my $form = UI::Form->new();

	$form->group(_('Month'), [
		{ type => "select", name => "month", options => [ 1 .. 12 ], selected => $mon1 },
		_('Year'),
		{ type => "select", name => "year", options => [ 2014 .. $year1 ], selected => $year1 },
		{ type => "submit", label => _('Show') },
	]);

	print $form->render();

	#View table with all hosts
	my $table = UI::Table->new(
		columns => [
			{ title => _('Name') },
			{ title => _('Traffic'), align => "right" },
			{ title => _('From'),    align => "center" },
			{ title => _('To'),      align => "center" },
		],
		empty => _('No Data Available'),
	);

	my $res;
	if (($mon)+1 == $mon1 && ($year)+1900 == $year1){
		$res = $dbh->selectall_arrayref("SELECT SUM(BYTES),min(TIME_RUN),max(TIME_RUN),NAME from ACCT where TIME_RUN between ".$from." and ".$till." group by NAME;");
	}else{
		$res = $dbh->selectall_arrayref("SELECT SUM(BYTES),min(strftime('%s',TIME_RUN)),max(strftime('%s',TIME_RUN)),NAME from ACCT_HIST where date(TIME_RUN) > date($from,'unixepoch') and date(TIME_RUN) < date($till,'unixepoch') group by NAME;");
	}
	my $sumbytes;
	my $type;
	my $lineval;
	foreach my $row (@$res) {
		$count++;
		$lineval='';
		$type='';
		my ($bytes, $mintime, $maxtime, $name) = @$row;
		$sumbytes +=$bytes;
		($lineval,$type) = &calcbytes($bytes);

		$table->add_row([ $name, "$lineval $type", &getdate($mintime), &getdate($maxtime) ],
			actions => [
				{ action => "viewgraph", image => "monitor", title => _('Status'),
					hidden => { host => $name, month => $mon1, year => $year1,
						traffic => _('Sum', 'accounting') . " " . _('Traffic') . " $lineval $type" } },
			],
		);
	}

	print $table->render();
	&Header::closebox();
	&ACCT::closedb;
}

sub viewtablebillpos{
	my $grp=$_[0];
	#BOX for extra billpositions
	&Header::openbox('100%', 'left',"@{[ _('Fixed Bill Positions of Bill Group') ]} $grp" );
	#Table for optional billpositions
	my $table = UI::Table->new(
		columns => [
			{ title => _('Amount'),      align => "left" },
			{ title => _('Description'), align => "left" },
			{ title => _('Unit Price'),  align => "left" },
		],
	);
	#Fill Table for extra billpositions if any
	if ($cgiparams{'update'} eq 'on'){
		my $res = &ACCT::getextrabillpos($cgiparams{'txt_billgroup'});
		$count=0;
		foreach my $line (@$res){
			$count++;
			my ($grp,$amnt,$pos,$price) = @$line;
			setlocale(LC_NUMERIC,"$mainsettings{'LANGUAGE'}_$uplang");
			my $locale_price=sprintf"%.2f",$price;
			$table->add_row([
				{ text => $amnt, class => "has-text-right" },
				$pos,
				{ text => "$locale_price $settings{'CURRENCY'}", class => "has-text-right" },
			], actions => [
				{ field => "BILLPOS", action => "delpos", image => "delete",
					hidden => { txt_billgroup => $grp, txt_billpos => $pos } },
			]);
		}
	}
	#The fields for a new position belong to the form below the table
	$table->add_row([
		{ html => "<input type='text' name='txt_amount' form='accounting-billpos' value='@{[ &Header::escape($cgiparams{'txt_amount'}) ]}' size='3'>" },
		{ html => "<input type='text' name='txt_name' value='@{[ &Header::escape($cgiparams{'txt_name'}) ]}' size='40' form='accounting-billpos'>" },
		{ html => "<input type='text' name='txt_price' value='@{[ &Header::escape($cgiparams{'txt_price'}) ]}' size='6' form='accounting-billpos'>" },
	]);
	print $table->render();

	my $form = UI::Form->new(id => "accounting-billpos", hidden => { txt_billgroup => $grp });
	$form->submit(_('Save'), name => "BILLPOS");
	print $form->render();

	&Header::closebox();
}

sub billoverview{
	my $grp=shift;
	my $col;
	my $count=0;
	#Open site
	&Header::openpage(_('Bill Overview'), 1, '');
	&Header::openbox('100%', 'left', $grp);
	my $res=&ACCT::getbills($grp);

	if (@$res > 0){
		my $table = UI::Table->new(
			columns => [
				{ title => _('RG-No.') },
				{ title => _('Path') },
				{ title => _('Name') },
				{ title => _('Generated') },
			],
		);

		foreach my $row (@$res){
			$count++;
			my ($no,$path,$name,$date,$dbgrp) = @$row;

			$table->add_row([ $no, $path, $name, $date ],
				actions => [
					{ field => "BILLVIEW", action => "show", image => "file",
						title => _('Edit'), hidden => { grp => $dbgrp, no => $no } },
				],
			);
		}
		print $table->render();
	}else{
		print "<p class='has-text-centered'>@{[ _('No Data Available') ]}</p>";
	}
	&Header::closebox();

	#BackButton
	print UI::Form::button_bar({ label => _('Back') });
	&Header::closepage();
	exit 0;
}

sub checkmailsettings{
	#Check valid sender
	if(! $cgiparams{'txt_mailsender'}){
		$errormessage.="@{[ sprintf(_('Field must not be empty: %s'), _('Email Sender')) ]}<br>";
	}else{
		if (! &General::validemail($cgiparams{'txt_mailsender'})){
			$errormessage.="@{[ sprintf(_('Invalid value for %s'), _('Email Sender')) ]}<br>";
		}
	}
	return $errormessage;
}
