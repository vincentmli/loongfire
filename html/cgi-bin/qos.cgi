#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2007-2025  IPFire Team  <info@ipfire.org>                     #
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

use RRDs;
use strict;
use UI::Form;
use UI::Table;
use UI::Validate;
# enable only the following on debugging purpose
# use warnings;
# use CGI::Carp 'fatalsToBrowser';

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";
require "${General::swroot}/graphs.pl";

my %qossettings = ();
my %netsettings = ();
my $message = '';
my $errormessage = "";
my $c = "";
my $direntry = "";
my $classentry = "";
my $l7ruleentry = "";
my $portruleentry = "";
my $tosruleentry = "";
my @tmp = ();
my @classes = ();
my @l7rules = ();
my @portrules = ();
my @tosrules = ();
my @tmpline = ();
my @classline = ();
my @l7ruleline = ();
my @portruleline = ();
my @tosruleline = ();
my @proto = ();

# The type of the rule (level7, port or tos) whose form is shown again after an error
my $rule_error = '';
my $classfile = "/var/ipfire/qos/classes";
my $level7file = "/var/ipfire/qos/level7config";
my $portfile = "/var/ipfire/qos/portconfig";
my $tosfile = "/var/ipfire/qos/tosconfig";
&General::readhash("${General::swroot}/ethernet/settings", \%netsettings);

$qossettings{'ENABLED'} = 'off';
$qossettings{'EDIT'} = 'no';
$qossettings{'OUT_SPD'} = '';
$qossettings{'INC_SPD'} = '';
$qossettings{'DEF_OUT_SPD'} = '';
$qossettings{'DEF_INC_SPD'} = '';
$qossettings{'DEFCLASS_INC'} = '';
$qossettings{'DEFCLASS_OUT'} = '';
$qossettings{'RED_DEV'} = 'ppp0';
$qossettings{'IMQ_DEV'} = 'imq0';
$qossettings{'VALID'} = 'yes';
### Values that have to be initialized
$qossettings{'ACTION'} = '';
$qossettings{'ACTIONDEF'} = '';
$qossettings{'ACTIONBW'} = '';
$qossettings{'PRIO'} = '';
$qossettings{'SPD'} = '';
$qossettings{'CLASS'} = '';
$qossettings{'QPORT'} = '';
$qossettings{'DPORT'} = '';
$qossettings{'QIP'} = '';
$qossettings{'DIP'} = '';
$qossettings{'PPROT'} = '';
$qossettings{'L7PROT'} = '';
$qossettings{'DEVICE'} = '';
$qossettings{'MINBWDTH'} = '';
$qossettings{'MAXBWDTH'} = '';
$qossettings{'BURST'} = '';
$qossettings{'CBURST'} = '';
$qossettings{'DOCLASS'} = '';
$qossettings{'DOLEVEL7'} = '';
$qossettings{'DOPORT'} = '';
$qossettings{'CLASS'} = '';
$qossettings{'CLASSPRFX'} = '';
$qossettings{'DEV'} = '';
$qossettings{'TOS'} = '';
$qossettings{'CAKE_PROFILE'} = 'conservative';

my %CAKE_PROFILES = (
	"ethernet" => _('Ethernet (38 bytes)'),
	"ethernet ether-vlan" => _('Ethernet With VLAN (42 bytes)'),
	"raw" => _('Raw (no overhead compensation)'),
	"conservative" => _('Conservative (should work on all connections, 48 bytes)'),
	"docsis" => _('DOCSIS (18 bytes)'),
	"bridged-ptm" => _('Bridged PTM (19 bytes)'),
	"pppoe-ptm" => _('PPPoE PTM (27 bytes)'),
	"pppoe-llcsnap" => _('PPPoE LLC SNAP (40 bytes)'),
	"pppoe-vcmux" => _('PPPoE VC-MUX (32 bytes)'),
	"pppoa-llc" => _('PPPoA LLC (14 bytes)'),
	"pppoa-vcmux" => _('PPPoA VC-MUX (10 bytes)'),
	"bridged-llcsnap" => _('Bridged LLC SNAP (32 bytes)'),
	"bridged-vcmux" => _('Bridged VC-MUX (24 bytes)'),
	"ipoa-llcsnap" => _('IP Over ATM LLC SNAP (16 bytes)'),
	"ipoa-vcmux" => _('IP Over ATM VC-MUX (8 bytes)'),
);

&General::readhash("${General::swroot}/qos/settings", \%qossettings);
&Header::getcgihash(\%qossettings);

$qossettings{'RED_DEV'} = &Network::get_red_interface();

# The IMQ device is fixed and must not be taken from the submitted form because
# it is written into the QoS script which is run as root
$qossettings{'IMQ_DEV'} = 'imq0';

# The settings are written into the generated QoS shell script
my @settings_rules = (
	"ENABLED"      => { type => "one_of", choices => [ "on", "off" ], required => 1, message => _('Invalid Input') },
	"OUT_SPD"      => { type => "number", message => _('Invalid Input') },
	"INC_SPD"      => { type => "number", message => _('Invalid Input') },
	"DEF_OUT_SPD"  => { type => "number", message => _('Invalid Input') },
	"DEF_INC_SPD"  => { type => "number", message => _('Invalid Input') },
	"DEFCLASS_OUT" => { type => "number", min => 100, max => 120, message => _('Invalid Input') },
	"DEFCLASS_INC" => { type => "number", min => 200, max => 220, message => _('Invalid Input') },
	"CAKE_PROFILE" => { type => "one_of", choices => [ keys %CAKE_PROFILES ], required => 1,
		message => _('Invalid Input') },
);

# All values which are written into the generated QoS script for a class
my @class_rules = (
	"DEVICE"   => { type => "one_of", choices => [ $qossettings{'RED_DEV'}, $qossettings{'IMQ_DEV'} ], required => 1,
		message => _('Invalid Input') },
	"CLASS"    => { type => "number", required => 1, message => _('Invalid Input') },
	"PRIO"     => { type => "one_of", choices => [ 1 .. 7 ], required => 1, message => _('Invalid Input') },
	"MINBWDTH" => { type => "number", required => 1, message => _('Invalid Input') },
	"MAXBWDTH" => { type => "number", required => 1, message => _('Invalid Input') },
	"BURST"    => { type => "number", message => _('Invalid Input') },
	"CBURST"   => { type => "number", message => _('Invalid Input') },
	"TOS"      => { type => "number", message => _('Invalid Input') },
	"REMARK"   => { type => "pattern", pattern => '[^;\r\n]*', message => _('Invalid characters in remark.') },
);

# The addresses of level7 and port rules
my @address_rules = (
	"QIP" => { type => "ip_address_or_subnet", message => _('The source IP address is invalid.') },
	"DIP" => { type => "ip_address_or_subnet", message => _('The destination IP address is invalid.') },
);

# Going back shows the main page without checking what has been entered
my @errors = &UI::Validate::check(\%qossettings, \@settings_rules);
if (@errors && $qossettings{'ACTION'} ne _('Back')) {
	$errormessage = $errors[0];

	my $action = $qossettings{'ACTION'};

	# Don't perform any action
	foreach my $key ("ACTION", "ACTIONBW", "ACTIONDEF", "DOCLASS", "DOLEVEL7", "DOPORT", "DOTOS") {
		$qossettings{$key} = '';
	}

	# Show the form that has been submitted again
	if ($action eq _('Save') || $action eq _('Preset')) {
		if (&UI::Validate::invalid("DEFCLASS_INC") || &UI::Validate::invalid("DEFCLASS_OUT")) {
			$qossettings{'ACTIONDEF'} = _('Change Standard Classes');
		} else {
			$qossettings{'ACTIONBW'} = _('Change Speeds');
		}
	}
}

my %mainsettings = ();
&General::readhash("${General::swroot}/main/settings", \%mainsettings);

&Header::showhttpheaders();

&Header::openpage('QoS', 1, '');

############################################################################################################################
############################################################################################################################

if ($qossettings{'DOCLASS'} eq _('Save'))
{
	# Check all values which are written into the generated QoS script
	my @errors = &UI::Validate::check(\%qossettings, \@class_rules);
	if (@errors) {
		$qossettings{'VALID'} = 'no';
		$message = $errors[0];
	}

	&validclass();
	&validminbwdth();
	&validmaxbwdth();
	if ( $qossettings{'VALID'} eq 'yes' ) {
		my $line = "$qossettings{'DEVICE'};$qossettings{'CLASS'};$qossettings{'PRIO'};$qossettings{'MINBWDTH'};$qossettings{'MAXBWDTH'};$qossettings{'BURST'};$qossettings{'CBURST'};$qossettings{'TOS'};$qossettings{'REMARK'};\n";

		if ( $qossettings{'EDIT'} eq 'yes' ) {
			# Replace the edited class
			my @lines = grep { (split(/\;/, $_))[1] ne $qossettings{'CLASS'} } &General::read_file($classfile, { keep_newlines => 1 });

			&General::write_file($classfile, @lines, $line) or die "Unable to write $classfile";
		} else {
			&General::append_file($classfile, $line) or die "Unable to write $classfile";
		}
	} else {
		$qossettings{'ACTION'} = _('Add Parent Class');
	}
}
elsif ($qossettings{'DOCLASS'} eq _('Edit'))
{
	-e $classfile or die "Unable to read $classfile";
	@classes = &General::read_file($classfile, { keep_newlines => 1 });
	foreach $classentry (sort @classes)
	{
		@classline = split( /\;/, $classentry );
		if ( $classline[1] eq $qossettings{'CLASS'} ) {
			$qossettings{'DEVICE'} = $classline[0];
			$qossettings{'PRIO'} = $classline[2];
			$qossettings{'MINBWDTH'} = $classline[3];
			$qossettings{'MAXBWDTH'} = $classline[4];
			$qossettings{'BURST'} = $classline[5];
			$qossettings{'CBURST'} = $classline[6];
			$qossettings{'TOS'} = $classline[7];
			$qossettings{'REMARK'} = $classline[8];
			$qossettings{'EDIT'} = 'yes';
		}
	}
	&parentclass();
	&Header::closepage();
	exit
}
elsif ($qossettings{'DOCLASS'} eq _('Delete'))
{
	-e $classfile or die "Unable to read $classfile";
	@tmp = &General::read_file($classfile, { keep_newlines => 1 });
	my @lines = ();
	foreach $classentry (sort @tmp)
	{
		@tmpline = split( /\;/, $classentry );
		if ( $tmpline[1] ne $qossettings{'CLASS'} )
		{
			push(@lines, $classentry);
		}
	}
	&General::write_file($classfile, @lines) or die "Unable to write $classfile";
	$message = sprintf(_('Class %s with potential subclasses was deleted'), &Header::escape($qossettings{'CLASS'}));
}

############################################################################################################################
############################################################################################################################

if ($qossettings{'DOLEVEL7'} eq _('Save'))
{
	my @errors = &UI::Validate::check(\%qossettings, \@address_rules);
	if (@errors) {
		$qossettings{'VALID'} = 'no';
		$message = $errors[-1];
	}
	if ($qossettings{'CLASS'} >= 100 && $qossettings{'CLASS'} < 121) {
		$qossettings{'DEVICE'} = $qossettings{'RED_DEV'};
	} elsif ($qossettings{'CLASS'} >= 1000 && $qossettings{'CLASS'} < 1021) {
		$qossettings{'DEVICE'} = $qossettings{'RED_DEV'};
	} elsif ($qossettings{'CLASS'} >= 200 && $qossettings{'CLASS'} < 221) {
		$qossettings{'DEVICE'} = $qossettings{'IMQ_DEV'};
	} elsif ($qossettings{'CLASS'} >= 2000 && $qossettings{'CLASS'} < 2021) {
		$qossettings{'DEVICE'} = $qossettings{'IMQ_DEV'};
	}
	&validruleclass();
	if (($qossettings{'L7PROT'} !~ /^[A-Za-z0-9_\-]+\z/) || (! -e "/etc/l7-protocols/protocols/$qossettings{'L7PROT'}.pat")) {
		$qossettings{'VALID'} = 'no';
		$message = _('Invalid Input');
		&UI::Validate::mark("L7PROT");
	}
	if ( $qossettings{'VALID'} eq 'yes' ) {
		&General::append_file($level7file, <<END) or die "Unable to write $level7file";
$qossettings{'CLASS'};$qossettings{'DEVICE'};$qossettings{'L7PROT'};$qossettings{'QIP'};$qossettings{'DIP'};
END
	} else {
		$qossettings{'ACTION'} = _('Add Rule');
		$rule_error = 'level7';
	}
} elsif ($qossettings{'DOLEVEL7'} eq _('Delete'))
{
	-e $level7file or die "Unable to read $level7file";
	@l7rules = &General::read_file($level7file, { keep_newlines => 1 });
	my @lines = ();
  	foreach $l7ruleentry (sort @l7rules)
  	{
  		@l7ruleline = split( /\;/, $l7ruleentry );
  		if ( ($l7ruleline[0] eq $qossettings{'CLASS'}) && ($l7ruleline[2] eq $qossettings{'L7PROT'}))
            {$message = sprintf(_('Level7 rule (%s) was deleted.'), &Header::escape("$qossettings{'CLASS'} - $qossettings{'L7PROT'}"));}
      else
        { push(@lines, $l7ruleentry); }
	  }
	&General::write_file($level7file, @lines) or die "Unable to read $level7file";
	} elsif ($qossettings{'DOLEVEL7'} eq _('Edit'))
{
	-e $level7file or die "Unable to read $level7file";
	@l7rules = &General::read_file($level7file, { keep_newlines => 1 });
	my @lines = ();
  	foreach $l7ruleentry (sort @l7rules)
  	{
  		@l7ruleline = split( /\;/, $l7ruleentry );
  		if ( ($l7ruleline[0] eq $qossettings{'CLASS'}) && ($l7ruleline[2] eq $qossettings{'L7PROT'}))
  		        {$qossettings{'QIP'} = $l7ruleline[3];$qossettings{'DIP'} = $l7ruleline[4];}
  	  else {
		        push(@lines, $l7ruleentry);
      }
    }
  &General::write_file($level7file, @lines) or die "Unable to write $level7file";
  &level7rule;
 }

############################################################################################################################
############################################################################################################################

if ($qossettings{'DOPORT'} eq _('Save'))
{
	my @errors = &UI::Validate::check(\%qossettings, \@address_rules);
	if (@errors) {
		$qossettings{'VALID'} = 'no';
		$message = $errors[-1];
	}
	if ($qossettings{'CLASS'} >= 100 && $qossettings{'CLASS'} < 121) {
		$qossettings{'DEVICE'} = $qossettings{'RED_DEV'};
	} elsif ($qossettings{'CLASS'} >= 1000 && $qossettings{'CLASS'} < 1021) {
		$qossettings{'DEVICE'} = $qossettings{'RED_DEV'};
	} elsif ($qossettings{'CLASS'} >= 200 && $qossettings{'CLASS'} < 221) {
		$qossettings{'DEVICE'} = $qossettings{'IMQ_DEV'};
	} elsif ($qossettings{'CLASS'} >= 2000 && $qossettings{'CLASS'} < 2021) {
		$qossettings{'DEVICE'} = $qossettings{'IMQ_DEV'};
	}
	&validruleclass();
	if (($qossettings{'PPROT'} =~ /[\s;]/) || !(grep { $_ eq $qossettings{'PPROT'} } &getprotocols())) {
		$qossettings{'VALID'} = 'no';
		$message = _('Invalid Input');
		&UI::Validate::mark("PPROT");
	}
	if ($qossettings{'QPORT'} ne '') {
		my $error = &General::validportrange($qossettings{'QPORT'}, 'src');
		if ($error) {
			$qossettings{'VALID'} = 'no';
			$message = $error;
			&UI::Validate::mark("QPORT");
		}
	}
	if ($qossettings{'DPORT'} ne '') {
		my $error = &General::validportrange($qossettings{'DPORT'}, 'dst');
		if ($error) {
			$qossettings{'VALID'} = 'no';
			$message = $error;
			&UI::Validate::mark("DPORT");
		}
	}
	if ( $qossettings{'VALID'} eq 'yes' ) {
		&General::append_file($portfile, <<END) or die "Unable to write $portfile";
$qossettings{'CLASS'};$qossettings{'DEVICE'};$qossettings{'PPROT'};$qossettings{'QIP'};$qossettings{'QPORT'};$qossettings{'DIP'};$qossettings{'DPORT'};
END
	} else {
		$qossettings{'ACTION'} = _('Add Rule');
		$rule_error = 'port';
	}
} elsif ($qossettings{'DOPORT'} eq _('Delete'))
{
	-e $portfile or die "Unable to read $portfile";
	@portrules = &General::read_file($portfile, { keep_newlines => 1 });
	my @lines = ();
  	foreach $portruleentry (sort @portrules)
  	{
  		@portruleline = split( /\;/, $portruleentry );
  		unless ( ($portruleline[0] eq $qossettings{'CLASS'}) && ($portruleline[2] eq $qossettings{'PPROT'}) && ($portruleline[3] eq $qossettings{'QIP'}) && ($portruleline[4] eq $qossettings{'QPORT'}) && ($portruleline[5] eq $qossettings{'DIP'}) && ($portruleline[6] eq $qossettings{'DPORT'}))
  		{
			push(@lines, $portruleentry);
		}
	}
	&General::write_file($portfile, @lines) or die "Unable to read $portfile";
	$message = sprintf(_('Port rule (%s) was deleted.'), &Header::escape("$qossettings{'CLASS'} - $qossettings{'PPROT'}"));
}  elsif ($qossettings{'DOPORT'} eq _('Edit'))
{
	-e $portfile or die "Unable to read $portfile";
	@portrules = &General::read_file($portfile, { keep_newlines => 1 });
	my @lines = ();
  	foreach $portruleentry (sort @portrules)
  	{
  		@portruleline = split( /\;/, $portruleentry );
  		if ( ($portruleline[0] eq $qossettings{'CLASS'}) && ($portruleline[2] eq $qossettings{'PPROT'}) && ($portruleline[3] eq $qossettings{'QIP'}) && ($portruleline[4] eq $qossettings{'QPORT'}) && ($portruleline[5] eq $qossettings{'DIP'}) && ($portruleline[6] eq $qossettings{'DPORT'}))
  		        {$qossettings{'CLASS'}=$portruleline[0];$qossettings{'PPROT'}=$portruleline[2];$qossettings{'QIP'}=$portruleline[3];$qossettings{'QPORT'}=$portruleline[4];$qossettings{'DIP'}=$portruleline[5];$qossettings{'DPORT'}=$portruleline[6];}
  	  else {
		        push(@lines, $portruleentry);
      }
    }
   &General::write_file($portfile, @lines) or die "Unable to write $portfile";
   &portrule;
 }

############################################################################################################################
############################################################################################################################

if ($qossettings{'DOTOS'} eq _('Save'))
{
	if ($qossettings{'CLASS'} >= 100 && $qossettings{'CLASS'} < 121) {
		$qossettings{'DEVICE'} = $qossettings{'RED_DEV'};
	} elsif ($qossettings{'CLASS'} >= 1000 && $qossettings{'CLASS'} < 1021) {
		$qossettings{'DEVICE'} = $qossettings{'RED_DEV'};
	} elsif ($qossettings{'CLASS'} >= 200 && $qossettings{'CLASS'} < 221) {
		$qossettings{'DEVICE'} = $qossettings{'IMQ_DEV'};
	} elsif ($qossettings{'CLASS'} >= 2000 && $qossettings{'CLASS'} < 2021) {
		$qossettings{'DEVICE'} = $qossettings{'IMQ_DEV'};
	}
	&validruleclass();
	my @errors = &UI::Validate::check(\%qossettings, [
		"TOS" => { type => "one_of", choices => [ 1, 2, 4, 8 ], required => 1, message => _('Invalid Input') },
	]);
	if (@errors) {
		$qossettings{'VALID'} = 'no';
		$message = $errors[0];
	}
	if ( $qossettings{'VALID'} eq 'yes' ) {
		&General::append_file($tosfile, <<END) or die "Unable to write $tosfile";
$qossettings{'CLASS'};$qossettings{'DEVICE'};$qossettings{'TOS'};
END
	} else {
		$qossettings{'ACTION'} = _('Add Rule');
		$rule_error = 'tos';
	}
}
elsif ($qossettings{'DOTOS'} eq _('Delete'))
{
	-e $tosfile or die "Unable to read $tosfile";
	@tosrules = &General::read_file($tosfile, { keep_newlines => 1 });
	my @lines = ();
  	foreach $tosruleentry (sort @tosrules)
  	{
  		@tosruleline = split( /\;/, $tosruleentry );
  		unless ( ($tosruleline[0] eq $qossettings{'CLASS'}) && ($tosruleline[2] eq $qossettings{'TOS'}))
  		{
			push(@lines, $tosruleentry);
		}
	}
	&General::write_file($tosfile, @lines) or die "Unable to read $tosfile";
	$message = sprintf(_('TOS rule (%s) was deleted.'), &Header::escape("$qossettings{'CLASS'} - $qossettings{'TOS'}"));
} elsif ($qossettings{'DOTOS'} eq _('Edit'))
{
	-e $tosfile or die "Unable to read $tosfile";
	@tosrules = &General::read_file($tosfile, { keep_newlines => 1 });
	my @lines = ();
	foreach $tosruleentry (sort @tosrules)
	{
		@tosruleline = split( /\;/, $tosruleentry );
		if (( $tosruleline[0] eq $qossettings{'CLASS'} ) && ( $tosruleline[2] eq $qossettings{'TOS'} )) {
			$qossettings{'DEVICE'} = $tosruleline[1];
			$qossettings{'CLASS'} = $tosruleline[0];
			$qossettings{'TOS'} = $tosruleline[2];
			$qossettings{'EDIT'} = 'yes';
		} else {
			push(@lines, $tosruleentry);
		}
	}
	&General::write_file($tosfile, @lines) or die "Unable to write $tosfile";
	&tosrule();
	&Header::closepage();
	exit
}

############################################################################################################################
############################################################################################################################

if ($qossettings{'ACTION'} eq _('Start'))
{
	$qossettings{'ENABLED'} = 'on';
	&General::writehash("${General::swroot}/qos/settings", \%qossettings);
	&General::system("/usr/local/bin/qosctrl", "generate");
	&General::system("/usr/local/bin/qosctrl", "start");
	&General::log("ipfire", "QoS started");
}
elsif ($qossettings{'ACTION'} eq _('Stop'))
{
	$qossettings{'ENABLED'} = 'off';
	&General::writehash("${General::swroot}/qos/settings", \%qossettings);
	&General::system("/usr/local/bin/qosctrl", "stop");
	&General::system("/usr/local/bin/qosctrl", "generate");
	&General::log("ipfire", "QoS stopped");
}
elsif ($qossettings{'ACTION'} eq _('Restart'))
{
	if ($qossettings{'ENABLED'} eq 'on'){
		&General::system("/usr/local/bin/qosctrl", "stop");
		&General::system("/usr/local/bin/qosctrl", "generate");
		&General::system("/usr/local/bin/qosctrl", "start");
		&General::log("ipfire", "QoS restarted");
	}
}
elsif ($qossettings{'ACTION'} eq _('Save'))
{
	if ($qossettings{'DEF_INC_SPD'} eq '') {
		$qossettings{'DEF_INC_SPD'} = int($qossettings{'INC_SPD'} * 0.9);
	}
	if ($qossettings{'DEF_OUT_SPD'} eq '') {
		$qossettings{'DEF_OUT_SPD'} = int($qossettings{'OUT_SPD'} * 0.9);
	}
	&General::writehash("${General::swroot}/qos/settings", \%qossettings);
}
elsif ($qossettings{'ACTION'} eq _('Preset') )
{
	if (($qossettings{'OUT_SPD'} > 0) && ($qossettings{'INC_SPD'} > 0)) {
		my @UP;
		#print "UP<br />";
		for(my $i = 1; $i <= 10; $i++) {
		$UP[$i] = int($qossettings{'OUT_SPD'} / $i );
		#print $i."=".$UP[$i]." ";
		}
		my @DOWN;
		#print "<br /><br />Down<br />";
		for(my $i = 1; $i <= 20; $i++) {
		$DOWN[$i] = int($qossettings{'INC_SPD'} / $i);
		#print $i."=".$DOWN[$i]." ";
		}
		&General::write_file($classfile, <<END) or die "Unable to write $classfile";
imq0;200;1;$DOWN[20];$DOWN[1];;;8;VoIP;
imq0;203;4;$DOWN[20];$DOWN[1];;;0;VPN;
imq0;204;5;$DOWN[20];$DOWN[1];;;8;Webtraffic;
imq0;210;6;1;$DOWN[1];;;0;Default;
imq0;220;7;1;$DOWN[1];;;1;P2P;
$qossettings{'RED_DEV'};101;1;$UP[10];$UP[1];;;8;ACKs;
$qossettings{'RED_DEV'};102;2;$UP[10];$UP[1];;;8;VoIP;
$qossettings{'RED_DEV'};103;4;$UP[10];$UP[1];;;2;VPN;
$qossettings{'RED_DEV'};104;5;$UP[10];$UP[1];;;8;Webtraffic;
$qossettings{'RED_DEV'};110;6;1;$UP[1];;;0;Default;
$qossettings{'RED_DEV'};120;7;1;$UP[1];;;1;P2P;
END
		&General::write_file($level7file, <<END) or die "Unable to write $level7file";
102;$qossettings{'RED_DEV'};dns;;;
102;$qossettings{'RED_DEV'};rtp;;;
102;$qossettings{'RED_DEV'};skypetoskype;;;
103;$qossettings{'RED_DEV'};ssh;;;
103;$qossettings{'RED_DEV'};rdp;;;
104;$qossettings{'RED_DEV'};http;;;
104;$qossettings{'RED_DEV'};ssl;;;
104;$qossettings{'RED_DEV'};pop3;;;
120;$qossettings{'RED_DEV'};applejuice;;;
120;$qossettings{'RED_DEV'};bittorrent;;;
200;imq0;rtp;;;
200;imq0;skypetoskype;;;
203;imq0;ssh;;;
203;imq0;rdp;;;
204;imq0;http;;;
204;imq0;pop3;;;
204;imq0;ssl;;;
220;imq0;applejuice;;;
220;imq0;bittorrent;;;
END
		&General::write_file($portfile, <<END) or die "Unable to write $portfile";
101;$qossettings{'RED_DEV'};icmp;;;;;
102;$qossettings{'RED_DEV'};tcp;;;;53;
102;$qossettings{'RED_DEV'};udp;;;;53;
103;$qossettings{'RED_DEV'};esp;;;;;
103;$qossettings{'RED_DEV'};tcp;;1194;;;
103;$qossettings{'RED_DEV'};udp;;1194;;;
103;$qossettings{'RED_DEV'};tcp;;;;1194;
103;$qossettings{'RED_DEV'};udp;;;;1194;
103;$qossettings{'RED_DEV'};udp;;4500;;4500;
103;$qossettings{'RED_DEV'};udp;;500;;500;
104;$qossettings{'RED_DEV'};tcp;;;;80;
200;imq0;icmp;;;;;
203;imq0;esp;;;;;
203;imq0;tcp;;;;1194;
203;imq0;udp;;;;1194;
203;imq0;tcp;;1194;;;
203;imq0;udp;;1194;;;
203;imq0;udp;;4500;;4500;
203;imq0;udp;;500;;500;
204;imq0;tcp;;80;;;
END
		if ($qossettings{'DEF_INC_SPD'} eq '') {
			$qossettings{'DEF_INC_SPD'} = int($qossettings{'INC_SPD'} * 0.9);
		}
		if ($qossettings{'DEF_OUT_SPD'} eq '') {
			$qossettings{'DEF_OUT_SPD'} = int($qossettings{'OUT_SPD'} * 0.9);
		}
		$qossettings{'DEFCLASS_INC'} = "210";
		$qossettings{'DEFCLASS_OUT'} = "110";
		$qossettings{'ENABLED'} = 'on';
		&General::writehash("${General::swroot}/qos/settings", \%qossettings);
		&General::system("/usr/local/bin/qosctrl", "generate");
		&General::system("/usr/local/bin/qosctrl", "start");
		&General::log("ipfire", "QoS started");
	} else {
		$message = _('You will need to enter your downstream and upstream bandwidth!');
	}
}
elsif ($qossettings{'ACTION'} eq _('Status') )
{
	&Header::openbox('100%', 'left', _('QoS Status'));
	if ($qossettings{'ENABLED'} eq 'on'){
		my @output = &General::system_output("/usr/local/bin/qosctrl", "status");
		&Header::pre(join("", @output));
	} else { print _('QoS is not enabled!'); }
	&Header::closebox();
	&Header::closepage();
	exit
}
elsif ($qossettings{'ACTION'} eq _('Add Parent Class') )
{
	&parentclass();
	&Header::closepage();
	exit
}
elsif ($qossettings{'ACTION'} eq _('Add Rule'))
{
	&Header::openbox('100%', 'center', _('Add Rule'));
	print <<END
		<p class='has-text-centered'>@{[ _('Choose <strong>one</strong> of the following rules.') ]}</p>
		<p class='has-text-centered'>
			<input type="button" data-toggle="#l7rule" value='@{[ _('Level7-Rule') ]}' />
			<input type="button" data-toggle="#portrule" value='@{[ _('Port-Rule') ]}' />
			<input type="button" data-toggle="#tosrule" value='@{[ _('TOS Rule') ]}' />
		</p>
END
;
	print UI::Form::button_bar(
		{ label => _('Back') },
	);
	&Header::closebox();
	print <<END
		<div id='l7rule'@{[ $rule_error eq 'level7' ? '' : " class='is-hidden'" ]}>
END
;
		&level7rule();
	print <<END
		</div>
		<div id='portrule'@{[ $rule_error eq 'port' ? '' : " class='is-hidden'" ]}>
END
;
		&portrule();
	print <<END
		</div>
		<div id='tosrule'@{[ $rule_error eq 'tos' ? '' : " class='is-hidden'" ]}>
END
;
		&tosrule();
	print <<END
		</div>
END
;
	&Header::closepage();
	exit
}
if ($qossettings{'ACTIONBW'} eq _('Change Speeds') )
{
	&Header::errorbox($errormessage);
	&changebandwidth();
	&Header::closepage();
	exit
}
if ($qossettings{'ACTIONDEF'} eq _('Change Standard Classes') )
{
	&Header::errorbox($errormessage);
	&changedefclasses();
	&Header::closepage();
	exit
}

&General::readhash("${General::swroot}/qos/settings", \%qossettings);

my $status = _('STOPPED');
if ( $qossettings{'ENABLED'} eq 'on' ) {
  $status = _('RUNNING');
}

if ( $netsettings{'RED_TYPE'} ne 'PPPOE' ) {
	$qossettings{'RED_DEV'} = $netsettings{'RED_DEV'};
}

&Header::errorbox($errormessage);

############################################################################################################################
############################################################################################################################

&Header::opensection(&Header::escape(_('Quality of Service')));

if ( $message ne "" ) {
	print "<p class='has-text-danger'>$message</p>\n";
}

print "<div class='status is-large " . (($qossettings{'ENABLED'} eq 'on') ? "is-running" : "is-stopped") . "'>"
	. &Header::escape($status) . "</div>\n";

# Only the buttons that make sense are shown
print UI::Form::button_bar(
	($qossettings{'ENABLED'} eq 'on')
		? ( { label => _('Stop') }, { label => _('Restart') } )
		: ( { label => _('Start') } ),
);

my @facts = ();

if (($qossettings{'OUT_SPD'} ne '') && ($qossettings{'INC_SPD'} ne '')) {
	push(@facts,
		[ _('Downlink Speed'), &Header::escape("$qossettings{'INC_SPD'} kbit/s") ],
		[ _('Uplink Speed'),   &Header::escape("$qossettings{'OUT_SPD'} kbit/s") ],
	);
}

if (($qossettings{'DEFCLASS_OUT'} ne '') && ($qossettings{'DEFCLASS_INC'} ne '')) {
	push(@facts,
		[ _('Downlink Standard Class'), &Header::escape($qossettings{'DEFCLASS_INC'}) ],
		[ _('Uplink Standard Class'),   &Header::escape($qossettings{'DEFCLASS_OUT'}) ],
	);
}

print &Header::facts(@facts);

my @buttons = ();

push(@buttons, { label => _('Change Speeds'), name => "ACTIONBW" })
	if (($qossettings{'OUT_SPD'} ne '') && ($qossettings{'INC_SPD'} ne ''));

if (($qossettings{'DEFCLASS_OUT'} ne '') && ($qossettings{'DEFCLASS_INC'} ne '')) {
	push(@buttons,
		{ label => _('Change Standard Classes'), name => "ACTIONDEF" },
		{ label => _('Add Parent Class') },
		{ label => _('Status') },
	);
}

print UI::Form::button_bar(@buttons) if (@buttons);

&Header::closesection();

if ( ($qossettings{'OUT_SPD'} eq '') || ($qossettings{'INC_SPD'} eq '') ) {
	&changebandwidth();
	&Header::closepage();
	exit
}

if ( ($qossettings{'DEFCLASS_INC'} eq '') || ($qossettings{'DEFCLASS_OUT'} eq '') ) {
	&changedefclasses();
	&Header::closepage();
	exit
}

&Header::openbox('100%', 'center', "$qossettings{'RED_DEV'} @{[ _('Graph') ]}, @{[ _('Uplink') ]}");
&Graphs::makegraphbox("qos-$qossettings{'RED_DEV'}");
&Header::closebox();
&Header::openbox('100%', 'center', "$qossettings{'IMQ_DEV'} @{[ _('Graph') ]}, @{[ _('Downlink') ]}");
&Graphs::makegraphbox("qos-$qossettings{'IMQ_DEV'}");
&Header::closebox();

&showclasses($qossettings{'RED_DEV'});
&showclasses($qossettings{'IMQ_DEV'});

&Header::closepage();

############################################################################################################################
############################################################################################################################

sub changedefclasses {
	&Header::openbox('100%', 'center', _('Standard Classes'));

	my $form = UI::Form->new(values => \%qossettings);

	$form->row(undef, &Header::escape(_('Enter the standard class for non-filtered packets.')));
	$form->select("DEFCLASS_INC", _('Download:'), options => [ 200 .. 220 ]);
	$form->select("DEFCLASS_OUT", _('Upload:'), options => [ 100 .. 120 ]);

	$form->submit(_('Save'));
	$form->submit(_('Back'), formnovalidate => 1) if ($qossettings{'ACTIONDEF'} eq _('Change Standard Classes'));

	print $form->render();

	&Header::closebox();
}

sub changebandwidth {
	&Header::openbox('100%', 'center', _('Bandwidth Settings'));

	if ($qossettings{'ENABLED'} eq 'on') {
		print _('You cannot change the bandwidth settings while QoS is enabled. Disable QoS first.');
		print "<p class='has-text-centered'><a href='/cgi-bin/qos.cgi'>" . &Header::icon("back") . "</a></p>";
	} else {
		my $form = UI::Form->new(values => \%qossettings, hidden => { DEF_OUT_SPD => "", DEF_INC_SPD => "" });

		$form->row(undef, _('Enter your Down- and Uplink-Speed <br> and then press <em>Save</em>.'));
		$form->text("INC_SPD", _('Downlink Speed (kbit/sec):'), maxlength => 8);
		$form->text("OUT_SPD", _('Uplink Speed (kbit/sec):'), maxlength => 8);
		$form->select("CAKE_PROFILE", _('Link-Layer Encapsulation:'), options => [
			map { [ $_, $CAKE_PROFILES{$_} ] } sort { $CAKE_PROFILES{$a} cmp $CAKE_PROFILES{$b} } keys %CAKE_PROFILES
		]);

		$form->submit(_('Preset'));
		$form->submit(_('Save'));
		$form->submit(_('Back'), formnovalidate => 1) if ($qossettings{'ACTIONBW'} eq _('Change Speeds'));
		$form->submit(_('Reset'), type => "reset", name => "ACTION");

		print $form->render();

		print "<p class='has-text-danger'>" . &Header::escape(_('You have two options to set up QoS: Either you press the Save button and create the classes and rules on your own, or you press the Preset button and the classes and rules are created from a template.')) . "</p>\n";
	}

	&Header::closebox();
}

sub parentclass {
	&Header::openbox('100%', 'center', _('Parent Class'));

	my $form = UI::Form->new(values => \%qossettings, rules => \@class_rules);

	if ( $message ne "" ) {
		$form->row(undef, $message);
	}

	# The interface and the class cannot be changed when editing a class
	my $edit = ( $qossettings{'EDIT'} eq 'yes' );

	if ($edit) {
		$form->hidden("EDIT", "yes");
		$form->hidden("CLASS", $qossettings{'CLASS'});
		$form->hidden("DEVICE", $qossettings{'DEVICE'});
		$form->hidden("TOS", $qossettings{'TOS'});
	}

	if ($qossettings{'MINBWDTH'} eq "") { $qossettings{'MINBWDTH'} = "1"; }

	$form->row(undef, _('Enter your settings <br> and then press <em>Save</em>.'));
	$form->select("DEVICE", _('Interface:'), disabled => $edit, options => [
		$qossettings{'RED_DEV'},
		$qossettings{'IMQ_DEV'},
	]);
	$form->select("CLASS", _('Class:'), disabled => $edit, options => [ 100 .. 120, 200 .. 220 ]);
	$form->select("PRIO", _('Priority:'), options => [ 1 .. 7 ]);
	$form->text("MINBWDTH", _('Guaranteed Bandwidth:'), size => 20, maxlength => 8);
	$form->text("MAXBWDTH", _('Maximum Bandwidth') . ":", size => 20, maxlength => 8);
	$form->text("BURST", "Burst:", size => 20, maxlength => 8);
	$form->text("CBURST", "Ceilburst:", size => 20, maxlength => 8);
	$form->text("REMARK", _('Remark:'), size => 40, maxlength => 40);

	$form->submit(_('Save'), name => "DOCLASS");
	$form->submit(_('Back'), formnovalidate => 1);
	$form->submit(_('Reset'), type => "reset");

	print $form->render();

	&Header::closebox();
}

sub level7rule {
	&Header::openbox('100%', 'center', _('Level7-Rule'));

	my $form = UI::Form->new(values => \%qossettings, hidden => { CLASS => $qossettings{'CLASS'} });

	if ( $message ne "" ) {
		$form->row(undef, "<span class='has-text-danger'>$message</span>");
	}

	$form->row(undef, &Header::escape(_('Current Class:') . " " . $qossettings{'CLASS'}));
	$form->row(undef, _('Enter your settings <br> and then press <em>Save</em>.'));

	my @protocols = ();

	foreach $direntry (&General::list_directory("/etc/l7-protocols/protocols"))
	{
		next if -d "/etc/l7-protocols/protocols/$direntry";
		@proto = split( /\./, $direntry );
		push(@protocols, $proto[0]);
	}

	$form->select("L7PROT", _('Protocol:'), options => \@protocols);
	$form->text("QIP", _('Source IP:'), maxlength => 31);
	$form->text("DIP", _('Destination IP:'), maxlength => 31);

	$form->submit(_('Save'), name => "DOLEVEL7");

	print $form->render();

	print "<p class='has-text-danger'><em>" . _('The rule <strong>must</strong> be saved, otherwise it will be discarded!') . "</em></p>\n";

	&Header::closebox();
}

sub portrule {
	&Header::openbox('100%', 'center', _('Add Port Rule'));

	my $form = UI::Form->new(values => \%qossettings, hidden => { CLASS => $qossettings{'CLASS'} });

	if ( $message ne "" ) {
		$form->row(undef, "<span class='has-text-danger'>$message</span>");
	}

	$form->row(undef, _('Enter your settings <br> and then press <em>Save</em>.'));
	$form->select("PPROT", _('Protocol:'), options => [ sort { $a cmp $b } &getprotocols() ]);
	$form->text("QPORT", _('Source Port:'), maxlength => 11);
	$form->text("DPORT", _('Destination Port:'), maxlength => 11);
	$form->text("QIP", _('Source IP:'), maxlength => 31);
	$form->text("DIP", _('Destination IP:'), maxlength => 31);

	$form->submit(_('Save'), name => "DOPORT");

	print $form->render();

	&Header::closebox();
}

sub tosrule {
	&Header::openbox('100%', 'center', _('TOS-Rule'));

	my $form = UI::Form->new(values => \%qossettings, hidden => { CLASS => $qossettings{'CLASS'} });

	if ( $message ne "" ) {
		$form->row(undef, "<span class='has-text-danger'>$message</span>");
	}

	$form->row(undef, &Header::escape(_('Current Class:') . " " . $qossettings{'CLASS'}));
	$form->row(undef, _('Activate or deactivate TOS-bits <br> and then press <em>Save</em>.'));
	$form->radio("TOS", undef, options => [
		[ "8", _('Minimum Delay') . " (8)" ],
		[ "4", _('Maximum Throughput') . " (4)" ],
		[ "2", _('Maximum Reliability') . " (2)" ],
		[ "1", _('Minimum Costs') . " (1)" ],
	]);

	$form->submit(_('Save'), name => "DOTOS");

	print $form->render();

	&Header::closebox();
}

sub showclasses {
	$qossettings{'DEV'} = shift;
	-e $classfile or die "Unable to read $classfile";
	@classes = &General::read_file($classfile, { keep_newlines => 1 });
	if (@classes) {
		-e $level7file or die "Unable to read $level7file";
		@l7rules = &General::read_file($level7file, { keep_newlines => 1 });
		-e $tosfile or die "Unable to read $tosfile";
		@tosrules = &General::read_file($tosfile, { keep_newlines => 1 });
		-e $portfile or die "Unable to read $portfile";
		@portrules = &General::read_file($portfile, { keep_newlines => 1 });
		foreach $classentry (sort @classes)
		{
			@classline = split( /\;/, $classentry );
			if ( $classline[0] eq $qossettings{'DEV'} )
			{
				&Header::openbox('100%', 'center', "@{[ _('Class:') ]} $classline[1] $classline[8]");

				my $table = UI::Table->new(
					columns => [
						{ title => _('Interface'), align => "center" },
						{ title => _('Class'), align => "center" },
						{ title => _('Priority'), align => "center" },
						{ title => _('Guaranteed Bandwidth'), align => "center" },
						{ title => _('Maximum Bandwidth'), align => "center" },
						{ title => "Burst", align => "center" },
						{ title => "Ceil Burst", align => "center" },
						{ title => "TOS", align => "center" },
					],
					legend => 0,
				);

				$table->add_row([ @classline[0 .. 7] ], actions => [
					{ action => _('Add Rule'), image => "add", hidden => { CLASS => $classline[1] } },
					{ field => "DOCLASS", action => _('Edit'), image => "edit", hidden => { CLASS => $classline[1] } },
					{ field => "DOCLASS", action => _('Delete'), image => "delete", hidden => { CLASS => $classline[1] } },
				]);

				$table->add_row([
					{ html => "<strong>" . &Header::escape(_('Remark:')) . "</strong>", class => "has-text-right", colspan => 2 }, undef,
					{ text => $classline[8], colspan => 4 }, undef, undef, undef,
					{ html => "<strong>Queueing:</strong> " . &Header::escape($classline[9]), class => "has-text-right", colspan => 2 }, undef,
				]);

				foreach $l7ruleentry (sort @l7rules)
				{
					@l7ruleline = split( /\;/, $l7ruleentry );
					next unless ( $l7ruleline[0] eq $classline[1] );

					$table->add_row([
						{ html => "<strong>" . &Header::escape(_('Level7-Protocol:')) . "</strong>", class => "has-text-right", colspan => 2 }, undef,
						{ text => $l7ruleline[2], colspan => 6 }, (undef) x 5,
					], actions => [
						{ field => "DOLEVEL7", action => _('Edit'), image => "edit", hidden => { CLASS => $l7ruleline[0], L7PROT => $l7ruleline[2] } },
						{ field => "DOLEVEL7", action => _('Delete'), image => "delete", hidden => { CLASS => $l7ruleline[0], L7PROT => $l7ruleline[2] } },
					]);

					if (($l7ruleline[3] ne "") || ($l7ruleline[4] ne "")) {
						$table->add_row([
							"",
							{ html => "<strong>" . &Header::escape(_('Source IP:')) . "</strong> " . &Header::escape($l7ruleline[3]), class => "has-text-right", colspan => 3 }, undef, undef,
							{ html => "<strong>" . &Header::escape(_('Destination IP:')) . "</strong> " . &Header::escape($l7ruleline[4]), class => "has-text-right", colspan => 3 }, undef, undef,
							"",
						]);
					}
				}

				foreach $portruleentry (sort @portrules)
				{
					@portruleline = split( /\;/, $portruleentry );
					next unless ( $portruleline[0] eq $classline[1] );

					my %rule = (
						CLASS => $portruleline[0],
						PPROT => $portruleline[2],
						QIP   => $portruleline[3],
						QPORT => $portruleline[4],
						DIP   => $portruleline[5],
						DPORT => $portruleline[6],
					);

					$table->add_row([
						{ html => "<strong>" . &Header::escape(_('Port-Rule:')) . "</strong>", class => "has-text-right", colspan => 2 }, undef,
						"(" . $portruleline[2] . ")",
						{ html => $portruleline[4] ? "<em>" . &Header::escape(_('Source Port:')) . "</em> " . &Header::escape($portruleline[4]) : "", colspan => 2 }, undef,
						{ html => $portruleline[6] ? "<em>" . &Header::escape(_('Destination Port:')) . "</em> " . &Header::escape($portruleline[6]) : "", colspan => 2 }, undef,
						"",
					], actions => [
						{ field => "DOPORT", action => _('Edit'), image => "edit", hidden => { %rule } },
						{ field => "DOPORT", action => _('Delete'), image => "delete", hidden => { %rule } },
					]);

					if (($portruleline[3] ne "") || ($portruleline[5] ne "")) {
						$table->add_row([
							"",
							{ html => "<strong>" . &Header::escape(_('Source IP:')) . "</strong> " . &Header::escape($portruleline[3]), class => "has-text-right", colspan => 3 }, undef, undef,
							{ html => "<strong>" . &Header::escape(_('Destination IP:')) . "</strong> " . &Header::escape($portruleline[5]), class => "has-text-right", colspan => 3 }, undef, undef,
							"",
						]);
					}
				}

				foreach $tosruleentry (sort @tosrules)
				{
					@tosruleline = split( /\;/, $tosruleentry );
					next unless ( $tosruleline[0] eq $classline[1] );

					my %names = (
						"8" => _('Minimum Delay'),
						"4" => _('Maximum Throughput'),
						"2" => _('Maximum Reliability'),
						"1" => _('Minimum Costs'),
					);

					$table->add_row([
						{ html => "<strong>TOS Bit matches:</strong>", class => "has-text-right", colspan => 2 }, undef,
						{ text => join(" ", grep { defined } ($names{$tosruleline[2]}, "($tosruleline[2])")), colspan => 6 }, (undef) x 5,
					], actions => [
						{ field => "DOTOS", action => _('Edit'), image => "edit", hidden => { CLASS => $tosruleline[0], DEV => $tosruleline[1], TOS => $tosruleline[2] } },
						{ field => "DOTOS", action => _('Delete'), image => "delete", hidden => { CLASS => $tosruleline[0], DEV => $tosruleline[1], TOS => $tosruleline[2] } },
					]);
				}

				print $table->render();

				&Header::closebox();
			}
		}
	}
}
sub validminbwdth {
	if ( $qossettings{'VALID'} eq 'yes' ) {
		if ( $qossettings{'DEVICE'} eq $qossettings{'RED_DEV'} ) {
			$qossettings{'SPD'} = $qossettings{'OUT_SPD'};
		} elsif ( $qossettings{'DEVICE'} eq $qossettings{'IMQ_DEV'} ) {
			$qossettings{'SPD'} = $qossettings{'INC_SPD'};
		}
		unless ( ( $qossettings{'MINBWDTH'} >= 1 ) && ( $qossettings{'MINBWDTH'} <= $qossettings{'SPD'} ) ) {
			$qossettings{'VALID'} = 'no';
			$message = _('Minimum bandwidth is false.');
			&UI::Validate::mark("MINBWDTH");
		}
		$qossettings{'SPD'} = '';
	}
}

sub validmaxbwdth {
	if ( $qossettings{'VALID'} eq 'yes' ) {
		if ( $qossettings{'DEVICE'} eq $qossettings{'RED_DEV'} ) {
			$qossettings{'SPD'} = $qossettings{'OUT_SPD'};
		} elsif ( $qossettings{'DEVICE'} eq $qossettings{'IMQ_DEV'} ) {
			$qossettings{'SPD'} = $qossettings{'INC_SPD'};
		}
		unless ( ( $qossettings{'MAXBWDTH'} >= 0 ) && ($qossettings{'MAXBWDTH'} >= $qossettings{'MINBWDTH'}) &&( $qossettings{'MAXBWDTH'} <= $qossettings{'SPD'} ) ) {
			$qossettings{'VALID'} = 'no';
			$message = _('Maximum bandwidth is false.');
			&UI::Validate::mark("MAXBWDTH");
		}
		$qossettings{'SPD'} = '';
	}
}

sub validruleclass {
	# Rules can only be added to the classes of both interfaces
	unless (&General::is_number($qossettings{'CLASS'}, 100, 120) ||
			&General::is_number($qossettings{'CLASS'}, 1000, 1020) ||
			&General::is_number($qossettings{'CLASS'}, 200, 220) ||
			&General::is_number($qossettings{'CLASS'}, 2000, 2020)) {
		$qossettings{'VALID'} = 'no';
		$message = _('Invalid Input');
		&UI::Validate::mark("CLASS");
	}
}

sub getprotocols {
	my @protocols = ();

	# Read the protocol names
	foreach my $line (&General::read_file("/etc/protocols", { keep_newlines => 1 })) {
		my @line = split( /\ /, $line );
		next if $line[0] =~ "#";
		push(@protocols, $line[0]);
	}

	return @protocols;
}

sub validclass {
	if ( $qossettings{'VALID'} eq 'yes' ) {
		if ( $qossettings{'DEVICE'} eq $qossettings{'RED_DEV'} ) {
			if ($qossettings{'CLASS'} < 100 || $qossettings{'CLASS'} >= 121) {
				$qossettings{'VALID'} = 'no';
				$message = _('The Class-Number does not match the interface.');
				&UI::Validate::mark("CLASS");
			}
		} elsif ( $qossettings{'DEVICE'} eq $qossettings{'IMQ_DEV'} ) {
			if ($qossettings{'CLASS'} < 200 || $qossettings{'CLASS'} >= 221) {
				$qossettings{'VALID'} = 'no';
				$message = _('The class number does not match the specified interface.');
				&UI::Validate::mark("CLASS");
			}
		}
		-e $classfile or die "Unable to read $classfile";
		@tmp = &General::read_file($classfile, { keep_newlines => 1 });
		foreach $classentry (sort @tmp)
	  	{
	  		@tmpline = split( /\;/, $classentry );

			# The edited class may exist (it will be replaced)
	  		if ( ( $tmpline[1] eq $qossettings{'CLASS'} ) && ( $qossettings{'EDIT'} ne 'yes' ) )
  			{
				$qossettings{'VALID'} = 'no';
				$message = _('The Class-Number does not match the interface.');
				&UI::Validate::mark("CLASS");
				last
			}
		}
	}
}
