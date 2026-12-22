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
use Time::Local;

# enable only the following on debugging purpose
#use warnings;
#use CGI::Carp 'fatalsToBrowser';

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";

use UI::Form;
use UI::Table;
use UI::Validate;

my %cgiparams=();
my $errormessage = '';
my $filename = "${General::swroot}/wireless/config";
my $hostsfile = "${General::swroot}/main/hosts";
our %dhcpsettings=();
our %netsettings=();

$cgiparams{'ENABLED'} = 'off';
$cgiparams{'ACTION'} = '';
$cgiparams{'VALID'} = '';
$cgiparams{'SOURCE_IP'} ='';
$cgiparams{'SOURCE_MAC'} ='';
$cgiparams{'REMARK'} ='';

&Header::getcgihash(\%cgiparams);

# The rules to check a device (the first error is shown)
my $device_rules = [
	# Commas and line breaks would break the configuration file
	"REMARK"     => { type => "pattern", pattern => qr/[^,\r\n]*/, message => _('Invalid characters in remark.') },
	"ENABLED"    => { type => "one_of", choices => [ "on", "off" ], required => 1, message => _('Invalid Input') },
	"SOURCE_IP"  => { type => "ip_address_or_subnet", message => _('Invalid Fixed IP Address') },
	"SOURCE_MAC" => { type => "mac", message => _('Invalid Fixed MAC Address') },
];

&General::readhash("${General::swroot}/dhcp/settings", \%dhcpsettings);
&General::readhash("${General::swroot}/ethernet/settings", \%netsettings);

&Header::showhttpheaders();

-e $filename or die 'Unable to open config file.';
my @current = &General::read_file($filename, { keep_newlines => 1 });

# Entries are referenced by their line number in the configuration file
if (($cgiparams{'ACTION'} eq 'add' && $cgiparams{'EDITING'} ne 'no'
		&& ($cgiparams{'EDITING'} !~ /^[1-9]\d*\z/ || $cgiparams{'EDITING'} > scalar(@current)))
	|| (($cgiparams{'ACTION'} eq 'edit' || $cgiparams{'ACTION'} eq 'remove' || $cgiparams{'ACTION'} eq 'toggle')
		&& ($cgiparams{'ID'} !~ /^[1-9]\d*\z/ || $cgiparams{'ID'} > scalar(@current))))
{
	$errormessage = _('Invalid Input');
	$cgiparams{'ACTION'} = '';
}

if ($cgiparams{'ACTION'} eq 'add')
{

	if ($cgiparams{'SOURCE_IP'} eq '' && $cgiparams{'SOURCE_MAC'} eq '')
	{
		goto ADDEXIT;
	}

	$cgiparams{'SOURCE_MAC'} =~ tr/-/:/;

	if (my @errors = &UI::Validate::check(\%cgiparams, $device_rules))
	{
		$errormessage = $errors[0];
		goto ADDERROR;
	}

	my $key = 0;
	foreach my $line (@current)
	{
		$key++;
		my @temp = split(/\,/,$line);

		if ($temp[1] ne '' && $cgiparams{'SOURCE_IP'} eq $temp[1] && $cgiparams{'EDITING'} ne $key)
		{
			$errormessage = _('Duplicate IP Address Entered');
			&UI::Validate::mark("SOURCE_IP");
			goto ADDERROR;
		}
		if ($temp[2] ne '' && lc($cgiparams{'SOURCE_MAC'}) eq lc($temp[2]) && $cgiparams{'EDITING'} ne $key)
		{
			$errormessage = _('Duplicate MAC Address Entered');
			&UI::Validate::mark("SOURCE_MAC");
			goto ADDERROR;
		}
	}

	if ($cgiparams{'SOURCE_IP'} eq '')
	{
		$cgiparams{'SOURCE_IP'} = 'NONE';
	}
	if ($cgiparams{'SOURCE_MAC'} eq '')
	{
		$cgiparams{'SOURCE_MAC'} = 'NONE';
	}

ADDERROR:
	if ($errormessage)
	{
		$cgiparams{'SOURCE_MAC'} = '' if $cgiparams{'SOURCE_MAC'} eq 'NONE';
		$cgiparams{'SOURCE_IP'} = '' if $cgiparams{'SOURCE_IP'} eq 'NONE';
	} else {
		if ($cgiparams{'EDITING'} eq 'no') {
			&General::append_file($filename, "$key,$cgiparams{'SOURCE_IP'},$cgiparams{'SOURCE_MAC'},$cgiparams{'ENABLED'},$cgiparams{'REMARK'}\n")
				or die 'Unable to open config file.';
		} else {
			my @lines = ();
			my $id = 0;
			foreach my $line (@current)
			{
				$id++;
				if ($cgiparams{'EDITING'} eq $id) {
					push(@lines, "$id,$cgiparams{'SOURCE_IP'},$cgiparams{'SOURCE_MAC'},$cgiparams{'ENABLED'},$cgiparams{'REMARK'}\n");
				} else { push(@lines, $line); }
			}
			&General::write_file($filename, @lines) or die 'Unable to open config file.';
		}
		undef %cgiparams;
		&General::log(_('Wireless Config Added'));
		&General::system('/usr/local/bin/wirelessctrl');
	}
ADDEXIT:
}

if ($cgiparams{'ACTION'} eq 'edit')
{
	my $id = 0;
	foreach my $line (@current)
	{
		$id++;
		if ($cgiparams{'ID'} eq $id)
		{
			chomp($line);
			my @temp = split(/\,/,$line);
			$cgiparams{'SOURCE_IP'}  = $temp[1];
			$cgiparams{'SOURCE_MAC'} = $temp[2];
			$cgiparams{'ENABLED'}    = $temp[3];
			$cgiparams{'REMARK'}     = $temp[4];
			$cgiparams{'SOURCE_IP'} = '' if $cgiparams{'SOURCE_IP'} eq 'NONE';
			$cgiparams{'SOURCE_MAC'} = '' if $cgiparams{'SOURCE_MAC'} eq 'NONE';
		}
	}
	&General::log(_('Wireless Config Changed'));
	&General::system('/usr/local/bin/wirelessctrl');
}

if ($cgiparams{'ACTION'} eq 'remove' || $cgiparams{'ACTION'} eq 'toggle')
{
	if ($cgiparams{'ACTION'} eq 'toggle' && !&General::is_one_of($cgiparams{'ENABLE'}, "on", "off"))
	{
		$errormessage = _('Invalid Input');
		goto TOGGLEEXIT;
	}

	my @lines = ();
	my $id = 0;
	foreach my $line (@current)
	{
		$id++;
		unless ($cgiparams{'ID'} eq $id) { push(@lines, $line); }
		elsif ($cgiparams{'ACTION'} eq 'toggle')
		{
			chomp($line);
			my @temp = split(/\,/,$line);
			push(@lines, "$temp[0],$temp[1],$temp[2],$cgiparams{'ENABLE'},$temp[4]\n");
		}
	}
	&General::write_file($filename, @lines) or die 'Unable to open config file.';
	&General::log(_('Wireless Config Changed'));
	&General::system('/usr/local/bin/wirelessctrl');
TOGGLEEXIT:
}


&Header::openpage(_('Wireless Configuration'), 1, '');


&Header::errorbox($errormessage);

# The entry that is being edited (after an error, the entry remains the same)
my $editing = undef;
if ($cgiparams{'ACTION'} eq 'edit') {
	$editing = $cgiparams{'ID'};
} elsif ($cgiparams{'ACTION'} eq 'add' && $errormessage && $cgiparams{'EDITING'} ne 'no') {
	$editing = $cgiparams{'EDITING'};
}

my @current = &General::read_file($filename);

my $table = UI::Table->new(
	columns => [
		{ title => _('Hostname'), align => "center" },
		{ title => _('Source IP'), align => "center" },
		{ title => _('MAC Address'), align => "center" },
		{ title => _('Remark'), align => "center" },
	],
);

my $id = 0;

my @curhosts = &General::read_file($hostsfile);

my $connstate = &Header::connectionstatus();
my @arp = &General::system_output("/sbin/arp", "-n");
shift @arp;

foreach my $line (@current)
{
	$id++;
	chomp($line);
	my $hname = "";
	my $toggle = "";
	my @temp = split(/\,/,$line);
	my $wirelessid = $temp[0];
	my $sourceip = $temp[1];
	my $sourcemac = $temp[2];
	if ( $sourceip eq 'NONE' ) {
		foreach my $aline ( @arp )
		{
			chomp($aline);
			my @atemp = split( m{\s+}, $aline );
			my $aipaddr = $atemp[0];
			my $amacaddr = lc( $atemp[2] );
			if ( $amacaddr eq $sourcemac ) {
				$sourceip = $aipaddr;
				last;
			}
		}
	}

	# SourceIP could now have been set by the ARP probe.
	if ( $sourceip ne 'NONE' ) {
		foreach my $hline (@curhosts)
		{
			chomp($hline);
			my @htemp = split(/\,/,$hline);
			my $hkey = $htemp[0];
			my $hipaddr = $htemp[1];
			my $hostname = $htemp[2];
			my $domainname = $htemp[3];
			if ($sourceip eq $hipaddr) {
				$hname = "$hostname.$domainname";
				last;
			}
		}
		if ( $hname eq "" ) {
			my ($aliases, $addrtype, $length, @addrs);
			($hname, $aliases, $addrtype, $length, @addrs) =
				gethostbyaddr(pack("C4", split(/\./,  $sourceip)), 2);
		}
	}

	if ($temp[3] eq 'on') { $toggle='off'; }
		else { $toggle='on'; }

	$table->add_row([ $hname, $sourceip, $sourcemac, $temp[4] ],
		actions => [
			{ action => "toggle", image => ($temp[3] eq 'on' ? "on" : "off"), hidden => { ID => $id, ENABLE => $toggle } },
			{ action => "edit",   image => "edit",   hidden => { ID => $id } },
			{ action => "remove", image => "remove", hidden => { ID => $id } },
		],
		highlight => (defined $editing && $editing eq $id),
	);
}

# There is nothing to show without any devices
if ($table->rows()) {
	&Header::openbox('100%', 'left', _('Devices on BLUE'));
	print $table->render();
	&Header::closebox();
}

my $buttontext = _('Add');
if (defined $editing) {
	&Header::openbox('100%', 'left', _('Edit Device'));
	$buttontext = _('Update');
} else {
	&Header::openbox('100%', 'left', _('Add Device'));
}

my $form = UI::Form->new(
	values => \%cgiparams,
	rules  => $device_rules,
	hidden => {
		ACTION  => "add",
		EDITING => $editing // "no",
	},
);

$form->checkbox("ENABLED", _('Enabled:'));
$form->text("SOURCE_IP", _('Source IP:'));
$form->text("SOURCE_MAC", _('Source') . " " . _('MAC Address:'));
$form->text("REMARK", _('Remark:'));

$form->submit($buttontext, name => "SUBMIT");

if (defined $editing) {
	# The Back button submits the empty form below to open the main page
	$form->submit(_('Back'), name => undef, form => "wireless-return", formnovalidate => 1);
}

print $form->render();
print "<form method='get' action='/cgi-bin/wireless.cgi' id='wireless-return'></form>\n";

&Header::closebox();

if ( $dhcpsettings{"ENABLE_BLUE"} eq 'on') {
	&printblueleases;
}


&Header::closepage();

sub printblueleases
{
	my %entries = ();

	&Header::openbox('100%', 'left', _('Current DHCP Leases on BLUE'));

	my $table = UI::Table->new(
		columns => [
			{ title => _('IP Address'), align => "center" },
			{ title => _('MAC Address'), align => "center" },
			{ title => _('Hostname'), align => "center" },
			{ title => _('Lease Expires') . " (local time d/m/y)", align => "center" },
		],
	);

	my ($ip, $endtime, $ether, $hostname, @record, $record);
	open(LEASES,"/var/state/dhcp/dhcpd.leases") or die "Can't open dhcpd.leases";
	while (my $line = <LEASES>) {
		next if( $line =~ /^\s*#/ );
		chomp($line);
		my @temp = split (' ', $line);

		if ($line =~ /^\s*lease/) {
			$ip = $temp[1];
			# All fields are not necessarily read. Clear everything
			$endtime = 0;
			$ether = "";
			$hostname = "";
		} elsif ($line =~ /^\s*ends never;/) {
			$endtime = 'never';
		} elsif ($line =~ /^\s*ends/) {
			$line =~ /(\d+)\/(\d+)\/(\d+) (\d+):(\d+):(\d+)/;
			$endtime = timegm($6, $5, $4, $3, $2 - 1, $1 - 1900);
		} elsif ($line =~ /^\s*hardware ethernet/) {
			$ether = $temp[2];
			$ether =~ s/;//g;
		} elsif ($line =~ /^\s*client-hostname/) {
			shift (@temp);
			$hostname = join (' ',@temp);
			$hostname =~ s/;//g;
			$hostname =~ s/\"//g;
		} elsif ($line eq "}") {
			# Select records in Blue subnet
			if ( &Network::ip_address_in_network($ip, $netsettings{"BLUE_NETADDRESS"} . "/" . $netsettings{"BLUE_NETMASK"}) ) {
				@record = ('IPADDR',$ip,'ENDTIME',$endtime,'ETHER',$ether,'HOSTNAME',$hostname);
				$record = {};                           	# create a reference to empty hash
				%{$record} = @record;                   	# populate that hash with @record
				$entries{$record->{'IPADDR'}} = $record;	# add this to a hash of hashes
			}
		}
	}
	close(LEASES);

	# Sort by IP address
	foreach my $key (sort { &Network::compare_ip_addresses($a, $b) } keys %entries) {
		my $hostname = $entries{$key}->{HOSTNAME};
		my $expires;
		my $expired = 0;

		if ($entries{$key}->{ENDTIME} eq 'never') {
			$expires = _('Unlimited Time');
		} else {
			my ($sec, $min, $hour, $mday, $mon, $year, $wday, $yday, $dst);
			($sec, $min, $hour, $mday, $mon, $year, $wday, $yday, $dst) = localtime ($entries{$key}->{ENDTIME});
			$expires = sprintf ("%02d/%02d/%d %02d:%02d:%02d",$mday,$mon+1,$year+1900,$hour,$min,$sec);

			# Expired leases are struck through
			$expired = ($entries{$key}->{ENDTIME} < time());
		}

		$table->add_row([
			$entries{$key}->{IPADDR},
			$entries{$key}->{ETHER},
			$hostname,
			$expires,
		],
			actions => [
				{
					action => "add",
					image  => "copy",
					title  => _('Add Device'),
					hidden => {
						SOURCE_IP  => "",
						SOURCE_MAC => $entries{$key}->{ETHER},
						REMARK     => ($hostname ne '' ? $hostname : _('Device')) . " " . _('Added From DHCP Lease List'),
						ENABLED    => "on",
						EDITING    => "no",
					},
				},
			],
			class => ($expired ? "is-expired" : undef),
		);
	}

	print $table->render();

	&Header::closebox();
}

