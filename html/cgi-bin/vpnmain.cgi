#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2007-2026  IPFire Team  <info@ipfire.org>                     #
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

use Data::UUID;
use MIME::Base64;
use Net::DNS;
use File::Copy;
use File::Temp qw/ tempfile tempdir /;
use strict;
use Sort::Naturally;
use Sys::Hostname;
# enable only the following on debugging purpose
#use warnings;
#use CGI::Carp 'fatalsToBrowser';

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";
require "${General::swroot}/countries.pl";

#workaround to suppress a warning when a variable is used only once
my @dummy = ( ${Header::colourgreen}, ${Header::colourblue} );
undef (@dummy);

###
### Initialize variables
###
my $sleepDelay = 4; # after a call to ipsecctrl S or R, wait this delay (seconds) before reading status (let the ipsec do its job)
my %netsettings=();
our %cgiparams=();
our %vpnsettings=();
my %checked=();
my %confighash=();
my %cahash=();
my %selected=();
my $warnmessage = '';
my $errormessage = '';

my %color = ();
my %mainsettings = ();
&General::readhash("${General::swroot}/main/settings", \%mainsettings);
&General::readhash("/srv/web/ipfire/html/themes/ipfire/include/colors.txt", \%color);

&General::readhash("${General::swroot}/ethernet/settings", \%netsettings);

my %INACTIVITY_TIMEOUTS = (
	300		=> _('5 Minutes'),
	600		=> _('10 Minutes'),
	900		=> _('15 Minutes'),
	1800		=> _('30 Minutes'),
	3600		=> _('One Hour'),
	43200		=> _('12 Hours'),
	86400		=> _('24 Hours'),
	0		=> "- @{[ _('Unlimited') ]} -",
);

# Load aliases
my %aliases;
&Network::get_aliases(\%aliases);

my $col="";

$cgiparams{'ENABLED'} = 'off';
$cgiparams{'EDIT_ADVANCED'} = 'off';
$cgiparams{'ACTION'} = '';
$cgiparams{'CA_NAME'} = '';
$cgiparams{'KEY'} = '';
$cgiparams{'TYPE'} = '';
$cgiparams{'ADVANCED'} = '';
$cgiparams{'NAME'} = '';
$cgiparams{'LOCAL_SUBNET'} = '';
$cgiparams{'REMOTE_SUBNET'} = '';
$cgiparams{'LOCAL'} = '';
$cgiparams{'REMOTE'} = '';
$cgiparams{'LOCAL_ID'} = '';
$cgiparams{'REMOTE_ID'} = '';
$cgiparams{'REMARK'} = '';
$cgiparams{'PSK'} = '';
$cgiparams{'BASE_64'} = '';
$cgiparams{'CERT_NAME'} = '';
$cgiparams{'CERT_EMAIL'} = '';
$cgiparams{'CERT_OU'} = '';
$cgiparams{'CERT_ORGANIZATION'} = '';
$cgiparams{'CERT_CITY'} = '';
$cgiparams{'CERT_STATE'} = '';
$cgiparams{'CERT_COUNTRY'} = '';
$cgiparams{'SUBJECTALTNAME'} = '';
$cgiparams{'CERT_PASS1'} = '';
$cgiparams{'CERT_PASS2'} = '';
$cgiparams{'ROOTCERT_HOSTNAME'} = '';
$cgiparams{'ROOTCERT_COUNTRY'} = '';
$cgiparams{'P12_PASS'} = '';
$cgiparams{'ROOTCERT_ORGANIZATION'} = '';
$cgiparams{'ROOTCERT_HOSTNAME'} = '';
$cgiparams{'ROOTCERT_EMAIL'} = '';
$cgiparams{'ROOTCERT_OU'} = '';
$cgiparams{'ROOTCERT_CITY'} = '';
$cgiparams{'ROOTCERT_STATE'} = '';
$cgiparams{'RW_ENDPOINT'} = '';
$cgiparams{'RW_NET'} = '';
$cgiparams{'DPD_DELAY'} = '30';
$cgiparams{'DPD_TIMEOUT'} = '120';
$cgiparams{'FORCE_MOBIKE'} = 'off';
$cgiparams{'START_ACTION'} = 'route';
$cgiparams{'INACTIVITY_TIMEOUT'} = 1800;
$cgiparams{'MODE'} = "tunnel";
$cgiparams{'INTERFACE_MODE'} = "";
$cgiparams{'INTERFACE_ADDRESS'} = "";
$cgiparams{'INTERFACE_MTU'} = 1500;
$cgiparams{'DNS_SERVERS'} = "";
&Header::getcgihash(\%cgiparams, {'wantfile' => 1, 'filevar' => 'FH'});

my %APPLE_CIPHERS = (
	"aes256gcm128" => "AES-256-GCM",
	"aes128gcm128" => "AES-128-GCM",
	"aes256"       => "AES-256",
	"aes128"       => "AES-128",
	"3des"         => "3DES",
);

my %APPLE_INTEGRITIES = (
	"sha2_512" => "SHA2-512",
	"sha2_384" => "SHA2-384",
	"sha2_256" => "SHA2-256",
	"sha1"     => "SHA1-160",
);

my %APPLE_DH_GROUPS = (
	"768" => 1,
	"1024" => 2,
	"1536" => 5,
	"2048" => 14,
	"3072" => 15,
	"4096" => 16,
	"6144" => 17,
	"8192" => 18,
	"e256" => 19,
	"e384" => 20,
	"e521" => 21,
);

###
### Useful functions
###
sub valid_dns_host {
	my $hostname = $_[0];
	unless ($hostname) { return "No hostname"};
	my $res = new Net::DNS::Resolver;
	my $query = $res->search("$hostname");
	if ($query) {
		foreach my $rr ($query->answer) {
			## Potential bug - we are only looking at A records:
			return 0 if $rr->type eq "A";
		}
	} else {
		return $res->errorstring;
	}
}
###
### Just return true is one interface is vpn enabled
###
sub vpnenabled {
	return ($vpnsettings{'ENABLED'} eq 'on');
}
###
### old version: maintain serial number to one, without explication.
### this: let the counter go, so that each cert is numbered.
###
sub cleanssldatabase {
	if (open(FILE, ">${General::swroot}/certs/serial")) {
		print FILE "01";
		close FILE;
	}
	if (open(FILE, ">${General::swroot}/certs/index.txt")) {
		print FILE "";
		close FILE;
	}
	if (open(FILE, ">${General::swroot}/certs/index.txt.attr")) {
		print FILE "unique_subject = yes";
		close FILE;
	}
	unlink ("${General::swroot}/certs/index.txt.old");
	unlink ("${General::swroot}/certs/index.txt.attr.old");
	unlink ("${General::swroot}/certs/serial.old");
}

###
### Call openssl and return errormessage if any
###
sub callssl ($) {
	my $opt = shift;
	my $retssl = `/usr/bin/openssl $opt 2>&1`; #redirect stderr
	my $ret = '';

	if ($?) {
		foreach my $line (split (/\n/, $retssl)) {
			&General::log("charon", "$line") if (0); # 1 for verbose logging
			$ret .= '<br>' . &Header::escape($line);
		}
	}

	return $ret ? "@{[ _('OpenSSL Produced an Error:') ]} $ret" : '' ;
}
###
### Obtain a CN from given cert
###
sub getCNfromcert ($) {
	#&General::log("charon", "Extracting name from $_[0]...");
	my @output = &General::system_output("/usr/bin/openssl", "x509", "-text", "-in", "$_[0]");
	my $temp;
	foreach my $line (@output) {
		$line =~ /Subject:.*CN\s*=\s*(.*)[\n]/;
		$temp = $1;
		$temp =~ s+/Email+, E+;
		$temp =~ s/ ST = / S = /;
		$temp =~ s/,//g;
		$temp =~ s/\'//g;
	}
	return $temp;
}
###
### Obtain Subject from given cert
###
sub getsubjectfromcert ($) {
	#&General::log("charon", "Extracting subject from $_[0]...");
	my @output = &General::system_output("/usr/bin/openssl", "x509", "-text", "-in", "$_[0]");
	my $temp;
	foreach my $line (@output) {
		$line =~ /Subject: (.*)[\n]/;
		$temp = $1;
		$temp =~ s+/Email+, E+;
		$temp =~ s/ ST = / S = /;
	}
	return $temp;
}
###
### Combine local subnet and connection name to make a unique name for each connection section
### (this sub is not used now)
###
sub makeconnname ($) {
	my $conn = shift;
	my $subnet = shift;

	$subnet =~ /^(.*?)\/(.*?)$/; # $1=IP $2=mask
	my $ip = unpack('N', &Socket::inet_aton($1));
	if (length ($2) > 2) {
		my $mm = unpack('N', &Socket::inet_aton($2));
		while ( ($mm & 1)==0 ) {
			$ip >>= 1;
			$mm >>= 1;
		};
	} else {
		$ip >>= (32 - $2);
	}
	return sprintf ("%s-%X", $conn, $ip);
}
###
### Write a config file.
###
###Type=Host : GUI can choose the interface used (RED,GREEN,BLUE) and
###		the side is always defined as 'left'.
###

sub writeipsecfiles {
	my %lconfighash = ();
	my %lvpnsettings = ();
	&General::readhasharray("${General::swroot}/vpn/config", \%lconfighash);
	&General::readhash("${General::swroot}/vpn/settings", \%lvpnsettings);

	open(CONF, ">${General::swroot}/vpn/ipsec.conf") or die "Unable to open ${General::swroot}/vpn/ipsec.conf: $!";
	open(SECRETS, ">${General::swroot}/vpn/ipsec.secrets") or die "Unable to open ${General::swroot}/vpn/ipsec.secrets: $!";
	flock CONF, 2;
	flock SECRETS, 2;
	print CONF "version 2\n\n";
	print CONF "conn %default\n";
	print CONF "\tkeyingtries=%forever\n";
	print CONF "\n";

	# Add user includes to config file
	if (-e "/etc/ipsec.user.conf") {
		print CONF "include /etc/ipsec.user.conf\n";
		print CONF "\n";
	}

	print SECRETS "include /etc/ipsec.user.secrets\n";

	if (-f "${General::swroot}/certs/hostkey.pem") {
		print SECRETS ": RSA ${General::swroot}/certs/hostkey.pem\n"
	}
	my $last_secrets = ''; # old the less specifics connections

	foreach my $key (keys %lconfighash) {
		next if ($lconfighash{$key}[0] ne 'on');

		#remote peer is not set? => use '%any'
		$lconfighash{$key}[10] = '%any' if ($lconfighash{$key}[10] eq '');

		# Field 6 might be "off" on old installations
		if ($lconfighash{$key}[6] eq "off") {
			$lconfighash{$key}[6] = $lvpnsettings{"VPN_IP"};
		}

		my $localside;
		if ($lconfighash{$key}[6]) {
			$localside = $lconfighash{$key}[6];
		} else {
			$localside = "%defaultroute";
		}

		my $interface_mode = $lconfighash{$key}[36];

		print CONF "conn $lconfighash{$key}[1]\n";
		print CONF "\tleft=$localside\n";

		if ($interface_mode eq "gre") {
			print CONF "\tleftprotoport=gre\n";
		} elsif ($interface_mode eq "vti") {
			print CONF "\tleftsubnet=0.0.0.0/0\n";
		} else {
			print CONF "\tleftsubnet=" . &make_subnets("left", $lconfighash{$key}[8]) . "\n";
		}

		print CONF "\tleftfirewall=yes\n";
		print CONF "\tlefthostaccess=yes\n";

		# Always send the host certificate
		if ($lconfighash{$key}[3] eq 'host') {
			print CONF "\tleftsendcert=always\n";
		}

		print CONF "\tright=$lconfighash{$key}[10]\n";

		if ($lconfighash{$key}[3] eq 'net') {
			if ($interface_mode eq "gre") {
				print CONF "\trightprotoport=gre\n";
			} elsif ($interface_mode eq "vti") {
				print CONF "\trightsubnet=0.0.0.0/0\n";
			} else {
				print CONF "\trightsubnet=" . &make_subnets("right", $lconfighash{$key}[11]) . "\n";
			}
		}

		# Local Cert and Remote Cert (unless auth is DN dn-auth)
		if ($lconfighash{$key}[4] eq 'cert') {
			print CONF "\tleftcert=${General::swroot}/certs/hostcert.pem\n";
			print CONF "\trightcert=${General::swroot}/certs/$lconfighash{$key}[1]cert.pem\n" if ($lconfighash{$key}[2] ne '%auth-dn');
		}

		# Local and Remote IDs
		print CONF "\tleftid=\"$lconfighash{$key}[7]\"\n" if ($lconfighash{$key}[7]);
		print CONF "\trightid=\"$lconfighash{$key}[9]\"\n" if ($lconfighash{$key}[9]);

		# Set mode
		if ($lconfighash{$key}[35] eq "transport") {
			print CONF "\ttype=transport\n";
		} else {
			print CONF "\ttype=tunnel\n";
		}

		# Add mark for VTI
		if ($interface_mode eq "vti") {
			print CONF "\tmark=$key\n";
		}

		# Is PFS enabled?
		my $pfs = $lconfighash{$key}[28] eq 'on' ? 'on' : 'off';

		# Algorithms
		if ($lconfighash{$key}[18] && $lconfighash{$key}[19] && $lconfighash{$key}[20]) {
			my @encs	= split('\|', $lconfighash{$key}[18]);
			my @ints	= split('\|', $lconfighash{$key}[19]);
			my @groups	= split('\|', $lconfighash{$key}[20]);

			my @algos = &make_algos("ike", \@encs, \@ints, \@groups, 1);
			print CONF "\tike=" . join(",", @algos);

			if ($lconfighash{$key}[24] eq 'on') { #only proposed algorythms?
				print CONF "!\n";
			} else {
				print CONF "\n";
			}
		}

		if ($lconfighash{$key}[21] && $lconfighash{$key}[22]) {
			my @encs	= split('\|', $lconfighash{$key}[21]);
			my @ints	= split('\|', $lconfighash{$key}[22]);
			my @groups	= split('\|', $lconfighash{$key}[23]);

			# Use IKE grouptype if no ESP group type has been selected
			# (for backwards compatibility)
			if ($lconfighash{$key}[23] eq "") {
				@groups = split('\|', $lconfighash{$key}[20]);
			}

			my @algos = &make_algos("esp", \@encs, \@ints, \@groups, ($pfs eq "on"));
			print CONF "\tesp=" . join(",", @algos);

			if ($lconfighash{$key}[24] eq 'on') { #only proposed algorythms?
				print CONF "!\n";
			} else {
				print CONF "\n";
			}
		}

		# IKE V1 or V2
		if (! $lconfighash{$key}[29]) {
			$lconfighash{$key}[29] = "ikev1";
		}

		print CONF "\tkeyexchange=$lconfighash{$key}[29]\n";

		# Lifetimes
		print CONF "\tikelifetime=$lconfighash{$key}[16]h\n" if ($lconfighash{$key}[16]);
		print CONF "\tkeylife=$lconfighash{$key}[17]h\n" if ($lconfighash{$key}[17]);

		# Compression
		print CONF "\tcompress=yes\n" if ($lconfighash{$key}[13] eq 'on');

		# Force MOBIKE?
		if (($lconfighash{$key}[29] eq "ikev2") && ($lconfighash{$key}[32] eq 'on')) {
			print CONF "\tmobike=yes\n";
		}

		# Dead Peer Detection
		my $dpdaction = $lconfighash{$key}[27];
		print CONF "\tdpdaction=$dpdaction\n";

		# If the dead peer detection is disabled and IKEv2 is used,
		# dpddelay must be set to zero, too.
		if ($dpdaction eq "none") {
			if ($lconfighash{$key}[29] eq "ikev2") {
				print CONF "\tdpddelay=0\n";
			}
		} else {
			my $dpddelay = $lconfighash{$key}[31];
			if (!$dpddelay) {
				$dpddelay = 30;
			}
			print CONF "\tdpddelay=$dpddelay\n";
			my $dpdtimeout = $lconfighash{$key}[30];
			if (!$dpdtimeout) {
				$dpdtimeout = 120;
			}
			print CONF "\tdpdtimeout=$dpdtimeout\n";
		}

		# Build Authentication details: LEFTid RIGHTid : PSK psk
		my $psk_line;
		if ($lconfighash{$key}[4] eq 'psk') {
			$psk_line = ($lconfighash{$key}[7] ? $lconfighash{$key}[7] : $localside) . " " ;
			$psk_line .= $lconfighash{$key}[9] ? $lconfighash{$key}[9] : $lconfighash{$key}[10]; #remoteid or remote address?
			if ($lconfighash{$key}[40] eq 'YES') {
				my $decoded_psk = &MIME::Base64::decode_base64($lconfighash{$key}[5]);
				$psk_line .= " : PSK '$decoded_psk'\n";
			} else {
				$psk_line .= " : PSK '$lconfighash{$key}[5]'\n";
			}
			# if the line contains %any, it is less specific than two IP or ID, so move it at end of file.
			if ($psk_line =~ /%any/) {
				$last_secrets .= $psk_line;
			} else {
				print SECRETS $psk_line;
			}
			print CONF "\tauthby=secret\n";
		} else {
			print CONF "\tauthby=rsasig\n";
			print CONF "\tleftrsasigkey=%cert\n";
			print CONF "\trightrsasigkey=%cert\n";
		}

		my $start_action = $lconfighash{$key}[33];
		if (!$start_action) {
			$start_action = "start";
		}

		my $inactivity_timeout = $lconfighash{$key}[34];
		if ($inactivity_timeout eq "") {
			$inactivity_timeout = 900;
		}

		# Automatically start only if a net-to-net connection
		if ($lconfighash{$key}[3] eq 'host') {
			print CONF "\tauto=add\n";
			print CONF "\trightsourceip=$lvpnsettings{'RW_NET'}\n";
		} else {
			print CONF "\tauto=$start_action\n";

			# If in on-demand mode, we terminate the tunnel
			# after 15 min of no traffic
			if ($start_action eq 'route' && $inactivity_timeout > 0) {
				print CONF "\tinactivity=$inactivity_timeout\n";
			}
		}

		# Fragmentation
		print CONF "\tfragmentation=yes\n";

		# DNS Servers for RW
		if ($lconfighash{$key}[3] eq 'host') {
			my @servers = split(/\|/, $lconfighash{$key}[39]);

			print CONF "\trightdns=" . join(",", @servers) . "\n";
		}

		print CONF "\n";
	} #foreach key

	# Add post user includes to config file
	# After the GUI-connections allows to patch connections.
	if (-e "/etc/ipsec.user-post.conf") {
		print CONF "include /etc/ipsec.user-post.conf\n";
		print CONF "\n";
	}

	print SECRETS $last_secrets if ($last_secrets);
	close(CONF);
	close(SECRETS);
}

# Hook to regenerate the configuration files.
if ($ENV{"REMOTE_ADDR"} eq "") {
	writeipsecfiles();
	exit(0);
}

###
### Save main settings
###
if ($cgiparams{'ACTION'} eq _('Save') && $cgiparams{'TYPE'} eq '' && $cgiparams{'KEY'} eq '') {
	&General::readhash("${General::swroot}/vpn/settings", \%vpnsettings);

	if ($cgiparams{'RW_ENDPOINT'} ne '' && !&Network::check_ip_address($cgiparams{'RW_ENDPOINT'}) && !&Network::check_fqdn($cgiparams{'RW_ENDPOINT'})) {
		$errormessage = _('Invalid IP address or FQDN for Host-to-Net Endpoint');
		goto SAVE_ERROR;
	}

	if ( $cgiparams{'RW_NET'} ne '' and !&Network::check_subnet($cgiparams{'RW_NET'}) ) {
		$errormessage = _('Invalid IP Address or Network Mask');
		goto SAVE_ERROR;
	}

	$vpnsettings{'ENABLED'} = $cgiparams{'ENABLED'};
	$vpnsettings{'RW_ENDPOINT'} = $cgiparams{'RW_ENDPOINT'};
	$vpnsettings{'RW_NET'} = $cgiparams{'RW_NET'};
	&General::writehash("${General::swroot}/vpn/settings", \%vpnsettings);
	&writeipsecfiles();
	if (&vpnenabled) {
		&General::system('/usr/local/bin/ipsecctrl', 'S');
	} else {
		&General::system('/usr/local/bin/ipsecctrl', 'D');
	}
	sleep $sleepDelay;
	SAVE_ERROR:
###
### Reset all step 2
###
} elsif ($cgiparams{'ACTION'} eq _('Remove x509') && $cgiparams{'AREUSURE'} eq 'yes') {
	&General::readhasharray("${General::swroot}/vpn/config", \%confighash);

	foreach my $key (keys %confighash) {
		if ($confighash{$key}[4] eq 'cert') {
			delete $confighash{$key};
		}
	}
	while (my $file = glob("${General::swroot}/{ca,certs,crls,private}/*")) {
		unlink $file
	}
	&cleanssldatabase();
	if (open(FILE, ">${General::swroot}/vpn/caconfig")) {
		print FILE "";
		close FILE;
	}
	&General::writehasharray("${General::swroot}/vpn/config", \%confighash);
	&writeipsecfiles();
	&General::system('/usr/local/bin/ipsecctrl', 'R');
	sleep $sleepDelay;

###
### Reset all step 1
###
} elsif ($cgiparams{'ACTION'} eq _('Remove x509')) {
	&Header::showhttpheaders();
	&Header::openpage(_('IPsec'), 1, '');
	&Header::openbigbox('100%', 'left', '', '');
	&Header::openbox('100%', 'left', _('Are you sure?'));
	print <<END
	<form method='post' action='$ENV{'SCRIPT_NAME'}'>
		<table width='100%'>
			<tr>
				<td align='center'>
					<input type='hidden' name='AREUSURE' value='yes' />
					<b><font color='${Header::colourred}'>@{[ _('WARNING') ]}</font></b>:&nbsp;@{[ _('Resetting the X509 remove the root CA, the host certificate and all certificate based connections.') ]}
				</td>
			</tr><tr>
				<td align='center'>
					<input type='submit' name='ACTION' value='@{[ _('Remove x509') ]}' />
		<input type='submit' name='ACTION' value='@{[ _('Cancel') ]}' /></td>
			</tr>
		</table>
	</form>
END
;
	&Header::closebox();
	&Header::closebigbox();
	&Header::closepage();
	exit (0);

###
### Upload CA Certificate
###
} elsif ($cgiparams{'ACTION'} eq _('Upload CA Certificate')) {
	&General::readhasharray("${General::swroot}/vpn/caconfig", \%cahash);

	if ($cgiparams{'CA_NAME'} !~ /^[a-zA-Z0-9 ]*$/) {
		$errormessage = _('CA Name must only contain characters or spaces.');
		goto UPLOADCA_ERROR;
	}

	if (length($cgiparams{'CA_NAME'}) >60) {
		$errormessage = _('User\'s full name or system hostname is too long');
		goto VPNCONF_ERROR;
	}

	if ($cgiparams{'CA_NAME'} eq 'ca') {
		$errormessage = _('Name is invalid');
		goto UPLOAD_CA_ERROR;
	}

	# Check if there is no other entry with this name
	foreach my $key (keys %cahash) {
		if ($cahash{$key}[0] eq $cgiparams{'CA_NAME'}) {
			$errormessage = _('A CA certificate with this name already exists.');
			goto UPLOADCA_ERROR;
		}
	}

	unless (ref ($cgiparams{'FH'})) {
		$errormessage = _('There was no file upload.');
		goto UPLOADCA_ERROR;
	}
	# Move uploaded ca to a temporary file
	(my $fh, my $filename) = tempfile( );
	if (copy ($cgiparams{'FH'}, $fh) != 1) {
		$errormessage = $!;
		goto UPLOADCA_ERROR;
	}
	my $temp = `/usr/bin/openssl x509 -text -in $filename`;
	if ($temp !~ /CA:TRUE/i) {
		$errormessage = _('Not a valid CA certificate.');
		unlink ($filename);
		goto UPLOADCA_ERROR;
	} else {
		unless(move($filename, "${General::swroot}/ca/$cgiparams{'CA_NAME'}cert.pem")) {
			$errormessage = "@{[ _('Certificate File Move Failed:') ]} $!";
			unlink ($filename);
			goto UPLOADCA_ERROR;
		}
	}

	my $key = &General::findhasharraykey (\%cahash);
	$cahash{$key}[0] = $cgiparams{'CA_NAME'};
	$cahash{$key}[1] = &Header::escape(getsubjectfromcert ("${General::swroot}/ca/$cgiparams{'CA_NAME'}cert.pem"));
	&General::writehasharray("${General::swroot}/vpn/caconfig", \%cahash);

	&General::system('/usr/local/bin/ipsecctrl', 'R');
	sleep $sleepDelay;

	UPLOADCA_ERROR:

###
### Display ca certificate
###
} elsif ($cgiparams{'ACTION'} eq _('Show CA Certificate')) {
	&General::readhasharray("${General::swroot}/vpn/caconfig", \%cahash);

	if ( -f "${General::swroot}/ca/$cahash{$cgiparams{'KEY'}}[0]cert.pem") {
		&Header::showhttpheaders();
		&Header::openpage(_('IPsec'), 1, '');
		&Header::openbigbox('100%', 'left', '', '');
		&Header::openbox('100%', 'left', "@{[ _('CA Certificate:') ]}");
		my @output = &General::system_output("/usr/bin/openssl", "x509", "-text", "-in", "${General::swroot}/ca/$cahash{$cgiparams{'KEY'}}[0]cert.pem");
		my $output = &Header::escape(join("", @output));
		print "<pre>$output</pre>\n";
		&Header::closebox();
		print "<div align='center'><a href='/cgi-bin/vpnmain.cgi'>@{[ _('Back') ]}</a></div>";
		&Header::closebigbox();
		&Header::closepage();
		exit(0);
	} else {
		$errormessage = _('Invalid key.');
	}

###
### Export ca certificate to browser
###
} elsif ($cgiparams{'ACTION'} eq _('Download CA Certificate')) {
	&General::readhasharray("${General::swroot}/vpn/caconfig", \%cahash);

	if ( -f "${General::swroot}/ca/$cahash{$cgiparams{'KEY'}}[0]cert.pem" ) {
		print "Content-Type: application/force-download\n";
		print "Content-Type: application/octet-stream\r\n";
		print "Content-Disposition: attachment; filename=$cahash{$cgiparams{'KEY'}}[0]cert.pem\r\n\r\n";

		my @cert = &General::system_output("/usr/bin/openssl", "x509", "-in", "${General::swroot}/ca/$cahash{$cgiparams{'KEY'}}[0]cert.pem");
		print "@cert";
		exit(0);
	} else {
		$errormessage = _('Invalid key.');
	}

###
### Remove ca certificate (step 2)
###
} elsif ($cgiparams{'ACTION'} eq _('Remove CA Certificate') && $cgiparams{'AREUSURE'} eq 'yes') {
	&General::readhasharray("${General::swroot}/vpn/config", \%confighash);
	&General::readhasharray("${General::swroot}/vpn/caconfig", \%cahash);

	if ( -f "${General::swroot}/ca/$cahash{$cgiparams{'KEY'}}[0]cert.pem" ) {
		foreach my $key (keys %confighash) {
			my @test = &General::system_output("/usr/bin/openssl", "verify", "-CAfile", "${General::swroot}/ca/$cahash{$cgiparams{'KEY'}}[0]cert.pem", "${General::swroot}/certs/$confighash{$key}[1]cert.pem");
			if (grep(/: OK/, @test)) {
				# Delete connection
				unlink ("${General::swroot}/certs/$confighash{$key}[1]cert.pem");
				unlink ("${General::swroot}/certs/$confighash{$key}[1].p12");
				delete $confighash{$key};
				&General::writehasharray("${General::swroot}/vpn/config", \%confighash);
				&writeipsecfiles();
				&General::system('/usr/local/bin/ipsecctrl', 'D', $key) if (&vpnenabled);
			}
		}
		unlink ("${General::swroot}/ca/$cahash{$cgiparams{'KEY'}}[0]cert.pem");
		delete $cahash{$cgiparams{'KEY'}};
		&General::writehasharray("${General::swroot}/vpn/caconfig", \%cahash);
		&General::system('/usr/local/bin/ipsecctrl', 'R');
		sleep $sleepDelay;
	} else {
		$errormessage = _('Invalid key.');
	}
###
### Remove ca certificate (step 1)
###
} elsif ($cgiparams{'ACTION'} eq _('Remove CA Certificate')) {
	&General::readhasharray("${General::swroot}/vpn/config", \%confighash);
	&General::readhasharray("${General::swroot}/vpn/caconfig", \%cahash);

	my $assignedcerts = 0;
	if ( -f "${General::swroot}/ca/$cahash{$cgiparams{'KEY'}}[0]cert.pem" ) {
		foreach my $key (keys %confighash) {
			my @test = &General::system_output("/usr/bin/openssl", "verify", "-CAfile", "${General::swroot}/ca/$cahash{$cgiparams{'KEY'}}[0]cert.pem", "${General::swroot}/certs/$confighash{$key}[1]cert.pem");
			if (grep(/: OK/, @test)) {
				$assignedcerts++;
			}
		}
		if ($assignedcerts) {
			&Header::showhttpheaders();
			&Header::openpage(_('IPsec'), 1, '');
			&Header::openbigbox('100%', 'left', '', '');
			&Header::openbox('100%', 'left', _('Are you sure?'));
			print <<END
			<form method='post' action='$ENV{'SCRIPT_NAME'}'>
				<table width='100%'>
					<tr>
						<td align='center'>
							<input type='hidden' name='KEY' value='$cgiparams{'KEY'}' />
			<input type='hidden' name='AREUSURE' value='yes' /></td>
					</tr><tr>
						<td align='center'>
							<b><font color='${Header::colourred}'>@{[ _('WARNING') ]}</font></b>&nbsp;@{[ _('Connections are associated with this CA. Deleting the CA will delete these connections as well.') ]}</td>
					</tr><tr>
						<td align='center'>
							<input type='submit' name='ACTION' value='@{[ _('Remove CA Certificate') ]}' />
			<input type='submit' name='ACTION' value='@{[ _('Cancel') ]}' /></td>
					</tr>
				</table>
			</form>
END
;
			&Header::closebox();
			&Header::closebigbox();
			&Header::closepage();
			exit (0);
		} else {
			unlink ("${General::swroot}/ca/$cahash{$cgiparams{'KEY'}}[0]cert.pem");
			delete $cahash{$cgiparams{'KEY'}};
			&General::writehasharray("${General::swroot}/vpn/caconfig", \%cahash);
			&General::system('/usr/local/bin/ipsecctrl', 'R');
			sleep $sleepDelay;
		}
	} else {
		$errormessage = _('Invalid key.');
	}

###
### Display root certificate
###
} elsif ($cgiparams{'ACTION'} eq _('Show Root Certificate') ||
	$cgiparams{'ACTION'} eq _('Show Host Certificate')) {
	my @output;
	&Header::showhttpheaders();
	&Header::openpage(_('IPsec'), 1, '');
	&Header::openbigbox('100%', 'left', '', '');
	if ($cgiparams{'ACTION'} eq _('Show Root Certificate')) {
		&Header::openbox('100%', 'left', "@{[ _('Root Certificate:') ]}");
		@output = &General::system_output("/usr/bin/openssl", "x509", "-text", "-in", "${General::swroot}/ca/cacert.pem");
	} else {
		&Header::openbox('100%', 'left', "@{[ _('Host Certificate:') ]}");
		@output = &General::system_output("/usr/bin/openssl", "x509", "-text", "-in", "${General::swroot}/certs/hostcert.pem");
	}
	my $output = &Header::escape(join("", @output));
	print "<pre>$output</pre>\n";
	&Header::closebox();
	print "<div align='center'><a href='/cgi-bin/vpnmain.cgi'>@{[ _('Back') ]}</a></div>";
	&Header::closebigbox();
	&Header::closepage();
	exit(0);

###
### Export root certificate to browser
###
} elsif ($cgiparams{'ACTION'} eq _('Download Root Certificate')) {
	if ( -f "${General::swroot}/ca/cacert.pem" ) {
		print "Content-Type: application/force-download\n";
		print "Content-Disposition: attachment; filename=cacert.pem\r\n\r\n";

		my @cert = &General::system_output("/usr/bin/openssl", "x509", "-in", "${General::swroot}/ca/cacert.pem");
		print join("", @cert);
		exit(0);
	}
###
### Export host certificate to browser
###
} elsif ($cgiparams{'ACTION'} eq _('Download Host Certificate')) {
	if ( -f "${General::swroot}/certs/hostcert.pem" ) {
		print "Content-Type: application/force-download\n";
		print "Content-Disposition: attachment; filename=hostcert.pem\r\n\r\n";

		my @cert = &General::system_output("/usr/bin/openssl", "x509", "-in", "${General::swroot}/certs/hostcert.pem");
		print join("", @cert);
		exit(0);
	}
###
### Regenerate the host certificate
###
} elsif ($cgiparams{'ACTION'} eq _('Renew Host Certificate')) {
	$errormessage = &regenerate_host_certificate();

###
### Form for generating/importing the caroot+host certificate
###
} elsif ($cgiparams{'ACTION'} eq _('Generate Root/Host Certificates') ||
	$cgiparams{'ACTION'} eq _('Upload PKCS12 File')) {

	if (-f "${General::swroot}/ca/cacert.pem") {
		$errormessage = _('A valid root certificate already exists.');
		goto ROOTCERT_SKIP;
	}

	&General::readhash("${General::swroot}/vpn/settings", \%vpnsettings);
	# fill in initial values
	if ($cgiparams{'ROOTCERT_HOSTNAME'} eq '') {
		if (-e "${General::swroot}/red/active" && open(IPADDR, "${General::swroot}/red/local-ipaddress")) {
			my $ipaddr = <IPADDR>;
			close IPADDR;
			chomp ($ipaddr);
			$cgiparams{'ROOTCERT_HOSTNAME'} = (gethostbyaddr(pack("C4", split(/\./, $ipaddr)), 2))[0];
			$cgiparams{'SUBJECTALTNAME'} = "DNS:" . $cgiparams{'ROOTCERT_HOSTNAME'};
			if ($cgiparams{'ROOTCERT_HOSTNAME'} eq '') {
				$cgiparams{'ROOTCERT_HOSTNAME'} = $ipaddr;
				$cgiparams{'SUBJECTALTNAME'} = "IP:" . $cgiparams{'ROOTCERT_HOSTNAME'};
			}
		}
		$cgiparams{'ROOTCERT_COUNTRY'} = $vpnsettings{'ROOTCERT_COUNTRY'} if (!$cgiparams{'ROOTCERT_COUNTRY'});
	} elsif ($cgiparams{'ACTION'} eq _('Upload PKCS12 File')) {
		&General::log("charon", "Importing from p12...");

		unless (ref ($cgiparams{'FH'})) {
			$errormessage = _('There was no file upload.');
			goto ROOTCERT_ERROR;
		}

		# Move uploaded certificate request to a temporary file
		(my $fh, my $filename) = tempfile( );
		if (copy ($cgiparams{'FH'}, $fh) != 1) {
			$errormessage = $!;
			goto ROOTCERT_ERROR;
		}

		# Extract the CA certificate from the file
		&General::log("charon", "Extracting caroot from p12...");
		if (open(STDIN, "-|")) {
			my $opt = " pkcs12 -legacy -cacerts -nokeys";
			$opt .= " -in $filename";
			$opt .= " -out /tmp/newcacert";
			$errormessage = &callssl ($opt);
		} else { #child
			print "$cgiparams{'P12_PASS'}\n";
			exit (0);
		}

		# Extract the Host certificate from the file
		if (!$errormessage) {
			&General::log("charon", "Extracting host cert from p12...");
			if (open(STDIN, "-|")) {
				my $opt = " pkcs12 -legacy -clcerts -nokeys";
				$opt .= " -in $filename";
				$opt .= " -out /tmp/newhostcert";
				$errormessage = &callssl ($opt);
			} else { #child
				print "$cgiparams{'P12_PASS'}\n";
				exit (0);
			}
		}

		# Extract the Host key from the file
		if (!$errormessage) {
			&General::log("charon", "Extracting private key from p12...");
			if (open(STDIN, "-|")) {
				my $opt = " pkcs12 -legacy -nocerts -nodes";
				$opt .= " -in $filename";
				$opt .= " -out /tmp/newhostkey";
				$errormessage = &callssl ($opt);
			} else { #child
				print "$cgiparams{'P12_PASS'}\n";
				exit (0);
			}
		}

		if (!$errormessage) {
			&General::log("charon", "Moving cacert...");
			unless(move("/tmp/newcacert", "${General::swroot}/ca/cacert.pem")) {
				$errormessage = "@{[ _('Certificate File Move Failed:') ]} $!";
			}
		}

		if (!$errormessage) {
			&General::log("charon", "Moving host cert...");
			unless(move("/tmp/newhostcert", "${General::swroot}/certs/hostcert.pem")) {
				$errormessage = "@{[ _('Certificate File Move Failed:') ]} $!";
			}
		}

		if (!$errormessage) {
			&General::log("charon", "Moving private key...");
			unless(move("/tmp/newhostkey", "${General::swroot}/certs/hostkey.pem")) {
				$errormessage = "@{[ _('Certificate File Move Failed:') ]} $!";
			}
		}

		#cleanup temp files
		unlink ($filename);
		unlink ('/tmp/newcacert');
		unlink ('/tmp/newhostcert');
		unlink ('/tmp/newhostkey');
		if ($errormessage) {
			unlink ("${General::swroot}/ca/cacert.pem");
			unlink ("${General::swroot}/certs/hostcert.pem");
			unlink ("${General::swroot}/certs/hostkey.pem");
			goto ROOTCERT_ERROR;
		}

		# Create empty CRL cannot be done because we don't have
		# the private key for this CAROOT
		# IPFire can only import certificates

		&General::log("charon", "p12 import completed!");
		goto ROOTCERT_SUCCESS;

	} elsif ($cgiparams{'ROOTCERT_COUNTRY'} ne '') {

		# Validate input since the form was submitted
		if ($cgiparams{'ROOTCERT_ORGANIZATION'} eq ''){
			$errormessage = _('Organization can\'t be empty.');
			goto ROOTCERT_ERROR;
		}
		if (length($cgiparams{'ROOTCERT_ORGANIZATION'}) >60) {
			$errormessage = _('Organization is too long; it should not be longer than 60 characters.');
			goto ROOTCERT_ERROR;
		}
		if ($cgiparams{'ROOTCERT_ORGANIZATION'} !~ /^[a-zA-Z0-9 ,\.\-_]*$/) {
			$errormessage = _('Invalid Input for Organization');
			goto ROOTCERT_ERROR;
		}
		if ($cgiparams{'ROOTCERT_HOSTNAME'} eq ''){
			$errormessage = _('Hostname cannot be empty.');
			goto ROOTCERT_ERROR;
		}
		unless (&Network::check_fqdn($cgiparams{'ROOTCERT_HOSTNAME'}) || &Network::check_ip_address($cgiparams{'ROOTCERT_HOSTNAME'})) {
			$errormessage = _('Invalid input for hostname.');
			goto ROOTCERT_ERROR;
		}
		if ($cgiparams{'ROOTCERT_EMAIL'} ne '' && (! &General::validemail($cgiparams{'ROOTCERT_EMAIL'}))) {
			$errormessage = _('Invalid input for email address.');
			goto ROOTCERT_ERROR;
		}
		if (length($cgiparams{'ROOTCERT_EMAIL'}) > 40) {
			$errormessage = _('Email address is too long; it should not be longer than 40 characters.');
			goto ROOTCERT_ERROR;
		}
		if ($cgiparams{'ROOTCERT_OU'} ne '' && $cgiparams{'ROOTCERT_OU'} !~ /^[a-zA-Z0-9 ,\.\-_]*$/) {
			$errormessage = _('Invalid input for department.');
			goto ROOTCERT_ERROR;
		}
		if ($cgiparams{'ROOTCERT_CITY'} ne '' && $cgiparams{'ROOTCERT_CITY'} !~ /^[a-zA-Z0-9 ,\.\-_]*$/) {
			$errormessage = _('Invalid input for city.');
			goto ROOTCERT_ERROR;
		}
		if ($cgiparams{'ROOTCERT_STATE'} ne '' && $cgiparams{'ROOTCERT_STATE'} !~ /^[a-zA-Z0-9 ,\.\-_]*$/) {
			$errormessage = _('Invalid input for state or province.');
			goto ROOTCERT_ERROR;
		}
		if ($cgiparams{'ROOTCERT_COUNTRY'} !~ /^[A-Z]*$/) {
			$errormessage = _('Invalid input for country.');
			goto ROOTCERT_ERROR;
		}
		#the exact syntax is a list comma separated of
		#	email:any-validemail
		#	URI: a uniform resource indicator
		#	DNS: a DNS domain name
		#	RID: a registered OBJECT IDENTIFIER
		#	IP: an IP address
		# example: email:franck@foo.com,IP:10.0.0.10,DNS:franck.foo.com

		if ($cgiparams{'SUBJECTALTNAME'} eq '') {
			$errormessage = _('SubjectAlternativeName cannot be empty.');
			goto ROOTCERT_ERROR;
		}

		if ($cgiparams{'SUBJECTALTNAME'} ne '' && $cgiparams{'SUBJECTALTNAME'} !~ /^(email|URI|DNS|RID|IP):[a-zA-Z0-9 :\/,\.\-_@]*$/) {
			$errormessage = _('SubjectAltName is a comma separated list of email, dns, uri, rid and ip objects.<br />email:an email address. Syntax email:copy takes the email field from the cert to be used.<br />DNS:a valid domain name.<br />URI:any valid uri.<br />RID:registered object identifier.<br />IP:an IP address.<br />Note:charset is limited and case is significant.<br />Example:<br /><b>email:</b>ipfire@foo.org<b>,email:</b>copy<b>,DNS:</b>www.ipfire.org<b>,IP:</b>127.0.0.1<b>,URI:</b>http://url/to/something');
			goto VPNCONF_ERROR;
		}

		# Copy the cgisettings to vpnsettings and save the configfile
		$vpnsettings{'ROOTCERT_ORGANIZATION'}	= $cgiparams{'ROOTCERT_ORGANIZATION'};
		$vpnsettings{'ROOTCERT_HOSTNAME'}		= $cgiparams{'ROOTCERT_HOSTNAME'};
		$vpnsettings{'ROOTCERT_EMAIL'}			= $cgiparams{'ROOTCERT_EMAIL'};
		$vpnsettings{'ROOTCERT_OU'}				= $cgiparams{'ROOTCERT_OU'};
		$vpnsettings{'ROOTCERT_CITY'}			= $cgiparams{'ROOTCERT_CITY'};
		$vpnsettings{'ROOTCERT_STATE'}			= $cgiparams{'ROOTCERT_STATE'};
		$vpnsettings{'ROOTCERT_COUNTRY'}		= $cgiparams{'ROOTCERT_COUNTRY'};
		&General::writehash("${General::swroot}/vpn/settings", \%vpnsettings);

		# Replace empty strings with a .
		(my $ou = $cgiparams{'ROOTCERT_OU'}) =~ s/^\s*$/\./;
		(my $city = $cgiparams{'ROOTCERT_CITY'}) =~ s/^\s*$/\./;
		(my $state = $cgiparams{'ROOTCERT_STATE'}) =~ s/^\s*$/\./;

		# Create the CA certificate
		if (!$errormessage) {
			&General::log("charon", "Creating cacert...");
			if (open(STDIN, "-|")) {
				my $opt = " req -x509 -sha256 -nodes";
				$opt .= " -days 3650";
				$opt .= " -newkey rsa:4096";
				$opt .= " -keyout ${General::swroot}/private/cakey.pem";
				$opt .= " -out ${General::swroot}/ca/cacert.pem";

				$errormessage = &callssl ($opt);
			} else { #child
				print "$cgiparams{'ROOTCERT_COUNTRY'}\n";
				print "$state\n";
				print "$city\n";
				print "$cgiparams{'ROOTCERT_ORGANIZATION'}\n";
				print "$ou\n";
				print "$cgiparams{'ROOTCERT_ORGANIZATION'} CA\n";
				print "$cgiparams{'ROOTCERT_EMAIL'}\n";
				exit (0);
			}
		}

		# Create the Host certificate request
		if (!$errormessage) {
			&General::log("charon", "Creating host cert...");
			if (open(STDIN, "-|")) {
				my $opt = " req -sha256 -nodes";
				$opt .= " -newkey rsa:4096";
				$opt .= " -keyout ${General::swroot}/certs/hostkey.pem";
				$opt .= " -out ${General::swroot}/certs/hostreq.pem";
				$errormessage = &callssl ($opt);
			} else { #child
				print "$cgiparams{'ROOTCERT_COUNTRY'}\n";
				print "$state\n";
				print "$city\n";
				print "$cgiparams{'ROOTCERT_ORGANIZATION'}\n";
				print "$ou\n";
				print "$cgiparams{'ROOTCERT_HOSTNAME'}\n";
				print "$cgiparams{'ROOTCERT_EMAIL'}\n";
				print ".\n";
				print ".\n";
				exit (0);
			}
		}

		# Sign the host certificate request
		if (!$errormessage) {
			&General::log("charon", "Self signing host cert...");

			#No easy way for specifying the contain of subjectAltName without writing a config file...
			my ($fh, $v3extname) = tempfile ('/tmp/XXXXXXXX');
			print $fh <<END
			basicConstraints=CA:FALSE
			nsComment="OpenSSL Generated Certificate"
			subjectKeyIdentifier=hash
			authorityKeyIdentifier=keyid,issuer:always
			extendedKeyUsage = serverAuth
END
;
			print $fh "subjectAltName=$cgiparams{'SUBJECTALTNAME'}" if ($cgiparams{'SUBJECTALTNAME'});
			close ($fh);

			my $opt = " ca -md sha256 -days 825";
			$opt .= " -batch -notext";
			$opt .= " -in ${General::swroot}/certs/hostreq.pem";
			$opt .= " -out ${General::swroot}/certs/hostcert.pem";
			$opt .= " -extfile $v3extname";
			$errormessage = &callssl ($opt);
			unlink ("${General::swroot}/certs/hostreq.pem"); #no more needed
			unlink ($v3extname);
		}

		# Create an empty CRL
		if (!$errormessage) {
			&General::log("charon", "Creating emptycrl...");
			my $opt = " ca -gencrl";
			$opt .= " -out ${General::swroot}/crls/cacrl.pem";
			$errormessage = &callssl ($opt);
		}

		# Successfully build CA / CERT!
		if (!$errormessage) {
			goto ROOTCERT_SUCCESS;
		}

		#Cleanup
		unlink ("${General::swroot}/ca/cacert.pem");
		unlink ("${General::swroot}/certs/hostkey.pem");
		unlink ("${General::swroot}/certs/hostcert.pem");
		unlink ("${General::swroot}/crls/cacrl.pem");
		&cleanssldatabase();
	}

	ROOTCERT_ERROR:
	&Header::showhttpheaders();
	&Header::openpage(_('IPsec'), 1, '');
	&Header::openbigbox('100%', 'left', '', $errormessage);
	if ($errormessage) {
		&Header::openbox('100%', 'left', _('Error Messages'));
		print "<class name='base'>$errormessage";
		print "&nbsp;</class>";
		&Header::closebox();
	}
	&Header::openbox('100%', 'left', "@{[ _('Generate Root/Host Certificates:') ]}");
	print <<END
	<form method='post' enctype='multipart/form-data' action='$ENV{'SCRIPT_NAME'}'>
		<table width='100%' border='0' cellspacing='1' cellpadding='0'>
	<tr><td width='40%' class='base'>@{[ _('Organization Name:') ]}&nbsp;<img src='/blob.gif' alt='*' /></td>
		<td width='60%' class='base' nowrap='nowrap'><input type='text' name='ROOTCERT_ORGANIZATION' value='$cgiparams{'ROOTCERT_ORGANIZATION'}' size='32' /></td></tr>
	<tr><td class='base'>@{[ _('IPFire\'s Hostname:') ]}&nbsp;<img src='/blob.gif' alt='*' /></td>
		<td class='base' nowrap='nowrap'><input type='text' name='ROOTCERT_HOSTNAME' value='$cgiparams{'ROOTCERT_HOSTNAME'}' size='32' /></td></tr>
	<tr><td class='base'>@{[ _('Your email address:') ]}</td>
		<td class='base' nowrap='nowrap'><input type='text' name='ROOTCERT_EMAIL' value='$cgiparams{'ROOTCERT_EMAIL'}' size='32' /></td></tr>
	<tr><td class='base'>@{[ _('Your department:') ]}</td>
		<td class='base' nowrap='nowrap'><input type='text' name='ROOTCERT_OU' value='$cgiparams{'ROOTCERT_OU'}' size='32' /></td></tr>
	<tr><td class='base'>@{[ _('City:') ]}</td>
		<td class='base' nowrap='nowrap'><input type='text' name='ROOTCERT_CITY' value='$cgiparams{'ROOTCERT_CITY'}' size='32' /></td></tr>
	<tr><td class='base'>@{[ _('State or Province:') ]}</td>
		<td class='base' nowrap='nowrap'><input type='text' name='ROOTCERT_STATE' value='$cgiparams{'ROOTCERT_STATE'}' size='32' /></td></tr>
	<tr><td class='base'>@{[ _('Country:') ]}</td>
		<td class='base'><select name='ROOTCERT_COUNTRY'>
END
;
	foreach my $country (sort keys %{Countries::countries}) {
		print "<option value='$Countries::countries{$country}'";
		if ( $Countries::countries{$country} eq $cgiparams{'ROOTCERT_COUNTRY'} ) {
			print " selected='selected'";
		}
		print ">$country</option>";
	}
	print <<END
		</select></td></tr>
	<tr><td class='base'>@{[ _('SubjectAlternativeName') ]} (subjectAltName=email:*,URI:*,DNS:*,RID:*)&nbsp;<img src='/blob.gif' alt='*' /></td>
	<td class='base' nowrap='nowrap'><input type='text' name='SUBJECTALTNAME' value='$cgiparams{'SUBJECTALTNAME'}' size='32' /></td></tr>
	<tr><td>&nbsp;</td>
		<td><br /><input type='submit' name='ACTION' value='@{[ _('Generate Root/Host Certificates') ]}' /><br /><br /></td></tr>
	<tr><td class='base' colspan='2' align='left'>
		<b><font color='${Header::colourred}'>@{[ _('WARNING') ]}</font></b>:
		@{[ _('Generating the root and host certificates may take a long time. It can take up to several minutes on older hardware. Please be patient.') ]}
	</td></tr>
	<tr><td colspan='2'><hr></td></tr>
	<tr><td class='base' nowrap='nowrap'>@{[ _('Upload PKCS12 File:') ]}</td>
		<td nowrap='nowrap'><input type='file' name='FH' size='32' /></td></tr>
	<tr><td class='base'>@{[ _('PKCS12 File Password:') ]}</td>
		<td class='base' nowrap='nowrap'><input type='password' name='P12_PASS' value='$cgiparams{'P12_PASS'}' size='32' /></td></tr>
	<tr><td>&nbsp;</td>
		<td><input type='submit' name='ACTION' value='@{[ _('Upload PKCS12 File') ]}' /></td></tr>
	<tr><td class='base' colspan='2' align='left'>
		<img src='/blob.gif' alt='*' />&nbsp;@{[ _('Required Field') ]}</td></tr>
	</table></form>
END
;
	&Header::closebox();
	&Header::closebigbox();
	&Header::closepage();
	exit(0);

	ROOTCERT_SUCCESS:
	if (&vpnenabled) {
		&General::system('/usr/local/bin/ipsecctrl', 'S');
		sleep $sleepDelay;
	}
	ROOTCERT_SKIP:
###
### Export PKCS12 file to browser
###
} elsif ($cgiparams{'ACTION'} eq _('Download PKCS12 File')) {
	&General::readhasharray("${General::swroot}/vpn/config", \%confighash);
	print "Content-Type: application/force-download\n";
	print "Content-Disposition: attachment; filename=" . $confighash{$cgiparams{'KEY'}}[1] . ".p12\r\n";
	print "Content-Type: application/octet-stream\r\n\r\n";

	open(FILE, "${General::swroot}/certs/$confighash{$cgiparams{'KEY'}}[1].p12");
	my @p12 = <FILE>;
	close(FILE);
	print join("", @p12);

	exit (0);

# Export Apple profile to browser
} elsif ($cgiparams{'ACTION'} eq _('Download Apple Configuration Profile')) {
	# Read global configuration
	&General::readhash("${General::swroot}/vpn/settings", \%vpnsettings);

	# Read connections
	&General::readhasharray("${General::swroot}/vpn/config", \%confighash);
	my $key = $cgiparams{'KEY'};

	# Create a UUID generator
	my $uuid = Data::UUID->new();

	my $uuid1 = $uuid->create_str();
	my $uuid2 = $uuid->create_str();

	my $ca = "";
	my $ca_uuid = $uuid->create_str();

	my $cert = "";
	my $cert_uuid = $uuid->create_str();

	# Read and encode the CA & certificate
	if ($confighash{$key}[4] eq "cert") {
		my $ca_path = "${General::swroot}/ca/cacert.pem";
		my $cert_path = "${General::swroot}/certs/$confighash{$key}[1].p12";

		# Read the CA and encode it into Base64
		open(CA, "<${ca_path}");
		local($/) = undef; # slurp
		$ca = MIME::Base64::encode_base64(<CA>);
		close(CA);

		# Read certificate and encode it into Base64
		open(CERT, "<${cert_path}");
		local($/) = undef; # slurp
		$cert = MIME::Base64::encode_base64(<CERT>);
		close(CERT);
	}

	print "Content-Type: application/octet-stream\n";
	print "Content-Disposition: attachment; filename=" . $confighash{$key}[1] . ".mobileconfig\n";
	print "\n"; # end headers

	# Use our own FQDN if nothing else is configured
	my $endpoint = ($vpnsettings{'RW_ENDPOINT'} ne "") ? $vpnsettings{'RW_ENDPOINT'} : &hostname();

	print "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n";
	print "<plist version=\"1.0\">\n";
	print "	<dict>\n";
        print "		<key>PayloadDisplayName</key>\n";
	print "		<string>$confighash{$key}[1]</string>\n";
	print "		<key>PayloadIdentifier</key>\n";
	print "		<string>$confighash{$key}[1]</string>\n";
	print "		<key>PayloadUUID</key>\n";
	print "		<string>${uuid1}</string>\n";
	print "		<key>PayloadType</key>\n";
	print "		<string>Configuration</string>\n";
	print "		<key>PayloadVersion</key>\n";
	print "		<integer>1</integer>\n";
	print "		<key>PayloadContent</key>\n";
	print "		<array>\n";
	print "			<dict>\n";
	print "				<key>PayloadIdentifier</key>\n";
	print "				<string>org.example.vpn1.conf1</string>\n";
	print "				<key>PayloadUUID</key>\n";
	print "				<string>${uuid2}</string>\n";
	print "				<key>PayloadType</key>\n";
	print "				<string>com.apple.vpn.managed</string>\n";
	print "				<key>PayloadVersion</key>\n";
	print "				<integer>1</integer>\n";
	print "				<key>UserDefinedName</key>\n";
	print "				<string>$confighash{$key}[1]</string>\n";
	print "				<key>VPNType</key>\n";
	print "				<string>IKEv2</string>\n";
	print "				<key>IKEv2</key>\n";
	print "				<dict>\n";
	print "					<key>RemoteAddress</key>\n";
	print "					<string>$endpoint</string>\n";

	# PFS
	my $pfs = $confighash{$key}[28];
	if ($pfs eq "on") {
		print "					<key>EnablePFS</key>\n";
		print "					<true/>\n";
	}

	# IKE Cipher Suite
	print "					<key>IKESecurityAssociationParameters</key>\n";
	print "					<dict>\n";

	# Encryption
	foreach my $cipher (split(/\|/,$confighash{$key}[18])) {
		# Skip all unsupported ciphers
		next unless (exists $APPLE_CIPHERS{$cipher});

		print "						<key>EncryptionAlgorithm</key>\n";
		print "						<string>$APPLE_CIPHERS{$cipher}</string>\n";
		last;
	}

	# Integrity
	foreach my $integrity (split(/\|/,$confighash{$key}[19])) {
		# Skip all unsupported algorithms
		next unless (exists $APPLE_INTEGRITIES{$integrity});

		print "						<key>IntegrityAlgorithm</key>\n";
		print "						<string>$APPLE_INTEGRITIES{$integrity}</string>\n";
		last;
	}

	# Diffie Hellman Groups
	foreach my $group (split(/\|/,$confighash{$key}[20])) {
		# Skip all unsupported algorithms
		next unless (exists $APPLE_DH_GROUPS{$group});

		print "						<key>DiffieHellmanGroup</key>\n";
		print "						<string>$APPLE_DH_GROUPS{$group}</string>\n";
		last;
	}

	# Lifetime
	my $lifetime = $confighash{$key}[16] * 60;
	print "						<key>LifeTimeInMinutes</key>\n";
	print "						<integer>$lifetime</integer>\n";
	print "					</dict>\n";

	# ESP Cipher Suite
	print "					<key>ChildSecurityAssociationParameters</key>\n";
	print "					<dict>\n";

	# Encryption
	foreach my $cipher (split(/\|/,$confighash{$key}[21])) {
		# Skip all unsupported ciphers
		next unless (exists $APPLE_CIPHERS{$cipher});

		print "						<key>EncryptionAlgorithm</key>\n";
		print "						<string>$APPLE_CIPHERS{$cipher}</string>\n";
		last;
	}

	# Integrity
	foreach my $integrity (split(/\|/,$confighash{$key}[22])) {
		# Skip all unsupported algorithms
		next unless (exists $APPLE_INTEGRITIES{$integrity});

		print "						<key>IntegrityAlgorithm</key>\n";
		print "						<string>$APPLE_INTEGRITIES{$integrity}</string>\n";
		last;
	}

	# Diffie Hellman Groups
	foreach my $group (split(/\|/,$confighash{$key}[23])) {
		# Skip all unsupported algorithms
		next unless (exists $APPLE_DH_GROUPS{$group});

		print "						<key>DiffieHellmanGroup</key>\n";
		print "						<string>$APPLE_DH_GROUPS{$group}</string>\n";
		last;
	}

	# Lifetime
	my $lifetime = $confighash{$key}[17] * 60;
	print "						<key>LifeTimeInMinutes</key>\n";
	print "						<integer>$lifetime</integer>\n";
	print "					</dict>\n";


	# Left ID
	if ($confighash{$key}[9]) {
		my $leftid = $confighash{$key}[9];

		# Strip leading @ from FQDNs
		if ($leftid =~ m/^@(.*)$/) {
			$leftid = $1;
		}

		print "					<key>LocalIdentifier</key>\n";
		print "					<string>$leftid</string>\n";
	}

	# Right ID
	if ($confighash{$key}[7]) {
		my $rightid = $confighash{$key}[7];

		# Strip leading @ from FQDNs
		if ($rightid =~ m/^@(.*)$/) {
			$rightid = $1;
		}

		print "					<key>RemoteIdentifier</key>\n";
		print "					<string>$rightid</string>\n";
	}

	if ($confighash{$key}[4] eq "cert") {
		print "					<key>AuthenticationMethod</key>\n";
		print "					<string>Certificate</string>\n";

		print "					<key>PayloadCertificateUUID</key>\n";
		print "					<string>${cert_uuid}</string>\n";
	} else {
		print "					<key>AuthenticationMethod</key>\n";
		print "					<string>SharedSecret</string>\n";
		print "					<key>SharedSecret</key>\n";
		print "					<string>$confighash{$key}[5]</string>\n";
	}

	print "					<key>ExtendedAuthEnabled</key>\n";
	print "					<integer>0</integer>\n";

	# These are not needed, but we provide some default to stop iPhone asking for credentials
	print "					<key>AuthName</key>\n";
	print "					<string>$confighash{$key}[1]</string>\n";
	print "					<key>AuthPassword</key>\n";
	print "					<string></string>\n";
	print "				</dict>\n";
	print "			</dict>\n";

	if ($confighash{$key}[4] eq "cert") {
		print "			<dict>\n";
		print "				<key>PayloadIdentifier</key>\n";
		print "				<string>org.example.vpn1.client</string>\n";
		print "				<key>PayloadDisplayName</key>\n";
		print "				<string>$confighash{$key}[1]</string>\n";
		print "				<key>PayloadUUID</key>\n";
		print "				<string>${cert_uuid}</string>\n";
		print "				<key>PayloadType</key>\n";
		print "				<string>com.apple.security.pkcs12</string>\n";
		print "				<key>PayloadVersion</key>\n";
		print "				<integer>1</integer>\n";
		print "				<key>PayloadContent</key>\n";
		print "				<data>\n";

		foreach (split /\n/,${cert}) {
			print "					$_\n";
		}

		print "				</data>\n";
		print "			</dict>\n";

		print "			<dict>\n";
		print "				<key>PayloadIdentifier</key>\n";
		print "				<string>org.example.ca</string>\n";
		print "				<key>PayloadUUID</key>\n";
		print "				<string>${ca_uuid}</string>\n";
		print "				<key>PayloadType</key>\n";
		print "				<string>com.apple.security.root</string>\n";
		print "				<key>PayloadVersion</key>\n";
		print "				<integer>1</integer>\n";
		print "				<key>PayloadContent</key>\n";
		print "				<data>\n";

		foreach (split /\n/,${ca}) {
			print "					$_\n";
		}

		print "				</data>\n";
		print "			</dict>\n";
	}

	print "		</array>\n";
	print "	</dict>\n";
	print "</plist>\n";

	# Done
	exit(0);
###
### Display certificate
###
} elsif ($cgiparams{'ACTION'} eq _('Show File')) {
	&General::readhasharray("${General::swroot}/vpn/config", \%confighash);

	if ( -f "${General::swroot}/certs/$confighash{$cgiparams{'KEY'}}[1]cert.pem") {
		&Header::showhttpheaders();
		&Header::openpage(_('IPsec'), 1, '');
		&Header::openbigbox('100%', 'left', '', '');
		&Header::openbox('100%', 'left', "@{[ _('Certificate:') ]}");
		my @output = &General::system_output("/usr/bin/openssl", "x509", "-text", "-in", "${General::swroot}/certs/$confighash{$cgiparams{'KEY'}}[1]cert.pem");
		my $output = &Header::escape(join("", @output));
		print "<pre>$output</pre>\n";
		&Header::closebox();
		print "<div align='center'><a href='/cgi-bin/vpnmain.cgi'>@{[ _('Back') ]}</a></div>";
		&Header::closebigbox();
		&Header::closepage();
		exit(0);
	}

###
### Export Certificate to browser
###
} elsif ($cgiparams{'ACTION'} eq _('Download File')) {
	&General::readhasharray("${General::swroot}/vpn/config", \%confighash);

	if ( -f "${General::swroot}/certs/$confighash{$cgiparams{'KEY'}}[1]cert.pem") {
		print "Content-Type: application/force-download\n";
		print "Content-Disposition: attachment; filename=" . $confighash{$cgiparams{'KEY'}}[1] . "cert.pem\n\n";

		open(FILE, "${General::swroot}/certs/$confighash{$cgiparams{'KEY'}}[1]cert.pem");
		my @pem = <FILE>;
		close(FILE);
		print "@pem";

		exit (0);
	}

###
### Enable/Disable connection
###
} elsif ($cgiparams{'ACTION'} eq _('Enable or Disable')) {

	&General::readhash("${General::swroot}/vpn/settings", \%vpnsettings);
	&General::readhasharray("${General::swroot}/vpn/config", \%confighash);

	if ($confighash{$cgiparams{'KEY'}}) {
		if ($confighash{$cgiparams{'KEY'}}[0] eq 'off') {
			$confighash{$cgiparams{'KEY'}}[0] = 'on';
			&General::writehasharray("${General::swroot}/vpn/config", \%confighash);
			&writeipsecfiles();
			&General::system('/usr/local/bin/ipsecctrl', 'S', $cgiparams{'KEY'}) if (&vpnenabled);
		} else {
			$confighash{$cgiparams{'KEY'}}[0] = 'off';
			&General::writehasharray("${General::swroot}/vpn/config", \%confighash);
			&writeipsecfiles();
			&General::system('/usr/local/bin/ipsecctrl', 'D', $cgiparams{'KEY'}) if (&vpnenabled);
		}
		sleep $sleepDelay;
	} else {
		$errormessage = _('Invalid key.');
	}

###
### Restart connection
###
} elsif ($cgiparams{'ACTION'} eq _('Restart')) {
	&General::readhash("${General::swroot}/vpn/settings", \%vpnsettings);
	&General::readhasharray("${General::swroot}/vpn/config", \%confighash);

	if ($confighash{$cgiparams{'KEY'}}) {
		if (&vpnenabled) {
			&General::system('/usr/local/bin/ipsecctrl', 'S', $cgiparams{'KEY'});
			sleep $sleepDelay;
		}
	} else {
		$errormessage = _('Invalid key.');
	}

###
### Remove connection
###
} elsif ($cgiparams{'ACTION'} eq _('Remove')) {
	&General::readhash("${General::swroot}/vpn/settings", \%vpnsettings);
	&General::readhasharray("${General::swroot}/vpn/config", \%confighash);

        if ($confighash{$cgiparams{'KEY'}}) {
                # Revoke the removed certificate
                if (!$errormessage) {
                        &General::log("charon", "Revoking the removed client cert...");
                        my $opt = " ca -revoke ${General::swroot}/certs/$confighash{$cgiparams{'KEY'}}[1]cert.pem";
                        $errormessage = &callssl($opt);
                        unlink ("${General::swroot}/certs/$confighash{$cgiparams{'KEY'}}[1]cert.pem");
                        unlink ("${General::swroot}/certs/$confighash{$cgiparams{'KEY'}}[1].p12");
                        delete $confighash{$cgiparams{'KEY'}};
                        &General::writehasharray("${General::swroot}/vpn/config", \%confighash);
                        &writeipsecfiles();
                        &General::system('/usr/local/bin/ipsecctrl', 'D', $cgiparams{'KEY'}) if (&vpnenabled);
                } else {
                        goto VPNCONF_ERROR;
                }
        } else {
                $errormessage = _('Invalid key.');
        }
        &General::firewall_reload();
###
### Choose between adding a host-net or net-net connection
###
} elsif ($cgiparams{'ACTION'} eq _('Add') && $cgiparams{'TYPE'} eq '') {
	&Header::showhttpheaders();
	&Header::openpage(_('IPsec'), 1, '');
	&Header::openbigbox('100%', 'left', '', '');
	&Header::openbox('100%', 'left', _('Connection Type'));
	print <<END
		<form method='post' action='$ENV{'SCRIPT_NAME'}'>
		<b>@{[ _('Connection Type:') ]}</b><br />
		<table>
		<tr><td><input type='radio' name='TYPE' value='host' checked='checked' /></td>
		<td class='base'>@{[ _('Host-to-Net Virtual Private Network (RoadWarrior)') ]}</td>
		</tr><tr>
		<td><input type='radio' name='TYPE' value='net' /></td>
		<td class='base'>@{[ _('Net-to-Net Virtual Private Network') ]}</td>
		</tr><tr>
		<td align='center' colspan='2'><input type='submit' name='ACTION' value='@{[ _('Add') ]}' /></td>
		</tr>
		</table></form>
END
;
	&Header::closebox();
	&Header::closebigbox();
	&Header::closepage();
	exit (0);
###
### Adding/Editing/Saving a connection
###
} elsif (($cgiparams{'ACTION'} eq _('Add')) ||
	($cgiparams{'ACTION'} eq _('Edit')) ||
	($cgiparams{'ACTION'} eq _('Save') && $cgiparams{'ADVANCED'} eq '')) {

	&General::readhash("${General::swroot}/vpn/settings", \%vpnsettings);
	&General::readhasharray("${General::swroot}/vpn/caconfig", \%cahash);
	&General::readhasharray("${General::swroot}/vpn/config", \%confighash);

	if ($cgiparams{'ACTION'} eq _('Edit')) {
		if (! $confighash{$cgiparams{'KEY'}}[0]) {
			$errormessage = _('Invalid key.');
			goto VPNCONF_END;
		}
		$cgiparams{'ENABLED'}			= $confighash{$cgiparams{'KEY'}}[0];
		$cgiparams{'NAME'}				= $confighash{$cgiparams{'KEY'}}[1];
		$cgiparams{'TYPE'}				= $confighash{$cgiparams{'KEY'}}[3];
		$cgiparams{'AUTH'}				= $confighash{$cgiparams{'KEY'}}[4];
		$cgiparams{'PSK'}				= $confighash{$cgiparams{'KEY'}}[5];
		# Decode the PSK if it is base64-encoded
		if ($cgiparams{'PSK'} && $confighash{$cgiparams{'KEY'}}[40] eq 'YES') {
			$cgiparams{'PSK'} = &MIME::Base64::decode_base64($cgiparams{'PSK'});
		}
		$cgiparams{'LOCAL'}				= $confighash{$cgiparams{'KEY'}}[6];
		$cgiparams{'LOCAL_ID'}			= $confighash{$cgiparams{'KEY'}}[7];
		my @local_subnets = split(",", $confighash{$cgiparams{'KEY'}}[8]);
		$cgiparams{'LOCAL_SUBNET'} 		= join(/\|/, @local_subnets);
		$cgiparams{'REMOTE_ID'}			= $confighash{$cgiparams{'KEY'}}[9];
		$cgiparams{'REMOTE'}			= $confighash{$cgiparams{'KEY'}}[10];
		my @remote_subnets = split(",", $confighash{$cgiparams{'KEY'}}[11]);
		$cgiparams{'REMOTE_SUBNET'}		= join(/\|/, @remote_subnets);
		$cgiparams{'REMARK'}			= $confighash{$cgiparams{'KEY'}}[25];
		$cgiparams{'DPD_ACTION'}		= $confighash{$cgiparams{'KEY'}}[27];
		$cgiparams{'IKE_VERSION'}		= $confighash{$cgiparams{'KEY'}}[29];
		$cgiparams{'IKE_ENCRYPTION'}	= $confighash{$cgiparams{'KEY'}}[18];
		$cgiparams{'IKE_INTEGRITY'}		= $confighash{$cgiparams{'KEY'}}[19];
		$cgiparams{'IKE_GROUPTYPE'}		= $confighash{$cgiparams{'KEY'}}[20];
		$cgiparams{'IKE_LIFETIME'}		= $confighash{$cgiparams{'KEY'}}[16];
		$cgiparams{'ESP_ENCRYPTION'}	= $confighash{$cgiparams{'KEY'}}[21];
		$cgiparams{'ESP_INTEGRITY'}		= $confighash{$cgiparams{'KEY'}}[22];
		$cgiparams{'ESP_GROUPTYPE'}		= $confighash{$cgiparams{'KEY'}}[23];
		if ($cgiparams{'ESP_GROUPTYPE'} eq "") {
			$cgiparams{'ESP_GROUPTYPE'}	= $cgiparams{'IKE_GROUPTYPE'};
		}
		$cgiparams{'ESP_KEYLIFE'}		= $confighash{$cgiparams{'KEY'}}[17];
		$cgiparams{'COMPRESSION'}		= $confighash{$cgiparams{'KEY'}}[13];
		$cgiparams{'ONLY_PROPOSED'}		= $confighash{$cgiparams{'KEY'}}[24];
		$cgiparams{'PFS'}				= $confighash{$cgiparams{'KEY'}}[28];
		$cgiparams{'DPD_TIMEOUT'}		= $confighash{$cgiparams{'KEY'}}[30];
		$cgiparams{'DPD_DELAY'}			= $confighash{$cgiparams{'KEY'}}[31];
		$cgiparams{'FORCE_MOBIKE'}		= $confighash{$cgiparams{'KEY'}}[32];
		$cgiparams{'START_ACTION'}		= $confighash{$cgiparams{'KEY'}}[33];
		$cgiparams{'INACTIVITY_TIMEOUT'}	= $confighash{$cgiparams{'KEY'}}[34];
		$cgiparams{'MODE'}			= $confighash{$cgiparams{'KEY'}}[35];
		$cgiparams{'INTERFACE_MODE'}		= $confighash{$cgiparams{'KEY'}}[36];
		$cgiparams{'INTERFACE_ADDRESS'}		= $confighash{$cgiparams{'KEY'}}[37];
		$cgiparams{'INTERFACE_MTU'}		= $confighash{$cgiparams{'KEY'}}[38];
		$cgiparams{'DNS_SERVERS'}		= $confighash{$cgiparams{'KEY'}}[39];
		$cgiparams{'BASE_64'}			= $confighash{$cgiparams{'KEY'}}[40];

		if (!$cgiparams{'DPD_DELAY'}) {
			$cgiparams{'DPD_DELAY'} = 30;
		}

		if (!$cgiparams{'DPD_TIMEOUT'}) {
			$cgiparams{'DPD_TIMEOUT'} = 120;
		}

		if ($cgiparams{'INACTIVITY_TIMEOUT'} eq "") {
			$cgiparams{'INACTIVITY_TIMEOUT'} = 900;
		}

		if ($cgiparams{'MODE'} eq "") {
			$cgiparams{'MODE'} = "tunnel";
		}

		if ($cgiparams{'INTERFACE_MTU'} eq "") {
			$cgiparams{'INTERFACE_MTU'} = 1500;
		}

	} elsif ($cgiparams{'ACTION'} eq _('Save')) {
		$cgiparams{'REMARK'} = &Header::escape($cgiparams{'REMARK'});
		if ($cgiparams{'TYPE'} !~ /^(host|net)$/) {
			$errormessage = _('Connection type is invalid.');
			goto VPNCONF_ERROR;
		}

		if ($cgiparams{'NAME'} !~ /^[a-zA-Z0-9]+$/) {
			$errormessage = _('Name must only contain characters.');
			goto VPNCONF_ERROR;
		}

		if ($cgiparams{'NAME'} =~ /^(host|01|block|private|clear|packetdefault)$/) {
			$errormessage = _('Name is invalid');
			goto VPNCONF_ERROR;
		}

		if (length($cgiparams{'NAME'}) >60) {
			$errormessage = _('User\'s full name or system hostname is too long');
			goto VPNCONF_ERROR;
		}

		# Check if there is no other entry with this name
		if (! $cgiparams{'KEY'}) { #only for add
			foreach my $key (keys %confighash) {
				if ($confighash{$key}[1] eq $cgiparams{'NAME'}) {
					$errormessage = _('A connection with this name already exists.');
					goto VPNCONF_ERROR;
				}
			}
		}

		if (($cgiparams{'TYPE'} eq 'net') && (! $cgiparams{'REMOTE'})) {
			$errormessage = _('Invalid input for remote host/ip.');
			goto VPNCONF_ERROR;
		}

		if ($cgiparams{'LOCAL'}) {
			if (($cgiparams{'LOCAL'} ne "") && (!&Network::check_ip_address($cgiparams{'LOCAL'}))) {
				$errormessage = _('Invalid Input for Local IP Address');
				goto VPNCONF_ERROR;
			}
		}

		if ($cgiparams{'REMOTE'}) {
			if (($cgiparams{'REMOTE'} ne '%any') && (! &Network::check_ip_address($cgiparams{'REMOTE'}))) {
				if (! &Network::check_fqdn ($cgiparams{'REMOTE'})) {
					$errormessage = _('Invalid input for remote host/ip.');
					goto VPNCONF_ERROR;
				} else {
					if (&valid_dns_host($cgiparams{'REMOTE'})) {
						$warnmessage = sprintf(_('Check %s. DNS check failed'), $cgiparams{'REMOTE'});
					}
				}
			}
		}

		my @local_subnets = split(",", $cgiparams{'LOCAL_SUBNET'});
		foreach my $subnet (@local_subnets) {
			unless (&Network::check_subnet($subnet)) {
				$errormessage = _('Local subnet is invalid.');
				goto VPNCONF_ERROR;
			}
		}

		# Allow only one roadwarrior/psk without remote IP-address
		if ($cgiparams{'REMOTE'} eq '' && $cgiparams{'AUTH'} eq 'psk') {
			foreach my $key (keys %confighash) {
				if ( ($cgiparams{'KEY'} ne $key) &&
					($confighash{$key}[4] eq 'psk') &&
					($confighash{$key}[10] eq '') ) {
					$errormessage = _('You can only define one Roadwarrior connection when using pre-shared key authentication.<br />Either you already have a Roadwarrior connection with pre-shared key authentication, or you\'re trying to add one now.');
					goto VPNCONF_ERROR;
				}
			}
		}

		if ($cgiparams{'TYPE'} eq 'net') {
			my @remote_subnets = split(",", $cgiparams{'REMOTE_SUBNET'});
			foreach my $subnet (@remote_subnets) {
				unless (&Network::check_subnet($subnet)) {
					$errormessage = _('Remote subnet is invalid.');
					goto VPNCONF_ERROR;
				}
			}

			if ($cgiparams{'MODE'} !~ /^(tunnel|transport)$/) {
				$errormessage = _('Invalid Input for Mode');
				goto VPNCONF_ERROR;
			}

			if ($cgiparams{'INTERFACE_MODE'} !~ /^(|gre|vti)$/) {
				$errormessage = _('Invalid Input for Interface Mode');
				goto VPNCONF_ERROR;
			}

			if (($cgiparams{'INTERFACE_MODE'} eq "vti") && ($cgiparams{'MODE'} eq "transport")) {
				$errormessage = _('VTI is not support in transport mode');
				goto VPNCONF_ERROR;
			}

			if (($cgiparams{'INTERFACE_MODE'} ne "") && !&Network::check_subnet($cgiparams{'INTERFACE_ADDRESS'})) {
				$errormessage = _('Invalid Input for Interface Address');
				goto VPNCONF_ERROR;
			}

			if ($cgiparams{'INTERFACE_MTU'} !~ /^\d+$/) {
				$errormessage = _('Invalid Input to Interface MTU');
				goto VPNCONF_ERROR;
			}
		}

		if ($cgiparams{'TYPE'} eq 'host') {
			my @servers = split(",", $cgiparams{'DNS_SERVERS'});
			foreach my $server (@servers) {
				unless (&Network::check_ip_address($server)) {
					$errormessage = _('Invalid DNS Server IP address(es)');
					goto VPNCONF_ERROR;
				}
			}
		}

		if ($cgiparams{'ENABLED'} !~ /^(on|off)$/) {
			$errormessage = _('Invalid Input');
			goto VPNCONF_ERROR;
		}
		if ($cgiparams{'EDIT_ADVANCED'} !~ /^(on|off)$/) {
			$errormessage = _('Invalid Input');
			goto VPNCONF_ERROR;
		}

		# Allow nothing or a string (DN,FDQN,) beginning with @
		# with no comma but slashes between RID eg @O=FR/C=Paris/OU=myhome/CN=franck
		if ( ($cgiparams{'LOCAL_ID'} !~ /^(|[\w.-]*@[@#]?[\w. =*\/-]+|\d+\.\d+\.\d+\.\d+)$/) ||
			($cgiparams{'REMOTE_ID'} !~ /^(|[\w.-]*@[@#]?[\w. =*\/-]+|\d+\.\d+\.\d+\.\d+)$/) ||
			(($cgiparams{'REMOTE_ID'} eq $cgiparams{'LOCAL_ID'}) && ($cgiparams{'LOCAL_ID'} ne ''))
		) {
			$errormessage = _('local & remote id must not be equal and begin with a "@" sign. These are leftid and rightid in strongswan terminology.') . '<br />' .
			'DER_ASN1_DN: @c=FR/ou=Paris/ou=Home/cn=*<br />' .
			'FQDN: @ipfire.org<br />' .
			'USER_FQDN: info@ipfire.org<br />' .
			'IPV4_ADDR: 123.123.123.123';
			goto VPNCONF_ERROR;
		}
		# If Auth is DN, verify existance of Remote ID.
		if ( $cgiparams{'REMOTE_ID'} eq '' && (
			$cgiparams{'AUTH'} eq 'auth-dn'|| # while creation
			$confighash{$cgiparams{'KEY'}}[2] eq '%auth-dn')){ # while editing
				$errormessage = _('You must specify a correct Distinguished Name (DN) for this authentication.');
				goto VPNCONF_ERROR;
		}

		if ($cgiparams{'TYPE'} eq 'net'){
			$warnmessage=&General::checksubnets('',$cgiparams{'REMOTE_SUBNET'},'ipsec');
			if ($warnmessage ne ''){
				$warnmessage=_('Remote Subnet:')." ($cgiparams{'REMOTE_SUBNET'}) <br>".$warnmessage;
			}
		}

		if ($cgiparams{'AUTH'} eq 'psk') {
			if (! length($cgiparams{'PSK'}) ) {
				$errormessage = _('Pre-shared key is too short.');
				goto VPNCONF_ERROR;
			}
			if ($cgiparams{'PSK'} =~ /'/) {
				$cgiparams{'PSK'} =~ tr/'/ /;
				$errormessage = _('Invalid single quotation mark found in pre-shared key.');
				goto VPNCONF_ERROR;
			}
	} elsif ($cgiparams{'AUTH'} eq 'certreq') {
		if ($cgiparams{'KEY'}) {
			$errormessage = _('Can\'t change certificates.');
			goto VPNCONF_ERROR;
		}
		unless (ref ($cgiparams{'FH'})) {
			$errormessage = _('There was no file upload.');
			goto VPNCONF_ERROR;
		}

		# Move uploaded certificate request to a temporary file
		(my $fh, my $filename) = tempfile( );
		if (copy ($cgiparams{'FH'}, $fh) != 1) {
			$errormessage = $!;
			goto VPNCONF_ERROR;
		}

		# Sign the certificate request
		&General::log("charon", "Signing your cert $cgiparams{'NAME'}...");
		my $opt = " ca -md sha256 -days 825";
		$opt .= " -batch -notext";
		$opt .= " -in $filename";
		$opt .= " -out ${General::swroot}/certs/$cgiparams{'NAME'}cert.pem";

		if ( $errormessage = &callssl ($opt) ) {
			unlink ($filename);
			unlink ("${General::swroot}/certs/$cgiparams{'NAME'}cert.pem");
			goto VPNCONF_ERROR;
		} else {
			unlink ($filename);
		}

		$cgiparams{'CERT_NAME'} = getCNfromcert ("${General::swroot}/certs/$cgiparams{'NAME'}cert.pem");
		if ($cgiparams{'CERT_NAME'} eq '') {
			$errormessage = _('Could not retrieve common name from certificate.');
			goto VPNCONF_ERROR;
		}
	} elsif ($cgiparams{'AUTH'} eq 'pkcs12') {
		&General::log("charon", "Importing from p12...");

		unless (ref ($cgiparams{'FH'})) {
			$errormessage = _('There was no file upload.');
			goto ROOTCERT_ERROR;
		}

		# Move uploaded certificate request to a temporary file
		(my $fh, my $filename) = tempfile( );
		if (copy ($cgiparams{'FH'}, $fh) != 1) {
			$errormessage = $!;
			goto ROOTCERT_ERROR;
		}

		# Extract the CA certificate from the file
		&General::log("charon", "Extracting caroot from p12...");
		if (open(STDIN, "-|")) {
			my $opt = " pkcs12 -legacy -cacerts -nokeys";
			$opt .= " -in $filename";
			$opt .= " -out /tmp/newcacert";
			$errormessage = &callssl ($opt);
		} else { #child
			print "$cgiparams{'P12_PASS'}\n";
			exit (0);
		}

		# Extract the Host certificate from the file
		if (!$errormessage) {
			&General::log("charon", "Extracting host cert from p12...");
			if (open(STDIN, "-|")) {
				my $opt = " pkcs12 -legacy -clcerts -nokeys";
				$opt .= " -in $filename";
				$opt .= " -out /tmp/newhostcert";
				$errormessage = &callssl ($opt);
			} else { #child
				print "$cgiparams{'P12_PASS'}\n";
				exit (0);
			}
		}

		if (!$errormessage) {
			&General::log("charon", "Moving cacert...");
			#If CA have new subject, add it to our list of CA
			my $casubject = &Header::escape(getsubjectfromcert ('/tmp/newcacert'));
			my @names;
			foreach my $x (keys %cahash) {
				$casubject='' if ($cahash{$x}[1] eq $casubject);
				unshift (@names,$cahash{$x}[0]);
			}
			if ($casubject) { # a new one!
				my @temp = &General::system_output("/usr/bin/openssl", "x509", "-text", "-in", "/tmp/newcacert");
				if (! grep(/CA:TRUE/, @temp)) {
					$errormessage = _('Not a valid CA certificate.');
				} else {
					#compute a name for it
					my $idx=0;
					while (grep(/Imported-$idx/, @names) ) {$idx++};
					$cgiparams{'CA_NAME'}="Imported-$idx";
					$cgiparams{'CERT_NAME'}=&Header::escape(getCNfromcert ('/tmp/newhostcert'));

					unless(move("/tmp/newcacert", "${General::swroot}/ca/$cgiparams{'CA_NAME'}cert.pem")) {
						$errormessage = "@{[ _('Certificate File Move Failed:') ]} $!";
					}

					if (!$errormessage) {
						my $key = &General::findhasharraykey (\%cahash);
						$cahash{$key}[0] = $cgiparams{'CA_NAME'};
						$cahash{$key}[1] = $casubject;
						&General::writehasharray("${General::swroot}/vpn/caconfig", \%cahash);
						&General::system('/usr/local/bin/ipsecctrl', 'R');
					}
				}
			}
		}
		if (!$errormessage) {
			&General::log("charon", "Moving host cert...");
			unless(move("/tmp/newhostcert", "${General::swroot}/certs/$cgiparams{'NAME'}cert.pem")) {
				$errormessage = "@{[ _('Certificate File Move Failed:') ]} $!";
			}
		}

		#cleanup temp files
		unlink ($filename);
		unlink ('/tmp/newcacert');
		unlink ('/tmp/newhostcert');
		if ($errormessage) {
			unlink ("${General::swroot}/ca/$cgiparams{'CA_NAME'}cert.pem");
			unlink ("${General::swroot}/certs/$cgiparams{'NAME'}cert.pem");
			goto VPNCONF_ERROR;
		}
		&General::log("charon", "p12 import completed!");
	} elsif ($cgiparams{'AUTH'} eq 'certfile') {
		if ($cgiparams{'KEY'}) {
			$errormessage = _('Can\'t change certificates.');
			goto VPNCONF_ERROR;
		}
		unless (ref ($cgiparams{'FH'})) {
			$errormessage = _('There was no file upload.');
			goto VPNCONF_ERROR;
		}
		# Move uploaded certificate to a temporary file
		(my $fh, my $filename) = tempfile( );
		if (copy ($cgiparams{'FH'}, $fh) != 1) {
			$errormessage = $!;
			goto VPNCONF_ERROR;
		}

		# Verify the certificate has a valid CA and move it
		&General::log("charon", "Validating imported cert against our known CA...");
		my $validca = 1; #assume ok
		my @test = &General::system_output("/usr/bin/openssl", "verify", "-CAfile", "${General::swroot}/ca/cacert.pem", "$filename");
		if (! grep(/: OK/, @test)) {
			my $validca = 0;
			foreach my $key (keys %cahash) {
				@test = &General::system_output("/usr/bin/openssl", "verify", "-CAfile", "${General::swroot}/ca/$cahash{$key}[0]cert.pem", "$filename");
				if (grep(/: OK/, @test)) {
					$validca = 1;
					last;
				}
			}
		}
		if (! $validca) {
			$errormessage = _('Certificate does not have a valid CA associated with it.');
			unlink ($filename);
			goto VPNCONF_ERROR;
		} else {
			unless (move($filename, "${General::swroot}/certs/$cgiparams{'NAME'}cert.pem")) {
				$errormessage = "@{[ _('Certificate File Move Failed') ]} ($filename): $!";
				unlink ($filename);
				goto VPNCONF_ERROR;
			}
		}

		$cgiparams{'CERT_NAME'} = getCNfromcert ("${General::swroot}/certs/$cgiparams{'NAME'}cert.pem");
		if ($cgiparams{'CERT_NAME'} eq '') {
			unlink ("${General::swroot}/certs/$cgiparams{'NAME'}cert.pem");
			$errormessage = _('Could not retrieve common name from certificate.');
			goto VPNCONF_ERROR;
		}
	} elsif ($cgiparams{'AUTH'} eq 'certgen') {
		if ($cgiparams{'KEY'}) {
			$errormessage = _('Can\'t change certificates.');
			goto VPNCONF_ERROR;
		}
		# Validate input since the form was submitted
		if (length($cgiparams{'CERT_NAME'}) >60) {
			$errormessage = _('User\'s full name or system hostname is too long');
			goto VPNCONF_ERROR;
		}
		if ($cgiparams{'CERT_NAME'} !~ /^[a-zA-Z0-9 ,\.\-_]+$/) {
			$errormessage = _('Invalid input for user\'s full name or system hostname');
			goto VPNCONF_ERROR;
		}
		if ($cgiparams{'CERT_EMAIL'} ne '' && (! &General::validemail($cgiparams{'CERT_EMAIL'}))) {
			$errormessage = _('Invalid input for email address.');
			goto VPNCONF_ERROR;
		}
		if (length($cgiparams{'CERT_EMAIL'}) > 40) {
			$errormessage = _('Email address is too long; it should not be longer than 40 characters.');
			goto VPNCONF_ERROR;
		}
		if ($cgiparams{'CERT_OU'} ne '' && $cgiparams{'CERT_OU'} !~ /^[a-zA-Z0-9 ,\.\-_]*$/) {
			$errormessage = _('Invalid input for department.');
			goto VPNCONF_ERROR;
		}
		if (length($cgiparams{'CERT_ORGANIZATION'}) >60) {
			$errormessage = _('Organization is too long; it should not be longer than 60 characters.');
			goto VPNCONF_ERROR;
		}
		if ($cgiparams{'CERT_ORGANIZATION'} !~ /^[a-zA-Z0-9 ,\.\-_]+$/) {
			$errormessage = _('Invalid Input for Organization');
			goto VPNCONF_ERROR;
		}
		if ($cgiparams{'CERT_CITY'} ne '' && $cgiparams{'CERT_CITY'} !~ /^[a-zA-Z0-9 ,\.\-_]*$/) {
			$errormessage = _('Invalid input for city.');
			goto VPNCONF_ERROR;
		}
		if ($cgiparams{'CERT_STATE'} ne '' && $cgiparams{'CERT_STATE'} !~ /^[a-zA-Z0-9 ,\.\-_]*$/) {
			$errormessage = _('Invalid input for state or province.');
			goto VPNCONF_ERROR;
		}
		if ($cgiparams{'CERT_COUNTRY'} !~ /^[A-Z]*$/) {
			$errormessage = _('Invalid input for country.');
			goto VPNCONF_ERROR;
		}
		#the exact syntax is a list comma separated of
		#	email:any-validemail
		#	URI: a uniform resource indicator
		#	DNS: a DNS domain name
		#	RID: a registered OBJECT IDENTIFIER
		#	IP: an IP address
		# example: email:franck@foo.com,IP:10.0.0.10,DNS:franck.foo.com

		if ($cgiparams{'SUBJECTALTNAME'} ne '' && $cgiparams{'SUBJECTALTNAME'} !~ /^(email|URI|DNS|RID|IP):[a-zA-Z0-9 :\/,\.\-_@]*$/) {
			$errormessage = _('SubjectAltName is a comma separated list of email, dns, uri, rid and ip objects.<br />email:an email address. Syntax email:copy takes the email field from the cert to be used.<br />DNS:a valid domain name.<br />URI:any valid uri.<br />RID:registered object identifier.<br />IP:an IP address.<br />Note:charset is limited and case is significant.<br />Example:<br /><b>email:</b>ipfire@foo.org<b>,email:</b>copy<b>,DNS:</b>www.ipfire.org<b>,IP:</b>127.0.0.1<b>,URI:</b>http://url/to/something');
			goto VPNCONF_ERROR;
		}

		if (length($cgiparams{'CERT_PASS1'}) < 5) {
			$errormessage = _('Password is too short.');
			goto VPNCONF_ERROR;
		}
		if ($cgiparams{'CERT_PASS1'} =~ /["]/) {
			$errormessage = _('Password contains an illegal double quotation mark.');
			goto VPNCONF_ERROR;
		}
		if ($cgiparams{'CERT_PASS1'} ne $cgiparams{'CERT_PASS2'}) {
			$errormessage = _('Passwords do not match.');
			goto VPNCONF_ERROR;
		}

		# Replace empty strings with a .
		(my $ou = $cgiparams{'CERT_OU'}) =~ s/^\s*$/\./;
		(my $city = $cgiparams{'CERT_CITY'}) =~ s/^\s*$/\./;
		(my $state = $cgiparams{'CERT_STATE'}) =~ s/^\s*$/\./;

		# Create the Client certificate request
		&General::log("charon", "Creating a cert...");

		if (open(STDIN, "-|")) {
			my $opt = " req -nodes";
			$opt .= " -newkey rsa:4096";
			$opt .= " -keyout ${General::swroot}/certs/$cgiparams{'NAME'}key.pem";
			$opt .= " -out ${General::swroot}/certs/$cgiparams{'NAME'}req.pem";

			if ( $errormessage = &callssl ($opt) ) {
				unlink ("${General::swroot}/certs/$cgiparams{'NAME'}key.pem");
				unlink ("${General::swroot}/certs/$cgiparams{'NAME'}req.pem");
				goto VPNCONF_ERROR;
			}
		} else { #child
			print "$cgiparams{'CERT_COUNTRY'}\n";
			print "$state\n";
			print "$city\n";
			print "$cgiparams{'CERT_ORGANIZATION'}\n";
			print "$ou\n";
			print "$cgiparams{'CERT_NAME'}\n";
			print "$cgiparams{'CERT_EMAIL'}\n";
			print ".\n";
			print ".\n";
			exit (0);
		}

		# Sign the client certificate request
		&General::log("charon", "Signing the cert $cgiparams{'NAME'}...");

		#No easy way for specifying the contain of subjectAltName without writing a config file...
		my ($fh, $v3extname) = tempfile ('/tmp/XXXXXXXX');
		print $fh <<END
		basicConstraints=CA:FALSE
		nsComment="OpenSSL Generated Certificate"
		subjectKeyIdentifier=hash
		extendedKeyUsage=clientAuth
		authorityKeyIdentifier=keyid,issuer:always
END
;
		print $fh "subjectAltName=$cgiparams{'SUBJECTALTNAME'}" if ($cgiparams{'SUBJECTALTNAME'});
		close ($fh);

		my $opt = " ca -md sha256 -days 825 -batch -notext";
		$opt .= " -in ${General::swroot}/certs/$cgiparams{'NAME'}req.pem";
		$opt .= " -out ${General::swroot}/certs/$cgiparams{'NAME'}cert.pem";
		$opt .= " -extfile $v3extname";

		if ( $errormessage = &callssl ($opt) ) {
			unlink ($v3extname);
			unlink ("${General::swroot}/certs/$cgiparams{'NAME'}key.pem");
			unlink ("${General::swroot}/certs/$cgiparams{'NAME'}req.pem");
			unlink ("${General::swroot}/certs/$cgiparams{'NAME'}cert.pem");
			&cleanssldatabase();
			goto VPNCONF_ERROR;
		} else {
			unlink ($v3extname);
			unlink ("${General::swroot}/certs/$cgiparams{'NAME'}req.pem");
		}

		# Create the pkcs12 file
		&General::log("charon", "Packing a pkcs12 file...");
		$opt = " pkcs12 -legacy -export";
		$opt .= " -inkey ${General::swroot}/certs/$cgiparams{'NAME'}key.pem";
		$opt .= " -in ${General::swroot}/certs/$cgiparams{'NAME'}cert.pem";
		$opt .= " -name \"$cgiparams{'NAME'}\"";
		$opt .= " -passout pass:\"$cgiparams{'CERT_PASS1'}\"";
		$opt .= " -certfile ${General::swroot}/ca/cacert.pem";
		$opt .= " -caname \"$vpnsettings{'ROOTCERT_ORGANIZATION'} CA\"";
		$opt .= " -out ${General::swroot}/certs/$cgiparams{'NAME'}.p12";

		if ( $errormessage = &callssl ($opt) ) {
			unlink ("${General::swroot}/certs/$cgiparams{'NAME'}key.pem");
			unlink ("${General::swroot}/certs/$cgiparams{'NAME'}cert.pem");
			unlink ("${General::swroot}/certs/$cgiparams{'NAME'}.p12");
			goto VPNCONF_ERROR;
		} else {
			unlink ("${General::swroot}/certs/$cgiparams{'NAME'}key.pem");
		}
	} elsif ($cgiparams{'AUTH'} eq 'cert') {
		;# Nothing, just editing
	} elsif ($cgiparams{'AUTH'} eq 'auth-dn') {
		$cgiparams{'CERT_NAME'} = '%auth-dn'; # a special value saying 'no cert file'
	} else {
		$errormessage = _('Invalid input for authentication method.');
		goto VPNCONF_ERROR;
	}

	# 1)Error message here is not accurate.
	# 2)Test is superfluous, openswan can reference same cert multiple times
	# 3)Present since initial version (1.3.2.11), it isn't a bug correction
	# Check if there is no other entry with this certificate name
	#if ((! $cgiparams{'KEY'}) && ($cgiparams{'AUTH'} ne 'psk') && ($cgiparams{'AUTH'} ne 'auth-dn')) {
	#	foreach my $key (keys %confighash) {
	#	if ($confighash{$key}[2] eq $cgiparams{'CERT_NAME'}) {
	#		$errormessage = _('A connection with this common name already exists.');
	#		goto VPNCONF_ERROR;
	#	}
	#	}
	#}
		# Save the config

	my $key = $cgiparams{'KEY'};
	if (! $key) {
		$key = &General::findhasharraykey (\%confighash);
		foreach my $i (0 .. 40) { $confighash{$key}[$i] = "";}
	}
	$confighash{$key}[0] = $cgiparams{'ENABLED'};
	$confighash{$key}[1] = $cgiparams{'NAME'};
	if ((! $cgiparams{'KEY'}) && $cgiparams{'AUTH'} ne 'psk') {
		$confighash{$key}[2] = $cgiparams{'CERT_NAME'};
	}
	$confighash{$key}[3] = $cgiparams{'TYPE'};
	if ($cgiparams{'AUTH'} eq 'psk') {
		$confighash{$key}[4] = 'psk';

		# Always store the PSK base64-encoded, even if it wasn't base64 before
		$confighash{$key}[5] = &MIME::Base64::encode_base64($cgiparams{'PSK'}, "");
		$confighash{$key}[40] = 'YES';
	} else {
		$confighash{$key}[4] = 'cert';
	}
	if ($cgiparams{'TYPE'} eq 'net') {
		my @remote_subnets = split(",", $cgiparams{'REMOTE_SUBNET'});
		$confighash{$key}[11] = join('|', @remote_subnets);
	}
	$confighash{$key}[6] = $cgiparams{'LOCAL'};
	$confighash{$key}[7] = $cgiparams{'LOCAL_ID'};
	my @local_subnets = split(",", $cgiparams{'LOCAL_SUBNET'});
	$confighash{$key}[8] = join('|', @local_subnets);
	$confighash{$key}[9] = $cgiparams{'REMOTE_ID'};
	$confighash{$key}[10] = $cgiparams{'REMOTE'};
	$confighash{$key}[25] = $cgiparams{'REMARK'};
	$confighash{$key}[26] = ""; # Formerly INTERFACE
	$confighash{$key}[27] = $cgiparams{'DPD_ACTION'};
	$confighash{$key}[29] = $cgiparams{'IKE_VERSION'};

	# don't forget advanced value
	$confighash{$key}[18] = $cgiparams{'IKE_ENCRYPTION'};
	$confighash{$key}[19] = $cgiparams{'IKE_INTEGRITY'};
	$confighash{$key}[20] = $cgiparams{'IKE_GROUPTYPE'};
	$confighash{$key}[16] = $cgiparams{'IKE_LIFETIME'};
	$confighash{$key}[21] = $cgiparams{'ESP_ENCRYPTION'};
	$confighash{$key}[22] = $cgiparams{'ESP_INTEGRITY'};
	$confighash{$key}[23] = $cgiparams{'ESP_GROUPTYPE'};
	$confighash{$key}[17] = $cgiparams{'ESP_KEYLIFE'};
	$confighash{$key}[12] = 'off'; # $cgiparams{'AGGRMODE'};
	$confighash{$key}[13] = $cgiparams{'COMPRESSION'};
	$confighash{$key}[24] = $cgiparams{'ONLY_PROPOSED'};
	$confighash{$key}[28] = $cgiparams{'PFS'};
	$confighash{$key}[30] = $cgiparams{'DPD_TIMEOUT'};
	$confighash{$key}[31] = $cgiparams{'DPD_DELAY'};
	$confighash{$key}[32] = $cgiparams{'FORCE_MOBIKE'};
	$confighash{$key}[33] = $cgiparams{'START_ACTION'};
	$confighash{$key}[34] = $cgiparams{'INACTIVITY_TIMEOUT'};
	$confighash{$key}[35] = $cgiparams{'MODE'};
	$confighash{$key}[36] = $cgiparams{'INTERFACE_MODE'};
	$confighash{$key}[37] = $cgiparams{'INTERFACE_ADDRESS'};
	$confighash{$key}[38] = $cgiparams{'INTERFACE_MTU'};
	$confighash{$key}[39] = join("|", split(",", $cgiparams{'DNS_SERVERS'}));

	# free unused fields!
	$confighash{$key}[15] = 'off';

	&General::writehasharray("${General::swroot}/vpn/config", \%confighash);
	&writeipsecfiles();
	if (&vpnenabled) {
		&General::system('/usr/local/bin/ipsecctrl', 'S', $key);
		sleep $sleepDelay;
	}
	if ($cgiparams{'EDIT_ADVANCED'} eq 'on') {
		$cgiparams{'KEY'} = $key;
		$cgiparams{'ACTION'} = _('Advanced');
	}
	goto VPNCONF_END;
} else { # add new connection
	$cgiparams{'ENABLED'} = 'on';
	if ( ! -f "${General::swroot}/private/cakey.pem" ) {
		$cgiparams{'AUTH'} = 'psk';
	} elsif ( ! -f "${General::swroot}/ca/cacert.pem") {
		$cgiparams{'AUTH'} = 'certfile';
	} else {
		$cgiparams{'AUTH'} = 'certgen';
	}

	if ($netsettings{"GREEN_NETADDRESS"} && $netsettings{"GREEN_NETMASK"}) {
		$cgiparams{"LOCAL_SUBNET"} = $netsettings{'GREEN_NETADDRESS'} . "/" . $netsettings{'GREEN_NETMASK'};
	} else {
		$cgiparams{"LOCAL_SUBNET"} = "";
	}
	$cgiparams{'CERT_EMAIL'}		= $vpnsettings{'ROOTCERT_EMAIL'};
	$cgiparams{'CERT_OU'}			= $vpnsettings{'ROOTCERT_OU'};
	$cgiparams{'CERT_ORGANIZATION'}	= $vpnsettings{'ROOTCERT_ORGANIZATION'};
	$cgiparams{'CERT_CITY'}			= $vpnsettings{'ROOTCERT_CITY'};
	$cgiparams{'CERT_STATE'}		= $vpnsettings{'ROOTCERT_STATE'};
	$cgiparams{'CERT_COUNTRY'}		= $vpnsettings{'ROOTCERT_COUNTRY'};

	# choose appropriate dpd action
	if ($cgiparams{'TYPE'} eq 'host') {
		$cgiparams{'DPD_ACTION'} = 'clear';
	} else {
		$cgiparams{'DPD_ACTION'} = 'restart';
	}

	if (!$cgiparams{'DPD_DELAY'}) {
		$cgiparams{'DPD_DELAY'} = 30;
	}

	if (!$cgiparams{'DPD_TIMEOUT'}) {
		$cgiparams{'DPD_TIMEOUT'} = 120;
	}

	if (!$cgiparams{'FORCE_MOBIKE'}) {
		$cgiparams{'FORCE_MOBIKE'} = 'no';
	}

	# Default IKE Version to v2
	if (!$cgiparams{'IKE_VERSION'}) {
		$cgiparams{'IKE_VERSION'} = 'ikev2';
	}

	# ID are empty
	$cgiparams{'LOCAL_ID'} = '';
	$cgiparams{'REMOTE_ID'} = '';

	#use default advanced value
	$cgiparams{'IKE_ENCRYPTION'}		= 'chacha20poly1305|aes256gcm128|aes256'; #[18];
	$cgiparams{'IKE_INTEGRITY'}		= 'sha2_512|sha2_256'; #[19];
	$cgiparams{'IKE_GROUPTYPE'}             = 'curve448-ke1_mlkem1024|x25519-ke1_mlkem1024|x25519-ke1_mlkem768|x25519-ke1_mlkem512|curve448|curve25519|e521|e384|4096|3072'; #[20];
	$cgiparams{'IKE_LIFETIME'}		= '3'; #[16];
	$cgiparams{'ESP_ENCRYPTION'}		= 'chacha20poly1305|aes256gcm128|aes256'; #[21];
	$cgiparams{'ESP_INTEGRITY'}		= 'sha2_512|sha2_256'; #[22];
	$cgiparams{'ESP_GROUPTYPE'}             = 'curve448-ke1_mlkem1024|x25519-ke1_mlkem1024|x25519-ke1_mlkem768|x25519-ke1_mlkem512|curve448|curve25519|e521|e384|4096|3072'; #[23];
	$cgiparams{'ESP_KEYLIFE'}		= '1'; #[17];
	$cgiparams{'COMPRESSION'}		= 'off'; #[13];
	$cgiparams{'ONLY_PROPOSED'}		= 'on'; #[24];
	$cgiparams{'PFS'}				= 'on'; #[28];
	$cgiparams{'INACTIVITY_TIMEOUT'}        = 900;
	$cgiparams{'MODE'}        		= "tunnel";
	$cgiparams{'INTERFACE_MODE'}        	= "";
	$cgiparams{'INTERFACE_ADDRESS'}        	= "";
	$cgiparams{'INTERFACE_MTU'}        	= 1500;
	$cgiparams{'DNS_SERVERS'}        	= "";
}

VPNCONF_ERROR:
	$checked{'ENABLED'}{'off'} = '';
	$checked{'ENABLED'}{'on'} = '';
	$checked{'ENABLED'}{$cgiparams{'ENABLED'}} = "checked='checked'";

	$checked{'EDIT_ADVANCED'}{'off'} = '';
	$checked{'EDIT_ADVANCED'}{'on'} = '';
	$checked{'EDIT_ADVANCED'}{$cgiparams{'EDIT_ADVANCED'}} = "checked='checked'";

	$checked{'AUTH'}{'psk'} = '';
	$checked{'AUTH'}{'certreq'} = '';
	$checked{'AUTH'}{'certgen'} = '';
	$checked{'AUTH'}{'certfile'} = '';
	$checked{'AUTH'}{'pkcs12'} = '';
	$checked{'AUTH'}{'auth-dn'} = '';
	$checked{'AUTH'}{$cgiparams{'AUTH'}} = "checked='checked'";

	$selected{'MODE'}{'tunnel'} = '';
	$selected{'MODE'}{'transport'} = '';
	$selected{'MODE'}{$cgiparams{'MODE'}} = "selected='selected'";

	$selected{'INTERFACE_MODE'}{''} = '';
	$selected{'INTERFACE_MODE'}{'gre'} = '';
	$selected{'INTERFACE_MODE'}{'vti'} = '';
	$selected{'INTERFACE_MODE'}{$cgiparams{'INTERFACE_MODE'}} = "selected='selected'";

	$selected{'LOCAL'}{''} = '';
	foreach my $alias (sort keys %aliases) {
		my $address = $aliases{$alias}{'IPT'};

		$selected{'LOCAL'}{$address} = '';
	}
	$selected{'LOCAL'}{$cgiparams{'LOCAL'}} = "selected='selected'";

	&Header::showhttpheaders();
	&Header::openpage(_('IPsec'), 1, '');
	&Header::openbigbox('100%', 'left', '', $errormessage);
	if ($errormessage) {
		&Header::openbox('100%', 'left', _('Error Messages'));
		print "<class name='base'>$errormessage";
		print "&nbsp;</class>";
		&Header::closebox();
	}

	if ($warnmessage) {
		&Header::openbox('100%', 'left', "@{[ _('Warning Messages:') ]}");
		print "<class name='base'>$warnmessage";
		print "&nbsp;</class>";
		&Header::closebox();
	}

	print "<form method='post' enctype='multipart/form-data' action='$ENV{'SCRIPT_NAME'}'>";
	print<<END
	<input type='hidden' name='TYPE' value='$cgiparams{'TYPE'}' />
	<input type='hidden' name='IKE_VERSION' value='$cgiparams{'IKE_VERSION'}' />
	<input type='hidden' name='IKE_ENCRYPTION' value='$cgiparams{'IKE_ENCRYPTION'}' />
	<input type='hidden' name='IKE_INTEGRITY' value='$cgiparams{'IKE_INTEGRITY'}' />
	<input type='hidden' name='IKE_GROUPTYPE' value='$cgiparams{'IKE_GROUPTYPE'}' />
	<input type='hidden' name='IKE_LIFETIME' value='$cgiparams{'IKE_LIFETIME'}' />
	<input type='hidden' name='ESP_ENCRYPTION' value='$cgiparams{'ESP_ENCRYPTION'}' />
	<input type='hidden' name='ESP_INTEGRITY' value='$cgiparams{'ESP_INTEGRITY'}' />
	<input type='hidden' name='ESP_GROUPTYPE' value='$cgiparams{'ESP_GROUPTYPE'}' />
	<input type='hidden' name='ESP_KEYLIFE' value='$cgiparams{'ESP_KEYLIFE'}' />
	<input type='hidden' name='COMPRESSION' value='$cgiparams{'COMPRESSION'}' />
	<input type='hidden' name='ONLY_PROPOSED' value='$cgiparams{'ONLY_PROPOSED'}' />
	<input type='hidden' name='PFS' value='$cgiparams{'PFS'}' />
	<input type='hidden' name='DPD_ACTION' value='$cgiparams{'DPD_ACTION'}' />
	<input type='hidden' name='DPD_DELAY' value='$cgiparams{'DPD_DELAY'}' />
	<input type='hidden' name='DPD_TIMEOUT' value='$cgiparams{'DPD_TIMEOUT'}' />
	<input type='hidden' name='FORCE_MOBIKE' value='$cgiparams{'FORCE_MOBIKE'}' />
	<input type='hidden' name='START_ACTION' value='$cgiparams{'START_ACTION'}' />
	<input type='hidden' name='INACTIVITY_TIMEOUT' value='$cgiparams{'INACTIVITY_TIMEOUT'}' />
END
;
	if ($cgiparams{'KEY'}) {
		print "<input type='hidden' name='KEY' value='$cgiparams{'KEY'}' />";
		print "<input type='hidden' name='NAME' value='$cgiparams{'NAME'}' />";
		print "<input type='hidden' name='AUTH' value='$cgiparams{'AUTH'}' />";
	}

	&Header::openbox('100%', 'left', "@{[ _('Connection:') ]} $cgiparams{'NAME'}");
	print "<table width='100%'>";
	if (!$cgiparams{'KEY'}) {
		print <<EOF;
			<tr>
				<td width='20%'>@{[ _('Name:') ]}&nbsp;<img src='/blob.gif' alt='*' /></td>
				<td width='30%'>
					<input type='text' name='NAME' value='$cgiparams{'NAME'}' size='25' />
				</td>
				<td colspan="2"></td>
			</tr>
EOF
	}

	my $blob = "";
	if ($cgiparams{'TYPE'} eq 'net') {
		$blob = "<img src='/blob.gif' alt='*' />";
	};

	my @local_subnets = split(/\|/, $cgiparams{'LOCAL_SUBNET'});
	my $local_subnets = join(",", @local_subnets);

	my @remote_subnets = split(/\|/, $cgiparams{'REMOTE_SUBNET'});
	my $remote_subnets = join(",", @remote_subnets);

	my @dns_servers = split(/\|/, $cgiparams{'DNS_SERVERS'});
	my $dns_servers = join(",", @dns_servers);

	print <<END;
	<tr>
		<td width='20%'>@{[ _('Enabled:') ]}</td>
		<td width='30%'>
			<input type='checkbox' name='ENABLED' $checked{'ENABLED'}{'on'} />
		</td>
		<td colspan="2"></td>
	</tr>
	<tr>
		<td class='boldbase' width='20%'>@{[ _('Local IP Address:') ]}</td>
		<td width='30%'>
			<select name="LOCAL">
				<option value="" $selected{'LOCAL'}{''}>- @{[ _('Default IP Address') ]} -</option>
END

				foreach my $alias (sort keys %aliases) {
					my $address = $aliases{$alias}{'IPT'};
					print <<END;
						<option value="$address" $selected{'LOCAL'}{$address}>$alias ($address)</option>
END
				}

	print <<END;
			</select>
		</td>
		<td class='boldbase' width='20%'>@{[ _('Remote Host/IP:') ]}&nbsp;$blob</td>
		<td width='30%'>
			<input type='text' name='REMOTE' value='$cgiparams{'REMOTE'}' size="25" />
		</td>
	</tr>
	<tr>
		<td class='boldbase' nowrap='nowrap' width='20%'>@{[ _('Local Subnet:') ]}&nbsp;<img src='/blob.gif' alt='*' /></td>
		<td width='30%'>
			<input type='text' name='LOCAL_SUBNET' value='$local_subnets' size="25" />
		</td>
END

	if ($cgiparams{'TYPE'} eq "net") {
		print <<END;
		<td class='boldbase' nowrap='nowrap' width='20%'>@{[ _('Remote Subnet:') ]}&nbsp;<img src='/blob.gif' alt='*' /></td>
		<td width='30%'>
			<input type='text' name='REMOTE_SUBNET' value='$remote_subnets' size="25" />
		</td>
END

	} elsif ($cgiparams{'TYPE'} eq "host") {
		print <<END;
		<td class='boldbase' nowrap='nowrap' width='20%'>@{[ _('DNS Servers:') ]}</td>
		<td width='30%'>
			<input type='text' name='DNS_SERVERS' value='$dns_servers' size="25" />
		</td>
END
	}

	print <<END;
	</tr>
	<tr>
		<td class='boldbase' width='20%'>@{[ _('Local ID:') ]}</td>
		<td width='30%'>
			<input type='text' name='LOCAL_ID' value='$cgiparams{'LOCAL_ID'}' size="25" />
		</td>
		<td class='boldbase' width='20%'>@{[ _('Remote ID:') ]}</td>
		<td width='30%'>
			<input type='text' name='REMOTE_ID' value='$cgiparams{'REMOTE_ID'}' size="25" />
		</td>
	</tr>
	<tr><td colspan="4"><br /></td></tr>
	<tr>
		<td class='boldbase' width='20%'>@{[ _('Remark:') ]}</td>
		<td colspan='3'>
			<input type='text' name='REMARK' value='$cgiparams{'REMARK'}' maxlength='50' size="73" />
		</td>
	</tr>
END
;
	if (!$cgiparams{'KEY'}) {
		print "<tr><td colspan='3'><input type='checkbox' name='EDIT_ADVANCED' $checked{'EDIT_ADVANCED'}{'on'} /> @{[ _('Edit advanced settings when done.') ]}</td></tr>";
	}
	print "</table>";
	&Header::closebox();

	if ($cgiparams{'TYPE'} eq 'net') {
		&Header::openbox('100%', 'left', _('IPsec Settings'));
		print <<EOF;
		<table width='100%'>
			<tbody>
				<tr>
					<td class='boldbase' width='20%'>@{[ _('Mode:') ]}</td>
					<td width='30%'>
						<select name='MODE'>
							<option value='tunnel' $selected{'MODE'}{'tunnel'}>@{[ _('Tunnel') ]}</option>
							<option value='transport' $selected{'MODE'}{'transport'}>@{[ _('Transport') ]}</option>
						</select>
					</td>
					<td colspan='2'></td>
				</tr>

				<tr>
					<td class='boldbase' width='20%'>@{[ _('Interface Mode:') ]}</td>
					<td width='30%'>
						<select name='INTERFACE_MODE'>
							<option value='' $selected{'INTERFACE_MODE'}{''}>@{[ _('- None (Default) -') ]}</option>
							<option value='gre' $selected{'INTERFACE_MODE'}{'gre'}>@{[ _('GRE') ]}</option>
							<option value='vti' $selected{'INTERFACE_MODE'}{'vti'}>@{[ _('VTI') ]}</option>
						</select>
					</td>

					<td class='boldbase' width='20%'>@{[ _('IP Address') ]}/@{[ _('Subnet Mask:') ]}</td>
					<td width='30%'>
						<input type="text" name="INTERFACE_ADDRESS" value="$cgiparams{'INTERFACE_ADDRESS'}">
					</td>
				</tr>

				<tr>
					<td class='boldbase' width='20%'>@{[ _('MTU:') ]}</td>
					<td width='30%'>
						<input type="number" name="INTERFACE_MTU" value="$cgiparams{'INTERFACE_MTU'}" min="576" max="9000">
					</td>
					<td colspan='2'></td>
				</tr>
			</tbody>
		</table>
EOF
		&Header::closebox();
	}

	if ($cgiparams{'KEY'} && $cgiparams{'AUTH'} eq 'psk') {
		&Header::openbox('100%', 'left', _('Authentication:'));
		print <<END
		<table width='100%' cellpadding='0' cellspacing='5' border='0'>
		<tr><td class='base' width='50%'>@{[ _('Use a Pre-Shared Key:') ]}</td>
			<td class='base' width='50%'><input type='password' name='PSK' size='30' value='$cgiparams{'PSK'}' /></td>
		</tr>
		</table>
END
;
		&Header::closebox();
	} elsif (! $cgiparams{'KEY'}) {
		my $cakeydisabled = ( ! -f "${General::swroot}/private/cakey.pem" ) ? "disabled='disabled'" : '';
		$cgiparams{'CERT_NAME'} = _('Missing private key to generate certificate') if ($cakeydisabled);
		my $cacrtdisabled = ( ! -f "${General::swroot}/ca/cacert.pem" ) ? "disabled='disabled'" : '';

		&Header::openbox('100%', 'left', _('Authentication:'));
		print <<END
		<table width='100%' cellpadding='0' cellspacing='5' border='0'>
		<tr><td width='5%'><input type='radio' name='AUTH' value='psk' $checked{'AUTH'}{'psk'} /></td>
			<td class='base' width='55%'>@{[ _('Use a Pre-Shared Key:') ]}</td>
			<td class='base' width='40%'><input type='password' name='PSK' size='30' value='$cgiparams{'PSK'}' /></td></tr>
		<tr><td colspan='3' bgcolor='#000000'></td></tr>
		<tr><td><input type='radio' name='AUTH' value='certreq' $checked{'AUTH'}{'certreq'} $cakeydisabled /></td>
			<td class='base'><hr />@{[ _('Upload a Certificate Request:') ]}</td>
			<td class='base' rowspan='3' valign='middle'><input type='file' name='FH' size='30' $cacrtdisabled /></td></tr>
		<tr><td><input type='radio' name='AUTH' value='certfile' $checked{'AUTH'}{'certfile'} $cacrtdisabled /></td>
			<td class='base'>@{[ _('Upload a Certificate:') ]}</td></tr>
		<tr><td><input type='radio' name='AUTH' value='pkcs12' $cacrtdisabled /></td>
			<td class='base'>@{[ _('Upload PKCS12 File') ]} @{[ _('PKCS12 File Password:') ]}<input type='password' name='P12_PASS'/></td></tr>
		<tr><td><input type='radio' name='AUTH' value='auth-dn' $checked{'AUTH'}{'auth-dn'} $cacrtdisabled /></td>
			<td class='base'><hr />@{[ _('Peer is identified by either IPV4_ADDR, FQDN, USER_FQDN or DER_ASN1_DN string in remote ID field') ]}</td></tr>
		<tr><td colspan='3' bgcolor='#000000'></td></tr>
		<tr><td><input type='radio' name='AUTH' value='certgen' $checked{'AUTH'}{'certgen'} $cakeydisabled /></td>
			<td class='base'><hr />@{[ _('Generate a Certificate:') ]}</td><td>&nbsp;</td></tr>
		<tr><td>&nbsp;</td>
			<td class='base'>@{[ _('User\'s Full Name or System Hostname:') ]}&nbsp;<img src='/blob.gif' alt='*' /></td>
			<td class='base' nowrap='nowrap'><input type='text' name='CERT_NAME' value='$cgiparams{'CERT_NAME'}' size='32' $cakeydisabled /></td></tr>
		<tr><td>&nbsp;</td>
			<td class='base'>@{[ _('User\'s Email Address:') ]}</td>
			<td class='base' nowrap='nowrap'><input type='text' name='CERT_EMAIL' value='$cgiparams{'CERT_EMAIL'}' size='32' $cakeydisabled /></td></tr>
		<tr><td>&nbsp;</td>
			<td class='base'>@{[ _('User\'s Department:') ]}</td>
			<td class='base' nowrap='nowrap'><input type='text' name='CERT_OU' value='$cgiparams{'CERT_OU'}' size='32' $cakeydisabled /></td></tr>
		<tr><td>&nbsp;</td>
			<td class='base'>@{[ _('Organization Name:') ]}&nbsp;<img src='/blob.gif' alt='*' /></td>
			<td class='base' nowrap='nowrap'><input type='text' name='CERT_ORGANIZATION' value='$cgiparams{'CERT_ORGANIZATION'}' size='32' $cakeydisabled /></td></tr>
		<tr><td>&nbsp;</td>
			<td class='base'>@{[ _('City:') ]}</td>
			<td class='base' nowrap='nowrap'><input type='text' name='CERT_CITY' value='$cgiparams{'CERT_CITY'}' size='32' $cakeydisabled /></td></tr>
		<tr><td>&nbsp;</td>
			<td class='base'>@{[ _('State or Province:') ]}</td>
			<td class='base' nowrap='nowrap'><input type='text' name='CERT_STATE' value='$cgiparams{'CERT_STATE'}' size='32' $cakeydisabled /></td></tr>
		<tr><td>&nbsp;</td>
			<td class='base'>@{[ _('Country:') ]}</td>
			<td class='base'><select name='CERT_COUNTRY' $cakeydisabled>
END
;
		foreach my $country (sort keys %{Countries::countries}) {
			print "\t\t\t<option value='$Countries::countries{$country}'";
			if ( $Countries::countries{$country} eq $cgiparams{'CERT_COUNTRY'} ) {
				print " selected='selected'";
			}
			print ">$country</option>\n";
		}
		print <<END
			</select></td></tr>

		<tr><td>&nbsp;</td><td class='base'>@{[ _('SubjectAlternativeName') ]} (subjectAltName=email:*,URI:*,DNS:*,RID:*)</td>
			<td class='base' nowrap='nowrap'><input type='text' name='SUBJECTALTNAME' value='$cgiparams{'SUBJECTALTNAME'}' size='32' $cakeydisabled /></td></tr>
		<tr><td>&nbsp;</td>
			<td class='base'>@{[ _('PKCS12 File Password:') ]}&nbsp;<img src='/blob.gif' alt='*' /></td>
			<td class='base' nowrap='nowrap'><input type='password' name='CERT_PASS1' value='$cgiparams{'CERT_PASS1'}' size='32' $cakeydisabled /></td></tr>
		<tr><td>&nbsp;</td><td class='base'>@{[ _('PKCS12 File Password') ]}&nbsp;(@{[ _('Confirmation') ]}):&nbsp;<img src='/blob.gif' alt='*' /></td>
			<td class='base' nowrap='nowrap'><input type='password' name='CERT_PASS2' value='$cgiparams{'CERT_PASS2'}' size='32' $cakeydisabled /></td></tr>
		</table>
END
;
		&Header::closebox();
	}

	print "<div align='center'><input type='submit' name='ACTION' value='@{[ _('Save') ]}' />";
	if ($cgiparams{'KEY'}) {
		print "<input type='submit' name='ACTION' value='@{[ _('Advanced') ]}' />";
	}
	print "<input type='submit' name='ACTION' value='@{[ _('Cancel') ]}' /></div></form>";
	&Header::closebigbox();
	&Header::closepage();
	exit (0);

	VPNCONF_END:
}

###
### Advanced settings
###
if(($cgiparams{'ACTION'} eq _('Advanced')) ||
	($cgiparams{'ACTION'} eq _('Save') && $cgiparams{'ADVANCED'} eq 'yes')) {
	&General::readhash("${General::swroot}/vpn/settings", \%vpnsettings);
	&General::readhasharray("${General::swroot}/vpn/config", \%confighash);
	if (! $confighash{$cgiparams{'KEY'}}) {
		$errormessage = _('Invalid key.');
		goto ADVANCED_END;
	}

	if ($cgiparams{'ACTION'} eq _('Save')) {
		my @temp = split('\|', $cgiparams{'IKE_ENCRYPTION'});
		if ($#temp < 0) {
			$errormessage = _('Invalid Input');
			goto ADVANCED_ERROR;
		}
		foreach my $val (@temp) {
			if ($val !~ /^(aes(256|192|128)(gcm(128|96|64))?|3des|chacha20poly1305|camellia(256|192|128))$/) {
				$errormessage = _('Invalid Input');
				goto ADVANCED_ERROR;
			}
		}
		@temp = split('\|', $cgiparams{'IKE_INTEGRITY'});
		if ($#temp < 0) {
			$errormessage = _('Invalid Input');
			goto ADVANCED_ERROR;
		}
		foreach my $val (@temp) {
			if ($val !~ /^(sha2_(512|384|256)|sha|md5|aesxcbc)$/) {
				$errormessage = _('Invalid Input');
				goto ADVANCED_ERROR;
			}
		}
		@temp = split('\|', $cgiparams{'IKE_GROUPTYPE'});
		if ($#temp < 0) {
			$errormessage = _('Invalid Input');
			goto ADVANCED_ERROR;
		}
		foreach my $val (@temp) {
			if ($val !~ /^((x25519|curve448)-ke1_mlkem(1024|768|512)|curve448|curve25519|e521|e384|e256|e224|e192|e512bp|e384bp|e256bp|e224bp|768|1024|1536|2048|3072|4096|6144|8192)$/) {
				$errormessage = _('Invalid Input');
				goto ADVANCED_ERROR;
			}
		}
		if ($cgiparams{'IKE_LIFETIME'} !~ /^\d+$/) {
			$errormessage = _('Invalid Input for IKE Lifetime');
			goto ADVANCED_ERROR;
		}
		if ($cgiparams{'IKE_LIFETIME'} < 1 || $cgiparams{'IKE_LIFETIME'} > 24) {
			$errormessage = _('IKE lifetime should be between 1 and 24 hours.');
			goto ADVANCED_ERROR;
		}
		@temp = split('\|', $cgiparams{'ESP_ENCRYPTION'});
		if ($#temp < 0) {
			$errormessage = _('Invalid Input');
			goto ADVANCED_ERROR;
		}
		foreach my $val (@temp) {
			if ($val !~ /^(aes(256|192|128)(gcm(128|96|64))?|3des|chacha20poly1305|camellia(256|192|128))$/) {
				$errormessage = _('Invalid Input');
				goto ADVANCED_ERROR;
			}
		}
		@temp = split('\|', $cgiparams{'ESP_INTEGRITY'});
		if ($#temp < 0) {
			$errormessage = _('Invalid Input');
			goto ADVANCED_ERROR;
		}
		foreach my $val (@temp) {
			if ($val !~ /^(sha2_(512|384|256)|sha1|md5|aesxcbc)$/) {
				$errormessage = _('Invalid Input');
				goto ADVANCED_ERROR;
			}
		}
		@temp = split('\|', $cgiparams{'ESP_GROUPTYPE'});
		if ($#temp < 0) {
			$errormessage = _('Invalid Input');
			goto ADVANCED_ERROR;
		}
		foreach my $val (@temp) {
			if ($val !~ /^((x25519|curve448)-ke1_mlkem(1024|768|512)|curve448|curve25519|e521|e384|e256|e224|e192|e512bp|e384bp|e256bp|e224bp|768|1024|1536|2048|3072|4096|6144|8192|none)$/) {
				$errormessage = _('Invalid Input');
				goto ADVANCED_ERROR;
			}
		}
		if ($cgiparams{'ESP_KEYLIFE'} !~ /^\d+$/) {
			$errormessage = _('Invalid Input for ESP Keylife');
			goto ADVANCED_ERROR;
		}
		if ($cgiparams{'ESP_KEYLIFE'} < 1 || $cgiparams{'ESP_KEYLIFE'} > 24) {
			$errormessage = _('ESP keylife should be between 1 and 24 hours.');
			goto ADVANCED_ERROR;
		}

		if (($cgiparams{'COMPRESSION'} !~ /^(|on|off)$/) ||
			($cgiparams{'FORCE_MOBIKE'} !~ /^(|on|off)$/) ||
			($cgiparams{'ONLY_PROPOSED'} !~ /^(|on|off)$/) ||
			($cgiparams{'PFS'} !~ /^(|on|off)$/)) {
			$errormessage = _('Invalid Input');
			goto ADVANCED_ERROR;
		}

		if ($cgiparams{'DPD_DELAY'} !~ /^\d+$/) {
			$errormessage = _('Invalid Input for DPD Delay');
			goto ADVANCED_ERROR;
		}

		if ($cgiparams{'DPD_TIMEOUT'} !~ /^\d+$/) {
			$errormessage = _('Invalid Input for DPD Timeout');
			goto ADVANCED_ERROR;
		}

		if ($cgiparams{'INACTIVITY_TIMEOUT'} !~ /^\d+$/) {
			$errormessage = _('Invalid Input for Inactivity Timeout');
			goto ADVANCED_ERROR;
		}

		$confighash{$cgiparams{'KEY'}}[29] = $cgiparams{'IKE_VERSION'};
		$confighash{$cgiparams{'KEY'}}[18] = $cgiparams{'IKE_ENCRYPTION'};
		$confighash{$cgiparams{'KEY'}}[19] = $cgiparams{'IKE_INTEGRITY'};
		$confighash{$cgiparams{'KEY'}}[20] = $cgiparams{'IKE_GROUPTYPE'};
		$confighash{$cgiparams{'KEY'}}[16] = $cgiparams{'IKE_LIFETIME'};
		$confighash{$cgiparams{'KEY'}}[21] = $cgiparams{'ESP_ENCRYPTION'};
		$confighash{$cgiparams{'KEY'}}[22] = $cgiparams{'ESP_INTEGRITY'};
		$confighash{$cgiparams{'KEY'}}[23] = $cgiparams{'ESP_GROUPTYPE'};
		$confighash{$cgiparams{'KEY'}}[17] = $cgiparams{'ESP_KEYLIFE'};
		$confighash{$cgiparams{'KEY'}}[12] = 'off'; #$cgiparams{'AGGRMODE'};
		$confighash{$cgiparams{'KEY'}}[13] = $cgiparams{'COMPRESSION'};
		$confighash{$cgiparams{'KEY'}}[24] = $cgiparams{'ONLY_PROPOSED'};
		$confighash{$cgiparams{'KEY'}}[28] = $cgiparams{'PFS'};
		$confighash{$cgiparams{'KEY'}}[27] = $cgiparams{'DPD_ACTION'};
		$confighash{$cgiparams{'KEY'}}[30] = $cgiparams{'DPD_TIMEOUT'};
		$confighash{$cgiparams{'KEY'}}[31] = $cgiparams{'DPD_DELAY'};
		$confighash{$cgiparams{'KEY'}}[32] = $cgiparams{'FORCE_MOBIKE'};
		$confighash{$cgiparams{'KEY'}}[33] = $cgiparams{'START_ACTION'};
		$confighash{$cgiparams{'KEY'}}[34] = $cgiparams{'INACTIVITY_TIMEOUT'};
		&General::writehasharray("${General::swroot}/vpn/config", \%confighash);
		&writeipsecfiles();
		if (&vpnenabled) {
			&General::system('/usr/local/bin/ipsecctrl', 'S', $cgiparams{'KEY'});
			sleep $sleepDelay;
		}
		goto ADVANCED_END;
	} else {
		$cgiparams{'IKE_VERSION'}		= $confighash{$cgiparams{'KEY'}}[29];
		$cgiparams{'IKE_ENCRYPTION'}	= $confighash{$cgiparams{'KEY'}}[18];
		$cgiparams{'IKE_INTEGRITY'}		= $confighash{$cgiparams{'KEY'}}[19];
		$cgiparams{'IKE_GROUPTYPE'}		= $confighash{$cgiparams{'KEY'}}[20];
		$cgiparams{'IKE_LIFETIME'}		= $confighash{$cgiparams{'KEY'}}[16];
		$cgiparams{'ESP_ENCRYPTION'}	= $confighash{$cgiparams{'KEY'}}[21];
		$cgiparams{'ESP_INTEGRITY'}		= $confighash{$cgiparams{'KEY'}}[22];
		$cgiparams{'ESP_GROUPTYPE'}		= $confighash{$cgiparams{'KEY'}}[23];
		if ($cgiparams{'ESP_GROUPTYPE'} eq "") {
			$cgiparams{'ESP_GROUPTYPE'}	= $cgiparams{'IKE_GROUPTYPE'};
		}
		$cgiparams{'ESP_KEYLIFE'}		= $confighash{$cgiparams{'KEY'}}[17];
		$cgiparams{'COMPRESSION'}		= $confighash{$cgiparams{'KEY'}}[13];
		$cgiparams{'ONLY_PROPOSED'}		= $confighash{$cgiparams{'KEY'}}[24];
		$cgiparams{'PFS'}				= $confighash{$cgiparams{'KEY'}}[28];
		$cgiparams{'DPD_ACTION'}		= $confighash{$cgiparams{'KEY'}}[27];
		$cgiparams{'DPD_TIMEOUT'}		= $confighash{$cgiparams{'KEY'}}[30];
		$cgiparams{'DPD_DELAY'}			= $confighash{$cgiparams{'KEY'}}[31];
		$cgiparams{'FORCE_MOBIKE'}		= $confighash{$cgiparams{'KEY'}}[32];
		$cgiparams{'START_ACTION'}		= $confighash{$cgiparams{'KEY'}}[33];
		$cgiparams{'INACTIVITY_TIMEOUT'}	= $confighash{$cgiparams{'KEY'}}[34];
		$cgiparams{'MODE'}			= $confighash{$cgiparams{'KEY'}}[35];
		$cgiparams{'INTERFACE_MODE'}		= $confighash{$cgiparams{'KEY'}}[36];
		$cgiparams{'INTERFACE_ADDRESS'}		= $confighash{$cgiparams{'KEY'}}[37];
		$cgiparams{'INTERFACE_MTU'}		= $confighash{$cgiparams{'KEY'}}[38];
		$cgiparams{'DNS_SERVERS'}		= $confighash{$cgiparams{'KEY'}}[39];

		if (!$cgiparams{'DPD_DELAY'}) {
			$cgiparams{'DPD_DELAY'} = 30;
		}

		if (!$cgiparams{'DPD_TIMEOUT'}) {
			$cgiparams{'DPD_TIMEOUT'} = 120;
		}

		if (!$cgiparams{'START_ACTION'}) {
			$cgiparams{'START_ACTION'} = "start";
		}

		if ($cgiparams{'INACTIVITY_TIMEOUT'} eq "") {
			$cgiparams{'INACTIVITY_TIMEOUT'} = 900; # 15 min
		}

		if ($cgiparams{'MODE'} eq "") {
			$cgiparams{'MODE'} = "tunnel";
		}
	}

	ADVANCED_ERROR:
	$checked{'IKE_ENCRYPTION'}{'chacha20poly1305'} = '';
	$checked{'IKE_ENCRYPTION'}{'aes256'} = '';
	$checked{'IKE_ENCRYPTION'}{'aes192'} = '';
	$checked{'IKE_ENCRYPTION'}{'aes128'} = '';
	$checked{'IKE_ENCRYPTION'}{'aes256gcm128'} = '';
	$checked{'IKE_ENCRYPTION'}{'aes192gcm128'} = '';
	$checked{'IKE_ENCRYPTION'}{'aes128gcm128'} = '';
	$checked{'IKE_ENCRYPTION'}{'aes256gcm96'} = '';
	$checked{'IKE_ENCRYPTION'}{'aes192gcm96'} = '';
	$checked{'IKE_ENCRYPTION'}{'aes128gcm96'} = '';
	$checked{'IKE_ENCRYPTION'}{'aes256gcm64'} = '';
	$checked{'IKE_ENCRYPTION'}{'aes192gcm64'} = '';
	$checked{'IKE_ENCRYPTION'}{'aes128gcm64'} = '';
	$checked{'IKE_ENCRYPTION'}{'3des'} = '';
	$checked{'IKE_ENCRYPTION'}{'camellia256'} = '';
	$checked{'IKE_ENCRYPTION'}{'camellia192'} = '';
	$checked{'IKE_ENCRYPTION'}{'camellia128'} = '';
	my @temp = split('\|', $cgiparams{'IKE_ENCRYPTION'});
	foreach my $key (@temp) {$checked{'IKE_ENCRYPTION'}{$key} = "selected='selected'"; }
	$checked{'IKE_INTEGRITY'}{'sha2_512'} = '';
	$checked{'IKE_INTEGRITY'}{'sha2_384'} = '';
	$checked{'IKE_INTEGRITY'}{'sha2_256'} = '';
	$checked{'IKE_INTEGRITY'}{'sha'} = '';
	$checked{'IKE_INTEGRITY'}{'md5'} = '';
	$checked{'IKE_INTEGRITY'}{'aesxcbc'} = '';
	@temp = split('\|', $cgiparams{'IKE_INTEGRITY'});
	foreach my $key (@temp) {$checked{'IKE_INTEGRITY'}{$key} = "selected='selected'"; }
	$checked{'IKE_GROUPTYPE'}{'curve448-ke1_mlkem1024'} = '';
	$checked{'IKE_GROUPTYPE'}{'x25519-ke1_mlkem1024'} = '';
	$checked{'IKE_GROUPTYPE'}{'x25519-ke1_mlkem768'} = '';
	$checked{'IKE_GROUPTYPE'}{'x25519-ke1_mlkem512'} = '';
	$checked{'IKE_GROUPTYPE'}{'curve448'} = '';
	$checked{'IKE_GROUPTYPE'}{'curve25519'} = '';
	$checked{'IKE_GROUPTYPE'}{'768'} = '';
	$checked{'IKE_GROUPTYPE'}{'1024'} = '';
	$checked{'IKE_GROUPTYPE'}{'1536'} = '';
	$checked{'IKE_GROUPTYPE'}{'2048'} = '';
	$checked{'IKE_GROUPTYPE'}{'3072'} = '';
	$checked{'IKE_GROUPTYPE'}{'4096'} = '';
	$checked{'IKE_GROUPTYPE'}{'6144'} = '';
	$checked{'IKE_GROUPTYPE'}{'8192'} = '';
	@temp = split('\|', $cgiparams{'IKE_GROUPTYPE'});
	foreach my $key (@temp) {$checked{'IKE_GROUPTYPE'}{$key} = "selected='selected'"; }

	$checked{'ESP_ENCRYPTION'}{'chacha20poly1305'} = '';
	$checked{'ESP_ENCRYPTION'}{'aes256'} = '';
	$checked{'ESP_ENCRYPTION'}{'aes192'} = '';
	$checked{'ESP_ENCRYPTION'}{'aes128'} = '';
	$checked{'ESP_ENCRYPTION'}{'aes256gcm128'} = '';
	$checked{'ESP_ENCRYPTION'}{'aes192gcm128'} = '';
	$checked{'ESP_ENCRYPTION'}{'aes128gcm128'} = '';
	$checked{'ESP_ENCRYPTION'}{'aes256gcm96'} = '';
	$checked{'ESP_ENCRYPTION'}{'aes192gcm96'} = '';
	$checked{'ESP_ENCRYPTION'}{'aes128gcm96'} = '';
	$checked{'ESP_ENCRYPTION'}{'aes256gcm64'} = '';
	$checked{'ESP_ENCRYPTION'}{'aes192gcm64'} = '';
	$checked{'ESP_ENCRYPTION'}{'aes128gcm64'} = '';
	$checked{'ESP_ENCRYPTION'}{'3des'} = '';
	$checked{'ESP_ENCRYPTION'}{'camellia256'} = '';
	$checked{'ESP_ENCRYPTION'}{'camellia192'} = '';
	$checked{'ESP_ENCRYPTION'}{'camellia128'} = '';
	@temp = split('\|', $cgiparams{'ESP_ENCRYPTION'});
	foreach my $key (@temp) {$checked{'ESP_ENCRYPTION'}{$key} = "selected='selected'"; }
	$checked{'ESP_INTEGRITY'}{'sha2_512'} = '';
	$checked{'ESP_INTEGRITY'}{'sha2_384'} = '';
	$checked{'ESP_INTEGRITY'}{'sha2_256'} = '';
	$checked{'ESP_INTEGRITY'}{'sha1'} = '';
	$checked{'ESP_INTEGRITY'}{'md5'} = '';
	$checked{'ESP_INTEGRITY'}{'aesxcbc'} = '';
	@temp = split('\|', $cgiparams{'ESP_INTEGRITY'});
	foreach my $key (@temp) {$checked{'ESP_INTEGRITY'}{$key} = "selected='selected'"; }
	$checked{'ESP_GROUPTYPE'}{'curve448-ke1_mlkem1024'} = '';
	$checked{'ESP_GROUPTYPE'}{'x25519-ke1_mlkem1024'} = '';
	$checked{'ESP_GROUPTYPE'}{'x25519-ke1_mlkem768'} = '';
	$checked{'ESP_GROUPTYPE'}{'x25519-ke1_mlkem512'} = '';
	$checked{'ESP_GROUPTYPE'}{'curve448'} = '';
	$checked{'ESP_GROUPTYPE'}{'curve25519'} = '';
	$checked{'ESP_GROUPTYPE'}{'768'} = '';
	$checked{'ESP_GROUPTYPE'}{'1024'} = '';
	$checked{'ESP_GROUPTYPE'}{'1536'} = '';
	$checked{'ESP_GROUPTYPE'}{'2048'} = '';
	$checked{'ESP_GROUPTYPE'}{'3072'} = '';
	$checked{'ESP_GROUPTYPE'}{'4096'} = '';
	$checked{'ESP_GROUPTYPE'}{'6144'} = '';
	$checked{'ESP_GROUPTYPE'}{'8192'} = '';
	$checked{'ESP_GROUPTYPE'}{'none'} = '';
	@temp = split('\|', $cgiparams{'ESP_GROUPTYPE'});
	foreach my $key (@temp) {$checked{'ESP_GROUPTYPE'}{$key} = "selected='selected'"; }

	$checked{'COMPRESSION'} = $cgiparams{'COMPRESSION'} eq 'on' ? "checked='checked'" : '' ;
	$checked{'FORCE_MOBIKE'} = $cgiparams{'FORCE_MOBIKE'} eq 'on' ? "checked='checked'" : '' ;
	$checked{'ONLY_PROPOSED'} = $cgiparams{'ONLY_PROPOSED'} eq 'on' ? "checked='checked'" : '' ;
	$checked{'PFS'} = $cgiparams{'PFS'} eq 'on' ? "checked='checked'" : '' ;

	$selected{'IKE_VERSION'}{'ikev1'} = '';
	$selected{'IKE_VERSION'}{'ikev2'} = '';
	$selected{'IKE_VERSION'}{$cgiparams{'IKE_VERSION'}} = "selected='selected'";

	$selected{'DPD_ACTION'}{'clear'} = '';
	$selected{'DPD_ACTION'}{'hold'} = '';
	$selected{'DPD_ACTION'}{'restart'} = '';
	$selected{'DPD_ACTION'}{'none'} = '';
	$selected{'DPD_ACTION'}{$cgiparams{'DPD_ACTION'}} = "selected='selected'";

	$selected{'START_ACTION'}{'add'} = '';
	$selected{'START_ACTION'}{'route'} = '';
	$selected{'START_ACTION'}{'start'} = '';
	$selected{'START_ACTION'}{$cgiparams{'START_ACTION'}} = "selected='selected'";

	$selected{'INACTIVITY_TIMEOUT'} = ();
	foreach my $timeout (keys %INACTIVITY_TIMEOUTS) {
		$selected{'INACTIVITY_TIMEOUT'}{$timeout} = "";
	}
	$selected{'INACTIVITY_TIMEOUT'}{$cgiparams{'INACTIVITY_TIMEOUT'}} = "selected";

	&Header::showhttpheaders();
	&Header::openpage(_('IPsec'), 1, '');
	&Header::openbigbox('100%', 'left', '', $errormessage);

	if ($errormessage) {
		&Header::openbox('100%', 'left', _('Error Messages'));
		print "<class name='base'>$errormessage";
		print "&nbsp;</class>";
		&Header::closebox();
	}

	if ($warnmessage) {
		&Header::openbox('100%', 'left', _('Warning Messages'));
		print "<class name='base'>$warnmessage";
		print "&nbsp;</class>";
		&Header::closebox();
	}

	&Header::openbox('100%', 'left', "@{[ _('Advanced:') ]}");
	print <<EOF;
	<form method='post' enctype='multipart/form-data' action='$ENV{'SCRIPT_NAME'}'>
	<input type='hidden' name='ADVANCED' value='yes' />
	<input type='hidden' name='KEY' value='$cgiparams{'KEY'}' />

	<table width='100%'>
	<thead>
		<tr>
			<th width="15%"></th>
			<th>IKE</th>
			<th>ESP</th>
		</tr>
	</thead>
	<tbody>
		<tr>
			<td>@{[ _('Key Exchange:') ]}</td>
			<td>
				<select name='IKE_VERSION'>
					<option value='ikev2' $selected{'IKE_VERSION'}{'ikev2'}>IKEv2</option>
					<option value='ikev1' $selected{'IKE_VERSION'}{'ikev1'}>IKEv1</option>
				</select>
			</td>
			<td></td>
		</tr>
		<tr>
			<td class='boldbase' width="15%">@{[ _('Encryption:') ]}</td>
			<td class='boldbase'>
				<select name='IKE_ENCRYPTION' multiple='multiple' size='6' style='width: 100%'>
					<option value='chacha20poly1305' $checked{'IKE_ENCRYPTION'}{'chacha20poly1305'}>256 bit ChaCha20-Poly1305/128 bit ICV</option>
					<option value='aes256gcm128' $checked{'IKE_ENCRYPTION'}{'aes256gcm128'}>256 bit AES-GCM/128 bit ICV</option>
					<option value='aes256gcm96' $checked{'IKE_ENCRYPTION'}{'aes256gcm96'}>256 bit AES-GCM/96 bit ICV</option>
					<option value='aes256gcm64' $checked{'IKE_ENCRYPTION'}{'aes256gcm64'}>256 bit AES-GCM/64 bit ICV</option>
					<option value='aes256' $checked{'IKE_ENCRYPTION'}{'aes256'}>256 bit AES-CBC</option>
					<option value='camellia256' $checked{'IKE_ENCRYPTION'}{'camellia256'}>256 bit Camellia-CBC</option>
					<option value='aes192gcm128' $checked{'IKE_ENCRYPTION'}{'aes192gcm128'}>192 bit AES-GCM/128 bit ICV</option>
					<option value='aes192gcm96' $checked{'IKE_ENCRYPTION'}{'aes192gcm96'}>192 bit AES-GCM/96 bit ICV</option>
					<option value='aes192gcm64' $checked{'IKE_ENCRYPTION'}{'aes192gcm64'}>192 bit AES-GCM/64 bit ICV</option>
					<option value='aes192' $checked{'IKE_ENCRYPTION'}{'aes192'}>192 bit AES-CBC</option>
					<option value='camellia192' $checked{'IKE_ENCRYPTION'}{'camellia192'}>192 bit Camellia-CBC</option>
					<option value='aes128gcm128' $checked{'IKE_ENCRYPTION'}{'aes128gcm128'}>128 bit AES-GCM/128 bit ICV</option>
					<option value='aes128gcm96' $checked{'IKE_ENCRYPTION'}{'aes128gcm96'}>128 bit AES-GCM/96 bit ICV</option>
					<option value='aes128gcm64' $checked{'IKE_ENCRYPTION'}{'aes128gcm64'}>128 bit AES-GCM/64 bit ICV</option>
					<option value='aes128' $checked{'IKE_ENCRYPTION'}{'aes128'}>128 bit AES-CBC</option>
					<option value='camellia128' $checked{'IKE_ENCRYPTION'}{'camellia128'}>128 bit Camellia-CBC</option>
					<option value='3des' $checked{'IKE_ENCRYPTION'}{'3des'}>168 bit 3DES-EDE-CBC (@{[ _('Weak') ]})</option>
				</select>
			</td>
			<td class='boldbase'>
				<select name='ESP_ENCRYPTION' multiple='multiple' size='6' style='width: 100%'>
					<option value='chacha20poly1305' $checked{'ESP_ENCRYPTION'}{'chacha20poly1305'}>256 bit ChaCha20-Poly1305/128 bit ICV</option>
					<option value='aes256gcm128' $checked{'ESP_ENCRYPTION'}{'aes256gcm128'}>256 bit AES-GCM/128 bit ICV</option>
					<option value='aes256gcm96' $checked{'ESP_ENCRYPTION'}{'aes256gcm96'}>256 bit AES-GCM/96 bit ICV</option>
					<option value='aes256gcm64' $checked{'ESP_ENCRYPTION'}{'aes256gcm64'}>256 bit AES-GCM/64 bit ICV</option>
					<option value='aes256' $checked{'ESP_ENCRYPTION'}{'aes256'}>256 bit AES-CBC</option>
					<option value='camellia256' $checked{'ESP_ENCRYPTION'}{'camellia256'}>256 bit Camellia-CBC</option>
					<option value='aes192gcm128' $checked{'ESP_ENCRYPTION'}{'aes192gcm128'}>192 bit AES-GCM/128 bit ICV</option>
					<option value='aes192gcm96' $checked{'ESP_ENCRYPTION'}{'aes192gcm96'}>192 bit AES-GCM/96 bit ICV</option>
					<option value='aes192gcm64' $checked{'ESP_ENCRYPTION'}{'aes192gcm64'}>192 bit AES-GCM/64 bit ICV</option>
					<option value='aes192' $checked{'ESP_ENCRYPTION'}{'aes192'}>192 bit AES-CBC</option>
					<option value='camellia192' $checked{'ESP_ENCRYPTION'}{'camellia192'}>192 bit Camellia-CBC</option>
					<option value='aes128gcm128' $checked{'ESP_ENCRYPTION'}{'aes128gcm128'}>128 bit AES-GCM/128 bit ICV</option>
					<option value='aes128gcm96' $checked{'ESP_ENCRYPTION'}{'aes128gcm96'}>128 bit AES-GCM/96 bit ICV</option>
					<option value='aes128gcm64' $checked{'ESP_ENCRYPTION'}{'aes128gcm64'}>128 bit AES-GCM/64 bit ICV</option>
					<option value='aes128' $checked{'ESP_ENCRYPTION'}{'aes128'}>128 bit AES-CBC</option>
					<option value='camellia128' $checked{'ESP_ENCRYPTION'}{'camellia128'}>128 bit Camellia-CBC</option>
					<option value='3des' $checked{'ESP_ENCRYPTION'}{'3des'}>168 bit 3DES-EDE-CBC (@{[ _('Weak') ]})</option>
				</select>
			</td>
		</tr>

		<tr>
			<td class='boldbase' width="15%">@{[ _('Integrity:') ]}</td>
			<td class='boldbase'>
				<select name='IKE_INTEGRITY' multiple='multiple' size='6' style='width: 100%'>
					<option value='sha2_512' $checked{'IKE_INTEGRITY'}{'sha2_512'}>SHA2 512 bit</option>
					<option value='sha2_384' $checked{'IKE_INTEGRITY'}{'sha2_384'}>SHA2 384 bit</option>
					<option value='sha2_256' $checked{'IKE_INTEGRITY'}{'sha2_256'}>SHA2 256 bit</option>
					<option value='aesxcbc' $checked{'IKE_INTEGRITY'}{'aesxcbc'}>AES XCBC</option>
					<option value='sha' $checked{'IKE_INTEGRITY'}{'sha'}>SHA1 (@{[ _('Weak') ]})</option>
					<option value='md5' $checked{'IKE_INTEGRITY'}{'md5'}>MD5 (@{[ _('Broken') ]})</option>
				</select>
			</td>
			<td class='boldbase'>
				<select name='ESP_INTEGRITY' multiple='multiple' size='6' style='width: 100%'>
					<option value='sha2_512' $checked{'ESP_INTEGRITY'}{'sha2_512'}>SHA2 512 bit</option>
					<option value='sha2_384' $checked{'ESP_INTEGRITY'}{'sha2_384'}>SHA2 384 bit</option>
					<option value='sha2_256' $checked{'ESP_INTEGRITY'}{'sha2_256'}>SHA2 256 bit</option>
					<option value='aesxcbc' $checked{'ESP_INTEGRITY'}{'aesxcbc'}>AES XCBC</option>
					<option value='sha1' $checked{'ESP_INTEGRITY'}{'sha1'}>SHA1 (@{[ _('Weak') ]})</option>
					<option value='md5' $checked{'ESP_INTEGRITY'}{'md5'}>MD5 (@{[ _('Broken') ]})</option>
				</select>
			</td>
		</tr>
		<tr>
			<td class='boldbase' width="15%">@{[ _('Lifetime:') ]}&nbsp;<img src='/blob.gif' alt='*' /></td>
			<td class='boldbase'>
				<input type='text' name='IKE_LIFETIME' value='$cgiparams{'IKE_LIFETIME'}' size='5' /> @{[ _('Hours') ]}
			</td>
			<td class='boldbase'>
				<input type='text' name='ESP_KEYLIFE' value='$cgiparams{'ESP_KEYLIFE'}' size='5' /> @{[ _('Hours') ]}
			</td>
		</tr>
		<tr>
			<td class='boldbase' width="15%">@{[ _('Group Type:') ]}</td>
			<td class='boldbase'>
				<select name='IKE_GROUPTYPE' multiple='multiple' size='6' style='width: 100%'>
					<option value='curve448-ke1_mlkem1024' $checked{'IKE_GROUPTYPE'}{'curve448-ke1_mlkem1024'}>Curve 448 x ML-KEM 1024 (256 bit)</option>
					<option value='x25519-ke1_mlkem1024' $checked{'IKE_GROUPTYPE'}{'x25519-ke1_mlkem1024'}>Curve 25519 x ML-KEM 1024 (256 bit)</option>
					<option value='x25519-ke1_mlkem768' $checked{'IKE_GROUPTYPE'}{'x25519-ke1_mlkem768'}>Curve 25519 x ML-KEM 768 (192 bit)</option>
					<option value='x25519-ke1_mlkem512' $checked{'IKE_GROUPTYPE'}{'x25519-ke1_mlkem512'}>Curve 25519 x ML-KEM 512 (128 bit)</option>
					<option value='curve448' $checked{'IKE_GROUPTYPE'}{'curve448'}>Curve 448 (224 bit)</option>
					<option value='curve25519' $checked{'IKE_GROUPTYPE'}{'curve25519'}>Curve 25519 (128 bit)</option>
					<option value='e521' $checked{'IKE_GROUPTYPE'}{'e521'}>ECP-521 (NIST)</option>
					<option value='e512bp' $checked{'IKE_GROUPTYPE'}{'e512bp'}>ECP-512 (Brainpool)</option>
					<option value='e384' $checked{'IKE_GROUPTYPE'}{'e384'}>ECP-384 (NIST)</option>
					<option value='e384bp' $checked{'IKE_GROUPTYPE'}{'e384bp'}>ECP-384 (Brainpool)</option>
					<option value='e256' $checked{'IKE_GROUPTYPE'}{'e256'}>ECP-256 (NIST)</option>
					<option value='e256bp' $checked{'IKE_GROUPTYPE'}{'e256bp'}>ECP-256 (Brainpool)</option>
					<option value='e224' $checked{'IKE_GROUPTYPE'}{'e224'}>ECP-224 (NIST)</option>
					<option value='e224bp' $checked{'IKE_GROUPTYPE'}{'e224bp'}>ECP-224 (Brainpool)</option>
					<option value='e192' $checked{'IKE_GROUPTYPE'}{'e192'}>ECP-192 (NIST)</option>
					<option value='8192' $checked{'IKE_GROUPTYPE'}{'8192'}>MODP-8192</option>
					<option value='6144' $checked{'IKE_GROUPTYPE'}{'6144'}>MODP-6144</option>
					<option value='4096' $checked{'IKE_GROUPTYPE'}{'4096'}>MODP-4096</option>
					<option value='3072' $checked{'IKE_GROUPTYPE'}{'3072'}>MODP-3072</option>
					<option value='2048' $checked{'IKE_GROUPTYPE'}{'2048'}>MODP-2048 (@{[ _('Weak') ]})</option>
					<option value='1536' $checked{'IKE_GROUPTYPE'}{'1536'}>MODP-1536 (@{[ _('Broken') ]})</option>
					<option value='1024' $checked{'IKE_GROUPTYPE'}{'1024'}>MODP-1024 (@{[ _('Broken') ]})</option>
					<option value='768' $checked{'IKE_GROUPTYPE'}{'768'}>MODP-768 (@{[ _('Broken') ]})</option>
				</select>
			</td>
			<td class='boldbase'>
				<select name='ESP_GROUPTYPE' multiple='multiple' size='6' style='width: 100%'>
					<option value='curve448-ke1_mlkem1024' $checked{'ESP_GROUPTYPE'}{'curve448-ke1_mlkem1024'}>Curve 448 x ML-KEM 1024 (256 bit)</option>
					<option value='x25519-ke1_mlkem1024' $checked{'ESP_GROUPTYPE'}{'x25519-ke1_mlkem1024'}>Curve 25519 x ML-KEM 1024 (256 bit)</option>
					<option value='x25519-ke1_mlkem768' $checked{'ESP_GROUPTYPE'}{'x25519-ke1_mlkem768'}>Curve 25519 x ML-KEM 768 (192 bit)</option>
					<option value='x25519-ke1_mlkem512' $checked{'ESP_GROUPTYPE'}{'x25519-ke1_mlkem512'}>Curve 25519 x ML-KEM 512 (128 bit)</option>
					<option value='curve448' $checked{'ESP_GROUPTYPE'}{'curve448'}>Curve 448 (224 bit)</option>
					<option value='curve25519' $checked{'ESP_GROUPTYPE'}{'curve25519'}>Curve 25519 (128 bit)</option>
					<option value='e521' $checked{'ESP_GROUPTYPE'}{'e521'}>ECP-521 (NIST)</option>
					<option value='e512bp' $checked{'ESP_GROUPTYPE'}{'e512bp'}>ECP-512 (Brainpool)</option>
					<option value='e384' $checked{'ESP_GROUPTYPE'}{'e384'}>ECP-384 (NIST)</option>
					<option value='e384bp' $checked{'ESP_GROUPTYPE'}{'e384bp'}>ECP-384 (Brainpool)</option>
					<option value='e256' $checked{'ESP_GROUPTYPE'}{'e256'}>ECP-256 (NIST)</option>
					<option value='e256bp' $checked{'ESP_GROUPTYPE'}{'e256bp'}>ECP-256 (Brainpool)</option>
					<option value='e224' $checked{'ESP_GROUPTYPE'}{'e224'}>ECP-224 (NIST)</option>
					<option value='e224bp' $checked{'ESP_GROUPTYPE'}{'e224bp'}>ECP-224 (Brainpool)</option>
					<option value='e192' $checked{'ESP_GROUPTYPE'}{'e192'}>ECP-192 (NIST)</option>
					<option value='8192' $checked{'ESP_GROUPTYPE'}{'8192'}>MODP-8192</option>
					<option value='6144' $checked{'ESP_GROUPTYPE'}{'6144'}>MODP-6144</option>
					<option value='4096' $checked{'ESP_GROUPTYPE'}{'4096'}>MODP-4096</option>
					<option value='3072' $checked{'ESP_GROUPTYPE'}{'3072'}>MODP-3072</option>
					<option value='2048' $checked{'ESP_GROUPTYPE'}{'2048'}>MODP-2048 (@{[ _('Weak') ]})</option>
					<option value='1536' $checked{'ESP_GROUPTYPE'}{'1536'}>MODP-1536 (@{[ _('Broken') ]})</option>
					<option value='1024' $checked{'ESP_GROUPTYPE'}{'1024'}>MODP-1024 (@{[ _('Broken') ]})</option>
					<option value='768' $checked{'ESP_GROUPTYPE'}{'768'}>MODP-768 (@{[ _('Broken') ]})</option>
					<option value='none' $checked{'ESP_GROUPTYPE'}{'none'}>- @{[ _('None', 'group type') ]} -</option>
				</select>
			</td>
		</tr>
	</tbody>
	</table>

	<br><br>

	<h2>@{[ _('Dead Peer Detection') ]}</h2>

	<table width="100%">
	<tr>
		<td width="15%">@{[ _('Dead Peer Detection Action:') ]}</td>
		<td>
			<select name='DPD_ACTION'>
				<option value='none' $selected{'DPD_ACTION'}{'none'}>- @{[ _('Disabled') ]} -</option>
				<option value='clear' $selected{'DPD_ACTION'}{'clear'}>clear</option>
				<option value='hold' $selected{'DPD_ACTION'}{'hold'}>hold</option>
				<option value='restart' $selected{'DPD_ACTION'}{'restart'}>restart</option>
			</select>
		</td>
	</tr>
	<tr>
		<td width="15%">@{[ _('Timeout:') ]}&nbsp;<img src='/blob.gif' alt='*' /></td>
		<td>
			<input type='text' name='DPD_TIMEOUT' size='5' value='$cgiparams{'DPD_TIMEOUT'}' />
		</td>
	</tr>
	<tr>
		<td width="15%">@{[ _('Delay:') ]}&nbsp;<img src='/blob.gif' alt='*' /></td>
		<td>
			<input type='text' name='DPD_DELAY' size='5' value='$cgiparams{'DPD_DELAY'}' />
		</td>
	</tr>
	</table>

	<hr>

	<table width="100%">
	<tr>
		<td>
			<label>
				<input type='checkbox' name='ONLY_PROPOSED' $checked{'ONLY_PROPOSED'} />
				IKE+ESP: @{[ _('Use only proposed settings.') ]}
			</label>
		</td>
		<td>
			<label>@{[ _('Start Action') ]}</label>
			<select name="START_ACTION">
				<option value="route" $selected{'START_ACTION'}{'route'}>@{[ _('On Demand') ]}</option>
				<option value="start" $selected{'START_ACTION'}{'start'}>@{[ _('Always On') ]}</option>
				<option value="add"   $selected{'START_ACTION'}{'add'}  >@{[ _('Wait for Connection Initiation') ]}</option>
			</select>
		</td>
	</tr>
	<tr>
		<td>
			<label>
				<input type='checkbox' name='PFS' $checked{'PFS'} />
				@{[ _('Perfect Forward Secrecy (PFS)') ]}
			</label>
		</td>
		<td>
			<label>@{[ _('Inactivity Timeout') ]}</label>
			<select name="INACTIVITY_TIMEOUT">
EOF
	foreach my $t (sort { $a <=> $b } keys %INACTIVITY_TIMEOUTS) {
		print "<option value=\"$t\" $selected{'INACTIVITY_TIMEOUT'}{$t}>$INACTIVITY_TIMEOUTS{$t}</option>\n";
	}

	print <<EOF;

			</select>
		</td>
	</tr>
	<tr>
		<td colspan="2">
			<label>
				<input type='checkbox' name='COMPRESSION' $checked{'COMPRESSION'} />
				@{[ _('Negotiate Payload Compression') ]}
			</label>
		</td>
	</tr>
	<tr>
		<td colspan="2">
			<label>
				<input type='checkbox' name='FORCE_MOBIKE' $checked{'FORCE_MOBIKE'} />
				@{[ _('Force Using MOBIKE (only IKEv2)') ]}
			</label>
		</td>
	</tr>
	<tr>
		<td align='left'><img src='/blob.gif' align='top' alt='*' />&nbsp;@{[ _('Required Field') ]}</td>
		<td align='right'>
			<input type='submit' name='ACTION' value='@{[ _('Save') ]}' />
			<input type='submit' name='ACTION' value='@{[ _('Cancel') ]}' />
		</td>
	</tr>
	</table></form>
EOF

	&Header::closebox();
	&Header::closebigbox();
	&Header::closepage();
	exit(0);

	ADVANCED_END:
}

###
### Default status page
###
	%cgiparams = ();
	%cahash = ();
	%confighash = ();
	&General::readhash("${General::swroot}/vpn/settings", \%cgiparams);
	&General::readhasharray("${General::swroot}/vpn/caconfig", \%cahash);
	&General::readhasharray("${General::swroot}/vpn/config", \%confighash);
	$cgiparams{'CA_NAME'} = '';

	my @status = &General::system_output("/usr/local/bin/ipsecctrl", "I");

	$checked{'ENABLED'} = $cgiparams{'ENABLED'} eq 'on' ? "checked='checked'" : '';

	&Header::showhttpheaders();
	&Header::openpage(_('IPsec'), 1, '');
	&Header::openbigbox('100%', 'left', '', $errormessage);

	if ($errormessage) {
		&Header::openbox('100%', 'left', _('Error Messages'));
		print "<class name='base'>$errormessage\n";
		print "&nbsp;</class>\n";
		&Header::closebox();
	}

	if ($warnmessage) {
		&Header::openbox('100%', 'left', _('Warning Messages'));
		print "$warnmessage<br>";
		print "@{[ _('This might lead to firewall rules which are applied to networks for which they are not intended to be.') ]}<br>";
		&Header::closebox();
		print"<center><form method='post'><input type='submit' name='ACTION' value='@{[ _('OK') ]}' style='width: 5em;'></form>";
		&Header::closepage();
		exit 0;
	}

	&Header::openbox('100%', 'left', _('Global Settings'));
	print <<END
	<form method='post' action='$ENV{'SCRIPT_NAME'}'>
	<table width='100%'>
		<tr>
			<td width='60%' class='base'>
				@{[ _('Enabled:') ]}
			</td>
			<td width="40%">
				<input type='checkbox' name='ENABLED' $checked{'ENABLED'} />
			</td>
		</tr>
		<tr>
			<td class='base' nowrap='nowrap' width="60%">@{[ _('Host-to-Net Endpoint:') ]}</td>
			<td width="40%"><input type='text' name='RW_ENDPOINT' value='$cgiparams{'RW_ENDPOINT'}' /></td>
		</tr>
		<tr>
			<td class='base' nowrap='nowrap' width="60%">@{[ _('Host-to-Net Virtual Private Network (RoadWarrior):') ]}</td>
			<td width="40%"><input type='text' name='RW_NET' value='$cgiparams{'RW_NET'}' /></td>
		</tr>
		<tr>
			<td width='100%' colspan="2" align='right' class='base'><input type='submit' name='ACTION' value='@{[ _('Save') ]}' /></td>
		</tr>
</table>
END
;
	print "</form>";
	&Header::closebox();

	&Header::openbox('100%', 'left', _('Connection Status and -Control'));
	print <<END
	<table width='100%' cellspacing='1' cellpadding='0' class='tbl'>
	<tr>
	<th width='10%' class='boldbase' align='center'><b>@{[ _('Name') ]}</b></th>
	<th width='22%' class='boldbase' align='center'><b>@{[ _('Type') ]}</b></th>
	<th width='23%' class='boldbase' align='center'><b>@{[ _('Common Name') ]}</b></th>
	<th width='30%' class='boldbase' align='center'><b>@{[ _('Remark') ]}</b></th>
	<th width='10%' class='boldbase' align='center'><b>@{[ _('Status') ]}</b></th>
	<th class='boldbase' align='center' colspan='8'><b>@{[ _('Action') ]}</b></th>
	</tr>
END
;
	my $id = 0;
	my $gif;
	my %types = (
		'host' => _('Host'),
		'net'  => _('Net'),
	);
	my %auths = (
		'psk'  => _('PSK'),
		'cert' => _('Certificate'),
	);
	foreach my $key (sort { ncmp ($confighash{$a}[1],$confighash{$b}[1]) } keys %confighash) {
	if ($confighash{$key}[0] eq 'on') { $gif = 'on.gif'; } else { $gif = 'off.gif'; }

	if ($id % 2) {
		print "<tr>";
		$col="bgcolor='$color{'color20'}'";
	} else {
		print "<tr>";
		$col="bgcolor='$color{'color22'}'";
	}
	print "<td align='center' nowrap='nowrap' $col>$confighash{$key}[1]</td>";
	print "<td align='center' nowrap='nowrap' $col>$types{$confighash{$key}[3]} ($auths{$confighash{$key}[4]}) $confighash{$key}[29]</td>";
	if ($confighash{$key}[2] eq '%auth-dn') {
		print "<td align='left' nowrap='nowrap' $col>$confighash{$key}[9]</td>";
	} elsif ($confighash{$key}[4] eq 'cert') {
		print "<td align='left' nowrap='nowrap' $col>$confighash{$key}[2]</td>";
	} else {
		print "<td align='left' $col>&nbsp;</td>";
	}
	print "<td align='center' $col>$confighash{$key}[25]</td>";
	my $col1="class='status is-disconnected'";
	my $active = _('DISCONNECTED');
	if ($confighash{$key}[33] eq "add") {
		$col1="class='status is-connecting'";
		$active = _('WAITING');
	}
	foreach my $line (@status) {
		if (($line =~ /\"$confighash{$key}[1]\".*IPsec SA established/) ||
		($line =~ /$confighash{$key}[1]\{.*INSTALLED/)) {
			$col1="class='status is-connected'";
			$active = _('CONNECTED');
			last;
		} elsif ($line =~ /$confighash{$key}[1]\[.*CONNECTING/) {
			$col1="class='status is-connecting'";
			$active = _('CONNECTING');
		} elsif ($line =~ /$confighash{$key}[1]\{.*ROUTED/) {
			$col1="class='status is-connecting'";
			$active = _('ON-DEMAND');
		}
	}
	# move to blue if really down
	if ($confighash{$key}[0] eq 'off' && $col1 =~ /${Header::colourred}/ ) {
		$col1="class='status is-disabled'";
		$active = _('DISCONNECTED');
	}
	# Link to the graph of this connection
	my $graph = &Graphs::icon("IPsecThroughput", $confighash{$key}[1]);

	print <<END
	<td align='center' $col1>$active</td>
	<td align='center' $col>$graph</td>
	<td align='center' $col>
		<form method='post' action='$ENV{'SCRIPT_NAME'}'>
		<input type='image' name='@{[ _('Restart') ]}' src='/images/reload.gif' alt='@{[ _('Restart') ]}' title='@{[ _('Restart') ]}' />
		<input type='hidden' name='ACTION' value='@{[ _('Restart') ]}' />
		<input type='hidden' name='KEY' value='$key' />
		</form>
	</td>
END
;
	if (($confighash{$key}[4] eq 'cert') && ($confighash{$key}[2] ne '%auth-dn')) {
		print <<END
		<td align='center' $col>
		<form method='post' action='$ENV{'SCRIPT_NAME'}'>
		<input type='image' name='@{[ _('Show File') ]}' src='/images/info.gif' alt='@{[ _('Show File') ]}' title='@{[ _('Show File') ]}' />
		<input type='hidden' name='ACTION' value='@{[ _('Show File') ]}' />
		<input type='hidden' name='KEY' value='$key' />
		</form>
		</td>
END
;
	} else {
		print "<td width='2%' $col>&nbsp;</td>";
	}
	if ($confighash{$key}[4] eq 'cert' && -f "${General::swroot}/certs/$confighash{$key}[1].p12") {
		print <<END
		<td align='center' $col>
		<form method='post' action='$ENV{'SCRIPT_NAME'}'>
		<input type='image' name='@{[ _('Download PKCS12 File') ]}' src='/images/floppy.gif' alt='@{[ _('Download PKCS12 File') ]}' title='@{[ _('Download PKCS12 File') ]}' />
		<input type='hidden' name='ACTION' value='@{[ _('Download PKCS12 File') ]}' />
		<input type='hidden' name='KEY' value='$key' />
		</form>
	</td>
END
;
	} elsif (($confighash{$key}[4] eq 'cert') && ($confighash{$key}[2] ne '%auth-dn')) {
		print <<END
		<td align='center' $col>
		<form method='post' action='$ENV{'SCRIPT_NAME'}'>
		<input type='image' name='@{[ _('Download File') ]}' src='/images/floppy.gif' alt='@{[ _('Download File') ]}' title='@{[ _('Download File') ]}' />
		<input type='hidden' name='ACTION' value='@{[ _('Download File') ]}' />
		<input type='hidden' name='KEY' value='$key' />
		</form>
	</td>
END
;
	} else {
		print "<td width='2%' $col>&nbsp;</td>";
	}

	# Apple Profile
	if ($confighash{$key}[3] eq 'host') {
		print <<END;
		<td align='center' $col>
			<form method='post' action='$ENV{'SCRIPT_NAME'}'>
			<input type='image' name='@{[ _('Download Apple Configuration Profile') ]}' src='/images/apple.png' alt='@{[ _('Download Apple Configuration Profile') ]}' title='@{[ _('Download Apple Configuration Profile') ]}' />
			<input type='hidden' name='ACTION' value='@{[ _('Download Apple Configuration Profile') ]}' />
			<input type='hidden' name='KEY' value='$key' />
			</form>
		</td>
END
	} else {
		print "<td width='2%' $col>&nbsp;</td>";
	}

	print <<END
	<td align='center' $col>
		<form method='post' action='$ENV{'SCRIPT_NAME'}'>
		<input type='image' name='@{[ _('Enable or Disable') ]}' src='/images/$gif' alt='@{[ _('Enable or Disable') ]}' title='@{[ _('Enable or Disable') ]}' />
		<input type='hidden' name='ACTION' value='@{[ _('Enable or Disable') ]}' />
		<input type='hidden' name='KEY' value='$key' />
		</form>
	</td>

	<td align='center' $col>
		<form method='post' action='$ENV{'SCRIPT_NAME'}'>
		<input type='hidden' name='ACTION' value='@{[ _('Edit') ]}' />
		<input type='image' name='@{[ _('Edit') ]}' src='/images/edit.gif' alt='@{[ _('Edit') ]}' title='@{[ _('Edit') ]}' />
		<input type='hidden' name='KEY' value='$key' />
		</form>
	</td>
	<td align='center' $col>
		<form method='post' action='$ENV{'SCRIPT_NAME'}'>
		<input type='hidden' name='ACTION' value='@{[ _('Remove') ]}' />
		<input type='image' name='@{[ _('Remove') ]}' src='/images/delete.gif' alt='@{[ _('Remove') ]}' title='@{[ _('Remove') ]}' />
		<input type='hidden' name='KEY' value='$key' />
		</form>
	</td>
	</tr>
END
;
	$id++;
	}
	print "</table>";

	# If the config file contains entries, print Key to action icons
	if ( $id ) {
		print <<END
		<table>
		<tr>
		<td class='boldbase'>&nbsp; <b>@{[ _('Legend:') ]}</b></td>
		<td>&nbsp; <img src='/images/on.gif' alt='@{[ _('Enabled (click to disable)') ]}' /></td>
		<td class='base'>@{[ _('Enabled (click to disable)') ]}</td>
		<td>&nbsp; &nbsp; <img src='/images/info.gif' alt='@{[ _('Show File') ]}' /></td>
		<td class='base'>@{[ _('Show File') ]}</td>
		<td>&nbsp; &nbsp; <img src='/images/edit.gif' alt='@{[ _('Edit') ]}' /></td>
		<td class='base'>@{[ _('Edit') ]}</td>
		<td>&nbsp; &nbsp; <img src='/images/delete.gif' alt='@{[ _('Remove') ]}' /></td>
		<td class='base'>@{[ _('Remove') ]}</td>
		</tr>
		<tr>
		<td>&nbsp; </td>
		<td>&nbsp; <img src='/images/off.gif' alt='?OFF' /></td>
		<td class='base'>@{[ _('Disabled (click to enable)') ]}</td>
		<td>&nbsp; &nbsp; <img src='/images/floppy.gif' alt='?FLOPPY' /></td>
		<td class='base'>@{[ _('Download File') ]}</td>
		<td>&nbsp; &nbsp; <img src='/images/reload.gif' alt='?RELOAD'/></td>
		<td class='base'>@{[ _('Restart') ]}</td>
		<td>&nbsp; &nbsp; <img src='/images/utilities-system-monitor.png' alt='@{[ _('Show Graph') ]}' /></td>
		<td class='base'>@{[ _('Show Graph') ]}</td>
		</tr>
		</table>
END
;
	}

	print <<END
	<table width='100%'>
	<tr><td align='right' colspan='9'>
	<form method='post' action='$ENV{'SCRIPT_NAME'}'>
	<input type='submit' name='ACTION' value='@{[ _('Add') ]}' />
	</form>
	</td></tr>
	</table>
END
;
	&Header::closebox();

	&Header::openbox('100%', 'left', _('Certificate Authorities and -Keys'));
	print <<EOF
	<table width='100%' cellspacing='1' cellpadding='0' class='tbl'>
	<tr>
	<th width='25%' class='boldbase' align='center'><b>@{[ _('Name') ]}</b></th>
	<th width='65%' class='boldbase' align='center'><b>@{[ _('Subject') ]}</b></th>
	<th width='10%' class='boldbase' colspan='3' align='center'><b>@{[ _('Action') ]}</b></th>
	</tr>
EOF
;
	my $col1="bgcolor='$color{'color22'}'";
	my $col2="bgcolor='$color{'color20'}'";
	if (-f "${General::swroot}/ca/cacert.pem") {
		my $casubject = &Header::escape(getsubjectfromcert ("${General::swroot}/ca/cacert.pem"));
		print <<END
		<tr>
		<td class='base' $col1>@{[ _('Root Certificate') ]}</td>
		<td class='base' $col1>$casubject</td>
		<td width='3%' align='center' $col1>
			<form method='post' action='$ENV{'SCRIPT_NAME'}'>
			<input type='hidden' name='ACTION' value='@{[ _('Show Root Certificate') ]}' />
			<input type='image' name='@{[ _('Edit') ]}' src='/images/info.gif' alt='@{[ _('Show Root Certificate') ]}' title='@{[ _('Show Root Certificate') ]}' />
			</form>
		</td>
		<td width='3%' align='center' $col1>
			<form method='post' action='$ENV{'SCRIPT_NAME'}'>
			<input type='image' name='@{[ _('Download Root Certificate') ]}' src='/images/floppy.gif' alt='@{[ _('Download Root Certificate') ]}' title='@{[ _('Download Root Certificate') ]}' />
			<input type='hidden' name='ACTION' value='@{[ _('Download Root Certificate') ]}' />
			</form>
		</td>
		<td width='4%' $col1>&nbsp;</td></tr>
END
;
	} else {
		# display rootcert generation buttons
		print <<END
		<tr>
		<td class='base' $col1>@{[ _('Root Certificate:') ]}</td>
		<td class='base' $col1>@{[ _('<b>Not</b> present') ]}</td>
		<td colspan='3' $col1>&nbsp;</td></tr>
END
;
	}

	if (-f "${General::swroot}/certs/hostcert.pem") {
		my $hostsubject = &Header::escape(getsubjectfromcert ("${General::swroot}/certs/hostcert.pem"));

		print <<END
		<tr>
		<td class='base' $col2>@{[ _('Host Certificate') ]}</td>
		<td class='base' $col2>$hostsubject</td>
		<td width='3%' align='center' $col2>
			<form method='post' action='$ENV{'SCRIPT_NAME'}'>
			<input type='hidden' name='ACTION' value='@{[ _('Show Host Certificate') ]}' />
			<input type='image' name='@{[ _('Show Host Certificate') ]}' src='/images/info.gif' alt='@{[ _('Show Host Certificate') ]}' title='@{[ _('Show Host Certificate') ]}' />
			</form>
		</td>
		<td width='3%' align='center' $col2>
			<form method='post' action='$ENV{'SCRIPT_NAME'}'>
			<input type='image' name="@{[ _('Download Host Certificate') ]}" src='/images/floppy.gif' alt="@{[ _('Download Host Certificate') ]}" title="@{[ _('Download Host Certificate') ]}" />
			<input type='hidden' name='ACTION' value="@{[ _('Download Host Certificate') ]}" />
			</form>
		</td>
		<td width='4%' align='center' $col2>
			<form method='post' action='$ENV{'SCRIPT_NAME'}'>
				<input type='image' name='@{[ _('Renew Host Certificate') ]}' src='/images/reload.gif' alt='@{[ _('Renew Host Certificate') ]}' title='@{[ _('Renew Host Certificate') ]}' />
				<input type='hidden' name='ACTION' value='@{[ _('Renew Host Certificate') ]}' />
			</form>
		</td></tr>
END
;
	} else {
		# Nothing
		print <<END
		<tr>
		<td width='25%' class='base' $col2>@{[ _('Host Certificate:') ]}</td>
		<td class='base' $col2>@{[ _('<b>Not</b> present') ]}</td>
		<td colspan='3' $col2>&nbsp;</td></tr>
END
;
	}

	my $rowcolor = 0;
	if (keys %cahash > 0) {
		foreach my $key (keys %cahash) {
				if ($rowcolor++ % 2) {
					print "<tr>";
					$col="bgcolor='$color{'color20'}'";
				} else {
					print "<tr>";
					$col="bgcolor='$color{'color22'}'";
				}
			print "<td class='base' $col>$cahash{$key}[0]</td>\n";
			print "<td class='base' $col>$cahash{$key}[1]</td>\n";
			print <<END
			<td align='center' $col>
			<form method='post' name='cafrm${key}a' action='$ENV{'SCRIPT_NAME'}'>
			<input type='image' name='@{[ _('Show CA Certificate') ]}' src='/images/info.gif' alt='@{[ _('Show CA Certificate') ]}' title='@{[ _('Show CA Certificate') ]}' />
			<input type='hidden' name='ACTION' value='@{[ _('Show CA Certificate') ]}' />
			<input type='hidden' name='KEY' value='$key' />
			</form>
			</td>
			<td align='center' $col>
			<form method='post' name='cafrm${key}b' action='$ENV{'SCRIPT_NAME'}'>
			<input type='image' name='@{[ _('Download CA Certificate') ]}' src='/images/floppy.gif' alt='@{[ _('Download CA Certificate') ]}' title='@{[ _('Download CA Certificate') ]}' />
			<input type='hidden' name='ACTION' value='@{[ _('Download CA Certificate') ]}' />
			<input type='hidden' name='KEY' value='$key' />
			</form>
			</td>
			<td align='center' $col>
			<form method='post' name='cafrm${key}c' action='$ENV{'SCRIPT_NAME'}'>
			<input type='hidden' name='ACTION' value='@{[ _('Remove CA Certificate') ]}' />
			<input type='image' name='@{[ _('Remove CA Certificate') ]}' src='/images/delete.gif' alt='@{[ _('Remove CA Certificate') ]}' title='@{[ _('Remove CA Certificate') ]}' />
			<input type='hidden' name='KEY' value='$key' />
			</form>
			</td>
			</tr>
END
;
		}
	}
	print "</table>";

	# If the file contains entries, print Key to action icons
	if ( -f "${General::swroot}/ca/cacert.pem") {
		print <<END
		<table><tr>
		<td class='boldbase'>&nbsp; <b>@{[ _('Legend:') ]}</b></td>
		<td>&nbsp; &nbsp; <img src='/images/info.gif' alt='@{[ _('Show File') ]}' /></td>
		<td class='base'>@{[ _('Show File') ]}</td>
		<td>&nbsp; &nbsp; <img src='/images/floppy.gif' alt='@{[ _('Download File') ]}' /></td>
		<td class='base'>@{[ _('Download File') ]}</td>
		</tr></table>
END
;
	}
	my $createCA = -f "${General::swroot}/ca/cacert.pem" ? '' : "<tr><td colspan='3'></td><td><input type='submit' name='ACTION' value='@{[ _('Generate Root/Host Certificates') ]}' /></td></tr>";
	print <<END
	<br>
	<hr />
	<form method='post' enctype='multipart/form-data' action='$ENV{'SCRIPT_NAME'}'>
	<table width='100%' border='0' cellspacing='1' cellpadding='0'>
	$createCA
	<tr>
	<td class='base' nowrap='nowrap'>@{[ _('CA Name:') ]}&nbsp;<img src='/blob.gif' alt='*' /></td>
	<td nowrap='nowrap'><input type='text' name='CA_NAME' value='$cgiparams{'CA_NAME'}' size='15' /> </td>
	<td nowrap='nowrap'><input type='file' name='FH' size='30' /></td>
	<td nowrap='nowrap'><input type='submit' name='ACTION' value='@{[ _('Upload CA Certificate') ]}' /></td>
	</tr>
	<tr>
	<td colspan='3'>@{[ _('Resetting the X509 remove the root CA, the host certificate and all certificate based connections.') ]}:</td>
	<td align='right'><input type='submit' name='ACTION' value='@{[ _('Remove x509') ]}' /></td>
	</tr>
	</table>
	</form>
END
;
	&Header::closebox();
	&Header::closebigbox();
	&Header::closepage();

sub array_unique($) {
	my $array = shift;
	my @unique = ();

	my %seen = ();
	foreach my $e (@$array) {
		next if $seen{$e}++;
		push(@unique, $e);
	}

	return @unique;
}

sub make_algos($$$$$) {
	my ($mode, $encs, $ints, $grps, $pfs) = @_;
	my @algos = ();

	foreach my $enc (@$encs) {
		foreach my $int (@$ints) {
			foreach my $grp (@$grps) {
				my @algo = ($enc);

				if ($mode eq "ike") {
					push(@algo, $int);

					if ($grp =~ m/^(x25519|curve448)-ke1_mlkem(\d+)$/) {
						push(@algo, "$grp");
					} elsif ($grp =~ m/^e(.*)$/) {
						push(@algo, "ecp$1");
					} elsif ($grp =~ m/curve(448|25519)/) {
						push(@algo, "$grp");
					} else {
						push(@algo, "modp$grp");
					}

				} elsif ($mode eq "esp") {
					my $is_aead = ($enc =~ m/[cg]cm/);

					if (!$is_aead) {
						push(@algo, $int);
					}

					if (!$pfs || $grp eq "none") {
						# noop
					} elsif ($grp =~ m/^(x25519|curve448)-ke1_mlkem(\d+)$/) {
						push(@algo, "$grp");
					} elsif ($grp =~ m/^e(.*)$/) {
						push(@algo, "ecp$1");
					} elsif ($grp =~ m/curve(448|25519)/) {
						push(@algo, "$grp");
					} else {
						push(@algo, "modp$grp");
					}
				}

				push(@algos, join("-", @algo));
			}
		}
	}

	return &array_unique(\@algos);
}

sub make_subnets($$) {
	my $direction = shift;
	my $subnets = shift;

	my @nets = split(/\|/, $subnets);
	my @cidr_nets = ();
	foreach my $net (@nets) {
		my $cidr_net = &Network::normalize_network($net);

		# Skip 0.0.0.0/0 for remote because this renders the
		# while system inaccessible
		next if (($direction eq "right") && ($cidr_net eq "0.0.0.0/0"));

		push(@cidr_nets, $cidr_net);
	}

	return join(",", @cidr_nets);
}

sub regenerate_host_certificate() {
	my $errormessage = "";

	&General::log("charon", "Regenerating host certificate...");

	# Create a CSR based on the existing certificate
	my $opt = " x509 -x509toreq -copy_extensions copyall";
	$opt .= " -signkey ${General::swroot}/certs/hostkey.pem";
	$opt .= " -in ${General::swroot}/certs/hostcert.pem";
	$opt .= " -out ${General::swroot}/certs/hostreq.pem";
	$errormessage = &callssl($opt);

	# Revoke the old certificate
	if (!$errormessage) {
		&General::log("charon", "Revoking the old host cert...");

		my $opt = " ca -revoke ${General::swroot}/certs/hostcert.pem";
		$errormessage = &callssl($opt);
	}

	# Sign the host certificate request
	if (!$errormessage) {
		&General::log("charon", "Self signing host cert...");

		my $opt = " ca -md sha256 -days 825";
		$opt .= " -batch -notext";
		$opt .= " -in ${General::swroot}/certs/hostreq.pem";
		$opt .= " -out ${General::swroot}/certs/hostcert.pem";
		$errormessage = &callssl ($opt);

		unlink ("${General::swroot}/certs/hostreq.pem"); #no more needed
	}

	# Reload the new certificate
	if (!$errormessage) {
		&General::system('/usr/local/bin/ipsecctrl', 'R');
	}

	return $errormessage;
}
