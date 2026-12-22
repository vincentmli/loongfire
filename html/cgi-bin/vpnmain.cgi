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

use UI::Form;
use UI::Table;
use UI::Validate;

###
### Initialize variables
###
my $sleepDelay = 4; # after a call to ipsecctrl S or R, wait this delay (seconds) before reading status (let the ipsec do its job)
my %netsettings=();
our %cgiparams=();
our %vpnsettings=();
my %confighash=();
my %cahash=();
my $warnmessage = '';
my $errormessage = '';

my %mainsettings = ();
&General::readhash("${General::swroot}/main/settings", \%mainsettings);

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

# The rules to upload a CA certificate
my @CA_RULES = (
	"CA_NAME" => { type => "pattern", pattern => qr/[a-zA-Z0-9 ]+/, required => 1,
		message => _('CA Name must only contain characters or spaces.') },
);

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
### Call openssl and return errormessage if any
###
sub callssl {
	# Takes optional options for General::system_output() (e.g. input)
	my $options = (ref $_[0] eq "HASH") ? shift : {};
	my @opt = @_;

	# Run openssl without a shell; the output contains stderr
	my @output = &General::system_output($options, "/usr/bin/openssl", @opt);
	my $retssl = join("", @output);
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

	my @conf = ();
	my @secrets = ();

	push(@conf, "version 2\n\n");
	push(@conf, "conn %default\n");
	push(@conf, "\tkeyingtries=%forever\n");
	push(@conf, "\n");

	# Add user includes to config file
	if (-e "/etc/ipsec.user.conf") {
		push(@conf, "include /etc/ipsec.user.conf\n");
		push(@conf, "\n");
	}

	push(@secrets, "include /etc/ipsec.user.secrets\n");

	if (-f "${General::swroot}/certs/hostkey.pem") {
		push(@secrets, ": RSA ${General::swroot}/certs/hostkey.pem\n");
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

		push(@conf, "conn $lconfighash{$key}[1]\n");
		push(@conf, "\tleft=$localside\n");

		if ($interface_mode eq "gre") {
			push(@conf, "\tleftprotoport=gre\n");
		} elsif ($interface_mode eq "vti") {
			push(@conf, "\tleftsubnet=0.0.0.0/0\n");
		} else {
			push(@conf, "\tleftsubnet=" . &make_subnets("left", $lconfighash{$key}[8]) . "\n");
		}

		push(@conf, "\tleftfirewall=yes\n");
		push(@conf, "\tlefthostaccess=yes\n");

		# Always send the host certificate
		if ($lconfighash{$key}[3] eq 'host') {
			push(@conf, "\tleftsendcert=always\n");
		}

		push(@conf, "\tright=$lconfighash{$key}[10]\n");

		if ($lconfighash{$key}[3] eq 'net') {
			if ($interface_mode eq "gre") {
				push(@conf, "\trightprotoport=gre\n");
			} elsif ($interface_mode eq "vti") {
				push(@conf, "\trightsubnet=0.0.0.0/0\n");
			} else {
				push(@conf, "\trightsubnet=" . &make_subnets("right", $lconfighash{$key}[11]) . "\n");
			}
		}

		# Local Cert and Remote Cert (unless auth is DN dn-auth)
		if ($lconfighash{$key}[4] eq 'cert') {
			push(@conf, "\tleftcert=${General::swroot}/certs/hostcert.pem\n");
			push(@conf, "\trightcert=${General::swroot}/certs/$lconfighash{$key}[1]cert.pem\n") if ($lconfighash{$key}[2] ne '%auth-dn');
		}

		# Local and Remote IDs
		push(@conf, "\tleftid=\"$lconfighash{$key}[7]\"\n") if ($lconfighash{$key}[7]);
		push(@conf, "\trightid=\"$lconfighash{$key}[9]\"\n") if ($lconfighash{$key}[9]);

		# Set mode
		if ($lconfighash{$key}[35] eq "transport") {
			push(@conf, "\ttype=transport\n");
		} else {
			push(@conf, "\ttype=tunnel\n");
		}

		# Add mark for VTI
		if ($interface_mode eq "vti") {
			push(@conf, "\tmark=$key\n");
		}

		# Is PFS enabled?
		my $pfs = $lconfighash{$key}[28] eq 'on' ? 'on' : 'off';

		# Algorithms
		if ($lconfighash{$key}[18] && $lconfighash{$key}[19] && $lconfighash{$key}[20]) {
			my @encs	= split('\|', $lconfighash{$key}[18]);
			my @ints	= split('\|', $lconfighash{$key}[19]);
			my @groups	= split('\|', $lconfighash{$key}[20]);

			my @algos = &make_algos("ike", \@encs, \@ints, \@groups, 1);
			push(@conf, "\tike=" . join(",", @algos));

			if ($lconfighash{$key}[24] eq 'on') { #only proposed algorythms?
				push(@conf, "!\n");
			} else {
				push(@conf, "\n");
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
			push(@conf, "\tesp=" . join(",", @algos));

			if ($lconfighash{$key}[24] eq 'on') { #only proposed algorythms?
				push(@conf, "!\n");
			} else {
				push(@conf, "\n");
			}
		}

		# IKE V1 or V2
		if (! $lconfighash{$key}[29]) {
			$lconfighash{$key}[29] = "ikev1";
		}

		push(@conf, "\tkeyexchange=$lconfighash{$key}[29]\n");

		# Lifetimes
		push(@conf, "\tikelifetime=$lconfighash{$key}[16]h\n") if ($lconfighash{$key}[16]);
		push(@conf, "\tkeylife=$lconfighash{$key}[17]h\n") if ($lconfighash{$key}[17]);

		# Compression
		push(@conf, "\tcompress=yes\n") if ($lconfighash{$key}[13] eq 'on');

		# Force MOBIKE?
		if (($lconfighash{$key}[29] eq "ikev2") && ($lconfighash{$key}[32] eq 'on')) {
			push(@conf, "\tmobike=yes\n");
		}

		# Dead Peer Detection
		my $dpdaction = $lconfighash{$key}[27];
		push(@conf, "\tdpdaction=$dpdaction\n");

		# If the dead peer detection is disabled and IKEv2 is used,
		# dpddelay must be set to zero, too.
		if ($dpdaction eq "none") {
			if ($lconfighash{$key}[29] eq "ikev2") {
				push(@conf, "\tdpddelay=0\n");
			}
		} else {
			my $dpddelay = $lconfighash{$key}[31];
			if (!$dpddelay) {
				$dpddelay = 30;
			}
			push(@conf, "\tdpddelay=$dpddelay\n");
			my $dpdtimeout = $lconfighash{$key}[30];
			if (!$dpdtimeout) {
				$dpdtimeout = 120;
			}
			push(@conf, "\tdpdtimeout=$dpdtimeout\n");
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
				push(@secrets, $psk_line);
			}
			push(@conf, "\tauthby=secret\n");
		} else {
			push(@conf, "\tauthby=rsasig\n");
			push(@conf, "\tleftrsasigkey=%cert\n");
			push(@conf, "\trightrsasigkey=%cert\n");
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
			push(@conf, "\tauto=add\n");
			push(@conf, "\trightsourceip=$lvpnsettings{'RW_NET'}\n");
		} else {
			push(@conf, "\tauto=$start_action\n");

			# If in on-demand mode, we terminate the tunnel
			# after 15 min of no traffic
			if ($start_action eq 'route' && $inactivity_timeout > 0) {
				push(@conf, "\tinactivity=$inactivity_timeout\n");
			}
		}

		# Fragmentation
		push(@conf, "\tfragmentation=yes\n");

		# DNS Servers for RW
		if ($lconfighash{$key}[3] eq 'host') {
			my @servers = split(/\|/, $lconfighash{$key}[39]);

			push(@conf, "\trightdns=" . join(",", @servers) . "\n");
		}

		push(@conf, "\n");
	} #foreach key

	# Add post user includes to config file
	# After the GUI-connections allows to patch connections.
	if (-e "/etc/ipsec.user-post.conf") {
		push(@conf, "include /etc/ipsec.user-post.conf\n");
		push(@conf, "\n");
	}

	push(@secrets, $last_secrets) if ($last_secrets);

	&General::write_file("${General::swroot}/vpn/ipsec.conf", @conf)
		or die "Unable to open ${General::swroot}/vpn/ipsec.conf: $!";
	&General::write_file("${General::swroot}/vpn/ipsec.secrets", @secrets)
		or die "Unable to open ${General::swroot}/vpn/ipsec.secrets: $!";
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

	($errormessage) = &UI::Validate::check(\%cgiparams, [
		"RW_ENDPOINT" => { type => "ip_address_or_fqdn",
			message => _('Invalid IP address or FQDN for Host-to-Net Endpoint') },
		"RW_NET"  => { type => "subnet", message => _('Invalid IP Address or Network Mask') },
		"ENABLED" => { type => "one_of", choices => [ "on", "off" ], message => _('Invalid Input') },
	]);
	goto SAVE_ERROR if ($errormessage);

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
	&General::cleanssldatabase("${General::swroot}/certs", "unique_subject = yes");
	&General::write_file("${General::swroot}/vpn/caconfig");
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
	&Header::openbox('100%', 'left', _('Are you sure?'));
	my $form = UI::Form->new(hidden => { AREUSURE => "yes" });

	$form->html("<p class='has-text-centered'><strong class='has-text-danger'>@{[ _('WARNING') ]}</strong>: @{[ _('Resetting the X509 remove the root CA, the host certificate and all certificate based connections.') ]}</p>");

	$form->submit(_('Remove x509'));
	$form->submit(_('Cancel'));

	print $form->render();
	&Header::closebox();
	&Header::closepage();
	exit (0);

###
### Upload CA Certificate
###
} elsif ($cgiparams{'ACTION'} eq _('Upload CA Certificate')) {
	&General::readhasharray("${General::swroot}/vpn/caconfig", \%cahash);

	($errormessage) = &UI::Validate::check(\%cgiparams, \@CA_RULES);
	goto UPLOADCA_ERROR if ($errormessage);

	if (length($cgiparams{'CA_NAME'}) >60) {
		$errormessage = _('User\'s full name or system hostname is too long');
		&UI::Validate::mark("CA_NAME");
		goto UPLOADCA_ERROR;
	}

	if ($cgiparams{'CA_NAME'} eq 'ca') {
		$errormessage = _('Name is invalid');
		&UI::Validate::mark("CA_NAME");
		goto UPLOADCA_ERROR;
	}

	# Check if there is no other entry with this name
	foreach my $key (keys %cahash) {
		if ($cahash{$key}[0] eq $cgiparams{'CA_NAME'}) {
			$errormessage = _('A CA certificate with this name already exists.');
			&UI::Validate::mark("CA_NAME");
			goto UPLOADCA_ERROR;
		}
	}

	unless (ref ($cgiparams{'FH'})) {
		$errormessage = _('There was no file upload.');
		&UI::Validate::mark("FH");
		goto UPLOADCA_ERROR;
	}
	# Move uploaded ca to a temporary file
	(my $fh, my $filename) = tempfile( );
	if (copy ($cgiparams{'FH'}, $fh) != 1) {
		$errormessage = $!;
		&UI::Validate::mark("FH");
		goto UPLOADCA_ERROR;
	}
	my $temp = join("", &General::system_output("/usr/bin/openssl", "x509", "-text", "-in", $filename));
	if ($temp !~ /CA:TRUE/i) {
		$errormessage = _('Not a valid CA certificate.');
		&UI::Validate::mark("FH");
		unlink ($filename);
		goto UPLOADCA_ERROR;
	} else {
		unless(move($filename, "${General::swroot}/ca/$cgiparams{'CA_NAME'}cert.pem")) {
			$errormessage = "@{[ _('Certificate File Move Failed:') ]} $!";
			&UI::Validate::mark("FH");
			unlink ($filename);
			goto UPLOADCA_ERROR;
		}
	}

	my $key = &General::findhasharraykey (\%cahash);
	$cahash{$key}[0] = $cgiparams{'CA_NAME'};
	$cahash{$key}[1] = getsubjectfromcert ("${General::swroot}/ca/$cgiparams{'CA_NAME'}cert.pem");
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
		&Header::openbox('100%', 'left', "@{[ _('CA Certificate') ]}");
		my @output = &General::system_output("/usr/bin/openssl", "x509", "-text", "-in", "${General::swroot}/ca/$cahash{$cgiparams{'KEY'}}[0]cert.pem");
		my $output = &Header::escape(join("", @output));
		print "<pre>$output</pre>\n";
		&Header::closebox();
		print "<p class='has-text-centered'><a href='/cgi-bin/vpnmain.cgi'>@{[ _('Back') ]}</a></p>";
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
		&Header::download_headers("$cahash{$cgiparams{'KEY'}}[0]cert.pem", "application/octet-stream");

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
			&Header::openbox('100%', 'left', _('Are you sure?'));
			my $form = UI::Form->new(hidden => { KEY => $cgiparams{'KEY'}, AREUSURE => "yes" });

			$form->html("<p class='has-text-centered'><strong class='has-text-danger'>@{[ _('WARNING') ]}</strong> @{[ _('Connections are associated with this CA. Deleting the CA will delete these connections as well.') ]}</p>");

			$form->submit(_('Remove CA Certificate'));
			$form->submit(_('Cancel'));

			print $form->render();
			&Header::closebox();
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
	if ($cgiparams{'ACTION'} eq _('Show Root Certificate')) {
		&Header::openbox('100%', 'left', "@{[ _('Root Certificate') ]}");
		@output = &General::system_output("/usr/bin/openssl", "x509", "-text", "-in", "${General::swroot}/ca/cacert.pem");
	} else {
		&Header::openbox('100%', 'left', "@{[ _('Host Certificate') ]}");
		@output = &General::system_output("/usr/bin/openssl", "x509", "-text", "-in", "${General::swroot}/certs/hostcert.pem");
	}
	my $output = &Header::escape(join("", @output));
	print "<pre>$output</pre>\n";
	&Header::closebox();
	print "<p class='has-text-centered'><a href='/cgi-bin/vpnmain.cgi'>@{[ _('Back') ]}</a></p>";
	&Header::closepage();
	exit(0);

###
### Export root certificate to browser
###
} elsif ($cgiparams{'ACTION'} eq _('Download Root Certificate')) {
	if ( -f "${General::swroot}/ca/cacert.pem" ) {
		&Header::download_headers("cacert.pem", "application/force-download");

		my @cert = &General::system_output("/usr/bin/openssl", "x509", "-in", "${General::swroot}/ca/cacert.pem");
		print join("", @cert);
		exit(0);
	}
###
### Export host certificate to browser
###
} elsif ($cgiparams{'ACTION'} eq _('Download Host Certificate')) {
	if ( -f "${General::swroot}/certs/hostcert.pem" ) {
		&Header::download_headers("hostcert.pem", "application/force-download");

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
		if (-e "${General::swroot}/red/active" && (my ($ipaddr) = &General::read_file("${General::swroot}/red/local-ipaddress"))) {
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
			&UI::Validate::mark("FH");
			goto ROOTCERT_ERROR;
		}

		# Move uploaded certificate request to a temporary file
		(my $fh, my $filename) = tempfile( );
		if (copy ($cgiparams{'FH'}, $fh) != 1) {
			$errormessage = $!;
			&UI::Validate::mark("FH");
			goto ROOTCERT_ERROR;
		}

		# Extract the CA certificate from the file
		&General::log("charon", "Extracting caroot from p12...");
		my @opt = ("pkcs12", "-legacy", "-cacerts", "-nokeys");
		push(@opt, "-in", "$filename");
		push(@opt, "-out", "/tmp/newcacert");
		$errormessage = &callssl({ input => "$cgiparams{'P12_PASS'}\n" }, @opt);

		# Extract the Host certificate from the file
		if (!$errormessage) {
			&General::log("charon", "Extracting host cert from p12...");
			my @opt = ("pkcs12", "-legacy", "-clcerts", "-nokeys");
			push(@opt, "-in", "$filename");
			push(@opt, "-out", "/tmp/newhostcert");
			$errormessage = &callssl({ input => "$cgiparams{'P12_PASS'}\n" }, @opt);
		}

		# Extract the Host key from the file
		if (!$errormessage) {
			&General::log("charon", "Extracting private key from p12...");
			my @opt = ("pkcs12", "-legacy", "-nocerts", "-nodes");
			push(@opt, "-in", "$filename");
			push(@opt, "-out", "/tmp/newhostkey");
			$errormessage = &callssl({ input => "$cgiparams{'P12_PASS'}\n" }, @opt);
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
			&UI::Validate::mark("FH", "P12_PASS");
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
			&UI::Validate::mark("ROOTCERT_ORGANIZATION");
			goto ROOTCERT_ERROR;
		}
		if (length($cgiparams{'ROOTCERT_ORGANIZATION'}) >60) {
			$errormessage = _('Organization is too long; it should not be longer than 60 characters.');
			&UI::Validate::mark("ROOTCERT_ORGANIZATION");
			goto ROOTCERT_ERROR;
		}
		($errormessage) = &UI::Validate::check(\%cgiparams, [
			"ROOTCERT_HOSTNAME" => { type => "ip_address_or_fqdn", required => 1,
				empty_message => _('Hostname cannot be empty.'), message => _('Invalid input for hostname.') },
		]);
		goto ROOTCERT_ERROR if ($errormessage);
		if (length($cgiparams{'ROOTCERT_EMAIL'}) > 40) {
			$errormessage = _('Email address is too long; it should not be longer than 40 characters.');
			&UI::Validate::mark("ROOTCERT_EMAIL");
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
			&UI::Validate::mark("SUBJECTALTNAME");
			goto ROOTCERT_ERROR;
		}

		($errormessage) = &UI::Validate::check(\%cgiparams, [
			"ROOTCERT_ORGANIZATION" => { type => "pattern", pattern => qr/[a-zA-Z0-9 ,&\.\-_]*/,
				message => _('Invalid Input for Organization') },
			"ROOTCERT_EMAIL"        => { type => "email", message => _('Invalid input for email address.') },
			"ROOTCERT_OU"           => { type => "pattern", pattern => qr/[a-zA-Z0-9 ,\.\-_]*/,
				message => _('Invalid input for department.') },
			"ROOTCERT_CITY"         => { type => "pattern", pattern => qr/[a-zA-Z0-9 ,\.\-_]*/,
				message => _('Invalid input for city.') },
			"ROOTCERT_STATE"        => { type => "pattern", pattern => qr/[a-zA-Z0-9 ,\.\-_]*/,
				message => _('Invalid input for state or province.') },
			"ROOTCERT_COUNTRY"      => { type => "pattern", pattern => qr/[A-Z]*/,
				message => _('Invalid input for country.') },
			"SUBJECTALTNAME"        => { type => "pattern",
				pattern => qr/(email|URI|DNS|RID|IP):[a-zA-Z0-9 :\/,\.\-_@]*/,
				message => _('SubjectAltName is a comma separated list of email, dns, uri, rid and ip objects.<br>email:an email address. Syntax email:copy takes the email field from the cert to be used.<br>DNS:a valid domain name.<br>URI:any valid uri.<br>RID:registered object identifier.<br>IP:an IP address.<br>Note:charset is limited and case is significant.<br>Example:<br><strong>email:</strong>ipfire@foo.org<strong>,email:</strong>copy<strong>,DNS:</strong>www.ipfire.org<strong>,IP:</strong>127.0.0.1<strong>,URI:</strong>http://url/to/something') },
		]);
		goto ROOTCERT_ERROR if ($errormessage);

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
			my @opt = ("req", "-x509", "-sha256", "-nodes");
			push(@opt, "-days", "3650");
			push(@opt, "-newkey", "rsa:4096");
			push(@opt, "-keyout", "${General::swroot}/private/cakey.pem");
			push(@opt, "-out", "${General::swroot}/ca/cacert.pem");

			# Pass the subject on standard input
			my $input = join("", map { "$_\n" } (
				$cgiparams{'ROOTCERT_COUNTRY'},
				$state,
				$city,
				$cgiparams{'ROOTCERT_ORGANIZATION'},
				$ou,
				"$cgiparams{'ROOTCERT_ORGANIZATION'} CA",
				$cgiparams{'ROOTCERT_EMAIL'},
			));

			$errormessage = &callssl({ input => $input }, @opt);
		}

		# Create the Host certificate request
		if (!$errormessage) {
			&General::log("charon", "Creating host cert...");
			my @opt = ("req", "-sha256", "-nodes");
			push(@opt, "-newkey", "rsa:4096");
			push(@opt, "-keyout", "${General::swroot}/certs/hostkey.pem");
			push(@opt, "-out", "${General::swroot}/certs/hostreq.pem");

			# Pass the subject on standard input
			my $input = join("", map { "$_\n" } (
				$cgiparams{'ROOTCERT_COUNTRY'},
				$state,
				$city,
				$cgiparams{'ROOTCERT_ORGANIZATION'},
				$ou,
				$cgiparams{'ROOTCERT_HOSTNAME'},
				$cgiparams{'ROOTCERT_EMAIL'},
				".",
				".",
			));

			$errormessage = &callssl({ input => $input }, @opt);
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

			my @opt = ("ca", "-md", "sha256", "-days", "825");
			push(@opt, "-batch", "-notext");
			push(@opt, "-in", "${General::swroot}/certs/hostreq.pem");
			push(@opt, "-out", "${General::swroot}/certs/hostcert.pem");
			push(@opt, "-extfile", "$v3extname");
			$errormessage = &callssl(@opt);
			unlink ("${General::swroot}/certs/hostreq.pem"); #no more needed
			unlink ($v3extname);
		}

		# Create an empty CRL
		if (!$errormessage) {
			&General::log("charon", "Creating emptycrl...");
			my @opt = ("ca", "-gencrl");
			push(@opt, "-out", "${General::swroot}/crls/cacrl.pem");
			$errormessage = &callssl(@opt);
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
		&General::cleanssldatabase("${General::swroot}/certs", "unique_subject = yes");
	}

	ROOTCERT_ERROR:
	&Header::showhttpheaders();
	&Header::openpage(_('IPsec'), 1, '');
	&Header::errorbox($errormessage);
	&Header::openbox('100%', 'left', "@{[ _('Generate Root/Host Certificates') ]}");

	my $form = UI::Form->new(values => \%cgiparams, upload => 1);

	$form->text("ROOTCERT_ORGANIZATION", _('Organization Name:'), mark_required => 1);
	$form->text("ROOTCERT_HOSTNAME", _('IPFire\'s Hostname:'), mark_required => 1);
	$form->text("ROOTCERT_EMAIL", _('Your email address:'));
	$form->text("ROOTCERT_OU", _('Your department:'));
	$form->text("ROOTCERT_CITY", _('City:'));
	$form->text("ROOTCERT_STATE", _('State or Province:'));
	$form->select("ROOTCERT_COUNTRY", _('Country:'), options => [
		map { [ $Countries::countries{$_}, $_ ] } sort keys %{Countries::countries}
	]);
	$form->text("SUBJECTALTNAME", _('SubjectAlternativeName') . " (subjectAltName=email:*,URI:*,DNS:*,RID:*)",
		mark_required => 1);

	$form->row("", $form->button(_('Generate Root/Host Certificates')));

	$form->row(undef, "<strong class='has-text-danger'>@{[ _('WARNING') ]}</strong>: "
		. &Header::escape(_('Generating the root and host certificates may take a long time. It can take up to several minutes on older hardware. Please be patient.')));

	$form->html("<hr>");

	$form->file("FH", _('Upload PKCS12 File:'));
	$form->password("P12_PASS", _('PKCS12 File Password:'), value => $cgiparams{'P12_PASS'});

	$form->row("", $form->button(_('Upload PKCS12 File')));

	$form->row(undef, &Header::required() . " " . &Header::escape(_('Required Field')));

	$form->submit(_('Back'), formnovalidate => 1);

	print $form->render();
	&Header::closebox();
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
	&Header::send_file("${General::swroot}/certs/$confighash{$cgiparams{'KEY'}}[1].p12", undef, "application/octet-stream");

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
		$ca = MIME::Base64::encode_base64(scalar &General::read_file($ca_path));

		# Read certificate and encode it into Base64
		$cert = MIME::Base64::encode_base64(scalar &General::read_file($cert_path));
	}

	&Header::download_headers("$confighash{$key}[1].mobileconfig", "application/octet-stream");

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
		&Header::openbox('100%', 'left', "@{[ _('Certificate') ]}");
		my @output = &General::system_output("/usr/bin/openssl", "x509", "-text", "-in", "${General::swroot}/certs/$confighash{$cgiparams{'KEY'}}[1]cert.pem");
		my $output = &Header::escape(join("", @output));
		print "<pre>$output</pre>\n";
		&Header::closebox();
		print "<p class='has-text-centered'><a href='/cgi-bin/vpnmain.cgi'>@{[ _('Back') ]}</a></p>";
		&Header::closepage();
		exit(0);
	}

###
### Export Certificate to browser
###
} elsif ($cgiparams{'ACTION'} eq _('Download File')) {
	&General::readhasharray("${General::swroot}/vpn/config", \%confighash);

	if ( -f "${General::swroot}/certs/$confighash{$cgiparams{'KEY'}}[1]cert.pem") {
		&Header::send_file("${General::swroot}/certs/$confighash{$cgiparams{'KEY'}}[1]cert.pem", undef, "application/force-download");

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
                        my @opt = ("ca", "-revoke", "${General::swroot}/certs/$confighash{$cgiparams{'KEY'}}[1]cert.pem");
                        $errormessage = &callssl(@opt);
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
	&Header::openbox('100%', 'left', _('Connection Type'));
	my $form = UI::Form->new();

	$form->radio("TYPE", _('Connection Type:'), value => "host", options => [
		[ "host", _('Host-to-Net Virtual Private Network (RoadWarrior)') ],
		[ "net",  _('Net-to-Net Virtual Private Network') ],
	]);

	$form->submit(_('Add'));
	$form->submit(_('Back'), formnovalidate => 1);

	print $form->render();
	&Header::closebox();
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
		if (($cgiparams{'KEY'} ne '') && !$confighash{$cgiparams{'KEY'}}) {
			$errormessage = _('Invalid key.');
			goto VPNCONF_ERROR;
		}

		my @rules = (
			# Commas would break the configuration file
			"REMARK" => { type => "pattern", pattern => qr/[^,]*/, message => _('Invalid characters in remark.') },
			"TYPE"   => { type => "one_of", choices => [ "host", "net" ], required => 1,
				message => _('Connection type is invalid.') },
			# Letters and numbers, and dashes and underscores to group connections. The name is used
			# in file names, so it must not start with a dash.
			"NAME"   => { type => "pattern", pattern => qr/[a-zA-Z0-9][a-zA-Z0-9_\-]*/, required => 1,
				message => _('Name must only contain characters.') },
			"LOCAL"  => { type => "ip_address", message => _('Invalid Input for Local IP Address') },
		);

		if ($cgiparams{'TYPE'} eq 'net') {
			push(@rules,
				"MODE"           => { type => "one_of", choices => [ "tunnel", "transport" ], required => 1,
					message => _('Invalid Input for Mode') },
				"INTERFACE_MODE" => { type => "one_of", choices => [ "gre", "vti" ],
					message => _('Invalid Input for Interface Mode') },
			);

			# The interface needs an address
			push(@rules, "INTERFACE_ADDRESS" => { type => "subnet", required => 1,
				message => _('Invalid Input for Interface Address') }) if ($cgiparams{'INTERFACE_MODE'} ne "");

			push(@rules, "INTERFACE_MTU" => { type => "number", required => 1,
				message => _('Invalid Input to Interface MTU') });
		}

		push(@rules,
			"ENABLED"       => { type => "one_of", choices => [ "on", "off" ], required => 1, message => _('Invalid Input') },
			"EDIT_ADVANCED" => { type => "one_of", choices => [ "on", "off" ], required => 1, message => _('Invalid Input') },

			# The advanced settings are passed through hidden fields
			(map { $_ => { type => "pattern", pattern => qr/[a-z0-9_\-\|]*/, message => _('Invalid Input') } }
				('IKE_ENCRYPTION', 'IKE_INTEGRITY', 'IKE_GROUPTYPE', 'ESP_ENCRYPTION', 'ESP_INTEGRITY', 'ESP_GROUPTYPE')),
			(map { $_ => { type => "number", message => _('Invalid Input') } }
				('IKE_LIFETIME', 'ESP_KEYLIFE', 'DPD_DELAY', 'DPD_TIMEOUT', 'INACTIVITY_TIMEOUT')),
			"COMPRESSION"   => { type => "one_of", choices => [ "on", "off" ], message => _('Invalid Input') },
			"FORCE_MOBIKE"  => { type => "one_of", choices => [ "on", "off", "no" ], message => _('Invalid Input') },
			"ONLY_PROPOSED" => { type => "one_of", choices => [ "on", "off" ], message => _('Invalid Input') },
			"PFS"           => { type => "one_of", choices => [ "on", "off" ], message => _('Invalid Input') },
			"IKE_VERSION"   => { type => "one_of", choices => [ "ikev1", "ikev2" ], message => _('Invalid Input') },
			"DPD_ACTION"    => { type => "one_of", choices => [ "none", "clear", "hold", "restart" ], message => _('Invalid Input') },
			"START_ACTION"  => { type => "one_of", choices => [ "add", "route", "start" ], message => _('Invalid Input') },
		);

		($errormessage) = &UI::Validate::check(\%cgiparams, \@rules);
		goto VPNCONF_ERROR if ($errormessage);

		if (&General::is_one_of($cgiparams{'NAME'}, 'host', '01', 'block', 'private', 'clear', 'packetdefault')) {
			$errormessage = _('Name is invalid');
			&UI::Validate::mark("NAME");
			goto VPNCONF_ERROR;
		}

		if (length($cgiparams{'NAME'}) >60) {
			$errormessage = _('User\'s full name or system hostname is too long');
			&UI::Validate::mark("NAME");
			goto VPNCONF_ERROR;
		}

		# Check if there is no other entry with this name
		if (! $cgiparams{'KEY'}) { #only for add
			foreach my $key (keys %confighash) {
				if ($confighash{$key}[1] eq $cgiparams{'NAME'}) {
					$errormessage = _('A connection with this name already exists.');
					&UI::Validate::mark("NAME");
					goto VPNCONF_ERROR;
				}
			}
		}

		if (($cgiparams{'TYPE'} eq 'net') && (! $cgiparams{'REMOTE'})) {
			$errormessage = _('Invalid input for remote host/ip.');
			&UI::Validate::mark("REMOTE");
			goto VPNCONF_ERROR;
		}

		if ($cgiparams{'REMOTE'}) {
			if (($cgiparams{'REMOTE'} ne '%any') && (! &Network::check_ip_address($cgiparams{'REMOTE'}))) {
				if (! &Network::check_fqdn ($cgiparams{'REMOTE'})) {
					$errormessage = _('Invalid input for remote host/ip.');
					&UI::Validate::mark("REMOTE");
					goto VPNCONF_ERROR;
				} else {
					if (&valid_dns_host($cgiparams{'REMOTE'})) {
						$warnmessage = sprintf(_('Check %s. DNS check failed'), &Header::escape($cgiparams{'REMOTE'}));
					}
				}
			}
		}

		($errormessage) = &UI::Validate::check(\%cgiparams, [
			"LOCAL_SUBNET" => { type => "subnet", list_no_empty => qr/,/, message => _('Local subnet is invalid.') },
		]);
		goto VPNCONF_ERROR if ($errormessage);

		# Allow only one roadwarrior/psk without remote IP-address
		if ($cgiparams{'REMOTE'} eq '' && $cgiparams{'AUTH'} eq 'psk') {
			foreach my $key (keys %confighash) {
				if ( ($cgiparams{'KEY'} ne $key) &&
					($confighash{$key}[4] eq 'psk') &&
					($confighash{$key}[10] eq '') ) {
					$errormessage = _('You can only define one Roadwarrior connection when using pre-shared key authentication.<br />Either you already have a Roadwarrior connection with pre-shared key authentication, or you\'re trying to add one now.');
					&UI::Validate::mark("REMOTE");
					goto VPNCONF_ERROR;
				}
			}
		}

		if ($cgiparams{'TYPE'} eq 'net') {
			($errormessage) = &UI::Validate::check(\%cgiparams, [
				"REMOTE_SUBNET" => { type => "subnet", list_no_empty => qr/,/, message => _('Remote subnet is invalid.') },
			]);
			goto VPNCONF_ERROR if ($errormessage);

			if (($cgiparams{'INTERFACE_MODE'} eq "vti") && ($cgiparams{'MODE'} eq "transport")) {
				$errormessage = _('VTI is not support in transport mode');
				&UI::Validate::mark("MODE");
				&UI::Validate::mark("INTERFACE_MODE");
				goto VPNCONF_ERROR;
			}
		}

		if ($cgiparams{'TYPE'} eq 'host') {
			($errormessage) = &UI::Validate::check(\%cgiparams, [
				"DNS_SERVERS" => { type => "ip_address", list_no_empty => qr/,/,
					message => _('Invalid DNS Server IP address(es)') },
			]);
			goto VPNCONF_ERROR if ($errormessage);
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
			&UI::Validate::mark("LOCAL_ID");
			&UI::Validate::mark("REMOTE_ID");
			goto VPNCONF_ERROR;
		}
		# If Auth is DN, verify existance of Remote ID.
		if ( $cgiparams{'REMOTE_ID'} eq '' && (
			$cgiparams{'AUTH'} eq 'auth-dn'|| # while creation
			$confighash{$cgiparams{'KEY'}}[2] eq '%auth-dn')){ # while editing
				$errormessage = _('You must specify a correct Distinguished Name (DN) for this authentication.');
				&UI::Validate::mark("REMOTE_ID");
				goto VPNCONF_ERROR;
		}

		if ($cgiparams{'TYPE'} eq 'net'){
			$warnmessage=&General::checksubnets('',$cgiparams{'REMOTE_SUBNET'},'ipsec');
			if ($warnmessage ne ''){
				$warnmessage=_('Remote Subnet:')." (" . &Header::escape($cgiparams{'REMOTE_SUBNET'}) . ") <br>".$warnmessage;
			}
		}

		if ($cgiparams{'AUTH'} eq 'psk') {
			if (! length($cgiparams{'PSK'}) ) {
				$errormessage = _('Pre-shared key is too short.');
				&UI::Validate::mark("PSK");
				goto VPNCONF_ERROR;
			}
			if ($cgiparams{'PSK'} =~ /'/) {
				$errormessage = _('Invalid single quotation mark found in pre-shared key.');
				&UI::Validate::mark("PSK");
				goto VPNCONF_ERROR;
			}
			if ($cgiparams{'PSK'} =~ /[\r\n]/) {
				$errormessage = _('Invalid Input');
				&UI::Validate::mark("PSK");
				goto VPNCONF_ERROR;
			}
	} elsif ($cgiparams{'AUTH'} eq 'certreq') {
		if ($cgiparams{'KEY'}) {
			$errormessage = _('Can\'t change certificates.');
			goto VPNCONF_ERROR;
		}
		unless (ref ($cgiparams{'FH'})) {
			$errormessage = _('There was no file upload.');
			&UI::Validate::mark("FH");
			goto VPNCONF_ERROR;
		}

		# Move uploaded certificate request to a temporary file
		(my $fh, my $filename) = tempfile( );
		if (copy ($cgiparams{'FH'}, $fh) != 1) {
			$errormessage = $!;
			&UI::Validate::mark("FH");
			goto VPNCONF_ERROR;
		}

		# Sign the certificate request
		&General::log("charon", "Signing your cert $cgiparams{'NAME'}...");
		my @opt = ("ca", "-md", "sha256", "-days", "825");
		push(@opt, "-batch", "-notext");
		push(@opt, "-in", "$filename");
		push(@opt, "-out", "${General::swroot}/certs/$cgiparams{'NAME'}cert.pem");

		if ( $errormessage = &callssl(@opt) ) {
			unlink ($filename);
			unlink ("${General::swroot}/certs/$cgiparams{'NAME'}cert.pem");
			goto VPNCONF_ERROR;
		} else {
			unlink ($filename);
		}

		$cgiparams{'CERT_NAME'} = getCNfromcert ("${General::swroot}/certs/$cgiparams{'NAME'}cert.pem");
		if ($cgiparams{'CERT_NAME'} eq '') {
			$errormessage = _('Could not retrieve common name from certificate.');
			&UI::Validate::mark("FH");
			goto VPNCONF_ERROR;
		}
	} elsif ($cgiparams{'AUTH'} eq 'pkcs12') {
		&General::log("charon", "Importing from p12...");

		unless (ref ($cgiparams{'FH'})) {
			$errormessage = _('There was no file upload.');
			&UI::Validate::mark("FH");
			goto VPNCONF_ERROR;
		}

		# Move uploaded certificate request to a temporary file
		(my $fh, my $filename) = tempfile( );
		if (copy ($cgiparams{'FH'}, $fh) != 1) {
			$errormessage = $!;
			&UI::Validate::mark("FH");
			goto VPNCONF_ERROR;
		}

		# Extract the CA certificate from the file
		&General::log("charon", "Extracting caroot from p12...");
		my @opt = ("pkcs12", "-legacy", "-cacerts", "-nokeys");
		push(@opt, "-in", "$filename");
		push(@opt, "-out", "/tmp/newcacert");
		$errormessage = &callssl({ input => "$cgiparams{'P12_PASS'}\n" }, @opt);

		# Extract the Host certificate from the file
		if (!$errormessage) {
			&General::log("charon", "Extracting host cert from p12...");
			my @opt = ("pkcs12", "-legacy", "-clcerts", "-nokeys");
			push(@opt, "-in", "$filename");
			push(@opt, "-out", "/tmp/newhostcert");
			$errormessage = &callssl({ input => "$cgiparams{'P12_PASS'}\n" }, @opt);
		}

		if (!$errormessage) {
			&General::log("charon", "Moving cacert...");
			#If CA have new subject, add it to our list of CA
			my $casubject = getsubjectfromcert ('/tmp/newcacert');
			my @names;
			foreach my $x (keys %cahash) {
				$casubject='' if ($cahash{$x}[1] eq $casubject);
				unshift (@names,$cahash{$x}[0]);
			}
			if ($casubject) { # a new one!
				my @temp = &General::system_output("/usr/bin/openssl", "x509", "-text", "-in", "/tmp/newcacert");
				if (! grep(/CA:TRUE/, @temp)) {
					$errormessage = _('Not a valid CA certificate.');
					&UI::Validate::mark("FH");
				} else {
					#compute a name for it
					my $idx=0;
					while (grep(/Imported-$idx/, @names) ) {$idx++};
					$cgiparams{'CA_NAME'}="Imported-$idx";
					$cgiparams{'CERT_NAME'}=getCNfromcert ('/tmp/newhostcert');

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
			&UI::Validate::mark("FH");
			goto VPNCONF_ERROR;
		}
		# Move uploaded certificate to a temporary file
		(my $fh, my $filename) = tempfile( );
		if (copy ($cgiparams{'FH'}, $fh) != 1) {
			$errormessage = $!;
			&UI::Validate::mark("FH");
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
			&UI::Validate::mark("FH");
			unlink ($filename);
			goto VPNCONF_ERROR;
		} else {
			unless (move($filename, "${General::swroot}/certs/$cgiparams{'NAME'}cert.pem")) {
				$errormessage = "@{[ _('Certificate File Move Failed') ]} ($filename): $!";
				&UI::Validate::mark("FH");
				unlink ($filename);
				goto VPNCONF_ERROR;
			}
		}

		$cgiparams{'CERT_NAME'} = getCNfromcert ("${General::swroot}/certs/$cgiparams{'NAME'}cert.pem");
		if ($cgiparams{'CERT_NAME'} eq '') {
			unlink ("${General::swroot}/certs/$cgiparams{'NAME'}cert.pem");
			$errormessage = _('Could not retrieve common name from certificate.');
			&UI::Validate::mark("FH");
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
			&UI::Validate::mark("CERT_NAME");
			goto VPNCONF_ERROR;
		}
		if (length($cgiparams{'CERT_EMAIL'}) > 40) {
			$errormessage = _('Email address is too long; it should not be longer than 40 characters.');
			&UI::Validate::mark("CERT_EMAIL");
			goto VPNCONF_ERROR;
		}
		if (length($cgiparams{'CERT_ORGANIZATION'}) >60) {
			$errormessage = _('Organization is too long; it should not be longer than 60 characters.');
			&UI::Validate::mark("CERT_ORGANIZATION");
			goto VPNCONF_ERROR;
		}

		#the exact syntax of the subjectAltName is a list comma separated of
		#	email:any-validemail
		#	URI: a uniform resource indicator
		#	DNS: a DNS domain name
		#	RID: a registered OBJECT IDENTIFIER
		#	IP: an IP address
		# example: email:franck@foo.com,IP:10.0.0.10,DNS:franck.foo.com
		($errormessage) = &UI::Validate::check(\%cgiparams, [
			"CERT_NAME"         => { type => "pattern", pattern => qr/[a-zA-Z0-9 ,\.\-_]+/, required => 1,
				message => _('Invalid input for user\'s full name or system hostname') },
			"CERT_EMAIL"        => { type => "email", message => _('Invalid input for email address.') },
			"CERT_OU"           => { type => "pattern", pattern => qr/[a-zA-Z0-9 ,\.\-_]*/,
				message => _('Invalid input for department.') },
			"CERT_ORGANIZATION" => { type => "pattern", pattern => qr/[a-zA-Z0-9 ,&\.\-_]+/, required => 1,
				message => _('Invalid Input for Organization') },
			"CERT_CITY"         => { type => "pattern", pattern => qr/[a-zA-Z0-9 ,\.\-_]*/,
				message => _('Invalid input for city.') },
			"CERT_STATE"        => { type => "pattern", pattern => qr/[a-zA-Z0-9 ,\.\-_]*/,
				message => _('Invalid input for state or province.') },
			"CERT_COUNTRY"      => { type => "pattern", pattern => qr/[A-Z]*/,
				message => _('Invalid input for country.') },
			"SUBJECTALTNAME"    => { type => "pattern",
				pattern => qr/(email|URI|DNS|RID|IP):[a-zA-Z0-9 :\/,\.\-_@]*/,
				message => _('SubjectAltName is a comma separated list of email, dns, uri, rid and ip objects.<br>email:an email address. Syntax email:copy takes the email field from the cert to be used.<br>DNS:a valid domain name.<br>URI:any valid uri.<br>RID:registered object identifier.<br>IP:an IP address.<br>Note:charset is limited and case is significant.<br>Example:<br><strong>email:</strong>ipfire@foo.org<strong>,email:</strong>copy<strong>,DNS:</strong>www.ipfire.org<strong>,IP:</strong>127.0.0.1<strong>,URI:</strong>http://url/to/something') },
		]);
		goto VPNCONF_ERROR if ($errormessage);

		if (length($cgiparams{'CERT_PASS1'}) < 5) {
			$errormessage = _('Password is too short.');
			&UI::Validate::mark("CERT_PASS1");
			goto VPNCONF_ERROR;
		}
		if ($cgiparams{'CERT_PASS1'} =~ /["]/) {
			$errormessage = _('Password contains an illegal double quotation mark.');
			&UI::Validate::mark("CERT_PASS1");
			goto VPNCONF_ERROR;
		}
		if ($cgiparams{'CERT_PASS1'} ne $cgiparams{'CERT_PASS2'}) {
			$errormessage = _('Passwords do not match.');
			&UI::Validate::mark("CERT_PASS1");
			&UI::Validate::mark("CERT_PASS2");
			goto VPNCONF_ERROR;
		}

		# Replace empty strings with a .
		(my $ou = $cgiparams{'CERT_OU'}) =~ s/^\s*$/\./;
		(my $city = $cgiparams{'CERT_CITY'}) =~ s/^\s*$/\./;
		(my $state = $cgiparams{'CERT_STATE'}) =~ s/^\s*$/\./;

		# Create the Client certificate request
		&General::log("charon", "Creating a cert...");

		my @opt = ("req", "-nodes");
		push(@opt, "-newkey", "rsa:4096");
		push(@opt, "-keyout", "${General::swroot}/certs/$cgiparams{'NAME'}key.pem");
		push(@opt, "-out", "${General::swroot}/certs/$cgiparams{'NAME'}req.pem");

		# Pass the subject on standard input
		my $input = join("", map { "$_\n" } (
			$cgiparams{'CERT_COUNTRY'},
			$state,
			$city,
			$cgiparams{'CERT_ORGANIZATION'},
			$ou,
			$cgiparams{'CERT_NAME'},
			$cgiparams{'CERT_EMAIL'},
			".",
			".",
		));

		if ( $errormessage = &callssl({ input => $input }, @opt) ) {
			unlink ("${General::swroot}/certs/$cgiparams{'NAME'}key.pem");
			unlink ("${General::swroot}/certs/$cgiparams{'NAME'}req.pem");
			goto VPNCONF_ERROR;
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

		@opt = ("ca", "-md", "sha256", "-days", "825", "-batch", "-notext");
		push(@opt, "-in", "${General::swroot}/certs/$cgiparams{'NAME'}req.pem");
		push(@opt, "-out", "${General::swroot}/certs/$cgiparams{'NAME'}cert.pem");
		push(@opt, "-extfile", "$v3extname");

		if ( $errormessage = &callssl(@opt) ) {
			unlink ($v3extname);
			unlink ("${General::swroot}/certs/$cgiparams{'NAME'}key.pem");
			unlink ("${General::swroot}/certs/$cgiparams{'NAME'}req.pem");
			unlink ("${General::swroot}/certs/$cgiparams{'NAME'}cert.pem");
			&General::cleanssldatabase("${General::swroot}/certs", "unique_subject = yes");
			goto VPNCONF_ERROR;
		} else {
			unlink ($v3extname);
			unlink ("${General::swroot}/certs/$cgiparams{'NAME'}req.pem");
		}

		# Create the pkcs12 file
		&General::log("charon", "Packing a pkcs12 file...");
		@opt = ("pkcs12", "-legacy", "-export");
		push(@opt, "-inkey", "${General::swroot}/certs/$cgiparams{'NAME'}key.pem");
		push(@opt, "-in", "${General::swroot}/certs/$cgiparams{'NAME'}cert.pem");
		push(@opt, "-name", $cgiparams{'NAME'});
		push(@opt, "-passout", "env:CERT_PASS");
		push(@opt, "-certfile", "${General::swroot}/ca/cacert.pem");
		push(@opt, "-caname", "$vpnsettings{'ROOTCERT_ORGANIZATION'} CA");
		push(@opt, "-out", "${General::swroot}/certs/$cgiparams{'NAME'}.p12");

		# Pass the password through the environment so that it never reaches the shell
		$ENV{'CERT_PASS'} = $cgiparams{'CERT_PASS1'};
		$errormessage = &callssl(@opt);
		delete $ENV{'CERT_PASS'};

		if ($errormessage) {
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
		&UI::Validate::mark("AUTH");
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
	&Header::showhttpheaders();
	&Header::openpage(_('IPsec'), 1, '');
	&Header::errorbox($errormessage);

	&Header::warningbox($warnmessage);

	my $form = UI::Form->new(values => \%cgiparams, upload => 1);

	foreach my $field ("TYPE", "IKE_VERSION", "IKE_ENCRYPTION", "IKE_INTEGRITY", "IKE_GROUPTYPE",
			"IKE_LIFETIME", "ESP_ENCRYPTION", "ESP_INTEGRITY", "ESP_GROUPTYPE", "ESP_KEYLIFE",
			"COMPRESSION", "ONLY_PROPOSED", "PFS", "DPD_ACTION", "DPD_DELAY", "DPD_TIMEOUT",
			"FORCE_MOBIKE", "START_ACTION", "INACTIVITY_TIMEOUT") {
		$form->hidden($field, $cgiparams{$field});
	}

	if ($cgiparams{'KEY'}) {
		$form->hidden("KEY", $cgiparams{'KEY'});
		$form->hidden("NAME", $cgiparams{'NAME'});
		$form->hidden("AUTH", $cgiparams{'AUTH'});
	}

	print $form->start();

	&Header::openbox('100%', 'left', "@{[ _('Connection:') ]} $cgiparams{'NAME'}");

	$form->checkbox("ENABLED", _('Enabled:'));

	if (!$cgiparams{'KEY'}) {
		$form->text("NAME", _('Name:'), mark_required => 1);
	}

	my @local_subnets = split(/\|/, $cgiparams{'LOCAL_SUBNET'});
	my $local_subnets = join(",", @local_subnets);

	my @remote_subnets = split(/\|/, $cgiparams{'REMOTE_SUBNET'});
	my $remote_subnets = join(",", @remote_subnets);

	my @dns_servers = split(/\|/, $cgiparams{'DNS_SERVERS'});
	my $dns_servers = join(",", @dns_servers);

	$form->select("LOCAL", _('Local IP Address:'), options => [
		[ "", "- " . _('Default IP Address') . " -" ],
		map { [ $aliases{$_}{'IPT'}, "$_ ($aliases{$_}{'IPT'})" ] } sort keys %aliases
	]);

	$form->text("REMOTE", _('Remote Host/IP:'), mark_required => ($cgiparams{'TYPE'} eq 'net'));

	$form->text("LOCAL_SUBNET", _('Local Subnet:'), value => $local_subnets, mark_required => 1);

	if ($cgiparams{'TYPE'} eq "net") {
		$form->text("REMOTE_SUBNET", _('Remote Subnet:'), value => $remote_subnets, mark_required => 1);

	} elsif ($cgiparams{'TYPE'} eq "host") {
		$form->text("DNS_SERVERS", _('DNS Servers:'), value => $dns_servers);
	}

	$form->text("LOCAL_ID", _('Local ID:'));
	$form->text("REMOTE_ID", _('Remote ID:'));
	$form->text("REMARK", _('Remark:'), maxlength => 50);

	if (!$cgiparams{'KEY'}) {
		$form->checkbox("EDIT_ADVANCED", undef, label_after => _('Edit advanced settings when done.'));
	}

	print $form->fields();

	&Header::closebox();

	if ($cgiparams{'TYPE'} eq 'net') {
		&Header::openbox('100%', 'left', _('IPsec Settings'));

		$form->select("MODE", _('Mode:'), options => [
			[ "tunnel",    _('Tunnel') ],
			[ "transport", _('Transport') ],
		]);

		$form->select("INTERFACE_MODE", _('Interface Mode:'), options => [
			[ "",    _('- None (Default) -') ],
			[ "gre", _('GRE') ],
			[ "vti", _('VTI') ],
		]);

		$form->text("INTERFACE_ADDRESS", _('IP Address') . "/" . _('Subnet Mask:'));
		$form->number("INTERFACE_MTU", _('MTU:'), min => 576, max => 9000);

		print $form->fields();

		&Header::closebox();
	}

	if ($cgiparams{'KEY'} && $cgiparams{'AUTH'} eq 'psk') {
		&Header::openbox('100%', 'left', _('Authentication'));

		$form->password("PSK", _('Pre-Shared Key'), value => $cgiparams{'PSK'});

		print $form->fields();

		&Header::closebox();
	} elsif (! $cgiparams{'KEY'}) {
		my $cakeydisabled = ! -f "${General::swroot}/private/cakey.pem";
		$cgiparams{'CERT_NAME'} = _('Missing private key to generate certificate') if ($cakeydisabled);
		my $cacrtdisabled = ! -f "${General::swroot}/ca/cacert.pem";

		&Header::openbox('100%', 'left', _('Authentication'));

		# How the peer is authenticated (the fields that belong to each method follow below)
		$form->radio("AUTH", _('Authentication Method'), options => [
			[ "psk",      _('Use a Pre-Shared Key') ],
			[ "certreq",  _('Upload a Certificate Request'), disabled => $cakeydisabled ],
			[ "certfile", _('Upload a Certificate'), disabled => $cacrtdisabled ],
			[ "pkcs12",   _('Upload PKCS12 File'), disabled => $cacrtdisabled ],
			[ "auth-dn",  _('Peer is identified by either IPV4_ADDR, FQDN, USER_FQDN or DER_ASN1_DN string in remote ID field'),
				disabled => $cacrtdisabled ],
			[ "certgen",  _('Generate a Certificate'), disabled => $cakeydisabled ],
		]);

		$form->section(_('Pre-Shared Key'));

		$form->password("PSK", _('Pre-Shared Key'), value => $cgiparams{'PSK'});

		$form->section(_('Certificate or PKCS12 File'));

		# The certificate (request) or PKCS12 file is uploaded with the same field
		$form->file("FH", _('File'), disabled => $cacrtdisabled);
		$form->password("P12_PASS", _('PKCS12 File Password'),
			help => _('Only for PKCS12 files.'));

		$form->section(_('Certificate to Generate'));

		$form->text("CERT_NAME", _('User\'s Full Name or System Hostname:'), mark_required => 1,
			disabled => $cakeydisabled);
		$form->text("CERT_EMAIL", _('User\'s Email Address:'), disabled => $cakeydisabled);
		$form->text("CERT_OU", _('User\'s Department:'), disabled => $cakeydisabled);
		$form->text("CERT_ORGANIZATION", _('Organization Name:'), mark_required => 1,
			disabled => $cakeydisabled);
		$form->text("CERT_CITY", _('City:'), disabled => $cakeydisabled);
		$form->text("CERT_STATE", _('State or Province:'), disabled => $cakeydisabled);
		$form->select("CERT_COUNTRY", _('Country:'), options => [
			map { [ $Countries::countries{$_}, $_ ] } sort keys %{Countries::countries}
		], disabled => $cakeydisabled);
		$form->text("SUBJECTALTNAME", _('SubjectAlternativeName') . " (subjectAltName=email:*,URI:*,DNS:*,RID:*)",
			disabled => $cakeydisabled);
		$form->password("CERT_PASS1", _('PKCS12 File Password:'), value => $cgiparams{'CERT_PASS1'},
			mark_required => 1, disabled => $cakeydisabled);
		$form->password("CERT_PASS2", _('PKCS12 File Password') . " (" . _('Confirmation') . "):",
			value => $cgiparams{'CERT_PASS2'}, mark_required => 1, disabled => $cakeydisabled);

		print $form->fields();

		&Header::closebox();
	}

	$form->submit(_('Save'));
	if ($cgiparams{'KEY'}) {
		$form->submit(_('Advanced'));
	}
	$form->submit(_('Cancel'), formnovalidate => 1);

	print $form->fields() . $form->end();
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

	# The algorithms are lists separated by |
	my $encryption = qr/aes(256|192|128)(gcm(128|96|64))?|3des|chacha20poly1305|camellia(256|192|128)/;
	my $ike_integrity = qr/sha2_(512|384|256)|sha|md5|aesxcbc/;
	my $esp_integrity = qr/sha2_(512|384|256)|sha1|md5|aesxcbc/;
	my $ike_grouptype = qr/(x25519|curve448)-ke1_mlkem(1024|768|512)|curve448|curve25519|e521|e384|e256|e224|e192|e512bp|e384bp|e256bp|e224bp|768|1024|1536|2048|3072|4096|6144|8192/;
	my $esp_grouptype = qr/$ike_grouptype|none/;

	my @rules = (
		"IKE_ENCRYPTION"     => { type => "pattern", pattern => qr/(?:$encryption)(?:\|(?:$encryption))*\|*/,
			required => 1, message => _('Invalid Input') },
		"IKE_INTEGRITY"      => { type => "pattern", pattern => qr/(?:$ike_integrity)(?:\|(?:$ike_integrity))*\|*/,
			required => 1, message => _('Invalid Input') },
		"IKE_GROUPTYPE"      => { type => "pattern", pattern => qr/(?:$ike_grouptype)(?:\|(?:$ike_grouptype))*\|*/,
			required => 1, message => _('Invalid Input') },
		"IKE_LIFETIME"       => { type => "number", required => 1, message => _('Invalid Input for IKE Lifetime') },
		"ESP_ENCRYPTION"     => { type => "pattern", pattern => qr/(?:$encryption)(?:\|(?:$encryption))*\|*/,
			required => 1, message => _('Invalid Input') },
		"ESP_INTEGRITY"      => { type => "pattern", pattern => qr/(?:$esp_integrity)(?:\|(?:$esp_integrity))*\|*/,
			required => 1, message => _('Invalid Input') },
		"ESP_GROUPTYPE"      => { type => "pattern", pattern => qr/(?:$esp_grouptype)(?:\|(?:$esp_grouptype))*\|*/,
			required => 1, message => _('Invalid Input') },
		"ESP_KEYLIFE"        => { type => "number", required => 1, message => _('Invalid Input for ESP Keylife') },
		"COMPRESSION"        => { type => "one_of", choices => [ "on", "off" ], message => _('Invalid Input') },
		"FORCE_MOBIKE"       => { type => "one_of", choices => [ "on", "off" ], message => _('Invalid Input') },
		"ONLY_PROPOSED"      => { type => "one_of", choices => [ "on", "off" ], message => _('Invalid Input') },
		"PFS"                => { type => "one_of", choices => [ "on", "off" ], message => _('Invalid Input') },
		"DPD_DELAY"          => { type => "number", required => 1, message => _('Invalid Input for DPD Delay') },
		"DPD_TIMEOUT"        => { type => "number", required => 1, message => _('Invalid Input for DPD Timeout') },
		"INACTIVITY_TIMEOUT" => { type => "one_of", choices => [ keys %INACTIVITY_TIMEOUTS ], required => 1,
			message => _('Invalid Input for Inactivity Timeout') },
		"IKE_VERSION"        => { type => "one_of", choices => [ "ikev1", "ikev2" ], required => 1,
			message => _('Invalid Input') },
		"DPD_ACTION"         => { type => "one_of", choices => [ "none", "clear", "hold", "restart" ], required => 1,
			message => _('Invalid Input') },
		"START_ACTION"       => { type => "one_of", choices => [ "add", "route", "start" ], required => 1,
			message => _('Invalid Input') },
	);

	if ($cgiparams{'ACTION'} eq _('Save')) {
		($errormessage) = &UI::Validate::check(\%cgiparams, \@rules);
		goto ADVANCED_ERROR if ($errormessage);

		if ($cgiparams{'IKE_LIFETIME'} < 1 || $cgiparams{'IKE_LIFETIME'} > 24) {
			$errormessage = _('IKE lifetime should be between 1 and 24 hours.');
			&UI::Validate::mark("IKE_LIFETIME");
			goto ADVANCED_ERROR;
		}

		if ($cgiparams{'ESP_KEYLIFE'} < 1 || $cgiparams{'ESP_KEYLIFE'} > 24) {
			$errormessage = _('ESP keylife should be between 1 and 24 hours.');
			&UI::Validate::mark("ESP_KEYLIFE");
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
	my @ike_encryption = split('\|', $cgiparams{'IKE_ENCRYPTION'});
	my @ike_integrity  = split('\|', $cgiparams{'IKE_INTEGRITY'});
	my @ike_grouptype  = split('\|', $cgiparams{'IKE_GROUPTYPE'});
	my @esp_encryption = split('\|', $cgiparams{'ESP_ENCRYPTION'});
	my @esp_integrity  = split('\|', $cgiparams{'ESP_INTEGRITY'});
	my @esp_grouptype  = split('\|', $cgiparams{'ESP_GROUPTYPE'});

	&Header::showhttpheaders();
	&Header::openpage(_('IPsec'), 1, '');

	&Header::errorbox($errormessage);

	&Header::warningbox($warnmessage);

	&Header::openbox('100%', 'left', "@{[ _('Advanced') ]}");
	my $form = UI::Form->new(values => \%cgiparams, upload => 1, rules => \@rules, hidden => {
		"ADVANCED" => "yes",
		"KEY"      => $cgiparams{'KEY'},
	});

	print $form->start();

	# The algorithms that can be selected
	my @encryption = (
		[ "chacha20poly1305", "256 bit ChaCha20-Poly1305/128 bit ICV" ],
		[ "aes256gcm128",     "256 bit AES-GCM/128 bit ICV" ],
		[ "aes256gcm96",      "256 bit AES-GCM/96 bit ICV" ],
		[ "aes256gcm64",      "256 bit AES-GCM/64 bit ICV" ],
		[ "aes256",           "256 bit AES-CBC" ],
		[ "camellia256",      "256 bit Camellia-CBC" ],
		[ "aes192gcm128",     "192 bit AES-GCM/128 bit ICV" ],
		[ "aes192gcm96",      "192 bit AES-GCM/96 bit ICV" ],
		[ "aes192gcm64",      "192 bit AES-GCM/64 bit ICV" ],
		[ "aes192",           "192 bit AES-CBC" ],
		[ "camellia192",      "192 bit Camellia-CBC" ],
		[ "aes128gcm128",     "128 bit AES-GCM/128 bit ICV" ],
		[ "aes128gcm96",      "128 bit AES-GCM/96 bit ICV" ],
		[ "aes128gcm64",      "128 bit AES-GCM/64 bit ICV" ],
		[ "aes128",           "128 bit AES-CBC" ],
		[ "camellia128",      "128 bit Camellia-CBC" ],
		[ "3des",             "168 bit 3DES-EDE-CBC (" . _('Weak') . ")" ],
	);

	my @ike_integrity_options = (
		[ "sha2_512", "SHA2 512 bit" ],
		[ "sha2_384", "SHA2 384 bit" ],
		[ "sha2_256", "SHA2 256 bit" ],
		[ "aesxcbc",  "AES XCBC" ],
		[ "sha",      "SHA1 (" . _('Weak') . ")" ],
		[ "md5",      "MD5 (" . _('Broken') . ")" ],
	);

	my @esp_integrity_options = (
		[ "sha2_512", "SHA2 512 bit" ],
		[ "sha2_384", "SHA2 384 bit" ],
		[ "sha2_256", "SHA2 256 bit" ],
		[ "aesxcbc",  "AES XCBC" ],
		[ "sha1",     "SHA1 (" . _('Weak') . ")" ],
		[ "md5",      "MD5 (" . _('Broken') . ")" ],
	);

	my @grouptype = (
		[ "curve448-ke1_mlkem1024", "Curve 448 x ML-KEM 1024 (256 bit)" ],
		[ "x25519-ke1_mlkem1024", "Curve 25519 x ML-KEM 1024 (256 bit)" ],
		[ "x25519-ke1_mlkem768",  "Curve 25519 x ML-KEM 768 (192 bit)" ],
		[ "x25519-ke1_mlkem512",  "Curve 25519 x ML-KEM 512 (128 bit)" ],
		[ "curve448",             "Curve 448 (224 bit)" ],
		[ "curve25519",           "Curve 25519 (128 bit)" ],
		[ "e521",                 "ECP-521 (NIST)" ],
		[ "e512bp",               "ECP-512 (Brainpool)" ],
		[ "e384",                 "ECP-384 (NIST)" ],
		[ "e384bp",               "ECP-384 (Brainpool)" ],
		[ "e256",                 "ECP-256 (NIST)" ],
		[ "e256bp",               "ECP-256 (Brainpool)" ],
		[ "e224",                 "ECP-224 (NIST)" ],
		[ "e224bp",               "ECP-224 (Brainpool)" ],
		[ "e192",                 "ECP-192 (NIST)" ],
		[ "8192",                 "MODP-8192" ],
		[ "6144",                 "MODP-6144" ],
		[ "4096",                 "MODP-4096" ],
		[ "3072",                 "MODP-3072" ],
		[ "2048",                 "MODP-2048 (" . _('Weak') . ")" ],
		[ "1536",                 "MODP-1536 (" . _('Broken') . ")" ],
		[ "1024",                 "MODP-1024 (" . _('Broken') . ")" ],
		[ "768",                  "MODP-768 (" . _('Broken') . ")" ],
	);

	# ESP can do without a key exchange
	my @esp_grouptype_options = (@grouptype, [ "none", "- " . _('None', 'group type') . " -" ]);

	my ($ike, $esp) = $form->columns("IKE", "ESP");

	$ike->select("IKE_VERSION", _('Key Exchange:'), options => [
		[ "ikev2", "IKEv2" ],
		[ "ikev1", "IKEv1" ],
	]);

	$ike->select("IKE_ENCRYPTION", _('Encryption:'), options => \@encryption,
		selected => \@ike_encryption, multiple => 1, size => 6);
	$esp->select("ESP_ENCRYPTION", _('Encryption:'), options => \@encryption,
		selected => \@esp_encryption, multiple => 1, size => 6);

	$ike->select("IKE_INTEGRITY", _('Integrity:'), options => \@ike_integrity_options,
		selected => \@ike_integrity, multiple => 1, size => 6);
	$esp->select("ESP_INTEGRITY", _('Integrity:'), options => \@esp_integrity_options,
		selected => \@esp_integrity, multiple => 1, size => 6);

	$ike->text("IKE_LIFETIME", _('Lifetime:'), size => 5, mark_required => 1, help => _('Hours'));
	$esp->text("ESP_KEYLIFE", _('Lifetime:'), size => 5, mark_required => 1, help => _('Hours'));

	$ike->select("IKE_GROUPTYPE", _('Group Type:'), options => \@grouptype,
		selected => \@ike_grouptype, multiple => 1, size => 6);
	$esp->select("ESP_GROUPTYPE", _('Group Type:'), options => \@esp_grouptype_options,
		selected => \@esp_grouptype, multiple => 1, size => 6);

	$form->section(_('Dead Peer Detection'));

	$form->select("DPD_ACTION", _('Dead Peer Detection Action:'), options => [
		[ "none",    "- " . _('Disabled') . " -" ],
		[ "clear",   "clear" ],
		[ "hold",    "hold" ],
		[ "restart", "restart" ],
	]);

	$form->text("DPD_TIMEOUT", _('Timeout:'), size => 5, mark_required => 1);
	$form->text("DPD_DELAY", _('Delay:'), size => 5, mark_required => 1);

	$form->section(_('Starting the Connection'));

	$form->select("START_ACTION", _('Start Action'), options => [
		[ "route", _('On Demand') ],
		[ "start", _('Always On') ],
		[ "add",   _('Wait for Connection Initiation') ],
	]);

	$form->select("INACTIVITY_TIMEOUT", _('Inactivity Timeout'), options => [
		map { [ $_, $INACTIVITY_TIMEOUTS{$_} ] } sort { $a <=> $b } keys %INACTIVITY_TIMEOUTS
	], help => _('The connection is closed after this time without any traffic.'));

	$form->section(_('Options'));

	$form->checkbox("ONLY_PROPOSED", undef, label_after => "IKE+ESP: " . _('Use only proposed settings.'));
	$form->checkbox("PFS", undef, label_after => _('Perfect Forward Secrecy (PFS)'));
	$form->checkbox("COMPRESSION", undef, label_after => _('Negotiate Payload Compression'));
	$form->checkbox("FORCE_MOBIKE", undef, label_after => _('Force Using MOBIKE (only IKEv2)'));

	$form->row(undef, &Header::required() . " " . &Header::escape(_('Required Field')));

	$form->submit(_('Save'));
	$form->submit(_('Cancel'), formnovalidate => 1);

	print $form->fields() . $form->end();

	&Header::closebox();
	&Header::closepage();
	exit(0);

	ADVANCED_END:
}

###
### Default status page
###
	my %submitted = %cgiparams;

	%cgiparams = ();
	%cahash = ();
	%confighash = ();
	&General::readhash("${General::swroot}/vpn/settings", \%cgiparams);
	&General::readhasharray("${General::swroot}/vpn/caconfig", \%cahash);
	&General::readhasharray("${General::swroot}/vpn/config", \%confighash);
	$cgiparams{'CA_NAME'} = '';

	# After an error show what has been entered and not what has been stored
	if ($errormessage) {
		if ($submitted{'ACTION'} eq _('Save') && $submitted{'TYPE'} eq '' && $submitted{'KEY'} eq '') {
			$cgiparams{$_} = $submitted{$_} foreach ('ENABLED', 'RW_ENDPOINT', 'RW_NET');

		} elsif ($submitted{'ACTION'} eq _('Upload CA Certificate')) {
			$cgiparams{'CA_NAME'} = $submitted{'CA_NAME'};
		}
	}

	my @status = &General::system_output("/usr/local/bin/ipsecctrl", "I");

	&Header::showhttpheaders();
	&Header::openpage(_('IPsec'), 1, '');

	&Header::errorbox($errormessage);

	if ($warnmessage) {
		&Header::warningbox("$warnmessage<br>" . _('This might lead to firewall rules which are applied to networks for which they are not intended to be.'));
		print UI::Form::button_bar({ label => _('OK') });
		&Header::closepage();
		exit 0;
	}

	&Header::openbox('100%', 'left', _('Global Settings'));

	my $form = UI::Form->new(values => \%cgiparams);

	$form->checkbox("ENABLED", _('Enabled:'));
	$form->text("RW_ENDPOINT", _('Host-to-Net Endpoint:'));
	$form->text("RW_NET", _('Host-to-Net Virtual Private Network (RoadWarrior):'));

	$form->submit(_('Save'));

	print $form->render();

	&Header::closebox();

	&Header::openbox('100%', 'left', _('Connection Status and -Control'));

	my $table = UI::Table->new(
		columns => [
			{ title => _('Name'), row_header => 1 },
			{ title => _('Type'), align => "center" },
			{ title => _('Common Name') },
			{ title => _('Remark'), align => "center" },
			{ title => _('Status'), align => "center" },
		],
		legend => 0,
	);

	my %types = (
		'host' => _('Host'),
		'net'  => _('Net'),
	);
	my %auths = (
		'psk'  => _('PSK'),
		'cert' => _('Certificate'),
	);
	foreach my $key (sort { ncmp ($confighash{$a}[1],$confighash{$b}[1]) } keys %confighash) {
	my $commonname = "";

	if ($confighash{$key}[2] eq '%auth-dn') {
		$commonname = $confighash{$key}[9];
	} elsif ($confighash{$key}[4] eq 'cert') {
		$commonname = $confighash{$key}[2];
	}

	my $col1="status is-disconnected";
	my $active = _('DISCONNECTED');
	if ($confighash{$key}[33] eq "add") {
		$col1="status is-connecting";
		$active = _('WAITING');
	}
	foreach my $line (@status) {
		if (($line =~ /\"$confighash{$key}[1]\".*IPsec SA established/) ||
		($line =~ /$confighash{$key}[1]\{.*INSTALLED/)) {
			$col1="status is-connected";
			$active = _('CONNECTED');
			last;
		} elsif ($line =~ /$confighash{$key}[1]\[.*CONNECTING/) {
			$col1="status is-connecting";
			$active = _('CONNECTING');
		} elsif ($line =~ /$confighash{$key}[1]\{.*ROUTED/) {
			$col1="status is-connecting";
			$active = _('ON-DEMAND');
		}
	}
	# move to blue if really down
	if ($confighash{$key}[0] eq 'off' && $col1 eq "status is-disconnected" ) {
		$col1="status is-disabled";
		$active = _('DISCONNECTED');
	}
	# Link to the graph of this connection
	my $graph = &Graphs::icon("IPsecThroughput", $confighash{$key}[1]);

	my @actions = (
		$graph ? { html => $graph } : undef,
		{ action => _('Restart'), image => "reload", hidden => { KEY => $key } },
	);

	if (($confighash{$key}[4] eq 'cert') && ($confighash{$key}[2] ne '%auth-dn')) {
		push(@actions, { action => _('Show File'), image => "info", title => _('Show File'), hidden => { KEY => $key } });
	} else {
		push(@actions, undef);
	}

	if ($confighash{$key}[4] eq 'cert' && -f "${General::swroot}/certs/$confighash{$key}[1].p12") {
		push(@actions, { action => _('Download PKCS12 File'), image => "save", hidden => { KEY => $key } });
	} elsif (($confighash{$key}[4] eq 'cert') && ($confighash{$key}[2] ne '%auth-dn')) {
		push(@actions, { action => _('Download File'), image => "save", hidden => { KEY => $key } });
	} else {
		push(@actions, undef);
	}

	# Apple Profile
	if ($confighash{$key}[3] eq 'host') {
		push(@actions, { action => _('Download Apple Configuration Profile'), image => "apple", hidden => { KEY => $key } });
	} else {
		push(@actions, undef);
	}

	push(@actions,
		{ action => _('Enable or Disable'), image => ($confighash{$key}[0] eq 'on') ? "on" : "off", title => _('Enable or Disable'), hidden => { KEY => $key } },
		{ action => _('Edit'),   image => "edit",   hidden => { KEY => $key } },
		{ action => _('Remove'), image => "remove", hidden => { KEY => $key } },
	);

	$table->add_row([
		$confighash{$key}[1],
		"$types{$confighash{$key}[3]} ($auths{$confighash{$key}[4]}) $confighash{$key}[29]",
		$commonname,
		$confighash{$key}[25],
		{ text => $active, class => $col1 },
	], actions => \@actions);
	}

	print $table->render();

	# If the config file contains entries, print Key to action icons
	if ($table->rows()) {
		print &Header::legend(
			"on",
			"off",
			[ "info", _('Show File') ],
			[ "save", _('Download File') ],
			"edit",
			"remove",
			[ "reload", _('Restart') ],
			[ "monitor", _('Show Graph') ],
		);
	}

	print UI::Form::button_bar(
		{ label => _('Add') },
	);

	&Header::closebox();

	&Header::openbox('100%', 'left', _('Certificate Authorities and -Keys'));

	my $table = UI::Table->new(
		columns => [
			{ title => _('Name'), row_header => 1 },
			{ title => _('Subject') },
		],
		legend => 0,
	);

	if (-f "${General::swroot}/ca/cacert.pem") {
		my $casubject = getsubjectfromcert ("${General::swroot}/ca/cacert.pem");

		$table->add_row([ _('Root Certificate'), $casubject ], actions => [
			{ action => _('Show Root Certificate'), image => "info", title => _('Show Root Certificate') },
			{ action => _('Download Root Certificate'), image => "save" },
		]);
	} else {
		# display rootcert generation buttons
		$table->add_row([ _('Root Certificate:'), { html => _('<strong>Not</strong> present') } ]);
	}

	if (-f "${General::swroot}/certs/hostcert.pem") {
		my $hostsubject = getsubjectfromcert ("${General::swroot}/certs/hostcert.pem");

		$table->add_row([ _('Host Certificate'), $hostsubject ], actions => [
			{ action => _('Show Host Certificate'), image => "info", title => _('Show Host Certificate') },
			{ action => _('Download Host Certificate'), image => "save" },
			{ action => _('Renew Host Certificate'), image => "reload" },
		]);
	} else {
		# Nothing
		$table->add_row([ _('Host Certificate:'), { html => _('<strong>Not</strong> present') } ]);
	}

	foreach my $key (keys %cahash) {
		$table->add_row([ $cahash{$key}[0], $cahash{$key}[1] ], actions => [
			{ action => _('Show CA Certificate'), image => "info", title => _('Show CA Certificate'), hidden => { KEY => $key } },
			{ action => _('Download CA Certificate'), image => "save", hidden => { KEY => $key } },
			{ action => _('Remove CA Certificate'), image => "remove", title => _('Remove CA Certificate'), hidden => { KEY => $key } },
		]);
	}

	print $table->render();

	# If the file contains entries, print Key to action icons
	if ( -f "${General::swroot}/ca/cacert.pem") {
		print &Header::legend(
			[ "info", _('Show File') ],
			[ "save", _('Download File') ],
		);
	}
	print "<hr />\n";

	my $form = UI::Form->new(values => \%cgiparams, upload => 1, rules => \@CA_RULES);

	unless (-f "${General::swroot}/ca/cacert.pem") {
		$form->row(undef, $form->button(_('Generate Root/Host Certificates'), formnovalidate => 1));
	}

	$form->group(_('CA Name:'), [
		{ type => "text", name => "CA_NAME", size => 15 },
		{ type => "file", name => "FH", value => undef },
		{ type => "submit", label => _('Upload CA Certificate') },
	], mark_required => 1);

	$form->row(undef, &Header::escape(_('Resetting the X509 remove the root CA, the host certificate and all certificate based connections.')) . ": "
		. $form->button(_('Remove x509'), formnovalidate => 1));

	print $form->render();
	&Header::closebox();
	&Header::closepage();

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

	return &General::uniq(@algos);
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
	my @opt = ("x509", "-x509toreq", "-copy_extensions", "copyall");
	push(@opt, "-signkey", "${General::swroot}/certs/hostkey.pem");
	push(@opt, "-in", "${General::swroot}/certs/hostcert.pem");
	push(@opt, "-out", "${General::swroot}/certs/hostreq.pem");
	$errormessage = &callssl(@opt);

	# Revoke the old certificate
	if (!$errormessage) {
		&General::log("charon", "Revoking the old host cert...");

		my @opt = ("ca", "-revoke", "${General::swroot}/certs/hostcert.pem");
		$errormessage = &callssl(@opt);
	}

	# Sign the host certificate request
	if (!$errormessage) {
		&General::log("charon", "Self signing host cert...");

		my @opt = ("ca", "-md", "sha256", "-days", "825");
		push(@opt, "-batch", "-notext");
		push(@opt, "-in", "${General::swroot}/certs/hostreq.pem");
		push(@opt, "-out", "${General::swroot}/certs/hostcert.pem");
		$errormessage = &callssl(@opt);

		unlink ("${General::swroot}/certs/hostreq.pem"); #no more needed
	}

	# Reload the new certificate
	if (!$errormessage) {
		&General::system('/usr/local/bin/ipsecctrl', 'R');
	}

	return $errormessage;
}
