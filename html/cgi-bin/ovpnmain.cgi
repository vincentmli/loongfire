#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2007-2023  IPFire Team  <info@ipfire.org>                     #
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
use Archive::Zip qw(:ERROR_CODES :CONSTANTS);
use CGI;
use CGI qw/:standard/;
use Date::Parse;
use File::Copy;
use File::Temp qw/ tempfile tempdir /;
use Imager::QRCode;
use MIME::Base32;
use MIME::Base64;
use Net::DNS;
use Net::Ping;
use Sort::Naturally;
use URI::Encode qw(uri_encode uri_decode);;

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/header.pl";
require "${General::swroot}/countries.pl";
require "${General::swroot}/location-functions.pl";
require "${General::swroot}/ovpn-functions.pl";

use UI::Form;
use UI::Table;
use UI::Validate;

# enable only the following on debugging purpose
#use warnings;
#use CGI::Carp 'fatalsToBrowser';

my %mainsettings = ();
&General::readhash("${General::swroot}/main/settings", \%mainsettings);

# Supported ciphers for NCP
my @SUPPORTED_CIPHERS = (
	"AES-256-GCM",
	"AES-128-GCM",
	"AES-256-CBC",
	"AES-128-CBC",
	"CHACHA20-POLY1305",
);

my @LEGACY_CIPHERS = (
	"BF-CBC",
	"CAST5-CBC",
	"DES-CBC",
	"DESX-CBC",
	"SEED-CBC",
);

my @LEGACY_AUTHS = (
	"whirlpool",
);

# Ciphers that can be selected as fallback cipher or for N2N connections
my @SELECTABLE_CIPHERS = (
	"AES-256-GCM",
	"AES-192-GCM",
	"AES-128-GCM",
	"CAMELLIA-256-CBC",
	"CAMELLIA-192-CBC",
	"CAMELLIA-128-CBC",
	"AES-256-CBC",
	"AES-192-CBC",
	"AES-128-CBC",
	"SEED-CBC",
	"DES-EDE3-CBC",
	"DESX-CBC",
	"DES-EDE-CBC",
	"BF-CBC",
	"CAST5-CBC",
);

# Hash algorithms that can be selected
my @SELECTABLE_AUTHS = (
	"whirlpool",
	"SHA512",
	"SHA384",
	"SHA256",
	"SHA1",
);

# The rules for the main settings
my @SETTINGS_RULES = (
	# The server needs an address when it is enabled
	"VPN_IP"       => { type => "ip_address_or_fqdn", required => 1, message => _('Invalid input for hostname.'),
		when => sub { ($_[0]->{'ENABLED'} // "") eq "on" } },
	"ENABLED"      => { type => "one_of", choices => [ "on", "off" ], message => _('Invalid Input') },
	"DOVPN_SUBNET" => { type => "subnet", required => 1, message => _('OpenVPN subnet is invalid.') },
);

# The rules to upload a CA certificate
my @UPLOADCA_RULES = (
	"CA_NAME" => { type => "pattern", pattern => '[a-zA-Z0-9]+', required => 1,
		message => _('Name must only contain characters.') },
);

# The rules for all connections
my @CONNECTION_RULES = (
	"TYPE"      => { type => "one_of", choices => [ "host", "net" ], required => 1,
		message => _('Connection type is invalid.') },
	# Letters and numbers, and dashes and underscores to group connections. The name is used
	# in file names, so it must not start with a dash.
	"NAME"      => { type => "pattern", pattern => '[a-zA-Z0-9][a-zA-Z0-9_\-]*', required => 1,
		message => _('Name must only contain characters.') },
	"ENABLED"   => { type => "one_of", choices => [ "on", "off" ], message => _('Invalid Input') },
	"RG"        => { type => "one_of", choices => [ "on", "off" ], message => _('Invalid Input') },
	"OTP_STATE" => { type => "one_of", choices => [ "on", "off" ], message => _('Invalid Input') },
	# These are not submitted for every connection (host connections do not have them,
	# and the hash is not submitted when a GCM cipher has been selected)
	"DCIPHER"   => { type => "one_of", choices => \@SELECTABLE_CIPHERS, message => _('Unknown Cipher Selected') },
	"DAUTH"     => { type => "one_of", choices => \@SELECTABLE_AUTHS, message => _('Invalid Input') },
);

# The rules for the settings of N2N connections
my @N2N_RULES = (
	# The name is used in paths
	"NAME"          => { type => "pattern", pattern => '[a-zA-Z0-9][a-zA-Z0-9_\-]*', required => 1,
		message => _('Name must only contain characters.') },
	"SIDE"          => { type => "one_of", choices => [ "server", "client" ], required => 1,
		message => _('Invalid Input') },
	"PROTOCOL"      => { type => "one_of", choices => [ "udp", "tcp" ], required => 1,
		message => _('Invalid Input') },
	"LOCAL_SUBNET"  => { type => "subnet", required => 1, message => _('Local subnet is invalid.') },
	"REMOTE_SUBNET" => { type => "subnet", required => 1, message => _('Remote subnet is invalid.') },
	"OVPN_SUBNET"   => { type => "subnet", required => 1,
		message => _('Invalid IP address. Format: 192.168.0.0/24 or 192.168.0.0/255.255.255.0.') },
	"DEST_PORT"     => { type => "port", required => 1,
		message => _('Invalid port. Must be a valid port number.') },
	"MTU"           => { type => "number", message => _('Invalid MTU') },
	"FRAGMENT"      => { type => "number", message => _('Invalid Input') },
	"MSSFIX"        => { type => "one_of", choices => [ "on", "off" ], message => _('Invalid Input') },
	"COMPLZO"       => { type => "one_of", choices => [ "on", "off" ], message => _('Invalid Input') },
	"DCIPHER"       => { type => "one_of", choices => \@SELECTABLE_CIPHERS, required => 1,
		message => _('Unknown Cipher Selected') },
	# The hash algorithm is not submitted when a GCM cipher is selected
	"DAUTH"         => { type => "one_of", choices => \@SELECTABLE_AUTHS, message => _('Invalid Input') },
);

# The rules for static IP address pools
my @CCD_RULES = (
	"name" => { type => "pattern", pattern => '[a-zA-Z0-9 -]{1,63}', required => 1,
		message => _('Invalid name. Allowed characters are A-Z, a-z, dash and space.') },
);

# The rules for the advanced settings
my @ADVANCED_RULES = (
	# We must have at least one cipher selected
	"DATACIPHERS"      => { type => "one_of", choices => \@SUPPORTED_CIPHERS, list_no_empty => qr/\|/, required => 1,
		empty_message => _('No Cipher Selected'), message => _('Unknown Cipher Selected') },
	"DCIPHER"          => { type => "one_of", choices => \@SELECTABLE_CIPHERS,
		message => _('Unknown Cipher Selected') },
	"DAUTH"            => { type => "one_of", choices => \@SELECTABLE_AUTHS, required => 1,
		message => _('Invalid Input') },
	"DPROTOCOL"        => { type => "one_of", choices => [ "udp", "tcp" ], required => 1,
		message => _('Invalid Input') },
	"TLSAUTH"          => { type => "one_of", choices => [ "on", "off" ], message => _('Invalid Input') },
	"REDIRECT_GW_DEF1" => { type => "one_of", choices => [ "on", "off" ], message => _('Invalid Input') },
	"DDEST_PORT"       => { type => "port", required => 1,
		message => _('Invalid port. Must be a valid port number.') },
	"DMTU"             => { type => "number", min => 1280, required => 1, message => _('Invalid MTU') },
	"FRAGMENT"         => { type => "number", message => "Incorrect value, please insert only numbers." },
	"MAX_CLIENTS"      => { type => "number", min => 1, max => 1024, required => 1,
		message => _('Invalid input for Max Clients. The maximum of 1024 clients has been exceeded') },
);

# Translations for the cipher selection
my %CIPHERS = (
	# AES
	"AES-256-GCM" => _('AES - GCM Mode - 256 Bit'),
	"AES-128-GCM" => _('AES - GCM Mode - 128 Bit'),
	"AES-256-CBC" => _('AES - CBC Mode - 256 Bit'),
	"AES-128-CBC" => _('AES - CBC Mode - 128 Bit'),

	# ChaCha20-Poly1305
	"CHACHA20-POLY1305" => _('ChaCha20-Poly1305'),
);

# Use the precomputed DH paramter from RFC7919
my $DHPARAM = "/etc/ssl/ffdhe4096.pem";

my $RW_PID    = "/var/run/openvpn-rw.pid";
my $RW_STATUS = "/var/run/openvpn-rw.log";

###
### Initialize variables
###
my %ccdconfhash=();
my %ccdroutehash=();
my %ccdroute2hash=();
my %vpnsettings=();
my %confighash=();
my %cahash=();
my %cgiparams = ();
my $warnmessage = '';
my $errormessage = '';
my %settings=();
my %main_values = ();
my $routes_push_file = "${General::swroot}/ovpn/routes_push";
my $confighost="${General::swroot}/fwhosts/customhosts";
my $configgrp="${General::swroot}/fwhosts/customgroups";
my $customnet="${General::swroot}/fwhosts/customnetworks";
my $name;
my $col="";

# Load the configuration (once)
&General::readhash("${General::swroot}/ovpn/settings", \%vpnsettings);
&read_routepushfile(\%vpnsettings);


# Configure any defaults
&General::set_defaults(\%vpnsettings, {
	# The RW Server is disabled by default
	"ENABLED"      => "off",
	"VPN_IP"       => "$mainsettings{'HOSTNAME'}.$mainsettings{'DOMAINNAME'}",
	"DOVPN_SUBNET" => sprintf("10.%d.%d.0/24", rand(256), rand(256)),

	# Cryptographic Settings
	"DATACIPHERS"  => "AES-256-GCM|AES-128-GCM|CHACHA20-POLY1305",
	"DAUTH"        => "SHA512",
	"DCIPHER"      => "", # no fallback cipher

	# Advanced Settings
	"DPROTOCOL"    => "udp",
	"DDEST_PORT"   => 1194,
	"DMTU"         => 1420,
	"MAX_CLIENTS"  => 100,
	"MSSFIX"       => "off",
	"TLSAUTH"      => "on",
});

# Load CGI parameters
&Header::getcgihash(\%cgiparams, {'wantfile' => 1, 'filevar' => 'FH'});

###
### Useful functions
###
sub iscertlegacy
{
	my $file=$_[0];
	my @openssl_cmd = ("/usr/bin/openssl", "pkcs12", "-info", "-nodes",
	"-in", "$file.p12", "-noout", "-passin", "pass:");
	my $ret;

	# Execute the openssl command.
	$ret = &General::safe_system(@openssl_cmd);

	# Early exit if the openssl return code is zero and we do not have a
	# lecacy certificate.
	return 0 if ($ret eq "0");

	# In case we got an return code of one, retry with enabled legacy option.
	#
	# Add option to enable legacy ciphers to the openssl command.
	push(@openssl_cmd, "-legacy");

	# Re-execute the openssl command with legacy option.
	$ret = &General::safe_system(@openssl_cmd);

	# Exit and return 1 if the return code of the openssl command is zero
	# with enabled legay option, which indicates a legacy certificate.
	return 1 if ($ret eq "0");

	# If we got here, the openssl command was not able to detect
	# which kind of certificate is used.
	return undef;
}

sub is_cert_rfc3280_compliant($) {
	my $path = shift;

	my @output = &General::system_output("/usr/bin/openssl", "x509", "-text", "-in", $path);

	return grep(/TLS Web Server Authentication/, @output);
}

sub deletebackupcert
{
	my ($hexvalue) = &General::read_file("${General::swroot}/ovpn/certs/serial.old");

	if (defined $hexvalue) {
		unlink ("${General::swroot}/ovpn/certs/$hexvalue.pem");
	}
}

# Writes the OpenVPN RW server settings and ensures that some values are set
sub writesettings() {
	# Initialize TLSAUTH
	if ($vpnsettings{"TLSAUTH"} eq "") {
		$vpnsettings{"TLSAUTH"} = "off";
	}

	# Initialize MSSFIX
	if ($vpnsettings{"MSSFIX"} eq "") {
		$vpnsettings{"MSSFIX"} = "off";
	}

	&General::writehash("${General::swroot}/ovpn/settings", \%vpnsettings);
}

sub writeserverconf {
	# Do we require the OpenSSL Legacy Provider?
	my $requires_legacy_provider = 0;

    my @content = ();
    push(@content, "#OpenVPN Server conf\n");
    push(@content, "\n");
    push(@content, "daemon openvpnserver\n");
    push(@content, "writepid $RW_PID\n");
    push(@content, "#DAN prepare OpenVPN for listening on blue and orange\n");
    push(@content, ";local $vpnsettings{'VPN_IP'}\n");
    push(@content, "dev tun\n");
    push(@content, "proto $vpnsettings{'DPROTOCOL'}\n");
    push(@content, "port $vpnsettings{'DDEST_PORT'}\n");

    # Enable multihoming when running in UDP mode to send reply packets
    # from the same IP address that the client was talking to.
    if ($vpnsettings{'DPROTOCOL'} eq 'udp') {
      push(@content, "multihome\n");
    }

    push(@content, "script-security 3\n");
    push(@content, "ifconfig-pool-persist /var/ipfire/ovpn/ovpn-leases.db 3600\n");
    push(@content, "client-config-dir /var/ipfire/ovpn/ccd\n");
    push(@content, "tls-server\n");
    push(@content, "ca ${General::swroot}/ovpn/ca/cacert.pem\n");
    push(@content, "cert ${General::swroot}/ovpn/certs/servercert.pem\n");
    push(@content, "key ${General::swroot}/ovpn/certs/serverkey.pem\n");
    push(@content, "dh $DHPARAM\n");

	# Enable subnet topology
	push(@content, "# Topology\n");
	push(@content, "topology subnet\n\n");

    my $netaddress = &Network::get_netaddress($vpnsettings{'DOVPN_SUBNET'});
    my $subnetmask = &Network::get_netmask($vpnsettings{'DOVPN_SUBNET'});

    push(@content, "server $netaddress $subnetmask\n");

    # Set the MTU and push it to the clients
    push(@content, "tun-mtu $vpnsettings{'DMTU'}\n");
    push(@content, "push \"tun-mtu $vpnsettings{'DMTU'}\"\n");

	# Write custom routes
    if ($vpnsettings{'ROUTES_PUSH'} ne '') {
		my @routes = split(/\|/, $vpnsettings{'ROUTES_PUSH'});

		foreach my $route (@routes) {
			my $netaddr = &Network::get_netaddress($route);
			my $netmask = &Network::get_netmask($route);

			if (defined($netaddr) && defined($netmask)) {
				push(@content, "push \"route ${netaddr} ${netmask}\"\n");
			}
		}
	}

	my %ccdconfhash=();
	&General::readhasharray("${General::swroot}/ovpn/ccd.conf", \%ccdconfhash);
	foreach my $key (keys %ccdconfhash) {
		my $a=$ccdconfhash{$key}[1];
		my ($b,$c) = split (/\//, $a);
		push(@content, "route $b ".&Network::convert_prefix2netmask($c)."\n");
	}
	my %ccdroutehash=();
	&General::readhasharray("${General::swroot}/ovpn/ccdroute", \%ccdroutehash);
	foreach my $key (keys %ccdroutehash) {
		foreach my $i ( 1 .. $#{$ccdroutehash{$key}}){
			my ($a,$b)=split (/\//,$ccdroutehash{$key}[$i]);
			push(@content, "route $a $b\n");
		}
	}

    if ($vpnsettings{MSSFIX} eq 'on') {
		push(@content, "mssfix\n");
    } else {
		push(@content, "mssfix 0\n");
    }
    if ($vpnsettings{FRAGMENT} ne '' && $vpnsettings{'DPROTOCOL'} ne 'tcp') {
		push(@content, "fragment $vpnsettings{'FRAGMENT'}\n");
    }

	# Regularly send keep-alive packets
	push(@content, "keepalive 10 60\n");

    push(@content, "status-version 3\n");
    push(@content, "status $RW_STATUS 30\n");

	# Cryptography
	if ($vpnsettings{'DATACIPHERS'} ne '') {
		push(@content, "data-ciphers " . $vpnsettings{'DATACIPHERS'} =~ s/\|/:/gr . "\n");
	}

	# Enable fallback cipher?
	if ($vpnsettings{'DCIPHER'} ne '') {
		if (&General::is_one_of($vpnsettings{'DCIPHER'}, @LEGACY_CIPHERS)) {
			$requires_legacy_provider++;
		}

	    push(@content, "data-ciphers-fallback $vpnsettings{'DCIPHER'}\n");
	}

	push(@content, "auth $vpnsettings{'DAUTH'}\n");

	if (&General::is_one_of($vpnsettings{'DAUTH'}, @LEGACY_AUTHS)) {
		$requires_legacy_provider++;
	}

    # Set TLSv2 as minimum
    push(@content, "tls-version-min 1.2\n");

    if ($vpnsettings{'TLSAUTH'} eq 'on') {
	push(@content, "tls-auth ${General::swroot}/ovpn/certs/ta.key\n");
    }

	# Compression
	# Use migration to support clients that have compression enabled, but disable
	# compression for everybody else.
	push(@content, "compress migrate\n");

    if ($vpnsettings{REDIRECT_GW_DEF1} eq 'on') {
        push(@content, "push \"redirect-gateway def1\"\n");
    }
    if ($vpnsettings{DHCP_DOMAIN} ne '') {
        push(@content, "push \"dhcp-option DOMAIN $vpnsettings{DHCP_DOMAIN}\"\n");
    }

    my @dns_servers = split(/\|/, $vpnsettings{'DHCP_DNS'});

    # Write DNS servers
    foreach my $dns_server (@dns_servers) {
        push(@content, "push \"dhcp-option DNS $dns_server\"\n");
    }

    my @wins_servers = split(/\|/, $vpnsettings{'DHCP_WINS'});

    # Write WINS servers
    foreach my $wins_server (@wins_servers) {
        push(@content, "push \"dhcp-option WINS $wins_server\"\n");
    }

    if ($vpnsettings{MAX_CLIENTS} eq '') {
	push(@content, "max-clients 100\n");
    }
    if ($vpnsettings{MAX_CLIENTS} ne '') {
	push(@content, "max-clients $vpnsettings{MAX_CLIENTS}\n");
    }
    push(@content, "tls-verify /usr/lib/openvpn/verify\n");
    push(@content, "crl-verify /var/ipfire/ovpn/crls/cacrl.pem\n");
    push(@content, "auth-user-pass-optional\n");
    push(@content, "reneg-sec 86400\n");
    push(@content, "user nobody\n");
    push(@content, "group nobody\n");
    push(@content, "persist-tun\n");
	push(@content, "verb 3\n");

    push(@content, "# Log clients connecting/disconnecting\n");
    push(@content, "client-connect \"/usr/sbin/openvpn-metrics client-connect\"\n");
    push(@content, "client-disconnect \"/usr/sbin/openvpn-metrics client-disconnect\"\n");
    push(@content, "\n");

    push(@content, "# Enable Management Socket\n");
    push(@content, "management /var/run/openvpn.sock unix\n");
    push(@content, "management-client-auth\n");

	# Enable the legacy provider
	if ($requires_legacy_provider > 0) {
		push(@content, "providers legacy default\n");
	}

	# Send clients a message when the server is being shut down
	push(@content, "explicit-exit-notify\n");

    &General::write_file("${General::swroot}/ovpn/server.conf", @content)
        or die "Unable to open ${General::swroot}/ovpn/server.conf: $!";

	# Rewrite all CCD configurations
	&write_ccd_configs();
}

# Validates all settings of a N2N connection that are written into its configuration
# file and returns an error message (or an empty string if everything is valid)
sub validate_n2n_settings() {
	my $error = (&UI::Validate::check(\%cgiparams, \@N2N_RULES))[0];
	return $error if (defined $error);

	# An existing connection cannot be renamed and a new one must not overwrite another one
	my %conns = ();
	&General::readhasharray("${General::swroot}/ovpn/ovpnconfig", \%conns);

	if ($cgiparams{'KEY'}) {
		if (!$conns{$cgiparams{'KEY'}} || $conns{$cgiparams{'KEY'}}[1] ne $cgiparams{'NAME'}) {
			return _('Invalid key.');
		}
	} elsif (grep { $conns{$_}[1] eq $cgiparams{'NAME'} } keys %conns) {
		return _('A connection with this name already exists.');
	}

	# Remote Host
	if ($cgiparams{'REMOTE'} ne '') {
		unless (&Network::check_ip_address($cgiparams{'REMOTE'}) ||
				(&Network::check_fqdn($cgiparams{'REMOTE'}) && $cgiparams{'REMOTE'} !~ /[\r\n]/)) {
			return _('Invalid input for remote host/ip.');
		}
	}

	return "";
}

sub delccdnet($) {
	my $name = shift;

	my %conns = ();
	my %subnets = ();

	# Load all connections
	&General::readhasharray("${General::swroot}/ovpn/ovpnconfig", \%conns);

	# Check if the subnet is in use
	foreach my $key (keys %conns) {
		if ($conns{$key}[32] eq $name) {
			return _('You are not able to delete this network, while it still contains clients.');
		}
	}

	# Load all subnets
	&General::readhasharray("${General::swroot}/ovpn/ccd.conf", \%subnets);

	# Remove the subnet
	foreach my $key (keys %subnets) {
			if ($subnets{$key}[0] eq $name){
				delete $subnets{$key};
			}
	}

	# Write the subnets back
	&General::writehasharray("${General::swroot}/ovpn/ccd.conf", \%subnets);

	# Update the server configuration to remove routes
	&writeserverconf();
}

# Returns the network with the matching name
sub get_cdd_network($) {
	my $name = shift;
	my %subnets = ();

	# Load all subnets
	&General::readhasharray("${General::swroot}/ovpn/ccd.conf", \%subnets);

	# Find the matching subnet
	foreach my $key (keys %subnets) {
		if ($subnets{$key}[0] eq $name) {
			return $subnets{$key}[1];
		}
	}

	return undef;
}

sub addccdnet($$) {
	my $name = shift;
	my $network = shift;

	my %ccdconfhash = ();

	# Fetch the network address & prefix
	my $address = &Network::get_netaddress($network);
	my $prefix  = &Network::get_prefix($network);

	# If we could not decode the subnet, it must be invalid
	if (!defined $address || !defined $prefix) {
		&UI::Validate::mark("subnet");
		return _('Invalid IP address. Format: 192.168.0.0/24 or 192.168.0.0/255.255.255.0.');

	# If the network is smaller than /30, there is no point in using it
	} elsif ($prefix > 30) {
		&UI::Validate::mark("subnet");
		return _('Invalid IP address. Format: 192.168.0.0/24 or 192.168.0.0/255.255.255.0.');
	}

	# Read the configuration
	&General::readhasharray("${General::swroot}/ovpn/ccd.conf", \%ccdconfhash);

	# Create a new entry
	my $key = &General::findhasharraykey(\%ccdconfhash);

	# Store name
	$ccdconfhash{$key}[0] = $name;
	$ccdconfhash{$key}[1] = "$address/$prefix";

	# Write the hash back
	&General::writehasharray("${General::swroot}/ovpn/ccd.conf", \%ccdconfhash);

	# Update the server configuration to add routes
	&writeserverconf();
}

sub modccdnet($$) {
	my $subnet  = shift;
	my $newname = shift;
	my $oldname;

	my %ccdconfhash=();
	my %conns=();

	# Load all subnets
	&General::readhasharray("${General::swroot}/ovpn/ccd.conf", \%ccdconfhash);

	# Check if the name already exists
	foreach my $key (keys %ccdconfhash) {
		if ($ccdconfhash{$key}[0] eq $newname) {
			&UI::Validate::mark("name");
			return _('Network already exists.');
		}
	}

	# Update!
	foreach my $key (keys %ccdconfhash) {
		if ($ccdconfhash{$key}[1] eq $subnet) {
			$oldname = $ccdconfhash{$key}[0];
			$ccdconfhash{$key}[0] = $newname;
			last;
		}
	}

	# Load all configurations
	&General::readhasharray("${General::swroot}/ovpn/ovpnconfig", \%conns);

	# Update all matching connections
	foreach my $key (keys %conns) {
		if ($conns{$key}[32] eq $oldname) {
			$conns{$key}[32] = $newname;
		}
	}

	# Write back the configuration
	&General::writehasharray("${General::swroot}/ovpn/ccd.conf", \%ccdconfhash);
	&General::writehasharray("${General::swroot}/ovpn/ovpnconfig", \%conns);
}

sub get_ccd_client_routes($) {
	my $name = shift;

	my %client_routes = ();
	my @routes = ();

	# Load all client routes
	&General::readhasharray("${General::swroot}/ovpn/ccdroute", \%client_routes);

	foreach my $key (keys %client_routes) {
		if ($client_routes{$key}[0] eq $name) {
			push(@routes, @{$client_routes{$key}}[1 .. $#{$client_routes{$key}}]);
		}
	}

	return @routes;
}

sub get_ccd_server_routes($) {
	my $name = shift;

	my %server_routes = ();
	my @routes = ();

	# Load all server routes
	&General::readhasharray("${General::swroot}/ovpn/ccdroute2", \%server_routes);

	foreach my $key (keys %server_routes) {
		if ($server_routes{$key}[0] eq $name) {
			push(@routes, @{$server_routes{$key}}[1 .. $#{$server_routes{$key}}]);
		}
	}

	return @routes;
}

# This function rewrites all CCD configuration files upon change
sub write_ccd_configs() {
	my %conns = ();

	# Load all configurations
	&General::readhasharray("${General::swroot}/ovpn/ovpnconfig", \%conns);

	foreach my $key (keys %conns) {
		my $name = $conns{$key}[1];
		my $type = $conns{$key}[3];

		# Skip anything that isn't a host connection
		next unless ($type eq "host");

		my $filename = "${General::swroot}/ovpn/ccd/$conns{$key}[2]";

		my @content = ();

		# Write a header
		push(@content, "# OpenVPN Client Configuration File\n\n");

		# Push the auth-token if the client is using OTP
		if ($conns{$key}[43] eq 'on') {
			push(@content, "push \"auth-token TOTP\"\n\n");
		}

		# Fetch the allocated IP address (if any)
		my $pool    = $conns{$key}[32];
		my $address = $conns{$key}[33];

		# If the client has a dynamically allocated IP address, there is nothing to do
		if ($pool eq "dynamic") {
			push(@content, "# This client uses the dynamic pool\n\n");

		# Otherwise we need to push the selected IP address
		} else {
			$address = &convert_top30_ccd_allocation($address);

			# Fetch the network of the pool
			my $network = &get_cdd_network($pool);
			my $netaddr = &Network::get_netaddress($network);
			my $netmask = &Network::get_netmask($network);

			# The gateway is always the first address in the network
			# (this is needed to push any routes below)
			my $gateway = &Network::find_next_ip_address($netaddr, 1);

			if (defined $address && defined $network && defined $netmask) {
				push(@content, "# Allocated IP address from $pool\n");
				push(@content, "ifconfig-push ${address} ${netmask}\n");
			}

			# Push the first address of the static pool as the gateway.
			# Withtout this pushed, the client will receive the first IP address
			# of the dynamic pool which will cause problems later on:
			# Any additional routes won't be able to reach the dynamic gateway
			# but pushing a host route is not possible, because the OpenVPN client
			# does not seem to understand how a layer 3 VPN works.
			if (defined $gateway) {
				push(@content, "push \"route-gateway ${gateway}\"\n");
			}

			# Add a host route for the dynamic pool gateway so that
			# the firewall can reach the client without needing to assign
			# the gateway IP address of the static pool to the tun interface.
			$netaddr = &Network::get_netaddress($vpnsettings{'DOVPN_SUBNET'});
			$gateway = &Network::find_next_ip_address($netaddr, 1);
			if (defined $gateway) {
				push(@content, "push \"route ${gateway} 255.255.255.255\"\n");
			}

			# End the block
			push(@content, "\n");
		}

		# Redirect Gateway?
		my $redirect = $conns{$key}[34];

		if ($redirect eq "on") {
			push(@content, "# Redirect all traffic to us\n");
			push(@content, "push redirect-gateway\n\n");
		}

		# DHCP Options
		my %options = (
			"DNS" => [
				$conns{$key}[35],
				$conns{$key}[36],
			],

			"WINS" => [
				$conns{$key}[37],
			],
		);

		push(@content, "# DHCP Options\n");

		foreach my $option (keys %options) {
			foreach my $address (@{ $options{$option} }) {
				# Skip empty addresses
				next if ($address eq "");

				push(@content, "push \"dhcp-option $option $address\"\n");
			}
		}

		# Newline
		push(@content, "\n");

		# Networks routed to client
		my @client_routes = &get_ccd_client_routes($name);

		if (scalar @client_routes) {
			push(@content, "# Networks routed to the client\n");

			foreach my $route (@client_routes) {
				my $netaddress = &Network::get_netaddress($route);
				my $netmask    = &Network::get_netmask($route);

				if (!defined $netaddress || !defined $netmask) {
					next;
				}

				push(@content, "iroute $netaddress $netmask\n");
			}

			# Newline
			push(@content, "\n");
		}

		# Networks routed to server
		my @server_routes = &get_ccd_server_routes($name);

		if (scalar @server_routes) {
			push(@content, "# Networks routed to the server\n");

			foreach my $route (@server_routes) {
				my $netaddress = &Network::get_netaddress($route);
				my $netmask    = &Network::get_netmask($route);

				if (!defined $netaddress || !defined $netmask) {
					next;
				}

				push(@content, "push \"route $netaddress $netmask\"\n");
			}

			# Newline
			push(@content, "\n");
		}

		# Write the configuration file
		&General::write_file($filename, @content) or die "Unable to open ${filename} for writing: $!";
	}
}

sub ccdmaxclients($) {
	my $network = shift;

	# Fetch the prefix
	my $prefix = &Network::get_prefix($network);

	# Return undef on invalid input
	if (!defined $prefix) {
		return undef;
	}

	# We take three addresses away: the network base address, the gateway, and broadcast
	return (1 << (32 - $prefix)) - 3;
}

# Lists all selectable CCD addresses for the given network
sub getccdadresses($) {
	my $network = shift;

	# Collect all available addresses
	my @addresses = ();

	# Convert the network into binary
	my ($start, $netmask) = &Network::network2bin($network);

	# Fetch the broadcast address
	my $broadcast = &Network::get_broadcast($network);
	$broadcast = &Network::ip2bin($broadcast);

	# Fail if we could not parse the network
	if (!defined $start || !defined $netmask || !defined $broadcast) {
		return undef;
	}

	# Skip the base address and gateway
	$start += 2;

	while ($start < $broadcast) {
		push(@addresses, &Network::bin2ip($start++));
	}

	return @addresses;
}

sub convert_top30_ccd_allocation($) {
	my $address = shift;

	# Do nothing if the address does not end on /30
	return $address unless ($address =~ m/\/30$/);

	# Fetch the network base address
	my $netaddress = &Network::get_netaddress($address);

	# Break on invalid input
	return undef if (!defined $netaddress);

	# The client IP address was the second address of the subnet
	return &Network::find_next_ip_address($netaddress, 2);
}

sub get_addresses_in_use($) {
	my $network = shift;

	my %conns = ();

	# Load all connections
	&General::readhasharray("${General::swroot}/ovpn/ovpnconfig", \%conns);

	my @addresses = ();

	# Check if the address is in use
	foreach my $key (keys %conns) {
		my $address = &convert_top30_ccd_allocation($conns{$key}[33]);

		# Skip on invalid inputs
		next if (!defined $address);

		# If the first address is part of the network, we have a match
		if (&Network::ip_address_in_network($address, $network)) {
			push(@addresses, $address);
		}
	}

	return @addresses;
}

sub fillselectbox($$) {
	my $boxname = shift;
	my $network = shift;
	my @selected = shift;

	# Fetch all available addresses for this network
	my @addresses = &getccdadresses($network);

	# Fetch all addresses in use
	my @addresses_in_use = &get_addresses_in_use($network);

	my $html = "<select name='" . &Header::escape($boxname) . "'"
		. (&UI::Validate::invalid($boxname) ? " class='is-invalid' aria-invalid='true'" : "") . ">";

	foreach my $address (@addresses) {
		$html .= "<option value='" . &Header::escape($address) . "'";

		# Select any requested addresses
		foreach (@selected) {
			if ($address eq $_) {
				$html .= " selected";
				goto NEXT;
			}
		}

		# Disable any addresses that are not free
		foreach (@addresses_in_use) {
			if ($address eq $_) {
				$html .= " disabled";
				goto NEXT;
			}
		}

NEXT:
		$html .= ">" . &Header::escape($address) . "</option>";
	}

	$html .= "</select>";

	return $html;
}

# XXX THIS WILL NO LONGER WORK
sub check_routes_push
{
			my $val=$_[0];
			my ($ip,$cidr) = split (/\//, $val);
			##check for existing routes in routes_push
			if (-e "${General::swroot}/ovpn/routes_push") {
				open(FILE,"${General::swroot}/ovpn/routes_push");
				while (<FILE>) {
					$_=~s/\s*$//g;

					my ($ip2,$cidr2) = split (/\//,"$_");
					my $val2=$ip2."/".&Network::get_netmask("$ip2/$cidr2");

					if($val eq $val2){
						return 0;
					}
					#subnetcheck
					if (&Network::ip_address_in_network($ip, "$ip2/$cidr2")){
						return 0;
					}
				};
				close(FILE);
			}
	return 1;
}

sub check_ccdroute
{
	my %ccdroutehash=();
	my $val=$_[0];
	my ($ip,$cidr) = split (/\//, $val);
	#check for existing routes in ccdroute
	&General::readhasharray("${General::swroot}/ovpn/ccdroute", \%ccdroutehash);
	foreach my $key (keys %ccdroutehash) {
		foreach my $i (1 .. $#{$ccdroutehash{$key}}) {
			if ($val eq $ccdroutehash{$key}[$i] && $ccdroutehash{$key}[0] ne $cgiparams{'NAME'}){
				return 0;
			}
			my ($ip2,$cidr2) = split (/\//,$ccdroutehash{$key}[$i]);
			#subnetcheck
			if (&Network::ip_address_in_network($ip, "$ip2/$cidr2")&& $ccdroutehash{$key}[0] ne $cgiparams{'NAME'} ){
				return 0;
			}
		}
	}
	return 1;
}
sub check_ccdconf
{
	my %ccdconfhash=();
	my $val=$_[0];
	my ($ip,$cidr) = split (/\//, $val);
	#check for existing routes in ccdroute
	&General::readhasharray("${General::swroot}/ovpn/ccd.conf", \%ccdconfhash);
	foreach my $key (keys %ccdconfhash) {
		if ("$ip/".&Network::get_prefix($val) eq $ccdconfhash{$key}[1]){
				return 0;
			}
			my ($ip2,$cidr2) = split (/\//,$ccdconfhash{$key}[1]);
			#subnetcheck
			if (&Network::ip_address_in_network($ip, "$ip2/$cidr2")){
				return 0;
			}

	}
	return 1;
}

# -------------------------------------------------------------------

sub read_routepushfile($) {
	my $hash = shift;

	# This is some legacy code that reads the routes file if it is still present
	if (-e "$routes_push_file") {
		my @routes = &General::read_file($routes_push_file);

		$hash->{'ROUTES_PUSH'} = join("|", @routes);

		# Write the settings
		&writesettings();

		# Unlink the legacy file
		unlink($routes_push_file);
	}
}

# Hook to regenerate the configuration files
if ($ENV{"REMOTE_ADDR"} eq "") {
	&writeserverconf();
	exit(0);
}

###
### Save Advanced options
###

if ($cgiparams{'ACTION'} eq _('Save Advanced Settings')) {
    $vpnsettings{'DPROTOCOL'} = $cgiparams{'DPROTOCOL'};
    $vpnsettings{'DDEST_PORT'} = $cgiparams{'DDEST_PORT'};
    $vpnsettings{'DMTU'} = $cgiparams{'DMTU'};
    $vpnsettings{'MAX_CLIENTS'} = $cgiparams{'MAX_CLIENTS'};
    $vpnsettings{'REDIRECT_GW_DEF1'} = $cgiparams{'REDIRECT_GW_DEF1'};
    $vpnsettings{'DHCP_DOMAIN'} = $cgiparams{'DHCP_DOMAIN'};
    $vpnsettings{'DHCP_DNS'} = $cgiparams{'DHCP_DNS'};
    $vpnsettings{'DHCP_WINS'} = $cgiparams{'DHCP_WINS'};
    $vpnsettings{'ROUTES_PUSH'} = $cgiparams{'ROUTES_PUSH'};
    $vpnsettings{'DATACIPHERS'} = $cgiparams{'DATACIPHERS'};
    $vpnsettings{'DCIPHER'} = $cgiparams{'DCIPHER'};
    $vpnsettings{'DAUTH'} = $cgiparams{'DAUTH'};
    $vpnsettings{'TLSAUTH'} = $cgiparams{'TLSAUTH'};

	# These are normalised below, but must be what has been entered if there is an error
	$vpnsettings{'FRAGMENT'} = $cgiparams{'FRAGMENT'};
	$vpnsettings{'MSSFIX'} = $cgiparams{'MSSFIX'};

	$errormessage = (&UI::Validate::check(\%cgiparams, \@ADVANCED_RULES))[0] // "";
	goto ADV_ERROR if ($errormessage);

	if ($cgiparams{'FRAGMENT'} eq '') {
		delete $vpnsettings{'FRAGMENT'};
	} else {
		$vpnsettings{'FRAGMENT'} = $cgiparams{'FRAGMENT'};
	}

    if ($cgiparams{'MSSFIX'} ne 'on') {
    	$vpnsettings{'MSSFIX'} = "off";
    } else {
    	$vpnsettings{'MSSFIX'} = $cgiparams{'MSSFIX'};
    }

    if ($cgiparams{'DHCP_DOMAIN'} ne ''){
	unless ((&Network::check_domainname($cgiparams{'DHCP_DOMAIN'}) && $cgiparams{'DHCP_DOMAIN'} !~ /[\r\n]/) || &Network::check_ip_address($cgiparams{'DHCP_DOMAIN'})) {
		$errormessage = _('Invalid Input for DHCP Domain');
		&UI::Validate::mark("DHCP_DOMAIN");
	goto ADV_ERROR;
    	}
    }

    my @dns_servers = split(/[,\s]+/, $cgiparams{'DHCP_DNS'});

    # Check if all DNS servers are valid
    foreach my $dns_server (@dns_servers) {
        unless (&Network::check_fqdn($dns_server) || &Network::check_ip_address($dns_server)) {
            $errormessage = _('Invalid Input for DHCP DNS:') . " " . &Header::escape($dns_server);
            &UI::Validate::mark("DHCP_DNS");
            goto ADV_ERROR;
        }
    }

    # Store the DNS servers
    $vpnsettings{'DHCP_DNS'} = join("|", @dns_servers);

	my @wins_servers = split(/[,\s]+/, $cgiparams{'DHCP_WINS'});

	# Check if all WINS servers are valid
	foreach my $wins_server (@wins_servers) {
        unless (&Network::check_fqdn($wins_server) || &Network::check_ip_address($wins_server)) {
            $errormessage = _('Invalid Input for DHCP WINS:') . " " . &Header::escape($wins_server);
            &UI::Validate::mark("DHCP_WINS");
            goto ADV_ERROR;
        }
	}

    # Store the WINS servers
    $vpnsettings{'DHCP_WINS'} = join("|", @wins_servers);

	# Validate pushed routes
    if ($cgiparams{'ROUTES_PUSH'} ne ''){
		my @temp = split(/\n/, $cgiparams{'ROUTES_PUSH'});

		my @routes = ();

		foreach my $route (@temp) {
			chomp($route);

			# Remove any excess whitespace
			$route =~ s/^\s+//g;
			$route =~ s/\s+$//g;

			# Skip empty lines
			next if ($route eq "");

			unless (&Network::check_subnet($route)) {
				$errormessage = "@{[ _('Invalid Route:') ]} @{[ &Header::escape($route) ]}";
				&UI::Validate::mark("ROUTES_PUSH");
				goto ADV_ERROR;
			}

			push(@routes, $route);
		}

		$vpnsettings{'ROUTES_PUSH'} = join("|", @routes);
    }

	# Store our configuration
	&writesettings();

	# Write the server configuration
	&writeserverconf();

	# Restart the server if it is enabled
	if ($vpnsettings{'ENABLED'} eq "on") {
		&General::system("/usr/local/bin/openvpnctrl", "rw", "restart");
	}
}

if ($cgiparams{'ACTION'} eq _('Save') && $cgiparams{'TYPE'} eq 'net' && $cgiparams{'SIDE'} eq 'server' && &validate_n2n_settings() eq '')
{

my @remsubnet = split(/\//,$cgiparams{'REMOTE_SUBNET'});
my @ovsubnettemp =  split(/\./,$cgiparams{'OVPN_SUBNET'});
my $ovsubnet =  "$ovsubnettemp[0].$ovsubnettemp[1].$ovsubnettemp[2]";
my $tunmtu =  '';

unless(-d "${General::swroot}/ovpn/n2nconf/"){mkdir "${General::swroot}/ovpn/n2nconf", 0755 or die "Unable to create dir $!";}
unless(-d "${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}"){mkdir "${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}", 0770 or die "Unable to create dir $!";}

  my @content = ();
  push(@content, "# IPFire n2n Open VPN Server Config by ummeegge und m.a.d\n");
  push(@content, "\n");
  push(@content, "# User Security\n");
  push(@content, "user nobody\n");
  push(@content, "group nobody\n");
  push(@content, "persist-tun\n");
  push(@content, "script-security 2\n");
  push(@content, "# IP/DNS for remote Server Gateway\n");

  if ($cgiparams{'REMOTE'} ne '') {
  push(@content, "remote $cgiparams{'REMOTE'}\n");
  }

  push(@content, "float\n");
  push(@content, "# IP adresses of the VPN Subnet\n");
  push(@content, "ifconfig $ovsubnet.1 $ovsubnet.2\n");
  push(@content, "# Client Gateway Network\n");
  push(@content, "route $remsubnet[0] $remsubnet[1]\n");
  push(@content, "up \"/etc/init.d/static-routes start\"\n");
  push(@content, "# tun Device\n");
  push(@content, "dev tun\n");
  push(@content, "# Port and Protokol\n");
  push(@content, "port $cgiparams{'DEST_PORT'}\n");

  if ($cgiparams{'PROTOCOL'} eq 'tcp') {
  push(@content, "proto tcp4-server\n");
  push(@content, "# Packet size\n");
  if ($cgiparams{'MTU'} eq '') {$tunmtu = '1400'} else {$tunmtu = $cgiparams{'MTU'}};
  push(@content, "tun-mtu $tunmtu\n");
  }

  if ($cgiparams{'PROTOCOL'} eq 'udp') {
  push(@content, "proto udp4\n");
  push(@content, "# Paketsize\n");
  if ($cgiparams{'MTU'} eq '') {$tunmtu = '1500'} else {$tunmtu = $cgiparams{'MTU'}};
  push(@content, "tun-mtu $tunmtu\n");
  if ($cgiparams{'FRAGMENT'} ne '') {push(@content, "fragment $cgiparams{'FRAGMENT'}\n");}
  if ($cgiparams{'MSSFIX'} eq 'on') {push(@content, "mssfix\n"); } else { push(@content, "mssfix 0\n") };
  }

  push(@content, "# Auth. Server\n");
  push(@content, "tls-server\n");
  push(@content, "ca ${General::swroot}/ovpn/ca/cacert.pem\n");
  push(@content, "cert ${General::swroot}/ovpn/certs/servercert.pem\n");
  push(@content, "key ${General::swroot}/ovpn/certs/serverkey.pem\n");
  push(@content, "dh $DHPARAM\n");
  push(@content, "# Cipher\n");
  push(@content, "cipher $cgiparams{'DCIPHER'}\n");

  # If GCM cipher is used, do not use --auth
  unless (($cgiparams{'DCIPHER'} eq 'AES-256-GCM') ||
      ($cgiparams{'DCIPHER'} eq 'AES-192-GCM') ||
      ($cgiparams{'DCIPHER'} eq 'AES-128-GCM')) {
    push(@content, "# HMAC algorithm\n");
    push(@content, "auth $cgiparams{'DAUTH'}\n");
  }

  # Set TLSv1.2 as minimum
  push(@content, "tls-version-min 1.2\n");

  if ($cgiparams{'COMPLZO'} eq 'on') {
   push(@content, "# Enable Compression\n");
   push(@content, "comp-lzo\n");
     }
  push(@content, "# Debug Level\n");
  push(@content, "verb 3\n");
  push(@content, "# Tunnel check\n");
  push(@content, "keepalive 10 60\n");
  push(@content, "# Start as daemon\n");
  push(@content, "daemon $cgiparams{'NAME'}n2n\n");
  push(@content, "writepid /var/run/$cgiparams{'NAME'}n2n.pid\n");
  push(@content, "# Activate the Management Interface\n");
  push(@content, "management /var/run/openvpn/$cgiparams{'NAME'}-n2n.sock unix\n");
  &General::write_file("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf", @content)
    or die "Unable to open ${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf: $!";

}

if ($cgiparams{'ACTION'} eq _('Save') && $cgiparams{'TYPE'} eq 'net' && $cgiparams{'SIDE'} eq 'client' && &validate_n2n_settings() eq '')
{

        my @ovsubnettemp =  split(/\./,$cgiparams{'OVPN_SUBNET'});
        my $ovsubnet =  "$ovsubnettemp[0].$ovsubnettemp[1].$ovsubnettemp[2]";
        my @remsubnet =  split(/\//,$cgiparams{'REMOTE_SUBNET'});
        my $tunmtu =  '';

unless(-d "${General::swroot}/ovpn/n2nconf/"){mkdir "${General::swroot}/ovpn/n2nconf", 0755 or die "Unable to create dir $!";}
unless(-d "${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}"){mkdir "${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}", 0770 or die "Unable to create dir $!";}

  my @content = ();
  push(@content, "# IPFire rewritten n2n Open VPN Client Config by ummeegge und m.a.d\n");
  push(@content, "#\n");
  push(@content, "# User Security\n");
  push(@content, "user nobody\n");
  push(@content, "group nobody\n");
  push(@content, "persist-tun\n");
  push(@content, "script-security 2\n");
  push(@content, "# IP/DNS for remote Server Gateway\n");
  push(@content, "remote $cgiparams{'REMOTE'}\n");
  push(@content, "float\n");
  push(@content, "# IP adresses of the VPN Subnet\n");
  push(@content, "ifconfig $ovsubnet.2 $ovsubnet.1\n");
  push(@content, "# Server Gateway Network\n");
  push(@content, "route $remsubnet[0] $remsubnet[1]\n");
  push(@content, "up \"/etc/init.d/static-routes start\"\n");
  push(@content, "# tun Device\n");
  push(@content, "dev tun\n");
  push(@content, "# Port and Protokol\n");
  push(@content, "port $cgiparams{'DEST_PORT'}\n");

  if ($cgiparams{'PROTOCOL'} eq 'tcp') {
  push(@content, "proto tcp4-client\n");
  push(@content, "# Packet size\n");
  if ($cgiparams{'MTU'} eq '') {$tunmtu = '1400'} else {$tunmtu = $cgiparams{'MTU'}};
  push(@content, "tun-mtu $tunmtu\n");
  }

  if ($cgiparams{'PROTOCOL'} eq 'udp') {
  push(@content, "proto udp4\n");
  push(@content, "# Paketsize\n");
  if ($cgiparams{'MTU'} eq '') {$tunmtu = '1500'} else {$tunmtu = $cgiparams{'MTU'}};
  push(@content, "tun-mtu $tunmtu\n");
  if ($cgiparams{'FRAGMENT'} ne '') {push(@content, "fragment $cgiparams{'FRAGMENT'}\n");}
  if ($cgiparams{'MSSFIX'} eq 'on') {push(@content, "mssfix\n"); } else { push(@content, "mssfix 0\n") };
  }

  # Check host certificate if X509 is RFC3280 compliant.
  # If not, old --ns-cert-type directive will be used.
  # If appropriate key usage extension exists, new --remote-cert-tls directive will be used.
  my @hostcert = &General::system_output("/usr/bin/openssl", "x509", "-text", "-in", "${General::swroot}/ovpn/certs/servercert.pem");
  if ( ! grep(/TLS Web Server Authentication/, @hostcert)) {
       push(@content, "ns-cert-type server\n");
  } else {
       push(@content, "remote-cert-tls server\n");
  }
  push(@content, "# Auth. Client\n");
  push(@content, "tls-client\n");
  push(@content, "# Cipher\n");
  push(@content, "cipher $cgiparams{'DCIPHER'}\n");
  push(@content, "pkcs12 ${General::swroot}/ovpn/certs/$cgiparams{'NAME'}.p12\r\n");

  # If GCM cipher is used, do not use --auth
  unless (($cgiparams{'DCIPHER'} eq 'AES-256-GCM') ||
      ($cgiparams{'DCIPHER'} eq 'AES-192-GCM') ||
      ($cgiparams{'DCIPHER'} eq 'AES-128-GCM')) {
    push(@content, "# HMAC algorithm\n");
    push(@content, "auth $cgiparams{'DAUTH'}\n");
  }

  # Set TLSv1.2 as minimum
  push(@content, "tls-version-min 1.2\n");

  if ($cgiparams{'COMPLZO'} eq 'on') {
   push(@content, "# Enable Compression\n");
   push(@content, "comp-lzo\n");
  }
  push(@content, "# Debug Level\n");
  push(@content, "verb 3\n");
  push(@content, "# Tunnel check\n");
  push(@content, "keepalive 10 60\n");
  push(@content, "# Start as daemon\n");
  push(@content, "daemon $cgiparams{'NAME'}n2n\n");
  push(@content, "writepid /var/run/$cgiparams{'NAME'}n2n.pid\n");
  push(@content, "# Activate the Management Interface\n");
  push(@content, "management /var/run/openvpn/$cgiparams{'NAME'}-n2n.sock unix\n");
  if (&iscertlegacy("${General::swroot}/ovpn/certs/$cgiparams{'NAME'}")) {
    	push(@content, "providers legacy default\n");
  }
  &General::write_file("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf", @content)
    or die "Unable to open ${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf: $!";

}

###
### Save main settings
###

if ($cgiparams{'ACTION'} eq _('Save') && $cgiparams{'TYPE'} eq '' && $cgiparams{'KEY'} eq '') {
	$errormessage = (&UI::Validate::check(\%cgiparams, \@SETTINGS_RULES))[0] // "";
	goto SETTINGS_ERROR if ($errormessage);

    my @tmpovpnsubnet = split("\/",$cgiparams{'DOVPN_SUBNET'});

    if (&Network::ip_address_in_network($Network::ethernet{'RED_ADDRESS'}, "$tmpovpnsubnet[0]/$tmpovpnsubnet[1]")) {
	$errormessage = "@{[ _('OpenVPN subnet overlaps with:') ]} IPFire RED Network $Network::ethernet{'RED_ADDRESS'}";
	&UI::Validate::mark("DOVPN_SUBNET");
	goto SETTINGS_ERROR;
    }

    if (&Network::ip_address_in_network($Network::ethernet{'GREEN_ADDRESS'}, "$tmpovpnsubnet[0]/$tmpovpnsubnet[1]")) {
        $errormessage = "@{[ _('OpenVPN subnet overlaps with:') ]} IPFire Green Network $Network::ethernet{'GREEN_ADDRESS'}";
        &UI::Validate::mark("DOVPN_SUBNET");
        goto SETTINGS_ERROR;
    }

    if (&Network::ip_address_in_network($Network::ethernet{'BLUE_ADDRESS'}, "$tmpovpnsubnet[0]/$tmpovpnsubnet[1]")) {
	$errormessage = "@{[ _('OpenVPN subnet overlaps with:') ]} IPFire Blue Network $Network::ethernet{'BLUE_ADDRESS'}";
	&UI::Validate::mark("DOVPN_SUBNET");
	goto SETTINGS_ERROR;
    }

    if (&Network::ip_address_in_network($Network::ethernet{'ORANGE_ADDRESS'}, "$tmpovpnsubnet[0]/$tmpovpnsubnet[1]")) {
	$errormessage = "@{[ _('OpenVPN subnet overlaps with:') ]} IPFire Orange Network $Network::ethernet{'ORANGE_ADDRESS'}";
	&UI::Validate::mark("DOVPN_SUBNET");
	goto SETTINGS_ERROR;
    }
    open(ALIASES, "${General::swroot}/ethernet/aliases") or die 'Unable to open aliases file.';
    while (<ALIASES>)
    {
	chomp($_);
	my @tempalias = split(/\,/,$_);
	if ($tempalias[1] eq 'on') {
	    if (&Network::ip_address_in_network($tempalias[0], "$tmpovpnsubnet[0]/$tmpovpnsubnet[1]")) {
		$errormessage = "@{[ _('OpenVPN subnet overlaps with:') ]} IPFire alias entry @{[ &Header::escape($tempalias[0]) ]}";
		&UI::Validate::mark("DOVPN_SUBNET");
	    }
	}
    }
    close(ALIASES);
    if ($errormessage ne ''){
	goto SETTINGS_ERROR;
    }

	# Create ta.key for tls-auth if not presant
	if ($cgiparams{'TLSAUTH'} eq 'on') {
		if ( ! -e "${General::swroot}/ovpn/certs/ta.key") {
			# This system call is safe, because all arguements are passed as an array.
			system("/usr/sbin/openvpn", "--genkey", "secret", "${General::swroot}/ovpn/certs/ta.key");
			if ($?) {
				$errormessage = "@{[ _('OpenSSL Produced an Error:') ]} $?";
				goto SETTINGS_ERROR;
			}
		}
	}

    $vpnsettings{'ENABLED'} = $cgiparams{'ENABLED'};
    $vpnsettings{'VPN_IP'} = $cgiparams{'VPN_IP'};
    $vpnsettings{'DOVPN_SUBNET'} = $cgiparams{'DOVPN_SUBNET'};

	# Store our configuration
	&writesettings();

	# Write the OpenVPN server configuration
    &writeserverconf();

	# Start/Stop the server
	if ($vpnsettings{'ENABLED'} eq "on") {
		&General::system("/usr/local/bin/openvpnctrl", "rw", "restart");
	} else {
		&General::system("/usr/local/bin/openvpnctrl", "rw", "stop");
	}

SETTINGS_ERROR:
	# Show what has been entered if there is an error
	%main_values = %cgiparams if ($errormessage);
###
### Reset all step 2
###
}elsif ($cgiparams{'ACTION'} eq _('Remove x509') && $cgiparams{'AREUSURE'} eq 'yes') {
    my $file = '';
    &General::readhasharray("${General::swroot}/ovpn/ovpnconfig", \%confighash);

    # Stop all N2N connections
    &General::system("/usr/local/bin/openvpnctrl", "n2n", "stop");

    foreach my $key (keys %confighash) {
	my $name = $confighash{$cgiparams{'$key'}}[1];

	if ($confighash{$key}[4] eq 'cert') {
	    delete $confighash{$cgiparams{'$key'}};
	}

	&General::system("/usr/local/bin/openvpnctrl", "n2n", "delete", "$name");
    }
    while ($file = glob("${General::swroot}/ovpn/ca/*")) {
	unlink $file;
    }
    while ($file = glob("${General::swroot}/ovpn/certs/*")) {
	unlink $file;
    }
    while ($file = glob("${General::swroot}/ovpn/crls/*")) {
	unlink $file;
    }
	&General::cleanssldatabase("${General::swroot}/ovpn/certs");
    &General::write_file("${General::swroot}/ovpn/caconfig");
    &General::write_file("${General::swroot}/ovpn/ccdroute");
    &General::write_file("${General::swroot}/ovpn/ccdroute2");
    while ($file = glob("${General::swroot}/ovpn/ccd/*")) {
	unlink $file
    }
    while ($file = glob("${General::swroot}/ovpn/ccd/*")) {
	unlink $file
    }
    &General::write_file("${General::swroot}/ovpn/ovpn-leases.db");
    &General::write_file("${General::swroot}/ovpn/ovpnconfig");
    while ($file = glob("${General::swroot}/ovpn/n2nconf/*")) {
	unlink($file);
    }

    #&writeserverconf();
###
### Reset all step 1
###
}elsif ($cgiparams{'ACTION'} eq _('Remove x509')) {
    &Header::showhttpheaders();
    &Header::openpage(_('OpenVPN'), 1, '');
    &Header::openbox('100%', 'left', _('Are you sure?'));
	my $form = UI::Form->new(hidden => { AREUSURE => "yes" });

	$form->row(undef, "<b class='has-text-danger'>" . &Header::escape(_('WARNING')) . "</b>: "
		. &Header::escape(_('Resetting the X509 remove the root CA, the host certificate and all certificate based connections.')));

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
    &General::readhasharray("${General::swroot}/ovpn/caconfig", \%cahash);

	$errormessage = (&UI::Validate::check(\%cgiparams, \@UPLOADCA_RULES))[0] // "";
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
	goto UPLOADCA_ERROR;
    }
    my @temp = &General::system_output("/usr/bin/openssl", "x509", "-text", "-in", "$filename");
    if ( ! grep(/CA:TRUE/i, @temp )) {
	$errormessage = _('Not a valid CA certificate.');
	&UI::Validate::mark("FH");
	unlink ($filename);
	goto UPLOADCA_ERROR;
    } else {
	unless(move($filename, "${General::swroot}/ovpn/ca/$cgiparams{'CA_NAME'}cert.pem")) {
	    $errormessage = "@{[ _('Certificate File Move Failed:') ]} $!";
	    unlink ($filename);
	    goto UPLOADCA_ERROR;
	}
    }

    my @casubject = &General::system_output("/usr/bin/openssl", "x509", "-text", "-in", "${General::swroot}/ovpn/ca/$cgiparams{'CA_NAME'}cert.pem");
    my $casubject;

    foreach my $line (@casubject) {
	if ($line =~ /Subject: (.*)[\n]/) {
		$casubject    = $1;
		$casubject    =~ s+/Email+, E+;
		$casubject    =~ s/ ST=/ S=/;

		last;
	}
    }


    my $key = &General::findhasharraykey (\%cahash);
    $cahash{$key}[0] = $cgiparams{'CA_NAME'};
    $cahash{$key}[1] = $casubject;
    &General::writehasharray("${General::swroot}/ovpn/caconfig", \%cahash);

    UPLOADCA_ERROR:

###
### Display ca certificate
###
} elsif ($cgiparams{'ACTION'} eq _('Show CA Certificate')) {
    &General::readhasharray("${General::swroot}/ovpn/caconfig", \%cahash);

    if ( -f "${General::swroot}/ovpn/ca/$cahash{$cgiparams{'KEY'}}[0]cert.pem") {
	&Header::showhttpheaders();
	&Header::openpage(_('OpenVPN'), 1, '');
	&Header::openbox('100%', 'LEFT', "@{[ _('CA Certificate') ]}");
	my @output = &General::system_output("/usr/bin/openssl", "x509", "-text", "-in", "${General::swroot}/ovpn/ca/$cahash{$cgiparams{'KEY'}}[0]cert.pem");
	my $output = &Header::escape(join("", @output));
	print "<pre>$output</pre>\n";
	&Header::closebox();
	print "<div class='has-text-centered'><a href='/cgi-bin/ovpnmain.cgi'>@{[ _('Back') ]}</a></div>";
	&Header::closepage();
	exit(0);
    } else {
	$errormessage = _('Invalid key.');
    }

###
### Download ca certificate
###
} elsif ($cgiparams{'ACTION'} eq _('Download CA Certificate')) {
    &General::readhasharray("${General::swroot}/ovpn/caconfig", \%cahash);

    if ( -f "${General::swroot}/ovpn/ca/$cahash{$cgiparams{'KEY'}}[0]cert.pem" ) {
	&Header::download_headers("$cahash{$cgiparams{'KEY'}}[0]cert.pem", "application/octet-stream");

	my @tmp =  &General::system_output("/usr/bin/openssl", "x509", "-in", "${General::swroot}/ovpn/ca/$cahash{$cgiparams{'KEY'}}[0]cert.pem");
	print @tmp;

	exit(0);
    } else {
	$errormessage = _('Invalid key.');
    }

###
### Remove ca certificate (step 2)
###
} elsif ($cgiparams{'ACTION'} eq _('Remove CA Certificate') && $cgiparams{'AREUSURE'} eq 'yes') {
    &General::readhasharray("${General::swroot}/ovpn/ovpnconfig", \%confighash);
    &General::readhasharray("${General::swroot}/ovpn/caconfig", \%cahash);

    if ( -f "${General::swroot}/ovpn/ca/$cahash{$cgiparams{'KEY'}}[0]cert.pem" ) {
	foreach my $key (keys %confighash) {
	    my @test = &General::system_output("/usr/bin/openssl", "verify", "-CAfile", "${General::swroot}/ovpn/ca/$cahash{$cgiparams{'KEY'}}[0]cert.pem", "${General::swroot}/ovpn/certs/$confighash{$key}[1]cert.pem");
	    if (grep(/: OK/, @test)) {
		unlink ("${General::swroot}/ovpn//certs/$confighash{$key}[1]cert.pem");
		unlink ("${General::swroot}/ovpn/certs/$confighash{$key}[1].p12");
		delete $confighash{$key};
		&General::writehasharray("${General::swroot}/ovpn/ovpnconfig", \%confighash);
	    }
	}
	unlink ("${General::swroot}/ovpn/ca/$cahash{$cgiparams{'KEY'}}[0]cert.pem");
	delete $cahash{$cgiparams{'KEY'}};
	&General::writehasharray("${General::swroot}/ovpn/caconfig", \%cahash);
    } else {
	$errormessage = _('Invalid key.');
    }
###
### Remove ca certificate (step 1)
###
} elsif ($cgiparams{'ACTION'} eq _('Remove CA Certificate')) {
    &General::readhasharray("${General::swroot}/ovpn/ovpnconfig", \%confighash);
    &General::readhasharray("${General::swroot}/ovpn/caconfig", \%cahash);

    my $assignedcerts = 0;
    if ( -f "${General::swroot}/ovpn/ca/$cahash{$cgiparams{'KEY'}}[0]cert.pem" ) {
	foreach my $key (keys %confighash) {
	    my @test = &General::system_output("/usr/bin/openssl", "verify", "-CAfile", "${General::swroot}/ovpn/ca/$cahash{$cgiparams{'KEY'}}[0]cert.pem", "${General::swroot}/ovpn/certs/$confighash{$key}[1]cert.pem");
	    if (grep(/: OK/, @test)) {
		$assignedcerts++;
	    }
	}
	if ($assignedcerts) {
	    &Header::showhttpheaders();
	    &Header::openpage(_('OpenVPN'), 1, '');
	    &Header::openbox('100%', 'LEFT', _('Are you sure?'));
	    my $form = UI::Form->new(hidden => { AREUSURE => "yes", KEY => $cgiparams{'KEY'} });

	    $form->row(undef, "<b class='has-text-danger'>" . &Header::escape(_('WARNING')) . "</b>: "
		. &Header::escape(sprintf(_('%s connections are associated with this CA. Deleting the CA will delete these connections as well.'), $assignedcerts)));

	    $form->submit(_('Remove CA Certificate'));
	    $form->submit(_('Cancel'));

	    print $form->render();
	    &Header::closebox();
	    &Header::closepage();
	    exit (0);
	} else {
	    unlink ("${General::swroot}/ovpn/ca/$cahash{$cgiparams{'KEY'}}[0]cert.pem");
	    delete $cahash{$cgiparams{'KEY'}};
	    &General::writehasharray("${General::swroot}/ovpn/caconfig", \%cahash);
	}
    } else {
	$errormessage = _('Invalid key.');
    }

###
### Display root certificate
###
}elsif ($cgiparams{'ACTION'} eq _('Show Root Certificate') ||
    $cgiparams{'ACTION'} eq _('Show Host Certificate')) {
    my @output;
    &Header::showhttpheaders();
    &Header::openpage(_('OpenVPN'), 1, '');
    if ($cgiparams{'ACTION'} eq _('Show Root Certificate')) {
	&Header::openbox('100%', 'LEFT', "@{[ _('Root Certificate') ]}");
	@output = &General::system_output("/usr/bin/openssl", "x509", "-text", "-in", "${General::swroot}/ovpn/ca/cacert.pem");
    } else {
	&Header::openbox('100%', 'LEFT', "@{[ _('Host Certificate') ]}");
	@output = &General::system_output("/usr/bin/openssl", "x509", "-text", "-in", "${General::swroot}/ovpn/certs/servercert.pem");
    }
    my $output = &Header::escape(join("", @output));
    print "<pre>$output</pre>\n";
    &Header::closebox();
    print "<div class='has-text-centered'><a href='/cgi-bin/ovpnmain.cgi'>@{[ _('Back') ]}</a></div>";
    &Header::closepage();
    exit(0);

###
### Download root certificate
###
}elsif ($cgiparams{'ACTION'} eq _('Download Root Certificate')) {
    if ( -f "${General::swroot}/ovpn/ca/cacert.pem" ) {
	&Header::download_headers("cacert.pem", "application/octet-stream");

	my @tmp = &General::system_output("/usr/bin/openssl", "x509", "-in", "${General::swroot}/ovpn/ca/cacert.pem");
	print @tmp;

	exit(0);
    }

###
### Download host certificate
###
}elsif ($cgiparams{'ACTION'} eq _('Download Host Certificate')) {
    if ( -f "${General::swroot}/ovpn/certs/servercert.pem" ) {
	&Header::download_headers("servercert.pem", "application/octet-stream");

	my @tmp = &General::system_output("/usr/bin/openssl", "x509", "-in", "${General::swroot}/ovpn/certs/servercert.pem");
	print @tmp;

	exit(0);
    }

###
### Download tls-auth key
###
}elsif ($cgiparams{'ACTION'} eq _('Download tls-auth Key')) {
    if ( -f "${General::swroot}/ovpn/certs/ta.key" ) {
	&Header::send_file("${General::swroot}/ovpn/certs/ta.key", "ta.key", "application/octet-stream");

	exit(0);
    }

###
### Form for generating a root certificate
###
}elsif ($cgiparams{'ACTION'} eq _('Generate Root/Host Certificates') ||
	 $cgiparams{'ACTION'} eq _('Upload PKCS12 File')) {

    if (-f "${General::swroot}/ovpn/ca/cacert.pem") {
	$errormessage = _('A valid root certificate already exists.');
	$cgiparams{'ACTION'} = '';
	goto ROOTCERT_ERROR;
    }

    if (($cgiparams{'ROOTCERT_HOSTNAME'} eq '') && -e "${General::swroot}/red/active") {
	my ($ipaddr) = &General::read_file("${General::swroot}/red/local-ipaddress");

	if (defined $ipaddr) {
	    $cgiparams{'ROOTCERT_HOSTNAME'} = (gethostbyaddr(pack("C4", split(/\./, $ipaddr)), 2))[0];
	    if ($cgiparams{'ROOTCERT_HOSTNAME'} eq '') {
		$cgiparams{'ROOTCERT_HOSTNAME'} = $ipaddr;
	    }
	}
    } elsif ($cgiparams{'ACTION'} eq _('Upload PKCS12 File')) {
	unless (ref ($cgiparams{'FH'})) {
	    $errormessage = _('There was no file upload.');
	    &UI::Validate::mark("FH");
	    goto ROOTCERT_ERROR;
	}

	# The password is sent to OpenSSL as one line
	if ($cgiparams{'P12_PASS'} =~ /[\r\n]/) {
	    $errormessage = _('Invalid Input');
	    &UI::Validate::mark("P12_PASS");
	    goto ROOTCERT_ERROR;
	}

	# Move uploaded certificate request to a temporary file
	(my $fh, my $filename) = tempfile( );
	if (copy ($cgiparams{'FH'}, $fh) != 1) {
	    $errormessage = $!;
	    goto ROOTCERT_ERROR;
	}

	# Create a temporary dirctory
	my $tempdir = tempdir( CLEANUP => 1 );

	# The password (if any) is passed to openssl on standard input
	my $input = ($cgiparams{'P12_PASS'} ne '') ? "$cgiparams{'P12_PASS'}\n" : "";

	# Extract the CA certificate from the file
	my $rc = &General::system({ input => $input }, '/usr/bin/openssl', 'pkcs12', '-cacerts', '-nokeys',
		'-in', $filename,
		'-out', "$tempdir/cacert.pem");
	if ($rc) {
	    $errormessage = "@{[ _('OpenSSL Produced an Error:') ]} $rc";
	    unlink ($filename);
	    goto ROOTCERT_ERROR;
	}

	# Extract the Host certificate from the file
	$rc = &General::system({ input => $input }, '/usr/bin/openssl', 'pkcs12', '-clcerts', '-nokeys',
		'-in', $filename,
		'-out', "$tempdir/hostcert.pem");
	if ($rc) {
	    $errormessage = "@{[ _('OpenSSL Produced an Error:') ]} $rc";
	    unlink ($filename);
	    goto ROOTCERT_ERROR;
	}

	# Extract the Host key from the file
	$rc = &General::system({ input => $input }, '/usr/bin/openssl', 'pkcs12', '-nocerts',
		'-nodes',
		'-in', $filename,
		'-out', "$tempdir/serverkey.pem");
	if ($rc) {
	    $errormessage = "@{[ _('OpenSSL Produced an Error:') ]} $rc";
	    unlink ($filename);
	    goto ROOTCERT_ERROR;
	}

	unless(move("$tempdir/cacert.pem", "${General::swroot}/ovpn/ca/cacert.pem")) {
	    $errormessage = "@{[ _('Certificate File Move Failed:') ]} $!";
	    unlink ($filename);
	    unlink ("${General::swroot}/ovpn/ca/cacert.pem");
	    unlink ("${General::swroot}/ovpn/certs/servercert.pem");
	    unlink ("${General::swroot}/ovpn/certs/serverkey.pem");
	    goto ROOTCERT_ERROR;
        }

	unless(move("$tempdir/hostcert.pem", "${General::swroot}/ovpn/certs/servercert.pem")) {
	    $errormessage = "@{[ _('Certificate File Move Failed:') ]} $!";
	    unlink ($filename);
	    unlink ("${General::swroot}/ovpn/ca/cacert.pem");
	    unlink ("${General::swroot}/ovpn/certs/servercert.pem");
	    unlink ("${General::swroot}/ovpn/certs/serverkey.pem");
	    goto ROOTCERT_ERROR;
        }

	unless(move("$tempdir/serverkey.pem", "${General::swroot}/ovpn/certs/serverkey.pem")) {
	    $errormessage = "@{[ _('Certificate File Move Failed:') ]} $!";
	    unlink ($filename);
	    unlink ("${General::swroot}/ovpn/ca/cacert.pem");
	    unlink ("${General::swroot}/ovpn/certs/servercert.pem");
	    unlink ("${General::swroot}/ovpn/certs/serverkey.pem");
	    goto ROOTCERT_ERROR;
        }

	goto ROOTCERT_SUCCESS;

    } elsif ($cgiparams{'ROOTCERT_COUNTRY'} ne '') {

	# Validate input since the form was submitted
	if (length($cgiparams{'ROOTCERT_ORGANIZATION'}) >60) {
	    $errormessage = _('Organization is too long; it should not be longer than 60 characters.');
	    &UI::Validate::mark("ROOTCERT_ORGANIZATION");
	    goto ROOTCERT_ERROR;
	}

	$errormessage = (&UI::Validate::check(\%cgiparams, [
		"ROOTCERT_ORGANIZATION" => { type => "pattern", pattern => '[a-zA-Z0-9 ,&\.\-_]*', required => 1,
			empty_message => _('Organization can\'t be empty.'), message => _('Invalid Input for Organization') },
		"ROOTCERT_EMAIL"        => { type => "email", message => _('Invalid input for email address.') },
		"ROOTCERT_OU"           => { type => "pattern", pattern => '[a-zA-Z0-9 ,\.\-_]*',
			message => _('Invalid input for department.') },
		"ROOTCERT_CITY"         => { type => "pattern", pattern => '[a-zA-Z0-9 ,\.\-_]*',
			message => _('Invalid input for city.') },
		"ROOTCERT_STATE"        => { type => "pattern", pattern => '[a-zA-Z0-9 ,\.\-_]*',
			message => _('Invalid input for state or province.') },
		"ROOTCERT_COUNTRY"      => { type => "pattern", pattern => '[A-Z]*',
			message => _('Invalid input for country.') },
		"ROOTCERT_HOSTNAME"     => { type => "ip_address_or_fqdn", required => 1,
			empty_message => _('Hostname cannot be empty.'), message => _('Invalid input for hostname.') },
	]))[0] // "";
	goto ROOTCERT_ERROR if ($errormessage);
	if (length($cgiparams{'ROOTCERT_EMAIL'}) > 40) {
	    $errormessage = _('Email address is too long; it should not be longer than 40 characters.');
	    &UI::Validate::mark("ROOTCERT_EMAIL");
	    goto ROOTCERT_ERROR;
	}

	# Copy the cgisettings to vpnsettings and save the configfile
	$vpnsettings{'ROOTCERT_ORGANIZATION'}	= $cgiparams{'ROOTCERT_ORGANIZATION'};
	$vpnsettings{'ROOTCERT_HOSTNAME'}	= $cgiparams{'ROOTCERT_HOSTNAME'};
	$vpnsettings{'ROOTCERT_EMAIL'}	 	= $cgiparams{'ROOTCERT_EMAIL'};
	$vpnsettings{'ROOTCERT_OU'}		= $cgiparams{'ROOTCERT_OU'};
	$vpnsettings{'ROOTCERT_CITY'}		= $cgiparams{'ROOTCERT_CITY'};
	$vpnsettings{'ROOTCERT_STATE'}		= $cgiparams{'ROOTCERT_STATE'};
	$vpnsettings{'ROOTCERT_COUNTRY'}	= $cgiparams{'ROOTCERT_COUNTRY'};
	&writesettings();

	# Replace empty strings with a .
	(my $ou = $cgiparams{'ROOTCERT_OU'}) =~ s/^\s*$/\./;
	(my $city = $cgiparams{'ROOTCERT_CITY'}) =~ s/^\s*$/\./;
	(my $state = $cgiparams{'ROOTCERT_STATE'}) =~ s/^\s*$/\./;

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

	# Create the CA certificate
	my $rc = &General::system({ input => $input }, '/usr/bin/openssl', 'req', '-x509', '-nodes',
		'-days', '999999', '-newkey', 'rsa:4096', '-sha512',
		'-keyout', "${General::swroot}/ovpn/ca/cakey.pem",
		'-out', "${General::swroot}/ovpn/ca/cacert.pem",
		'-config', "/usr/share/openvpn/ovpn.cnf");
	if ($rc) {
	    $errormessage = "@{[ _('OpenSSL Produced an Error:') ]} $rc";
	    unlink ("${General::swroot}/ovpn/ca/cakey.pem");
	    unlink ("${General::swroot}/ovpn/ca/cacert.pem");
	    goto ROOTCERT_ERROR;
	}

	# Pass the subject on standard input
	$input = join("", map { "$_\n" } (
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

	# Create the Host certificate request
	$rc = &General::system({ input => $input }, '/usr/bin/openssl', 'req', '-nodes',
		'-newkey', 'rsa:4096',
		'-keyout', "${General::swroot}/ovpn/certs/serverkey.pem",
		'-out', "${General::swroot}/ovpn/certs/serverreq.pem",
		'-extensions', 'server',
		'-config', "/usr/share/openvpn/ovpn.cnf");
	if ($rc) {
	    $errormessage = "@{[ _('OpenSSL Produced an Error:') ]} $rc";
	    unlink ("${General::swroot}/ovpn/certs/serverkey.pem");
	    unlink ("${General::swroot}/ovpn/certs/serverreq.pem");
	    goto ROOTCERT_ERROR;
	}

	# Sign the host certificate request
	# This system call is safe, because all argeuments are passed as an array.
	system('/usr/bin/openssl', 'ca', '-days', '999999',
		'-batch', '-notext',
		'-in',  "${General::swroot}/ovpn/certs/serverreq.pem",
		'-out', "${General::swroot}/ovpn/certs/servercert.pem",
		'-extensions', 'server',
		'-config', "/usr/share/openvpn/ovpn.cnf");
	if ($?) {
	    $errormessage = "@{[ _('OpenSSL Produced an Error:') ]} $?";
	    unlink ("${General::swroot}/ovpn/ca/cakey.pem");
	    unlink ("${General::swroot}/ovpn/ca/cacert.pem");
	    unlink ("${General::swroot}/ovpn/serverkey.pem");
	    unlink ("${General::swroot}/ovpn/certs/serverreq.pem");
	    unlink ("${General::swroot}/ovpn/certs/servercert.pem");
	    &General::cleanssldatabase("${General::swroot}/ovpn/certs");
	    goto ROOTCERT_ERROR;
	} else {
	    unlink ("${General::swroot}/ovpn/certs/serverreq.pem");
	    &deletebackupcert();
	}

	# Create an empty CRL
	# System call is safe, because all arguments are passed as array.
	system('/usr/bin/openssl', 'ca', '-gencrl',
		'-out', "${General::swroot}/ovpn/crls/cacrl.pem",
		'-config', "/usr/share/openvpn/ovpn.cnf" );
	if ($?) {
	    $errormessage = "@{[ _('OpenSSL Produced an Error:') ]} $?";
	    unlink ("${General::swroot}/ovpn/certs/serverkey.pem");
	    unlink ("${General::swroot}/ovpn/certs/servercert.pem");
	    unlink ("${General::swroot}/ovpn/ca/cacert.pem");
	    unlink ("${General::swroot}/ovpn/crls/cacrl.pem");
	    &General::cleanssldatabase("${General::swroot}/ovpn/certs");
	    goto ROOTCERT_ERROR;
#	} else {
#	    &cleanssldatabase();
	}
	# Create ta.key for tls-auth
	# This system call is safe, because all arguments are passed as an array.
	system('/usr/sbin/openvpn', '--genkey', 'secret', "${General::swroot}/ovpn/certs/ta.key");
	if ($?) {
	    $errormessage = "@{[ _('OpenSSL Produced an Error:') ]} $?";
	    &General::cleanssldatabase("${General::swroot}/ovpn/certs");
	    goto ROOTCERT_ERROR;
	}
	goto ROOTCERT_SUCCESS;
    }
    ROOTCERT_ERROR:
    if ($cgiparams{'ACTION'} ne '') {
	&Header::showhttpheaders();
	&Header::openpage(_('OpenVPN'), 1, '');

	# Show any errors
	&Header::errorbox($errormessage);

	&Header::openbox('100%', 'LEFT', "@{[ _('Generate Root/Host Certificates') ]}");
	my $legend = &Header::required() . " " . &Header::escape(_('Required Field'));

	my $form = UI::Form->new(values => \%cgiparams, upload => 1);

	$form->text("ROOTCERT_ORGANIZATION", _('Organization Name:'), mark_required => 1, size => 32);
	$form->text("ROOTCERT_HOSTNAME", _('IPFire\'s Hostname:'), mark_required => 1, size => 32);
	$form->text("ROOTCERT_EMAIL", _('Your email address:'), size => 32);
	$form->text("ROOTCERT_OU", _('Your department:'), size => 32);
	$form->text("ROOTCERT_CITY", _('City:'), size => 32);
	$form->text("ROOTCERT_STATE", _('State or Province:'), size => 32);
	$form->select("ROOTCERT_COUNTRY", _('Country:'), options => [
		map { [ $Countries::countries{$_}, $_ ] } sort keys %Countries::countries
	]);
	$form->row(undef, $form->button(_('Generate Root/Host Certificates')), row_class => "action");
	$form->row(undef, $legend);

	$form->section(undef);

	$form->file("FH", _('Upload PKCS12 File:'), mark_required => 1, size => 32);
	$form->password("P12_PASS", _('PKCS12 File Password:'), size => 32, value => $cgiparams{'P12_PASS'});
	$form->row(undef, $form->button(_('Upload PKCS12 File')), row_class => "action");
	$form->row(undef, $legend);

	print $form->render();
	&Header::closebox();
	print "<div class='has-text-centered'><a href='/cgi-bin/ovpnmain.cgi'>@{[ _('Back') ]}</a></div>";
	&Header::closepage();
        exit(0)
    }

    ROOTCERT_SUCCESS:
    chmod(0600, "${General::swroot}/ovpn/certs/serverkey.pem");

###
### Enable/Disable connection
###

}elsif ($cgiparams{'ACTION'} eq _('Enable or Disable')) {
    &General::readhasharray("${General::swroot}/ovpn/ovpnconfig", \%confighash);
    my $n2nactive = '';
    my @ps = &General::system_output("/bin/ps", "ax");

    if(grep(/\Q$confighash{$cgiparams{'KEY'}}[1]\E/, @ps)) {
	$n2nactive = "1";
    }

    if ($confighash{$cgiparams{'KEY'}}) {
		if ($confighash{$cgiparams{'KEY'}}[0] eq 'off') {
			$confighash{$cgiparams{'KEY'}}[0] = 'on';
			&General::writehasharray("${General::swroot}/ovpn/ovpnconfig", \%confighash);

			if ($confighash{$cgiparams{'KEY'}}[3] eq 'net'){
				&General::system("/usr/local/bin/openvpnctrl", "n2n", "start", "$confighash{$cgiparams{'KEY'}}[1]");
			}
		} else {

			$confighash{$cgiparams{'KEY'}}[0] = 'off';
			&General::writehasharray("${General::swroot}/ovpn/ovpnconfig", \%confighash);

			if ($confighash{$cgiparams{'KEY'}}[3] eq 'net'){
				if ($n2nactive ne '') {
					&General::system("/usr/local/bin/openvpnctrl", "n2n", "stop", "$confighash{$cgiparams{'KEY'}}[1]");
				}
			}
		}
  }

###
### Download OpenVPN client package
###

} elsif ($cgiparams{'ACTION'} eq _('Download Client Configuration')) {
	&General::readhasharray("${General::swroot}/ovpn/ovpnconfig", \%confighash);
	my $file = '';
	my $clientovpn = '';
	my $tempdir = tempdir( CLEANUP => 1 );
	my $zippath = "$tempdir/";

	# N2N
	if ($confighash{$cgiparams{'KEY'}}[3] eq 'net'){
		my $zipname = "$confighash{$cgiparams{'KEY'}}[1]-Client.zip";
		my $zippathname = "$zippath$zipname";
		$clientovpn = "$confighash{$cgiparams{'KEY'}}[1].conf";
		my @ovsubnettemp =  split(/\./,$confighash{$cgiparams{'KEY'}}[27]);
		my $ovsubnet =  "$ovsubnettemp[0].$ovsubnettemp[1].$ovsubnettemp[2]";
		my $tunmtu = '';
		my @remsubnet = split(/\//,$confighash{$cgiparams{'KEY'}}[8]);
		my $n2nfragment = '';

		my @content = ();

		my $zip = Archive::Zip->new();
		push(@content, "# IPFire n2n Open VPN Client Config by ummeegge und m.a.d\n");
		push(@content, "# \n");
		push(@content, "# User Security\n");
		push(@content, "user nobody\n");
		push(@content, "group nobody\n");
		push(@content, "persist-tun\n");
		push(@content, "script-security 2\n");
		push(@content, "# IP/DNS for remote Server Gateway\n");
		push(@content, "remote $vpnsettings{'VPN_IP'}\n");
		push(@content, "float\n");
		push(@content, "# IP adresses of the VPN Subnet\n");
		push(@content, "ifconfig $ovsubnet.2 $ovsubnet.1\n");
		push(@content, "# Server Gateway Network\n");
		push(@content, "route $remsubnet[0] $remsubnet[1]\n");
		push(@content, "# tun Device\n");
		push(@content, "dev tun\n");
		push(@content, "# Port and Protokoll\n");
		push(@content, "port $confighash{$cgiparams{'KEY'}}[29]\n");

		if ($confighash{$cgiparams{'KEY'}}[28] eq 'tcp') {
			push(@content, "proto tcp4-client\n");
			push(@content, "# Packet size\n");
			if ($confighash{$cgiparams{'KEY'}}[31] eq '') {
				$tunmtu = '1400';
			} else {
				$tunmtu = $confighash{$cgiparams{'KEY'}}[31];
			}
			push(@content, "tun-mtu $tunmtu\n");
		}

		if ($confighash{$cgiparams{'KEY'}}[28] eq 'udp') {
			push(@content, "proto udp4\n");
			push(@content, "# Paketsize\n");
			if ($confighash{$cgiparams{'KEY'}}[31] eq '') {
				$tunmtu = '1500';
			} else {
				$tunmtu = $confighash{$cgiparams{'KEY'}}[31];
			}
			push(@content, "tun-mtu $tunmtu\n");
			if ($confighash{$cgiparams{'KEY'}}[24] ne '') {
				push(@content, "fragment $confighash{$cgiparams{'KEY'}}[24]\n");
			}
			if ($confighash{$cgiparams{'KEY'}}[23] eq 'on') {
				push(@content, "mssfix\n");
			} else {
				push(@content, "mssfix 0\n");
			}
		}

		# Check host certificate if X509 is RFC3280 compliant.
		# If not, old --ns-cert-type directive will be used.
		# If appropriate key usage extension exists, new --remote-cert-tls directive will be used.
		my @hostcert = &General::system_output("/usr/bin/openssl", "x509", "-text", "-in", "${General::swroot}/ovpn/certs/servercert.pem");
		if (! grep(/TLS Web Server Authentication/, @hostcert)) {
			push(@content, "ns-cert-type server\n");
		} else {
			push(@content, "remote-cert-tls server\n");
		}
		push(@content, "# Auth. Client\n");
		push(@content, "tls-client\n");
		push(@content, "# Cipher\n");
		push(@content, "cipher $confighash{$cgiparams{'KEY'}}[40]\n");

		if ($confighash{$cgiparams{'KEY'}}[4] eq 'cert' && -f "${General::swroot}/ovpn/certs/$confighash{$cgiparams{'KEY'}}[1].p12") {
			push(@content, "pkcs12 ${General::swroot}/ovpn/certs/$confighash{$cgiparams{'KEY'}}[1].p12\r\n");
			$zip->addFile( "${General::swroot}/ovpn/certs/$confighash{$cgiparams{'KEY'}}[1].p12", "$confighash{$cgiparams{'KEY'}}[1].p12") or die "Can't add file $confighash{$cgiparams{'KEY'}}[1].p12\n";
		}

		# If GCM cipher is used, do not use --auth
		unless (($confighash{$cgiparams{'KEY'}}[40] eq 'AES-256-GCM') ||
			($confighash{$cgiparams{'KEY'}}[40] eq 'AES-192-GCM') ||
			($confighash{$cgiparams{'KEY'}}[40] eq 'AES-128-GCM')) {
			push(@content, "# HMAC algorithm\n");
			push(@content, "auth $confighash{$cgiparams{'KEY'}}[39]\n");
		}

		if ($confighash{$cgiparams{'KEY'}}[30] eq 'on') {
			push(@content, "# Enable Compression\n");
			push(@content, "comp-lzo\n");
		}
		push(@content, "# Debug Level\n");
		push(@content, "verb 3\n");
		push(@content, "# Tunnel check\n");
		push(@content, "keepalive 10 60\n");
		push(@content, "# Start as daemon\n");
		push(@content, "daemon $confighash{$cgiparams{'KEY'}}[1]n2n\n");
		push(@content, "writepid /var/run/$confighash{$cgiparams{'KEY'}}[1]n2n.pid\n");
		# The importing side replaces this, but older versions use it as it is
		push(@content, "# Activate Management Interface and Port\n");
		push(@content, "management localhost $confighash{$cgiparams{'KEY'}}[29]\n");
		push(@content, "# remsub $confighash{$cgiparams{'KEY'}}[11]\n");
		if (&iscertlegacy("${General::swroot}/ovpn/certs/$confighash{$cgiparams{'KEY'}}[1]")) {
			push(@content, "providers legacy default\n");
		}
		&General::write_file("$tempdir/$clientovpn", @content) or die "Unable to open tempfile: $!";

		$zip->addFile( "$tempdir/$clientovpn", $clientovpn) or die "Can't add file $clientovpn\n";
		my $status = $zip->writeToFileNamed($zippathname);

		&Header::send_file($zippathname, $zipname, "application/x-download")
			or die "Unable to open $zippathname: $!";

	# RW
	} else {
		my $name = $confighash{$cgiparams{'KEY'}}[1];

		# Send HTTP Headers
		&Header::showhttpheaders({
			"Content-Type" => "application/x-openvpn-profile",
			"Content-Disposition" => "attachment; filename=${name}.ovpn",
		});

		print "########################################################################\n";
		print "# IPFire OpenVPN Client Configuration for \"${name}\"\n";
		print "########################################################################\n";

		# This is a client
		print "client\n";

		# This is a layer 3 VPN
		print "dev tun\n";

		# Point the client to this server
		print "remote $vpnsettings{'VPN_IP'} $vpnsettings{'DDEST_PORT'}\n";
		print "proto $vpnsettings{'DPROTOCOL'}\n";

		# Ask the client to verify the server certificate
		if (&is_cert_rfc3280_compliant("${General::swroot}/ovpn/certs/servercert.pem")) {
			print "remote-cert-tls server\n";
		}

		# The client has to expect the common name that is in the certificate, which is not
		# necessarily the name that was entered when the certificate was created
		my $cn = &General::x509_common_name("${General::swroot}/ovpn/certs/servercert.pem");
		if (!defined $cn || $cn eq "" || $cn =~ m/[\x00-\x1f\x7f"\\]/) {
			$cn = $vpnsettings{'ROOTCERT_HOSTNAME'};
		}

		# Names with spaces need to be quoted
		$cn = "\"$cn\"" if ($cn =~ m/\s/);

		print "verify-x509-name $cn name\n";

		if ($vpnsettings{'MSSFIX'} eq 'on') {
			print "mssfix\n";
	    } else {
			print "mssfix 0\n";
	    }
	    if ($vpnsettings{'FRAGMENT'} ne '' && $vpnsettings{'DPROTOCOL'} ne 'tcp' ) {
			print "fragment $vpnsettings{'FRAGMENT'}\n";
	    }

		# We no longer send any cryptographic configuration since 2.6.
		# That way, we will be able to push this from the server.
		# Therefore we always mandate NCP for new clients.

		if ($vpnsettings{'DAUTH'} ne "") {
			print "auth $vpnsettings{'DAUTH'}\n";
		}

		# Set a fake user name for authentication
		print "auth-user-pass\n";
		print "auth-token-user USER\n";

		# If the server is asking for TOTP this needs to happen interactively
		print "auth-retry interact\n";

		# Add provider line if certificate is legacy type
		if (&iscertlegacy("${General::swroot}/ovpn/certs/$confighash{$cgiparams{'KEY'}}[1]")) {
			print "providers legacy default\n";
		}

		# PKCS12
		my $p12 = &General::read_file("${General::swroot}/ovpn/certs/${name}.p12");
		print "\n<pkcs12>\n";
		print &MIME::Base64::encode_base64($p12);
		print "</pkcs12>\n";

		# TLS auth
		if ($vpnsettings{'TLSAUTH'} eq 'on') {
			open(FILE, "<${General::swroot}/ovpn/certs/ta.key");
			print "\n<tls-auth>\n";
			while (<FILE>) {
				chomp($_);
				print "$_\n";
			}
			print "</tls-auth>\n";
			close(FILE);
		}
	}

	exit (0);
###
### Remove connection
###


} elsif ($cgiparams{'ACTION'} eq _('Remove')) {
	&General::readhasharray("${General::swroot}/ovpn/ovpnconfig", \%confighash);

	if ($confighash{$cgiparams{'KEY'}}) {
		# Revoke certificate if certificate was deleted and rewrite the CRL
		&General::system("/usr/bin/openssl", "ca", "-revoke", "${General::swroot}/ovpn/certs/$confighash{$cgiparams{'KEY'}}[1]cert.pem", "-config", "/usr/share/openvpn/ovpn.cnf");
		&General::system("/usr/bin/openssl", "ca", "-gencrl", "-out", "${General::swroot}/ovpn/crls/cacrl.pem", "-config", "/usr/share/openvpn/ovpn.cnf");

		if ($confighash{$cgiparams{'KEY'}}[3] eq 'net') {
			# Stop the N2N connection before it is removed
			&General::system("/usr/local/bin/openvpnctrl", "n2n", "stop", "$confighash{$cgiparams{'KEY'}}[1]");

			my $conffile = glob("${General::swroot}/ovpn/n2nconf/$confighash{$cgiparams{'KEY'}}[1]/$confighash{$cgiparams{'KEY'}}[1].conf");
			my $certfile = glob("${General::swroot}/ovpn/certs/$confighash{$cgiparams{'KEY'}}[1].p12");
			unlink ($certfile);
			unlink ($conffile);

			if (-e "${General::swroot}/ovpn/n2nconf/$confighash{$cgiparams{'KEY'}}[1]") {
				rmdir ("${General::swroot}/ovpn/n2nconf/$confighash{$cgiparams{'KEY'}}[1]") || die "Kann Verzeichnis nicht loeschen: $!";
			}
		}

		unlink ("${General::swroot}/ovpn/certs/$confighash{$cgiparams{'KEY'}}[1]cert.pem");
		unlink ("${General::swroot}/ovpn/certs/$confighash{$cgiparams{'KEY'}}[1].p12");

		# Delete CCD files and routes

		if (-f "${General::swroot}/ovpn/ccd/$confighash{$cgiparams{'KEY'}}[2]")
		{
			unlink "${General::swroot}/ovpn/ccd/$confighash{$cgiparams{'KEY'}}[2]";
		}

		&General::readhasharray("${General::swroot}/ovpn/ccdroute", \%ccdroutehash);
		foreach my $key (keys %ccdroutehash) {
			if ($ccdroutehash{$key}[0] eq $confighash{$cgiparams{'KEY'}}[1]){
				delete $ccdroutehash{$key};
			}
		}
		&General::writehasharray("${General::swroot}/ovpn/ccdroute", \%ccdroutehash);

		&General::readhasharray("${General::swroot}/ovpn/ccdroute2", \%ccdroute2hash);
		foreach my $key (keys %ccdroute2hash) {
			if ($ccdroute2hash{$key}[0] eq $confighash{$cgiparams{'KEY'}}[1]){
				delete $ccdroute2hash{$key};
			}
		}
		&General::writehasharray("${General::swroot}/ovpn/ccdroute2", \%ccdroute2hash);
		&writeserverconf;

		&General::system("/usr/local/bin/openvpnctrl", "n2n", "delete", "$confighash{$cgiparams{'KEY'}}[1]");

		delete $confighash{$cgiparams{'KEY'}};
		&General::system("/usr/bin/openssl", "ca", "-gencrl", "-out", "${General::swroot}/ovpn/crls/cacrl.pem", "-config", "/usr/share/openvpn/ovpn.cnf");
		&General::writehasharray("${General::swroot}/ovpn/ovpnconfig", \%confighash);

	} else {
		$errormessage = _('Invalid key.');
	}
	&General::firewall_reload();

###
### Download PKCS12 file
###
} elsif ($cgiparams{'ACTION'} eq _('Download PKCS12 File')) {
    &General::readhasharray("${General::swroot}/ovpn/ovpnconfig", \%confighash);

    &Header::send_file("${General::swroot}/ovpn/certs/$confighash{$cgiparams{'KEY'}}[1].p12",
	"$confighash{$cgiparams{'KEY'}}[1].p12", "application/octet-stream");
    exit (0);

###
### Display certificate
###
} elsif ($cgiparams{'ACTION'} eq _('Show File')) {
    &General::readhasharray("${General::swroot}/ovpn/ovpnconfig", \%confighash);

    if ( -f "${General::swroot}/ovpn/certs/$confighash{$cgiparams{'KEY'}}[1]cert.pem") {
	&Header::showhttpheaders();
	&Header::openpage(_('OpenVPN'), 1, '');
	&Header::openbox('100%', 'LEFT', "@{[ _('Certificate') ]}");
	my @output = &General::system_output("/usr/bin/openssl", "x509", "-text", "-in", "${General::swroot}/ovpn/certs/$confighash{$cgiparams{'KEY'}}[1]cert.pem");
	my $output = &Header::escape(join("", @output));
	print "<pre>$output</pre>\n";
	&Header::closebox();
	print "<div class='has-text-centered'><a href='/cgi-bin/ovpnmain.cgi'>@{[ _('Back') ]}</a></div>";
	&Header::closepage();
	exit(0);
    }

###
### Display OTP QRCode
###
} elsif ($cgiparams{'ACTION'} eq _('Show OTP QRCode')) {
   &General::readhasharray("${General::swroot}/ovpn/ovpnconfig", \%confighash);

   my $qrcode = Imager::QRCode->new(
      size          => 6,
      margin        => 0,
      version       => 0,
      level         => 'M',
      mode          => '8-bit',
      casesensitive => 1,
      lightcolor    => Imager::Color->new(255, 255, 255),
      darkcolor     => Imager::Color->new(0, 0, 0),
   );
   my $cn = uri_encode($confighash{$cgiparams{'KEY'}}[2]);
   my $secret = encode_base32(pack('H*', $confighash{$cgiparams{'KEY'}}[44]));
   my $issuer = uri_encode("$mainsettings{'HOSTNAME'}.$mainsettings{'DOMAINNAME'}");
   my $qrcodeimg = $qrcode->plot("otpauth://totp/$cn?secret=$secret&issuer=$issuer");
   my $qrcodeimgdata;
   $qrcodeimg->write(data => \$qrcodeimgdata, type=> 'png')
      or die $qrcodeimg->errstr;
   $qrcodeimgdata = encode_base64($qrcodeimgdata, '');

   &Header::showhttpheaders();
   &Header::openpage(_('OpenVPN'), 1, '');
   &Header::openbox('100%', 'LEFT', "@{[ _('OTP QRCode') ]}");
   print <<END;
<p>@{[ _('Secret:') ]} $secret</p>
<p><img alt="@{[ _('OTP QRCode') ]}" src="data:image/png;base64,$qrcodeimgdata"></p>
END
   &Header::closebox();
   print "<div class='has-text-centered'><a href='/cgi-bin/ovpnmain.cgi'>@{[ _('Back') ]}</a></div>";
   &Header::closepage();
   exit(0);

###
### Display tls-auth key
###
} elsif ($cgiparams{'ACTION'} eq _('Show tls-auth Key')) {

    if (! -e "${General::swroot}/ovpn/certs/ta.key") {
	$errormessage = _('<strong>Not</strong> present');
	} else {
		&Header::showhttpheaders();
		&Header::openpage(_('OpenVPN'), 1, '');
		&Header::openbox('100%', 'LEFT', "@{[ _('TLS Authentication Key') ]}");

		my $output = &General::read_file("${General::swroot}/ovpn/certs/ta.key");
		$output = &Header::escape($output);
		print "<pre>$output</pre>\n";
		&Header::closebox();
		print "<div class='has-text-centered'><a href='/cgi-bin/ovpnmain.cgi'>@{[ _('Back') ]}</a></div>";
		&Header::closepage();
		exit(0);
    }

###
### Display Certificate Revoke List
###
} elsif ($cgiparams{'ACTION'} eq _('Show Certificate Revocation List')) {
#    &General::readhasharray("${General::swroot}/ovpn/ovpnconfig", \%confighash);

    if (! -e "${General::swroot}/ovpn/crls/cacrl.pem") {
	$errormessage = _('<strong>Not</strong> present');
	} else {
	&Header::showhttpheaders();
	&Header::openpage(_('OpenVPN'), 1, '');
	&Header::openbox('100%', 'LEFT', "@{[ _('Certificate Revocation List') ]}");
	my @output = &General::system_output("/usr/bin/openssl", "crl", "-text", "-noout", "-in", "${General::swroot}/ovpn/crls/cacrl.pem");
	my $output = &Header::escape(join("", @output));
	print "<pre>$output</pre>\n";
	&Header::closebox();
	print "<div class='has-text-centered'><a href='/cgi-bin/ovpnmain.cgi'>@{[ _('Back') ]}</a></div>";
	&Header::closepage();
	exit(0);
    }

###
### Advanced Server Settings
###

} elsif ($cgiparams{'ACTION'} eq _('Advanced Settings')) {
ADV_ERROR:
	# Split data ciphers
	my @data_ciphers = split(/\|/, $vpnsettings{'DATACIPHERS'});

	# Routes
	$vpnsettings{'ROUTES_PUSH'} =~ s/\|/\n/g;

    &Header::showhttpheaders();
    &Header::openpage(_('OpenVPN'), 1, '');

	# Show any errors
	&Header::errorbox($errormessage);

    &Header::opensection();

	# Format DNS and WINS servers as comma-separated
	my $dns_servers  = join(", ", split(/\|/, $vpnsettings{'DHCP_DNS'}));
	my $wins_servers = join(", ", split(/\|/, $vpnsettings{'DHCP_WINS'}));

	my $bit = _('Bit');

	my $form = UI::Form->new(values => \%vpnsettings, upload => 1, title => _('Protocol Settings'),
		rules => \@ADVANCED_RULES);

	$form->select("DPROTOCOL", _('Transport Protocol'), options => [
		[ "udp", "UDP" ],
		[ "tcp", "TCP" ],
	]);
	$form->number("DDEST_PORT", _('Destination Port'));
	$form->number("DMTU", _('MTU'), min => 1280, max => 9000);
	$form->checkbox("MSSFIX", "mssfix");
	$form->text("FRAGMENT", "fragment");

	$form->section(_('Cryptographic Settings'));

	$form->select("DATACIPHERS", _('Ciphers'), multiple => 1,
		selected => \@data_ciphers,
		options => [ map { [ $_, $CIPHERS{$_} // $_ ] } @SUPPORTED_CIPHERS ]);
	$form->select("DAUTH", _('Hash Algorithm'), options => [
		[ "whirlpool", "Whirlpool (512 $bit, " . _('Deprecated') . ")" ],
		[ "SHA512",    "SHA2 (512 $bit)" ],
		[ "SHA384",    "SHA2 (384 $bit)" ],
		[ "SHA256",    "SHA2 (256 $bit)" ],
		[ "SHA1",      "SHA1 (160 $bit, " . _('Weak') . ")" ],
	]);
	$form->checkbox("TLSAUTH", _('TLS Channel Protection:'));
	$form->select("DCIPHER", _('Fallback Cipher'), options => [
		[ "",                 "- " . _('Disabled') . " -" ],
		[ "AES-256-GCM",      "AES-GCM (256 $bit)" ],
		[ "AES-192-GCM",      "AES-GCM (192 $bit)" ],
		[ "AES-128-GCM",      "AES-GCM (128 $bit)" ],
		[ "CAMELLIA-256-CBC", "CAMELLIA-CBC (256 $bit)" ],
		[ "CAMELLIA-192-CBC", "CAMELLIA-CBC (192 $bit)" ],
		[ "CAMELLIA-128-CBC", "CAMELLIA-CBC (128 $bit)" ],
		[ "AES-256-CBC",      "AES-CBC (256 $bit)" ],
		[ "AES-192-CBC",      "AES-CBC (192 $bit)" ],
		[ "AES-128-CBC",      "AES-CBC (128 $bit)" ],
		[ "SEED-CBC",         "SEED-CBC (128 $bit, " . _('Deprecated') . ")" ],
		[ "DES-EDE3-CBC",     "DES-EDE3-CBC (192 $bit, " . _('Deprecated') . ")" ],
		[ "DESX-CBC",         "DESX-CBC (192 $bit, " . _('Deprecated') . ")" ],
		[ "DES-EDE-CBC",      "DES-EDE-CBC (128 $bit, " . _('Deprecated') . ")" ],
		[ "BF-CBC",           "BF-CBC (128 $bit, " . _('Deprecated') . ")" ],
		[ "CAST5-CBC",        "CAST5-CBC (128 $bit, " . _('Deprecated') . ")" ],
	]);
	$form->row("", &Header::escape(_('This cipher is being used by clients that do not support cipher negotiation.')));

	$form->section(_('DHCP Settings'));

	$form->text("DHCP_DOMAIN", "Domain", size => 30);
	$form->text("DHCP_DNS", "DNS", size => 30, value => $dns_servers);
	$form->text("DHCP_WINS", "WINS", size => 30, value => $wins_servers);

	$form->section(_('Routing Settings'));

	$form->checkbox("REDIRECT_GW_DEF1", _('Push Default Route'));
	$form->textarea("ROUTES_PUSH", _('Custom Routes'), cols => 26, rows => 6, wrap => "off");

	$form->section(_('Miscellaneous Settings'));

	$form->text("MAX_CLIENTS", "Max-Clients");

	$form->submit(_('Save Advanced Settings'));
	$form->submit(_('Cancel'), formnovalidate => 1);

	print $form->render();

    &Header::closesection();

    &Header::closepage();
    exit(0);


# Add, delete or edit CCD net

} elsif ($cgiparams{'ACTION'} eq _('Static IP Address Pools') ||
		$cgiparams{'ACTION'} eq "ccd-add" ||
		$cgiparams{'ACTION'} eq "ccd-delete" ||
		$cgiparams{'ACTION'} eq "ccd-edit" ||
		$cgiparams{'ACTION'} eq 'ccd-edit-save'){
	&Header::showhttpheaders();

	&Header::openpage(_('Static IP Address Pools'), 1, '');


	# Delete?
	if ($cgiparams{'ACTION'} eq "ccd-delete") {
		$errormessage = &delccdnet($cgiparams{'name'});

	# Save after edit?
	} elsif ($cgiparams{'ACTION'} eq 'ccd-edit-save') {
		$errormessage = (&UI::Validate::check(\%cgiparams, \@CCD_RULES))[0]
			// &modccdnet($cgiparams{'subnet'}, $cgiparams{'name'});

		# Clear inputs
		if ($errormessage eq "") {
			$cgiparams{"name"} = "";
			$cgiparams{"subnet"} = "";
		}

	# Add?
	} elsif ($cgiparams{'ACTION'} eq "ccd-add") {
		$errormessage = (&UI::Validate::check(\%cgiparams, \@CCD_RULES))[0]
			// &addccdnet($cgiparams{'name'}, $cgiparams{'subnet'});

		# Clear inputs
		if ($errormessage eq "") {
			$cgiparams{"name"} = "";
			$cgiparams{"subnet"} = "";
		}
	}

	&Header::errorbox($errormessage);

	my %ccdconfhash = ();
	&General::readhasharray("${General::swroot}/ovpn/ccd.conf", \%ccdconfhash);

	my $table = UI::Table->new(
		columns => [
			{ title => _('Name'), row_header => 1 },
			{ title => _('Network'), align => "center" },
			{ title => _('Used Addresses'), align => "center" },
		],
		legend => 0,
	);

	foreach my $key (sort { uc($ccdconfhash{$a}[0]) cmp uc($ccdconfhash{$b}[0]) } keys %ccdconfhash) {
		my $name   = $ccdconfhash{$key}[0];
		my $subnet = $ccdconfhash{$key}[1];

		my $ccdhosts = scalar &get_addresses_in_use($subnet);
		my $maxhosts = &ccdmaxclients($subnet);

		$table->add_row([ $name, $subnet, "${ccdhosts}/${maxhosts}" ], actions => [
			{ action => 'ccd-edit', image => "edit", hidden => { name => $name, subnet => $subnet } },
			{ action => 'ccd-delete', image => "remove", hidden => { name => $name } },
		]);
	}

	# There is nothing to show without any networks
	if ($table->rows()) {
		&Header::opensection();
		print $table->render();
		&Header::closesection();
	}

	# A network is still being edited if it could not be saved
	my $editing = ($cgiparams{'ACTION'} eq "ccd-edit" || ($cgiparams{'ACTION'} eq "ccd-edit-save" && $errormessage));

	&Header::openbox('100%', 'LEFT', $editing ? _('Change Network') : _('Add Network'));

	# The subnet cannot be edited
	my $readonly = $editing;
	my $action   = $editing ? "ccd-edit-save" : "ccd-add";

	my $form = UI::Form->new(values => \%cgiparams, hidden => { ACTION => $action }, rules => \@CCD_RULES);

	$form->text("name", _('Name'));
	$form->text("subnet", _('Subnet'), readonly => $readonly);

	$form->submit(_('Save'), name => undef);

	print $form->render();
	&Header::closebox();

	print <<END;
		<div class="has-text-centered">
			<a href='/cgi-bin/ovpnmain.cgi'>@{[ _('Back') ]}</a>
		</div>
END

	&Header::closepage();

	exit(0);

###
### Openvpn Connections Statistics
###
} elsif ($cgiparams{'ACTION'} eq _('OpenVPN Connection Statistics')) {
	&Header::showhttpheaders();
	&Header::openpage(_('OpenVPN Connection Statistics'), 1, '');

	&Header::opensection();

	my $table = UI::Table->new(
		columns => [
			{ title => _('Name'), row_header => 1 },
			{ title => _('Status') },
			{ title => _('Real Address'), align => "center" },
			{ title => _('Country'), align => "center", html => 1 },
			{ title => _('Virtual Address'), align => "center" },
			{ title => _('Logged in At'), align => "center" },
			{ title => _('Sent'), align => "right" },
			{ title => _('Received'), align => "right" },
			{ title => _('Last Activity'), align => "right" },
		],
	);

	my %status = &General::parse_openvpn_status(
		&General::system_output({ stderr => 0 }, "/usr/local/bin/openvpnctrl", "rw", "log"));

	# Find the clients and their last activity by their common name
	my %clients = map { $_->{'Common Name'} => $_ } @{ $status{'clients'} };
	my %routes  = map { $_->{'Common Name'} => $_ } @{ $status{'routes'} };

	&General::readhasharray("${General::swroot}/ovpn/ovpnconfig", \%confighash);

	# Show all roadwarriors that we have configured
	foreach my $key (sort { ncmp($confighash{$a}[1], $confighash{$b}[1]) } keys %confighash) {
		next unless ($confighash{$key}[3] eq "host");

		my $name   = $confighash{$key}[1];
		my $client = $clients{ $confighash{$key}[2] };

		unless ($client) {
			$table->add_row([
				$name,
				{ text => _('DISCONNECTED'), class => "status is-disconnected" },
				{ text => "", colspan => 7 },
			]);

			next;
		}

		my $route = $routes{ $client->{'Common Name'} } || {};

		# Extract the IP address from [proto:]address:port
		my ($address) = ($client->{'Real Address'} =~ m/(\d+\.\d+\.\d+\.\d+)/);

		my $country   = &Location::Functions::lookup_country_code($address);
		my $flag_icon = &Location::Functions::get_flag_icon($country);

		$table->add_row([
			$name,
			{ text => _('CONNECTED'), class => "status is-connected" },
			$address,
			"<a href='country.cgi#" . &Header::escape($country) . "'>"
				. &Header::icon($flag_icon, title => $country) . "</a>",
			$client->{'Virtual Address'},
			$client->{'Connected Since'},
			&General::format_bytes($client->{'Bytes Sent'}),
			&General::format_bytes($client->{'Bytes Received'}),
			$route->{'Last Ref'},
		]);
	}

	print $table->render();

	my $status = $status{'updated'};

print <<END;
	<p class="has-text-centered">
		@{[ sprintf(_('The statistics were last updated at %s'), qq{<strong>@{[ &Header::escape($status) ]}</strong>}) ]}
	</p>
END
;

	&Header::closesection();

	print <<END;
		<p class="has-text-centered">
			<a href='/cgi-bin/ovpnmain.cgi'>@{[ _('Back') ]}</a>
		</p>
END

	&Header::closepage();

	exit(0);

###
### Download Certificate
###
} elsif ($cgiparams{'ACTION'} eq _('Download File')) {
    &General::readhasharray("${General::swroot}/ovpn/ovpnconfig", \%confighash);

    if ( -f "${General::swroot}/ovpn/certs/$confighash{$cgiparams{'KEY'}}[1]cert.pem") {
	&Header::send_file("${General::swroot}/ovpn/certs/$confighash{$cgiparams{'KEY'}}[1]cert.pem",
		"$confighash{$cgiparams{'KEY'}}[1]cert.pem", "application/octet-stream");
	exit (0);
    }

###
### Enable/Disable connection
###

} elsif ($cgiparams{'ACTION'} eq _('Enable or Disable')) {
    &General::readhasharray("${General::swroot}/ovpn/ovpnconfig", \%confighash);

    if ($confighash{$cgiparams{'KEY'}}) {
	   if ($confighash{$cgiparams{'KEY'}}[0] eq 'off') {
	    $confighash{$cgiparams{'KEY'}}[0] = 'on';
	    &General::writehasharray("${General::swroot}/ovpn/ovpnconfig", \%confighash);
	} else {
	    $confighash{$cgiparams{'KEY'}}[0] = 'off';
	    &General::writehasharray("${General::swroot}/ovpn/ovpnconfig", \%confighash);
	}
    } else {
	$errormessage = _('Invalid key.');
    }

} elsif ($cgiparams{'ACTION'} eq _('Add') && $cgiparams{'TYPE'} eq '') {
	&Header::showhttpheaders();
	&Header::openpage(_('OpenVPN'), 1, '');
	&Header::openbox('100%', 'LEFT', _('Connection Type'));

	my @types = (
		[ "host", _('Host-to-Net Virtual Private Network (RoadWarrior)') ],
	);

	if ( -s "${General::swroot}/ovpn/settings") {
		push(@types,
			[ "net", _('Net-to-Net Virtual Private Network') ],
			[ "net2net", _('Net-to-Net Virtual Private Network') . " (Upload Client Package)" ],
		);
	}

	my $form = UI::Form->new(upload => 1, title => _('Connection Type'));

	$form->radio("TYPE", undef, options => \@types, value => "host");

	if ( -s "${General::swroot}/ovpn/settings") {
		$form->file("FH", "", size => 30);
		$form->text("n2nname", "Import Connection Name", size => 30,
			help => _('Default:') . " Client Packagename");
	}

	$form->submit(_('Add'));

	print $form->render();

	&Header::closebox();
	print "<div class='has-text-centered'><a href='/cgi-bin/ovpnmain.cgi'>@{[ _('Back') ]}</a></div>";
	&Header::closepage();
	exit (0);

}  elsif (($cgiparams{'ACTION'} eq _('Add')) && ($cgiparams{'TYPE'} eq 'net2net')){

	my @firen2nconf;
	my @confdetails;
	my $uplconffilename ='';
	my $uplconffilename2 ='';
	my $uplp12name = '';
	my $uplp12name2 = '';
	my @rem_subnet;
	my @rem_subnet2;
	my @tmposupnet3;
	my $key;
	my @n2nname;

	&General::readhasharray("${General::swroot}/ovpn/ovpnconfig", \%confighash);

	# Check if a file is uploaded
	unless (ref ($cgiparams{'FH'})) {
		$errormessage = _('There was no file upload.');
		goto N2N_ERROR;
    }

# Move uploaded IPfire n2n package to temporary file

    (my $fh, my $filename) = tempfile( );
    if (copy ($cgiparams{'FH'}, $fh) != 1) {
		$errormessage = $!;
		goto N2N_ERROR;
    }

	my $zip = Archive::Zip->new();
	my $zipName = $filename;
	my $status = $zip->read( $zipName );
	if ($status != AZ_OK) {
		$errormessage = "Read of $zipName failed\n";
		goto N2N_ERROR;
	}

	my $tempdir = tempdir( CLEANUP => 1 );
	my @files = $zip->memberNames();

	# Only accept plain file names because they are used in paths
	foreach (@files) {
		if ($_ !~ /^[a-zA-Z0-9]+\.(conf|p12)\z/) {
			$errormessage = _('Please do not use special characters or blanks in the filename.');
			goto N2N_ERROR;
		}
	}

	# Validate the name of the connection because it is used in paths
	if ($cgiparams{'n2nname'} ne '' && ($cgiparams{'n2nname'} !~ /^[a-zA-Z0-9]+\z/ || length($cgiparams{'n2nname'}) > 60)) {
		$errormessage = _('Name must only contain characters.');
		goto N2N_ERROR;
	}

	for(@files) {
	$zip->extractMemberWithoutPaths($_,"$tempdir/$_");
	}
	my $countfiles = @files;

# Check if we have not more then 2 files

	if ( $countfiles == 2){
		foreach (@files){
			if ( $_ =~ /.conf$/){
				$uplconffilename = $_;
			}
			if ( $_ =~ /.p12$/){
				$uplp12name = $_;
			}
		}
		if (($uplconffilename eq '') || ($uplp12name eq '')){
			$errormessage = "Either no *.conf or no *.p12 file found\n";
			goto N2N_ERROR;
		}

		-e "$tempdir/$uplconffilename" or die 'Unable to open*.conf file';
		@firen2nconf = &General::read_file("$tempdir/$uplconffilename");
	} else {

		$errormessage = "Filecount does not match only 2 files are allowed\n";
		goto N2N_ERROR;
	}

 if ($cgiparams{'n2nname'} ne ''){

  $uplconffilename2 = "$cgiparams{'n2nname'}.conf";
  $uplp12name2 = "$cgiparams{'n2nname'}.p12";
  $n2nname[0] = $cgiparams{'n2nname'};
  my @n2nname2 = split(/\./,$uplconffilename);
  $n2nname2[0] =~ s/\n|\r//g;
  my $input1 = "${General::swroot}/ovpn/certs/$uplp12name";
	my $output1 = "${General::swroot}/ovpn/certs/$uplp12name2";
	my $input2 = "$n2nname2[0]n2n";
  my $output2 = "$n2nname[0]n2n";
  my $filename = "$tempdir/$uplconffilename";
  -e $filename or die 'Unable to open config file.';
	my @current = &General::read_file($filename, { keep_newlines => 1 });
	foreach (@current) {s/\Q$input1\E/$output1/g;}
	foreach (@current) {s/\Q$input2\E/$output2/g;}
  &General::write_file($filename, @current) or die 'Unable to open config file.';

    }else{
    $uplconffilename2 =  $uplconffilename;
    $uplp12name2 = $uplp12name;
    @n2nname = split(/\./,$uplconffilename);
    $n2nname[0] =~ s/\n|\r//g;
   }
    unless(-d "${General::swroot}/ovpn/n2nconf/"){mkdir "${General::swroot}/ovpn/n2nconf", 0755 or die "Unable to create dir $!";}
    unless(-d "${General::swroot}/ovpn/n2nconf/$n2nname[0]"){mkdir "${General::swroot}/ovpn/n2nconf/$n2nname[0]", 0770 or die "Unable to create dir $!";}

	# Remove any management interface and status file of the exporting side
	my @lines = &General::read_file("$tempdir/$uplconffilename", { keep_newlines => 1 });
	@lines = grep { !/^(?:#.*(?:Management Interface|Logfile)|management|status)\b/ } @lines;
	&General::write_file("$tempdir/$uplconffilename", @lines) or die 'Unable to open config file.';

	# Activate the management interface
	my @content = (
		"# Activate the Management Interface\n",
		"management /var/run/openvpn/$n2nname[0]-n2n.sock unix\n",
	);
	if (&iscertlegacy("${General::swroot}/ovpn/certs/$cgiparams{'n2nname'}")) {
	    	push(@content, "providers legacy default\n");
	}

	&General::append_file("$tempdir/$uplconffilename", @content) or die 'Unable to open config file.';

	unless(move("$tempdir/$uplconffilename", "${General::swroot}/ovpn/n2nconf/$n2nname[0]/$uplconffilename2")) {
	    $errormessage = "*.conf move failed: $!";
	    unlink ($filename);
	    goto N2N_ERROR;
	}

	unless(move("$tempdir/$uplp12name", "${General::swroot}/ovpn/certs/$uplp12name2")) {
	    $errormessage = "@{[ _('Certificate File Move Failed:') ]} $!";
	    unlink ($filename);
	    goto N2N_ERROR;
	}

	chmod 0600, "${General::swroot}/ovpn/certs/$uplp12name";

my $complzoactive;
my $mssfixactive;
my $authactive;
my $n2nfragment;
my @n2nproto2 = split(/ /, (grep { /^proto/ } @firen2nconf)[0]);
my @n2nproto = split(/-/, $n2nproto2[1]);
my @n2nport = split(/ /, (grep { /^port/ } @firen2nconf)[0]);
my @n2ntunmtu = split(/ /, (grep { /^tun-mtu/ } @firen2nconf)[0]);
my @n2ncomplzo = grep { /^comp-lzo/ } @firen2nconf;
if ($n2ncomplzo[0] =~ /comp-lzo/){$complzoactive = "on";} else {$complzoactive = "off";}
my @n2nmssfix  = grep { /^mssfix/ } @firen2nconf;
if ($n2nmssfix[0] =~ /mssfix/){$mssfixactive = "on";} else {$mssfixactive = "off";}
#my @n2nmssfix = split(/ /, (grep { /^mssfix/ } @firen2nconf)[0]);
my @n2nfragment = split(/ /, (grep { /^fragment/ } @firen2nconf)[0]);
my @n2nremote = split(/ /, (grep { /^remote/ } @firen2nconf)[0]);
my @n2novpnsuball = split(/ /, (grep { /^ifconfig/ } @firen2nconf)[0]);
my @n2novpnsub =  split(/\./,$n2novpnsuball[1]);
my @n2nremsub = split(/ /, (grep { /^route/ } @firen2nconf)[0]);
my @n2nlocalsub  = split(/ /, (grep { /^# remsub/ } @firen2nconf)[0]);
my @n2ncipher = split(/ /, (grep { /^cipher/ } @firen2nconf)[0]);
my @n2nauth = split(/ /, (grep { /^auth/ } @firen2nconf)[0]);;

###
# m.a.d delete CR and LF from arrays for this chomp doesnt work
###

$n2nremote[1] =~ s/\n|\r//g;
$n2novpnsub[0] =~ s/\n|\r//g;
$n2novpnsub[1] =~ s/\n|\r//g;
$n2novpnsub[2] =~ s/\n|\r//g;
$n2nproto[0] =~ s/\n|\r//g;
# Strip the address family suffix (udp4, tcp4)
$n2nproto[0] =~ s/^(udp|tcp)4$/$1/;
$n2nport[1] =~ s/\n|\r//g;
$n2ntunmtu[1] =~ s/\n|\r//g;
$n2nremsub[1] =~ s/\n|\r//g;
$n2nremsub[2] =~ s/\n|\r//g;
$n2nlocalsub[2] =~ s/\n|\r//g;
$n2nfragment[1] =~ s/\n|\r//g;
$n2ncipher[1] =~ s/\n|\r//g;
$n2nauth[1] =~ s/\n|\r//g;
chomp ($complzoactive);
chomp ($mssfixactive);

###
# Validate the imported settings which are stored and used for other configuration files
###

my $n2nimporterror = '';

if ($n2nremote[1] ne '' && !(&Network::check_ip_address($n2nremote[1]) ||
		&Network::check_fqdn($n2nremote[1]) || &Network::check_hostname($n2nremote[1]))) {
	$n2nimporterror = _('Invalid input for remote host/ip.');
} elsif (!&General::is_one_of($n2nproto[0], 'udp', 'tcp', 'udp4', 'tcp4', 'udp6', 'tcp6')) {
	$n2nimporterror = _('Invalid Input');
} elsif (!&Network::check_port($n2nport[1])) {
	$n2nimporterror = _('Invalid port. Must be a valid port number.');
} elsif ($n2ntunmtu[1] ne '' && !&General::is_number($n2ntunmtu[1])) {
	$n2nimporterror = _('Invalid MTU');
} elsif ($n2nfragment[1] ne '' && !&General::is_number($n2nfragment[1])) {
	$n2nimporterror = _('Invalid Input');
} elsif (!&Network::check_subnet("$n2nremsub[1]/$n2nremsub[2]")) {
	$n2nimporterror = _('Remote subnet is invalid.');
} elsif (!&Network::check_subnet($n2nlocalsub[2])) {
	$n2nimporterror = _('Local subnet is invalid.');
} elsif (!&Network::check_ip_address("$n2novpnsub[0].$n2novpnsub[1].$n2novpnsub[2].0")) {
	$n2nimporterror = _('Invalid IP address. Format: 192.168.0.0/24 or 192.168.0.0/255.255.255.0.');
} elsif ($n2ncipher[1] !~ /^[A-Za-z0-9-]+\z/ || ($n2nauth[1] ne '' && $n2nauth[1] !~ /^[A-Za-z0-9-]+\z/)) {
	$n2nimporterror = _('Invalid Input');
}

if ($n2nimporterror) {
	$errormessage = $n2nimporterror;
	unlink ("${General::swroot}/ovpn/n2nconf/$n2nname[0]/$uplconffilename2");
	unlink ("${General::swroot}/ovpn/certs/$uplp12name2");
	rmdir ("${General::swroot}/ovpn/n2nconf/$n2nname[0]");
	goto N2N_ERROR;
}

###
# Check if there is no other entry with this name
###

	foreach my $dkey (keys %confighash) {
		if ($confighash{$dkey}[1] eq $n2nname[0]) {
			$errormessage = _('A connection with this name already exists.');
			unlink ("${General::swroot}/ovpn/n2nconf/$n2nname[0]/$n2nname[0].conf") or die "Removing Configfile fail: $!";
	    unlink ("${General::swroot}/ovpn/certs/$n2nname[0].p12") or die "Removing Certfile fail: $!";
      rmdir ("${General::swroot}/ovpn/n2nconf/$n2nname[0]") || die "Removing Directory fail: $!";
			goto N2N_ERROR;
		}
	}

###
# Check if OpenVPN Subnet is valid
###

foreach my $dkey (keys %confighash) {
		if ($confighash{$dkey}[27] eq "$n2novpnsub[0].$n2novpnsub[1].$n2novpnsub[2].0/255.255.255.0") {
			$errormessage = 'The OpenVPN Subnet is already in use';
			unlink ("${General::swroot}/ovpn/n2nconf/$n2nname[0]/$n2nname[0].conf") or die "Removing Configfile fail: $!";
	    unlink ("${General::swroot}/ovpn/certs/$n2nname[0].p12") or die "Removing Certfile fail: $!";
      rmdir ("${General::swroot}/ovpn/n2nconf/$n2nname[0]") || die "Removing Directory fail: $!";
			goto N2N_ERROR;
		}
	}

###
# Check if Dest Port is vaild
###

foreach my $dkey (keys %confighash) {
		if ($confighash{$dkey}[29] eq $n2nport[1] ) {
			$errormessage = 'The OpenVPN Port is already in use';
			unlink ("${General::swroot}/ovpn/n2nconf/$n2nname[0]/$n2nname[0].conf") or die "Removing Configfile fail: $!";
	    unlink ("${General::swroot}/ovpn/certs/$n2nname[0].p12") or die "Removing Certfile fail: $!";
      rmdir ("${General::swroot}/ovpn/n2nconf/$n2nname[0]") || die "Removing Directory fail: $!";
			goto N2N_ERROR;
		}
	}



  $key = &General::findhasharraykey (\%confighash);

	foreach my $i (0 .. 42) { $confighash{$key}[$i] = "";}

	$confighash{$key}[0] = 'off';
	$confighash{$key}[1] = $n2nname[0];
	$confighash{$key}[2] = $n2nname[0];
	$confighash{$key}[3] = 'net';
	$confighash{$key}[4] = 'cert';
	$confighash{$key}[6] = 'client';
	$confighash{$key}[8] =  $n2nlocalsub[2];
	$confighash{$key}[10] = $n2nremote[1];
	$confighash{$key}[11] = "$n2nremsub[1]/$n2nremsub[2]";
	$confighash{$key}[22] = '';
	$confighash{$key}[23] = $mssfixactive;
	$confighash{$key}[24] = $n2nfragment[1];
	$confighash{$key}[25] = 'IPFire n2n Client';
	$confighash{$key}[26] = 'red';
	$confighash{$key}[27] = "$n2novpnsub[0].$n2novpnsub[1].$n2novpnsub[2].0/255.255.255.0";
	$confighash{$key}[28] = $n2nproto[0];
	$confighash{$key}[29] = $n2nport[1];
	$confighash{$key}[30] = $complzoactive;
	$confighash{$key}[31] = $n2ntunmtu[1];
	$confighash{$key}[39] = $n2nauth[1];
	$confighash{$key}[40] = $n2ncipher[1];
	$confighash{$key}[41] = 'no-pass';

  &General::writehasharray("${General::swroot}/ovpn/ovpnconfig", \%confighash);

  N2N_ERROR:

	&Header::showhttpheaders();
	&Header::openpage('Validate imported configuration', 1, '');
	&Header::errorbox($errormessage);

	if ($errormessage eq '') {
		&Header::openbox('100%', 'LEFT', 'import ipfire net2net config');
	}
	if ($errormessage eq ''){
		my $table = UI::Table->new(
			columns => [
				{ row_header => 1 },
				{ },
			],
			header => 0,
		);

		$table->add_row([ _('Name:'), $n2nname[0] ]);
		$table->add_row([ _('Act As:'), $confighash{$key}[6] ]);
		$table->add_row([ "Remote Host ", $confighash{$key}[10] ]);
		$table->add_row([ _('Local Subnet:'), $confighash{$key}[8] ]);
		$table->add_row([ _('Remote Subnet:'), $confighash{$key}[11] ]);
		$table->add_row([ _('OpenVPN Subnet:'), $confighash{$key}[27] ]);
		$table->add_row([ _('Protocol'), $confighash{$key}[28] ]);
		$table->add_row([ _('Destination Port:'), $confighash{$key}[29] ]);
		$table->add_row([ _('LZO-Compression:'), $confighash{$key}[30] ]);
		$table->add_row([ "MSSFIX:", $confighash{$key}[23] ]);
		$table->add_row([ "Fragment:", $confighash{$key}[24] ]);
		$table->add_row([ _('MTU Size:'), $confighash{$key}[31] ]);
		$table->add_row([ _('Hash Algorithm:'), $confighash{$key}[39] ]);
		$table->add_row([ _('Encryption:'), $confighash{$key}[40] ]);

		print $table->render();

		&Header::closebox();
	}

	if ($errormessage) {
		print "<div class='has-text-centered'><a href='/cgi-bin/ovpnmain.cgi'>@{[ _('Back') ]}</a></div>";
	} else {
		my $form = UI::Form->new(upload => 1, hidden => { TYPE => "net2netakn", KEY => $key });

		$form->submit(_('Add'));
		$form->submit(_('Cancel'));

		print $form->render();
	}
	&Header::closepage();
	exit(0);


##
### Accept IPFire n2n Package Settings
###

  }  elsif (($cgiparams{'ACTION'} eq _('Add')) && ($cgiparams{'TYPE'} eq 'net2netakn')){

###
### Discard and Rollback IPFire n2n Package Settings
###

  }  elsif (($cgiparams{'ACTION'} eq _('Cancel')) && ($cgiparams{'TYPE'} eq 'net2netakn')){

     &General::readhasharray("${General::swroot}/ovpn/ovpnconfig", \%confighash);

if ($confighash{$cgiparams{'KEY'}}) {

     my $name = $confighash{$cgiparams{'KEY'}}[1];

     # Remove the connection first, so that it is gone even if some of its files cannot be removed
     delete $confighash{$cgiparams{'KEY'}};
     &General::writehasharray("${General::swroot}/ovpn/ovpnconfig", \%confighash);

     my $confdir = "${General::swroot}/ovpn/n2nconf/$name";

     foreach my $file ("$confdir/$name.conf", "${General::swroot}/ovpn/certs/$name.p12") {
         if (-e $file && !unlink($file)) {
             &General::log("OpenVPN", "Could not remove $file: $!");
         }
     }

     if (-d $confdir && !rmdir($confdir)) {
         &General::log("OpenVPN", "Could not remove $confdir: $!");
     }

     } else {
		$errormessage = _('Invalid key.');
   }

###
### Adding a new connection
###
} elsif (($cgiparams{'ACTION'} eq _('Add')) ||
	 ($cgiparams{'ACTION'} eq _('Edit')) ||
	 ($cgiparams{'ACTION'} eq _('Save') && $cgiparams{'ADVANCED'} eq '')) {
    &General::readhasharray("${General::swroot}/ovpn/caconfig", \%cahash);
    &General::readhasharray("${General::swroot}/ovpn/ovpnconfig", \%confighash);

    if ($cgiparams{'ACTION'} eq _('Edit')) {
		if (! $confighash{$cgiparams{'KEY'}}[0]) {
		    $errormessage = _('Invalid key.');
		    goto VPNCONF_END;
		}
		$cgiparams{'ENABLED'}		= $confighash{$cgiparams{'KEY'}}[0];
		$cgiparams{'NAME'}		= $confighash{$cgiparams{'KEY'}}[1];
		$cgiparams{'TYPE'}		= $confighash{$cgiparams{'KEY'}}[3];
		$cgiparams{'AUTH'} 		= $confighash{$cgiparams{'KEY'}}[4];
		$cgiparams{'PSK'}		= $confighash{$cgiparams{'KEY'}}[5];
		$cgiparams{'SIDE'}		= $confighash{$cgiparams{'KEY'}}[6];
		$cgiparams{'LOCAL_SUBNET'}	= $confighash{$cgiparams{'KEY'}}[8];
		$cgiparams{'REMOTE'}		= $confighash{$cgiparams{'KEY'}}[10];
		$cgiparams{'REMOTE_SUBNET'} 	= $confighash{$cgiparams{'KEY'}}[11];
		$cgiparams{'MSSFIX'} 		= $confighash{$cgiparams{'KEY'}}[23];
		$cgiparams{'FRAGMENT'} 		= $confighash{$cgiparams{'KEY'}}[24];
		$cgiparams{'REMARK'}		= $confighash{$cgiparams{'KEY'}}[25];
		$cgiparams{'INTERFACE'}		= $confighash{$cgiparams{'KEY'}}[26];
		$cgiparams{'OVPN_SUBNET'} 	= $confighash{$cgiparams{'KEY'}}[27];
		$cgiparams{'PROTOCOL'}	  	= $confighash{$cgiparams{'KEY'}}[28];
		$cgiparams{'DEST_PORT'}	  	= $confighash{$cgiparams{'KEY'}}[29];
		$cgiparams{'COMPLZO'}	  	= $confighash{$cgiparams{'KEY'}}[30];
		$cgiparams{'MTU'}	  	= $confighash{$cgiparams{'KEY'}}[31];
		$cgiparams{'CHECK1'}   		= $confighash{$cgiparams{'KEY'}}[32];
		$name=$cgiparams{'CHECK1'}	;
		$cgiparams{$name}		= $confighash{$cgiparams{'KEY'}}[33];
		$cgiparams{'RG'}		= $confighash{$cgiparams{'KEY'}}[34];
		$cgiparams{'CCD_DNS1'}		= $confighash{$cgiparams{'KEY'}}[35];
		$cgiparams{'CCD_DNS2'}		= $confighash{$cgiparams{'KEY'}}[36];
		$cgiparams{'CCD_WINS'}		= $confighash{$cgiparams{'KEY'}}[37];
		$cgiparams{'DAUTH'}		= $confighash{$cgiparams{'KEY'}}[39];
		$cgiparams{'DCIPHER'}		= $confighash{$cgiparams{'KEY'}}[40];
		$cgiparams{'TLSAUTH'}		= $confighash{$cgiparams{'KEY'}}[41];
		$cgiparams{'OTP_STATE'}		= $confighash{$cgiparams{'KEY'}}[43];
	} elsif ($cgiparams{'ACTION'} eq _('Save')) {
	# An existing connection cannot be renamed
	if ($cgiparams{'KEY'} && (!$confighash{$cgiparams{'KEY'}} || $confighash{$cgiparams{'KEY'}}[1] ne $cgiparams{'NAME'})) {
		$errormessage = _('Invalid key.');
		goto VPNCONF_ERROR;
	}

	# The remark is stored in a comma-separated file
	if ($cgiparams{'REMARK'} =~ /,/) {
		$errormessage = _('Invalid characters in remark.');
		&UI::Validate::mark("REMARK");
		goto VPNCONF_ERROR;
	}

	$errormessage = (&UI::Validate::check(\%cgiparams, \@CONNECTION_RULES))[0] // "";
	goto VPNCONF_ERROR if ($errormessage);

# CCD check iroute field and convert it to decimal
if ($cgiparams{'TYPE'} eq 'host') {
	# Check the static IP address (if any)
	if ($cgiparams{'CHECK1'} ne 'dynamic') {
		my $network = &get_cdd_network($cgiparams{'CHECK1'});

		unless (defined $network && &Network::check_ip_address($cgiparams{$cgiparams{'CHECK1'}})
				&& &Network::ip_address_in_network($cgiparams{$cgiparams{'CHECK1'}}, $network)) {
			$errormessage = _('Invalid IP Address');
			&UI::Validate::mark($cgiparams{'CHECK1'});
			goto VPNCONF_ERROR;
		}
	}

	my @temp=();
	my %ccdroutehash=();
	my $keypoint=0;
	my $ip;
	my $cidr;
	if ($cgiparams{'IR'} ne ''){
		@temp = split("\n",$cgiparams{'IR'});
		&General::readhasharray("${General::swroot}/ovpn/ccdroute", \%ccdroutehash);
		#find key to use
		foreach my $key (keys %ccdroutehash) {
			if ($ccdroutehash{$key}[0] eq $cgiparams{'NAME'}) {
				$keypoint=$key;
				delete $ccdroutehash{$key};
			}else{
				$keypoint = &General::findhasharraykey (\%ccdroutehash);
			}
		}
		$ccdroutehash{$keypoint}[0]=$cgiparams{'NAME'};
		my $i=1;
		my $val=0;
		foreach $val (@temp){
			chomp($val);
			$val=~s/\s*$//g;
			#check if iroute exists in ccdroute or if new iroute is part of an existing one
			foreach my $key (keys %ccdroutehash) {
				foreach my $oldiroute ( 1 .. $#{$ccdroutehash{$key}}){
						if ($ccdroutehash{$key}[$oldiroute] eq "$val") {
							$errormessage=$errormessage._('This route is already in use.');
							&UI::Validate::mark("IR");
							goto VPNCONF_ERROR;
						}
						my ($ip1,$cidr1) = split (/\//, $val);
						$ip1 = &Network::get_netaddress("$ip1/$cidr1");
						my ($ip2,$cidr2) = split (/\//, $ccdroutehash{$key}[$oldiroute]);
						if (&Network::ip_address_in_network($ip1, "$ip2/$cidr2")){
							$errormessage=$errormessage._('This route is already in use.');
							&UI::Validate::mark("IR");
							goto VPNCONF_ERROR;
						}

				}
			}
			if (!&Network::check_subnet($val)){
				$errormessage=$errormessage."Route "._('Invalid.')." (" . &Header::escape($val) . ")";
				&UI::Validate::mark("IR");
				goto VPNCONF_ERROR;
			}else{
				($ip,$cidr) = split(/\//,$val);
				$ip=&Network::get_netaddress("$ip/$cidr");
				$cidr=&Network::get_netmask($val);
				$ccdroutehash{$keypoint}[$i] = $ip."/".$cidr;

			}

			#check for existing network IP's
			if (&Network::ip_address_in_network($ip, "$Network::ethernet{GREEN_NETADDRESS}/$Network::ethernet{GREEN_NETMASK}") && $Network::ethernet{GREEN_NETADDRESS} ne '0.0.0.0')
			{
				$errormessage=_('This is the GREEN subnet.');
				&UI::Validate::mark("IR");
				goto VPNCONF_ERROR;
			}elsif(&Network::ip_address_in_network($ip, "$Network::ethernet{RED_NETADDRESS}/$Network::ethernet{RED_NETMASK}") && $Network::ethernet{RED_NETADDRESS} ne '0.0.0.0')
			{
				$errormessage=_('This is the RED subnet.');
				&UI::Validate::mark("IR");
				goto VPNCONF_ERROR;
			}elsif(&Network::ip_address_in_network($ip, "$Network::ethernet{BLUE_NETADDRESS}/$Network::ethernet{BLUE_NETMASK}") && $Network::ethernet{BLUE_NETADDRESS} ne '0.0.0.0' && $Network::ethernet{BLUE_NETADDRESS} gt '')
			{
				$errormessage=_('This is the BLUE subnet.');
				&UI::Validate::mark("IR");
				goto VPNCONF_ERROR;
			}elsif(&Network::ip_address_in_network($ip, "$Network::ethernet{ORANGE_NETADDRESS}/$Network::ethernet{ORANGE_NETMASK}") && $Network::ethernet{ORANGE_NETADDRESS} ne '0.0.0.0' && $Network::ethernet{ORANGE_NETADDRESS} gt '' )
			{
				$errormessage=_('This is the ORANGE subnet.');
				&UI::Validate::mark("IR");
				goto VPNCONF_ERROR;
			}

			if (&Network::check_subnet($val)){
				$ccdroutehash{$keypoint}[$i] = $ip."/".$cidr;
			}else{
				$errormessage=$errormessage."Route "._('Invalid.')." ($ip/$cidr)";
				&UI::Validate::mark("IR");
				goto VPNCONF_ERROR;
			}
			$i++;
		}
		&General::writehasharray("${General::swroot}/ovpn/ccdroute", \%ccdroutehash);
		&writeserverconf;
	}else{
		&General::readhasharray("${General::swroot}/ovpn/ccdroute", \%ccdroutehash);
		foreach my $key (keys %ccdroutehash) {
			if ($ccdroutehash{$key}[0] eq $cgiparams{'NAME'}) {
				delete $ccdroutehash{$key};
				&General::writehasharray("${General::swroot}/ovpn/ccdroute", \%ccdroutehash);
				&writeserverconf;
			}
		}
	}
	undef @temp;
	#check route field and convert it to decimal
	my $val=0;
	my $i=1;
	&General::readhasharray("${General::swroot}/ovpn/ccdroute2", \%ccdroute2hash);
	#find key to use
	foreach my $key (keys %ccdroute2hash) {
		if ($ccdroute2hash{$key}[0] eq $cgiparams{'NAME'}) {
			$keypoint=$key;
			delete $ccdroute2hash{$key};
		}else{
			$keypoint = &General::findhasharraykey (\%ccdroute2hash);
			&General::writehasharray("${General::swroot}/ovpn/ccdroute", \%ccdroutehash);
			&writeserverconf;
		}
	}
	$ccdroute2hash{$keypoint}[0]=$cgiparams{'NAME'};
	if ($cgiparams{'IFROUTE'} eq ''){$cgiparams{'IFROUTE'} = _('None');}
	@temp = split(/\|/,$cgiparams{'IFROUTE'});
	foreach $val (@temp){
		chomp($val);
		$val=~s/\s*$//g;
		if ($val eq _('GREEN'))
		{
			$val=$Network::ethernet{GREEN_NETADDRESS}."/".$Network::ethernet{GREEN_NETMASK};
		}
		if ($val eq _('BLUE'))
		{
			$val=$Network::ethernet{BLUE_NETADDRESS}."/".$Network::ethernet{BLUE_NETMASK};
		}
		if ($val eq _('ORANGE'))
		{
			$val=$Network::ethernet{ORANGE_NETADDRESS}."/".$Network::ethernet{ORANGE_NETMASK};
		}
		my ($ip,$cidr) = split (/\//, $val);

		if ($val ne _('None'))
		{
			if (! &check_routes_push($val)){$errormessage=$errormessage."Route " . &Header::escape($val) . " "._('Already pushed from OpenVPN server.')." (" . &Header::escape($val) . ")";&UI::Validate::mark("IFROUTE");goto VPNCONF_ERROR;}
			if (! &check_ccdroute($val)){$errormessage=$errormessage."<br>Route " . &Header::escape($val) . " "._('Already used by another client.')." (" . &Header::escape($val) . ")" ;&UI::Validate::mark("IFROUTE");goto VPNCONF_ERROR;}
			if (! &check_ccdconf($val)){$errormessage=$errormessage."<br>Route " . &Header::escape($val) . " "._('Already used by OpenVPN server.')." (" . &Header::escape($val) . ")";&UI::Validate::mark("IFROUTE");goto VPNCONF_ERROR;}
			if (&Network::check_subnet($val)){
				$val=$ip."/".&Network::get_netmask("$ip/$cidr");
				$ccdroute2hash{$keypoint}[$i] = $val;
			}else{
				$errormessage=$errormessage."Route "._('Invalid.')." (" . &Header::escape($val) . ")";
				&UI::Validate::mark("IFROUTE");
				goto VPNCONF_ERROR;
			}
		}else{
			$ccdroute2hash{$keypoint}[$i]='';
		}
		$i++;
	}
	&General::writehasharray("${General::swroot}/ovpn/ccdroute2", \%ccdroute2hash);

	#check dns1 ip
	if ($cgiparams{'CCD_DNS1'} ne '' &&  ! &Network::check_ip_address($cgiparams{'CCD_DNS1'})) {
			$errormessage=$errormessage."<br>"._('Invalid Input for DHCP DNS')." 1";
			&UI::Validate::mark("CCD_DNS1");
			goto VPNCONF_ERROR;
	}
	#check dns2 ip
	if ($cgiparams{'CCD_DNS2'} ne '' &&  ! &Network::check_ip_address($cgiparams{'CCD_DNS2'})) {
			$errormessage=$errormessage."<br>"._('Invalid Input for DHCP DNS')." 2";
			&UI::Validate::mark("CCD_DNS2");
			goto VPNCONF_ERROR;
	}
	#check wins ip
	if ($cgiparams{'CCD_WINS'} ne '' &&  ! &Network::check_ip_address($cgiparams{'CCD_WINS'})) {
			$errormessage=$errormessage."<br>"._('Invalid Input for DHCP WINS');
			&UI::Validate::mark("CCD_WINS");
			goto VPNCONF_ERROR;
	}
}

	# Validate the N2N settings (the configuration file has not been written if they are invalid)
	if ($cgiparams{'TYPE'} eq 'net') {
		$errormessage = &validate_n2n_settings();
		goto VPNCONF_ERROR if ($errormessage);
	}

	if (&General::is_one_of($cgiparams{'NAME'}, 'host', '01', 'block', 'private', 'clear', 'packetdefault')) {
		$errormessage = _('Name is invalid');
		&UI::Validate::mark("NAME");
		if ($cgiparams{'TYPE'} eq 'net') {
			unlink ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf") or die "Removing Configfile fail: $!";
			rmdir ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}") || die "Removing Directory fail: $!";
			goto VPNCONF_ERROR;
		}
		goto VPNCONF_ERROR;
	}

	if (length($cgiparams{'NAME'}) >60) {
		$errormessage = _('User\'s full name or system hostname is too long');
		&UI::Validate::mark("NAME");
		if ($cgiparams{'TYPE'} eq 'net') {
			unlink ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf") or die "Removing Configfile fail: $!";
			rmdir ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}") || die "Removing Directory fail: $!";
			goto VPNCONF_ERROR;
		}
		goto VPNCONF_ERROR;
	}

if ($cgiparams{'TYPE'} eq 'net') {
	if ($cgiparams{'DEST_PORT'} eq  $vpnsettings{'DDEST_PORT'}) {
			$errormessage = _('The destination port is already used by another OpenVPN server.');
			&UI::Validate::mark("DEST_PORT");
			unlink ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf") or die "Removing Configfile fail: $!";
	    rmdir ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}") || die "Removing Directory fail: $!";
      goto VPNCONF_ERROR;
		}
    #Bugfix 10357
    foreach my $key (sort keys %confighash){
		if ($confighash{$key}[29] eq $cgiparams{'DEST_PORT'} && $cgiparams{'NAME'} ne $confighash{$key}[1]) {
			$errormessage = _('The destination port is already used by another OpenVPN server.');
			&UI::Validate::mark("DEST_PORT");
			unlink ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf") or die "Removing Configfile fail: $!";
	    rmdir ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}") || die "Removing Directory fail: $!";
      goto VPNCONF_ERROR;
		}
	}
    if ($cgiparams{'DEST_PORT'} eq  '') {
			$errormessage = _('Invalid port. Must be a valid port number.');
			&UI::Validate::mark("DEST_PORT");
			unlink ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf") or die "Removing Configfile fail: $!";
	    rmdir ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}") || die "Removing Directory fail: $!";
      goto VPNCONF_ERROR;
		}

    # Check if the input for the transfer net is valid.
    if (!&Network::check_subnet($cgiparams{'OVPN_SUBNET'})){
			$errormessage = _('Invalid IP address. Format: 192.168.0.0/24 or 192.168.0.0/255.255.255.0.');
			&UI::Validate::mark("OVPN_SUBNET");
			unlink ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf") or die "Removing Configfile fail: $!";
	    rmdir ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}") || die "Removing Directory fail: $!";
			goto VPNCONF_ERROR;
		}

    if ($cgiparams{'OVPN_SUBNET'} eq  $vpnsettings{'DOVPN_SUBNET'}) {
			$errormessage = _('The given subnet is used by another OpenVPN server.');
			&UI::Validate::mark("OVPN_SUBNET");
			unlink ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf") or die "Removing Configfile fail: $!";
	    rmdir ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}") || die "Removing Directory fail: $!";
			goto VPNCONF_ERROR;
		}

	  if (($cgiparams{'PROTOCOL'} eq 'tcp') && ($cgiparams{'MSSFIX'} eq 'on')) {
	    $errormessage = _('Using "mssfix" is only allowed when using the UDP protocol.');
	    &UI::Validate::mark("MSSFIX");
	    unlink ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf") or die "Removing Configfile fail: $!";
	    rmdir ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}") || die "Removing Directory fail: $!";
	    goto VPNCONF_ERROR;
    }

    if (($cgiparams{'PROTOCOL'} eq 'tcp') && ($cgiparams{'FRAGMENT'} ne '')) {
	    $errormessage = _('Using fragment is only allowed when using the UDP protocol.');
	    &UI::Validate::mark("FRAGMENT");
	    unlink ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf") or die "Removing Configfile fail: $!";
	    rmdir ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}") || die "Removing Directory fail: $!";
	    goto VPNCONF_ERROR;
    }

    if (!&Network::check_subnet($cgiparams{'LOCAL_SUBNET'}))  {
		  $errormessage = _('Using the prefix notation is not supported for the local subnet. Please enter a subnet mask like 255.255.255.0.');
		  &UI::Validate::mark("LOCAL_SUBNET");
		  unlink ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf") or die "Removing Configfile fail: $!";
	    rmdir ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}") || die "Removing Directory fail: $!";
		  goto VPNCONF_ERROR;
		}

    if (!&Network::check_subnet($cgiparams{'OVPN_SUBNET'}))  {
		  $errormessage = _('Using the prefix notation is not supported for the OpenVPN subnet. Please enter a subnet mask like 255.255.255.0.');
		  &UI::Validate::mark("OVPN_SUBNET");
		  unlink ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf") or die "Removing Configfile fail: $!";
	    rmdir ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}") || die "Removing Directory fail: $!";
		  goto VPNCONF_ERROR;
		}

    if (!&Network::check_subnet($cgiparams{'REMOTE_SUBNET'}))  {
		  $errormessage = _('Using the prefix notation is not supported for the remote subnet. Please enter a subnet mask like 255.255.255.0.');
		  &UI::Validate::mark("REMOTE_SUBNET");
		  unlink ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf") or die "Removing Configfile fail: $!";
	    rmdir ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}") || die "Removing Directory fail: $!";
		  goto VPNCONF_ERROR;
		}

	if ($cgiparams{'DEST_PORT'} <= 1023) {
		$errormessage = _('A port number of 1024 or higher is required.');
		&UI::Validate::mark("DEST_PORT");
		  unlink ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf") or die "Removing Configfile fail: $!";
	    rmdir ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}") || die "Removing Directory fail: $!";
		  goto VPNCONF_ERROR;
		}

	#Check if remote subnet is used elsewhere
	my ($n2nip,$n2nsub)=split("/",$cgiparams{'REMOTE_SUBNET'});
	$warnmessage=&General::checksubnets('',$n2nip,'ovpn');
	if ($warnmessage){
		$warnmessage=_('Remote Subnet:')." (" . &Header::escape($cgiparams{'REMOTE_SUBNET'}) . ") <br>".$warnmessage;
	}
}

	# Check if there is no other entry with this name
	if (! $cgiparams{'KEY'}) {
	    foreach my $key (keys %confighash) {
		if ($confighash{$key}[1] eq $cgiparams{'NAME'}) {
		    $errormessage = _('A connection with this name already exists.');
		    &UI::Validate::mark("NAME");
		    if ($cgiparams{'TYPE'} eq 'net') {
        unlink ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf") or die "Removing Configfile fail: $!";
	      rmdir ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}") || die "Removing Directory fail: $!";
        }
		    goto VPNCONF_ERROR;
		}
	    }
	}

	# Check the remote host/IP of N2N connections - the field can be empty on the server side
	if ($cgiparams{'TYPE'} eq 'net') {
		if (my ($error) = &UI::Validate::check(\%cgiparams, [
			"REMOTE" => { type => "ip_address_or_fqdn", required => ($cgiparams{'SIDE'} ne 'server'),
				message => _('Invalid input for remote host/ip.') },
		])) {
			$errormessage = $error;

			# Drop the temporary configuration
			unlink ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf") or die "Removing Configfile fail: $!";
			rmdir ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}") || die "Removing Directory fail: $!";

			goto VPNCONF_ERROR;
		}
	}

	if ($cgiparams{'TYPE'} ne 'host') {
            unless (&Network::check_subnet($cgiparams{'LOCAL_SUBNET'})) {
	            $errormessage = _('Local subnet is invalid.');
	            &UI::Validate::mark("LOCAL_SUBNET");
	            if ($cgiparams{'TYPE'} eq 'net') {
              unlink ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf") or die "Removing Configfile fail: $!";
	            rmdir ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}") || die "Removing Directory fail: $!";
              }
			goto VPNCONF_ERROR;}
	}
	# Check if there is no other entry without IP-address and PSK
	if ($cgiparams{'REMOTE'} eq '') {
	    foreach my $key (keys %confighash) {
		if(($cgiparams{'KEY'} ne $key) &&
		   ($confighash{$key}[4] eq 'psk' || $cgiparams{'AUTH'} eq 'psk') &&
		    $confighash{$key}[10] eq '') {
			$errormessage = _('You can only define one Roadwarrior connection when using pre-shared key authentication.<br />Either you already have a Roadwarrior connection with pre-shared key authentication, or you\'re trying to add one now.');
			&UI::Validate::mark("REMOTE");
			goto VPNCONF_ERROR;
		}
	    }
	}
	if (($cgiparams{'TYPE'} eq 'net') && (! &Network::check_subnet($cgiparams{'REMOTE_SUBNET'}))) {
                $errormessage = _('Remote subnet is invalid.');
                &UI::Validate::mark("REMOTE_SUBNET");
                unlink ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf") or die "Removing Configfile fail: $!";
	              rmdir ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}") || die "Removing Directory fail: $!";
      		goto VPNCONF_ERROR;
	}

	# Check for N2N that OpenSSL maximum of valid days will not be exceeded
	if ($cgiparams{'TYPE'} eq 'net') {
		if ($cgiparams{'DAYS_VALID'} >= '999999') {
			$errormessage = _('Invalid input for Valid till (days).');
			&UI::Validate::mark("DAYS_VALID");
			unlink ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf") or die "Removing Configfile fail: $!";
			rmdir ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}") || die "Removing Directory fail: $!";
			goto VPNCONF_ERROR;
		}
	}

	if ($cgiparams{'AUTH'} eq 'certreq') {
	    if ($cgiparams{'KEY'}) {
		$errormessage = _('Can\'t change certificates.');
		goto VPNCONF_ERROR;
	    }
	    if (!&General::is_number($cgiparams{'DAYS_VALID'})) {
		$errormessage = _('Invalid input for Valid till (days).');
		&UI::Validate::mark("DAYS_VALID");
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
		goto VPNCONF_ERROR;
	    }

	    # Sign the certificate request and move it
	    # Sign the host certificate request
	    # The system call is safe, because all arguments are passed as an array.
	    system('/usr/bin/openssl', 'ca', '-days', "$cgiparams{'DAYS_VALID'}",
		'-batch', '-notext',
		'-in', $filename,
		'-out', "${General::swroot}/ovpn/certs/$cgiparams{'NAME'}cert.pem",
		'-config', "/usr/share/openvpn/ovpn.cnf");
	    if ($?) {
		$errormessage = "@{[ _('OpenSSL Produced an Error:') ]} $?";
		unlink ($filename);
		unlink ("${General::swroot}/ovpn/certs/$cgiparams{'NAME'}cert.pem");
		&General::cleanssldatabase("${General::swroot}/ovpn/certs");
		goto VPNCONF_ERROR;
	    } else {
		unlink ($filename);
		&deletebackupcert();
	    }

	    # Only the common name, not any attributes that follow it in the subject
	    $cgiparams{'CERT_NAME'} = &General::x509_common_name("${General::swroot}/ovpn/certs/$cgiparams{'NAME'}cert.pem") // '';
	    $cgiparams{'CERT_NAME'} =~ s/,//g;
	    $cgiparams{'CERT_NAME'} =~ s/\'//g;

	    # The name is used as a file name
	    if ($cgiparams{'CERT_NAME'} =~ m/[\x00-\x1f\x7f\/]/ || $cgiparams{'CERT_NAME'} =~ m/^\.+$/) {
		$cgiparams{'CERT_NAME'} = '';
	    }

	    if ($cgiparams{'CERT_NAME'} eq '') {
		$errormessage = _('Could not retrieve common name from certificate.');
		&UI::Validate::mark("FH");
		goto VPNCONF_ERROR;
	    }

	    # The common name is used as file name for the client configuration
	    if ($cgiparams{'CERT_NAME'} =~ /[\/[:cntrl:]]/ || $cgiparams{'CERT_NAME'} =~ /^\./) {
		unlink ("${General::swroot}/ovpn/certs/$cgiparams{'NAME'}cert.pem");
		$errormessage = _('Invalid input for user\'s full name or system hostname');
		&UI::Validate::mark("FH");
		goto VPNCONF_ERROR;
	    }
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
		goto VPNCONF_ERROR;
	    }

	    # Verify the certificate has a valid CA and move it
	    my $validca = 0;
	    my @test = &General::system_output("/usr/bin/openssl", "verify", "-CAfile", "${General::swroot}/ovpn/ca/cacert.pem", "$filename");
	    if (grep(/: OK/, @test)) {
		$validca = 1;
	    } else {
		foreach my $key (keys %cahash) {
		    @test = &General::system_output("/usr/bin/openssl", "verify", "-CAfile", "${General::swroot}/ovpn/ca/$cahash{$key}[0]cert.pem", "$filename");
		    if (grep(/: OK/, @test)) {
			$validca = 1;
		    }
		}
	    }
	    if (! $validca) {
		$errormessage = _('Certificate does not have a valid CA associated with it.');
		&UI::Validate::mark("FH");
		unlink ($filename);
		goto VPNCONF_ERROR;
	    } else {
		unless(move($filename, "${General::swroot}/ovpn/certs/$cgiparams{'NAME'}cert.pem")) {
		    $errormessage = "@{[ _('Certificate File Move Failed:') ]} $!";
		    unlink ($filename);
		    goto VPNCONF_ERROR;
		}
	    }

	    # Only the common name, not any attributes that follow it in the subject
	    $cgiparams{'CERT_NAME'} = &General::x509_common_name("${General::swroot}/ovpn/certs/$cgiparams{'NAME'}cert.pem") // '';
	    $cgiparams{'CERT_NAME'} =~ s/,//g;
	    $cgiparams{'CERT_NAME'} =~ s/\'//g;

	    # The name is used as a file name
	    if ($cgiparams{'CERT_NAME'} =~ m/[\x00-\x1f\x7f\/]/ || $cgiparams{'CERT_NAME'} =~ m/^\.+$/) {
		$cgiparams{'CERT_NAME'} = '';
	    }

	    if ($cgiparams{'CERT_NAME'} eq '') {
		unlink ("${General::swroot}/ovpn/certs/$cgiparams{'NAME'}cert.pem");
		$errormessage = _('Could not retrieve common name from certificate.');
		&UI::Validate::mark("FH");
		goto VPNCONF_ERROR;
	    }

	    # The common name is used as file name for the client configuration
	    if ($cgiparams{'CERT_NAME'} =~ /[\/[:cntrl:]]/ || $cgiparams{'CERT_NAME'} =~ /^\./) {
		unlink ("${General::swroot}/ovpn/certs/$cgiparams{'NAME'}cert.pem");
		$errormessage = _('Invalid input for user\'s full name or system hostname');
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

	    $errormessage = (&UI::Validate::check(\%cgiparams, [
		"CERT_NAME"         => { type => "pattern", pattern => '[a-zA-Z0-9][a-zA-Z0-9 \.\-_]*', required => 1,
			message => _('Invalid input for user\'s full name or system hostname') },
		"CERT_EMAIL"        => { type => "email", message => _('Invalid input for email address.') },
		"CERT_OU"           => { type => "pattern", pattern => '[a-zA-Z0-9 ,\.\-_]*',
			message => _('Invalid input for department.') },
		"CERT_ORGANIZATION" => { type => "pattern", pattern => '[a-zA-Z0-9 ,&\.\-_]+', required => 1,
			message => _('Invalid Input for Organization') },
		"CERT_CITY"         => { type => "pattern", pattern => '[a-zA-Z0-9 ,\.\-_]*',
			message => _('Invalid input for city.') },
		"CERT_STATE"        => { type => "pattern", pattern => '[a-zA-Z0-9 ,\.\-_]*',
			message => _('Invalid input for state or province.') },
		"CERT_COUNTRY"      => { type => "pattern", pattern => '[A-Z]*',
			message => _('Invalid input for country.') },
		"DAYS_VALID"        => { type => "number", required => 1,
			message => _('Invalid input for Valid till (days).') },
	    ]))[0] // "";
	    goto VPNCONF_ERROR if ($errormessage);

	    if ($cgiparams{'CERT_PASS1'} ne '' && $cgiparams{'CERT_PASS2'} ne ''){
		if (length($cgiparams{'CERT_PASS1'}) < 5) {
		    $errormessage = _('Password is too short.');
		    &UI::Validate::mark("CERT_PASS1");
		    goto VPNCONF_ERROR;
		}
	    }
	    if ($cgiparams{'CERT_PASS1'} ne $cgiparams{'CERT_PASS2'}) {
		$errormessage = _('Passwords do not match.');
		&UI::Validate::mark("CERT_PASS1", "CERT_PASS2");
		goto VPNCONF_ERROR;
	    }

	    # Check for RW that OpenSSL maximum of valid days will not be exceeded
	    if ($cgiparams{'TYPE'} eq 'host') {
		if ($cgiparams{'DAYS_VALID'} >= '999999') {
			$errormessage = _('Invalid input for Valid till (days).');
			&UI::Validate::mark("DAYS_VALID");
			goto VPNCONF_ERROR;
		}
	    }

	    # Check for RW if client name is already set
	    if ($cgiparams{'TYPE'} eq 'host') {
		    foreach my $key (keys %confighash) {
			    if ($confighash{$key}[1] eq $cgiparams{'NAME'}) {
				    $errormessage = _('A connection with this name already exists.');
				    &UI::Validate::mark("NAME");
				    goto VPNCONF_ERROR;
		    }
		    }
	    }

	    # Check if there is no other entry with this common name
	    if ((! $cgiparams{'KEY'}) && ($cgiparams{'AUTH'} ne 'psk')) {
	        foreach my $key (keys %confighash) {
		    if ($confighash{$key}[2] eq $cgiparams{'CERT_NAME'}) {
		        $errormessage = _('A connection with this common name already exists.');
		        &UI::Validate::mark("CERT_NAME");
		        goto VPNCONF_ERROR;
		    }
	        }
	    }

	    # Replace empty strings with a .
	    (my $ou = $cgiparams{'CERT_OU'}) =~ s/^\s*$/\./;
	    (my $city = $cgiparams{'CERT_CITY'}) =~ s/^\s*$/\./;
	    (my $state = $cgiparams{'CERT_STATE'}) =~ s/^\s*$/\./;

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

	    # Create the Host certificate request client
	    my $rc = &General::system({ input => $input }, '/usr/bin/openssl', 'req', '-nodes',
		'-newkey', 'rsa:4096',
		'-keyout', "${General::swroot}/ovpn/certs/$cgiparams{'NAME'}key.pem",
		'-out', "${General::swroot}/ovpn/certs/$cgiparams{'NAME'}req.pem",
		'-config', "/usr/share/openvpn/ovpn.cnf");
	    if ($rc) {
		$errormessage = "@{[ _('OpenSSL Produced an Error:') ]} $rc";
		unlink ("${General::swroot}ovpn/certs/$cgiparams{'NAME'}key.pem");
		unlink ("${General::swroot}ovpn/certs/$cgiparams{'NAME'}req.pem");
		goto VPNCONF_ERROR;
	    }

	    # Sign the host certificate request
	    # The system call is safe, because all arguments are passed as an array.
	    system('/usr/bin/openssl', 'ca', '-days', "$cgiparams{'DAYS_VALID'}",
		'-batch', '-notext',
		'-in',  "${General::swroot}/ovpn/certs/$cgiparams{'NAME'}req.pem",
		'-out', "${General::swroot}/ovpn/certs/$cgiparams{'NAME'}cert.pem",
		'-config', "/usr/share/openvpn/ovpn.cnf");
	    if ($?) {
		$errormessage = "@{[ _('OpenSSL Produced an Error:') ]} $?";
		unlink ("${General::swroot}/ovpn/certs/$cgiparams{'NAME'}key.pem");
		unlink ("${General::swroot}/ovpn/certs/$cgiparams{'NAME'}req.pem");
		unlink ("${General::swroot}/ovpn/certs/$cgiparams{'NAME'}cert.pem");
		&General::cleanssldatabase("${General::swroot}/ovpn/certs");
		goto VPNCONF_ERROR;
	    } else {
		unlink ("${General::swroot}/ovpn/certs/$cgiparams{'NAME'}req.pem");
		&deletebackupcert();
	    }

	    # Create the pkcs12 file
	    # The system call is safe, because all arguments are passed as an array.
	    system('/usr/bin/openssl', 'pkcs12', '-export',
		'-inkey', "${General::swroot}/ovpn/certs/$cgiparams{'NAME'}key.pem",
		'-in', "${General::swroot}/ovpn/certs/$cgiparams{'NAME'}cert.pem",
		'-name', $cgiparams{'NAME'},
		'-passout', "pass:$cgiparams{'CERT_PASS1'}",
		'-certfile', "${General::swroot}/ovpn/ca/cacert.pem",
		'-caname', "$vpnsettings{'ROOTCERT_ORGANIZATION'} CA",
		'-out', "${General::swroot}/ovpn/certs/$cgiparams{'NAME'}.p12");
	    if ($?) {
		$errormessage = "@{[ _('OpenSSL Produced an Error:') ]} $?";
		unlink ("${General::swroot}/ovpn/certs/$cgiparams{'NAME'}key.pem");
		unlink ("${General::swroot}/ovpn/certs/$cgiparams{'NAME'}cert.pem");
		unlink ("${General::swroot}/ovpn/certs/$cgiparams{'NAME'}.p12");
		goto VPNCONF_ERROR;
	    } else {
		unlink ("${General::swroot}/ovpn/certs/$cgiparams{'NAME'}key.pem");
	    }
	} elsif ($cgiparams{'AUTH'} eq 'cert') {
	    ;# Nothing, just editing
	} else {
	    $errormessage = _('Invalid input for authentication method.');
	    &UI::Validate::mark("AUTH");
	    goto VPNCONF_ERROR;
	}

    # Save the config
	my $key = $cgiparams{'KEY'};

	if (! $key) {
	    $key = &General::findhasharraykey (\%confighash);
	    foreach my $i (0 .. 43) { $confighash{$key}[$i] = "";}
	}
	$confighash{$key}[0] 		= $cgiparams{'ENABLED'};
	$confighash{$key}[1] 		= $cgiparams{'NAME'};
	if ((! $cgiparams{'KEY'}) && $cgiparams{'AUTH'} ne 'psk') {
	    $confighash{$key}[2] 	= $cgiparams{'CERT_NAME'};
	}

	$confighash{$key}[3] 		= $cgiparams{'TYPE'};
	if ($cgiparams{'AUTH'} eq 'psk') {
	    $confighash{$key}[4] 	= 'psk';
	    $confighash{$key}[5] 	= $cgiparams{'PSK'};
	} else {
	    $confighash{$key}[4] 	= 'cert';
	}
	if ($cgiparams{'TYPE'} eq 'net') {
	    $confighash{$key}[6] 	= $cgiparams{'SIDE'};
	    $confighash{$key}[11] 	= $cgiparams{'REMOTE_SUBNET'};
	}
	$confighash{$key}[8] 		= $cgiparams{'LOCAL_SUBNET'};
	$confighash{$key}[10] 		= $cgiparams{'REMOTE'};
	# The management port is no longer used
	$confighash{$key}[22] 		= '';
	$confighash{$key}[23] 		= $cgiparams{'MSSFIX'};
	$confighash{$key}[24] 		= $cgiparams{'FRAGMENT'};
	$confighash{$key}[25] 		= $cgiparams{'REMARK'};
	$confighash{$key}[26] 		= $cgiparams{'INTERFACE'};
# new fields
	$confighash{$key}[27] 		= $cgiparams{'OVPN_SUBNET'};
	$confighash{$key}[28] 		= $cgiparams{'PROTOCOL'};
	$confighash{$key}[29] 		= $cgiparams{'DEST_PORT'};
	$confighash{$key}[30] 		= $cgiparams{'COMPLZO'};
	$confighash{$key}[31] 		= $cgiparams{'MTU'};
	$confighash{$key}[32] 		= $cgiparams{'CHECK1'};
	$name=$cgiparams{'CHECK1'};
	$confighash{$key}[33] 		= $cgiparams{$name};
	$confighash{$key}[34] 		= $cgiparams{'RG'};
	$confighash{$key}[35] 		= $cgiparams{'CCD_DNS1'};
	$confighash{$key}[36] 		= $cgiparams{'CCD_DNS2'};
	$confighash{$key}[37] 		= $cgiparams{'CCD_WINS'};
	$confighash{$key}[39]		= $cgiparams{'DAUTH'};
	$confighash{$key}[40]		= $cgiparams{'DCIPHER'};

       if ($confighash{$key}[41] eq "") {
               if (($cgiparams{'TYPE'} eq 'host') && ($cgiparams{'CERT_PASS1'} eq "")) {
                       $confighash{$key}[41] = "no-pass";
               } elsif (($cgiparams{'TYPE'} eq 'host') && ($cgiparams{'CERT_PASS1'} ne "")) {
                       $confighash{$key}[41] = "pass";
               } elsif ($cgiparams{'TYPE'} eq 'net') {
                       $confighash{$key}[41] = "no-pass";
               }
       }

   $confighash{$key}[42] = 'HOTP/T30/6';
	$confighash{$key}[43] = $cgiparams{'OTP_STATE'};
	if (($confighash{$key}[43] eq 'on') && ($confighash{$key}[44] eq '')) {
		my @otp_secret = &General::system_output("/usr/bin/openssl", "rand", "-hex", "20");
      chomp($otp_secret[0]);
		$confighash{$key}[44] = $otp_secret[0];
	} elsif ($confighash{$key}[43] eq '') {
		$confighash{$key}[44] = '';
	}

	&General::writehasharray("${General::swroot}/ovpn/ovpnconfig", \%confighash);

	# Rewrite the server configuration
	&writeserverconf();

	if ($cgiparams{'TYPE'} eq 'net') {

		if (-e "/var/run/$confighash{$key}[1]n2n.pid") {
			&General::system("/usr/local/bin/openvpnctrl", "n2n", "stop", "$confighash{$cgiparams{'KEY'}}[1]");

			&General::readhasharray("${General::swroot}/ovpn/ovpnconfig", \%confighash);
			my $key = $cgiparams{'KEY'};
			if (! $key) {
			    $key = &General::findhasharraykey (\%confighash);
			    foreach my $i (0 .. 31) {
				    $confighash{$key}[$i] = "";
			    }
			}

			$confighash{$key}[0] = 'on';
			&General::writehasharray("${General::swroot}/ovpn/ovpnconfig", \%confighash);

			&General::system("/usr/local/bin/openvpnctrl", "n2n", "start", "$confighash{$cgiparams{'KEY'}}[1]");
		}
	}

	goto VPNCONF_END;
    } else {
        $cgiparams{'ENABLED'} = 'on';
        $cgiparams{'MSSFIX'} = 'on';
        $cgiparams{'FRAGMENT'} = '1300';
        $cgiparams{'DAUTH'} = 'SHA512';
        $cgiparams{'SIDE'} = 'left';
	if ( ! -f "${General::swroot}/ovpn/ca/cakey.pem" ) {
	    $cgiparams{'AUTH'} = 'psk';
	} elsif ( ! -f "${General::swroot}/ovpn/ca/cacert.pem") {
	    $cgiparams{'AUTH'} = 'certfile';
	} else {
            $cgiparams{'AUTH'} = 'certgen';
	}
	$cgiparams{'LOCAL_SUBNET'}      ="$Network::ethernet{'GREEN_NETADDRESS'}/$Network::ethernet{'GREEN_NETMASK'}";
	$cgiparams{'CERT_ORGANIZATION'} = $vpnsettings{'ROOTCERT_ORGANIZATION'};
	$cgiparams{'CERT_CITY'}         = $vpnsettings{'ROOTCERT_CITY'};
	$cgiparams{'CERT_STATE'}        = $vpnsettings{'ROOTCERT_STATE'};
	$cgiparams{'CERT_COUNTRY'}      = $vpnsettings{'ROOTCERT_COUNTRY'};
	$cgiparams{'DAYS_VALID'}     	= $vpnsettings{'DAYS_VALID'} = '730';
    }

    VPNCONF_ERROR:
    if (1) {
	&Header::showhttpheaders();
	&Header::openpage(_('OpenVPN'), 1, '');

	# Show any errors
	&Header::errorbox($errormessage);

	&Header::warningbox($warnmessage);

	my $legend = &Header::required() . " " . &Header::escape(_('Required Field'));

	my $bit = _('Bit');

	my %hidden = (
		"TYPE" => $cgiparams{'TYPE'},
	);

	if ($cgiparams{'KEY'}) {
		$hidden{'KEY'}  = $cgiparams{'KEY'};
		$hidden{'AUTH'} = $cgiparams{'AUTH'};
	}

	my $form = UI::Form->new(values => \%cgiparams, upload => 1, hidden => \%hidden,
		rules => ($cgiparams{'TYPE'} eq 'net') ? \@N2N_RULES : \@CONNECTION_RULES);

	print $form->start();

	&Header::openbox('100%', 'LEFT', "@{[ _('Connection') ]}");

	$form->checkbox("ENABLED", _('Enabled:')) if ($cgiparams{'TYPE'} eq 'host');

	# An existing connection cannot be renamed
	$form->text("NAME", _('Name'), readonly => $cgiparams{'KEY'});
	$form->text("REMARK", _('Remark:'));

	if ($cgiparams{'TYPE'} eq 'host') {
		$form->checkbox("OTP_STATE", _('Enable OTP'));
	}

	if ($cgiparams{'TYPE'} eq 'net') {
		# If GCM ciphers are in usage, HMAC menu is disabled
		my $hmacdisabled = &General::is_one_of($cgiparams{'DCIPHER'},
			"AES-256-GCM", "AES-192-GCM", "AES-128-GCM");

		$form->select("SIDE", _('Act As:'), options => [
			[ "server", _('OpenVPN Server') ],
			[ "client", _('OpenVPN Client') ],
		]);
		$form->text("REMOTE", _('Remote Host/IP:'));
		$form->text("LOCAL_SUBNET", _('Local Subnet:'), mark_required => 1);
		$form->text("REMOTE_SUBNET", _('Remote Subnet:'), mark_required => 1);
		$form->text("OVPN_SUBNET", _('OpenVPN Subnet:'), mark_required => 1);
		$form->select("PROTOCOL", _('Protocol'), options => [
			[ "udp", "UDP" ],
			[ "tcp", "TCP" ],
		]);
		$form->text("DEST_PORT", _('Destination Port:'), mark_required => 1, size => 5);

		$form->section(_('MTU Settings'));

		$form->text("MTU", _('MTU Size:'), size => 5);
		$form->text("FRAGMENT", "fragment:", size => 5);
		$form->checkbox("MSSFIX", "mssfix:");
		$form->checkbox("COMPLZO", _('LZO-Compression:'));

		$form->section(_('Cryptographic Settings'));

		$form->select("DCIPHER", _('Encryption:'), id => "n2ncipher", required => 1, options => [
			[ "AES-256-GCM",      "AES-GCM (256 $bit)" ],
			[ "AES-192-GCM",      "AES-GCM (192 $bit)" ],
			[ "AES-128-GCM",      "AES-GCM (128 $bit)" ],
			[ "CAMELLIA-256-CBC", "CAMELLIA-CBC (256 $bit)" ],
			[ "CAMELLIA-192-CBC", "CAMELLIA-CBC (192 $bit)" ],
			[ "CAMELLIA-128-CBC", "CAMELLIA-CBC (128 $bit)" ],
			[ "AES-256-CBC",      "AES-CBC (256 $bit, " . _('Default') . ")" ],
			[ "AES-192-CBC",      "AES-CBC (192 $bit)" ],
			[ "AES-128-CBC",      "AES-CBC (128 $bit)" ],
			[ "SEED-CBC",         "SEED-CBC (128 $bit)" ],
			[ "DES-EDE3-CBC",     "DES-EDE3-CBC (192 $bit, " . _('Weak') . ")" ],
			[ "DESX-CBC",         "DESX-CBC (192 $bit, " . _('Weak') . ")" ],
			[ "DES-EDE-CBC",      "DES-EDE-CBC (128 $bit, " . _('Weak') . ")" ],
			[ "BF-CBC",           "BF-CBC (128 $bit, " . _('Weak') . ")" ],
			[ "CAST5-CBC",        "CAST5-CBC (128 $bit, " . _('Weak') . ")" ],
		]);
		$form->select("DAUTH", _('Hash Algorithm:'), id => "n2nhmac", disabled => $hmacdisabled, options => [
			[ "whirlpool", "Whirlpool (512 $bit)" ],
			[ "SHA512",    "SHA2 (512 $bit)" ],
			[ "SHA384",    "SHA2 (384 $bit)" ],
			[ "SHA256",    "SHA2 (256 $bit)" ],
			[ "SHA1",      "SHA1 (160 $bit, " . _('Weak') . ")" ],
		]);

		print $form->fields();
	}

	if ($cgiparams{'TYPE'} eq 'host') {
		my %vpnnet = ();
		&General::readhash("${General::swroot}/ovpn/settings", \%vpnnet);

		&General::readhasharray("${General::swroot}/ovpn/ccd.conf", \%ccdconfhash);

		my $name = $cgiparams{'CHECK1'};

		# Use the dynamic pool unless one of the static pools has been chosen
		my $pool = (grep { $ccdconfhash{$_}[0] eq $name } keys %ccdconfhash) ? $name : "dynamic";

		$form->section(_('Choose Network'));

		$form->radio("CHECK1", undef, value => $pool, options => [
			[ "dynamic", _('Dynamic OpenVPN IP Address Pool') . ($vpnnet{'DOVPN_SUBNET'} ? " ($vpnnet{'DOVPN_SUBNET'})" : "") ],
		]);

		if (! -z "${General::swroot}/ovpn/ccd.conf") {
			my $table = UI::Table->new(
				columns => [
					{ html => 1 },
					{ title => _('Name') },
					{ title => _('Network'), align => "center" },
					{ title => _('Host Address'), html => 1 },
				],
			);

			foreach my $key (sort { uc($ccdconfhash{$a}[0]) cmp uc($ccdconfhash{$b}[0]) } keys %ccdconfhash) {
				my ($ccdname, $ccdnet) = ($ccdconfhash{$key}[0], $ccdconfhash{$key}[1]);

				$table->add_row([
					"<input type='radio' name='CHECK1' value='" . &Header::escape($ccdname) . "' "
						. &Header::checked($pool eq $ccdname) . " />",
					$ccdname,
					$ccdnet,
					&fillselectbox($ccdname, $ccdnet, &convert_top30_ccd_allocation($cgiparams{$name})),
				]);
			}

			$form->html($table->render());
		}

		print $form->fields();
	}

	&Header::closebox();

	if ($cgiparams{'KEY'} && $cgiparams{'AUTH'} eq 'psk') {

	} elsif (! $cgiparams{'KEY'}) {
		my $cakeydisabled = ! -f "${General::swroot}/ovpn/ca/cakey.pem";
		my $cacrtdisabled = ! -f "${General::swroot}/ovpn/ca/cacert.pem";

		&Header::openbox('100%', 'LEFT', _('Authentication'));

		if ($cgiparams{'TYPE'} eq 'host') {
			$form->radio("AUTH", undef, options => [
				[ "certreq",  _('Upload a Certificate Request:'), disabled => $cakeydisabled ],
				[ "certfile", _('Upload a Certificate:'),         disabled => $cacrtdisabled ],
			]);
			$form->file("FH", "", size => 30, disabled => $cacrtdisabled);
		}

		$form->radio("AUTH", undef, options => [
			[ "certgen", _('Generate a Certificate:'), disabled => $cakeydisabled ],
		]);

		$form->text("CERT_NAME", _('User\'s Full Name or System Hostname:'), mark_required => 1,
			size => 32, disabled => $cakeydisabled);
		$form->text("CERT_EMAIL", _('User\'s Email Address:'), size => 32, disabled => $cakeydisabled);
		$form->text("CERT_OU", _('User\'s Department:'), size => 32, disabled => $cakeydisabled);
		$form->text("CERT_ORGANIZATION", _('Organization Name:'), size => 32, disabled => $cakeydisabled);
		$form->text("CERT_CITY", _('City:'), size => 32, disabled => $cakeydisabled);
		$form->text("CERT_STATE", _('State or Province:'), size => 32, disabled => $cakeydisabled);
		$form->select("CERT_COUNTRY", _('Country:'), disabled => $cakeydisabled, options => [
			map { [ $Countries::countries{$_}, $_ ] } sort keys %Countries::countries
		]);
		$form->text("DAYS_VALID", _('Valid Till') . " (days):", mark_required => 1,
			size => 32, disabled => $cakeydisabled);

		if ($cgiparams{'TYPE'} eq 'host') {
			$form->password("CERT_PASS1", _('PKCS12 File Password:'), size => 32,
				value => $cgiparams{'CERT_PASS1'}, disabled => $cakeydisabled);
			$form->password("CERT_PASS2", undef, size => 32, value => $cgiparams{'CERT_PASS2'},
				disabled => $cakeydisabled, label_html => &Header::escape(_('PKCS12 File Password:'))
					. "<br>(" . &Header::escape(_('Confirmation')) . ")");
		}

		$form->row(undef, $legend);

		print $form->fields();

		&Header::closebox();
	}

	if ($cgiparams{'TYPE'} eq 'host') {
		&Header::openbox('100%', 'LEFT', "@{[ _('Advanced Client Options') ]}");

		# The networks on the client's site
		my $ir = "";

		# After an error, show what has been entered (even if it is empty)
		if ($cgiparams{'IR'} ne '' || $cgiparams{'ACTION'} eq _('Save')) {
			$ir = $cgiparams{'IR'};
		} else {
			&General::readhasharray ("${General::swroot}/ovpn/ccdroute", \%ccdroutehash);
			foreach my $key (keys %ccdroutehash) {
				if( $cgiparams{'NAME'} eq $ccdroutehash{$key}[0]){
					foreach my $i (1 .. $#{$ccdroutehash{$key}}) {
						if ($ccdroutehash{$key}[$i] ne ''){
							$ir .= "$ccdroutehash{$key}[$i]\n";
						}
						$cgiparams{'IR'} .= $ccdroutehash{$key}[$i];
					}
				}
			}
		}

		# The networks on IPFire's site
		my @routes = ();
		my @selected = ();

		my $set=0;
		my $selorange=0;
		my $selblue=0;
		my $selgreen=0;
		my $other=0;
		my $none=0;
		my @temp=();

		our @current = &General::read_file("${General::swroot}/main/routing", { keep_newlines => 1 });
		&General::readhasharray ("${General::swroot}/ovpn/ccdroute2", \%ccdroute2hash);
		#check for "none"
		foreach my $key (keys %ccdroute2hash) {
			if($ccdroute2hash{$key}[0] eq $cgiparams{'NAME'}){
				if ($ccdroute2hash{$key}[1] eq ''){
					$none=1;
					last;
				}
			}
		}
		push(@routes, _('None'));
		push(@selected, _('None')) if ($none eq '1');

		#check if static routes are defined for client
		foreach my $line (@current) {
			chomp($line);
			$line=~s/\s*$//g; 			# remove newline
			@temp=split(/\,/,$line);
			$temp[1] = '' unless defined $temp[1]; # not always populated
			my ($a,$b) = split(/\//,$temp[1]);
			$temp[1] = $a."/".&Network::get_prefix("$a/$b");
			foreach my $key (keys %ccdroute2hash) {
				if($ccdroute2hash{$key}[0] eq $cgiparams{'NAME'}){
					foreach my $i (1 .. $#{$ccdroute2hash{$key}}) {
						if($ccdroute2hash{$key}[$i] eq $a."/".&Network::get_netmask("$a/$b")){
							$set=1;
						}
					}
				}
			}
			next if ($#temp == -1);

			push(@routes, $temp[1]);
			push(@selected, $temp[1]) if ($set == '1');
			$set=0;
		}

		my %vpnconfig = ();
		&General::readhasharray("${General::swroot}/vpn/config", \%vpnconfig);
		foreach my $vpn (keys %vpnconfig) {
			# Skip all disabled VPN connections
			my $enabled = $vpnconfig{$vpn}[0];
			next unless ($enabled eq "on");

			my $name = $vpnconfig{$vpn}[1];

			# Remote subnets
			my @networks = split(/\|/, $vpnconfig{$vpn}[11]);
			foreach my $network (@networks) {
				foreach my $key (keys %ccdroute2hash) {
					if ($ccdroute2hash{$key}[0] eq $cgiparams{'NAME'}) {
						foreach my $i (1 .. $#{$ccdroute2hash{$key}}) {
							if ($ccdroute2hash{$key}[$i] eq $network) {
								push(@selected, $network);
							}
						}
					}
				}

				push(@routes, [ $network, "$name ($network)" ]);
			}
		}

		#check if green,blue,orange are defined for client
		foreach my $key (keys %ccdroute2hash) {
			if($ccdroute2hash{$key}[0] eq $cgiparams{'NAME'}){
				$other=1;
				foreach my $i (1 .. $#{$ccdroute2hash{$key}}) {
					if ($ccdroute2hash{$key}[$i] eq "$Network::ethernet{'GREEN_NETADDRESS'}/$Network::ethernet{'GREEN_NETMASK'}"){
						$selgreen=1;
					}
					if (&Network::is_zone_available("blue")){
						if( $ccdroute2hash{$key}[$i] eq "$Network::ethernet{'BLUE_NETADDRESS'}/$Network::ethernet{'BLUE_NETMASK'}") {
							$selblue=1;
						}
					}
					if (&Network::is_zone_available("orange")){
						if( $ccdroute2hash{$key}[$i] eq "$Network::ethernet{'ORANGE_NETADDRESS'}/$Network::ethernet{'ORANGE_NETMASK'}" ) {
							$selorange=1;
						}
					}
				}
			}
		}
		if (&Network::is_zone_available("blue")) {
			push(@routes, _('BLUE'));
			push(@selected, _('BLUE')) if ($selblue == '1');
		}
		if (&Network::is_zone_available("orange")) {
			push(@routes, _('ORANGE'));
			push(@selected, _('ORANGE')) if ($selorange == '1');
		}
		push(@routes, _('GREEN'));
		push(@selected, _('GREEN')) if ($selgreen == '1' || $other == '0');

		# After an error, select what has been selected
		if ($cgiparams{'ACTION'} eq _('Save')) {
			@selected = split(/\|/, $cgiparams{'IFROUTE'});
		}

		$form->checkbox("RG", "Redirect Gateway:");
		$form->heading(_('Routing'));
		$form->textarea("IR", _('IPFire has access to these networks on the client\'s site'),
			cols => 26, rows => 6, value => $ir, wrap => "off");
		$form->select("IFROUTE", _('Client has access to these networks on IPFire\'s site'),
			multiple => 1, size => 6, options => \@routes, selected => \@selected);
		$form->text("CCD_DNS1", "DNS1:", size => 30);
		$form->text("CCD_DNS2", "DNS2:", size => 30);
		$form->text("CCD_WINS", "WINS:", size => 30);

		print $form->fields();

		&Header::closebox();
	}

	$form->submit(_('Save'));
	$form->submit(_('Cancel'), formnovalidate => 1);

	print $form->fields();
	print $form->end();
	&Header::closepage();
	exit (0);
    }
    VPNCONF_END:
}

    %cahash = ();
    %confighash = ();
    &General::readhasharray("${General::swroot}/ovpn/caconfig", \%cahash);
    &General::readhasharray("${General::swroot}/ovpn/ovpnconfig", \%confighash);

    my %status = ();

    # Only load status when the RW server is enabled
    if ($vpnsettings{'ENABLED'} eq 'on') {
	%status = &General::parse_openvpn_status(
		&General::system_output({ stderr => 0 }, "/usr/local/bin/openvpnctrl", "rw", "log"));
    }


    &Header::showhttpheaders();
    &Header::openpage(_('OpenVPN'), 1, '');

	my @warnings = ();

	# Check if a legacy cipher is being used
	if (&General::is_one_of($vpnsettings{'DCIPHER'}, @LEGACY_CIPHERS)) {
		push(@warnings, _('You are using a legacy cipher which will not be supported in OpenVPN clients of version 2.6 or later'));
	}

	# Check if a legacy auth algorithm is being used
	if (&General::is_one_of($vpnsettings{'DAUTH'}, @LEGACY_AUTHS)) {
		push(@warnings, _('You are using a legacy hash which will not be supported in OpenVPN clients of version 2.6 or later'));
	}

	# Show any errors and warnings
	&Header::errorbox($errormessage);

	if ($warnmessage) {
		&Header::openbox('100%', 'LEFT', _('Warning Messages'));
		print "<p>$warnmessage</p>\n";
		print "<p>@{[ _('This might lead to firewall rules which are applied to networks for which they are not intended to be.') ]}</p>\n";
		&Header::closebox();
		print UI::Form::button_bar({ label => _('OK') });
		&Header::closepage();
		exit 0;
	}

	&Header::warningbox(@warnings);

    &Header::openbox('100%', 'LEFT', _('Roadwarrior Settings'));

	# Show the service status
	&Header::ServiceStatus({
		_('OpenVPN Roadwarrior Server') => {
			"process" => "openvpn",
			"pidfile" => "/var/run/openvpn-rw.pid",
		}
	});

	# Show what has been entered if there was an error
	my $form = UI::Form->new(values => (%main_values ? \%main_values : \%vpnsettings),
		rules => \@SETTINGS_RULES);

	$form->checkbox("ENABLED", _('Enabled:'));
	$form->text("VPN_IP", _('FQDN'));
	$form->text("DOVPN_SUBNET", _('Dynamic Client Subnet'));

	$form->submit(_('Save'));
	$form->submit(_('Static IP Address Pools'), formnovalidate => 1);
	$form->submit(_('Advanced Settings'), formnovalidate => 1);

	print $form->render();

    &Header::closebox();

    &Header::openbox('100%', 'LEFT', _('Connection Status and -Control'));
	# Load the static IP address pools
	my %ccdconfhash = ();
	&General::readhasharray("${General::swroot}/ovpn/ccd.conf", \%ccdconfhash);

	my %subnets = map { $ccdconfhash{$_}[0] => $ccdconfhash{$_}[1] } keys %ccdconfhash;

	# Group the connections by the pool they get their address from
	my %groups = ();

	foreach my $key (keys %confighash) {
		my $pool = $confighash{$key}[32];

		# N2N connections do not use any pool, all others use the dynamic pool by default
		if ($pool eq "") {
			$pool = ($confighash{$key}[3] eq "net") ? "n2n" : "dynamic";
		}

		push(@{ $groups{$pool} }, $key);
	}

	# Show the dynamic pool first, then the static pools and the N2N connections last
	my @pools = (
		grep({ $_ eq "dynamic" } keys %groups),
		sort({ ncmp($a, $b) } grep({ $_ ne "dynamic" && $_ ne "n2n" } keys %groups)),
		grep({ $_ eq "n2n" } keys %groups),
	);

	# Show an empty table if there are no connections
	push(@pools, "") unless (@pools);

	my $table;

	foreach my $pool (@pools) {
		$table = UI::Table->new(
			columns => [
				{ title => _('Name'), row_header => 1 },
				{ title => _('Type'), align => "center" },
				{ title => _('Remark') },
				{ title => _('Status') },
			],
			legend => 0,
		);

		my $heading = "";

		if ($pool eq "dynamic") {
			$heading = _('Dynamic OpenVPN IP Address Pool');
			$heading .= " ($vpnsettings{'DOVPN_SUBNET'})" if ($vpnsettings{'DOVPN_SUBNET'});
		} elsif ($pool eq "n2n") {
			$heading = _('OpenVPN Net-to-Net');
		} elsif ($pool ne "") {
			$heading = $pool;
			$heading .= " ($subnets{$pool})" if ($subnets{$pool});
		}

		foreach my $key (sort { ncmp ($confighash{$a}[1],$confighash{$b}[1]) } @{ $groups{$pool} || [] }) {
			my $status = $confighash{$key}[0];
			my $name   = $confighash{$key}[1];
			my $type   = $confighash{$key}[3];

			my %types = (
				'host' => _('Host'),
				'net'  => _('Net'),
			);

			# Create some simple booleans to check the status
			my $hasExpired = 0;
			my $expiresSoon = 0;

			# Fetch information about the certificate for non-N2N connections only
			if ($confighash{$key}[3] ne 'net') {
				my @cavalid = &General::system_output("/usr/bin/openssl", "x509", "-text",
					"-in", "${General::swroot}/ovpn/certs/$confighash{$key}[1]cert.pem");

				my $expiryDate = 0;

				# Parse the certificate information
				foreach my $line (@cavalid) {
					if ($line =~ /Not After : (.*)[\n]/) {
						$expiryDate = &Date::Parse::str2time($1);
						last;
					}
				}

				# Calculate the remaining time
				my $remainingTime = $expiryDate - time();

				# Determine whether the certificate has already expired, or will so soon
				$hasExpired = ($remainingTime <= 0);
				$expiresSoon = ($remainingTime <= 30 * 24 * 3600);
			}

			# Show the name of the connection
			my $title = $name;

			if ($hasExpired) {
				$title .= " (" . _('Expired') . ")";
			} elsif ($expiresSoon) {
				$title .= " (" . _('Expires Soon') . ")";
			}

			my $connstatus = "DISCONNECTED";

			# Disabled Connections
			if ($status eq "off") {
				$connstatus = "DISABLED";

			# N2N Connections
			} elsif ($type eq "net") {
				if (-e "/var/run/${name}n2n.pid") {
					$connstatus = &OpenVPN::n2n_status($name);
				}

			# RW Connections
		    } elsif ($type eq "host") {
				if (grep { $_->{'Common Name'} eq $confighash{$key}[2] } @{ $status{'clients'} }) {
					$connstatus = "CONNECTED";
				}
		    }

			my %states = (
				"DISABLED"     => [ "is-disabled",     _('DISCONNECTED') ],
				"CONNECTED"    => [ "is-connected",    _('CONNECTED') ],
				"DISCONNECTED" => [ "is-disconnected", _('DISCONNECTED') ],
			);

			my ($class, $state) = @{ $states{$connstatus} || [ "is-unknown", $connstatus ] };

			# Link to the graph of this connection
			my $graph = "";

			if ($type eq "host") {
				$graph = &Graphs::icon("OpenVPNClientThroughput", $confighash{$key}[2]);
			} elsif ($type eq "net") {
				$graph = &Graphs::icon("OpenVPNNetToNetThroughput", $confighash{$key}[1]);
			}

			my @actions = (
				$graph ? { html => $graph } : undef,
				{ action => _('Download Client Configuration'), image => 'vpn', title => _('Download Client Configuration'), hidden => { KEY => $key } },
			);

			# Show Certificate
			if ($confighash{$key}[4] eq 'cert') {
				push(@actions, { action => _('Show File'), image => "info", title => _('Show File'), hidden => { KEY => $key } });
			} else {
				push(@actions, undef);
			}

			# Show OTP QR code
			if ($confighash{$key}[43] eq 'on') {
				push(@actions, { action => _('Show OTP QRCode'), image => 'qr-code', title => _('Show OTP QRCode'), hidden => { KEY => $key } });
			} else {
				push(@actions, undef);
			}

			# Download Certificate
			if ($confighash{$key}[4] eq 'cert' && -f "${General::swroot}/ovpn/certs/$confighash{$key}[1].p12") {
				push(@actions, { action => _('Download PKCS12 File'), image => "download", title => _('Download PKCS12 File'), hidden => { KEY => $key } });
			} elsif ($confighash{$key}[4] eq 'cert') {
				push(@actions, { action => _('Download File'), image => "download", title => _('Download File'), hidden => { KEY => $key } });
			} else {
				push(@actions, undef);
			}

			push(@actions,
				{ action => _('Enable or Disable'), image => ($status eq 'on') ? "on" : "off", title => _('Enable or Disable'), hidden => { KEY => $key } },
				{ action => _('Edit'), image => "edit", hidden => { KEY => $key } },
				{ action => _('Remove'), image => "remove", hidden => { KEY => $key } },
			);

			$table->add_row([
				$title,
				$types{$type},
				$confighash{$key}[25],
				{ text => $state, class => "status $class" },
			], actions => \@actions, highlight => ($hasExpired || $expiresSoon));
		}

		print "<p><strong>" . &Header::escape($heading) . "</strong></p>\n" if ($heading);
		print $table->render();
	}

	# Show controls
	print UI::Form::button_bar(
		{ label => _('Add') },
		{ label => _('OpenVPN Connection Statistics') },
	);

	&Header::closebox();

    # CA/key listing
    &Header::openbox('100%', 'LEFT', _('Certificate Authorities and -Keys'));
	$table = UI::Table->new(
		columns => [
			{ title => _('Name') },
			{ title => _('Subject') },
		],
		legend => 0,
	);

    if (-f "${General::swroot}/ovpn/ca/cacert.pem") {
		my @casubject = &General::system_output("/usr/bin/openssl", "x509", "-text", "-in", "${General::swroot}/ovpn/ca/cacert.pem");
		my $casubject;

		foreach my $line (@casubject) {
			if ($line =~ /Subject: (.*)[\n]/) {
				$casubject    = $1;
				$casubject    =~ s+/Email+, E+;
				$casubject    =~ s/ ST=/ S=/;

				last;
			}
		}

		$table->add_row([ _('Root Certificate'), $casubject ], actions => [
			{ action => _('Show Root Certificate'), image => "info", title => _('Show Root Certificate') },
			{ action => _('Download Root Certificate'), image => "download", title => _('Download Root Certificate') },
		]);
    } else {
		$table->add_row([ _('Root Certificate:'), { html => _('<strong>Not</strong> present') } ]);
    }

    if (-f "${General::swroot}/ovpn/certs/servercert.pem") {
		my @hostsubject = &General::system_output("/usr/bin/openssl", "x509", "-text", "-in", "${General::swroot}/ovpn/certs/servercert.pem");
		my $hostsubject;

		foreach my $line (@hostsubject) {
			if ($line =~ /Subject: (.*)[\n]/) {
				$hostsubject    = $1;
				$hostsubject    =~ s+/Email+, E+;
				$hostsubject    =~ s/ ST=/ S=/;

				last;
			}
		}

		$table->add_row([ _('Host Certificate'), $hostsubject ], actions => [
			{ action => _('Show Host Certificate'), image => "info", title => _('Show Host Certificate') },
			{ action => _('Download Host Certificate'), image => "download", title => _('Download Host Certificate') },
		]);
    } else {
		$table->add_row([ _('Host Certificate:'), { html => _('<strong>Not</strong> present') } ]);
    }

    # Adding ta.key to chart
    if (-f "${General::swroot}/ovpn/certs/ta.key") {
		my @tasubject = &General::read_file("${General::swroot}/ovpn/certs/ta.key");

		my $tasubject;
		foreach my $line (@tasubject) {
			if($line =~ /# (.*)/) {
				$tasubject    = $1;

				last;
			}
		}

		$table->add_row([ _('TLS Authentication Key'), $tasubject ], actions => [
			{ action => _('Show tls-auth Key'), image => "info", title => _('Show tls-auth Key') },
			{ action => _('Download tls-auth Key'), image => "download", title => _('Download tls-auth Key') },
		]);
    } else {
		$table->add_row([ _('TLS Authentication Key:'), { html => _('<strong>Not</strong> present') } ]);
    }

	foreach my $key (keys %cahash) {
		$table->add_row([ $cahash{$key}[0], $cahash{$key}[1] ], actions => [
			{ action => _('Show CA Certificate'), image => "info", title => _('Show CA Certificate'), hidden => { KEY => $key } },
			{ action => _('Download CA Certificate'), image => "download", title => _('Download CA Certificate'), hidden => { KEY => $key } },
			{ action => _('Remove CA Certificate'), image => "remove", title => _('Remove CA Certificate'), hidden => { KEY => $key } },
		]);
	}

	print $table->render();

	if (! -f "${General::swroot}/ovpn/ca/cacert.pem") {
		print UI::Form::button_bar(
			{ label => _('Generate Root/Host Certificates') },
		);
	}

    # If the file contains entries, print Key to action icons
    if ( -f "${General::swroot}/ovpn/ca/cacert.pem") {
		print &Header::legend(
			[ "info", _('Show File') ],
			[ "download", _('Download File') ],
		);
    }

	$form = UI::Form->new(values => \%cgiparams, upload => 1, title => _('Upload CA Certificate'),
		rules => \@UPLOADCA_RULES);

	$form->group(_('CA Name:'), [
		{ type => "text", name => "CA_NAME", size => 15 },
		{ type => "file", name => "FH", size => 25, value => undef },
	]);

	$form->submit(_('Upload CA Certificate'));
	$form->submit(_('Show Certificate Revocation List'), formnovalidate => 1);

	print $form->render();

	print UI::Form::button_bar(
		{ label => _('Remove x509'), disabled => ($vpnsettings{'ENABLED'} eq "on") },
	);

	&Header::closebox();

&Header::closepage();

