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
use Net::Telnet;
use Sort::Naturally;
use URI::Encode qw(uri_encode uri_decode);;

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/header.pl";
require "${General::swroot}/countries.pl";
require "${General::swroot}/location-functions.pl";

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
my %checked=();
my %confighash=();
my %cahash=();
my %selected=();
my %cgiparams = ();
my $warnmessage = '';
my $errormessage = '';
my %settings=();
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

sub is_legacy_cipher($) {
	my $cipher = shift;

	foreach my $c (@LEGACY_CIPHERS) {
		return 1 if ($cipher eq $c);
	}

	return 0;
}

sub is_legacy_auth($) {
	my $auth = shift;

	foreach my $a (@LEGACY_AUTHS) {
		return 1 if ($auth eq $a);
	}

	return 0;
}

sub cleanssldatabase() {
	if (open(FILE, ">${General::swroot}/ovpn/certs/serial")) {
		print FILE "01";
		close FILE;
	}

	if (open(FILE, ">${General::swroot}/ovpn/certs/index.txt")) {
		print FILE "";
		close FILE;
	}

	if (open(FILE, ">${General::swroot}/ovpn/certs/index.txt.attr")) {
		print FILE "";
		close FILE;
	}

	unlink("${General::swroot}/ovpn/certs/index.txt.old");
	unlink("${General::swroot}/ovpn/certs/index.txt.attr.old");
	unlink("${General::swroot}/ovpn/certs/serial.old");
	unlink("${General::swroot}/ovpn/certs/01.pem");
}

sub deletebackupcert
{
	if (open(FILE, "${General::swroot}/ovpn/certs/serial.old")) {
		my $hexvalue = <FILE>;
		chomp $hexvalue;
		close FILE;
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

    open(CONF,    ">${General::swroot}/ovpn/server.conf") or die "Unable to open ${General::swroot}/ovpn/server.conf: $!";
    flock CONF, 2;
    print CONF "#OpenVPN Server conf\n";
    print CONF "\n";
    print CONF "daemon openvpnserver\n";
    print CONF "writepid $RW_PID\n";
    print CONF "#DAN prepare OpenVPN for listening on blue and orange\n";
    print CONF ";local $vpnsettings{'VPN_IP'}\n";
    print CONF "dev tun\n";
    print CONF "proto $vpnsettings{'DPROTOCOL'}\n";
    print CONF "port $vpnsettings{'DDEST_PORT'}\n";

    # Enable multihoming when running in UDP mode to send reply packets
    # from the same IP address that the client was talking to.
    if ($vpnsettings{'DPROTOCOL'} eq 'udp') {
      print CONF "multihome\n";
    }

    print CONF "script-security 3\n";
    print CONF "ifconfig-pool-persist /var/ipfire/ovpn/ovpn-leases.db 3600\n";
    print CONF "client-config-dir /var/ipfire/ovpn/ccd\n";
    print CONF "tls-server\n";
    print CONF "ca ${General::swroot}/ovpn/ca/cacert.pem\n";
    print CONF "cert ${General::swroot}/ovpn/certs/servercert.pem\n";
    print CONF "key ${General::swroot}/ovpn/certs/serverkey.pem\n";
    print CONF "dh $DHPARAM\n";

	# Enable subnet topology
	print CONF "# Topology\n";
	print CONF "topology subnet\n\n";

    my $netaddress = &Network::get_netaddress($vpnsettings{'DOVPN_SUBNET'});
    my $subnetmask = &Network::get_netmask($vpnsettings{'DOVPN_SUBNET'});

    print CONF "server $netaddress $subnetmask\n";

    # Set the MTU and push it to the clients
    print CONF "tun-mtu $vpnsettings{'DMTU'}\n";
    print CONF "push \"tun-mtu $vpnsettings{'DMTU'}\"\n";

	# Write custom routes
    if ($vpnsettings{'ROUTES_PUSH'} ne '') {
		my @routes = split(/\|/, $vpnsettings{'ROUTES_PUSH'});

		foreach my $route (@routes) {
			my $netaddr = &Network::get_netaddress($route);
			my $netmask = &Network::get_netmask($route);

			if (defined($netaddr) && defined($netmask)) {
				print CONF "push \"route ${netaddr} ${netmask}\"\n";
			}
		}
	}

	my %ccdconfhash=();
	&General::readhasharray("${General::swroot}/ovpn/ccd.conf", \%ccdconfhash);
	foreach my $key (keys %ccdconfhash) {
		my $a=$ccdconfhash{$key}[1];
		my ($b,$c) = split (/\//, $a);
		print CONF "route $b ".&Network::convert_prefix2netmask($c)."\n";
	}
	my %ccdroutehash=();
	&General::readhasharray("${General::swroot}/ovpn/ccdroute", \%ccdroutehash);
	foreach my $key (keys %ccdroutehash) {
		foreach my $i ( 1 .. $#{$ccdroutehash{$key}}){
			my ($a,$b)=split (/\//,$ccdroutehash{$key}[$i]);
			print CONF "route $a $b\n";
		}
	}

    if ($vpnsettings{MSSFIX} eq 'on') {
		print CONF "mssfix\n";
    } else {
		print CONF "mssfix 0\n";
    }
    if ($vpnsettings{FRAGMENT} ne '' && $vpnsettings{'DPROTOCOL'} ne 'tcp') {
		print CONF "fragment $vpnsettings{'FRAGMENT'}\n";
    }

	# Regularly send keep-alive packets
	print CONF "keepalive 10 60\n";

    print CONF "status-version 1\n";
    print CONF "status $RW_STATUS 30\n";

	# Cryptography
	if ($vpnsettings{'DATACIPHERS'} ne '') {
		print CONF "data-ciphers " . $vpnsettings{'DATACIPHERS'} =~ s/\|/:/gr . "\n";
	}

	# Enable fallback cipher?
	if ($vpnsettings{'DCIPHER'} ne '') {
		if (&is_legacy_cipher($vpnsettings{'DCIPHER'})) {
			$requires_legacy_provider++;
		}

	    print CONF "data-ciphers-fallback $vpnsettings{'DCIPHER'}\n";
	}

	print CONF "auth $vpnsettings{'DAUTH'}\n";

	if (&is_legacy_auth($vpnsettings{'DAUTH'})) {
		$requires_legacy_provider++;
	}

    # Set TLSv2 as minimum
    print CONF "tls-version-min 1.2\n";

    if ($vpnsettings{'TLSAUTH'} eq 'on') {
	print CONF "tls-auth ${General::swroot}/ovpn/certs/ta.key\n";
    }

	# Compression
	# Use migration to support clients that have compression enabled, but disable
	# compression for everybody else.
	print CONF "compress migrate\n";

    if ($vpnsettings{REDIRECT_GW_DEF1} eq 'on') {
        print CONF "push \"redirect-gateway def1\"\n";
    }
    if ($vpnsettings{DHCP_DOMAIN} ne '') {
        print CONF "push \"dhcp-option DOMAIN $vpnsettings{DHCP_DOMAIN}\"\n";
    }

    my @dns_servers = split(/\|/, $vpnsettings{'DHCP_DNS'});

    # Write DNS servers
    foreach my $dns_server (@dns_servers) {
        print CONF "push \"dhcp-option DNS $dns_server\"\n";
    }

    my @wins_servers = split(/\|/, $vpnsettings{'DHCP_WINS'});

    # Write WINS servers
    foreach my $wins_server (@wins_servers) {
        print CONF "push \"dhcp-option WINS $wins_server\"\n";
    }

    if ($vpnsettings{MAX_CLIENTS} eq '') {
	print CONF "max-clients 100\n";
    }
    if ($vpnsettings{MAX_CLIENTS} ne '') {
	print CONF "max-clients $vpnsettings{MAX_CLIENTS}\n";
    }
    print CONF "tls-verify /usr/lib/openvpn/verify\n";
    print CONF "crl-verify /var/ipfire/ovpn/crls/cacrl.pem\n";
    print CONF "auth-user-pass-optional\n";
    print CONF "reneg-sec 86400\n";
    print CONF "user nobody\n";
    print CONF "group nobody\n";
    print CONF "persist-tun\n";
	print CONF "verb 3\n";

    print CONF "# Log clients connecting/disconnecting\n";
    print CONF "client-connect \"/usr/sbin/openvpn-metrics client-connect\"\n";
    print CONF "client-disconnect \"/usr/sbin/openvpn-metrics client-disconnect\"\n";
    print CONF "\n";

    print CONF "# Enable Management Socket\n";
    print CONF "management /var/run/openvpn.sock unix\n";
    print CONF "management-client-auth\n";

	# Enable the legacy provider
	if ($requires_legacy_provider > 0) {
		print CONF "providers legacy default\n";
	}

	# Send clients a message when the server is being shut down
	print CONF "explicit-exit-notify\n";

    close(CONF);

	# Rewrite all CCD configurations
	&write_ccd_configs();
}

##
## CCD Name
##

# Checks a ccdname for letters, numbers and spaces
sub validccdname($) {
	my $name = shift;

	# name should be at least one character in length
	# but no more than 63 characters
	if (length ($name) < 1 || length ($name) > 63) {
		return 0;
	}

	# Only valid characters are a-z, A-Z, 0-9, space and -
	if ($name !~ /^[a-zA-Z0-9 -]*$/) {
		return 0;
	}

	return 1;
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

	# Check if the name is valid
	unless (&validccdname($name)) {
		return _('Invalid name. Allowed characters are A-Z, a-z, dash and space.');
	}

	# Fetch the network address & prefix
	my $address = &Network::get_netaddress($network);
	my $prefix  = &Network::get_prefix($network);

	# If we could not decode the subnet, it must be invalid
	if (!defined $address || !defined $prefix) {
		return _('Invalid IP address. Format: 192.168.0.0/24 or 192.168.0.0/255.255.255.0.');

	# If the network is smaller than /30, there is no point in using it
	} elsif ($prefix > 30) {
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

	# Check if the new name is valid
	unless (&validccdname($newname)) {
		$errormessage = _('Invalid name. Allowed characters are A-Z, a-z, dash and space.');
		return;
	}

	# Load all subnets
	&General::readhasharray("${General::swroot}/ovpn/ccd.conf", \%ccdconfhash);

	# Check if the name already exists
	foreach my $key (keys %ccdconfhash) {
		if ($ccdconfhash{$key}[0] eq $newname) {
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

		# Open the configuration file
		open(CONF, ">${filename}") or die "Unable to open ${filename} for writing: $!";

		# Write a header
		print CONF "# OpenVPN Client Configuration File\n\n";

		# Push the auth-token if the client is using OTP
		if ($conns{$key}[43] eq 'on') {
			print CONF "push \"auth-token TOTP\"\n\n";
		}

		# Fetch the allocated IP address (if any)
		my $pool    = $conns{$key}[32];
		my $address = $conns{$key}[33];

		# If the client has a dynamically allocated IP address, there is nothing to do
		if ($pool eq "dynamic") {
			print CONF "# This client uses the dynamic pool\n\n";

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
				print CONF "# Allocated IP address from $pool\n";
				print CONF "ifconfig-push ${address} ${netmask}\n";
			}

			# Push the first address of the static pool as the gateway.
			# Withtout this pushed, the client will receive the first IP address
			# of the dynamic pool which will cause problems later on:
			# Any additional routes won't be able to reach the dynamic gateway
			# but pushing a host route is not possible, because the OpenVPN client
			# does not seem to understand how a layer 3 VPN works.
			if (defined $gateway) {
				print CONF "push \"route-gateway ${gateway}\"\n";
			}

			# Add a host route for the dynamic pool gateway so that
			# the firewall can reach the client without needing to assign
			# the gateway IP address of the static pool to the tun interface.
			$netaddr = &Network::get_netaddress($vpnsettings{'DOVPN_SUBNET'});
			$gateway = &Network::find_next_ip_address($netaddr, 1);
			if (defined $gateway) {
				print CONF "push \"route ${gateway} 255.255.255.255\"\n";
			}

			# End the block
			print CONF "\n";
		}

		# Redirect Gateway?
		my $redirect = $conns{$key}[34];

		if ($redirect eq "on") {
			print CONF "# Redirect all traffic to us\n";
			print CONF "push redirect-gateway\n\n";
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

		print CONF "# DHCP Options\n";

		foreach my $option (keys %options) {
			foreach my $address (@{ $options{$option} }) {
				# Skip empty addresses
				next if ($address eq "");

				print CONF "push \"dhcp-option $option $address\"\n";
			}
		}

		# Newline
		print CONF "\n";

		# Networks routed to client
		my @client_routes = &get_ccd_client_routes($name);

		if (scalar @client_routes) {
			print CONF "# Networks routed to the client\n";

			foreach my $route (@client_routes) {
				my $netaddress = &Network::get_netaddress($route);
				my $netmask    = &Network::get_netmask($route);

				if (!defined $netaddress || !defined $netmask) {
					next;
				}

				print CONF "iroute $netaddress $netmask\n";
			}

			# Newline
			print CONF "\n";
		}

		# Networks routed to server
		my @server_routes = &get_ccd_server_routes($name);

		if (scalar @server_routes) {
			print CONF "# Networks routed to the server\n";

			foreach my $route (@server_routes) {
				my $netaddress = &Network::get_netaddress($route);
				my $netmask    = &Network::get_netmask($route);

				if (!defined $netaddress || !defined $netmask) {
					next;
				}

				print CONF "push \"route $netaddress $netmask\"\n";
			}

			# Newline
			print CONF "\n";
		}

		close CONF;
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

	print "<select name='$boxname'>";

	foreach my $address (@addresses) {
		print "<option value='$address'";

		# Select any requested addresses
		foreach (@selected) {
			if ($address eq $_) {
				print " selected";
				goto NEXT;
			}
		}

		# Disable any addresses that are not free
		foreach (@addresses_in_use) {
			if ($address eq $_) {
				print " disabled";
				goto NEXT;
			}
		}

NEXT:
		print ">$address</option>";
	}

	print "</select>";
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
		my @routes = ();

		open(FILE,"$routes_push_file");
		while (<FILE>) {
			chomp;
			push(@routes, $_);
		}
		close(FILE);

		$hash->{'ROUTES_PUSH'} = join("|", @routes);

		# Write the settings
		&writesettings();

		# Unlink the legacy file
		unlink($routes_push_file);
	}
}

sub writecollectdconf {
	my $vpncollectd;
	my %ccdhash=();

	open(COLLECTDVPN, ">${General::swroot}/ovpn/collectd.vpn") or die "Unable to open collectd.vpn: $!";
	print COLLECTDVPN "Loadplugin openvpn\n";
	print COLLECTDVPN "\n";
	print COLLECTDVPN "<Plugin openvpn>\n";
	print COLLECTDVPN "Statusfile \"${RW_STATUS}\"\n";

	&General::readhasharray("${General::swroot}/ovpn/ovpnconfig", \%ccdhash);
	foreach my $key (keys %ccdhash) {
		if ($ccdhash{$key}[0] eq 'on' && $ccdhash{$key}[3] eq 'net') {
			print COLLECTDVPN "Statusfile \"/var/run/openvpn/$ccdhash{$key}[1]-n2n\"\n";
		}
	}

	print COLLECTDVPN "</Plugin>\n";
	close(COLLECTDVPN);

	# Reload collectd afterwards
	&General::system("/usr/local/bin/collectdctrl", "restart");
}

sub openvpn_status($) {
	my $port = shift;

	# Create a new Telnet session
	my $telnet = new Net::Telnet(
		Port    => $port,
		Timeout => 1,
		Errmode => "return",
	);

	# Connect
	$telnet->open("127.0.0.1");

	# Send a command
	my @output = $telnet->cmd(
		String => "state",
		Prompt => "/(END.*\n|ERROR:.*\n)/"
	);

	my ($time, $status) = split(/\,/, $output[1]);

	###
	#CONNECTING    -- OpenVPN's initial state.
	#WAIT          -- (Client only) Waiting for initial response from server.
	#AUTH          -- (Client only) Authenticating with server.
	#GET_CONFIG    -- (Client only) Downloading configuration options from server.
	#ASSIGN_IP     -- Assigning IP address to virtual network interface.
	#ADD_ROUTES    -- Adding routes to system.
	#CONNECTED     -- Initialization Sequence Completed.
	#RECONNECTING  -- A restart has occurred.
	#EXITING       -- A graceful exit is in progress.
	####

	if ($status eq "CONNECTING") {
		return "DISCONNECTED";
	} elsif ($status eq "WAIT") {
		return "DISCONNECTED";
	} elsif ($status eq "AUTH") {
		return "DISCONNECTED";
	} elsif ($status eq "GET_CONFIG") {
		return "DISCONNECTED";
	} elsif ($status eq "ASSIGN_IP") {
		return "DISCONNECTED";
	} elsif ($status eq "ADD_ROUTES") {
		return "DISCONNECTED";
	} elsif ($status eq "RECONNECTING") {
		return "CONNECTED";
	} elsif ($status eq "EXITING") {
		return "DISCONNECTED";
	}

	return $status;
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

	# We must have at least one cipher selected
	if ($cgiparams{'DATACIPHERS'} eq '') {
		$errormessage = _('No Cipher Selected');
		goto ADV_ERROR;
	}

	# Split data ciphers
	my @dataciphers = split(/\|/, $cgiparams{'DATACIPHERS'});

	# Check if all ciphers are supported
	foreach my $cipher (@dataciphers) {
		if (!grep(/^$cipher$/, @SUPPORTED_CIPHERS)) {
			$errormessage = _('Unknown Cipher Selected');
			goto ADV_ERROR;
		}
	}

	# Check port
    unless (&Network::check_port($cgiparams{'DDEST_PORT'})) {
		$errormessage = _('Invalid port. Must be a valid port number.');
		goto ADV_ERROR;
    }

	# Check MTU
    if (($cgiparams{'DMTU'} eq "") || (($cgiparams{'DMTU'}) < 1280 )) {
        $errormessage = _('Invalid MTU');
        goto ADV_ERROR;
    }

    if ($cgiparams{'FRAGMENT'} eq '') {
    	delete $vpnsettings{'FRAGMENT'};
    } else {
    	if ($cgiparams{'FRAGMENT'} !~ /^[0-9]+$/) {
    	    $errormessage = "Incorrect value, please insert only numbers.";
        goto ADV_ERROR;
		} else {
			$vpnsettings{'FRAGMENT'} = $cgiparams{'FRAGMENT'};
    	}
    }

    if ($cgiparams{'MSSFIX'} ne 'on') {
    	$vpnsettings{'MSSFIX'} = "off";
    } else {
    	$vpnsettings{'MSSFIX'} = $cgiparams{'MSSFIX'};
    }

    if ($cgiparams{'DHCP_DOMAIN'} ne ''){
	unless (&Network::check_domainname($cgiparams{'DHCP_DOMAIN'}) || &Network::check_ip_address($cgiparams{'DHCP_DOMAIN'})) {
		$errormessage = _('Invalid Input for DHCP Domain');
	goto ADV_ERROR;
    	}
    }

    my @dns_servers = split(/[,\s]+/, $cgiparams{'DHCP_DNS'});

    # Check if all DNS servers are valid
    foreach my $dns_server (@dns_servers) {
        unless (&Network::check_fqdn($dns_server) || &Network::check_ip_address($dns_server)) {
            $errormessage = _('Invalid Input for DHCP DNS:') . " ${dns_server}";
            goto ADV_ERROR;
        }
    }

    # Store the DNS servers
    $vpnsettings{'DHCP_DNS'} = join("|", @dns_servers);

	my @wins_servers = split(/[,\s]+/, $cgiparams{'DHCP_WINS'});

	# Check if all WINS servers are valid
	foreach my $wins_server (@wins_servers) {
        unless (&Network::check_fqdn($wins_server) || &Network::check_ip_address($wins_server)) {
            $errormessage = _('Invalid Input for DHCP WINS:') . " ${wins_server}";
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
				$errormessage = "@{[ _('Invalid Route:') ]} $route";
				goto ADV_ERROR;
			}

			push(@routes, $route);
		}

		$vpnsettings{'ROUTES_PUSH'} = join("|", @routes);
    }

    if ((length($cgiparams{'MAX_CLIENTS'}) == 0) || (($cgiparams{'MAX_CLIENTS'}) < 1 ) || (($cgiparams{'MAX_CLIENTS'}) > 1024 )) {
        $errormessage = _('Invalid input for Max Clients. The maximum of 1024 clients has been exceeded');
        goto ADV_ERROR;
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

if ($cgiparams{'ACTION'} eq _('Save') && $cgiparams{'TYPE'} eq 'net' && $cgiparams{'SIDE'} eq 'server')
{

my @remsubnet = split(/\//,$cgiparams{'REMOTE_SUBNET'});
my @ovsubnettemp =  split(/\./,$cgiparams{'OVPN_SUBNET'});
my $ovsubnet =  "$ovsubnettemp[0].$ovsubnettemp[1].$ovsubnettemp[2]";
my $tunmtu =  '';

unless(-d "${General::swroot}/ovpn/n2nconf/"){mkdir "${General::swroot}/ovpn/n2nconf", 0755 or die "Unable to create dir $!";}
unless(-d "${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}"){mkdir "${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}", 0770 or die "Unable to create dir $!";}

  open(SERVERCONF,    ">${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf") or die "Unable to open ${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf: $!";

  flock SERVERCONF, 2;
  print SERVERCONF "# IPFire n2n Open VPN Server Config by ummeegge und m.a.d\n";
  print SERVERCONF "\n";
  print SERVERCONF "# User Security\n";
  print SERVERCONF "user nobody\n";
  print SERVERCONF "group nobody\n";
  print SERVERCONF "persist-tun\n";
  print SERVERCONF "script-security 2\n";
  print SERVERCONF "# IP/DNS for remote Server Gateway\n";

  if ($cgiparams{'REMOTE'} ne '') {
  print SERVERCONF "remote $cgiparams{'REMOTE'}\n";
  }

  print SERVERCONF "float\n";
  print SERVERCONF "# IP adresses of the VPN Subnet\n";
  print SERVERCONF "ifconfig $ovsubnet.1 $ovsubnet.2\n";
  print SERVERCONF "# Client Gateway Network\n";
  print SERVERCONF "route $remsubnet[0] $remsubnet[1]\n";
  print SERVERCONF "up \"/etc/init.d/static-routes start\"\n";
  print SERVERCONF "# tun Device\n";
  print SERVERCONF "dev tun\n";
  print SERVERCONF "#Logfile for statistics\n";
  print SERVERCONF "status-version 1\n";
  print SERVERCONF "status /var/run/openvpn/$cgiparams{'NAME'}-n2n 10\n";
  print SERVERCONF "# Port and Protokol\n";
  print SERVERCONF "port $cgiparams{'DEST_PORT'}\n";

  if ($cgiparams{'PROTOCOL'} eq 'tcp') {
  print SERVERCONF "proto tcp4-server\n";
  print SERVERCONF "# Packet size\n";
  if ($cgiparams{'MTU'} eq '') {$tunmtu = '1400'} else {$tunmtu = $cgiparams{'MTU'}};
  print SERVERCONF "tun-mtu $tunmtu\n";
  }

  if ($cgiparams{'PROTOCOL'} eq 'udp') {
  print SERVERCONF "proto udp4\n";
  print SERVERCONF "# Paketsize\n";
  if ($cgiparams{'MTU'} eq '') {$tunmtu = '1500'} else {$tunmtu = $cgiparams{'MTU'}};
  print SERVERCONF "tun-mtu $tunmtu\n";
  if ($cgiparams{'FRAGMENT'} ne '') {print SERVERCONF "fragment $cgiparams{'FRAGMENT'}\n";}
  if ($cgiparams{'MSSFIX'} eq 'on') {print SERVERCONF "mssfix\n"; } else { print SERVERCONF "mssfix 0\n" };
  }

  print SERVERCONF "# Auth. Server\n";
  print SERVERCONF "tls-server\n";
  print SERVERCONF "ca ${General::swroot}/ovpn/ca/cacert.pem\n";
  print SERVERCONF "cert ${General::swroot}/ovpn/certs/servercert.pem\n";
  print SERVERCONF "key ${General::swroot}/ovpn/certs/serverkey.pem\n";
  print SERVERCONF "dh $DHPARAM\n";
  print SERVERCONF "# Cipher\n";
  print SERVERCONF "cipher $cgiparams{'DCIPHER'}\n";

  # If GCM cipher is used, do not use --auth
  if (($cgiparams{'DCIPHER'} eq 'AES-256-GCM') ||
      ($cgiparams{'DCIPHER'} eq 'AES-192-GCM') ||
      ($cgiparams{'DCIPHER'} eq 'AES-128-GCM')) {
    print SERVERCONF unless "# HMAC algorithm\n";
    print SERVERCONF unless "auth $cgiparams{'DAUTH'}\n";
  } else {
    print SERVERCONF "# HMAC algorithm\n";
    print SERVERCONF "auth $cgiparams{'DAUTH'}\n";
  }

  # Set TLSv1.2 as minimum
  print SERVERCONF "tls-version-min 1.2\n";

  if ($cgiparams{'COMPLZO'} eq 'on') {
   print SERVERCONF "# Enable Compression\n";
   print SERVERCONF "comp-lzo\n";
     }
  print SERVERCONF "# Debug Level\n";
  print SERVERCONF "verb 3\n";
  print SERVERCONF "# Tunnel check\n";
  print SERVERCONF "keepalive 10 60\n";
  print SERVERCONF "# Start as daemon\n";
  print SERVERCONF "daemon $cgiparams{'NAME'}n2n\n";
  print SERVERCONF "writepid /var/run/$cgiparams{'NAME'}n2n.pid\n";
  print SERVERCONF "# Activate Management Interface and Port\n";
  if ($cgiparams{'OVPN_MGMT'} eq '') {print SERVERCONF "management localhost $cgiparams{'DEST_PORT'}\n"}
  else {print SERVERCONF "management localhost $cgiparams{'OVPN_MGMT'}\n"};
  close(SERVERCONF);

}

if ($cgiparams{'ACTION'} eq _('Save') && $cgiparams{'TYPE'} eq 'net' && $cgiparams{'SIDE'} eq 'client')
{

        my @ovsubnettemp =  split(/\./,$cgiparams{'OVPN_SUBNET'});
        my $ovsubnet =  "$ovsubnettemp[0].$ovsubnettemp[1].$ovsubnettemp[2]";
        my @remsubnet =  split(/\//,$cgiparams{'REMOTE_SUBNET'});
        my $tunmtu =  '';

unless(-d "${General::swroot}/ovpn/n2nconf/"){mkdir "${General::swroot}/ovpn/n2nconf", 0755 or die "Unable to create dir $!";}
unless(-d "${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}"){mkdir "${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}", 0770 or die "Unable to create dir $!";}

  open(CLIENTCONF,    ">${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf") or die "Unable to open ${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf: $!";

  flock CLIENTCONF, 2;
  print CLIENTCONF "# IPFire rewritten n2n Open VPN Client Config by ummeegge und m.a.d\n";
  print CLIENTCONF "#\n";
  print CLIENTCONF "# User Security\n";
  print CLIENTCONF "user nobody\n";
  print CLIENTCONF "group nobody\n";
  print CLIENTCONF "persist-tun\n";
  print CLIENTCONF "script-security 2\n";
  print CLIENTCONF "# IP/DNS for remote Server Gateway\n";
  print CLIENTCONF "remote $cgiparams{'REMOTE'}\n";
  print CLIENTCONF "float\n";
  print CLIENTCONF "# IP adresses of the VPN Subnet\n";
  print CLIENTCONF "ifconfig $ovsubnet.2 $ovsubnet.1\n";
  print CLIENTCONF "# Server Gateway Network\n";
  print CLIENTCONF "route $remsubnet[0] $remsubnet[1]\n";
  print CLIENTCONF "up \"/etc/init.d/static-routes start\"\n";
  print CLIENTCONF "# tun Device\n";
  print CLIENTCONF "dev tun\n";
  print CLIENTCONF "#Logfile for statistics\n";
  print CLIENTCONF "status-version 1\n";
  print CLIENTCONF "status /var/run/openvpn/$cgiparams{'NAME'}-n2n 10\n";
  print CLIENTCONF "# Port and Protokol\n";
  print CLIENTCONF "port $cgiparams{'DEST_PORT'}\n";

  if ($cgiparams{'PROTOCOL'} eq 'tcp') {
  print CLIENTCONF "proto tcp4-client\n";
  print CLIENTCONF "# Packet size\n";
  if ($cgiparams{'MTU'} eq '') {$tunmtu = '1400'} else {$tunmtu = $cgiparams{'MTU'}};
  print CLIENTCONF "tun-mtu $tunmtu\n";
  }

  if ($cgiparams{'PROTOCOL'} eq 'udp') {
  print CLIENTCONF "proto udp4\n";
  print CLIENTCONF "# Paketsize\n";
  if ($cgiparams{'MTU'} eq '') {$tunmtu = '1500'} else {$tunmtu = $cgiparams{'MTU'}};
  print CLIENTCONF "tun-mtu $tunmtu\n";
  if ($cgiparams{'FRAGMENT'} ne '') {print CLIENTCONF "fragment $cgiparams{'FRAGMENT'}\n";}
  if ($cgiparams{'MSSFIX'} eq 'on') {print CLIENTCONF "mssfix\n"; } else { print CLIENTCONF "mssfix 0\n" };
  }

  # Check host certificate if X509 is RFC3280 compliant.
  # If not, old --ns-cert-type directive will be used.
  # If appropriate key usage extension exists, new --remote-cert-tls directive will be used.
  my @hostcert = &General::system_output("/usr/bin/openssl", "x509", "-text", "-in", "${General::swroot}/ovpn/certs/servercert.pem");
  if ( ! grep(/TLS Web Server Authentication/, @hostcert)) {
       print CLIENTCONF "ns-cert-type server\n";
  } else {
       print CLIENTCONF "remote-cert-tls server\n";
  }
  print CLIENTCONF "# Auth. Client\n";
  print CLIENTCONF "tls-client\n";
  print CLIENTCONF "# Cipher\n";
  print CLIENTCONF "cipher $cgiparams{'DCIPHER'}\n";
  print CLIENTCONF "pkcs12 ${General::swroot}/ovpn/certs/$cgiparams{'NAME'}.p12\r\n";

  # If GCM cipher is used, do not use --auth
  if (($cgiparams{'DCIPHER'} eq 'AES-256-GCM') ||
      ($cgiparams{'DCIPHER'} eq 'AES-192-GCM') ||
      ($cgiparams{'DCIPHER'} eq 'AES-128-GCM')) {
    print CLIENTCONF unless "# HMAC algorithm\n";
    print CLIENTCONF unless "auth $cgiparams{'DAUTH'}\n";
  } else {
    print CLIENTCONF "# HMAC algorithm\n";
    print CLIENTCONF "auth $cgiparams{'DAUTH'}\n";
  }

  # Set TLSv1.2 as minimum
  print CLIENTCONF "tls-version-min 1.2\n";

  if ($cgiparams{'COMPLZO'} eq 'on') {
   print CLIENTCONF "# Enable Compression\n";
   print CLIENTCONF "comp-lzo\n";
  }
  print CLIENTCONF "# Debug Level\n";
  print CLIENTCONF "verb 3\n";
  print CLIENTCONF "# Tunnel check\n";
  print CLIENTCONF "keepalive 10 60\n";
  print CLIENTCONF "# Start as daemon\n";
  print CLIENTCONF "daemon $cgiparams{'NAME'}n2n\n";
  print CLIENTCONF "writepid /var/run/$cgiparams{'NAME'}n2n.pid\n";
  print CLIENTCONF "# Activate Management Interface and Port\n";
  if ($cgiparams{'OVPN_MGMT'} eq '') {print CLIENTCONF "management localhost $cgiparams{'DEST_PORT'}\n"}
  else {print CLIENTCONF "management localhost $cgiparams{'OVPN_MGMT'}\n"};
  if (&iscertlegacy("${General::swroot}/ovpn/certs/$cgiparams{'NAME'}")) {
    	print CLIENTCONF "providers legacy default\n";
  }
  close(CLIENTCONF);

}

###
### Save main settings
###

if ($cgiparams{'ACTION'} eq _('Save') && $cgiparams{'TYPE'} eq '' && $cgiparams{'KEY'} eq '') {
    #DAN do we really need (to to check) this value? Besides if we listen on blue and orange too,
    #DAN this value has to leave.
    if ($cgiparams{'ENABLED'} eq 'on'){
    	unless (&Network::check_fqdn($cgiparams{'VPN_IP'}) || &Network::check_ip_address($cgiparams{'VPN_IP'})) {
		$errormessage = _('Invalid input for hostname.');
	goto SETTINGS_ERROR;
    	}
    }

    if (! &Network::check_subnet($cgiparams{'DOVPN_SUBNET'})) {
            $errormessage = _('OpenVPN subnet is invalid.');
			goto SETTINGS_ERROR;
    }
    my @tmpovpnsubnet = split("\/",$cgiparams{'DOVPN_SUBNET'});

    if (&Network::ip_address_in_network($Network::ethernet{'RED_ADDRESS'}, "$tmpovpnsubnet[0]/$tmpovpnsubnet[1]")) {
	$errormessage = "@{[ _('OpenVPN subnet overlaps with:') ]} IPFire RED Network $Network::ethernet{'RED_ADDRESS'}";
	goto SETTINGS_ERROR;
    }

    if (&Network::ip_address_in_network($Network::ethernet{'GREEN_ADDRESS'}, "$tmpovpnsubnet[0]/$tmpovpnsubnet[1]")) {
        $errormessage = "@{[ _('OpenVPN subnet overlaps with:') ]} IPFire Green Network $Network::ethernet{'GREEN_ADDRESS'}";
        goto SETTINGS_ERROR;
    }

    if (&Network::ip_address_in_network($Network::ethernet{'BLUE_ADDRESS'}, "$tmpovpnsubnet[0]/$tmpovpnsubnet[1]")) {
	$errormessage = "@{[ _('OpenVPN subnet overlaps with:') ]} IPFire Blue Network $Network::ethernet{'BLUE_ADDRESS'}";
	goto SETTINGS_ERROR;
    }

    if (&Network::ip_address_in_network($Network::ethernet{'ORANGE_ADDRESS'}, "$tmpovpnsubnet[0]/$tmpovpnsubnet[1]")) {
	$errormessage = "@{[ _('OpenVPN subnet overlaps with:') ]} IPFire Orange Network $Network::ethernet{'ORANGE_ADDRESS'}";
	goto SETTINGS_ERROR;
    }
    open(ALIASES, "${General::swroot}/ethernet/aliases") or die 'Unable to open aliases file.';
    while (<ALIASES>)
    {
	chomp($_);
	my @tempalias = split(/\,/,$_);
	if ($tempalias[1] eq 'on') {
	    if (&Network::ip_address_in_network($tempalias[0], "$tmpovpnsubnet[0]/$tmpovpnsubnet[1]")) {
		$errormessage = "@{[ _('OpenVPN subnet overlaps with:') ]} IPFire alias entry $tempalias[0]";
	    }
	}
    }
    close(ALIASES);
    if ($errormessage ne ''){
	goto SETTINGS_ERROR;
    }
    if ($cgiparams{'ENABLED'} !~ /^(on|off|)$/) {
        $errormessage = _('Invalid Input');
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
	&cleanssldatabase();
    if (open(FILE, ">${General::swroot}/ovpn/caconfig")) {
        print FILE "";
        close FILE;
    }
    if (open(FILE, ">${General::swroot}/ovpn/ccdroute")) {
	print FILE "";
	close FILE;
    }
    if (open(FILE, ">${General::swroot}/ovpn/ccdroute2")) {
	print FILE "";
	close FILE;
    }
    while ($file = glob("${General::swroot}/ovpn/ccd/*")) {
	unlink $file
    }
    while ($file = glob("${General::swroot}/ovpn/ccd/*")) {
	unlink $file
    }
    if (open(FILE, ">${General::swroot}/ovpn/ovpn-leases.db")) {
	print FILE "";
	close FILE;
    }
    if (open(FILE, ">${General::swroot}/ovpn/ovpnconfig")) {
	print FILE "";
	close FILE;
    }
    while ($file = glob("${General::swroot}/ovpn/n2nconf/*")) {
	unlink($file);
    }

    # Remove everything from the collectd configuration
    &writecollectdconf();

    #&writeserverconf();
###
### Reset all step 1
###
}elsif ($cgiparams{'ACTION'} eq _('Remove x509')) {
    &Header::showhttpheaders();
    &Header::openpage(_('OpenVPN'), 1, '');
    &Header::openbigbox('100%', 'left', '', '');
    &Header::openbox('100%', 'left', _('Are you sure?'));
    print <<END;
	<form method='post'>
		<table width='100%'>
			<tr>
				<td align='center'>
				<input type='hidden' name='AREUSURE' value='yes' />
				<b><font color='${Header::colourred}'>@{[ _('WARNING') ]}</font></b>:
				@{[ _('Resetting the X509 remove the root CA, the host certificate and all certificate based connections.') ]}</td>
			</tr>
			<tr>
				<td align='center'><input type='submit' name='ACTION' value='@{[ _('Remove x509') ]}' />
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
    &General::readhasharray("${General::swroot}/ovpn/caconfig", \%cahash);

    if ($cgiparams{'CA_NAME'} !~ /^[a-zA-Z0-9]+$/) {
	$errormessage = _('Name must only contain characters.');
	goto UPLOADCA_ERROR;
    }

    if (length($cgiparams{'CA_NAME'}) >60) {
	$errormessage = _('User\'s full name or system hostname is too long');
	goto VPNCONF_ERROR;
    }

    if ($cgiparams{'CA_NAME'} eq 'ca') {
	$errormessage = _('Name is invalid');
	goto UPLOADCA_ERROR;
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
    my @temp = &General::system_output("/usr/bin/openssl", "x509", "-text", "-in", "$filename");
    if ( ! grep(/CA:TRUE/i, @temp )) {
	$errormessage = _('Not a valid CA certificate.');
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

    $casubject    = &Header::escape($casubject);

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
	&Header::openbigbox('100%', 'LEFT', '', $errormessage);
	&Header::openbox('100%', 'LEFT', "@{[ _('CA Certificate:') ]}");
	my @output = &General::system_output("/usr/bin/openssl", "x509", "-text", "-in", "${General::swroot}/ovpn/ca/$cahash{$cgiparams{'KEY'}}[0]cert.pem");
	my $output = &Header::escape(join("", @output));
	print "<pre>$output</pre>\n";
	&Header::closebox();
	print "<div align='center'><a href='/cgi-bin/ovpnmain.cgi'>@{[ _('Back') ]}</a></div>";
	&Header::closebigbox();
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
	print "Content-Type: application/octet-stream\r\n";
	print "Content-Disposition: filename=$cahash{$cgiparams{'KEY'}}[0]cert.pem\r\n\r\n";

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
	    &Header::openbigbox('100%', 'LEFT', '', $errormessage);
	    &Header::openbox('100%', 'LEFT', _('Are you sure?'));
	    print <<END;
		<table><form method='post'><input type='hidden' name='AREUSURE' value='yes' />
		       <input type='hidden' name='KEY' value='$cgiparams{'KEY'}' />
		    <tr><td align='center'>
			<b><font color='${Header::colourred}'>@{[ _('WARNING') ]}</font></b>: 
			@{[ sprintf(_('%s connections are associated with this CA. Deleting the CA will delete these connections as well.'), $assignedcerts) ]}
		    <tr><td align='center'><input type='submit' name='ACTION' value='@{[ _('Remove CA Certificate') ]}' />
			<input type='submit' name='ACTION' value='@{[ _('Cancel') ]}' /></td></tr>
		</form></table>
END
	    ;
	    &Header::closebox();
	    &Header::closebigbox();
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
    &Header::openbigbox('100%', 'LEFT', '', '');
    if ($cgiparams{'ACTION'} eq _('Show Root Certificate')) {
	&Header::openbox('100%', 'LEFT', "@{[ _('Root Certificate:') ]}");
	@output = &General::system_output("/usr/bin/openssl", "x509", "-text", "-in", "${General::swroot}/ovpn/ca/cacert.pem");
    } else {
	&Header::openbox('100%', 'LEFT', "@{[ _('Host Certificate:') ]}");
	@output = &General::system_output("/usr/bin/openssl", "x509", "-text", "-in", "${General::swroot}/ovpn/certs/servercert.pem");
    }
    my $output = &Header::escape(join("", @output));
    print "<pre>$output</pre>\n";
    &Header::closebox();
    print "<div align='center'><a href='/cgi-bin/ovpnmain.cgi'>@{[ _('Back') ]}</a></div>";
    &Header::closebigbox();
    &Header::closepage();
    exit(0);

###
### Download root certificate
###
}elsif ($cgiparams{'ACTION'} eq _('Download Root Certificate')) {
    if ( -f "${General::swroot}/ovpn/ca/cacert.pem" ) {
	print "Content-Type: application/octet-stream\r\n";
	print "Content-Disposition: filename=cacert.pem\r\n\r\n";

	my @tmp = &General::system_output("/usr/bin/openssl", "x509", "-in", "${General::swroot}/ovpn/ca/cacert.pem");
	print @tmp;

	exit(0);
    }

###
### Download host certificate
###
}elsif ($cgiparams{'ACTION'} eq _('Download Host Certificate')) {
    if ( -f "${General::swroot}/ovpn/certs/servercert.pem" ) {
	print "Content-Type: application/octet-stream\r\n";
	print "Content-Disposition: filename=servercert.pem\r\n\r\n";

	my @tmp = &General::system_output("/usr/bin/openssl", "x509", "-in", "${General::swroot}/ovpn/certs/servercert.pem");
	print @tmp;

	exit(0);
    }

###
### Download tls-auth key
###
}elsif ($cgiparams{'ACTION'} eq _('Download tls-auth Key')) {
    if ( -f "${General::swroot}/ovpn/certs/ta.key" ) {
	print "Content-Type: application/octet-stream\r\n";
	print "Content-Disposition: filename=ta.key\r\n\r\n";

	open(FILE, "${General::swroot}/ovpn/certs/ta.key");
	my @tmp = <FILE>;
	close(FILE);

	print @tmp;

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
	if (open(IPADDR, "${General::swroot}/red/local-ipaddress")) {
	    my $ipaddr = <IPADDR>;
	    close IPADDR;
	    chomp ($ipaddr);
	    $cgiparams{'ROOTCERT_HOSTNAME'} = (gethostbyaddr(pack("C4", split(/\./, $ipaddr)), 2))[0];
	    if ($cgiparams{'ROOTCERT_HOSTNAME'} eq '') {
		$cgiparams{'ROOTCERT_HOSTNAME'} = $ipaddr;
	    }
	}
    } elsif ($cgiparams{'ACTION'} eq _('Upload PKCS12 File')) {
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

	# Create a temporary dirctory
	my $tempdir = tempdir( CLEANUP => 1 );

	# Extract the CA certificate from the file
	my $pid = open(OPENSSL, "|-");
	$SIG{ALRM} = sub { $errormessage = _('Broken Pipe'); goto ROOTCERT_ERROR;};
	if ($pid) {	# parent
	    if ($cgiparams{'P12_PASS'} ne '') {
		print OPENSSL "$cgiparams{'P12_PASS'}\n";
	    }
	    close (OPENSSL);
	    if ($?) {
		$errormessage = "@{[ _('OpenSSL Produced an Error:') ]} $?";
		unlink ($filename);
		goto ROOTCERT_ERROR;
	    }
	} else {	# child
	    unless (exec ('/usr/bin/openssl', 'pkcs12', '-cacerts', '-nokeys',
		    '-in', $filename,
		    '-out', "$tempdir/cacert.pem")) {
		$errormessage = "@{[ _('Can\'t start OpenSSL:') ]} $!";
		unlink ($filename);
		goto ROOTCERT_ERROR;
	    }
	}

	# Extract the Host certificate from the file
	$pid = open(OPENSSL, "|-");
	$SIG{ALRM} = sub { $errormessage = _('Broken Pipe'); goto ROOTCERT_ERROR;};
	if ($pid) {	# parent
	    if ($cgiparams{'P12_PASS'} ne '') {
		print OPENSSL "$cgiparams{'P12_PASS'}\n";
	    }
	    close (OPENSSL);
	    if ($?) {
		$errormessage = "@{[ _('OpenSSL Produced an Error:') ]} $?";
		unlink ($filename);
		goto ROOTCERT_ERROR;
	    }
	} else {	# child
	    unless (exec ('/usr/bin/openssl', 'pkcs12', '-clcerts', '-nokeys',
		    '-in', $filename,
		    '-out', "$tempdir/hostcert.pem")) {
		$errormessage = "@{[ _('Can\'t start OpenSSL:') ]} $!";
		unlink ($filename);
		goto ROOTCERT_ERROR;
	    }
	}

	# Extract the Host key from the file
	$pid = open(OPENSSL, "|-");
	$SIG{ALRM} = sub { $errormessage = _('Broken Pipe'); goto ROOTCERT_ERROR;};
	if ($pid) {	# parent
	    if ($cgiparams{'P12_PASS'} ne '') {
		print OPENSSL "$cgiparams{'P12_PASS'}\n";
	    }
	    close (OPENSSL);
	    if ($?) {
		$errormessage = "@{[ _('OpenSSL Produced an Error:') ]} $?";
		unlink ($filename);
		goto ROOTCERT_ERROR;
	    }
	} else {	# child
	    unless (exec ('/usr/bin/openssl', 'pkcs12', '-nocerts',
		    '-nodes',
		    '-in', $filename,
		    '-out', "$tempdir/serverkey.pem")) {
		$errormessage = "@{[ _('Can\'t start OpenSSL:') ]} $!";
		unlink ($filename);
		goto ROOTCERT_ERROR;
	    }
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

	# Create the CA certificate
	my $pid = open(OPENSSL, "|-");
	$SIG{ALRM} = sub { $errormessage = _('Broken Pipe'); goto ROOTCERT_ERROR;};
	if ($pid) {	# parent
	    print OPENSSL "$cgiparams{'ROOTCERT_COUNTRY'}\n";
	    print OPENSSL "$state\n";
	    print OPENSSL "$city\n";
	    print OPENSSL "$cgiparams{'ROOTCERT_ORGANIZATION'}\n";
	    print OPENSSL "$ou\n";
	    print OPENSSL "$cgiparams{'ROOTCERT_ORGANIZATION'} CA\n";
	    print OPENSSL "$cgiparams{'ROOTCERT_EMAIL'}\n";
	    close (OPENSSL);
	    if ($?) {
		$errormessage = "@{[ _('OpenSSL Produced an Error:') ]} $?";
		unlink ("${General::swroot}/ovpn/ca/cakey.pem");
		unlink ("${General::swroot}/ovpn/ca/cacert.pem");
		goto ROOTCERT_ERROR;
	    }
	} else {	# child
	    unless (exec ('/usr/bin/openssl', 'req', '-x509', '-nodes',
			'-days', '999999', '-newkey', 'rsa:4096', '-sha512',
			'-keyout', "${General::swroot}/ovpn/ca/cakey.pem",
			'-out', "${General::swroot}/ovpn/ca/cacert.pem",
			'-config', "/usr/share/openvpn/ovpn.cnf")) {
		$errormessage = "@{[ _('Can\'t start OpenSSL:') ]} $!";
		goto ROOTCERT_ERROR;
	    }
	}

	# Create the Host certificate request
	$pid = open(OPENSSL, "|-");
	$SIG{ALRM} = sub { $errormessage = _('Broken Pipe'); goto ROOTCERT_ERROR;};
	if ($pid) {	# parent
	    print OPENSSL "$cgiparams{'ROOTCERT_COUNTRY'}\n";
	    print OPENSSL "$state\n";
	    print OPENSSL "$city\n";
	    print OPENSSL "$cgiparams{'ROOTCERT_ORGANIZATION'}\n";
	    print OPENSSL "$ou\n";
	    print OPENSSL "$cgiparams{'ROOTCERT_HOSTNAME'}\n";
	    print OPENSSL "$cgiparams{'ROOTCERT_EMAIL'}\n";
	    print OPENSSL ".\n";
	    print OPENSSL ".\n";
	    close (OPENSSL);
	    if ($?) {
		$errormessage = "@{[ _('OpenSSL Produced an Error:') ]} $?";
		unlink ("${General::swroot}/ovpn/certs/serverkey.pem");
		unlink ("${General::swroot}/ovpn/certs/serverreq.pem");
		goto ROOTCERT_ERROR;
	    }
	} else {	# child
	    unless (exec ('/usr/bin/openssl', 'req', '-nodes',
			'-newkey', 'rsa:4096',
			'-keyout', "${General::swroot}/ovpn/certs/serverkey.pem",
			'-out', "${General::swroot}/ovpn/certs/serverreq.pem",
			'-extensions', 'server',
			'-config', "/usr/share/openvpn/ovpn.cnf" )) {
		$errormessage = "@{[ _('Can\'t start OpenSSL:') ]} $!";
		unlink ("${General::swroot}/ovpn/certs/serverkey.pem");
		unlink ("${General::swroot}/ovpn/certs/serverreq.pem");
		unlink ("${General::swroot}/ovpn/ca/cakey.pem");
		unlink ("${General::swroot}/ovpn/ca/cacert.pem");
		goto ROOTCERT_ERROR;
	    }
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
	    &cleanssldatabase();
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
	    &cleanssldatabase();
	    goto ROOTCERT_ERROR;
#	} else {
#	    &cleanssldatabase();
	}
	# Create ta.key for tls-auth
	# This system call is safe, because all arguments are passed as an array.
	system('/usr/sbin/openvpn', '--genkey', 'secret', "${General::swroot}/ovpn/certs/ta.key");
	if ($?) {
	    $errormessage = "@{[ _('OpenSSL Produced an Error:') ]} $?";
	    &cleanssldatabase();
	    goto ROOTCERT_ERROR;
	}
	goto ROOTCERT_SUCCESS;
    }
    ROOTCERT_ERROR:
    if ($cgiparams{'ACTION'} ne '') {
	&Header::showhttpheaders();
	&Header::openpage(_('OpenVPN'), 1, '');
	&Header::openbigbox('100%', 'LEFT', '', '');

	# Show any errors
	&Header::errorbox($errormessage);

	&Header::openbox('100%', 'LEFT', "@{[ _('Generate Root/Host Certificates:') ]}");
	print <<END;
	<form method='post' enctype='multipart/form-data'>
	<table width='100%' border='0' cellspacing='1' cellpadding='0'>
	<tr><td width='30%' class='base'>@{[ _('Organization Name:') ]}&nbsp;<img src='/blob.gif' alt='*' /></td>
	    <td width='35%' class='base' nowrap='nowrap'><input type='text' name='ROOTCERT_ORGANIZATION' value='$cgiparams{'ROOTCERT_ORGANIZATION'}' size='32' /></td>
	    <td width='35%' colspan='2'>&nbsp;</td></tr>
	<tr><td class='base'>@{[ _('IPFire\'s Hostname:') ]}&nbsp;<img src='/blob.gif' alt='*' /></td>
	    <td class='base' nowrap='nowrap'><input type='text' name='ROOTCERT_HOSTNAME' value='$cgiparams{'ROOTCERT_HOSTNAME'}' size='32' /></td>
	    <td colspan='2'>&nbsp;</td></tr>
	<tr><td class='base'>@{[ _('Your email address:') ]}</td>
	    <td class='base' nowrap='nowrap'><input type='text' name='ROOTCERT_EMAIL' value='$cgiparams{'ROOTCERT_EMAIL'}' size='32' /></td>
	    <td colspan='2'>&nbsp;</td></tr>
	<tr><td class='base'>@{[ _('Your department:') ]}</td>
	    <td class='base' nowrap='nowrap'><input type='text' name='ROOTCERT_OU' value='$cgiparams{'ROOTCERT_OU'}' size='32' /></td>
	    <td colspan='2'>&nbsp;</td></tr>
	<tr><td class='base'>@{[ _('City:') ]}</td>
	    <td class='base' nowrap='nowrap'><input type='text' name='ROOTCERT_CITY' value='$cgiparams{'ROOTCERT_CITY'}' size='32' /></td>
	    <td colspan='2'>&nbsp;</td></tr>
	<tr><td class='base'>@{[ _('State or Province:') ]}</td>
	    <td class='base' nowrap='nowrap'><input type='text' name='ROOTCERT_STATE' value='$cgiparams{'ROOTCERT_STATE'}' size='32' /></td>
	    <td colspan='2'>&nbsp;</td></tr>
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
	print <<END;
	    </select></td>

	<tr><td>&nbsp;</td>
	    <td><input type='submit' name='ACTION' value='@{[ _('Generate Root/Host Certificates') ]}' /></td>
	    <td>&nbsp;</td><td>&nbsp;</td></tr>
	<tr><td class='base' colspan='4' align='left'>
	    <img src='/blob.gif' valign='top' alt='*' />&nbsp;@{[ _('Required Field') ]}</td></tr>
	<tr><td colspan='2'><br></td></tr>
	</table>

	<table width='100%'>
	<tr><td colspan='4'><hr></td></tr>
	<tr><td class='base' nowrap='nowrap'>@{[ _('Upload PKCS12 File:') ]}&nbsp;<img src='/blob.gif' alt='*' /></td>
	    <td nowrap='nowrap'><input type='file' name='FH' size='32'></td>
	    <td colspan='2'>&nbsp;</td></tr>
	<tr><td class='base'>@{[ _('PKCS12 File Password:') ]}</td>
	    <td class='base' nowrap='nowrap'><input type='password' name='P12_PASS' value='$cgiparams{'P12_PASS'}' size='32' /></td>
            <td colspan='2'>&nbsp;</td></tr>
	<tr><td>&nbsp;</td>
	    <td><input type='submit' name='ACTION' value='@{[ _('Upload PKCS12 File') ]}' /></td>
            <td colspan='2'>&nbsp;</td></tr>
	<tr><td class='base' colspan='4' align='left'>
	    <img src='/blob.gif' valign='top' alt='*' >&nbsp;@{[ _('Required Field') ]}</td>
	</tr>
	</form></table>
END
	;
	&Header::closebox();
	print "<div align='center'><a href='/cgi-bin/ovpnmain.cgi'>@{[ _('Back') ]}</a></div>";
	&Header::closebigbox();
	&Header::closepage();
        exit(0)
    }

    ROOTCERT_SUCCESS:
    &General::system("chmod", "600", "${General::swroot}/ovpn/certs/serverkey.pem");

###
### Enable/Disable connection
###

}elsif ($cgiparams{'ACTION'} eq _('Enable or Disable')) {
    &General::readhasharray("${General::swroot}/ovpn/ovpnconfig", \%confighash);
    my $n2nactive = '';
    my @ps = &General::system_output("/bin/ps", "ax");

    if(grep(/$confighash{$cgiparams{'KEY'}}[1]/, @ps)) {
	$n2nactive = "1";
    }

    if ($confighash{$cgiparams{'KEY'}}) {
		if ($confighash{$cgiparams{'KEY'}}[0] eq 'off') {
			$confighash{$cgiparams{'KEY'}}[0] = 'on';
			&General::writehasharray("${General::swroot}/ovpn/ovpnconfig", \%confighash);

			if ($confighash{$cgiparams{'KEY'}}[3] eq 'net'){
				&General::system("/usr/local/bin/openvpnctrl", "n2n", "start", "$confighash{$cgiparams{'KEY'}}[1]");
				&writecollectdconf();
			}
		} else {

			$confighash{$cgiparams{'KEY'}}[0] = 'off';
			&General::writehasharray("${General::swroot}/ovpn/ovpnconfig", \%confighash);

			if ($confighash{$cgiparams{'KEY'}}[3] eq 'net'){
				if ($n2nactive ne '') {
					&General::system("/usr/local/bin/openvpnctrl", "n2n", "stop", "$confighash{$cgiparams{'KEY'}}[1]");
					&writecollectdconf();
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
	my @fileholder;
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

		open(CLIENTCONF, ">$tempdir/$clientovpn") or die "Unable to open tempfile: $!";
		flock CLIENTCONF, 2;

		my $zip = Archive::Zip->new();
		print CLIENTCONF "# IPFire n2n Open VPN Client Config by ummeegge und m.a.d\n";
		print CLIENTCONF "# \n";
		print CLIENTCONF "# User Security\n";
		print CLIENTCONF "user nobody\n";
		print CLIENTCONF "group nobody\n";
		print CLIENTCONF "persist-tun\n";
		print CLIENTCONF "script-security 2\n";
		print CLIENTCONF "# IP/DNS for remote Server Gateway\n";
		print CLIENTCONF "remote $vpnsettings{'VPN_IP'}\n";
		print CLIENTCONF "float\n";
		print CLIENTCONF "# IP adresses of the VPN Subnet\n";
		print CLIENTCONF "ifconfig $ovsubnet.2 $ovsubnet.1\n";
		print CLIENTCONF "# Server Gateway Network\n";
		print CLIENTCONF "route $remsubnet[0] $remsubnet[1]\n";
		print CLIENTCONF "# tun Device\n";
		print CLIENTCONF "dev tun\n";
		print CLIENTCONF "#Logfile for statistics\n";
		print CLIENTCONF "status-version 1\n";
		print CLIENTCONF "status /var/run/openvpn/$cgiparams{'NAME'}-n2n 10\n";
		print CLIENTCONF "# Port and Protokoll\n";
		print CLIENTCONF "port $confighash{$cgiparams{'KEY'}}[29]\n";

		if ($confighash{$cgiparams{'KEY'}}[28] eq 'tcp') {
			print CLIENTCONF "proto tcp4-client\n";
			print CLIENTCONF "# Packet size\n";
			if ($confighash{$cgiparams{'KEY'}}[31] eq '') {
				$tunmtu = '1400';
			} else {
				$tunmtu = $confighash{$cgiparams{'KEY'}}[31];
			}
			print CLIENTCONF "tun-mtu $tunmtu\n";
		}

		if ($confighash{$cgiparams{'KEY'}}[28] eq 'udp') {
			print CLIENTCONF "proto udp4\n";
			print CLIENTCONF "# Paketsize\n";
			if ($confighash{$cgiparams{'KEY'}}[31] eq '') {
				$tunmtu = '1500';
			} else {
				$tunmtu = $confighash{$cgiparams{'KEY'}}[31];
			}
			print CLIENTCONF "tun-mtu $tunmtu\n";
			if ($confighash{$cgiparams{'KEY'}}[24] ne '') {
				print CLIENTCONF "fragment $confighash{$cgiparams{'KEY'}}[24]\n";
			}
			if ($confighash{$cgiparams{'KEY'}}[23] eq 'on') {
				print CLIENTCONF "mssfix\n";
			} else {
				print CLIENTCONF "mssfix 0\n";
			}
		}

		# Check host certificate if X509 is RFC3280 compliant.
		# If not, old --ns-cert-type directive will be used.
		# If appropriate key usage extension exists, new --remote-cert-tls directive will be used.
		my @hostcert = &General::system_output("/usr/bin/openssl", "x509", "-text", "-in", "${General::swroot}/ovpn/certs/servercert.pem");
		if (! grep(/TLS Web Server Authentication/, @hostcert)) {
			print CLIENTCONF "ns-cert-type server\n";
		} else {
			print CLIENTCONF "remote-cert-tls server\n";
		}
		print CLIENTCONF "# Auth. Client\n";
		print CLIENTCONF "tls-client\n";
		print CLIENTCONF "# Cipher\n";
		print CLIENTCONF "cipher $confighash{$cgiparams{'KEY'}}[40]\n";

		if ($confighash{$cgiparams{'KEY'}}[4] eq 'cert' && -f "${General::swroot}/ovpn/certs/$confighash{$cgiparams{'KEY'}}[1].p12") {
			print CLIENTCONF "pkcs12 ${General::swroot}/ovpn/certs/$confighash{$cgiparams{'KEY'}}[1].p12\r\n";
			$zip->addFile( "${General::swroot}/ovpn/certs/$confighash{$cgiparams{'KEY'}}[1].p12", "$confighash{$cgiparams{'KEY'}}[1].p12") or die "Can't add file $confighash{$cgiparams{'KEY'}}[1].p12\n";
		}

		# If GCM cipher is used, do not use --auth
		if (($confighash{$cgiparams{'KEY'}}[40] eq 'AES-256-GCM') ||
			($confighash{$cgiparams{'KEY'}}[40] eq 'AES-192-GCM') ||
			($confighash{$cgiparams{'KEY'}}[40] eq 'AES-128-GCM')) {
			print CLIENTCONF unless "# HMAC algorithm\n";
			print CLIENTCONF unless "auth $confighash{$cgiparams{'KEY'}}[39]\n";
		} else {
			print CLIENTCONF "# HMAC algorithm\n";
			print CLIENTCONF "auth $confighash{$cgiparams{'KEY'}}[39]\n";
		}

		if ($confighash{$cgiparams{'KEY'}}[30] eq 'on') {
			print CLIENTCONF "# Enable Compression\n";
			print CLIENTCONF "comp-lzo\n";
		}
		print CLIENTCONF "# Debug Level\n";
		print CLIENTCONF "verb 3\n";
		print CLIENTCONF "# Tunnel check\n";
		print CLIENTCONF "keepalive 10 60\n";
		print CLIENTCONF "# Start as daemon\n";
		print CLIENTCONF "daemon $confighash{$cgiparams{'KEY'}}[1]n2n\n";
		print CLIENTCONF "writepid /var/run/$confighash{$cgiparams{'KEY'}}[1]n2n.pid\n";
		print CLIENTCONF "# Activate Management Interface and Port\n";
		if ($confighash{$cgiparams{'KEY'}}[22] eq '') {
			print CLIENTCONF "management localhost $confighash{$cgiparams{'KEY'}}[29]\n"
		} else {
			print CLIENTCONF "management localhost $confighash{$cgiparams{'KEY'}}[22]\n"
		};
		print CLIENTCONF "# remsub $confighash{$cgiparams{'KEY'}}[11]\n";
		if (&iscertlegacy("${General::swroot}/ovpn/certs/$confighash{$cgiparams{'KEY'}}[1]")) {
			print CLIENTCONF "providers legacy default\n";
		}
	    close(CLIENTCONF);

		$zip->addFile( "$tempdir/$clientovpn", $clientovpn) or die "Can't add file $clientovpn\n";
		my $status = $zip->writeToFileNamed($zippathname);

		open(DLFILE, "<$zippathname") or die "Unable to open $zippathname: $!";
		@fileholder = <DLFILE>;
		print "Content-Type:application/x-download\n";
		print "Content-Disposition:attachment;filename=$zipname\n\n";
		print @fileholder;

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
		print "verify-x509-name $vpnsettings{'ROOTCERT_HOSTNAME'} name\n";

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
		open(FILE, "<${General::swroot}/ovpn/certs/${name}.p12");
		print "\n<pkcs12>\n";
		print &MIME::Base64::encode_base64(do { local $/; <FILE> });
		print "</pkcs12>\n";
		close(FILE);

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

		# Update collectd configuration and delete all RRD files of the removed connection
		&writecollectdconf();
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

    print "Content-Disposition: filename=" . $confighash{$cgiparams{'KEY'}}[1] . ".p12\r\n";
    print "Content-Type: application/octet-stream\r\n\r\n";

    open(FILE, "${General::swroot}/ovpn/certs/$confighash{$cgiparams{'KEY'}}[1].p12");
    my @tmp = <FILE>;
    close(FILE);

    print @tmp;
    exit (0);

###
### Display certificate
###
} elsif ($cgiparams{'ACTION'} eq _('Show File')) {
    &General::readhasharray("${General::swroot}/ovpn/ovpnconfig", \%confighash);

    if ( -f "${General::swroot}/ovpn/certs/$confighash{$cgiparams{'KEY'}}[1]cert.pem") {
	&Header::showhttpheaders();
	&Header::openpage(_('OpenVPN'), 1, '');
	&Header::openbigbox('100%', 'LEFT', '', '');
	&Header::openbox('100%', 'LEFT', "@{[ _('Certificate:') ]}");
	my @output = &General::system_output("/usr/bin/openssl", "x509", "-text", "-in", "${General::swroot}/ovpn/certs/$confighash{$cgiparams{'KEY'}}[1]cert.pem");
	my $output = &Header::escape(join("", @output));
	print "<pre>$output</pre>\n";
	&Header::closebox();
	print "<div align='center'><a href='/cgi-bin/ovpnmain.cgi'>@{[ _('Back') ]}</a></div>";
	&Header::closebigbox();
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
   &Header::openbigbox('100%', 'LEFT', '', '');
   &Header::openbox('100%', 'LEFT', "@{[ _('OTP QRCode:') ]}");
   print <<END;
@{[ _('Secret:') ]}&nbsp;$secret</br></br>
<img alt="@{[ _('OTP QRCode') ]}" src="data:image/png;base64,$qrcodeimgdata">
END
   &Header::closebox();
   print "<div align='center'><a href='/cgi-bin/ovpnmain.cgi'>@{[ _('Back') ]}</a></div>";
   &Header::closebigbox();
   &Header::closepage();
   exit(0);

###
### Display tls-auth key
###
} elsif ($cgiparams{'ACTION'} eq _('Show tls-auth Key')) {

    if (! -e "${General::swroot}/ovpn/certs/ta.key") {
	$errormessage = _('<b>Not</b> present');
	} else {
		&Header::showhttpheaders();
		&Header::openpage(_('OpenVPN'), 1, '');
		&Header::openbigbox('100%', 'LEFT', '', '');
		&Header::openbox('100%', 'LEFT', "@{[ _('TLS Authentication Key:') ]}");

		open(FILE, "${General::swroot}/ovpn/certs/ta.key");
		my @output = <FILE>;
		close(FILE);

		my $output = &Header::escape(join("", @output));
		print "<pre>$output</pre>\n";
		&Header::closebox();
		print "<div align='center'><a href='/cgi-bin/ovpnmain.cgi'>@{[ _('Back') ]}</a></div>";
		&Header::closebigbox();
		&Header::closepage();
		exit(0);
    }

###
### Display Certificate Revoke List
###
} elsif ($cgiparams{'ACTION'} eq _('Show Certificate Revocation List')) {
#    &General::readhasharray("${General::swroot}/ovpn/ovpnconfig", \%confighash);

    if (! -e "${General::swroot}/ovpn/crls/cacrl.pem") {
	$errormessage = _('<b>Not</b> present');
	} else {
	&Header::showhttpheaders();
	&Header::openpage(_('OpenVPN'), 1, '');
	&Header::openbigbox('100%', 'LEFT', '', '');
	&Header::openbox('100%', 'LEFT', "@{[ _('Certificate Revocation List:') ]}");
	my @output = &General::system_output("/usr/bin/openssl", "crl", "-text", "-noout", "-in", "${General::swroot}/ovpn/crls/cacrl.pem");
	my $output = &Header::escape(join("", @output));
	print "<pre>$output</pre>\n";
	&Header::closebox();
	print "<div align='center'><a href='/cgi-bin/ovpnmain.cgi'>@{[ _('Back') ]}</a></div>";
	&Header::closebigbox();
	&Header::closepage();
	exit(0);
    }

###
### Advanced Server Settings
###

} elsif ($cgiparams{'ACTION'} eq _('Advanced Settings')) {
ADV_ERROR:
    $selected{'DPROTOCOL'}{'udp'} = '';
    $selected{'DPROTOCOL'}{'tcp'} = '';
    $selected{'DPROTOCOL'}{$vpnsettings{'DPROTOCOL'}} = 'SELECTED';

    $checked{'REDIRECT_GW_DEF1'}{'off'} = '';
    $checked{'REDIRECT_GW_DEF1'}{'on'} = '';
    $checked{'REDIRECT_GW_DEF1'}{$vpnsettings{'REDIRECT_GW_DEF1'}} = 'CHECKED';
    $checked{'MSSFIX'}{'off'} = '';
    $checked{'MSSFIX'}{'on'} = '';
    $checked{'MSSFIX'}{$vpnsettings{'MSSFIX'}} = 'CHECKED';

	# Split data ciphers
	my @data_ciphers = split(/\|/, $vpnsettings{'DATACIPHERS'});

	# Select the correct ones
	$selected{'DATACIPHERS'} = ();
	foreach my $cipher (@SUPPORTED_CIPHERS) {
		$selected{'DATACIPHERS'}{$cipher} = grep(/^$cipher$/, @data_ciphers) ? "selected" : "";
	}

	# Routes
	$vpnsettings{'ROUTES_PUSH'} =~ s/\|/\n/g;

    $selected{'DCIPHER'}{'AES-256-GCM'} = '';
    $selected{'DCIPHER'}{'AES-192-GCM'} = '';
    $selected{'DCIPHER'}{'AES-128-GCM'} = '';
    $selected{'DCIPHER'}{'CAMELLIA-256-CBC'} = '';
    $selected{'DCIPHER'}{'CAMELLIA-192-CBC'} = '';
    $selected{'DCIPHER'}{'CAMELLIA-128-CBC'} = '';
    $selected{'DCIPHER'}{'AES-256-CBC'} = '';
    $selected{'DCIPHER'}{'AES-192-CBC'} = '';
    $selected{'DCIPHER'}{'AES-128-CBC'} = '';
    $selected{'DCIPHER'}{'DES-EDE3-CBC'} = '';
    $selected{'DCIPHER'}{'DESX-CBC'} = '';
    $selected{'DCIPHER'}{'SEED-CBC'} = '';
    $selected{'DCIPHER'}{'DES-EDE-CBC'} = '';
    $selected{'DCIPHER'}{'CAST5-CBC'} = '';
    $selected{'DCIPHER'}{'BF-CBC'} = '';
    $selected{'DCIPHER'}{'DES-CBC'} = '';
    $selected{'DCIPHER'}{$vpnsettings{'DCIPHER'}} = 'SELECTED';

    $selected{'DAUTH'}{'whirlpool'} = '';
    $selected{'DAUTH'}{'SHA512'} = '';
    $selected{'DAUTH'}{'SHA384'} = '';
    $selected{'DAUTH'}{'SHA256'} = '';
    $selected{'DAUTH'}{'SHA1'} = '';
    $selected{'DAUTH'}{$vpnsettings{'DAUTH'}} = 'SELECTED';

    $checked{'TLSAUTH'}{'off'} = '';
    $checked{'TLSAUTH'}{'on'} = '';
    $checked{'TLSAUTH'}{$vpnsettings{'TLSAUTH'}} = 'CHECKED';

    &Header::showhttpheaders();
    &Header::openpage(_('OpenVPN'), 1, '');
    &Header::openbigbox('100%', 'LEFT', '', $errormessage);

	# Show any errors
	&Header::errorbox($errormessage);

    &Header::opensection();

    print <<END;
	    <form method='POST' enctype='multipart/form-data'>
			<h6>@{[ _('Protocol Settings') ]}</h6>

			<table class="form">
				<tr>
					<td>@{[ _('Transport Protocol') ]}</td>
					<td>
						<select name='DPROTOCOL'>
							<option value='udp' $selected{'DPROTOCOL'}{'udp'}>UDP</option>
							<option value='tcp' $selected{'DPROTOCOL'}{'tcp'}>TCP</option>
						</select>
					</td>
				</tr>

				<tr>
					<td>@{[ _('Destination Port') ]}</td>
					<td>
						<input type='number' name='DDEST_PORT' value='$vpnsettings{'DDEST_PORT'}' />
					</td>
				</tr>

				<tr>
					<td>@{[ _('MTU') ]}</td>
					<td>
						<input type='number' name='DMTU' value='$vpnsettings{'DMTU'}' min="1280" max="9000" />
					</td>
				</tr>

				<tr>
					<td>mssfix</td>
					<td>
						<input type='checkbox' name='MSSFIX' $checked{'MSSFIX'}{'on'} />
					</td>
				</tr>

				<tr>
					<td>fragment</td>
					<td>
						<input type='TEXT' name='FRAGMENT' value='$vpnsettings{'FRAGMENT'}' />
					</td>
				</tr>
			</table>

			<h6>@{[ _('Cryptographic Settings') ]}</h6>

			<table class="form">
				<tr>
					<td>
						@{[ _('Ciphers') ]}
					</td>

					<td>
						<select name='DATACIPHERS' multiple required>
END

	foreach my $cipher (@SUPPORTED_CIPHERS) {
		my $name = $CIPHERS{$cipher} // $cipher;

		print <<END;
							<option value='$cipher' $selected{'DATACIPHERS'}{$cipher}>
								$name
							</option>
END
	}

	# Format DNS and WINS servers as comma-separated
	my $dns_servers  = join(", ", split(/\|/, $vpnsettings{'DHCP_DNS'}));
	my $wins_servers = join(", ", split(/\|/, $vpnsettings{'DHCP_WINS'}));

	print <<END;
						</select>
					</td>
				</tr>

				<tr>
					<td>
						@{[ _('Hash Algorithm') ]}
					</td>

					<td>
						<select name='DAUTH'>
							<option value='whirlpool'		$selected{'DAUTH'}{'whirlpool'}>Whirlpool (512 @{[ _('Bit') ]}, @{[ _('Deprecated') ]})</option>
							<option value='SHA512'			$selected{'DAUTH'}{'SHA512'}>SHA2 (512 @{[ _('Bit') ]})</option>
							<option value='SHA384'			$selected{'DAUTH'}{'SHA384'}>SHA2 (384 @{[ _('Bit') ]})</option>
							<option value='SHA256'			$selected{'DAUTH'}{'SHA256'}>SHA2 (256 @{[ _('Bit') ]})</option>
							<option value='SHA1'			$selected{'DAUTH'}{'SHA1'}>SHA1 (160 @{[ _('Bit') ]}, @{[ _('Weak') ]})</option>
						</select>
					</td>
				</tr>

				<tr>
					<td>
						@{[ _('TLS Channel Protection:') ]}
					</td>

					<td>
						<input type='checkbox' name='TLSAUTH' $checked{'TLSAUTH'}{'on'} />
					</td>
				</tr>

				<tr>
					<td>
						@{[ _('Fallback Cipher') ]}
					</td>

					<td>
						<select name='DCIPHER'>
							<option value='' $selected{'DCIPHER'}{''}>- @{[ _('Disabled') ]} -</option>
							<option value='AES-256-GCM' $selected{'DCIPHER'}{'AES-256-GCM'}>AES-GCM (256 @{[ _('Bit') ]})</option>
							<option value='AES-192-GCM' $selected{'DCIPHER'}{'AES-192-GCM'}>AES-GCM (192 @{[ _('Bit') ]})</option>
							<option value='AES-128-GCM' $selected{'DCIPHER'}{'AES-128-GCM'}>AES-GCM (128 @{[ _('Bit') ]})</option>
							<option value='CAMELLIA-256-CBC' $selected{'DCIPHER'}{'CAMELLIA-256-CBC'}>CAMELLIA-CBC (256 @{[ _('Bit') ]})</option>
							<option value='CAMELLIA-192-CBC' $selected{'DCIPHER'}{'CAMELLIA-192-CBC'}>CAMELLIA-CBC (192 @{[ _('Bit') ]})</option>
							<option value='CAMELLIA-128-CBC' $selected{'DCIPHER'}{'CAMELLIA-128-CBC'}>CAMELLIA-CBC (128 @{[ _('Bit') ]})</option>
							<option value='AES-256-CBC' $selected{'DCIPHER'}{'AES-256-CBC'}>AES-CBC (256 @{[ _('Bit') ]})</option>
							<option value='AES-192-CBC' $selected{'DCIPHER'}{'AES-192-CBC'}>AES-CBC (192 @{[ _('Bit') ]})</option>
							<option value='AES-128-CBC' $selected{'DCIPHER'}{'AES-128-CBC'}>AES-CBC (128 @{[ _('Bit') ]})</option>
							<option value='SEED-CBC' $selected{'DCIPHER'}{'SEED-CBC'}>SEED-CBC (128 @{[ _('Bit') ]}, @{[ _('Deprecated') ]})</option>
							<option value='DES-EDE3-CBC' $selected{'DCIPHER'}{'DES-EDE3-CBC'}>DES-EDE3-CBC (192 @{[ _('Bit') ]}, @{[ _('Deprecated') ]})</option>
							<option value='DESX-CBC' $selected{'DCIPHER'}{'DESX-CBC'}>DESX-CBC (192 @{[ _('Bit') ]}, @{[ _('Deprecated') ]})</option>
							<option value='DES-EDE-CBC' $selected{'DCIPHER'}{'DES-EDE-CBC'}>DES-EDE-CBC (128 @{[ _('Bit') ]}, @{[ _('Deprecated') ]})</option>
							<option value='BF-CBC' $selected{'DCIPHER'}{'BF-CBC'}>BF-CBC (128 @{[ _('Bit') ]}, @{[ _('Deprecated') ]})</option>
							<option value='CAST5-CBC' $selected{'DCIPHER'}{'CAST5-CBC'}>CAST5-CBC (128 @{[ _('Bit') ]}, @{[ _('Deprecated') ]})</option>
						</select>
					</td>
				</tr>

				<tr>
					<td></td>
					<td>
						@{[ _('This cipher is being used by clients that do not support cipher negotiation.') ]}
					</td>
				</tr>
			</table>

			<h6>@{[ _('DHCP Settings') ]}</h6>

			<table class="form">
				<tr>
					<td>Domain</td>
					<td>
						<input type='TEXT' name='DHCP_DOMAIN' value='$vpnsettings{'DHCP_DOMAIN'}' size='30' />
					</td>
				</tr>
				<tr>
					<td>DNS</td>
					<td>
						<input type='TEXT' name='DHCP_DNS' value='$dns_servers' size='30' />
					</td>
				</tr>
				<tr>
					<td>WINS</td>
					<td>
						<input type='TEXT' name='DHCP_WINS' value='$wins_servers' size='30' />
					</td>
				</tr>
			</table>

			<h6>@{[ _('Routing Settings') ]}</h6>

			<table class="form">
				<tr>
					<td>@{[ _('Push Default Route') ]}</td>
					<td>
						<input type='checkbox' name='REDIRECT_GW_DEF1' $checked{'REDIRECT_GW_DEF1'}{'on'} />
					</td>
				</tr>

				<tr>
					<td>@{[ _('Custom Routes') ]}</td>
					<td>
						<textarea name='ROUTES_PUSH' cols='26' rows='6' wrap='off'>$vpnsettings{'ROUTES_PUSH'}</textarea>
					</td>
				</tr>
			</table>

			<h6>@{[ _('Miscellaneous Settings') ]}</h6>

			<table class="form">
				<tr>
					<td>Max-Clients</td>
					<td>
						<input type='text' name='MAX_CLIENTS' value='$vpnsettings{'MAX_CLIENTS'}' />
					</td>
				</tr>

				<tr class="action">
					<td colspan="2">
						<input type='submit' name='ACTION' value='@{[ _('Save Advanced Settings') ]}' />
						<input type='submit' name='ACTION' value='@{[ _('Cancel') ]}' />
					</td>
				</tr>
			</table>
END

    &Header::closesection();
    &Header::closebigbox();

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

	&Header::openbigbox('100%', 'LEFT', '', '');

	# Delete?
	if ($cgiparams{'ACTION'} eq "ccd-delete") {
		$errormessage = &delccdnet($cgiparams{'name'});

	# Save after edit?
	} elsif ($cgiparams{'ACTION'} eq 'ccd-edit-save') {
		$errormessage = &modccdnet($cgiparams{'subnet'}, $cgiparams{'name'});

		# Clear inputs
		if ($errormessage eq "") {
			$cgiparams{"name"} = "";
			$cgiparams{"subnet"} = "";
		}

	# Add?
	} elsif ($cgiparams{'ACTION'} eq "ccd-add") {
		$errormessage = &addccdnet($cgiparams{'name'}, $cgiparams{'subnet'});

		# Clear inputs
		if ($errormessage eq "") {
			$cgiparams{"name"} = "";
			$cgiparams{"subnet"} = "";
		}
	}

	&Header::errorbox($errormessage);

	my %ccdconfhash = ();
	&General::readhasharray("${General::swroot}/ovpn/ccd.conf", \%ccdconfhash);

	&Header::opensection();
	print <<END;
		<table class="tbl">
			<tr>
				<th>
					@{[ _('Name') ]}
				</th>

				<th>
					@{[ _('Network') ]}
				</th>

				<th>
					@{[ _('Used Addresses') ]}
				</th>

				<th colspan="2"></th>
			</tr>
END

	foreach my $key (sort { uc($ccdconfhash{$a}[0]) cmp uc($ccdconfhash{$b}[0]) } keys %ccdconfhash) {
		my $name   = $ccdconfhash{$key}[0];
		my $subnet = $ccdconfhash{$key}[1];

		my $ccdhosts = scalar &get_addresses_in_use($subnet);
		my $maxhosts = &ccdmaxclients($subnet);

		print <<END;
			<tr>
				<th scope="row">
					$name
				</th>

				<td class="text-center">
					$subnet
				</td>

				<td class="text-center">
					${ccdhosts}/${maxhosts}
				</td>

				<td class="text-center">
					<form method='post' />
						<input type='image' src='/images/edit.gif' align='middle'
							alt='@{[ _('Edit') ]}' title='@{[ _('Edit') ]}' />
						<input type='hidden' name='ACTION' value='ccd-edit'/>
						<input type='hidden' name='name' value='$name' />
						<input type='hidden' name='subnet' value='$subnet' />
					</form>
				</td>

				<td class="text-center">
					<form method='post' />
						<input type='hidden' name='ACTION' value='ccd-delete'/>
						<input type='hidden' name='name' value='$name' />
						<input type='image' src='/images/delete.gif' align='middle'
							alt='@{[ _('Remove') ]}' title='@{[ _('Remove') ]}' />
					</form>
				</td>
			</tr>
END
	}
	print "</table>";
	&Header::closesection();

	&Header::openbox('100%', 'LEFT',
		($cgiparams{'ACTION'} eq "ccd-edit") ? _('Change Network') : _('Add Network'));

	# The subnet cannot be edited
	my $readonly = ($cgiparams{'ACTION'} eq "ccd-edit") ? "readonly" : "";
	my $action   = ($cgiparams{'ACTION'} eq "ccd-edit") ? "ccd-edit-save" : "ccd-add";

	print <<END;
		<form method='post'>
			<table class="form">
				<tr>
					<td>@{[ _('Name') ]}</td>
					<td>
						<input type='TEXT' name='name' value='$cgiparams{'name'}' />
					</td>
				</tr>

				<tr>
					<td>@{[ _('Subnet') ]}</td>
					<td>
						<input type='TEXT' name='subnet' value='$cgiparams{'subnet'}'
							$readonly />
					</td>
				</tr>

				<tr class="action">
					<td colspan="2">
						<input type='hidden' name='ACTION' value='$action' />
						<input type='submit' value='@{[ _('Save') ]}' />
					</td>
				</tr>
			</table>
		</form>
END
	&Header::closebox();

	print <<END;
		<div class="text-center">
			<a href='/cgi-bin/ovpnmain.cgi'>@{[ _('Back') ]}</a>
		</div>
END

	&Header::closebigbox();
	&Header::closepage();

	exit(0);

###
### Openvpn Connections Statistics
###
} elsif ($cgiparams{'ACTION'} eq _('OpenVPN Connection Statistics')) {
	&Header::showhttpheaders();
	&Header::openpage(_('OpenVPN Connection Statistics'), 1, '');
	&Header::openbigbox('100%', 'LEFT', '', '');

	&Header::opensection();

	print <<END;
		<table class='tbl'>
			<tr>
				<th>@{[ _('Common Name') ]}</th>
				<th>@{[ _('Real Address') ]}</th>
				<th>@{[ _('Country') ]}</th>
				<th>@{[ _('Virtual Address') ]}</th>
				<th>@{[ _('Logged in At') ]}</th>
				<th>@{[ _('Sent') ]}</th>
				<th>@{[ _('Received') ]}</th>
				<th>@{[ _('Last Activity') ]}</th>
			</tr>
END

	open(FILE, "/usr/local/bin/openvpnctrl rw log |") or die "Unable to open $RW_STATUS: $!";
	my @current = <FILE>;
	close(FILE);

	my @users = ();
	my $status;
	my $uid = 0;
	my @match = ();
	my %userlookup = ();

	foreach my $line (@current) {
	    chomp($line);

	    if ($line =~ /^Updated,(.+)/) {
			@match = split(/^Updated,(.+)/, $line);
			$status = $match[1];

		} elsif ( $line =~ /^(.+),(.+\:\d+\.\d+\.\d+\.\d+\:\d+),(\d+),(\d+),(.+)/) {
			@match = split(m/^(.+),(.+\:\d+\.\d+\.\d+\.\d+\:\d+),(\d+),(\d+),(.+)/, $line);

			# Skip the header
			next if ($match[1] eq "Common Name");

			$userlookup{$match[2]} = $uid;
			$users[$uid]{'CommonName'} = $match[1];
			$users[$uid]{'RealAddress'} = $match[2];
			$users[$uid]{'BytesReceived'} = &General::format_bytes($match[3]);
			$users[$uid]{'BytesSent'} = &General::format_bytes($match[4]);
			$users[$uid]{'Since'} = $match[5];

			my $address = (split ':', $users[$uid]{'RealAddress'})[1];
			$users[$uid]{'RealAddress'} = $address;
			$users[$uid]{'Country'} = &Location::Functions::lookup_country_code($address);
			$uid++;

		} elsif ($line =~ /^(\d+\.\d+\.\d+\.\d+),(.+),(.+\:\d+\.\d+\.\d+\.\d+\:\d+),(.+)/) {
			@match = split(m/^(\d+\.\d+\.\d+\.\d+),(.+),(.+\:\d+\.\d+\.\d+\.\d+\:\d+),(.+)/, $line);

			# Skip the header
			next if ($match[1] eq "Virtual Address");

			my $address = $match[3];
			#find the uid in the lookup table
			$uid = $userlookup{$address};
			$users[$uid]{'VirtualAddress'} = $match[1];
			$users[$uid]{'LastRef'} = $match[4];
		}
	}

	foreach my $id (keys @users) {
		my $user = $users[$id];

		my $flag_icon = &Location::Functions::get_flag_icon($user->{"Country"});

		print <<END;
			<tr>
				<th scope="row">
					$user->{"CommonName"}
				</th>

				<td class="text-center">
					$user->{"RealAddress"}
				</td>

				<td class="text-center">
					<a href="country.cgi#$user->{"Country"}">
						<img src="$flag_icon" border='0' align='absmiddle'
							alt='$user->{"Country"}' title='$user->{"Country"}' />
					</a>
				</td>

				<td class="text-center">
					$user->{"VirtualAddress"}
				</td>

				<td class="text-center">
					$user->{"Since"}
				</td>

				<td class="text-right">
					$user->{"BytesSent"}
				</td>

				<td class="text-right">
					$user->{"BytesReceived"}
				</td>

				<td class="text-right">
					$user->{"LastRef"}
				</td>
			</tr>
END
	}

print <<END;
	</table>

	<p class="text-center">
		@{[ sprintf(_('The statistics were last updated at %s'), qq{<b>$status</b>}) ]}
	</p>
END
;

	&Header::closesection();

	print <<END;
		<p class="text-center">
			<a href='/cgi-bin/ovpnmain.cgi'>@{[ _('Back') ]}</a>
		</p>
END

	&Header::closebigbox();
	&Header::closepage();

	exit(0);

###
### Download Certificate
###
} elsif ($cgiparams{'ACTION'} eq _('Download File')) {
    &General::readhasharray("${General::swroot}/ovpn/ovpnconfig", \%confighash);

    if ( -f "${General::swroot}/ovpn/certs/$confighash{$cgiparams{'KEY'}}[1]cert.pem") {
	print "Content-Disposition: filename=" . $confighash{$cgiparams{'KEY'}}[1] . "cert.pem\r\n";
	print "Content-Type: application/octet-stream\r\n\r\n";

	open(FILE, "${General::swroot}/ovpn/certs/$confighash{$cgiparams{'KEY'}}[1]cert.pem");
	my @tmp = <FILE>;
	close(FILE);

	print @tmp;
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
	&Header::openbigbox('100%', 'LEFT', '', '');
	&Header::openbox('100%', 'LEFT', _('Connection Type'));

if ( -s "${General::swroot}/ovpn/settings") {

	print <<END;
	    <b>@{[ _('Connection Type:') ]}</b><br />
	    <table border='0' width='100%'><form method='post' ENCTYPE="multipart/form-data">
	    <tr><td><input type='radio' name='TYPE' value='host' checked /></td>
		<td class='base'>@{[ _('Host-to-Net Virtual Private Network (RoadWarrior)') ]}</td></tr>
	    <tr><td><input type='radio' name='TYPE' value='net' /></td>
		<td class='base'>@{[ _('Net-to-Net Virtual Private Network') ]}</td></tr>
  		<tr><td><input type='radio' name='TYPE' value='net2net' /></td>
		<td class='base'>@{[ _('Net-to-Net Virtual Private Network') ]} (Upload Client Package)</td></tr>
	  <tr><td>&nbsp;</td><td class='base'><input type='file' name='FH' size='30'></td></tr>
	  <tr><td>&nbsp;</td><td>Import Connection Name</td></tr>
    <tr><td>&nbsp;</td><td class='base'><input type='text' name='n2nname' size='30'>@{[ _('Default:') ]} Client Packagename</td></tr>
	  <tr><td colspan='3'><hr /></td></tr>
    <tr><td align='right' colspan='3'><input type='submit' name='ACTION' value='@{[ _('Add') ]}' /></td></tr>
	    </form></table>
END
	;


} else {
	print <<END;
		    <b>@{[ _('Connection Type:') ]}</b><br />
	    <table border='0' width='100%'><form method='post' ENCTYPE="multipart/form-data">
	    <tr><td><input type='radio' name='TYPE' value='host' checked /></td> <td class='base'>@{[ _('Host-to-Net Virtual Private Network (RoadWarrior)') ]}</td></tr>
	    <tr><td align='right' colspan'3'><input type='submit' name='ACTION' value='@{[ _('Add') ]}' /></td></tr>
	    </form></table>
END
	;

}

	&Header::closebox();
	print "<div align='center'><a href='/cgi-bin/ovpnmain.cgi'>@{[ _('Back') ]}</a></div>";
	&Header::closebigbox();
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

		open(FILE, "$tempdir/$uplconffilename") or die 'Unable to open*.conf file';
		@firen2nconf = <FILE>;
		close (FILE);
		chomp(@firen2nconf);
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
  open(FILE, "< $filename") or die 'Unable to open config file.';
	my @current = <FILE>;
	close(FILE);
	foreach (@current) {s/$input1/$output1/g;}
	foreach (@current) {s/$input2/$output2/g;}
  open (OUT, "> $filename") || die 'Unable to open config file.';
  print OUT @current;
  close OUT;

    }else{
    $uplconffilename2 =  $uplconffilename;
    $uplp12name2 = $uplp12name;
    @n2nname = split(/\./,$uplconffilename);
    $n2nname[0] =~ s/\n|\r//g;
   }
    unless(-d "${General::swroot}/ovpn/n2nconf/"){mkdir "${General::swroot}/ovpn/n2nconf", 0755 or die "Unable to create dir $!";}
    unless(-d "${General::swroot}/ovpn/n2nconf/$n2nname[0]"){mkdir "${General::swroot}/ovpn/n2nconf/$n2nname[0]", 0770 or die "Unable to create dir $!";}

	#Add collectd settings to configfile
	open(FILE, ">> $tempdir/$uplconffilename") or die 'Unable to open config file.';
	print FILE "# Logfile\n";
	print FILE "status-version 1\n";
	print FILE "status /var/run/openvpn/$n2nname[0]-n2n 10\n";
	if (&iscertlegacy("${General::swroot}/ovpn/certs/$cgiparams{'n2nname'}")) {
	    	print CLIENTCONF "providers legacy default\n";
	}

	close FILE;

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
my @n2nmgmt =  split(/ /, (grep { /^management/ } @firen2nconf)[0]);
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
$n2nport[1] =~ s/\n|\r//g;
$n2ntunmtu[1] =~ s/\n|\r//g;
$n2nremsub[1] =~ s/\n|\r//g;
$n2nremsub[2] =~ s/\n|\r//g;
$n2nlocalsub[2] =~ s/\n|\r//g;
$n2nfragment[1] =~ s/\n|\r//g;
$n2nmgmt[2] =~ s/\n|\r//g;
$n2ncipher[1] =~ s/\n|\r//g;
$n2nauth[1] =~ s/\n|\r//g;
chomp ($complzoactive);
chomp ($mssfixactive);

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
	$confighash{$key}[22] = $n2nmgmt[2];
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
	&Header::openbigbox('100%', 'LEFT', '', $errormessage);
	if ($errormessage) {
	    &Header::openbox('100%', 'LEFT', _('Error Messages'));
	    print "<class name='base'>$errormessage";
	    print "&nbsp;</class>";
	    &Header::closebox();

	} else
  {
		&Header::openbox('100%', 'LEFT', 'import ipfire net2net config');
	}
	if ($errormessage eq ''){
	print <<END;
		<!-- ipfire net2net config gui -->
		<table width='100%'>
		<tr><td width='25%'>&nbsp;</td><td width='25%'>&nbsp;</td></tr>
    <tr><td class='boldbase'>@{[ _('Name:') ]}</td><td><b>$n2nname[0]</b></td></tr>
    <tr><td>&nbsp;</td><td>&nbsp;</td></tr>
		<tr><td class='boldbase' nowrap='nowrap'>@{[ _('Act As:') ]}</td><td><b>$confighash{$key}[6]</b></td></tr>
		<tr><td class='boldbase' nowrap='nowrap'>Remote Host </td><td><b>$confighash{$key}[10]</b></td></tr>
		<tr><td class='boldbase' nowrap='nowrap'>@{[ _('Local Subnet:') ]}</td><td><b>$confighash{$key}[8]</b></td></tr>
		<tr><td class='boldbase' nowrap='nowrap'>@{[ _('Remote Subnet:') ]}:</td><td><b>$confighash{$key}[11]</b></td></tr>
		<tr><td class='boldbase' nowrap='nowrap'>@{[ _('OpenVPN Subnet:') ]}</td><td><b>$confighash{$key}[27]</b></td></tr>
		<tr><td class='boldbase' nowrap='nowrap'>@{[ _('Protocol') ]}</td><td><b>$confighash{$key}[28]</b></td></tr>
		<tr><td class='boldbase' nowrap='nowrap'>@{[ _('Destination Port:') ]}</td><td><b>$confighash{$key}[29]</b></td></tr>
		<tr><td class='boldbase' nowrap='nowrap'>@{[ _('LZO-Compression:') ]}</td><td><b>$confighash{$key}[30]</b></td></tr>
		<tr><td class='boldbase' nowrap='nowrap'>MSSFIX:</td><td><b>$confighash{$key}[23]</b></td></tr>
		<tr><td class='boldbase' nowrap='nowrap'>Fragment:</td><td><b>$confighash{$key}[24]</b></td></tr>
		<tr><td class='boldbase' nowrap='nowrap'>@{[ _('MTU Size:') ]}</td><td><b>$confighash{$key}[31]</b></td></tr>
		<tr><td class='boldbase' nowrap='nowrap'>Management Port </td><td><b>$confighash{$key}[22]</b></td></tr>
		<tr><td class='boldbase' nowrap='nowrap'>@{[ _('TLS Channel Protection:') ]}:</td><td><b>$confighash{$key}[39]</b></td></tr>
		<tr><td class='boldbase' nowrap='nowrap'>@{[ _('Encryption:') ]}</td><td><b>$confighash{$key}[40]</b></td></tr>
		<tr><td>&nbsp;</td><td>&nbsp;</td></tr>
    </table>
END
;
		&Header::closebox();
	}

	if ($errormessage) {
		print "<div align='center'><a href='/cgi-bin/ovpnmain.cgi'>@{[ _('Back') ]}</a></div>";
	} else {
		print "<div align='center'><form method='post' ENCTYPE='multipart/form-data'><input type='submit' name='ACTION' value='@{[ _('Add') ]}' />";
		print "<input type='hidden' name='TYPE' value='net2netakn' />";
		print "<input type='hidden' name='KEY' value='$key' />";
		print "<input type='submit' name='ACTION' value='@{[ _('Cancel') ]}' /></div></form>";
	}
	&Header::closebigbox();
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

     my $conffile = glob("${General::swroot}/ovpn/n2nconf/$confighash{$cgiparams{'KEY'}}[1]/$confighash{$cgiparams{'KEY'}}[1].conf");
     my $certfile = glob("${General::swroot}/ovpn/certs/$confighash{$cgiparams{'KEY'}}[1].p12");
     unlink ($certfile) or die "Removing $certfile fail: $!";
     unlink ($conffile) or die "Removing $conffile fail: $!";
     rmdir ("${General::swroot}/ovpn/n2nconf/$confighash{$cgiparams{'KEY'}}[1]") || die "Kann Verzeichnis nicht loeschen: $!";
     delete $confighash{$cgiparams{'KEY'}};
    &General::writehasharray("${General::swroot}/ovpn/ovpnconfig", \%confighash);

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
		$cgiparams{'OVPN_MGMT'} 	= $confighash{$cgiparams{'KEY'}}[22];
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
	$cgiparams{'REMARK'} = &Header::escape($cgiparams{'REMARK'});

# CCD check iroute field and convert it to decimal
if ($cgiparams{'TYPE'} eq 'host') {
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
							goto VPNCONF_ERROR;
						}
						my ($ip1,$cidr1) = split (/\//, $val);
						$ip1 = &Network::get_netaddress("$ip1/$cidr1");
						my ($ip2,$cidr2) = split (/\//, $ccdroutehash{$key}[$oldiroute]);
						if (&Network::ip_address_in_network($ip1, "$ip2/$cidr2")){
							$errormessage=$errormessage._('This route is already in use.');
							goto VPNCONF_ERROR;
						}

				}
			}
			if (!&Network::check_subnet($val)){
				$errormessage=$errormessage."Route "._('Invalid.')." ($val)";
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
				goto VPNCONF_ERROR;
			}elsif(&Network::ip_address_in_network($ip, "$Network::ethernet{RED_NETADDRESS}/$Network::ethernet{RED_NETMASK}") && $Network::ethernet{RED_NETADDRESS} ne '0.0.0.0')
			{
				$errormessage=_('This is the RED subnet.');
				goto VPNCONF_ERROR;
			}elsif(&Network::ip_address_in_network($ip, "$Network::ethernet{BLUE_NETADDRESS}/$Network::ethernet{BLUE_NETMASK}") && $Network::ethernet{BLUE_NETADDRESS} ne '0.0.0.0' && $Network::ethernet{BLUE_NETADDRESS} gt '')
			{
				$errormessage=_('This is the BLUE subnet.');
				goto VPNCONF_ERROR;
			}elsif(&Network::ip_address_in_network($ip, "$Network::ethernet{ORANGE_NETADDRESS}/$Network::ethernet{ORANGE_NETMASK}") && $Network::ethernet{ORANGE_NETADDRESS} ne '0.0.0.0' && $Network::ethernet{ORANGE_NETADDRESS} gt '' )
			{
				$errormessage=_('This is the ORANGE subnet.');
				goto VPNCONF_ERROR;
			}

			if (&Network::check_subnet($val)){
				$ccdroutehash{$keypoint}[$i] = $ip."/".$cidr;
			}else{
				$errormessage=$errormessage."Route "._('Invalid.')." ($ip/$cidr)";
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
			if (! &check_routes_push($val)){$errormessage=$errormessage."Route $val "._('Already pushed from OpenVPN server.')." ($val)";goto VPNCONF_ERROR;}
			if (! &check_ccdroute($val)){$errormessage=$errormessage."<br>Route $val "._('Already used by another client.')." ($val)" ;goto VPNCONF_ERROR;}
			if (! &check_ccdconf($val)){$errormessage=$errormessage."<br>Route $val "._('Already used by OpenVPN server.')." ($val)";goto VPNCONF_ERROR;}
			if (&Network::check_subnet($val)){
				$val=$ip."/".&Network::get_netmask("$ip/$cidr");
				$ccdroute2hash{$keypoint}[$i] = $val;
			}else{
				$errormessage=$errormessage."Route "._('Invalid.')." ($val)";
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
			goto VPNCONF_ERROR;
	}
	#check dns2 ip
	if ($cgiparams{'CCD_DNS2'} ne '' &&  ! &Network::check_ip_address($cgiparams{'CCD_DNS2'})) {
			$errormessage=$errormessage."<br>"._('Invalid Input for DHCP DNS')." 2";
			goto VPNCONF_ERROR;
	}
	#check wins ip
	if ($cgiparams{'CCD_WINS'} ne '' &&  ! &Network::check_ip_address($cgiparams{'CCD_WINS'})) {
			$errormessage=$errormessage."<br>"._('Invalid Input for DHCP WINS');
			goto VPNCONF_ERROR;
	}
}

	if ($cgiparams{'TYPE'} !~ /^(host|net)$/) {
		$errormessage = _('Connection type is invalid.');
		if ($cgiparams{'TYPE'} eq 'net') {
			unlink ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf") or die "Removing Configfile fail: $!";
			rmdir ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}") || die "Removing Directory fail: $!";
			goto VPNCONF_ERROR;
		}
		goto VPNCONF_ERROR;
	}

	if ($cgiparams{'NAME'} !~ /^[a-zA-Z0-9]+$/) {
		$errormessage = _('Name must only contain characters.');
		if ($cgiparams{'TYPE'} eq 'net') {
			goto VPNCONF_ERROR;
		}
		goto VPNCONF_ERROR;
	}

	if ($cgiparams{'NAME'} =~ /^(host|01|block|private|clear|packetdefault)$/) {
		$errormessage = _('Name is invalid');
		if ($cgiparams{'TYPE'} eq 'net') {
			unlink ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf") or die "Removing Configfile fail: $!";
			rmdir ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}") || die "Removing Directory fail: $!";
			goto VPNCONF_ERROR;
		}
		goto VPNCONF_ERROR;
	}

	if (length($cgiparams{'NAME'}) >60) {
		$errormessage = _('User\'s full name or system hostname is too long');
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
			unlink ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf") or die "Removing Configfile fail: $!";
	    rmdir ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}") || die "Removing Directory fail: $!";
      goto VPNCONF_ERROR;
		}
    #Bugfix 10357
    foreach my $key (sort keys %confighash){
		if ( ($confighash{$key}[22] eq $cgiparams{'DEST_PORT'} && $cgiparams{'NAME'} ne $confighash{$key}[1]) || ($confighash{$key}[29] eq $cgiparams{'DEST_PORT'} && $cgiparams{'NAME'} ne $confighash{$key}[1])){
			$errormessage = _('The destination port is already used by another OpenVPN server.');
			unlink ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf") or die "Removing Configfile fail: $!";
	    rmdir ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}") || die "Removing Directory fail: $!";
      goto VPNCONF_ERROR;
		}
	}
    if ($cgiparams{'DEST_PORT'} eq  '') {
			$errormessage = _('Invalid port. Must be a valid port number.');
			unlink ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf") or die "Removing Configfile fail: $!";
	    rmdir ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}") || die "Removing Directory fail: $!";
      goto VPNCONF_ERROR;
		}

    # Check if the input for the transfer net is valid.
    if (!&Network::check_subnet($cgiparams{'OVPN_SUBNET'})){
			$errormessage = _('Invalid IP address. Format: 192.168.0.0/24 or 192.168.0.0/255.255.255.0.');
			unlink ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf") or die "Removing Configfile fail: $!";
	    rmdir ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}") || die "Removing Directory fail: $!";
			goto VPNCONF_ERROR;
		}

    if ($cgiparams{'OVPN_SUBNET'} eq  $vpnsettings{'DOVPN_SUBNET'}) {
			$errormessage = _('The given subnet is used by another OpenVPN server.');
			unlink ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf") or die "Removing Configfile fail: $!";
	    rmdir ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}") || die "Removing Directory fail: $!";
			goto VPNCONF_ERROR;
		}

	  if (($cgiparams{'PROTOCOL'} eq 'tcp') && ($cgiparams{'MSSFIX'} eq 'on')) {
	    $errormessage = _('Using "mssfix" is only allowed when using the UDP protocol.');
	    unlink ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf") or die "Removing Configfile fail: $!";
	    rmdir ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}") || die "Removing Directory fail: $!";
	    goto VPNCONF_ERROR;
    }

    if (($cgiparams{'PROTOCOL'} eq 'tcp') && ($cgiparams{'FRAGMENT'} ne '')) {
	    $errormessage = _('Using fragment is only allowed when using the UDP protocol.');
	    unlink ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf") or die "Removing Configfile fail: $!";
	    rmdir ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}") || die "Removing Directory fail: $!";
	    goto VPNCONF_ERROR;
    }

    if (!&Network::check_subnet($cgiparams{'LOCAL_SUBNET'}))  {
		  $errormessage = _('Using the prefix notation is not supported for the local subnet. Please enter a subnet mask like 255.255.255.0.');
		  unlink ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf") or die "Removing Configfile fail: $!";
	    rmdir ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}") || die "Removing Directory fail: $!";
		  goto VPNCONF_ERROR;
		}

    if (!&Network::check_subnet($cgiparams{'OVPN_SUBNET'}))  {
		  $errormessage = _('Using the prefix notation is not supported for the OpenVPN subnet. Please enter a subnet mask like 255.255.255.0.');
		  unlink ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf") or die "Removing Configfile fail: $!";
	    rmdir ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}") || die "Removing Directory fail: $!";
		  goto VPNCONF_ERROR;
		}

    if (!&Network::check_subnet($cgiparams{'REMOTE_SUBNET'}))  {
		  $errormessage = _('Using the prefix notation is not supported for the remote subnet. Please enter a subnet mask like 255.255.255.0.');
		  unlink ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf") or die "Removing Configfile fail: $!";
	    rmdir ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}") || die "Removing Directory fail: $!";
		  goto VPNCONF_ERROR;
		}

	if ($cgiparams{'DEST_PORT'} <= 1023) {
		$errormessage = _('A port number of 1024 or higher is required.');
		  unlink ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf") or die "Removing Configfile fail: $!";
	    rmdir ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}") || die "Removing Directory fail: $!";
		  goto VPNCONF_ERROR;
		}

	if ($cgiparams{'OVPN_MGMT'} eq '') {
		$cgiparams{'OVPN_MGMT'} = $cgiparams{'DEST_PORT'};
		}

	if ($cgiparams{'OVPN_MGMT'} <= 1023) {
		$errormessage = _('A port number of 1024 or higher is required.');
		  unlink ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf") or die "Removing Configfile fail: $!";
	    rmdir ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}") || die "Removing Directory fail: $!";
		  goto VPNCONF_ERROR;
	}
	#Check if remote subnet is used elsewhere
	my ($n2nip,$n2nsub)=split("/",$cgiparams{'REMOTE_SUBNET'});
	$warnmessage=&General::checksubnets('',$n2nip,'ovpn');
	if ($warnmessage){
		$warnmessage=_('Remote Subnet:')." ($cgiparams{'REMOTE_SUBNET'}) <br>".$warnmessage;
	}
}

	# Check if there is no other entry with this name
	if (! $cgiparams{'KEY'}) {
	    foreach my $key (keys %confighash) {
		if ($confighash{$key}[1] eq $cgiparams{'NAME'}) {
		    $errormessage = _('A connection with this name already exists.');
		    if ($cgiparams{'TYPE'} eq 'net') {
        unlink ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf") or die "Removing Configfile fail: $!";
	      rmdir ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}") || die "Removing Directory fail: $!";
        }
		    goto VPNCONF_ERROR;
		}
	    }
	}

	# Check if a remote host/IP has been set for the client.
	if ($cgiparams{'TYPE'} eq 'net') {
		if ($cgiparams{'SIDE'} ne 'server' && $cgiparams{'REMOTE'} eq '') {
			$errormessage = _('Invalid input for remote host/ip.');

			# Check if this is a N2N connection and drop temporary config.
			unlink ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf") or die "Removing Configfile fail: $!";
			rmdir ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}") || die "Removing Directory fail: $!";

			goto VPNCONF_ERROR;
		}

		# Check if a remote host/IP has been configured - the field can be empty on the server side.
		if ($cgiparams{'REMOTE'} ne '') {
			# Check if the given IP is valid - otherwise check if it is a valid domain.
			if (! &Network::check_ip_address($cgiparams{'REMOTE'})) {
				# Check for a valid domain.
				if (! &Network::check_fqdn ($cgiparams{'REMOTE'}))  {
					$errormessage = _('Invalid input for remote host/ip.');

					# Check if this is a N2N connection and drop temporary config.
					unlink ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf") or die "Removing Configfile fail: $!";
					rmdir ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}") || die "Removing Directory fail: $!";

					goto VPNCONF_ERROR;
				}
			}
		}
	}

	if ($cgiparams{'TYPE'} ne 'host') {
            unless (&Network::check_subnet($cgiparams{'LOCAL_SUBNET'})) {
	            $errormessage = _('Local subnet is invalid.');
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
			goto VPNCONF_ERROR;
		}
	    }
	}
	if (($cgiparams{'TYPE'} eq 'net') && (! &Network::check_subnet($cgiparams{'REMOTE_SUBNET'}))) {
                $errormessage = _('Remote subnet is invalid.');
                unlink ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf") or die "Removing Configfile fail: $!";
	              rmdir ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}") || die "Removing Directory fail: $!";
      		goto VPNCONF_ERROR;
	}

	# Check for N2N that OpenSSL maximum of valid days will not be exceeded
	if ($cgiparams{'TYPE'} eq 'net') {
		if ($cgiparams{'DAYS_VALID'} >= '999999') {
			$errormessage = _('Invalid input for Valid till (days).');
			unlink ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}/$cgiparams{'NAME'}.conf") or die "Removing Configfile fail: $!";
			rmdir ("${General::swroot}/ovpn/n2nconf/$cgiparams{'NAME'}") || die "Removing Directory fail: $!";
			goto VPNCONF_ERROR;
		}
	}

	if ($cgiparams{'ENABLED'} !~ /^(on|off|)$/) {
	    $errormessage = _('Invalid Input');
	    goto VPNCONF_ERROR;
	}

	if ($cgiparams{'AUTH'} eq 'certreq') {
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
		&cleanssldatabase();
		goto VPNCONF_ERROR;
	    } else {
		unlink ($filename);
		&deletebackupcert();
	    }

	    my @temp = &General::system_output("/usr/bin/openssl", "x509", "-text", "-in", "${General::swroot}/ovpn/certs/$cgiparams{'NAME'}cert.pem");
	    my $temp;

	    foreach my $line (@temp) {
		if ($line =~ /Subject:.*CN\s?=\s?(.*)[\n]/) {
			$temp = $1;
			$temp =~ s+/Email+, E+;
			$temp =~ s/ ST=/ S=/;

			last;
		}
	    }

	    $cgiparams{'CERT_NAME'} = $temp;
	    $cgiparams{'CERT_NAME'} =~ s/,//g;
	    $cgiparams{'CERT_NAME'} =~ s/\'//g;
	    if ($cgiparams{'CERT_NAME'} eq '') {
		$errormessage = _('Could not retrieve common name from certificate.');
		goto VPNCONF_ERROR;
	    }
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
		unlink ($filename);
		goto VPNCONF_ERROR;
	    } else {
		unless(move($filename, "${General::swroot}/ovpn/certs/$cgiparams{'NAME'}cert.pem")) {
		    $errormessage = "@{[ _('Certificate File Move Failed:') ]} $!";
		    unlink ($filename);
		    goto VPNCONF_ERROR;
		}
	    }

	    my @temp = &General::system_output("/usr/bin/openssl", "x509", "-text", "-in", "${General::swroot}/ovpn/certs/$cgiparams{'NAME'}cert.pem");
	    my $temp;

	    foreach my $line (@temp) {
		if ($line =~ /Subject:.*CN\s?=\s?(.*)[\n]/) {
			$temp = $1;
			$temp =~ s+/Email+, E+;
			$temp =~ s/ ST=/ S=/;

			last;
		}
	    }

	    $cgiparams{'CERT_NAME'} = $temp;
	    $cgiparams{'CERT_NAME'} =~ s/,//g;
	    $cgiparams{'CERT_NAME'} =~ s/\'//g;
	    if ($cgiparams{'CERT_NAME'} eq '') {
		unlink ("${General::swroot}/ovpn/certs/$cgiparams{'NAME'}cert.pem");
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
	    if ($cgiparams{'CERT_NAME'} eq '' || $cgiparams{'CERT_NAME'} !~ /^[a-zA-Z0-9 ,\.\-_]+$/) {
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
	    if ($cgiparams{'CERT_PASS1'} ne '' && $cgiparams{'CERT_PASS2'} ne ''){
		if (length($cgiparams{'CERT_PASS1'}) < 5) {
		    $errormessage = _('Password is too short.');
		    goto VPNCONF_ERROR;
		}
	    }
	    if ($cgiparams{'CERT_PASS1'} ne $cgiparams{'CERT_PASS2'}) {
		$errormessage = _('Passwords do not match.');
		goto VPNCONF_ERROR;
	    }
	    if ($cgiparams{'DAYS_VALID'} eq '' && $cgiparams{'DAYS_VALID'} !~ /^[0-9]+$/) {
		$errormessage = _('Invalid input for Valid till (days).');
		goto VPNCONF_ERROR;
	    }

	    # Check for RW that OpenSSL maximum of valid days will not be exceeded
	    if ($cgiparams{'TYPE'} eq 'host') {
		if ($cgiparams{'DAYS_VALID'} >= '999999') {
			$errormessage = _('Invalid input for Valid till (days).');
			goto VPNCONF_ERROR;
		}
	    }

	    # Check for RW if client name is already set
	    if ($cgiparams{'TYPE'} eq 'host') {
		    foreach my $key (keys %confighash) {
			    if ($confighash{$key}[1] eq $cgiparams{'NAME'}) {
				    $errormessage = _('A connection with this name already exists.');
				    goto VPNCONF_ERROR;
		    }
		    }
	    }

	    # Check if there is no other entry with this common name
	    if ((! $cgiparams{'KEY'}) && ($cgiparams{'AUTH'} ne 'psk')) {
	        foreach my $key (keys %confighash) {
		    if ($confighash{$key}[2] eq $cgiparams{'CERT_NAME'}) {
		        $errormessage = _('A connection with this common name already exists.');
		        goto VPNCONF_ERROR;
		    }
	        }
	    }

	    # Replace empty strings with a .
	    (my $ou = $cgiparams{'CERT_OU'}) =~ s/^\s*$/\./;
	    (my $city = $cgiparams{'CERT_CITY'}) =~ s/^\s*$/\./;
	    (my $state = $cgiparams{'CERT_STATE'}) =~ s/^\s*$/\./;

	    # Create the Host certificate request client
	    my $pid = open(OPENSSL, "|-");
	    $SIG{ALRM} = sub { $errormessage = _('Broken Pipe'); goto VPNCONF_ERROR;};
	    if ($pid) {	# parent
		print OPENSSL "$cgiparams{'CERT_COUNTRY'}\n";
		print OPENSSL "$state\n";
		print OPENSSL "$city\n";
		print OPENSSL "$cgiparams{'CERT_ORGANIZATION'}\n";
		print OPENSSL "$ou\n";
		print OPENSSL "$cgiparams{'CERT_NAME'}\n";
		print OPENSSL "$cgiparams{'CERT_EMAIL'}\n";
		print OPENSSL ".\n";
		print OPENSSL ".\n";
		close (OPENSSL);
		if ($?) {
		    $errormessage = "@{[ _('OpenSSL Produced an Error:') ]} $?";
		    unlink ("${General::swroot}ovpn/certs/$cgiparams{'NAME'}key.pem");
		    unlink ("${General::swroot}ovpn/certs/$cgiparams{'NAME'}req.pem");
		    goto VPNCONF_ERROR;
		}
	    } else {	# child
		unless (exec ('/usr/bin/openssl', 'req', '-nodes',
			'-newkey', 'rsa:4096',
			'-keyout', "${General::swroot}/ovpn/certs/$cgiparams{'NAME'}key.pem",
			'-out', "${General::swroot}/ovpn/certs/$cgiparams{'NAME'}req.pem",
			'-config', "/usr/share/openvpn/ovpn.cnf")) {
		    $errormessage = "@{[ _('Can\'t start OpenSSL:') ]} $!";
		    unlink ("${General::swroot}/ovpn/certs/$cgiparams{'NAME'}key.pem");
		    unlink ("${General::swroot}/ovpn/certs/$cgiparams{'NAME'}req.pem");
		    goto VPNCONF_ERROR;
		}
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
		&cleanssldatabase();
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
	if ($cgiparams{'OVPN_MGMT'} eq '') {
	$confighash{$key}[22] 		= $confighash{$key}[29];
	} else {
	$confighash{$key}[22] 		= $cgiparams{'OVPN_MGMT'};
	}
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
    $checked{'ENABLED'}{'off'} = '';
    $checked{'ENABLED'}{'on'} = '';
    $checked{'ENABLED'}{$cgiparams{'ENABLED'}} = 'CHECKED';

	$checked{'OTP_STATE'}{$cgiparams{'OTP_STATE'}} = 'CHECKED';

    $selected{'SIDE'}{'server'} = '';
    $selected{'SIDE'}{'client'} = '';
    $selected{'SIDE'}{$cgiparams{'SIDE'}} = 'SELECTED';

    $selected{'PROTOCOL'}{'udp'} = '';
    $selected{'PROTOCOL'}{'tcp'} = '';
    $selected{'PROTOCOL'}{$cgiparams{'PROTOCOL'}} = 'SELECTED';


    $checked{'AUTH'}{'psk'} = '';
    $checked{'AUTH'}{'certreq'} = '';
    $checked{'AUTH'}{'certgen'} = '';
    $checked{'AUTH'}{'certfile'} = '';
    $checked{'AUTH'}{$cgiparams{'AUTH'}} = 'CHECKED';

    $selected{'INTERFACE'}{$cgiparams{'INTERFACE'}} = 'SELECTED';

    $checked{'COMPLZO'}{'off'} = '';
    $checked{'COMPLZO'}{'on'} = '';
    $checked{'COMPLZO'}{$cgiparams{'COMPLZO'}} = 'CHECKED';

    $checked{'MSSFIX'}{'off'} = '';
    $checked{'MSSFIX'}{'on'} = '';
    $checked{'MSSFIX'}{$cgiparams{'MSSFIX'}} = 'CHECKED';

    $selected{'DCIPHER'}{'AES-256-GCM'} = '';
    $selected{'DCIPHER'}{'AES-192-GCM'} = '';
    $selected{'DCIPHER'}{'AES-128-GCM'} = '';
    $selected{'DCIPHER'}{'CAMELLIA-256-CBC'} = '';
    $selected{'DCIPHER'}{'CAMELLIA-192-CBC'} = '';
    $selected{'DCIPHER'}{'CAMELLIA-128-CBC'} = '';
    $selected{'DCIPHER'}{'AES-256-CBC'} = '';
    $selected{'DCIPHER'}{'AES-192-CBC'} = '';
    $selected{'DCIPHER'}{'AES-128-CBC'} = '';
    $selected{'DCIPHER'}{'DESX-CBC'} = '';
    $selected{'DCIPHER'}{'SEED-CBC'} = '';
    $selected{'DCIPHER'}{'DES-EDE3-CBC'} = '';
    $selected{'DCIPHER'}{'DES-EDE-CBC'} = '';
    $selected{'DCIPHER'}{'CAST5-CBC'} = '';
    $selected{'DCIPHER'}{'BF-CBC'} = '';
    $selected{'DCIPHER'}{'DES-CBC'} = '';
    $selected{'DCIPHER'}{$cgiparams{'DCIPHER'}} = 'SELECTED';
    $selected{'DAUTH'}{'whirlpool'} = '';
    $selected{'DAUTH'}{'SHA512'} = '';
    $selected{'DAUTH'}{'SHA384'} = '';
    $selected{'DAUTH'}{'SHA256'} = '';
    $selected{'DAUTH'}{'SHA1'} = '';
    $selected{'DAUTH'}{$cgiparams{'DAUTH'}} = 'SELECTED';
    $checked{'TLSAUTH'}{'off'} = '';
    $checked{'TLSAUTH'}{'on'} = '';
    $checked{'TLSAUTH'}{$cgiparams{'TLSAUTH'}} = 'CHECKED';

    if (1) {
	&Header::showhttpheaders();
	&Header::openpage(_('OpenVPN'), 1, '');
	&Header::openbigbox('100%', 'LEFT', '', $errormessage);

	# Show any errors
	&Header::errorbox($errormessage);

	if ($warnmessage) {
	    &Header::openbox('100%', 'LEFT', "@{[ _('Warning Messages:') ]}");
	    print "<class name='base'>$warnmessage";
	    print "&nbsp;</class>";
	    &Header::closebox();
	}

	print "<form method='post' enctype='multipart/form-data'>";
	print "<input type='hidden' name='TYPE' value='$cgiparams{'TYPE'}' />";

	if ($cgiparams{'KEY'}) {
	    print "<input type='hidden' name='KEY' value='$cgiparams{'KEY'}' />";
	    print "<input type='hidden' name='AUTH' value='$cgiparams{'AUTH'}' />";
	}

	&Header::openbox('100%', 'LEFT', "@{[ _('Connection:') ]}");

	my $readonly = ($cgiparams{'KEY'}) ? "readonly" : "";

	print <<END;
		<table class="form">
			<tr>
				<td>
					@{[ _('Name') ]}
				</td>
				<td>
					<input type="text" name="NAME" value="$cgiparams{'NAME'}" $readonly/>
				</td>
			</tr>

			<tr>
				<td>
					@{[ _('Remark:') ]}
				</td>
				<td>
					<input type="text" name="REMARK" value="$cgiparams{'REMARK'}" />
				</td>
			</tr>
END

	if ($cgiparams{'TYPE'} eq 'host') {
		print <<END;
			<tr>
				<td>
					@{[ _('Enabled:') ]}
				</td>
				<td>
					<input type='checkbox' name='ENABLED' $checked{'ENABLED'}{'on'} />
				</td>
			</tr>

			<tr>
				<td>
					@{[ _('Enable OTP') ]}
				</td>
				<td>
					<input type='checkbox' name='OTP_STATE' $checked{'OTP_STATE'}{'on'} />
				</td>
			</tr>
END
	}

	if ($cgiparams{'TYPE'} eq 'net') {
		# If GCM ciphers are in usage, HMAC menu is disabled
		my $hmacdisabled;
		if (($confighash{$cgiparams{'KEY'}}[40] eq 'AES-256-GCM') ||
			($confighash{$cgiparams{'KEY'}}[40] eq 'AES-192-GCM') ||
			($confighash{$cgiparams{'KEY'}}[40] eq 'AES-128-GCM')) {
				$hmacdisabled = "disabled='disabled'";
		};

	    print <<END;
		<tr>
			<td>@{[ _('Act As:') ]}</td>
			<td>
				<select name='SIDE'>
					<option value='server' $selected{'SIDE'}{'server'}>@{[ _('OpenVPN Server') ]}</option>
					<option value='client' $selected{'SIDE'}{'client'}>@{[ _('OpenVPN Client') ]}</option>
				</select>
			</td>
		</tr>

		<tr>
			<td>@{[ _('Remote Host/IP:') ]}</td>
			<td>
				<input type='TEXT' name='REMOTE' value='$cgiparams{'REMOTE'}' />
			</td>
		</tr>

		<tr>
			<td>@{[ _('Local Subnet:') ]}&nbsp;<img src='/blob.gif' alt='*' /></td>
			<td>
				<input type='TEXT' name='LOCAL_SUBNET' value='$cgiparams{'LOCAL_SUBNET'}' />
			</td>
		</tr>

		<tr>
			<td>@{[ _('Remote Subnet:') ]}&nbsp;<img src='/blob.gif' alt='*' /></td>
			<td>
				<input type='text' name='REMOTE_SUBNET' value='$cgiparams{'REMOTE_SUBNET'}' />
			</td>
		</tr>

		<tr>
			<td>@{[ _('OpenVPN Subnet:') ]}&nbsp;<img src='/blob.gif' alt='*' /></td>
			<td>
				<input type='TEXT' name='OVPN_SUBNET' value='$cgiparams{'OVPN_SUBNET'}' />
			</td>
		</tr>

		<tr>
			<td>@{[ _('Protocol') ]}</td>
			<td>
				<select name='PROTOCOL'>
					<option value='udp' $selected{'PROTOCOL'}{'udp'}>UDP</option>
					<option value='tcp' $selected{'PROTOCOL'}{'tcp'}>TCP</option>
				</select>
			</td>
		</tr>

		<tr>
			<td>@{[ _('Destination Port:') ]}&nbsp;<img src='/blob.gif' alt='*' /></td>
			<td>
				<input type='TEXT' name='DEST_PORT' value='$cgiparams{'DEST_PORT'}' size='5' />
			</td>
		</tr>

		<tr>
			<td>Management Port (@{[ _('Default:') ]} <span class="base">@{[ _('Destination Port') ]}):</td>
			<td>
				<input type='TEXT' name='OVPN_MGMT' VALUE='$cgiparams{'OVPN_MGMT'}'size='5' />
			</td>
		</tr>
	</table>

	<h6>
		@{[ _('MTU Settings:') ]}
	</h6>

	<table class="form">
	        <tr>
			<td>@{[ _('MTU Size:') ]}</td>
			<td>
				<input type='TEXT' name='MTU' VALUE='$cgiparams{'MTU'}'size='5' />
			</td>
		</tr>

		<tr>
			<td>fragment:</td>
			<td>
				<input type='TEXT' name='FRAGMENT' VALUE='$cgiparams{'FRAGMENT'}'size='5' />
			</td>
		</tr>

		<tr>
			<td>mssfix:</td>
			<td>
				<input type='checkbox' name='MSSFIX' $checked{'MSSFIX'}{'on'} />
			</td>
		</tr>

		<tr>
			<td>@{[ _('LZO-Compression:') ]}</td>
			<td>
				<input type='checkbox' name='COMPLZO' $checked{'COMPLZO'}{'on'} />
			</td>
		</tr>
	</table>

	<h6>
		@{[ _('Cryptographic Settings:') ]}
	</h6>

	<table class="form">
		<tr>
			<td>@{[ _('Encryption:') ]}</td>
			<td>
				<select name='DCIPHER'  id="n2ncipher" required>
					<option value='AES-256-GCM'		$selected{'DCIPHER'}{'AES-256-GCM'}>AES-GCM (256 @{[ _('Bit') ]})</option>
					<option value='AES-192-GCM'		$selected{'DCIPHER'}{'AES-192-GCM'}>AES-GCM (192 @{[ _('Bit') ]})</option>
					<option value='AES-128-GCM'		$selected{'DCIPHER'}{'AES-128-GCM'}>AES-GCM (128 @{[ _('Bit') ]})</option>
					<option value='CAMELLIA-256-CBC'	$selected{'DCIPHER'}{'CAMELLIA-256-CBC'}>CAMELLIA-CBC (256 @{[ _('Bit') ]})</option>
					<option value='CAMELLIA-192-CBC'	$selected{'DCIPHER'}{'CAMELLIA-192-CBC'}>CAMELLIA-CBC (192 @{[ _('Bit') ]})</option>
					<option value='CAMELLIA-128-CBC'	$selected{'DCIPHER'}{'CAMELLIA-128-CBC'}>CAMELLIA-CBC (128 @{[ _('Bit') ]})</option>
					<option value='AES-256-CBC' 	 	$selected{'DCIPHER'}{'AES-256-CBC'}>AES-CBC (256 @{[ _('Bit') ]}, @{[ _('Default') ]})</option>
					<option value='AES-192-CBC' 	 	$selected{'DCIPHER'}{'AES-192-CBC'}>AES-CBC (192 @{[ _('Bit') ]})</option>
					<option value='AES-128-CBC' 	 	$selected{'DCIPHER'}{'AES-128-CBC'}>AES-CBC (128 @{[ _('Bit') ]})</option>
					<option value='SEED-CBC' 			$selected{'DCIPHER'}{'SEED-CBC'}>SEED-CBC (128 @{[ _('Bit') ]})</option>
					<option value='DES-EDE3-CBC'	 	$selected{'DCIPHER'}{'DES-EDE3-CBC'}>DES-EDE3-CBC (192 @{[ _('Bit') ]}, @{[ _('Weak') ]})</option>
					<option value='DESX-CBC' 			$selected{'DCIPHER'}{'DESX-CBC'}>DESX-CBC (192 @{[ _('Bit') ]}, @{[ _('Weak') ]})</option>
					<option value='DES-EDE-CBC' 		$selected{'DCIPHER'}{'DES-EDE-CBC'}>DES-EDE-CBC (128 @{[ _('Bit') ]}, @{[ _('Weak') ]})</option>
					<option value='BF-CBC' 				$selected{'DCIPHER'}{'BF-CBC'}>BF-CBC (128 @{[ _('Bit') ]}, @{[ _('Weak') ]})</option>
					<option value='CAST5-CBC' 			$selected{'DCIPHER'}{'CAST5-CBC'}>CAST5-CBC (128 @{[ _('Bit') ]}, @{[ _('Weak') ]})</option>
				</select>
			</td>
		</tr>

		<tr>
			<td>@{[ _('Hash Algorithm:') ]}</td>
			<td>
				<select name='DAUTH' id="n2nhmac" $hmacdisabled>
					<option value='whirlpool'		$selected{'DAUTH'}{'whirlpool'}>Whirlpool (512 @{[ _('Bit') ]})</option>
					<option value='SHA512'			$selected{'DAUTH'}{'SHA512'}>SHA2 (512 @{[ _('Bit') ]})</option>
					<option value='SHA384'			$selected{'DAUTH'}{'SHA384'}>SHA2 (384 @{[ _('Bit') ]})</option>
					<option value='SHA256'			$selected{'DAUTH'}{'SHA256'}>SHA2 (256 @{[ _('Bit') ]})</option>
					<option value='SHA1'			$selected{'DAUTH'}{'SHA1'}>SHA1 (160 @{[ _('Bit') ]}, @{[ _('Weak') ]})</option>
				</select>
			</td>
		</tr>
	</table>
END
;

#### JAVA SCRIPT ####
# Validate N2N cipher. If GCM will be used, HMAC menu will be disabled onchange
print<<END;
	<script>
		var disable_options = false;
		document.getElementById('n2ncipher').onchange = function () {
			if((this.value == "AES-256-GCM"||this.value == "AES-192-GCM"||this.value == "AES-128-GCM")) {
				document.getElementById('n2nhmac').setAttribute('disabled', true);
			} else {
				document.getElementById('n2nhmac').removeAttribute('disabled');
			}
		}
	</script>
END
	}

if ($cgiparams{'TYPE'} eq 'host') {
	    print "<table border='0' width='100%' cellspacing='1' cellpadding='0'><tr><td colspan='3'><hr><br><b>@{[ _('Choose Network') ]}</td></tr><tr><td height='20' colspan='3'></td></tr>";
	    my %vpnnet=();
	    my $vpnip;
	    &General::readhash("${General::swroot}/ovpn/settings", \%vpnnet);
	    $vpnip=$vpnnet{'DOVPN_SUBNET'};
	    &General::readhasharray("${General::swroot}/ovpn/ccd.conf", \%ccdconfhash);
	    my @ccdconf=();
		my $count=0;
		my $checked;
		$checked{'check1'}{'off'} = '';
	    $checked{'check1'}{'on'} = '';
	    $checked{'check1'}{$cgiparams{'CHECK1'}} = 'CHECKED';
	    print"<tr><td align='center' width='1%' valign='top'><input type='radio' name='CHECK1' value='dynamic' checked /></td><td align='left' valign='top' width='35%'>@{[ _('Dynamic OpenVPN IP Address Pool') ]} ($vpnip)</td><td width='30%'>";
	    print"</td></tr></table><br><br>";
		my $name=$cgiparams{'CHECK1'};
		$checked{'RG'}{$cgiparams{'RG'}} = 'CHECKED';

	if (! -z "${General::swroot}/ovpn/ccd.conf"){
		print"<table border='0' width='100%' cellspacing='1' cellpadding='0'><tr><td width='1%'></td><td width='30%' class='boldbase' align='center'><b>@{[ _('Name') ]}</td><td width='15%' class='boldbase' align='center'><b>@{[ _('Network') ]}</td><td class='boldbase' align='center' width='18%'><b>@{[ _('Host Address') ]}</td></tr>";
		foreach my $key (sort { uc($ccdconfhash{$a}[0]) cmp uc($ccdconfhash{$b}[0]) } keys %ccdconfhash) {
			$count++;
			@ccdconf=($ccdconfhash{$key}[0],$ccdconfhash{$key}[1]);
			if ($count % 2){print"<tr bgcolor='$Header::color{'color22'}'>";}else{print"<tr bgcolor='$Header::color{'color20'}'>";}
			print"<td align='center' width='1%'><input type='radio' name='CHECK1' value='$ccdconf[0]' $checked{'check1'}{$ccdconf[0]}/></td><td>$ccdconf[0]</td><td width='40%' align='center'>$ccdconf[1]</td><td align='left' width='10%'>";
			&fillselectbox($ccdconf[0], $ccdconf[1], &convert_top30_ccd_allocation($cgiparams{$name}));
			print"</td></tr>";
		}
		print "</table><br><br><hr><br><br>";
	}
}

	&Header::closebox();
	if ($cgiparams{'KEY'} && $cgiparams{'AUTH'} eq 'psk') {

		} elsif (! $cgiparams{'KEY'}) {


	    my $disabled='';
	    my $cakeydisabled='';
	    my $cacrtdisabled='';
	    if ( ! -f "${General::swroot}/ovpn/ca/cakey.pem" ) { $cakeydisabled = "disabled='disabled'" } else { $cakeydisabled = "" };
	    if ( ! -f "${General::swroot}/ovpn/ca/cacert.pem" ) { $cacrtdisabled = "disabled='disabled'" } else { $cacrtdisabled = "" };

	    &Header::openbox('100%', 'LEFT', _('Authentication:'));


 if ($cgiparams{'TYPE'} eq 'host') {

	print <<END;
	    <table width='100%' cellpadding='0' cellspacing='5' border='0'>

	    <tr><td><input type='radio' name='AUTH' value='certreq' $checked{'AUTH'}{'certreq'} $cakeydisabled /></td><td class='base'>@{[ _('Upload a Certificate Request:') ]}</td><td class='base' rowspan='2'><input type='file' name='FH' size='30' $cacrtdisabled></td></tr>
	    <tr><td><input type='radio' name='AUTH' value='certfile' $checked{'AUTH'}{'certfile'} $cacrtdisabled /></td><td class='base'>@{[ _('Upload a Certificate:') ]}</td></tr>
	    <tr><td colspan='3'>&nbsp;</td></tr>
      <tr><td colspan='3'><hr /></td></tr>
      <tr><td colspan='3'>&nbsp;</td></tr>
	    <tr><td><input type='radio' name='AUTH' value='certgen' $checked{'AUTH'}{'certgen'} $cakeydisabled /></td><td class='base'>@{[ _('Generate a Certificate:') ]}</td><td>&nbsp;</td></tr>
	    <tr><td>&nbsp;</td><td class='base'>@{[ _('User\'s Full Name or System Hostname:') ]}&nbsp;<img src='/blob.gif' alt='*' /></td><td class='base' nowrap='nowrap'><input type='text' name='CERT_NAME' value='$cgiparams{'CERT_NAME'}' SIZE='32' $cakeydisabled /></td></tr>
	    <tr><td>&nbsp;</td><td class='base'>@{[ _('User\'s Email Address:') ]}</td><td class='base' nowrap='nowrap'><input type='text' name='CERT_EMAIL' value='$cgiparams{'CERT_EMAIL'}' SIZE='32' $cakeydisabled /></td></tr>
	    <tr><td>&nbsp;</td><td class='base'>@{[ _('User\'s Department:') ]}</td><td class='base' nowrap='nowrap'><input type='text' name='CERT_OU' value='$cgiparams{'CERT_OU'}' SIZE='32' $cakeydisabled /></td></tr>
	    <tr><td>&nbsp;</td><td class='base'>@{[ _('Organization Name:') ]}</td><td class='base' nowrap='nowrap'><input type='text' name='CERT_ORGANIZATION' value='$cgiparams{'CERT_ORGANIZATION'}' SIZE='32' $cakeydisabled /></td></tr>
	    <tr><td>&nbsp;</td><td class='base'>@{[ _('City:') ]}</td><td class='base' nowrap='nowrap'><input type='text' name='CERT_CITY' value='$cgiparams{'CERT_CITY'}' SIZE='32' $cakeydisabled /></td></tr>
	    <tr><td>&nbsp;</td><td class='base'>@{[ _('State or Province:') ]}</td><td class='base' nowrap='nowrap'><input type='text' name='CERT_STATE' value='$cgiparams{'CERT_STATE'}' SIZE='32' $cakeydisabled /></td></tr>
	    <tr><td>&nbsp;</td><td class='base'>@{[ _('Country:') ]}</td><td class='base'><select name='CERT_COUNTRY' $cakeydisabled>
END
;

} else {

	print <<END;
	    <table width='100%' cellpadding='0' cellspacing='5' border='0'>

	    <tr><td><input type='radio' name='AUTH' value='certgen' $checked{'AUTH'}{'certgen'} $cakeydisabled /></td><td class='base'>@{[ _('Generate a Certificate:') ]}</td><td>&nbsp;</td></tr>
	    <tr><td>&nbsp;</td><td class='base'>@{[ _('User\'s Full Name or System Hostname:') ]}&nbsp;<img src='/blob.gif' alt='*' /></td><td class='base' nowrap='nowrap'><input type='text' name='CERT_NAME' value='$cgiparams{'CERT_NAME'}' SIZE='32' $cakeydisabled /></td></tr>
	    <tr><td>&nbsp;</td><td class='base'>@{[ _('User\'s Email Address:') ]}</td><td class='base' nowrap='nowrap'><input type='text' name='CERT_EMAIL' value='$cgiparams{'CERT_EMAIL'}' SIZE='32' $cakeydisabled /></td></tr>
	    <tr><td>&nbsp;</td><td class='base'>@{[ _('User\'s Department:') ]}</td><td class='base' nowrap='nowrap'><input type='text' name='CERT_OU' value='$cgiparams{'CERT_OU'}' SIZE='32' $cakeydisabled /></td></tr>
	    <tr><td>&nbsp;</td><td class='base'>@{[ _('Organization Name:') ]}</td><td class='base' nowrap='nowrap'><input type='text' name='CERT_ORGANIZATION' value='$cgiparams{'CERT_ORGANIZATION'}' SIZE='32' $cakeydisabled /></td></tr>
	    <tr><td>&nbsp;</td><td class='base'>@{[ _('City:') ]}</td><td class='base' nowrap='nowrap'><input type='text' name='CERT_CITY' value='$cgiparams{'CERT_CITY'}' SIZE='32' $cakeydisabled /></td></tr>
	    <tr><td>&nbsp;</td><td class='base'>@{[ _('State or Province:') ]}</td><td class='base' nowrap='nowrap'><input type='text' name='CERT_STATE' value='$cgiparams{'CERT_STATE'}' SIZE='32' $cakeydisabled /></td></tr>
	    <tr><td>&nbsp;</td><td class='base'>@{[ _('Country:') ]}</td><td class='base'><select name='CERT_COUNTRY' $cakeydisabled>


END
;

}

	    foreach my $country (sort keys %{Countries::countries}) {
		print "<option value='$Countries::countries{$country}'";
		if ( $Countries::countries{$country} eq $cgiparams{'CERT_COUNTRY'} ) {
		    print " selected='selected'";
		}
		print ">$country</option>";
	    }

if ($cgiparams{'TYPE'} eq 'host') {
	print <<END;
	</select></td></tr>
		<td>&nbsp;</td><td class='base'>@{[ _('Valid Till') ]} (days):&nbsp;<img src='/blob.gif' alt='*' /</td>
		<td class='base' nowrap='nowrap'><input type='text' name='DAYS_VALID' value='$cgiparams{'DAYS_VALID'}' size='32' $cakeydisabled /></td></tr>
		<tr><td>&nbsp;</td>
		<td class='base'>@{[ _('PKCS12 File Password:') ]}</td>
		<td class='base' nowrap='nowrap'><input type='password' name='CERT_PASS1' value='$cgiparams{'CERT_PASS1'}' size='32' $cakeydisabled /></td></tr>
		<tr><td>&nbsp;</td><td class='base'>@{[ _('PKCS12 File Password:') ]}<br>(@{[ _('Confirmation') ]})</td>
		<td class='base' nowrap='nowrap'><input type='password' name='CERT_PASS2' value='$cgiparams{'CERT_PASS2'}' size='32' $cakeydisabled /></td></tr>
		<tr><td colspan='3'>&nbsp;</td></tr>
		<tr><td colspan='3'><hr /></td></tr>
		<tr><td class='base' colspan='3' align='left'><img src='/blob.gif' alt='*' />&nbsp;@{[ _('Required Field') ]}</td></tr>
	</table>
END
}else{
	print <<END;
	</select></td></tr>
		<td>&nbsp;</td><td class='base'>@{[ _('Valid Till') ]} (days):&nbsp;<img src='/blob.gif' alt='*' /</td>
		<td class='base' nowrap='nowrap'><input type='text' name='DAYS_VALID' value='$cgiparams{'DAYS_VALID'}' size='32' $cakeydisabled /></td></tr>
		<tr><td>&nbsp;</td><td>&nbsp;</td><td>&nbsp;</td></tr>
		<tr><td>&nbsp;</td><td>&nbsp;</td><td>&nbsp;</td></tr>
		<tr><td colspan='3'><hr /></td></tr>
		<tr><td class='base' colspan='3' align='left'><img src='/blob.gif' alt='*' />&nbsp;@{[ _('Required Field') ]}</td></tr>
       </table>

END
}

	    &Header::closebox();

	}

if ($cgiparams{'TYPE'} eq 'host') {
	    print"<br><br>";
	    &Header::openbox('100%', 'LEFT', "@{[ _('Advanced Client Options:') ]}");


	print <<END;
	<table border='0' width='100%'>
	<tr><td width='20%'>Redirect Gateway:</td><td colspan='3'><input type='checkbox' name='RG' $checked{'RG'}{'on'} /></td></tr>
	<tr><td colspan='4'><b><br>@{[ _('Routing:') ]}</b></td></tr>
	<tr><td colspan='4'>&nbsp</td></tr>
	<tr><td valign='top'>@{[ _('IPFire has access to these networks on the client\'s site') ]}</td><td align='left' width='30%'><textarea name='IR' cols='26' rows='6' wrap='off'>
END

	if ($cgiparams{'IR'} ne ''){
		print $cgiparams{'IR'};
	}else{
		&General::readhasharray ("${General::swroot}/ovpn/ccdroute", \%ccdroutehash);
		foreach my $key (keys %ccdroutehash) {
			if( $cgiparams{'NAME'} eq $ccdroutehash{$key}[0]){
				foreach my $i (1 .. $#{$ccdroutehash{$key}}) {
						if ($ccdroutehash{$key}[$i] ne ''){
							print $ccdroutehash{$key}[$i]."\n";
						}
						$cgiparams{'IR'} .= $ccdroutehash{$key}[$i];
				}
			}
		}
	}

	print <<END;
</textarea></td><td valign='top' colspan='2'></td></tr>
	<tr><td colspan='4'><br></td></tr>
	<tr><td valign='top' rowspan='3'>@{[ _('Client has access to these networks on IPFire\'s site') ]}</td><td align='left' valign='top' rowspan='3'><select name='IFROUTE' style="width: 205px"; size='6' multiple>
END

	my $set=0;
	my $selorange=0;
	my $selblue=0;
	my $selgreen=0;
	my $helpblue=0;
	my $helporange=0;
	my $other=0;
	my $none=0;
	my @temp=();

	our @current = ();
	open(FILE, "${General::swroot}/main/routing") ;
	@current = <FILE>;
	close (FILE);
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
	if ($none ne '1'){
		print"<option>@{[ _('None') ]}</option>";
	}else{
		print"<option selected>@{[ _('None') ]}</option>";
	}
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
		if ($set == '1' && $#temp != -1){ print"<option selected>$temp[1]</option>";$set=0;}elsif($set == '0' && $#temp != -1){print"<option>$temp[1]</option>";}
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
			my $selected = "";

			foreach my $key (keys %ccdroute2hash) {
				if ($ccdroute2hash{$key}[0] eq $cgiparams{'NAME'}) {
					foreach my $i (1 .. $#{$ccdroute2hash{$key}}) {
						if ($ccdroute2hash{$key}[$i] eq $network) {
							$selected = "selected";
						}
					}
				}
			}

			print "<option value=\"$network\" $selected>$name ($network)</option>\n";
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
	if (&Network::is_zone_available("blue") && $selblue == '1'){ print"<option selected>@{[ _('BLUE') ]}</option>";$selblue=0;}elsif(&Network::is_zone_available("blue") && $selblue == '0'){print"<option>@{[ _('BLUE') ]}</option>";}
	if (&Network::is_zone_available("orange") && $selorange == '1'){ print"<option selected>@{[ _('ORANGE') ]}</option>";$selorange=0;}elsif(&Network::is_zone_available("orange") && $selorange == '0'){print"<option>@{[ _('ORANGE') ]}</option>";}
	if ($selgreen == '1' || $other == '0'){ print"<option selected>@{[ _('GREEN') ]}</option>";$set=0;}else{print"<option>@{[ _('GREEN') ]}</option>";};

	print<<END;
	</select></td><td valign='top'>DNS1:</td><td valign='top'><input type='TEXT' name='CCD_DNS1' value='$cgiparams{'CCD_DNS1'}' size='30' /></td></tr>
	<tr valign='top'><td>DNS2:</td><td><input type='TEXT' name='CCD_DNS2' value='$cgiparams{'CCD_DNS2'}' size='30' /></td></tr>
	<tr valign='top'><td valign='top'>WINS:</td><td><input type='TEXT' name='CCD_WINS' value='$cgiparams{'CCD_WINS'}' size='30' /></td></tr></table><br><hr>

END
;
     &Header::closebox();
}
	print "<div align='center'><input type='submit' name='ACTION' value='@{[ _('Save') ]}' />";
	print "<input type='submit' name='ACTION' value='@{[ _('Cancel') ]}' /></div></form>";
	&Header::closebigbox();
	&Header::closepage();
	exit (0);
    }
    VPNCONF_END:
}

    %cahash = ();
    %confighash = ();
    &General::readhasharray("${General::swroot}/ovpn/caconfig", \%cahash);
    &General::readhasharray("${General::swroot}/ovpn/ovpnconfig", \%confighash);

    my @status = ();

    # Only load status when the RW server is enabled
    if ($vpnsettings{'ENABLED'} eq 'on') {
	open(FILE, "/usr/local/bin/openvpnctrl rw log |");
	@status = <FILE>;
	close(FILE);
    }

    $checked{'ENABLED'}{'off'} = '';
    $checked{'ENABLED'}{'on'} = '';
    $checked{'ENABLED'}{$vpnsettings{'ENABLED'}} = 'CHECKED';

    &Header::showhttpheaders();
    &Header::openpage(_('OpenVPN'), 1, '');
    &Header::openbigbox('100%', 'LEFT', '', $errormessage);

	my @warnings = ();

	# Check if a legacy cipher is being used
	if (&is_legacy_cipher($vpnsettings{'DCIPHER'})) {
		push(@warnings, _('You are using a legacy cipher which will not be supported in OpenVPN clients of version 2.6 or later'));
	}

	# Check if a legacy auth algorithm is being used
	if (&is_legacy_auth($vpnsettings{'DAUTH'})) {
		push(@warnings, _('You are using a legacy hash which will not be supported in OpenVPN clients of version 2.6 or later'));
	}

	# Show any errors and warnings
	&Header::errorbox($errormessage);

	if ($warnmessage) {
		&Header::openbox('100%', 'LEFT', _('Warning Messages'));
		print "$warnmessage<br>";
		print "@{[ _('This might lead to firewall rules which are applied to networks for which they are not intended to be.') ]}<br>";
		&Header::closebox();
		print"<center><form method='post'><input type='submit' name='ACTION' value='@{[ _('OK') ]}' style='width: 5em;'></form>";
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

	print <<END;
	    <form method='POST'>
		    <table class="form">
				<tr>
					<td class='boldbase'>
						@{[ _('Enabled:') ]}
					</td>
					<td>
						<input type='checkbox' name='ENABLED' $checked{'ENABLED'}{'on'} />
					</td>
				</tr>

				<tr>
					<td colspan='2'></td>
				</tr>

				<tr>
					<td>
						@{[ _('FQDN') ]}
					</td>
					<td>
						<input type='text' name='VPN_IP' value='$vpnsettings{'VPN_IP'}' />
					</td>
				</tr>

				<tr>
					<td>
						@{[ _('Dynamic Client Subnet') ]}
					</td>
					<td>
						<input type='TEXT' name='DOVPN_SUBNET' value='$vpnsettings{'DOVPN_SUBNET'}' />
					</td>
				</tr>

				<tr class="action">
					<td colspan="2">
						<input type='submit' name='ACTION' value='@{[ _('Save') ]}' />
						<input type='submit' name='ACTION' value='@{[ _('Static IP Address Pools') ]}' />
						<input type='submit' name='ACTION' value='@{[ _('Advanced Settings') ]}' />
					</td>
				</tr>
			</table>
		</form>
END

    &Header::closebox();

    &Header::openbox('100%', 'LEFT', _('Connection Status and -Control'));
	print <<END;
		<table class='tbl'>
			<tr>
				<th width='15%'>
					@{[ _('Name') ]}
				</th>
				<th width='10%'>
					@{[ _('Type') ]}
				</th>
				<th>
					@{[ _('Remark') ]}
				</th>
				<th width='10%'>
					@{[ _('Subnet') ]}
				</th>
				<th width='10%'>
					@{[ _('Status') ]}
				</th>
				<th width='5%' colspan='8'>
					@{[ _('Action') ]}
				</th>
			</tr>
END

	my $gif;

	foreach my $key (sort { ncmp ($confighash{$a}[1],$confighash{$b}[1]) } keys %confighash) {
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

		my @classes = ();

		# Highlight the row if the certificate has expired/will expire soon
		if ($hasExpired || $expiresSoon) {
			push(@classes, "is-warning");
		}

		# Start a new row
		print "<tr class='@classes'>";

		# Show the name of the connection
		print "	<th scope='row'>$name";
		if ($hasExpired) {
			print " (@{[ _('Expired') ]})";
		} elsif ($expiresSoon) {
			print " (@{[ _('Expires Soon') ]})";
		}
		print "</th>";

		# Show type
		print "<td class='text-center'>$types{$type}</td>";

		# Show remarks
		print "<td>$confighash{$key}[25]</td>";

		# Show subnet
		print "<td class='text-center'>$confighash{$key}[32]</td>";

		my $connstatus = "DISCONNECTED";

		# Disabled Connections
		if ($status eq "off") {
			$connstatus = "DISABLED";

		# N2N Connections
		} elsif ($type eq "net") {
			if (-e "/var/run/${name}n2n.pid") {
				my $port = $confighash{$key}[22];

				if ($port ne "") {
					$connstatus = &openvpn_status($confighash{$key}[22]);
				}
			}

		# RW Connections
	    } elsif ($type eq "host") {
			my $cn;

			foreach my $line (@status) {
				chomp($line);

				if ($line =~ /^(.+),(.+\:\d+\.\d+\.\d+\.\d+\:\d+),(\d+),(\d+),(.+)/) {
					my @match = split(m/^(.+),(.+\:\d+\.\d+\.\d+\.\d+\:\d+),(\d+),(\d+),(.+)/, $line);

					if ($match[1] ne "Common Name") {
						$cn = $match[1];
					}

					if ($cn eq "$confighash{$key}[2]") {
						$connstatus = "CONNECTED";
					}
				}
			}
	    }

		if ($connstatus eq "DISABLED") {
			print "<td class='status is-disabled'>@{[ _('DISCONNECTED') ]}</td>";
		} elsif ($connstatus eq "CONNECTED") {
			print "<td class='status is-connected'>@{[ _('CONNECTED') ]}</td>";
		} elsif ($connstatus eq "DISCONNECTED") {
			print "<td class='status is-disconnected'>@{[ _('DISCONNECTED') ]}</td>";
		} else {
			print "<td class='status is-unknown'>$connstatus</td>";
		}

		# Download Configuration
		print <<END;
			<td class="text-center">
				<form method='post' name='frm${key}a'>
					<input type='image'  name='@{[ _('Download Client Configuration') ]}' src='/images/openvpn.png'
						alt='@{[ _('Download Client Configuration') ]}' title='@{[ _('Download Client Configuration') ]}' />
					<input type='hidden' name='ACTION' value='@{[ _('Download Client Configuration') ]}' />
					<input type='hidden' name='KEY' value='$key' />
				</form>
			</td>
END

		# Show Certificate
		if ($confighash{$key}[4] eq 'cert') {
			print <<END;
				<td class="text-center">
					<form method='post' name='frm${key}b'>
						<input type='image' name='@{[ _('Show File') ]}' src='/images/info.gif'
							alt='@{[ _('Show File') ]}' title='@{[ _('Show File') ]}' />
						<input type='hidden' name='ACTION' value='@{[ _('Show File') ]}' />
						<input type='hidden' name='KEY' value='$key' />
					</form>
				</td>
END

		} else {
			print "<td></td>";
		}

		# Show OTP QR code
		if ($confighash{$key}[43] eq 'on') {
			print <<END;
				<td class="text-center">
					<form method='post' name='frm${key}o'>
						<input type='image' name='@{[ _('Show OTP QRCode') ]}' src='/images/qr-code.png'
								alt='@{[ _('Show OTP QRCode') ]}' title='@{[ _('Show OTP QRCode') ]}' />
						<input type='hidden' name='ACTION' value='@{[ _('Show OTP QRCode') ]}' />
						<input type='hidden' name='KEY' value='$key' />
					</form>
				</td>
END
		} else {
			print "<td></td>";
		}

		# Download Certificate
		if ($confighash{$key}[4] eq 'cert' && -f "${General::swroot}/ovpn/certs/$confighash{$key}[1].p12") {
			print <<END;
				<td class="text-center">
					<form method='post' name='frm${key}c'>
						<input type='image' name='@{[ _('Download PKCS12 File') ]}' src='/images/media-floppy.png'
							alt='@{[ _('Download PKCS12 File') ]}' title='@{[ _('Download PKCS12 File') ]}' />
						<input type='hidden' name='ACTION' value='@{[ _('Download PKCS12 File') ]}' />
						<input type='hidden' name='KEY' value='$key' />
					</form>
				</td>
END

		} elsif ($confighash{$key}[4] eq 'cert') {
			print <<END;
				<td class="text-center">
					<form method='post' name='frm${key}c'>
						<input type='image' name='@{[ _('Download File') ]}' src='/images/media-floppy.png'
							alt='@{[ _('Download File') ]}' title='@{[ _('Download File') ]}' />
						<input type='hidden' name='ACTION' value='@{[ _('Download File') ]}' />
						<input type='hidden' name='KEY' value='$key' />
					</form>
				</td>
END
		} else {
			print "<td></td>";
		}

		if ($status eq 'on') {
			$gif = 'on.gif';
		} else {
			$gif = 'off.gif';
		}

		print <<END;
			<td class="text-center">
				<form method='post' name='frm${key}d'>
					<input type='image' name='@{[ _('Enable or Disable') ]}' src='/images/$gif'
						alt='@{[ _('Enable or Disable') ]}' title='@{[ _('Enable or Disable') ]}' />
					<input type='hidden' name='ACTION' value='@{[ _('Enable or Disable') ]}' />
					<input type='hidden' name='KEY' value='$key' />
				</form>
			</td>

			<td class="text-center">
				<form method='post' name='frm${key}e'>
					<input type='hidden' name='ACTION' value='@{[ _('Edit') ]}' />
					<input type='image' name='@{[ _('Edit') ]}' src='/images/edit.gif'
						alt='@{[ _('Edit') ]}' title='@{[ _('Edit') ]}' />
					<input type='hidden' name='KEY' value='$key' />
				</form>
			</td>

			<td class="text-center">
				<form method='post' name='frm${key}f'>
					<input type='hidden' name='ACTION' value='@{[ _('Remove') ]}' />
					<input type='image'  name='@{[ _('Remove') ]}' src='/images/delete.gif'
						alt='@{[ _('Remove') ]}' title='@{[ _('Remove') ]}' />
					<input type='hidden' name='KEY' value='$key' />
				</form>
			</td>
		</tr>
END

	}
	print"</table>";

	# Show controls
    print <<END;
		<table class="form">
			<tr class="action">
				<td>
					<form method='post'>
						<input type='submit' name='ACTION' value='@{[ _('Add') ]}' />
						<input type='submit' name='ACTION' value='@{[ _('OpenVPN Connection Statistics') ]}' />
					</form>
				</td>
			</tr>
		</table>
END

	&Header::closebox();

    # CA/key listing
    &Header::openbox('100%', 'LEFT', _('Certificate Authorities and -Keys'));
    print <<END;
    <table width='100%' cellspacing='1' cellpadding='0' class='tbl'>
    <tr>
		<th width='25%' class='boldbase' align='center'><b>@{[ _('Name') ]}</b></th>
		<th width='65%' class='boldbase' align='center'><b>@{[ _('Subject') ]}</b></th>
		<th width='10%' class='boldbase' colspan='3' align='center'><b>@{[ _('Action') ]}</b></th>
    </tr>
END
    ;
    my $col1="bgcolor='$Header::color{'color22'}'";
    my $col2="bgcolor='$Header::color{'color20'}'";
    # DH parameter line
    my $col3="bgcolor='$Header::color{'color22'}'";
    # ta.key line
    my $col4="bgcolor='$Header::color{'color20'}'";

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

		print <<END;
		<tr>
			<td class='base' $col1>@{[ _('Root Certificate') ]}</td>
			<td class='base' $col1>$casubject</td>
			<form method='post' name='frmrootcrta'><td width='3%' align='center' $col1>
			<input type='hidden' name='ACTION' value='@{[ _('Show Root Certificate') ]}' />
			<input type='image' name='@{[ _('Edit') ]}' src='/images/info.gif' alt='@{[ _('Show Root Certificate') ]}' title='@{[ _('Show Root Certificate') ]}' width='20' height='20' border='0' />
			</form>
			<form method='post' name='frmrootcrtb'><td width='3%' align='center' $col1>
			<input type='image' name='@{[ _('Download Root Certificate') ]}' src='/images/media-floppy.png' alt='@{[ _('Download Root Certificate') ]}' title='@{[ _('Download Root Certificate') ]}' border='0' />
			<input type='hidden' name='ACTION' value='@{[ _('Download Root Certificate') ]}' />
			</form>
			<td width='4%' $col1>&nbsp;</td>
		</tr>
END
		;
    } else {
		# display rootcert generation buttons
		print <<END;
		<tr>
			<td class='base' $col1>@{[ _('Root Certificate:') ]}</td>
			<td class='base' $col1>@{[ _('<b>Not</b> present') ]}</td>
			<td colspan='3' $col1>&nbsp;</td>
		</tr>
END
		;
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

		print <<END;
		<tr>
			<td class='base' $col2>@{[ _('Host Certificate') ]}</td>
			<td class='base' $col2>$hostsubject</td>
			<form method='post' name='frmhostcrta'><td width='3%' align='center' $col2>
			<input type='hidden' name='ACTION' value='@{[ _('Show Host Certificate') ]}' />
			<input type='image' name='@{[ _('Show Host Certificate') ]}' src='/images/info.gif' alt='@{[ _('Show Host Certificate') ]}' title='@{[ _('Show Host Certificate') ]}' width='20' height='20' border='0' />
			</form>
			<form method='post' name='frmhostcrtb'><td width='3%' align='center' $col2>
			<input type='image' name="@{[ _('Download Host Certificate') ]}" src='/images/media-floppy.png' alt="@{[ _('Download Host Certificate') ]}" title="@{[ _('Download Host Certificate') ]}" border='0' />
			<input type='hidden' name='ACTION' value="@{[ _('Download Host Certificate') ]}" />
			</td></form>
			<td width='4%' $col2>&nbsp;</td>
		</tr>
END
		;
    } else {
		# Nothing
		print <<END;
		<tr>
			<td width='25%' class='base' $col2>@{[ _('Host Certificate:') ]}</td>
			<td class='base' $col2>@{[ _('<b>Not</b> present') ]}</td>
			</td><td colspan='3' $col2>&nbsp;</td>
		</tr>
END
		;
    }

    # Adding ta.key to chart
    if (-f "${General::swroot}/ovpn/certs/ta.key") {
		open(FILE, "${General::swroot}/ovpn/certs/ta.key");
		my @tasubject = <FILE>;
		close(FILE);

		my $tasubject;
		foreach my $line (@tasubject) {
			if($line =~ /# (.*)[\n]/) {
				$tasubject    = $1;

				last;
			}
		}

		print <<END;

		<tr>
			<td class='base' $col4>@{[ _('TLS Authentication Key') ]}</td>
			<td class='base' $col4>$tasubject</td>
			<form method='post' name='frmtakey'><td width='3%' align='center' $col4>
			<input type='hidden' name='ACTION' value='@{[ _('Show tls-auth Key') ]}' />
			<input type='image' name='@{[ _('Edit') ]}' src='/images/info.gif' alt='@{[ _('Show tls-auth Key') ]}' title='@{[ _('Show tls-auth Key') ]}' width='20' height='20' border='0' />
			</form>
			<form method='post' name='frmtakey'><td width='3%' align='center' $col4>
			<input type='image' name='@{[ _('Download tls-auth Key') ]}' src='/images/media-floppy.png' alt='@{[ _('Download tls-auth Key') ]}' title='@{[ _('Download tls-auth Key') ]}' border='0' />
			<input type='hidden' name='ACTION' value='@{[ _('Download tls-auth Key') ]}' />
			</form>
			<td width='4%' $col4>&nbsp;</td>
		</tr>
END
		;
    } else {
		# Nothing
		print <<END;
		<tr>
			<td width='25%' class='base' $col4>@{[ _('TLS Authentication Key:') ]}</td>
			<td class='base' $col4>@{[ _('<b>Not</b> present') ]}</td>
			<td colspan='3' $col4>&nbsp;</td>
		</tr>
END
		;
    }

    if (! -f "${General::swroot}/ovpn/ca/cacert.pem") {
        print "<tr><td colspan='5' align='center'><form method='post'>";
		print "<input type='submit' name='ACTION' value='@{[ _('Generate Root/Host Certificates') ]}' />";
        print "</form></td></tr>\n";
    }

    if (keys %cahash > 0) {
		foreach my $key (keys %cahash) {
			if (($key + 1) % 2) {
				print "<tr bgcolor='$Header::color{'color20'}'>\n";
			} else {
				print "<tr bgcolor='$Header::color{'color22'}'>\n";
			}
			print "<td class='base'>$cahash{$key}[0]</td>\n";
			print "<td class='base'>$cahash{$key}[1]</td>\n";
			print <<END;
			<form method='post' name='cafrm${key}a'><td align='center'>
				<input type='image' name='@{[ _('Show CA Certificate') ]}' src='/images/info.gif' alt='@{[ _('Show CA Certificate') ]}' title='@{[ _('Show CA Certificate') ]}' border='0' />
				<input type='hidden' name='ACTION' value='@{[ _('Show CA Certificate') ]}' />
				<input type='hidden' name='KEY' value='$key' />
			</td></form>
			<form method='post' name='cafrm${key}b'><td align='center'>
				<input type='image' name='@{[ _('Download CA Certificate') ]}' src='/images/media-floppy.png' alt='@{[ _('Download CA Certificate') ]}' title='@{[ _('Download CA Certificate') ]}' border='0' />
				<input type='hidden' name='ACTION' value='@{[ _('Download CA Certificate') ]}' />
				<input type='hidden' name='KEY' value='$key' />
			</td></form>
			<form method='post' name='cafrm${key}c'><td align='center'>
				<input type='hidden' name='ACTION' value='@{[ _('Remove CA Certificate') ]}' />
				<input type='image'  name='@{[ _('Remove CA Certificate') ]}' src='/images/delete.gif' alt='@{[ _('Remove CA Certificate') ]}' title='@{[ _('Remove CA Certificate') ]}' width='20' height='20' border='0' />
				<input type='hidden' name='KEY' value='$key' />
			</td></form></tr>
END
			;
		}
    }

    print "</table>";

    # If the file contains entries, print Key to action icons
    if ( -f "${General::swroot}/ovpn/ca/cacert.pem") {
		print <<END;
		<table>
		<tr>
			<td class='boldbase'>&nbsp; <b>@{[ _('Legend:') ]}</b></td>
			<td>&nbsp; &nbsp; <img src='/images/info.gif' alt='@{[ _('Show File') ]}' /></td>
			<td class='base'>@{[ _('Show File') ]}</td>
			<td>&nbsp; &nbsp; <img src='/images/media-floppy.png' alt='@{[ _('Download File') ]}' /></td>
			<td class='base'>@{[ _('Download File') ]}</td>
		</tr>
		</table>
END
		;
    }

	print <<END

	<br><hr><br>

	<form method='post' enctype='multipart/form-data'>
		<table border='0' width='100%'>
			<tr>
				<td colspan='4'><b>@{[ _('Upload CA Certificate') ]}</b></td>
			</tr>

			<tr>
				<td width='10%'>@{[ _('CA Name:') ]}</td>
				<td width='30%'><input type='text' name='CA_NAME' value='$cgiparams{'CA_NAME'}' size='15' align='left'></td>
				<td width='30%'><input type='file' name='FH' size='25'>
				<td width='30%'align='right'><input type='submit' name='ACTION' value='@{[ _('Upload CA Certificate') ]}'></td>
			</tr>

			<tr>
				<td colspan='3'>&nbsp;</td>
				<td align='right'><input type='submit' name='ACTION' value='@{[ _('Show Certificate Revocation List') ]}' /></td>
			</tr>
		</table>
	</form>

	<br><hr>
END
	;

    if ($vpnsettings{'ENABLED'} eq "yes") {
		print "<div align='center'><form method='post'><input type='submit' name='ACTION' value='@{[ _('Remove x509') ]}' disabled='disabled' /></div></form>\n";
    } else {
		print "<div align='center'><form method='post'><input type='submit' name='ACTION' value='@{[ _('Remove x509') ]}' /></div></form>\n";
    }
	&Header::closebox();
END
	;

&Header::closepage();

