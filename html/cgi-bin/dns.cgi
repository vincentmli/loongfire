#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2005-2025  IPFire Team  <info@ipfire.org>                     #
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
use IO::Socket;

# enable only the following on debugging purpose
#use warnings;
#use CGI::Carp 'fatalsToBrowser';

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/location-functions.pl";
require "${General::swroot}/ids-functions.pl";
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";

use UI::Form;
use UI::Table;
use UI::Validate;

my %cgiparams=();
my $errormessage = '';

# Config file which stores the DNS settings.
my $settings_file = "${General::swroot}/dns/settings";

# File which stores the configured DNS-Servers.
my $servers_file = "${General::swroot}/dns/servers";

# Create files if the does not exist.
unless (-f $settings_file) { &General::touch($settings_file) };
unless (-f $servers_file) { &General::touch($servers_file) };

# File which stores the ISP assigned DNS servers.
my @ISP_nameserver_files = ( "/var/run/dns1", "/var/run/dns2" );

# File which contains the ca-certificates.
my $ca_certs_file = "/etc/ssl/certs/ca-bundle.crt";

# Server which is used, to determine if the whole DNS system works properly.
my $dns_test_server = "ping.ipfire.org";

my $check_servers;

# Set if the general settings have been rejected
my $settings_rejected = 0;

my %mainsettings = ();
&General::readhash("${General::swroot}/main/settings", \%mainsettings);

&Header::showhttpheaders();
&Header::getcgihash(\%cgiparams);

# The rules to check the general settings
my $settings_rules = {
	"PROTO" => { type => "one_of", choices => [ "UDP", "TLS", "TCP" ], required => 1, message => _('Invalid Input') },
};

# The rules to check a DNS server (the last error is shown)
my $server_rules = [
	"NAMESERVER"   => { type => "ip_address", required => 1, empty_message => _('No IP address given.'),
		message => "@{[ _('Invalid IP Address:') ]} %s" },
	"TLS_HOSTNAME" => { type => "fqdn",
		message => "@{[ _('Invalid IP Address or Hostname:') ]} %s" },

	# Commas and line breaks would break the configuration file
	"REMARK"       => { type => "pattern", pattern => qr/[^,\r\n]*/, message => _('Invalid characters in remark.') },
];

##
# Save general settings.
#
if ($cgiparams{'GENERAL'} eq _('Save')) {
	# Prevent form name from been stored in conf file.
	delete $cgiparams{'GENERAL'};

	# Add value for non-checked checkbox.
	if ($cgiparams{'USE_ISP_NAMESERVERS'} ne "on") {
		$cgiparams{'USE_ISP_NAMESERVERS'} = "off";
	}

	# Add value for non-checked checkbox.
	if ($cgiparams{'ENABLE_SAFE_SEARCH'} ne "on") {
		$cgiparams{'ENABLE_SAFE_SEARCH'} = "off";
	}

	if ($cgiparams{'ENABLE_SAFE_SEARCH_YOUTUBE'} ne "on") {
		$cgiparams{'ENABLE_SAFE_SEARCH_YOUTUBE'} = "off";
	}

	# Check if a valid protocol has been selected.
	if (my @errors = &UI::Validate::check(\%cgiparams, $settings_rules)) {
		$errormessage = $errors[0];
	}

	# Check if using ISP nameservers and TLS is enabled at the same time.
	if (($cgiparams{'USE_ISP_NAMESERVERS'} eq "on") && ($cgiparams{'PROTO'} eq "TLS")) {
		$errormessage = _('ISP-assigned DNS servers and TLS cannot be used at the same time.');
		&UI::Validate::mark("USE_ISP_NAMESERVERS", "PROTO");
	}

	# All enabled servers need a hostname to be used with TLS
	if ((!$errormessage) && ($cgiparams{'PROTO'} eq "TLS")) {
		my %dns_servers = ();
		&General::readhasharray($servers_file, \%dns_servers);

		foreach my $id (sort { $a <=> $b } keys %dns_servers) {
			if (($dns_servers{$id}[2] eq "enabled") && ($dns_servers{$id}[1] eq "")) {
				$errormessage = "@{[ _('No TLS hostname given.') ]} " . &Header::escape($dns_servers{$id}[0]);
				last;
			}
		}
	}

	# Check if there was an error.
	if ($errormessage) {
		$settings_rejected = 1;
	} else {

		# Store settings into settings file.
		&General::writehash("$settings_file", \%cgiparams);

		# Call function to handle unbound restart, etc.
		&_handle_unbound_and_more()
	}
}

###
# Check if the ID belongs to an existing entry.
#
if (($cgiparams{'SERVERS'} eq _('Update')) || ($cgiparams{'SERVERS'} eq _('Edit'))
		|| ($cgiparams{'SERVERS'} eq _('Enable or Disable')) || ($cgiparams{'SERVERS'} eq _('Remove'))) {
	my %dns_servers = ();

	# Read-in configfile.
	&General::readhasharray($servers_file, \%dns_servers);

	unless (&General::is_number($cgiparams{'ID'}) && (exists $dns_servers{$cgiparams{'ID'}})) {
		$errormessage = _('Invalid Input');
		$cgiparams{'SERVERS'} = '';
	}
}

###
# Add / Edit entries.
#
if (($cgiparams{'SERVERS'} eq _('Save')) || ($cgiparams{'SERVERS'} eq _('Update'))) {
	# Hash to store the generic DNS settings.
	my %settings = ();

	# Read-in generic settings.
	&General::readhash("$settings_file", \%settings);

	my @errors = &UI::Validate::check(\%cgiparams, $server_rules);

	# Show the last error
	$errormessage = $errors[-1] if (@errors);

	# Check if a TLS is enabled and no TLS_HOSTNAME has benn specified.
	if ($settings{'PROTO'} eq "TLS") {
		unless ($cgiparams{"TLS_HOSTNAME"}) {
			$errormessage = _('No TLS hostname given.');
			&UI::Validate::mark("TLS_HOSTNAME");
		}
	}

	# Go further if there was no error.
	if ( ! $errormessage) {
		my %dns_servers = ();
		my $id;
		my $status;

		# Read-in configfile.
		&General::readhasharray($servers_file, \%dns_servers);

		# Check if we should edit an existing entry and got an ID.
		if (($cgiparams{'SERVERS'} eq _('Update')) && ($cgiparams{'ID'})) {
			# Assin the provided id.
			$id = $cgiparams{'ID'};

			# Undef the given ID.
			undef($cgiparams{'ID'});

			# Grab the configured status of the corresponding entry.
			$status = $dns_servers{$id}[2];
		} else {
			# Each newly added entry automatically should be enabled.
			$status = "enabled";

			# Generate the ID for the new entry.
			#
			# Sort the keys by their ID and store them in an array.
			my @keys = sort { $a <=> $b } keys %dns_servers;

			# Reverse the key array.
			my @reversed = reverse(@keys);

			# Obtain the last used id.
			my $last_id = @reversed[0];

			# Increase the last id by one and use it as id for the new entry.
			$id = ++$last_id;

			# The first allowed id is 3 to keep space for
			# possible ISP assigned DNS servers.
			if ($id <= "2") {
				$id = "3";
			}
		}

		# Add/Modify the entry to/in the dns_servers hash.
		$dns_servers{$id} = ["$cgiparams{'NAMESERVER'}", "$cgiparams{'TLS_HOSTNAME'}", "$status", "$cgiparams{'REMARK'}"];

		# Write the changed hash to the config file.
		&General::writehasharray($servers_file, \%dns_servers);

		# Call function to handle unbound restart, etc.
		&_handle_unbound_and_more();
	} else {
		# Switch back to previous mode.
		$cgiparams{'SERVERS'} = $cgiparams{'MODE'};
	}
###
# Toggle enable / disable.
#
} elsif ($cgiparams{'SERVERS'} eq _('Enable or Disable')) {
	my %dns_servers = ();

	# Only go further, if an ID has been passed.
	if ($cgiparams{'ID'}) {
		# Assign the given ID.
		my $id = $cgiparams{'ID'};

		# Undef the given ID.
		undef($cgiparams{'ID'});

		# Read-in configfile.
		&General::readhasharray($servers_file, \%dns_servers);

		# Grab the configured status of the corresponding entry.
		my $status = $dns_servers{$id}[2];

		# Switch the status.
		if ($status eq "disabled") {
			$status = "enabled";
		} else {
			$status = "disabled";
		}

		# Modify the status of the existing entry.
		$dns_servers{$id} = ["$dns_servers{$id}[0]", "$dns_servers{$id}[1]", "$status", "$dns_servers{$id}[3]"];

		# Write the changed hash back to the config file.
		&General::writehasharray($servers_file, \%dns_servers);

		# Call function to handle unbound restart, etc.
		&_handle_unbound_and_more();
	}

## Remove entry from DNS servers list.
#
} elsif ($cgiparams{'SERVERS'} eq _('Remove')) {
	my %dns_servers = ();

	# Read-in configfile.
	&General::readhasharray($servers_file, \%dns_servers);

	# Drop entry from the hash.
	delete($dns_servers{$cgiparams{'ID'}});

	# Undef the given ID.
	undef($cgiparams{'ID'});

	# Write the changed hash to the config file.
	&General::writehasharray($servers_file, \%dns_servers);

	# Call function to handle unbound restart, etc.
	&_handle_unbound_and_more();

## Handle request to check the servers.
#
} elsif ($cgiparams{'SERVERS'} eq _('Check DNS Servers')) {
	$check_servers = 1;
}

# Hash to store the generic DNS settings.
my %settings = ();
$settings{"ENABLE_SAFE_SEARCH_YOUTUBE"} = "on";

# Read-in general DNS settings.
&General::readhash("$settings_file", \%settings);

# Show what has been entered if it has been rejected
%settings = %cgiparams if ($settings_rejected);

# Hash which contains the configured DNS servers.
my %dns_servers = ();

# Read-in config file.
&General::readhasharray("$servers_file", \%dns_servers);

&Header::openpage(_('Domain Name System'), 1, '');


###
# Error messages layout.
#
&Header::errorbox($errormessage);

# Handle if a nameserver should be added or edited.
if (($cgiparams{'SERVERS'} eq _('Add')) || ($cgiparams{'SERVERS'} eq _('Edit'))) {
	# Display the sub page.
	&show_add_edit_nameserver();

	# Close webpage.
	&Header::closepage();

	# Finished here for the moment.
	exit(0);
}

$cgiparams{'GENERAL'} = '';
$cgiparams{'SERVERS'} = '';
$cgiparams{'NAMESERVER'} = '';
$cgiparams{'TLS_HOSTNAME'} = '';
$cgiparams{'REMARK'} ='';

# Display nameserver and configuration sections.
&show_nameservers();
&show_general_dns_configuration();

&Header::closepage();

###
# General DNS-Servers sektion.
#
sub show_general_dns_configuration () {
	&Header::openbox('100%', 'center', _('DNS Configuration'));

	my $form = UI::Form->new(values => \%settings, rules => $settings_rules);

	$form->checkbox("USE_ISP_NAMESERVERS", _('Use ISP-Assigned DNS Servers'));
	$form->select("PROTO", _('Protocol for DNS Queries'), options => [ "UDP", "TLS", "TCP" ]);
	$form->checkbox("ENABLE_SAFE_SEARCH", _('Enable Safe Search'));
	$form->checkbox("ENABLE_SAFE_SEARCH_YOUTUBE", undef,
		label_html => "&raquo; " . &Header::escape(_('Include YouTube in Safe Search')));

	$form->submit(_('Save'), name => "GENERAL");

	print $form->render();

	&Header::closebox();
}

###
# Section to display the configured and used DNS servers.
#
sub show_nameservers () {
	&Header::openbox('100%', 'center', _('DNS Servers'));

	my $dns_status_string;
	my $dns_status_class;
	my $dns_working;

	# Test if the DNS system is working.
	#
	# Simple send a request to unbound and check if it can resolve the
	# DNS test server.
	my $dns_status_ret = &check_nameserver("127.0.0.1", "$dns_test_server", "UDP", undef, "+timeout=5", "+retry=0");

	if ($dns_status_ret eq "2") {
		$dns_status_string = _('Working');
		$dns_status_class = "has-text-success";
		$dns_working = 1;
	} else {
		$dns_status_string = _('Broken', 'DNS');
		$dns_status_class = "has-text-danger";
	}

	# Show if we are running in recursor mode
	if (scalar %dns_servers == 0) {
		$dns_status_string .= " - @{[ _('Recursor Mode') ]}";
	}

	print <<END;
		<p>
			<strong>@{[ _('Status:') ]}</strong>
			<strong class='$dns_status_class'>@{[ &Header::escape($dns_status_string) ]}</strong>
		</p>
END

	# Check the usage of ISP assigned nameservers is enabled.
	my $id = 1;

	# Loop through the array which stores the files.
	foreach my $file (@ISP_nameserver_files) {
		# Grab the address of the nameserver.
		my $address = &Network::grab_address_from_file($file);

		# Check if we got an address.
		if ($address) {
			# Add the address to the hash of nameservers.
			$dns_servers{$id} = [ "$address", "none",
				($settings{'USE_ISP_NAMESERVERS'} eq "on") ? "enabled" : "disabled",
				_('ISP-Assigned DNS Server') ];

			# Increase id by one.
			$id++;
		}
	}

	# Check some DNS servers have been configured. In this case
	# the hash contains at least one key.
	if (keys %dns_servers) {
		# Sort the keys by their ID and store them in an array.
		my @keys = sort { $a <=> $b } keys %dns_servers;

		my @columns = (
			{ title => _('Nameserver'), align => "center", html => 1 },
			{ title => _('Country'),    align => "center", html => 1 },
			{ title => _('rDNS'),       align => "center" },
			{ title => _('Remark'),     align => "center" },
		);

		# Check if the status should be displayed.
		if ($check_servers) {
			push(@columns, { title => _('Status'), class => "status", html => 1 });
		}

		my $table = UI::Table->new(columns => \@columns);

		# Loop through all entries of the array/hash.
		foreach my $id (@keys) {
			# Assign data array positions to some nice variable names.
			my $nameserver = $dns_servers{$id}[0];
			my $tls_hostname = $dns_servers{$id}[1];
			my $enabled = $dns_servers{$id}[2];
			my $remark = $dns_servers{$id}[3];

			my $toggle = '';

			if ($enabled eq 'enabled') {
				$toggle='off';
			} else {
				$toggle='on';
			}

			my $status;
			my $status_short;
			my $status_message;
			my $status_class;

			# Only grab the status if the nameserver is enabled.
			if (($check_servers) && ($enabled eq "enabled")) {
				$status = &check_nameserver("$nameserver", "ping.ipfire.org", "$settings{'PROTO'}", "$tls_hostname");
			}

			if (!defined $status) {
				$status_short = _('Disabled');

			# DNSSEC Not supported
			} elsif ($status eq 0) {
				$status_short = _('Broken', 'DNS');
				$status_message = _('DNSSEC Not supported');
				$status_class = "is-stopped";

			# DNSSEC Aware
			} elsif ($status eq 1) {
				$status_short = _('Not validating');
				$status_message = _('DNSSEC Aware');

			# DNSSEC Validating
			} elsif ($status eq 2) {
				$status_short = _('OK');
				$status_message = _('DNSSEC Validating');
				$status_class = "is-running";

			# Error
			} else {
				$status_short = _('Error');
				$status_message = $status;
				$status_class = "is-stopped";
			}

			# collect more information about name server (rDNS, country code)
			my $ccode = &Location::Functions::lookup_country_code($nameserver);
			my $flag_icon = &Location::Functions::get_flag_icon($ccode);

			my $rdns;

			# Only do the reverse lookup if the system is online.
			if ($dns_working) {
				my $iaddr = inet_aton($nameserver);
				$rdns = gethostbyaddr($iaddr, AF_INET);
			}

			if (!$rdns) { $rdns = _('Reverse Lookup Failed'); }

			my $nameserver_html = &Header::escape($nameserver);

			# Mark ISP name servers as disabled
			if ($id <= 2 && $enabled eq "disabled") {
				$nameserver_html = "<del>$nameserver_html</del>";
			}

			my @cells = (
				$nameserver_html,
				"<a href='country.cgi#@{[ &Header::escape($ccode) ]}'>" . &Header::icon($flag_icon, title => $ccode) . "</a>",
				$rdns,
				$remark,
			);

			# Display server status if requested.
			if ($check_servers) {
				push(@cells, {
					html  => "<abbr title='@{[ &Header::escape($status_message) ]}'>@{[ &Header::escape($status_short) ]}</abbr>",
					class => $status_class,
				});
			}

			my @actions = ();

			# Check if the id is greater than "2".
			#
			# Nameservers with an ID's of one or two are ISP assigned,
			# and we cannot perform any actions on them, so hide the tools for
			# them.
			if ($id > 2) {
				@actions = (
					{ field => "SERVERS", action => _('Enable or Disable'), image => ($enabled eq 'enabled') ? "on" : "off", hidden => { "ID" => $id, "ENABLE" => $toggle } },
					{ field => "SERVERS", action => _('Edit'),   image => "edit",   hidden => { "ID" => $id } },
					{ field => "SERVERS", action => _('Remove'), image => "remove", hidden => { "ID" => $id } },
				);
			}

			$table->add_row(\@cells, actions => \@actions);
		}

		print $table->render();
	}

	my $form = UI::Form->new();

	$form->submit(_('Add'), name => "SERVERS");

	# The servers can only be checked if there are any
	if (keys %dns_servers) {
		$form->submit(_('Check DNS Servers'), name => "SERVERS");
	}

	print $form->render();

	&Header::closebox();
}

###
# Section to display the add or edit subpage.
#
sub show_add_edit_nameserver() {
	my $buttontext = _('Save');

	# Store the mode
	my %hidden = (
		"MODE" => $cgiparams{'SERVERS'},
	);

	if ($cgiparams{'SERVERS'} eq _('Edit')) {
		&Header::openbox('100%', 'left', _('Edit an Existing Entry'));

		# Update button text for upate the existing entry.
		$buttontext = _('Update');

		# Send the ID
		$hidden{'ID'} = $cgiparams{'ID'};

		# Check if an ID has been given.
		# (but not after an error, then show what has been entered)
		if ($cgiparams{'ID'} && !$errormessage) {
			# Assign cgiparams values.
			$cgiparams{'NAMESERVER'} = $dns_servers{$cgiparams{'ID'}}[0];
			$cgiparams{'TLS_HOSTNAME'} = $dns_servers{$cgiparams{'ID'}}[1];
			$cgiparams{'REMARK'} = $dns_servers{$cgiparams{'ID'}}[3];
		}
	} else {
		&Header::openbox('100%', 'left', _('Add a New Entry'));
	}

	my $form = UI::Form->new(values => \%cgiparams, hidden => \%hidden, rules => $server_rules);

	$form->text("NAMESERVER", _('IP Address:'));

	# The TLS hostname is only required if the protocol is TLS
	$form->text("TLS_HOSTNAME", _('TLS Hostname:'), required => ($settings{'PROTO'} eq "TLS"));
	$form->text("REMARK", _('Remark:'), maxlength => 50);

	$form->submit($buttontext, name => "SERVERS");
	$form->submit(_('Back'), name => "SERVERS", formnovalidate => 1);

	print $form->render();

	&Header::closebox();
}

# Private function to handle the restart of unbound and more.
sub _handle_unbound_and_more () {
	# Reload DNS and restart the workers, as they only read the
	# forwarders when they start
	&General::system_background("/usr/local/bin/dnsctrl", "force-reload");

	# Check if the IDS is running.
	if(&IDS::ids_is_running()) {
		# Re-generate the file which contains the DNS Server
		# details.
		&IDS::generate_dns_servers_file();

		# Call suricatactrl to perform a reload.
		&IDS::call_suricatactrl("restart");
	}
}

# Check if the system is online (RED is connected).
sub red_is_active () {
	# Check if the "active" file is present.
	if ( -f "${General::swroot}/red/active") {
		# Return "1" - True.
		return 1;
	} else {
		# Return nothing - False.
		return;
	}
}

# Function to check a given nameserver against propper work.
sub check_nameserver($$$$$) {
	my ($nameserver, $record, $proto, $tls_hostname, @args) = @_;

	# Check if the system is online.
	unless (&red_is_active()) {
		return _('The system is offline.');
	}

	# Default values.
	my @command = ("kdig", "+dnssec",
		"+bufsize=1232", @args);

	# Handle different protols.
	if ($proto eq "TCP") {
		# Add TCP switch to the command.
		push(@command, "+tcp");

	} elsif($proto eq "TLS") {
		# Add TLS switch to the command and provide the
		# path to our file which contains the ca certs.
		push(@command, "+tls-ca=$ca_certs_file");

		# Check if a TLS hostname has been provided.
		if ($tls_hostname) {
			# Add TLS hostname to the command.
			push(@command, "+tls-hostname=$tls_hostname");
		} else {
			return _('No TLS hostname given.');
		}
	}

	# Add record to the command array.
	push(@command, "$record");

	# Add nameserver to the command array.
	push(@command, "\@$nameserver");

	# Execute the command and collect STDOUT and STDERR.
	my @output = &General::system_output(@command);
        my $output = join("", @output);

	my $status = 0;

	if ($output =~ m/status: (\w+)/) {
		$status = ($1 eq "NOERROR");

		if (!$status) {
			return -1;
		}
	} else {
		my $warning;

		while ($output =~ m/WARNING: (.*)/g) {
			# Add the current grabbed warning to the warning string.
			$warning .= "$1\; ";
		}

		# Return the warning string, if we grabbed at least one.
		if ($warning) {
			return $warning;
		}
	}

	my @flags = ();
	if ($output =~ m/Flags: (.*);/) {
		@flags = split(/ /, $1);
	}

	my $aware = ($output =~ m/RRSIG/);
	my $validating = (grep(/ad;/, @flags));

	return $aware + $validating;
}
