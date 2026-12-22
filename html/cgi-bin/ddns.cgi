#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2007-2014  IPFire Team  <info@ipfire.org>                     #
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
use JSON::PP;

# enable only the following on debugging purpose
#use warnings;
#use CGI::Carp 'fatalsToBrowser';

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";
require "${General::swroot}/http-client-functions.pl";

use UI::Form;
use UI::Table;
use UI::Validate;

my %mainsettings = ();
&General::readhash("${General::swroot}/main/settings", \%mainsettings);

# Config file for basic configuration.
my $settingsfile = "${General::swroot}/ddns/settings";

# Config file to store the configured ddns providers.
my $datafile = "${General::swroot}/ddns/config";

# Call the ddnsctrl helper binary to perform the update.
my @ddnsprog = ("/usr/local/bin/ddnsctrl", "update-all");

my %settings=();
my $errormessage = '';

# Set if the general settings have been rejected
my $settings_rejected = 0;

# DDNS General settings.
$settings{'BEHINDROUTER'} = 'RED_IP';

# Account settings.
$settings{'HOSTNAME'} = '';
$settings{'DOMAIN'} = '';
$settings{'LOGIN'} = '';
$settings{'PASSWORD'} = '';
$settings{'TOKEN'} = '';
$settings{'ENABLED'} = '';
$settings{'PROXY'} = '';
$settings{'SERVICE'} = '';
$settings{'SERVER'} = '';

$settings{'ACTION'} = '';

# Get all supported ddns providers.
my @providers = &GetProviders("all");

# Get provider which support a token based authentication mechanism.
my @token_provider = &GetProviders("token-providers");

# The rules to check the general settings
my $settings_rules = {
	"BEHINDROUTER" => { type => "one_of", choices => [ "RED_IP", "FETCH_IP" ], message => _('Invalid Input') },
};

# The rules to check an account (the last error is shown)
my $account_rules = [
	"HOSTNAME" => { type => "domainname", required => 1, empty_message => _('Hostname not set.'),
		message => _('Invalid domain name.') },
	"SERVICE"  => { type => "one_of", choices => \@providers, required => 1, message => _('Invalid Input') },

	# The server is only used by nsupdate, and is optional
	"SERVER"   => { type => "ip_address_or_fqdn", message => _('Invalid server.'),
		when => sub { $_[0]->{'SERVICE'} eq "nsupdate" } },

	# Commas and line breaks would break the configuration files
	(map { $_ => { type => "pattern", pattern => qr/[^,\r\n]*/, message => _('Invalid Input') } }
		("LOGIN", "PASSWORD", "TOKEN", "PROXY", "WILDCARDS")),
];

# Hook to regenerate the configuration files, if cgi got called from command line.
if ($ENV{"REMOTE_ADDR"} eq "") {
	&GenerateDDNSConfigFile();
	exit(0);
}

&Header::showhttpheaders();

#Get GUI values
&Header::getcgihash(\%settings);

# Read configuration file.
-e $datafile or die "Unable to open $datafile.";
my @current = &General::read_file($datafile, { keep_newlines => 1 });

#
# Validate General Settings.
#
if ($settings{'ACTION'} eq _('Save')) {
	if (my @errors = &UI::Validate::check(\%settings, $settings_rules)) {
		$errormessage = $errors[0];
		$settings{'ACTION'} = '';
		$settings_rejected = 1;
	}
}

#
# Validate the ID of an existing account.
#
if (($settings{'ACTION'} eq _('Enable or Disable')) || ($settings{'ACTION'} eq _('Update'))
		|| ($settings{'ACTION'} eq _('Remove')) || ($settings{'ACTION'} eq _('Edit'))) {
	unless (&General::is_number($settings{'ID'}) && ($settings{'ID'} < scalar(@current))) {
		$errormessage = _('Invalid Input');
		$settings{'ACTION'} = '';
	}
}

#
# Validate the new state of a toggled account.
#
if ($settings{'ACTION'} eq _('Enable or Disable')) {
	unless (&General::is_one_of($settings{'ENABLED'}, "on", "off")) {
		$errormessage = _('Invalid Input');
		$settings{'ACTION'} = '';
	}
}

#
# Save General Settings.
#
if ($settings{'ACTION'} eq _('Save')) {
	my @lines = ();

	# Check if BEHINDROUTER has been configured.
	if ($settings{'BEHINDROUTER'} ne '') {
		push(@lines, "BEHINDROUTER=$settings{'BEHINDROUTER'}\n");
	}

	# Write /var/ipfire/ddns/settings.
	&General::write_file($settingsfile, @lines) or die "Unable to open $settingsfile.";

	# Update ddns config file.
	&GenerateDDNSConfigFile();
}

#
# Toggle enable/disable field.  Field is in second position
#
if ($settings{'ACTION'} eq _('Enable or Disable')) {
	my @lines = ();
	my @temp;
	my $id = 0;

	# Read file line by line.
	foreach my $line (@current) {
		# Remove newlines.
		chomp($line);

		if ($settings{'ID'} eq $id) {
			# Splitt lines (splitting element is a single ",") and save values into temp array.
			@temp = split(/\,/,$line);

			# Check if we want to toggle ENABLED or WILDCARDS.
			if ($settings{'ENABLED'} ne '') {
				# Update ENABLED.
				$temp[7] = $settings{'ENABLED'};

				push(@lines, join(",", @temp) . "\n");
			}
		} else {
			# Keep unmodified line.
			push(@lines, "$line\n");
		}

		# Increase $id.
		$id++;
	}
	undef $settings{'ID'};

	# Write /var/ipfire/ddns/config.
	&General::write_file($datafile, @lines) or die "Unable to open $datafile.";

	# Write out logging notice.
	&General::log(_('Dynamic DNS Hostname Modified'));

	# Update ddns config file.
	&GenerateDDNSConfigFile();
}

#
# Add new accounts, or edit existing ones.
#
if (($settings{'ACTION'} eq _('Add')) || ($settings{'ACTION'} eq _('Update'))) {
	# The server is only used by nsupdate
	$settings{'SERVER'} = '' if ($settings{'SERVICE'} ne "nsupdate");

	# Check if the choosen provider supports token based authentication.
	if (&General::is_one_of($settings{'SERVICE'}, @token_provider)) {
		# Check if a token has been given.
		unless ($settings{'TOKEN'}) {
			$errormessage = _('No Token has been given.');
			&UI::Validate::mark("TOKEN");
		}

		# Automatically set the username to token.
		$settings{'LOGIN'} = "token";

	# A provider without token support has been choosen.
	} else {
		# Check if a username has been sent.
		if ($settings{'LOGIN'} eq '') {
			$errormessage = _('Username not set.');
			&UI::Validate::mark("LOGIN");
		}

		# Check if a password has been typed in.
		# freedns.afraid.org does not require this field.
		if (($settings{'PASSWORD'} eq '') && ($settings{'SERVICE'} ne 'freedns.afraid.org') && ($settings{'SERVICE'} ne 'regfish.com')) {
			$errormessage = _('Password not set.');
			&UI::Validate::mark("PASSWORD");
		}
	}

	# Wildcards (*.example.org) are allowed for all providers, Namecheap also calls
	# the domain itself "@". The rest has to be a valid domain name.
	my %account = %settings;

	$account{'HOSTNAME'} =~ s/^\@\.// if ($settings{'SERVICE'} eq "namecheap.com");
	$account{'HOSTNAME'} =~ s/^\*\.//;

	# Check the fields after the username has been set for providers with tokens
	my @errors = &UI::Validate::check(\%account, $account_rules);

	# Show the last error
	$errormessage = $errors[-1] if (@errors);

	# Go furter if there was no error.
	if (!$errormessage) {
		# Splitt hostname field into 2 parts for storrage.
		my($hostname, $domain) = split(/\./, $settings{'HOSTNAME'}, 2);

		# Handle enabled checkbox. When the checkbox is selected a "on" will be returned,
		# if the checkbox is not checked nothing is returned in this case we set the value to "off".
		if ($settings{'ENABLED'} ne 'on') {
			$settings{'ENABLED'} = 'off';
		}

		# Handle token provider.
		if(&General::is_one_of($settings{'SERVICE'}, @token_provider)) {
			# Clear username and password if they contain values.
			undef($settings{'LOGIN'});
			undef($settings{'PASSWORD'});

			# Assign the token as a password for saving.
			$settings{'PASSWORD'} = $settings{'TOKEN'};
		}

		# Handle adding new accounts.
		if ($settings{'ACTION'} eq _('Add')) {
			# Add account data to /var/ipfire/ddns/config.
			&General::append_file($datafile, "$settings{'SERVICE'},$hostname,$domain,$settings{'PROXY'},$settings{'WILDCARDS'},$settings{'LOGIN'},$settings{'PASSWORD'},$settings{'ENABLED'},$settings{'SERVER'}\n")
				or die "Unable to open $datafile.";

			# Write out notice to logfile.
			&General::log(_('Dynamic DNS Hostname Added'));

		# Handle account edditing.
		} elsif ($settings{'ACTION'} eq _('Update')) {
			my @lines = ();
			my $id = 0;

			# Read file line by line.
			foreach my $line (@current) {
				if ($settings{'ID'} eq $id) {
					push(@lines, "$settings{'SERVICE'},$hostname,$domain,$settings{'PROXY'},$settings{'WILDCARDS'},$settings{'LOGIN'},$settings{'PASSWORD'},$settings{'ENABLED'},$settings{'SERVER'}\n");
				} else {
					push(@lines, $line);
				}

				# Increase $id.
				$id++;
			}

			# Write /var/ipfire/ddns/config.
			&General::write_file($datafile, @lines) or die "Unable to open $datafile.";

			# Write out notice to logfile.
			&General::log(_('Dynamic DNS Hostname Modified'));
		}
		# Clear settings hash.
		%settings = '';

		# Update ddns config file.
		&GenerateDDNSConfigFile();
	}
}

#
# Remove existing accounts.
#
if ($settings{'ACTION'} eq _('Remove')) {
	my @lines = ();
	my $id = 0;

	# Read file line by line.
	foreach my $line (@current) {
		# Write back every line, except the one we want to drop
		# (identified by the ID)
		unless ($settings{'ID'} eq $id) {
			push(@lines, $line);
		}

		# Increase id.
		$id++;
	}
	undef $settings{'ID'};

	# Write /var/ipfire/ddns/config.
	&General::write_file($datafile, @lines) or die "Unable to open $datafile.";

	# Write out notice to logfile.
	&General::log(_('Dynamic DNS Hostname Removed'));

	# Update ddns config file.
	&GenerateDDNSConfigFile();
}

#
# Read items for editing.
#
if ($settings{'ACTION'} eq _('Edit')) {
	my $id = 0;
	my @temp;

	# Read file line by line.
	foreach my $line (@current) {
		if ($settings{'ID'} eq $id) {
			# Remove newlines.
			chomp($line);

			# Splitt lines (splitting element is a single ",") and save values into temp array.
			@temp = split(/\,/,$line);

			# Handle hostname details. Only connect the values with a dott if both are available.
			my $hostname;

			if (($temp[1]) && ($temp[2])) {
				$hostname = "$temp[1].$temp[2]";
			} else {
				$hostname = "$temp[1]";
			}

			$settings{'SERVICE'} = $temp[0];
			$settings{'HOSTNAME'} = $hostname;
			$settings{'PROXY'} = $temp[3];
			$settings{'WILDCARDS'} = $temp[4];
			$settings{'LOGIN'} = $temp[5];
			$settings{'PASSWORD'} = $temp[6];
			$settings{'TOKEN'} = $temp[6];
			$settings{'ENABLED'} = $temp[7];
			$settings{'SERVER'} = $temp[8];
		}

		# Increase $id.
		$id++;
	}

	&GenerateDDNSConfigFile();
}

#
# Handle forced updates.
#
if ($settings{'ACTION'} eq _('Instant Update')) {
    &General::system(@ddnsprog) == 0 or die "@ddnsprog failed: $?\n";
}

#
# Set default values.
#
if (!$settings{'ACTION'}) {
	$settings{'SERVICE'} = 'dyndns.org';
	$settings{'ENABLED'} = 'on';
	$settings{'ID'} = '';
}

&Header::openpage(_('Dynamic DNS'), 1, '');

# Send the providers that support a token to ipfire.js which shows the
# token instead of the username and password for them
my $token_providers = JSON::PP->new->encode(\@token_provider);

# Don't let the data end the <script> element
$token_providers =~ s/\//\\\//g;

print "<script type=\"application/json\" id=\"ddns-token-providers\">$token_providers</script>\n";


# Read file for general ddns settings.
# (unless they have been rejected, then the submitted value is shown)
&General::readhash($settingsfile, \%settings) unless ($settings_rejected);

# Show box for errormessages..
&Header::errorbox($errormessage);

&Header::openbox('100%', 'left', _('Settings'));

##
# Section for general ddns setup.
my $form = UI::Form->new(values => \%settings, rules => $settings_rules);

$form->radio("BEHINDROUTER", _('Dynamic DNS provider(s) will receive an IP address for this IPFire from:'),
	options => [
		[ "RED_IP",   _('The classical RED IP used by IPFire during connection') ],
		[ "FETCH_IP", _('Guess the real public IP with help of an external server') ],
	],
);

$form->submit(_('Save'));

print $form->render();

&Header::closebox();

##
# Second section, display all created ddns hosts.
# Re-open file to get changes.
-e $datafile or die "Unable to open $datafile.";
@current = &General::read_file($datafile, { keep_newlines => 1 });

# The address of the hosts, which may have to be fetched from a server: only
# get it when needed
my $ip;
my $id = 0;
my $toggle_enabled;

if (@current) {
	&Header::openbox('100%', 'left', _('Current Hosts'));

	my $table = UI::Table->new(
		columns => [
			{ title => _('Service'),  align => "center", html => 1 },
			{ title => _('Hostname'), align => "center", html => 1 },
		],
	);

	foreach my $line (@current) {
		# Remove newlines.
		chomp(@current);
		my @temp = split(/\,/,$line);

		# Handle hostname details. Only connect the values with a dott if both are available.
		my $hostname="";

		if (($temp[1]) && ($temp[2])) {
			$hostname="$temp[1].$temp[2]";
		} else {
			$hostname="$temp[1]";
		}

		# Show whether the hostname is in sync
		my $sync;

		if ($temp[7] eq "on") {
			# Check if the given hostname is a FQDN before doing a nslookup.
			# Wildcards and "@" (for the domain itself) are fine, too.
			my $fqdn = $hostname;
			$fqdn =~ s/^[\*\@]\.//;

			if (&Network::check_fqdn($fqdn)) {
				$ip //= &HTTPClient::GetDyndnsRedIP();
				$sync = (&HTTPClient::DyndnsServiceSync ($ip,$temp[1], $temp[2]) ? "has-text-success" : "has-text-danger");
			}

			$toggle_enabled = 'off';
		} else {
			$sync = "has-text-info";
			$toggle_enabled = 'on';
		}

		my $hostname_html = &Header::escape($hostname);

		if ($sync) {
			$hostname_html = "<span class='$sync'>$hostname_html</span>";
		}

		$table->add_row([
				"<a href='http://@{[ &Header::escape($temp[0]) ]}'>@{[ &Header::escape($temp[0]) ]}</a>",
				$hostname_html,
			],
			actions => [
				{ action => _('Enable or Disable'), image => ($temp[7] eq "on") ? "on" : "off", hidden => { ID => $id, ENABLED => $toggle_enabled } },
				{ action => _('Edit'),   image => "edit",   hidden => { ID => $id } },
				{ action => _('Remove'), image => "remove", hidden => { ID => $id } },
			],
			highlight => ($settings{'ID'} eq $id),

			# Mark providers which are not supported (any more)
			class => (&General::is_one_of($temp[0], @providers) ? undef : "is-danger"),
		);

		$id++;
	}

	print $table->render();

	$form = UI::Form->new();

	$form->submit(_('Instant Update'));

	print $form->render();

	&Header::closebox();
}

##
# Third section to add or edit an existing entry.

# Default is add.
my $buttontext = _('Add');

# Change buttontext and headline if we edit an account
# (also if the changes have been rejected).
if (($settings{'ACTION'} eq _('Edit')) || ($settings{'ACTION'} eq _('Update'))) {
	# Rename button and print headline for updating.
	$buttontext = _('Update');
	&Header::openbox('100%', 'left', _('Edit an Existing Host'));
} else {
	# Otherwise use default button text and show headline for adding a new account.
	&Header::openbox('100%', 'left', _('Add a Host'));
}

$form = UI::Form->new(values => \%settings, rules => $account_rules,
	hidden => { ID => $settings{'ID'}, ACTION => $buttontext });

# The username, password and token are shown depending on the provider
$form->checkbox("ENABLED", _('Enabled:'));
$form->select("SERVICE", _('Service:'), id => "SERVICE", options => \@providers);
$form->text("HOSTNAME", _('Hostname:'));
$form->text("LOGIN", _('Username:'), row_class => "username");
$form->text("TOKEN", _('Token:'), row_class => "token");
$form->password("PASSWORD", _('Password:'), row_class => "password", value => $settings{'PASSWORD'});
$form->text("SERVER", _('Server:'), row_class => "server");

$form->submit($buttontext, name => "SUBMIT");

if (($settings{'ACTION'} eq _('Edit')) || ($settings{'ACTION'} eq _('Update'))) {
	# The Back button submits the empty form below to open the main page
	$form->submit(_('Back'), name => undef, form => "ddns-return", formnovalidate => 1);
}

print $form->render();
print "<form method='get' action='/cgi-bin/ddns.cgi' id='ddns-return'></form>\n";

&Header::closebox();

&Header::closepage();

# Function to generate the required configuration file for the DDNS tool.
sub GenerateDDNSConfigFile {
	# Open datafile file
	open(SETTINGS, "<$datafile") or die "Could not open $datafile.";

	my @config = ();

	# Read the general settings. They are not in %settings when an account
	# has been changed, which would otherwise turn off guessing the IP address.
	my %generalsettings = ();
	&General::readhash($settingsfile, \%generalsettings);

	# Global configuration options.
	push(@config, "[config]\n");

	# Check if we guess our IP address by an extranal server.
	if ($generalsettings{'BEHINDROUTER'} eq "FETCH_IP") {
		push(@config, "guess_external_ip = true\n");
	} else {
		push(@config, "guess_external_ip = false\n");
	}

	# Use an upstream proxy and generate proxy url.
	my %proxysettings;
	&General::readhash("${General::swroot}/proxy/settings", \%proxysettings);
	if ($proxysettings{'UPSTREAM_PROXY'}) {
		my $proxy_string = "http://";

		if ($proxysettings{'UPSTREAM_USER'} && $proxysettings{'UPSTREAM_PASSWORD'}) {
			$proxy_string .= "$proxysettings{'UPSTREAM_USER'}:$proxysettings{'UPSTREAM_PASSWORD'}@";
		}

		$proxy_string .= $proxysettings{'UPSTREAM_PROXY'};

		push(@config, "proxy = $proxy_string\n");
	}

	push(@config, "\n");

	while (<SETTINGS>) {
		my $line = $_;
		chomp($line);

		# Generate array based on the line content (seperator is a single or multiple space's)
		my @settings = split(/,/, $line);
		my ($provider, $hostname, $domain, $proxy, $wildcards, $username, $password, $enabled, $server) = @settings;

		# Skip entries if they are not (longer) supported.
		next unless (&General::is_one_of($provider, @providers));

		# Skip disabled entries.
		next unless ($enabled eq "on");

		# Handle hostname details. Only connect the values with a dott if both are available.
		if (($hostname) && ($domain)) {
			push(@config, "[$hostname.$domain]\n");
		} else {
			push(@config, "[$hostname]\n");
		}

		push(@config, "provider = $provider\n");

		my $use_token = 0;

		# Handle token based auth for various providers.
		if (&General::is_one_of($provider, @token_provider)) {
			$use_token = 1;
		}

		# Handle token auth for freedns.afraid.org and regfish.com.
		if (&General::is_one_of($provider, "freedns.afraid.org", "regfish.com") && $password eq "") {
			$use_token = 1;
			$password = $username;

		# Handle keys for nsupdate
		} elsif (($provider eq "nsupdate") && $username && $password) {
			push(@config, "key = $username\n");
			push(@config, "secret = $password\n");

			$username = "";
			$password = "";

		# Handle keys for nsupdate.info
		} elsif (($provider eq "nsupdate.info") && $password) {
			push(@config, "secret = $password\n");

			$username = "";
			$password = "";
		}

		# Set the server for nsupdate
		if (($provider eq "nsupdate") && $server) {
			push(@config, "server = $server\n");
		}

		# Write auth details.
		if ($use_token) {
			push(@config, "token = $password\n");
		} elsif ($username && $password) {
			push(@config, "username = $username\n");
			push(@config, "password = $password\n");
		}

		push(@config, "\n");
	}

	close(SETTINGS);

	&General::write_file("${General::swroot}/ddns/ddns.conf", @config);
}

# Function which generates an array (@providers) which contains the supported providers.
sub GetProviders ($) {
	my ($type) = @_;

	# Set default type to get all providers
	$type = $type ? $type : "all";

	my @output = ();

	# Check if the requested type is "token-providers".
	if ($type eq "token-providers") {
		# Call ddns util to only get providers which supports token based auth.
		@output = &General::system_output({ stderr => 0 }, "/usr/bin/ddns", "list-token-providers");
	} else {
		# Get all supported providers.
		@output = &General::system_output({ stderr => 0 }, "/usr/bin/ddns", "list-providers");
	}

	# Create new array to store the providers.
	my @providers = ();

	foreach (@output) {
		my $provider = $_;

		# Remove following newlines.
		chomp($provider);

		# Add provider to the array.
		push(@providers, $provider);
	}

	# Return our array.
	return @providers;
}
