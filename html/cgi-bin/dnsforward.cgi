#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2013  IPFire Development Team                                 #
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
my $filename = "${General::swroot}/dnsforward/config";
my $changed = 'no';

my %mainsettings = ();
&General::readhash("${General::swroot}/main/settings", \%mainsettings);

&Header::showhttpheaders();

$cgiparams{'ENABLED'} = 'off';
$cgiparams{'ACTION'} = '';
$cgiparams{'ZONE'} = '';
$cgiparams{'FORWARD_SERVERS'} = '';
$cgiparams{'REMARK'} ='';
$cgiparams{'DISABLE_DNSSEC'} = 'off';
&Header::getcgihash(\%cgiparams);
-e $filename or die 'Unable to open config file.';
my @current = &General::read_file($filename, { keep_newlines => 1 });

# Entries are referenced by their line number in the configuration file
if ((($cgiparams{'ACTION'} eq _('Add')) && ($cgiparams{'EDITING'} ne 'no')
		&& !&General::is_number($cgiparams{'EDITING'}, 1, scalar(@current)))
	|| ((($cgiparams{'ACTION'} eq _('Remove')) || ($cgiparams{'ACTION'} eq _('Enable or Disable')) || ($cgiparams{'ACTION'} eq _('Edit')))
		&& !&General::is_number($cgiparams{'ID'}, 1, scalar(@current)))) {
	$errormessage = _('Invalid Input');
	$cgiparams{'ACTION'} = '';
}

# The rules to check an entry (the last error is shown)
my $rules = [
	"ZONE"            => { type => "domainname", required => 1, message => _('Invalid domain name.') },
	# Every server must be valid, empty ones, too
	"FORWARD_SERVERS" => { type => "ip_address", list_no_empty => qr/,/,
		message => "@{[ _('Invalid IP Address:') ]} %s" },
	"DISABLE_DNSSEC"  => { type => "one_of", choices => [ "on", "off" ], message => _('Invalid Input') },
	"ENABLED"         => { type => "one_of", choices => [ "on", "off" ], required => 1,
		message => _('Invalid Input') },
	# Commas and line breaks would break the configuration file.
	"REMARK"          => { type => "pattern", pattern => '[^,\r\n]*',
		message => _('Invalid characters in remark.') },
];

###
# Add / Edit entries.
#
if ($cgiparams{'ACTION'} eq _('Add'))
{
	my @errors = &UI::Validate::check(\%cgiparams, $rules);
	$errormessage = $errors[-1] if (@errors);

	my @forward_servers = split(/\,/, $cgiparams{'FORWARD_SERVERS'});

	# Go further if there was no error.
	if ( ! $errormessage)
	{
		# Save servers separated by |
		$cgiparams{'FORWARD_SERVERS'} = join("|", @forward_servers);

		# Set to off if not enabled
		if (!$cgiparams{'DISABLE_DNSSEC'}) {
			$cgiparams{'DISABLE_DNSSEC'} = "off";
		}

		# Check if we want to edit an existing or add a new entry.
		if($cgiparams{'EDITING'} eq 'no') {
			&General::append_file($filename, "$cgiparams{'ENABLED'},$cgiparams{'ZONE'},$cgiparams{'FORWARD_SERVERS'},$cgiparams{'REMARK'},$cgiparams{'DISABLE_DNSSEC'}\n")
				or die 'Unable to open config file.';
		} else {
			my @content = ();
			my $id = 0;
			foreach my $line (@current)
			{
				$id++;
				if ($cgiparams{'EDITING'} eq $id) {
					push(@content, "$cgiparams{'ENABLED'},$cgiparams{'ZONE'},$cgiparams{'FORWARD_SERVERS'},$cgiparams{'REMARK'},$cgiparams{'DISABLE_DNSSEC'}\n");
				} else { push(@content, "$line"); }
			}
			&General::write_file($filename, @content) or die 'Unable to open config file.';
		}
		undef %cgiparams;
		$changed = 'yes';
	} else {
		# stay on edit mode if an error occur
		if ($cgiparams{'EDITING'} ne 'no')
		{
			$cgiparams{'ACTION'} = _('Edit');
			$cgiparams{'ID'} = $cgiparams{'EDITING'};
		}
	}

	# Reload DNS
	&General::system_background("/usr/local/bin/dnsctrl", "reload");
}

###
# Remove existing entries.
#
if ($cgiparams{'ACTION'} eq _('Remove'))
{
	my @content = ();
	my $id = 0;
	foreach my $line (@current)
	{
		$id++;
		unless ($cgiparams{'ID'} eq $id) { push(@content, "$line"); }
	}
	&General::write_file($filename, @content) or die 'Unable to open config file.';

	# Reload DNS
	&General::system_background("/usr/local/bin/dnsctrl", "reload");
}

###
# Toggle Enable/Disable for entries.
#
if (($cgiparams{'ACTION'} eq _('Enable or Disable')) && !&General::is_one_of($cgiparams{'ENABLE'}, "on", "off"))
{
	$errormessage = _('Invalid Input');
	$cgiparams{'ACTION'} = '';
}

if ($cgiparams{'ACTION'} eq _('Enable or Disable'))
{
	my @content = ();
	my $id = 0;
	foreach my $line (@current)
	{
		$id++;
		unless ($cgiparams{'ID'} eq $id) { push(@content, "$line"); }
		else
		{
			chomp($line);
			my @temp = split(/\,/,$line);

			$temp[0] = $cgiparams{'ENABLE'};

			push(@content, join(",", @temp) . "\n");
		}
	}
	&General::write_file($filename, @content) or die 'Unable to open config file.';

	# Reload DNS
	&General::system_background("/usr/local/bin/dnsctrl", "reload");
}

###
# Read items for edit mode (but not after an error, then the input is shown).
#
if ($cgiparams{'ACTION'} eq _('Edit') && !$errormessage)
{
	my $id = 0;
	foreach my $line (@current)
	{
		$id++;
		if ($cgiparams{'ID'} eq $id)
		{
			chomp($line);
			my @temp = split(/\,/,$line);
			$cgiparams{'ENABLED'} = $temp[0];
			$cgiparams{'ZONE'} = $temp[1];
			$cgiparams{'FORWARD_SERVERS'} = join(",", split(/\|/, $temp[2]));
			$cgiparams{'REMARK'} = $temp[3];
			$cgiparams{'DISABLE_DNSSEC'} = ($temp[4] eq "on") ? "on" : "off";
		}
	}
}

&Header::openpage(_('DNS Forward Configuration'), 1, '');


###
# Error messages layout.
#
&Header::errorbox($errormessage);

###
# Existing rules.
#
# If something has happened re-read config
if($cgiparams{'ACTION'} ne '' or $changed ne 'no')
{
	-e $filename or die 'Unable to open config file.';
	@current = &General::read_file($filename, { keep_newlines => 1 });
}

my $table = UI::Table->new(
	columns => [
		{ title => _('Zone'),        align => "center" },
		{ title => _('Nameservers'), align => "center" },
		{ title => _('Remark'),      align => "center" },
	],
	legend => 0,
);

###
# Re-read entries and highlight selected item for editing.
#
my $id = 0;
foreach my $line (@current)
{
	$id++;
	chomp($line);
	my @temp = split(/\,/,$line);

	# Format lists of servers
	my $servers = join(", ", split(/\|/, $temp[2]));

	my $zone = $temp[1];
	my $disable_dnssec = ($temp[4] // '') eq 'on';

	if ($disable_dnssec) {
		$zone .= " " . _('(DNSSEC disabled)');
	}

	my $toggle = ($temp[0] eq 'on') ? 'off' : 'on';

	$table->add_row([ $zone, $servers, $temp[3] ],
		actions => [
			{ action => _('Enable or Disable'), image => (($temp[0] eq 'on') ? "on" : "off"), hidden => { ID => $id, ENABLE => $toggle } },
			{ action => _('Edit'),   image => "edit",   hidden => { ID => $id } },
			{ action => _('Remove'), image => "remove", hidden => { ID => $id } },
		],
		highlight => ($cgiparams{'ACTION'} eq _('Edit') && $cgiparams{'ID'} eq $id),
		class     => ($disable_dnssec ? "is-danger" : undef),
	);
}

###
# Show the existing entries (but no empty box) with the legend.
#
if ($table->rows()) {
	&Header::openbox('100%', 'left', _('Current Entries'));

	print $table->render();

	print &Header::legend("on", "off", "edit", "remove",
		{ class => "zone red", description => _('DNSSEC Validation is disabled') });

	&Header::closebox();
}

my $buttontext = _('Add');
if ($cgiparams{'ACTION'} eq _('Edit')) {
	&Header::openbox('100%', 'left', _('Edit an Existing Entry'));
	$buttontext = _('Update');
} else {
	&Header::openbox('100%', 'left', _('Add a New Entry'));
}

###
# Content of the main page.
#
my $form = UI::Form->new(
	values => \%cgiparams,
	hidden => {
		ACTION  => _('Add'),
		EDITING => ($cgiparams{'ACTION'} eq _('Edit')) ? $cgiparams{'ID'} : 'no',
	},
	rules => $rules,
);

$form->checkbox("ENABLED", _('Enabled:'));
$form->text("ZONE", _('Zone:'), size => 24, required => 1,
	placeholder => "example.com",
	help => _('Queries for this domain and all of its subdomains are sent to the nameservers below instead of the DNS servers of the system.'));
$form->text("FORWARD_SERVERS", _('Nameservers:'), size => 24, required => 1,
	placeholder => "192.168.1.1, 192.168.1.2",
	help => _('The IP addresses of the nameservers that answer for this zone, separated by commas.'));
$form->text("REMARK", _('Remark:'), size => 40, maxlength => 50);
$form->checkbox("DISABLE_DNSSEC", _('Disable DNSSEC (dangerous):'),
	help => _('Do not verify the DNSSEC signatures of answers for this zone. Only do this when the nameservers cannot be used with DNSSEC.'));

$form->submit($buttontext, name => "SUBMIT");

# The Back button submits its own form to return to the list
if ($cgiparams{'ACTION'} eq _('Edit')) {
	$form->submit_html(UI::Form->button(_('Back'), name => undef, form => "back", formnovalidate => 1));
}

print $form->render();

if ($cgiparams{'ACTION'} eq _('Edit')) {
	print "<form method='post' id='back'>@{[ &Header::csrf_field() ]}</form>\n";
}

&Header::closebox();

&Header::closepage();
