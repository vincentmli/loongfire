###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2026  IPFire Team  <info@ipfire.org>                          #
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

package UI::Validate;

use strict;
use warnings;

=head1 NAME

UI::Validate - Validates the submitted values of forms

=head1 SYNOPSIS

	my %rules = (
		"NAME"    => { label => _('Name'), type => "hostname", required => 1 },
		"ADDRESS" => { label => _('IP Address'), type => "ip_address",
			message => _('Invalid IP address') },
		"PORT"    => { label => _('Port'), type => "port" },
		"COUNT"   => { label => _('Count'), type => "number", min => 1, max => 100 },
		"MODE"    => { label => _('Mode'), type => "one_of", choices => [ "a", "b" ] },
		"SUBNETS" => { label => _('Subnets'), type => "subnet", list => qr/,\s*/ },
	);

	push(@errormessages, &UI::Validate::check(\%cgiparams, \%rules));

	# The same rules let the browser check the fields, too
	my $form = UI::Form->new(values => \%cgiparams, rules => \%rules);

Each rule describes one field. Empty fields are only rejected if they are
required. check() returns one message for each invalid field. The rules can
also be a list of names and rules (instead of a hash) to report the fields in
this order. The message can be set with C<message>, otherwise it
names the label of the field.

The invalid fields are remembered, so that UI::Form marks them with a red
border when the page is shown again. invalid() asks for a field and mark()
marks fields that have been checked by hand.

This module requires general-functions.pl, network-functions.pl and
header.pl to be loaded.

=head1 TYPES

	ip_address           - An IPv4 address
	subnet               - A subnet (192.168.0.0/24 or 192.168.0.0/255.255.255.0)
	ip_address_or_subnet - Either of them
	ip_address_or_fqdn   - An IPv4 address or a fully qualified domain name
	hostname_or_fqdn     - A hostname or a fully qualified domain name
	port                 - A port (1-65535)
	port_range           - A port or a range of ports (1000:2000)
	hostname             - A hostname
	domainname           - A domain name
	fqdn                 - A fully qualified domain name
	mac                  - A MAC address (00:11:22:33:44:55)
	email                - An email address
	number               - An integer, optionally between min and max
	remark               - A remark (printable characters, see General::validremark())
	one_of               - One of the values in choices
	pattern              - Matches the regular expression in pattern (entirely)

All rules take these options:

	label    - The name of the field (used in messages)
	required - The field must not be empty
	message  - The message if the field is invalid (%s is replaced by the
	           invalid value which is escaped because messages are HTML)
	empty_message - The message if a required field is empty (default: message)
	zero_is_empty - Treat "0" like an empty field (like checks with Perl's
	           truthiness, e.g. unless ($x))
	list     - The field is a list of values, separated by this pattern;
	           every value is checked on its own (empty values are skipped)
	list_no_empty - Like list, but empty values are invalid
	when     - A function that is called with the values; the rule only
	           applies if it returns true (e.g. for fields of an option)
	browser  - Set to 0 to not let the browser check the field (e.g. for
	           checkboxes that may be off). Rules with "when" are never
	           checked by the browser.
	placeholder - The text that is shown in an empty field (by default an
	           example of the type, but not for lists)

Numbers with a minimum or a maximum get a help that shows the range.

=cut

my %checks = (
	"ip_address"           => sub { &Network::check_ip_address($_[0]) },
	"subnet"               => sub { &Network::check_subnet($_[0]) },
	"ip_address_or_subnet" => sub { &Network::check_ip_address_or_subnet($_[0]) },
	"ip_address_or_fqdn"   => sub { &Network::check_ip_address($_[0]) || &Network::check_fqdn($_[0]) },
	"hostname_or_fqdn"     => sub { &Network::check_hostname($_[0]) || &Network::check_fqdn($_[0]) },
	"port"                 => sub { &Network::check_port($_[0]) },
	"port_range"           => sub {
		my ($first, $last) = split(/:/, $_[0], 2);

		return 0 unless (&Network::check_port($first));
		return 1 unless (defined $last);

		return &Network::check_port($last) && $first < $last;
	},
	"hostname"             => sub { &Network::check_hostname($_[0]) },
	"domainname"           => sub { &Network::check_domainname($_[0]) },
	"fqdn"                 => sub { &Network::check_fqdn($_[0]) },
	"mac"                  => sub { &Network::valid_mac($_[0]) },
	"email"                => sub { &General::validemail($_[0]) },
	"number"               => sub { &General::is_number($_[0], $_[1]->{'min'}, $_[1]->{'max'}) },
	"remark"               => sub { &General::validremark($_[0]) },
	"one_of"               => sub { &General::is_one_of($_[0], @{ $_[1]->{'choices'} || [] }) },
	"pattern"              => sub { $_[0] =~ m/\A(?:$_[1]->{'pattern'})\z/ },
);

# An example for each type, which is shown in empty fields
my %examples = (
	"ip_address"           => "192.168.1.1",
	"subnet"               => "192.168.1.0/24",
	"ip_address_or_subnet" => "192.168.1.0/24",
	"ip_address_or_fqdn"   => "host.example.com",
	"hostname_or_fqdn"     => "host.example.com",
	"port"                 => "443",
	"port_range"           => "1000:2000",
	"hostname"             => "myhost",
	"domainname"           => "example.com",
	"fqdn"                 => "host.example.com",
	"mac"                  => "00:11:22:33:44:55",
	"email"                => "user\@example.com",
);

# The names of all fields that have been found invalid
my %invalid = ();

# Returns true if the field has been found invalid
sub invalid($) {
	my $name = shift;

	return defined $name && $invalid{$name};
}

# Marks fields as invalid (e.g. if they have been checked without rules)
sub mark(@) {
	$invalid{$_} = 1 foreach (grep { defined } @_);
}

# Checks the values against the rules and returns a message for each invalid field
sub check($$) {
	my ($values, $rules) = @_;

	my %errors = &errors($values, $rules);

	return map { $errors{$_} } grep { exists $errors{$_} } &names($rules);
}

# Checks the values against the rules and returns a hash with the message of
# each invalid field (by its name), e.g. to handle some fields differently
sub errors($$) {
	my ($values, $rules) = @_;

	my %errors = ();

	foreach my $name (&names($rules)) {
		my $rule = &rule($rules, $name);
		my $value = $values->{$name} // "";

		# Skip rules that don't apply
		next if ($rule->{'when'} && !$rule->{'when'}->($values));

		my $valid = 1;
		my $invalid = $value;
		my $empty = 0;

		if ($value eq "" || ($rule->{'zero_is_empty'} && $value eq "0")) {
			if ($rule->{'required'}) {
				$valid = 0;
				$empty = 1;
			}

		} elsif (defined $rule->{'type'}) {
			my $check = $checks{ $rule->{'type'} } or die "Unknown type $rule->{'type'} for $name\n";

			my $list = $rule->{'list'} // $rule->{'list_no_empty'};

			# Keep empty values at the end, too
			my @values = defined $list ? split($list, $value, -1) : ($value);

			foreach my $v (@values) {
				next if ($v eq "" && defined $rule->{'list'});

				unless ($check->($v, $rule)) {
					$valid = 0;
					$invalid = $v;
					last;
				}
			}
		}

		next if ($valid);

		$invalid{$name} = 1;

		if ($empty && defined $rule->{'empty_message'}) {
			$errors{$name} = $rule->{'empty_message'};

		} elsif (defined $rule->{'message'}) {
			$errors{$name} = $rule->{'message'};

			# Show the invalid value (messages are HTML)
			my $html = &Header::escape($invalid);

			$errors{$name} =~ s/%s/$html/g;
		} else {
			$errors{$name} = sprintf(_('Invalid input for %s'), $rule->{'label'} // $name);
		}
	}

	return %errors;
}

# Returns the names of all fields in the rules (in order if the rules are a list)
sub names($) {
	my $rules = shift;

	if (ref $rules eq "ARRAY") {
		return map { $rules->[$_ * 2] } (0 .. $#$rules / 2);
	}

	return sort keys %$rules;
}

# Returns the rule of a field
sub rule($$) {
	my ($rules, $name) = @_;

	return { @$rules }->{$name} if (ref $rules eq "ARRAY");

	return $rules->{$name};
}

# Returns the attributes that let the browser check a field (for UI::Form)
sub attributes($) {
	my $rule = shift;

	my %attributes = ();

	# The browser cannot check conditional rules
	return %attributes if ($rule->{'when'} || (defined $rule->{'browser'} && !$rule->{'browser'}));

	$attributes{'required'} = 1 if ($rule->{'required'});

	# Show an example of what is expected (but not for lists)
	if (defined $rule->{'placeholder'}) {
		$attributes{'placeholder'} = $rule->{'placeholder'};

	} elsif (defined $rule->{'type'} && exists $examples{ $rule->{'type'} }
			&& !defined $rule->{'list'} && !defined $rule->{'list_no_empty'}) {
		$attributes{'placeholder'} = $examples{ $rule->{'type'} };
	}

	if (($rule->{'type'} // "") eq "number") {
		$attributes{'min'} = $rule->{'min'} if (defined $rule->{'min'});
		$attributes{'max'} = $rule->{'max'} if (defined $rule->{'max'});
	}

	return %attributes;
}


# Returns a text that explains what a rule expects (or nothing)
sub help($) {
	my $rule = shift;

	return undef unless (($rule->{'type'} // "") eq "number");

	my ($min, $max) = ($rule->{'min'}, $rule->{'max'});

	return sprintf(_('Between %s and %s'), $min, $max) if (defined $min && defined $max);
	return sprintf(_('At least %s'), $min) if (defined $min);
	return sprintf(_('At most %s'), $max) if (defined $max);

	return undef;
}

1;
