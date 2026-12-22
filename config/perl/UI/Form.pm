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

package UI::Form;

use strict;
use warnings;

use UI::Validate;

=head1 NAME

UI::Form - Renders forms for the web user interface

=head1 SYNOPSIS

	my $form = UI::Form->new(
		values => \%settings,
		hidden => { KEY => $key },
	);

	$form->text("NAME", _('Name'), required => 1);
	$form->checkbox("ENABLED", _('Enabled'));

	$form->section(_('Network'));

	$form->number("PORT", _('Port'), min => 1, max => 65535);
	$form->select("MODE", _('Mode'), options => [
		[ "a", _('Mode A') ],
		[ "b", _('Mode B') ],
	]);

	$form->submit(_('Save'));

	print $form->render();

The value of each field is taken from the hash that has been passed as
C<values>, unless a C<value> has been given to the field. Passing the
submitted values (e.g. the CGI parameters after an error) shows them
again. All values, labels and options are escaped for HTML.

Fields are shown in a table with the label on the left. C<section()>
starts a new table with a title. C<columns()> shows fields in a table with
several columns (e.g. one for IKE and one for ESP).

This module requires header.pl to be loaded.

=head1 FIELD OPTIONS

All fields take the following options:

	value       - The value of the field (instead of the one from values)
	required    - The field must be filled in
	readonly    - The field cannot be changed
	disabled    - The field is disabled
	placeholder - A text that is shown if the field is empty
	help        - A text that is shown after the field
	            (fields that UI::Validate found invalid get a red border)
	help_html   - The same as HTML
	label_html  - The label as HTML (instead of the label)
	mark_required - Marks the field as required next to the label without
	              letting the browser check it (e.g. for forms with buttons
	              that don't need the field)
	row_class   - Any CSS classes for the row of the field
	row_id      - An ID for the row of the field (e.g. to show or hide it)
	id, class, title, autocomplete, size, maxlength, pattern, min, max, step
	            - These are set as attributes of the field

=cut

# Attributes that can be passed to all fields
my @ATTRIBUTES = qw(id class title placeholder autocomplete size maxlength pattern min max step rows cols accept wrap form aria-invalid);

# Marks the field as invalid if it has been found invalid (see UI::Validate)
sub _mark_invalid {
	my ($name, $args) = @_;

	return unless (&UI::Validate::invalid($name));

	$args->{'class'} = join(" ", grep { defined } ($args->{'class'}, "is-invalid"));
	$args->{'aria-invalid'} = "true";
}

# Attributes without a value
my @FLAGS = qw(required readonly disabled multiple autofocus formnovalidate);

# Create a new form
#
#   values  - A reference to a hash with the values of all fields
#   action  - The URL the form is submitted to (defaults to the current page)
#   method  - The method to submit the form (default: post)
#   upload  - Set to true if the form contains a file upload
#   hidden  - A reference to a hash with hidden fields
#   name    - The name of the form
#   id      - The ID of the form
#   title   - A title above the first table
#   rules   - Rules to validate the fields (see UI::Validate) which are used
#             to let the browser check the fields, too

# Counts all forms on a page so that the IDs of fields are unique
my $forms = 0;

sub new {
	my ($class, %args) = @_;

	my $self = {
		"values"   => $args{'values'} || {},
		"action"   => $args{'action'} // $ENV{'SCRIPT_NAME'},
		"method"   => $args{'method'} // "post",
		"upload"   => $args{'upload'},
		"hidden"   => $args{'hidden'} || {},
		"name"     => $args{'name'},
		"id"       => $args{'id'},
		"rules"    => $args{'rules'},
		"prefix"   => "form" . ++$forms,
		"ids"      => {},
		"sections" => [ { "title" => $args{'title'}, "rows" => [] } ],
		"buttons"  => [],
	};

	return bless($self, $class);
}

# Starts a new section with a title
#
#   class         - Any CSS classes for the title
#   mark_required - Marks the title as required (e.g. for a section that
#                   only consists of a required text area)
sub section {
	my ($self, $title, %args) = @_;

	push(@{ $self->{'sections'} }, { "title" => $title, "class" => $args{'class'},
		"mark_required" => $args{'mark_required'}, "rows" => [] });
}

# Adds a heading inside the current section
sub heading {
	my ($self, $title) = @_;

	$self->_add_row("<tr class='header'>\n\t<td colspan='2'>" . &Header::escape($title) . "</td>\n</tr>\n");
}

# Adds any HTML (e.g. a table) to the current section outside of the table
# with the fields
sub html {
	my ($self, $html) = @_;

	$self->_add_row({ "html" => $html });
}

# Returns the hidden fields that have not been returned before
sub _hidden_html {
	my $self = shift;

	my $html = "";

	foreach my $name (sort keys %{ $self->{'hidden'} }) {
		next if ($self->{'hidden_done'}->{$name}++);

		$html .= "<input type='hidden'" . &_attribute("name", $name)
			. &_attribute("value", $self->{'hidden'}->{$name}) . " />\n";
	}

	return $html;
}

# Adds a hidden field (fields that are added after start() has been called
# are returned by the next call of fields())
sub hidden {
	my ($self, $name, $value) = @_;

	$self->{'hidden'}->{$name} = $value;
}

# Adds a text field
sub text {
	my ($self, $name, $label, %args) = @_;

	return $self->_input($args{'type'} // "text", $name, $label, %args);
}

# Adds a password field
#
# The current value is not shown unless it has been passed explicitly.
sub password {
	my ($self, $name, $label, %args) = @_;

	$args{'value'} //= "";

	return $self->_input("password", $name, $label, %args);
}

# Adds a field for a number
sub number {
	my ($self, $name, $label, %args) = @_;

	return $self->_input("number", $name, $label, %args);
}

# Adds a field for an email address
sub email {
	my ($self, $name, $label, %args) = @_;

	return $self->_input("email", $name, $label, %args);
}

# Adds a field to upload a file
sub file {
	my ($self, $name, $label, %args) = @_;

	$self->{'upload'} = 1;

	$args{'value'} = undef;

	return $self->_input("file", $name, $label, %args);
}

# Adds a checkbox
#
#   checked - Whether the checkbox is checked (default: the value of the
#             field is the submitted value)
#   submitted_value - The value that is submitted if the checkbox is
#             checked (default: "on")
#   label_after - A text that is shown right after the checkbox
sub checkbox {
	my ($self, $name, $label, %args) = @_;

	# A required rule means that the value must be valid, not that the
	# checkbox must be checked
	my $required = $args{'required'};

	%args = $self->_label_for($name, %args);

	$args{'required'} = $required;

	$self->row($label, $self->_checkbox($name, %args), %args);
}

sub _checkbox {
	my ($self, $name, %args) = @_;

	my $submitted_value = $args{'submitted_value'};

	&_mark_invalid($name, \%args);

	my $checked = $args{'checked'}
		// (($self->_value($name, %args) // "") eq ($submitted_value // "on"));

	my $html = "<input type='checkbox'" . &_attribute("name", $name)
		. &_attribute("value", $submitted_value) . &_attributes(%args) . ($checked ? " checked='checked'" : "") . " />";

	if (defined $args{'label_after'}) {
		$html = "<label>$html " . &Header::escape($args{'label_after'}) . "</label>";
	}

	return $html;
}

# Adds a group of radio buttons
#
#   options - A list of options (see select()), one radio button per option.
#             Options can have an id and fields that belong to them (parts
#             like in group()) which are shown right after the option:
#
#               [ "net", _('Network'), fields => [ { type => "text", name => "NET" } ] ]
#
#   inline  - Show all radio buttons in one line
sub radio {
	my ($self, $name, $label, %args) = @_;

	$self->row($label, $self->_radio($name, %args), %args);
}

sub _radio {
	my ($self, $name, %args) = @_;

	my $value = $self->_value($name, %args) // "";
	my @buttons = ();

	foreach my $option (&_options($args{'options'})) {
		my ($v, $l, %o) = @$option;

		my $disabled = $args{'disabled'} || $o{'disabled'};

		my $button = "<label><input type='radio'" . &_attribute("name", $name)
			. &_attribute("value", $v) . &_attribute("id", $o{'id'})
			. ($v eq $value ? " checked='checked'" : "")
			. ($disabled ? " disabled" : "") . ($args{'required'} ? " required" : "")
			. " /> " . &Header::escape($l) . "</label>";

		# Add the fields of this option
		$button .= "\n" . $self->_parts_html($o{'fields'}) if ($o{'fields'});

		push(@buttons, $button);
	}

	return join($args{'inline'} ? "\n" : "<br />\n", @buttons);
}

# Adds a select box
#
#   options - A list of options. Each option can be a value (which is also
#             shown), a list with the value and a label, or a hash with a
#             group label and its options:
#
#               [ "a", [ "b", "Option B" ], { group => "Group", options => [ ... ] } ]
#
#             Options in lists can have further options: disabled, id, class
#
#               [ "b", "Option B", disabled => 1, id => "option-b" ]
#
#   selected - The selected value(s) (default: the value of the field). For
#              select boxes with multiple values, a reference to a list.
sub select {
	my ($self, $name, $label, %args) = @_;

	%args = $self->_label_for($name, %args);

	$self->row($label, $self->_select($name, %args), %args);
}

sub _select {
	my ($self, $name, %args) = @_;

	# Select boxes don't have a range or a placeholder
	delete @args{"min", "max", "placeholder"};

	&_mark_invalid($name, \%args);

	my $selected = $args{'selected'} // $self->_value($name, %args);

	my %selected = map { $_ => 1 } grep { defined } (ref $selected eq "ARRAY" ? @$selected : ($selected));

	my $html = "<select" . &_attribute("name", $name) . &_attributes(%args) . ">\n";
	$html .= &_render_options($args{'options'}, \%selected);
	$html .= "</select>";

	return $html;
}

# Adds a text area
sub textarea {
	my ($self, $name, $label, %args) = @_;

	%args = $self->_label_for($name, %args);

	$self->row($label, $self->_textarea($name, %args), %args);
}

sub _textarea {
	my ($self, $name, %args) = @_;

	my $value = $self->_value($name, %args);

	&_mark_invalid($name, \%args);

	my $html = "<textarea" . &_attribute("name", $name) . &_attributes(%args) . ">"
		. &Header::escape($value) . "</textarea>";

	return $html;
}

# Adds a row with multiple fields next to each other
#
# Each part is either a text (which is escaped) or a hash with the type of
# the field (text, password, number, email, checkbox, radio, select), its
# name and its options:
#
#	$form->group(_('Time'), [
#		{ type => "select", name => "HOUR",   options => [ 0 .. 23 ] },
#		":",
#		{ type => "select", name => "MINUTE", options => [ 0 .. 59 ] },
#	]);
#
# A part with the type "break" starts a new line, the type "submit" shows a
# button (with the label and options of button()). A radio button with only
# one option can be followed by fields that belong to it.
#
# The fields have the "inline" class so that they are not stretched.
sub group {
	my ($self, $label, $parts, %args) = @_;

	$self->row($label, $self->_parts_html($parts), %args);
}

# Returns the HTML of the parts of a group
sub _parts_html {
	my ($self, $parts) = @_;

	my @html = ();

	foreach my $part (@$parts) {
		unless (ref $part eq "HASH") {
			push(@html, &Header::escape($part));
			next;
		}

		my %field = %$part;

		my $type = delete $field{'type'} // "text";
		my $name = delete $field{'name'};

		if ($type eq "break") {
			push(@html, "<br />");
			next;
		}

		if ($type eq "submit") {
			my $label = delete $field{'label'};

			$field{'name'} = $name if (exists $part->{'name'});

			push(@html, $self->button($label, %field));
			next;
		}

		$field{'class'} = join(" ", grep { defined } ("inline", $field{'class'}));

		# Add the attributes from the rules
		if (defined $name && $self->{'rules'}) {
			my $rule = &UI::Validate::rule($self->{'rules'}, $name);

			my %attributes = $rule ? &UI::Validate::attributes($rule) : ();

			# Checkboxes don't have to be checked
			delete $attributes{'required'} if ($type eq "checkbox");

			%field = (%attributes, %field);
		}

		if ($type eq "checkbox") {
			push(@html, $self->_checkbox($name, %field));
		} elsif ($type eq "radio") {
			push(@html, $self->_radio($name, inline => 1, %field));
		} elsif ($type eq "select") {
			push(@html, $self->_select($name, %field));
		} elsif ($type eq "password") {
			$field{'value'} //= "";

			push(@html, $self->_input_html($type, $name, %field));
		} else {
			push(@html, $self->_input_html($type, $name, %field));
		}
	}

	return join("\n", @html);
}

# Adds the fields to select a day of the log files (MONTH and DAY) with
# buttons to go to the day before (<<) and after (>>)
#
#   whole_month - Allow to select the whole month (DAY = 0)
sub date_navigation {
	my ($self, %args) = @_;

	my @months = &Header::month_names();

	my @days = (1 .. 31);
	unshift(@days, [ 0, _('All') ]) if ($args{'whole_month'});

	$self->group(_('Month:'), [
		{ type => "select", name => "MONTH", options => [ map { [ $_, $months[$_] ] } (0 .. 11) ] },
		_('Day:'),
		{ type => "select", name => "DAY", options => \@days },
		{ type => "submit", label => "<<", title => _('Day Before') },
		{ type => "submit", label => ">>", title => _('Day After') },
	]);
}

# Adds a row with a label and any HTML
#
# Without a label, the content spans the entire row.
sub row {
	my ($self, $label, $html, %args) = @_;

	# The help is next to the field (or below it if there is no room)
	if (defined $args{'help_html'} || defined $args{'help'}) {
		my $help = defined $args{'help_html'} ? $args{'help_html'} : &Header::escape($args{'help'});

		$html = "<div class='field'>$html <span class='help'>$help</span></div>";
	}

	# Fields in columns with the same label are in the same row
	my $key = $args{'label_html'} // $label;

	if (defined $label || defined $args{'label_html'}) {
		$label = $args{'label_html'} // &Header::escape($label);

		# Link the label to its field
		if (defined $args{'label_for'}) {
			$label = "<label for='" . &Header::escape($args{'label_for'}) . "'>$label</label>";
		}

		$label .= " " . &Header::required() if ($args{'mark_required'});
	} else {
		$label = undef;
	}

	# Fields in a column are collected until the table is rendered
	return $self->_add_cell($key, $label, $html, %args) if ($self->{'table'});

	my $row = "<tr" . &_attribute("id", $args{'row_id'}) . &_attribute("class", $args{'row_class'}) . ">\n";

	if (defined $label) {
		$row .= "\t<td>$label</td>\n\t<td>\n\t\t$html\n\t</td>\n</tr>\n";
	} else {
		$row .= "\t<td colspan='2'>\n\t\t$html\n\t</td>\n</tr>\n";
	}

	$self->_add_row($row);
}

# Adds a table with a column for each of the titles (e.g. IKE and ESP) and
# returns an object for each column. They are used like the form to add
# fields, but they don't create a form of their own (there is no form tag and
# no token): they only lay out the fields. The fields of all columns that have
# the same label are shown in the same row, columns without such a field are
# left empty. The columns share the values and rules of the form and the IDs
# of its fields.
#
#	my ($ike, $esp) = $form->columns("IKE", "ESP");
#
#	$ike->select("IKE_VERSION", _('Key Exchange:'), options => [ ... ]);
#
#	$ike->text("IKE_LIFETIME", _('Lifetime:'), size => 5);
#	$esp->text("ESP_KEYLIFE", _('Lifetime:'), size => 5);
sub columns {
	my ($self, @titles) = @_;

	my $table = { "titles" => \@titles, "order" => [], "rows" => {}, "unlabeled" => 0 };

	$self->_add_row({ "columns" => $table });

	return map { bless({
		"values" => $self->{'values'},
		"rules"  => $self->{'rules'},
		"prefix" => $self->{'prefix'},
		"ids"    => $self->{'ids'},
		"table"  => $table,
		"column" => $_,
	}, ref $self) } (0 .. $#titles);
}

# Puts a field into the cell of a column
sub _add_cell {
	my ($self, $key, $label, $html, %args) = @_;

	my $table = $self->{'table'};

	# Rows without a label are never shared
	$key = "\0" . ++$table->{'unlabeled'} unless (defined $key);

	unless ($table->{'rows'}->{$key}) {
		push(@{ $table->{'order'} }, $key);

		$table->{'rows'}->{$key} = { "label" => $label, "cells" => [],
			"id" => $args{'row_id'}, "class" => $args{'row_class'} };
	}

	$table->{'rows'}->{$key}->{'cells'}->[$self->{'column'}] = $html;
}

# Returns the HTML of a table with columns
sub _columns_html {
	my ($self, $table) = @_;

	my @columns = (0 .. $#{ $table->{'titles'} });

	my $html = "<table class='form'>\n<thead>\n<tr>\n\t<th></th>\n";

	foreach my $title (@{ $table->{'titles'} }) {
		$html .= "\t<th>" . &Header::escape($title) . "</th>\n";
	}

	$html .= "</tr>\n</thead>\n<tbody>\n";

	foreach my $key (@{ $table->{'order'} }) {
		my $row = $table->{'rows'}->{$key};

		$html .= "<tr" . &_attribute("id", $row->{'id'}) . &_attribute("class", $row->{'class'}) . ">\n"
			. "\t<td>" . ($row->{'label'} // "") . "</td>\n";

		foreach my $i (@columns) {
			$html .= "\t<td>" . ($row->{'cells'}->[$i] // "") . "</td>\n";
		}

		$html .= "</tr>\n";
	}

	return $html . "</tbody>\n</table>\n";
}

# Adds a submit button to the end of the form
#
#   name           - The name of the button (default: ACTION, undef for no name)
#   formnovalidate - Submit the form without checking the fields
#                    (e.g. for buttons that reset the settings)
sub submit {
	my ($self, $label, %args) = @_;

	push(@{ $self->{'buttons'} }, $self->button($label, %args));
}

# Adds any HTML (e.g. a button with JavaScript) to the buttons at the end
# of the form
sub submit_html {
	my ($self, $html) = @_;

	push(@{ $self->{'buttons'} }, $html);
}

# Returns the HTML of a submit button (with the same options as submit())
# which can be used in a row
#
#   type - "reset" for a button that resets all fields (default: submit)
sub button {
	my ($self, $label, %args) = @_;

	my $type = $args{'type'} // "submit";

	# Reset buttons don't submit anything
	$args{'name'} = undef if ($type eq "reset" && !exists $args{'name'});

	# Find the icon and the colour of the button (unless they have been passed)
	my ($icon, $style) = &_button_style($label);

	$icon  = delete $args{'icon'}  if (exists $args{'icon'});
	$style = delete $args{'style'} if (exists $args{'style'});

	$args{'class'} = join(" ", "button", (defined $style ? "is-$style" : ()), ($args{'class'} // ()));

	return "<button" . &_attribute("type", $type)
		. &_attribute("name", exists $args{'name'} ? $args{'name'} : "ACTION")
		. &_attribute("value", $label) . &_attributes(%args) . ">"
		. (defined $icon ? &Header::icon($icon, title => "", alt => "") : "")
		. &Header::escape($label) . "</button>";
}

# Returns the icon and the colour (primary or danger) of well-known buttons.
# They are found by their translated labels, which is why this cannot be a
# list that is created when the module is loaded.
sub _button_style {
	my $label = shift;

	my %styles = (
		_('Save')                => [ "save",     "primary" ],
		_('Save and Restart')    => [ "save",     "primary" ],
		_('Add')                 => [ "add",      "primary" ],

		_('Delete')              => [ "delete",   "danger" ],
		_('Remove')              => [ "delete",   "danger" ],
		_('Remove x509')         => [ "delete",   "danger" ],
		_('Remove CA Certificate') => [ "delete", "danger" ],

		_('Update')              => [ "refresh" ],
		_('Back')                => [ "back" ],
		_('Back to Main Page')   => [ "back" ],
		_('Cancel')              => [ "cancel" ],
		_('Export')              => [ "download" ],
		_('Restore')             => [ "upload" ],
		_('Upload CA Certificate') => [ "upload" ],
		_('Reset')               => [ "undo" ],
		_('Restore Defaults')    => [ "undo" ],
		_('Start')               => [ "play" ],
		_('View')                => [ "eye" ],
		_('Show Certificate Revocation List') => [ "eye" ],
		_('Set Time Now')        => [ "clock" ],
	);

	return @{ $styles{$label} || [] };
}

# Returns a row of buttons which each submit their own form
#
# Each button is a hash with:
#   label  - The label of the button
#   name   - The name of the button (default: ACTION, undef for no name)
#   hidden - A reference to a hash with hidden fields
#   action - The URL the form is submitted to (defaults to the current page)
#   method - The method to submit the form (default: post)
#
#	print UI::Form::button_bar(
#		{ label => _('Start') },
#		{ label => _('Stop') },
#	);
sub button_bar {
	my @buttons = @_;

	my @forms = ();

	foreach my $button (@buttons) {
		my %args = %$button;

		my $label  = delete $args{'label'};
		my $action = delete $args{'action'} // $ENV{'SCRIPT_NAME'};
		my $method = delete $args{'method'} // "post";
		my $hidden = delete $args{'hidden'} || {};

		my $html = "<form" . &_attribute("method", $method) . &_attribute("action", $action) . ">";

		# Add the token against cross-site request forgery
		$html .= &Header::csrf_field() if (lc($method) eq "post");

		foreach my $name (sort keys %$hidden) {
			$html .= "<input type='hidden'" . &_attribute("name", $name)
				. &_attribute("value", $hidden->{$name}) . " />";
		}

		$html .= UI::Form->button($label, %args) . "</form>";

		push(@forms, $html);
	}

	return "<table class='form'>\n<tr class='action'>\n\t<td>\n\t\t"
		. join("\n\t\t", @forms) . "\n\t</td>\n</tr>\n</table>\n";
}

# Adds a button to the buttons at the end of the form that submits another
# form of its own (e.g. a button to go back, which must not submit the fields
# of this form or check them). The other form is printed after this one.
#
#   hidden - A reference to a hash with hidden fields of the other form
#
# All other options are the ones of submit().
sub submit_to {
	my ($self, $label, %args) = @_;

	my $hidden = delete $args{'hidden'} || {};
	my $id = $self->{'prefix'} . "-" . ++$self->{'others'};

	my $html = "<form method='post' action='" . &Header::escape($self->{'action'}) . "' id='" . &Header::escape($id) . "'>"
		. &Header::csrf_field();

	foreach my $name (sort keys %$hidden) {
		$html .= "<input type='hidden'" . &_attribute("name", $name)
			. &_attribute("value", $hidden->{$name}) . " />";
	}

	push(@{ $self->{'other_forms'} }, $html . "</form>\n");

	$self->submit($label, name => undef, form => $id, formnovalidate => 1, %args);
}

# Returns the HTML of the form
sub render {
	my $self = shift;

	return $self->start() . $self->fields() . $self->end();
}

# Returns the opening tag of the form with all hidden fields
#
# start(), fields() and end() can be used instead of render() when a form
# spans other content (e.g. multiple boxes).
sub start {
	my $self = shift;

	my $html = "<form" . &_attribute("method", $self->{'method'})
		. &_attribute("action", $self->{'action'}) . &_attribute("name", $self->{'name'})
		. &_attribute("id", $self->{'id'})
		. ($self->{'upload'} ? " enctype='multipart/form-data'" : "") . ">\n";

	# Add the token against cross-site request forgery
	$html .= &Header::csrf_field() . "\n" if (lc($self->{'method'}) eq "post");

	$self->{'started'} = 1;

	$html .= $self->_hidden_html();

	return $html;
}

# Returns the HTML of all sections and the buttons. Fields that are added
# afterwards are returned by the next call.
sub fields {
	my $self = shift;

	# Add any hidden fields that have been added after start()
	my $html = $self->{'started'} ? $self->_hidden_html() : "";

	my @sections = @{ $self->{'sections'} };

	for (my $i = 0; $i < @sections; $i++) {
		my $section = $sections[$i];
		my @rows = @{ $section->{'rows'} };

		# The buttons are shown at the end of the last table
		if ($i == $#sections && @{ $self->{'buttons'} }) {
			push(@rows, "<tr class='action'>\n\t<td colspan='2'>\n\t\t"
				. join("\n\t\t", @{ $self->{'buttons'} }) . "\n\t</td>\n</tr>\n");
		}

		$html .= "<h6" . &_attribute("class", $section->{'class'}) . ">"
			. &Header::escape($section->{'title'})
			. ($section->{'mark_required'} ? " " . &Header::required() : "") . "</h6>\n"
			if (defined $section->{'title'});

		# Put all rows into tables, other HTML goes between them
		my @table = ();

		foreach my $row (@rows, undef) {
			if (!defined $row || ref $row eq "HASH") {
				$html .= "<table class='form'>\n" . join("\n", @table) . "</table>\n" if (@table);
				@table = ();

				# Tables with columns are only complete now
				$html .= (defined $row->{'columns'} ? $self->_columns_html($row->{'columns'}) : $row->{'html'}) . "\n"
					if (defined $row);
			} else {
				push(@table, $row);
			}
		}
	}

	# Start again with an empty section
	$self->{'sections'} = [ { "rows" => [] } ];
	$self->{'buttons'} = [];

	return $html;
}

# Returns the closing tag of the form
sub end {
	my $self = shift;

	return "</form>\n" . join("", @{ $self->{'other_forms'} || [] });
}

# Adds a row to the current section
sub _add_row {
	my ($self, $row) = @_;

	push(@{ $self->{'sections'}->[-1]->{'rows'} }, $row);
}

# Gives a field an ID (unless it has one) and links the label to it. Adds
# the attributes from the rules (unless they have been passed).
sub _label_for {
	my ($self, $name, %args) = @_;

	if (defined $name && $self->{'rules'}) {
		my $rule = &UI::Validate::rule($self->{'rules'}, $name);

		if ($rule) {
			%args = (&UI::Validate::attributes($rule), %args);

			# Explain the range of numbers
			my $help = &UI::Validate::help($rule);

			$args{'help'} = $help if (defined $help && !defined $args{'help'} && !defined $args{'help_html'});
		}
	}

	return %args unless (defined $name || defined $args{'id'});

	unless (defined $args{'id'}) {
		my $id = $self->{'prefix'} . "-" . ($name =~ s/[^A-Za-z0-9_-]/_/gr);

		# Number fields with the same name
		my $n = ++$self->{'ids'}->{$id};
		$id .= "-$n" if ($n > 1);

		$args{'id'} = $id;
	}

	$args{'label_for'} = $args{'id'};

	return %args;
}

# Returns the value of a field
sub _value {
	my ($self, $name, %args) = @_;

	return $args{'value'} if (exists $args{'value'});
	return undef unless (defined $name);

	return $self->{'values'}->{$name};
}

# Adds an input field
sub _input {
	my ($self, $type, $name, $label, %args) = @_;

	%args = $self->_label_for($name, %args);

	$self->row($label, $self->_input_html($type, $name, %args), %args);
}

# Returns the HTML of an input field
sub _input_html {
	my ($self, $type, $name, %args) = @_;

	my $value = $self->_value($name, %args);

	&_mark_invalid($name, \%args);

	return "<input" . &_attribute("type", $type) . &_attribute("name", $name)
		. &_attribute("value", $value) . &_attributes(%args) . " />";
}

# Returns an attribute (if the value is defined)
sub _attribute {
	my ($name, $value) = @_;

	return "" unless (defined $value);

	return " $name='" . &Header::escape($value) . "'";
}

# Returns all attributes from the field options
sub _attributes {
	my %args = @_;

	my $html = "";

	foreach my $attribute (@ATTRIBUTES) {
		$html .= &_attribute($attribute, $args{$attribute});
	}

	foreach my $flag (@FLAGS) {
		$html .= " $flag" if ($args{$flag});
	}

	return $html;
}

# Normalises a list of options to [ value, label, %options ]
sub _options {
	my $options = shift || [];

	my @options = ();

	foreach my $option (@$options) {
		if (ref $option eq "ARRAY") {
			my ($value, $label, %o) = @$option;

			push(@options, [ $value, $label // $value, %o ]);

		# Flatten groups
		} elsif (ref $option eq "HASH") {
			push(@options, &_options($option->{'options'}));

		} else {
			push(@options, [ $option, $option ]);
		}
	}

	return @options;
}

# Returns the HTML for the options of a select box
sub _render_options {
	my ($options, $selected) = @_;

	my $html = "";

	foreach my $option (@{ $options || [] }) {
		if (ref $option eq "HASH") {
			$html .= "<optgroup" . &_attribute("label", $option->{'group'}) . ">\n"
				. &_render_options($option->{'options'}, $selected) . "</optgroup>\n";

			next;
		}

		my ($value, $label, %o) = @{ (&_options([ $option ]))[0] };

		$html .= "<option" . &_attribute("value", $value)
			. ($selected->{$value} ? " selected='selected'" : "")
			. &_attribute("id", $o{'id'}) . &_attribute("class", $o{'class'})
			. ($o{'disabled'} ? " disabled" : "") . ">"
			. &Header::escape($label) . "</option>\n";
	}

	return $html;
}

1;
