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

package UI::Table;

use strict;
use warnings;

=head1 NAME

UI::Table - Renders tables for the web user interface

=head1 SYNOPSIS

	my $table = UI::Table->new(
		columns => [
			{ title => _('IP Address'), sort => "IP" },
			{ title => _('Hostname'),   sort => "HOST" },
			{ title => _('Remark') },
		],
		sorted_by => $settings{'SORT'},
		empty     => _('There are no entries'),
	);

	$table->add_row([ $ip, $hostname, $remark ],
		actions => [
			{ action => _('Edit'),   image => "edit",   hidden => { KEY => $key } },
			{ action => _('Remove'), image => "remove", hidden => { KEY => $key } },
		],
		highlight => ($key eq $editing),
	);

	print $table->render();

A table without rows is not shown at all unless it has been created with
C<empty> (a message that is shown instead of the rows).

All cells are escaped for HTML unless the column has been created with
C<html =E<gt> 1>. A cell can also be a hash with either C<text> (which is
escaped) or C<html> and optionally C<class>, C<title> and C<colspan> (the cells of
the covered columns are skipped). Rows are striped by the stylesheet. Actions are rendered
with Header::action_button() and a legend for all standard icons that have
been used is printed below the table.

This module requires header.pl to be loaded.

=cut

# Create a new table
#
#   columns   - A list of hashes with:
#                 title - The title of the column
#                 title_html - The title as HTML (instead of title)
#                 sort  - The key to sort by this column (makes the title a
#                         button that submits it as SORT_COLUMN)
#                 align - Alignment of the column (left, center, right)
#                 class - Any CSS classes for all cells of the column
#                 html  - If true, cells are not escaped
#                 row_header - The cells of this column are headers of their
#                              row (e.g. the keys of a key/value table)
#                 header_span - The title spans this many columns (the
#                               titles of the following columns are ignored)
#   sorted_by - The key the table is currently sorted by (may end in "Rev")
#   url       - Where sorting is submitted to (defaults to the current page)
#   empty     - A message that is shown if the table has no rows
#   legend    - Print a legend for the actions (default: true)
#   header    - Print a header row with the titles (default: true)
#   id        - The ID of the table
sub new {
	my ($class, %args) = @_;

	my $self = {
		"columns"   => $args{'columns'} || [],
		"sorted_by" => $args{'sorted_by'} // "",
		"url"       => $args{'url'} // $ENV{'SCRIPT_NAME'},
		"empty"     => $args{'empty'},
		"legend"    => $args{'legend'} // 1,
		"header"    => $args{'header'} // 1,
		"id"        => $args{'id'},
		"rows"      => [],
	};

	return bless($self, $class);
}

# Add a row
#
#   $cells    - A list with the content of all cells
#   actions   - A list of action buttons (see Header::action_button()), undef
#               for an empty cell or a hash with "html" for any other content
#   highlight - Highlights the row (e.g. the entry that is being edited)
#   class     - Any additional CSS classes for the row
#   details   - A list of further rows that belong to this row (e.g. a remark)
#               and span the entire table. Each one is a text (which is
#               escaped) or a hash with html and optionally class (for the
#               cell) and row_class (for the row, e.g. "is-hidden").
sub add_row {
	my ($self, $cells, %args) = @_;

	push(@{ $self->{'rows'} }, {
		"cells"     => $cells,
		"actions"   => $args{'actions'} || [],
		"highlight" => $args{'highlight'},
		"class"     => $args{'class'},
		"details"   => $args{'details'} || [],
	});
}

# Returns the number of rows
sub rows {
	my $self = shift;

	return scalar @{ $self->{'rows'} };
}

# Returns the HTML of the table
sub render {
	my $self = shift;

	# A table without rows is not shown, unless it has a message
	return "" if (!$self->rows() && !defined $self->{'empty'});

	my @columns = @{ $self->{'columns'} };

	# Find the maximum number of actions in all rows
	my $actions = 0;

	foreach my $row (@{ $self->{'rows'} }) {
		my $n = scalar @{ $row->{'actions'} };

		$actions = $n if ($n > $actions);
	}

	my $html = "<table class='table'"
		. (defined $self->{'id'} ? " id='" . &Header::escape($self->{'id'}) . "'" : "") . ">\n";

	# Header
	if ($self->{'header'}) {
		$html .= "\t<thead>\n\t\t<tr>\n";

		for (my $i = 0; $i < @columns; $i++) {
			my $column = $columns[$i];
			my $title = $column->{'title_html'} // &Header::escape($column->{'title'} // "");
			my $span = $column->{'header_span'} // 1;

			# Make the title a button if the table can be sorted by this column
			if (defined $column->{'sort'}) {
				my $sort = $column->{'sort'};

				# Show which column the table is sorted by
				if ($self->{'sorted_by'} eq $sort) {
					$title .= " &darr;";
				} elsif ($self->{'sorted_by'} eq "${sort}Rev") {
					$title .= " &uarr;";
				}

				# Sorting changes the settings, so it has to be submitted with POST
				$title = "<form method='post' action='" . &Header::escape($self->{'url'}) . "'>"
					. &Header::csrf_field()
					. "<button type='submit' class='sort' name='SORT_COLUMN' value='" . &Header::escape($sort) . "'>"
					. $title . "</button></form>";
			}

			$html .= "\t\t\t<th" . &_class(&_column_classes($column))
				. ($span > 1 ? " colspan='$span'" : "") . ">$title</th>\n";

			# Skip the columns that are covered by this title
			$i += $span - 1;
		}

		if ($actions) {
			$html .= "\t\t\t<th class='action' colspan='$actions'>" . &Header::escape(_('Action')) . "</th>\n";
		}

		$html .= "\t\t</tr>\n\t</thead>\n";
	}

	# Body
	$html .= "\t<tbody>\n";

	my %icons = ();

	# Rows with details are striped together with their details
	my $details = grep { @{ $_->{'details'} } } @{ $self->{'rows'} };
	my $n = 0;

	foreach my $row (@{ $self->{'rows'} }) {
		my @classes = ();

		push(@classes, ($n++ % 2) ? "is-even" : "is-odd") if ($details);
		push(@classes, "is-warning") if ($row->{'highlight'});
		push(@classes, $row->{'class'}) if ($row->{'class'});

		$html .= "\t\t<tr" . &_class(@classes) . ">\n";

		for (my $i = 0; $i < @columns; $i++) {
			my $column = $columns[$i];
			my $cell = $row->{'cells'}->[$i] // "";
			my @classes = &_column_classes($column);
			my $attributes = "";

			# Cells with options
			if (ref $cell eq "HASH") {
				if (defined $cell->{'class'}) {
					# The alignment of the cell overrides the alignment of the column
					@classes = grep { !/^has-text-(left|centered|right)$/ } @classes
						if ($cell->{'class'} =~ m/\bhas-text-(left|centered|right)\b/);

					push(@classes, $cell->{'class'});
				}

				if (defined $cell->{'title'}) {
					$attributes .= " title='" . &Header::escape($cell->{'title'}) . "'";
				}

				# Let the cell span multiple columns and skip the covered cells
				if (($cell->{'colspan'} // 1) > 1) {
					$attributes .= " colspan='" . int($cell->{'colspan'}) . "'";

					$i += int($cell->{'colspan'}) - 1;
				}

				$cell = defined $cell->{'html'} ? $cell->{'html'} : &Header::escape($cell->{'text'});

			} elsif (!$column->{'html'}) {
				$cell = &Header::escape($cell);
			}

			if ($column->{'row_header'}) {
				$html .= "\t\t\t<th scope='row'" . &_class(@classes) . "$attributes>$cell</th>\n";
			} else {
				$html .= "\t\t\t<td" . &_class(@classes) . "$attributes>$cell</td>\n";
			}
		}

		# Actions
		for (my $i = 0; $i < $actions; $i++) {
			my $action = $row->{'actions'}->[$i];

			# Any HTML (e.g. a link to a graph)
			if ($action && defined $action->{'html'}) {
				$html .= "\t\t\t<td class='action'>$action->{'html'}</td>\n";

			} elsif ($action) {
				$html .= "\t\t\t<td class='action'>" . &Header::action_button(%$action) . "</td>\n";

				# Remember which icons have been used
				$icons{ $action->{'image'} } = 1 if (defined $action->{'image'});
			} else {
				$html .= "\t\t\t<td class='action'></td>\n";
			}
		}

		$html .= "\t\t</tr>\n";

		# Details
		foreach my $detail (@{ $row->{'details'} }) {
			my $colspan = scalar(@columns) + $actions;
			my ($class, $row_class);

			if (ref $detail eq "HASH") {
				$class = $detail->{'class'};
				$row_class = $detail->{'row_class'};

				$detail = $detail->{'html'};
			} else {
				$detail = &Header::escape($detail);
			}

			$html .= "\t\t<tr" . &_class(@classes, "details", $row_class) . ">\n"
				. "\t\t\t<td" . &_class($class) . " colspan='$colspan'>$detail</td>\n\t\t</tr>\n";
		}
	}

	# Show a message if the table is empty
	if (!$self->rows() && defined $self->{'empty'}) {
		my $colspan = scalar(@columns) + $actions;

		$html .= "\t\t<tr>\n\t\t\t<td class='has-text-centered' colspan='$colspan'>"
			. &Header::escape($self->{'empty'}) . "</td>\n\t\t</tr>\n";
	}

	$html .= "\t</tbody>\n</table>\n";

	# Legend for all standard icons that have been used
	if ($self->{'legend'}) {
		# Show both states of toggle buttons
		if ($icons{'on'} || $icons{'off'}) {
			$icons{'on'} = $icons{'off'} = 1;
		}

		my @legend = grep { $icons{$_} } ("on", "off", "edit", "remove", "delete", "info", "download");

		$html .= &Header::legend(@legend) if (@legend);
	}

	return $html;
}

# Returns the CSS classes of a column
sub _column_classes {
	my $column = shift;
	my @classes = ();

	# Align the column with the helpers of the stylesheet
	if (defined $column->{'align'}) {
		push(@classes, ($column->{'align'} eq "center") ? "has-text-centered" : "has-text-$column->{'align'}");
	}
	push(@classes, $column->{'class'}) if (defined $column->{'class'});

	return @classes;
}

# Returns the class attribute (if there are any classes)
sub _class {
	my @classes = grep { defined && $_ ne "" } @_;

	return "" unless (@classes);

	return " class='" . &Header::escape("@classes") . "'";
}

1;
