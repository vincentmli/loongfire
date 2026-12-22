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

package UI::Empty;

use strict;
use warnings;

=head1 NAME

UI::Empty - Explains why there is nothing to show

=head1 SYNOPSIS

	print UI::Empty->new(
		icon  => "hardware",
		title => _('No Sensors'),
		text  => _('This system has no sensors.'),
	)->render();

A page that has nothing to show (e.g. because there is no data, yet) should
say why and what to do instead of staying empty. The icon is the name of an
icon (see Header::icon()), the title is shown below it and the text
explains the reason. Only the title is required.

The title and the text are escaped for HTML. This module requires header.pl
to be loaded.

=cut

# Creates a new empty state
#
#   title - What is empty (required)
#   text  - Why it is empty and what the user can do
#   icon  - The icon above the title (default: empty)
sub new {
	my ($class, %args) = @_;

	my $self = {
		"title" => $args{'title'} // "",
		"text"  => $args{'text'},
		"icon"  => $args{'icon'} // "empty",
	};

	return bless($self, $class);
}

# Returns the HTML
sub render {
	my $self = shift;

	my $html = "<section class='section empty'>\n";

	$html .= "\t" . &Header::icon($self->{'icon'}, title => "", alt => "") . "\n";
	$html .= "\t<h2 class='empty-title'>" . &Header::escape($self->{'title'}) . "</h2>\n";
	$html .= "\t<p>" . &Header::escape($self->{'text'}) . "</p>\n" if (defined $self->{'text'} && $self->{'text'} ne "");
	$html .= "</section>\n";

	return $html;
}

1;
