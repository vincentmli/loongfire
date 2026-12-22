#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2007  Michael Tremer & Christian Schmidt                      #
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

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/location-functions.pl";
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";

require "${General::swroot}/location-functions.pl";

use UI::Table;

&Header::showhttpheaders();

&Header::openpage(_('Countries'), 1, '');

&Header::openbox('100%', 'left', _('Country Codes and Flags'));

my $table = UI::Table->new(
	columns => [
		{ title => _('Flag'), html => 1 },
		{ title => _('Code') },
		{ title => _('Country'), align => "left" },
		{ },
		{ title => _('Flag'), html => 1 },
		{ title => _('Code') },
		{ title => _('Country'), align => "left" },
	],
);

# Get a list of all supported country codes.
my @countries = &Location::Functions::get_locations();

my @cells = ();

# Loop through whole country list.
foreach my $country (@countries) {
	# Convert country code into upper case.
	$country = uc($country);

	# Get flag icon for of the country.
	my $flag_icon = &Location::Functions::get_flag_icon($country);

	# Get country name.
	my $name = &Location::Functions::get_full_country_name($country);

	my $html_country = &Header::escape($country);

	# Separate the second country of a row
	push(@cells, "") if (@cells);

	push(@cells,
		"<a id='$html_country'>" . &Header::icon($flag_icon, title => $country) . "</a>",
		$country,
		$name,
	);

	# Show two countries in each row
	if (@cells == 7) {
		$table->add_row([ @cells ]);
		@cells = ();
	}
}

# Add the last country if we have an uneven amount
$table->add_row([ @cells ]) if (@cells);

print $table->render();

&Header::closebox();

print <<END
<p class='has-text-centered'>
	<a href='@{[ &Header::escape($ENV{'HTTP_REFERER'}) ]}'>@{[ &Header::icon("back") ]}</a>
</p>
END
;


&Header::closepage();
