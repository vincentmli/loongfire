#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2005-2021  IPFire Team                                        #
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
use URI;
use Text::Wrap;
use experimental 'smartmatch';

# debugging
#use warnings;
#use CGI::Carp 'fatalsToBrowser';

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";
require "${General::swroot}/graphs.pl";

use UI::Validate;

### Process GET parameters ###
# URL format: /?graph=[graph name]&object=[object]&range=[time range]&width=[pixels]&height=[pixels]
#   &format=[svg|pdf|png]&download=1&title=1
my $uri = URI->new($ENV{'REQUEST_URI'});
my %query = $uri->query_form;

my $graph = $query{'graph'} // '';
my $object = $query{'object'} // '';
my $range = lc ($query{'range'} // ''); # lower case
my $format = lc ($query{'format'} || 'svg');
my $download = $query{'download'} ? 1 : 0;

# Set once the HTTP headers have been sent
my $headers_sent = 0;

# Use the requested dimensions if they are within the limits
my $width = _dimension("width");
my $height = _dimension("height");

# Downloads are always rendered in the same size
if ($download && exists $Graphs::download_sizes{$format}) {
	($width, $height) = @{ $Graphs::download_sizes{$format} };
}

# Check parameters
my @rules = (
	"graph"  => { type => "pattern", pattern => qr/[\w\-.,; ]+/, required => 1 },
	"object" => { type => "pattern", pattern => qr/[^\x00-\x1f\x7f]*/ },
	"range"  => { type => "one_of", choices => \@Graphs::time_ranges, required => 1 },
	"format" => { type => "one_of", choices => [ keys %Graphs::formats ], required => 1 },
);

if (&UI::Validate::check({ "graph" => $graph, "object" => $object, "range" => $range, "format" => $format }, \@rules)) {
	_error("URL parameters missing or malformed.");
	exit;
}

### Create graphs ###
# Graphs are first grouped by their origin.
# This is because some graph categories require special parameter handling.
my $graphstatus = '';

# Legacy graphs can only be rendered as SVG
if (&Graphs::is_legacy($graph) && ($format ne "svg")) {
	$graphstatus = "This graph can only be rendered as SVG";

# QoS
} elsif ($graph =~ /^qos-(.*)$/) {
	_start_output();
	$graphstatus = Graphs::updateqosgraph($1, $range);

# Try to render any other graphs with telemetryd
} else {
	my $data;

	($graphstatus, $data) = Graphs::render($graph, $object, $range,
		"format" => $format,
		"width"  => $width,
		"height" => $height,

		# Downloads are not shown next to the text of the page
		"font_size" => ($download ? undef : $Graphs::FONT_SIZE),
		"font"      => ($download ? undef : $Graphs::FONT),

		# Downloads and graphs in the overlay have no other context, so they need a title
		"title"  => ($download || $query{'title'}),
	);

	# Send the graph
	unless ($graphstatus) {
		_start_output();
		print $data;
	}
}

### Print error message ###
# Add request parameters for debugging
if($graphstatus) {
	$graphstatus = "$graphstatus\n($graph, $object, $range, $format)";

	# Save message in system log for further inspection
	General::log($graphstatus);

	_error($graphstatus);
}

###--- Internal functions ---###

# Returns the requested dimension or the default
sub _dimension {
	my ($name) = @_;

	my $value = $query{$name} // '';
	my ($min, $max) = @{ $Graphs::LIMITS{$name} };

	if (&General::is_number($value, $min, $max)) {
		return $value;
	}

	return ($name eq "width") ? $Graphs::WIDTH : $Graphs::HEIGHT;
}

# Send HTTP headers
# (don't print any non-image data to STDOUT afterwards)
sub _start_output {
	$headers_sent = 1;

	print "Cache-Control: no-cache, no-store\n";

	# Save downloads as file
	if ($download) {
		&Header::download_headers(_filename(), $Graphs::formats{$format});
		return;
	}

	print "Content-Type: $Graphs::formats{$format}\n";
	print "\n"; # End of HTTP headers
}

# Returns a filename for downloads, e.g. InterfaceThroughput-green0-week.pdf
sub _filename {
	my $filename = join("-", $graph, ($object ? $object : ()), $range);

	# Replace anything that might not be safe in a filename
	$filename =~ s/[^A-Za-z0-9_.-]/_/g;

	return "${filename}.${format}";
}

# Sends an error message
sub _error {
	my ($message) = @_;

	# Legacy graphs might fail after the headers have been sent
	if ($headers_sent) {
		_print_error($message);
		return;
	}

	# Downloads cannot show an image, so we send the message as text
	if ($download) {
		print "Status: 500 Internal Server Error\n";
		print "Cache-Control: no-cache, no-store\n";
		print "Content-Type: text/plain; charset=utf-8\n";
		print "\n";

		print "$message\n";
		return;
	}

	print "Cache-Control: no-cache, no-store\n";
	print "Content-Type: image/svg+xml\n";
	print "\n";

	_print_error($message);
}

# Print error message to SVG output
sub _print_error {
	my ($message) = @_;

	# Prepare image options
	my %img = (
		'width' => $width,
		'height' => $height,
		'text_center' => int($width / 2),
		'line_height' => 20,
		'font_family' => "DejaVu Sans, Helvetica, sans-serif" # Matching the IPFire theme
	);

	# Line-wrap message to fit image (adjust to font width if necessary)
	local($Text::Wrap::columns) = int($img{'width'} / 10);
	$message = wrap('', '', $message);

	# Create new image with fixed background and border
	print <<END
<?xml version="1.0" encoding="UTF-8"?>
<svg width="$img{'width'}px" height="$img{'height'}px" viewBox="0 0 $img{'width'} $img{'height'}" version="1.1" xmlns="http://www.w3.org/2000/svg">
	<!-- Background -->
	<rect width="100%" height="100%" fill="white"/>
	<rect width="100%" height="100%" fill="none" stroke="red" stroke-width="2" transform="scale(0.95)" transform-origin="center"/>
	<!-- Message -->
	<text x="$img{'text_center'}" y="50" font-size="20" font-family="$img{'font_family'}" text-anchor="middle">- @{[ _('Error') ]} -</text>
	<text x="$img{'text_center'}" y="90" font-size="14" font-family="$img{'font_family'}" text-anchor="middle">
END
;

	# Print message lines
	my $shift_y = 0; # Shifts text along y-axis
	foreach my $line (split(/\n/, $message)) {
		if($line ne "") { # Don't create empty tspan elements
			print <<END
		<tspan x="$img{'text_center'}" dy="$shift_y">@{[ &Header::escape($line) ]}</tspan>
END
;
			$shift_y = $img{'line_height'};
		} else { # Create blank lines by summing up unused line height
			$shift_y += $img{'line_height'};
		}
	}

	# Finish SVG output
	print <<END
	</text>
</svg>
END
;
}
