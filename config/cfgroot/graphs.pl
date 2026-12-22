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

package Graphs;

use strict;
use RRDs;
use URI::Escape;

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/lang.pl";

# Default dimensions of the graphs
our $WIDTH  = 960;
our $HEIGHT = 480;

# Size of the text in graphs on the screen (in pixels), larger sizes make the
# columns of the legend too wide for the graph
our $FONT_SIZE = 13;

# The font of the title and the axes of graphs on the screen (the legend remains monospaced)
our $FONT = "Prompt";

# Limits for the dimensions that can be requested
our %LIMITS = (
	"width"  => [ 200, 3840 ],
	"height" => [ 100, 2160 ],
);

# All formats that graphs can be rendered in and their media types
our %formats = (
	"svg"  => "image/svg+xml",
	"pdf"  => "application/pdf",
	"png"  => "image/png",
);

# Formats that graphs can be downloaded in
our @downloads = ("pdf", "png");

# Downloads are always rendered in the same size (PDF is A4 landscape in points)
our %download_sizes = (
	"pdf" => [  842, 595 ],
	"png" => [ 1600, 900 ],
);

# Size of the actual data area within the image, without labeling (in pixels)
our %canvas_size = ('width' => $WIDTH, 'height' => $HEIGHT);

# List of all available time ranges
our @time_ranges = ("hour", "day", "week", "month", "year");

# Translated names of the time ranges
my %time_range_names = (
	"hour"  => _('Hour'),
	"day"   => _('Day'),
	"week"  => _('Week'),
	"month" => _('Month'),
	"year"  => _('Year'),
);

my $ERROR;

my @GRAPH_ARGS = (
	# Output format
	"--imgformat", "SVG",

	# No border
	"--border", "0",

	# For a more 'organic' look
	"--slope-mode",

	# Watermark
	"-W www.ipfire.org",

	# Canvas width/height
	"-w $canvas_size{'width'}",
	"-h $canvas_size{'height'}",

	# Use alternative grid
	"--alt-y-grid",
);


# The colours of graphs (e.g. of the classes of QoS)
our %color = (
	"color1" => "#CD5B45",
	"color2" => "#EE6A50",
	"color3" => "#FF7256",
	"color4" => "#EE9572",
	"color5" => "#FFA07A",
	"color6" => "#CDAF95",
	"color7" => "#EECBAD",
	"color8" => "#FFDAB9",
	"color9" => "#FFE4C4",
	"color10" => "#FFCCCC",
	"color11" => "#0000FF",
	"color12" => "#00FF00",
	"color13" => "#FF0000",
	"color14" => "#FFD700",
	"color15" => "#CCCCCC",
	"color16" => "#40E0D0",
	"color17" => "#90EE90",
	"color18" => "#F4A460",
	"color19" => "#EAE9EE",
	"color20" => "#D6D6D6",
	"color21" => "#FFFFFF",
	"color22" => "#F0F0F0",
	"color23" => "#FF00FF",
	"color24" => "#6464FF",
	"color25" => "#FF6464",
);

my %mainsettings = ();
&General::readhash("${General::swroot}/main/settings", \%mainsettings);

if ( $mainsettings{'RRDLOG'} eq "" ){
	$mainsettings{'RRDLOG'}="/var/log/rrd";
	&General::writehash("${General::swroot}/main/settings", \%mainsettings);
}

# Set once the time range selector has been printed
my $range_selector_printed = 0;

# Prints the selector for the time range of all graphs on the page (only once)
sub range_selector() {
	return if ($range_selector_printed++);

	print <<END;
		<nav class="graph-ranges">
			<ul>
END

	foreach my $range (@time_ranges) {
		print <<END;
				<li>
					<button type="button" data-range="$range">
						$time_range_names{$range}
					</button>
				</li>
END
	}

	print <<END;
			</ul>
		</nav>
END
}

# Returns true if the graph is not being rendered by telemetryd (e.g. QoS)
sub is_legacy($) {
	my $graph = shift;

	return ($graph =~ /^(qos)-/);
}

# Prints a box with a graph
#
# The image will be loaded by rrdimage.js for the time range that has been
# selected for the whole page. The retention tells how far back (in seconds)
# the data of the graph is reaching, so that longer ranges can be hidden. The
# description explains what the graph shows.
sub makegraphbox {
	my ($name, $object, $retention, $description) = @_;

	# Make sure that there is a time range selector on the page
	&range_selector();

	# Compose a unique ID for each graph and object which must not contain any whitespace
	my $id = join("-", "rrdimg", map { URI::Escape::uri_escape($_, "^A-Za-z0-9_-") } ($name, ($object ? $object : ())));

	# Escape everything that goes into the HTML
	my $html_id     = &Header::escape($id);
	my $html_name   = &Header::escape($name);
	my $html_object = &Header::escape($object // "");

	# Only pass the retention if we know it
	my $html_retention = ($retention && &General::is_number($retention)) ? " data-retention=\"$retention\"" : "";

	print <<END;
		<div class="graph" id="$html_id" data-graph="$html_name" data-object="$html_object"$html_retention>
			<img alt="@{[ _('Graph') ]} ($html_name)">
END

	# Explain what the graph shows
	if ($description) {
		print <<END;
			<p class="graph-description">@{[ &Header::escape($description) ]}</p>
END
	}

	# Offer downloads for all graphs from telemetryd (links are set by rrdimage.js)
	unless (&is_legacy($name)) {
		print <<END;
			<ul class="graph-downloads">
				<li>@{[ &Header::icon("download", title => _('Download'), class => "is-small") ]}</li>
END

		foreach my $format (@downloads) {
			print <<END;
				<li><a data-format="$format" download>@{[ uc $format ]}</a></li>
END
		}

		print <<END;
			</ul>
END
	}

	print <<END;
		</div>
END
}

# Asks telemetryd what it knows about a graph
#
# Returns a hash with:
#   available - True if there is data for this graph
#   title     - The (translated) title of the graph
#   vlabel    - The (translated) label of the vertical axis
#   retention - How far back (in seconds) the data is reaching (if known)
#   description - A short explanation of what the graph shows (if any)
#
# Should we fail to check, we will assume that the graph can be rendered so
# that the user sees whatever error comes up.
sub check($$) {
	my $graph = shift;
	my $object = shift;

	my %info = ( "available" => 1 );

	my @output = &General::system_output("telemetry-graph", "--check",
		"--locale=" . &Lang::FindLocale($General::mainsettings{"LANGUAGE"}),
		"--", $graph, ($object ? $object : ()));

	# telemetry-graph exits with 2 if there is no data, anything else is an error
	my $r = $? >> 8;
	return %info unless ($r == 0 || $r == 2);

	# Parse the output (one key=value per line)
	foreach my $line (@output) {
		chomp($line);

		if ($line =~ m/^([a-z]+)=(.*)$/) {
			$info{$1} = $2;
		}
	}

	$info{'available'} = ($r == 2) ? 0 : 1;

	return %info;
}

# Expands a list of graphs
#
# Each graph is a hash with:
#   title   - The title (or a function that returns the title for an object),
#             telemetryd's title will be used if there is none
#   graph   - The name of the graph
#   object  - An object (optional)
#   objects - A list of objects (or a function that returns them) to show
#             the graph once for each of them (optional)
#   detail  - Shows the graph in a section that has to be opened first
#
# Returns a list with one hash for each graph and object that has data.
sub expand(@) {
	my @graphs = ();

	foreach my $graph (@_) {
		my @objects = ($graph->{'object'});

		# Expand the objects
		if (exists $graph->{'objects'}) {
			if (ref $graph->{'objects'} eq "CODE") {
				@objects = $graph->{'objects'}->();
			} else {
				@objects = @{ $graph->{'objects'} };
			}
		}

		foreach my $object (@objects) {
			my %info = &check($graph->{'graph'}, $object);

			# Skip any graphs that have no data
			next unless ($info{'available'});

			my $title = $graph->{'title'};

			# Call the title function
			if (ref $title eq "CODE") {
				$title = $title->($object);
			}

			push(@graphs, {
				"title"  => $title // $info{'title'} // $graph->{'graph'},
				"graph"  => $graph->{'graph'},
				"object"    => $object,
				"detail"    => $graph->{'detail'},
				"retention" => $info{'retention'},
				"description" => $info{'description'},
			});
		}
	}

	return @graphs;
}

# Returns the URL of the page that shows a graph on its own
sub url($$) {
	my $graph = shift;
	my $object = shift;

	my $url = "/cgi-bin/graph.cgi?graph=" . URI::Escape::uri_escape($graph);

	if ($object) {
		$url .= "&object=" . URI::Escape::uri_escape($object);
	}

	return $url;
}

# Returns an icon that links to a graph if there is data for it (for tables).
# The link can go to another page instead of the graph alone.
sub icon($$;$) {
	my $graph = shift;
	my $object = shift;
	my $url = shift // &url($graph, $object);

	my %info = &check($graph, $object);
	return "" unless ($info{'available'});

	return "<a href='" . &Header::escape($url) . "'>"
		. &Header::icon("monitor", title => _('Show Graph')) . "</a>";
}

# Returns the title of a graph as HTML which links to the graph on its own page
sub title($) {
	my $graph = shift;

	my $title = &Header::escape($graph->{'title'});

	# Legacy graphs cannot be shown on their own
	return $title if (&is_legacy($graph->{'graph'}));

	return "<a class='graph-title' href='" . &Header::escape(&url($graph->{'graph'}, $graph->{'object'})) . "'>$title</a>";
}

# Prints a list of graphs that has been expanded before
sub print_graphs(@) {
	my @graphs = @_;

	# Show the time range selector above all graphs
	&range_selector() if (@graphs);

	# Show all regular graphs
	foreach my $graph (grep { !$_->{'detail'} } @graphs) {
		&Header::graph(&title($graph), $graph->{'graph'}, $graph->{'object'},
			$graph->{'retention'}, $graph->{'description'});
	}

	# Show all detailed graphs which will only be loaded when they are being opened (by rrdimage.js)
	my @details = grep { $_->{'detail'} } @graphs;

	if (@details) {
		print "<details class=\"graphs\">\n";
		print "	<summary>@{[ _('More Graphs') ]}</summary>\n";

		foreach my $graph (@details) {
			&Header::opensection(&title($graph));
			&makegraphbox($graph->{'graph'}, $graph->{'object'},
				$graph->{'retention'}, $graph->{'description'});
			&Header::closesection();
		}

		print "</details>\n";
	}
}

# Shows a list of graphs (see expand() for the format)
#
# Any graphs that have no data will be skipped.
#
# Returns the number of graphs that have been shown.
sub show(@) {
	my @graphs = &expand(@_);

	&print_graphs(@graphs);

	return scalar @graphs;
}

# Shows a list of graphs (like show()) under a heading (unless the title is empty)
#
# The section will only be shown if at least one of the graphs has data.
# An optional function can be passed as "content" which is being called
# to print anything else into the section after the graphs.
#
# Returns the number of graphs that have been shown.
sub section($@) {
	my $title = shift;
	my @graphs = ();
	my $content;

	# Find any content
	foreach my $graph (@_) {
		if (ref $graph eq "CODE") {
			$content = $graph;
		} else {
			push(@graphs, $graph);
		}
	}

	@graphs = &expand(@graphs);

	# Show nothing at all if there is nothing to show
	return 0 unless (@graphs || $content);

	# Show the time range selector above the first section
	&range_selector() if (@graphs);

	print "<section class=\"graphs-group\">\n";
	print "	<h2 class=\"title\">@{[ &Header::escape($title) ]}</h2>\n" if ($title);

	&print_graphs(@graphs);

	# Print any extra content
	$content->() if ($content);

	print "</section>\n";

	return scalar @graphs;
}

# Renders a graph with telemetryd
#
# Options:
#   format - One of %formats (default: svg)
#   width  - Width in pixels
#   height - Height in pixels
#   title  - Shows the title in the graph
#
# Returns an error message (or undef) and the rendered graph
sub render($$$%) {
	my $graph = shift;
	my $object = shift;
	my $range = shift;
	my %options = @_;

	my $format = $options{'format'} || "svg";
	my $width  = $options{'width'}  || $WIDTH;
	my $height = $options{'height'} || $HEIGHT;

	my @args = (
		# Format
		"--format=" . uc($format),

		# Dimensions
		"--width=${width}",
		"--height=${height}",

		# Locale
		"--locale=" . &Lang::FindLocale($General::mainsettings{"LANGUAGE"}),

		# Range
		"--since=1 ${range} ago",
	);

	# Scale the text if requested
	if ($options{'font_size'}) {
		push(@args, "--font-size=$options{'font_size'}");
	}

	# Use another font if requested
	if ($options{'font'}) {
		push(@args, "--font=$options{'font'}");
	}

	# Don't show the title unless requested
	unless ($options{'title'}) {
		push(@args, "--omit-title");
	}

	# Terminate any options so that the graph and object are never parsed as one
	push(@args, "--", $graph);

	# Optionally add the object
	if ($object) {
		push(@args, $object);
	}

	# Render the graph
	my @output = &General::system_output("telemetry-graph", @args);

	# Return any errors
	if ($?) {
		return ("telemetry-graph failed with exit code " . ($? >> 8) . ": " . join("", @output));
	}

	return (undef, join("", @output));
}

sub updateqosgraph {

	my $period = $_[1];
	my %qossettings = ();
	&General::readhash("${General::swroot}/qos/settings", \%qossettings);

	my $classentry = "";
	my @classes = ();
	my @classline = ();
	my $classfile = "/var/ipfire/qos/classes";

	$qossettings{'DEV'} = $_[0];
	if ( $qossettings{'DEV'} eq $qossettings{'RED_DEV'} ) {
		$qossettings{'CLASSPRFX'} = '1';
	} else {
		$qossettings{'CLASSPRFX'} = '2';
	}

	my $ERROR="";
	my $count="1";
	my %colorMap = (); # maps traffic classes to graph colors

	my @command = (
		@GRAPH_ARGS,
		"-",
		"--start",
		"-1".$period,
		"-r",
		"-v "._('Bytes per Second'),
		"--color=SHADEA".$color{"color19"},
		"--color=SHADEB".$color{"color19"},
		"--color=BACK".$color{"color21"},
		"COMMENT:".sprintf("%-28s",_('Caption')),
		"COMMENT:".sprintf("%15s",_('Maximal')),
		"COMMENT:".sprintf("%15s",_('Average')),
		"COMMENT:".sprintf("%15s",_('Minimal')),
		"COMMENT:".sprintf("%15s",_('Current'))."\\j"
	);

		-e $classfile or die "Unable to read $classfile";
		@classes = &General::read_file($classfile, { keep_newlines => 1 });

		foreach $classentry (sort @classes){
			@classline = split( /\;/, $classentry );

			# create class <-> color mapping
			my $colorKey = uc $classline[8]; # upper case class name as key
			if(! exists $colorMap{$colorKey}) {
				# add missing color to table, use colors 11-25
				my $colorIndex = 11 + ((scalar keys %colorMap) % 15);
				$colorMap{$colorKey} = "$color{\"color$colorIndex\"}";
			}

			if ( $classline[0] eq $qossettings{'DEV'} ){
				push(@command, "DEF:$classline[1]=$mainsettings{'RRDLOG'}/class_$qossettings{'CLASSPRFX'}-$classline[1]_$qossettings{'DEV'}.rrd:bytes:AVERAGE");

				# get color to be used for this graph
				my $graphColor = $colorMap{$colorKey};

				if ($count eq "1") {
					push(@command, "AREA:$classline[1]$graphColor:@{[ _('Class') ]} $classline[1] -".sprintf("%15s",$classline[8]));
				} else {
					push(@command, "STACK:$classline[1]$graphColor:@{[ _('Class') ]} $classline[1] -".sprintf("%15s",$classline[8]));
				}

				push(@command, "GPRINT:$classline[1]:MAX:%8.1lf %sBps"
						, "GPRINT:$classline[1]:AVERAGE:%8.1lf %sBps"
						, "GPRINT:$classline[1]:MIN:%8.1lf %sBps"
						, "GPRINT:$classline[1]:LAST:%8.1lf %sBps\\j");
				$count++;
			}
		}
		RRDs::graph (@command);
		$ERROR = RRDs::error;
		return "Error in RRD::graph for qos device ".$qossettings{'DEV'}.": ".$ERROR."\n" if $ERROR;
}

# Returns a pie chart as SVG
#
# Takes a list of slices which are lists with a label and a value. The slices
# have the classes pie-1 to pie-10 (repeating) which colour them, so that
# other elements (e.g. the rows of a table) can use the same colours.
sub pie_chart(@) {
	my @slices = grep { $_->[1] > 0 } @_;

	my $total = 0;
	$total += $_->[1] foreach (@slices);

	return "" unless ($total);

	my $svg = "<svg class='pie-chart' viewBox='-1 -1 2 2' role='img'>\n";

	# Start at the top
	my $angle = -atan2(1, 1) * 2;
	my $pi = atan2(1, 1) * 4;

	for (my $i = 0; $i < @slices; $i++) {
		my ($label, $value) = @{ $slices[$i] };

		my $fraction = $value / $total;
		my $class = "pie-" . ($i % 10 + 1);
		my $title = "<title>" . &Header::escape($label) . ": $value ("
			. sprintf("%.1f", $fraction * 100) . "%)</title>";

		# A single slice is a circle
		if (@slices == 1) {
			$svg .= "<circle class='$class' r='1'>$title</circle>\n";
			last;
		}

		my ($x1, $y1) = (cos($angle), sin($angle));
		$angle += $fraction * 2 * $pi;
		my ($x2, $y2) = (cos($angle), sin($angle));

		my $large = ($fraction > 0.5) ? 1 : 0;

		$svg .= sprintf("<path class='%s' d='M 0 0 L %.4f %.4f A 1 1 0 %d 1 %.4f %.4f Z'>%s</path>\n",
			$class, $x1, $y1, $large, $x2, $y2, $title);
	}

	$svg .= "</svg>\n";

	return $svg;
}

1;
