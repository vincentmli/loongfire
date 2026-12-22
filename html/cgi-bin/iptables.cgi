#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2010-2025  IPFire Team  <info@ipfire.org>                     #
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

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";

use UI::Form;
use UI::Table;

# only enable the following for debugging purposes
#use warnings;
#use CGI::Carp 'fatalsToBrowser';

my $debug = 0;
my @iplines;
my $string = "";
my $lines = 0;
my @ipmanlines;
my $manlines = 0;
my @ipnatlines;
my $natlines = 0;
my %chains;
my %chainsman;
my %chainsnat;
my $chainname;
my $selectedchain;
my %netsettings = ();
my %cgiparams=();

&Header::getcgihash(\%cgiparams);

&Header::showhttpheaders();
&Header::openpage(_('iptables'), 1, '');

# This debug is used to see what inputs are done via the cgi and
# what parameters are to be executed

if ( $debug ){
	&Header::openbox('100%', 'center', 'DEBUG');
	my $debugCount = 0;
	foreach my $line (sort keys %cgiparams) {
		print "@{[ &Header::escape($line) ]} = '@{[ &Header::escape($cgiparams{$line}) ]}'<br />\n";
		$debugCount++;
	}
	print "&nbsp;Count: $debugCount\n";
	&Header::closebox();
}

# One form selects the chains of all tables
my $form = UI::Form->new();

print $form->start();

&Header::openbox('100%', 'LEFT', _('iptables'));

# If the cgi is called the first time the default chain is
# used, otherwise if user selected a chains in the selectboxes
# those one are displayed, it is possible to change all 3 at
# the same time

if ( $cgiparams{'selectedchain'} ne "" ){
	my @multi = split(/\|/,$cgiparams{'selectedchain'});
	$selectedchain = $multi[0];
} else {
	$selectedchain = "INPUT";
}

# We´ll get iptables output and examine each line, if the line
# start with an Chain the the name, start- and endline of the
# chain is extracted into a hash

	foreach (&General::system_output({ stderr => 0 }, "/usr/local/bin/getipstat")) {

		$iplines[$lines] = $_;

		if ( $_ =~ /^Chain/  ){

			my @chainstring = split(/ /,$_);

			if ( $chainname ne "" ){
				$chains{$chainname."end"} = $lines-2;
			}

			$chainname = $chainstring[1];
			$chains{$chainname."start"} = $lines;
		}

		$lines++;

	}
	$chains{$chainname."end"} = $lines-1;

# now the chain hash is extracted to get the correct name of the chain
# all chains are displayed as a select box and can be choosen for display
# after this all corresponding lines for the chain are extraced and seperated
# into table rows, sometimes we need to handle leading blank so the offset is
# needed, some lines need to chomp trailing seperators. The interfaces and
# network addresses should be colorized by an extra function to make a nice
# colored gui

	$form->select("selectedchain", undef, selected => $selectedchain,
		options => [ map { s/start$//r } grep { /start$/ } sort keys %chains ]);

	$form->submit(_('Update'));

	print $form->fields();

	$string = $iplines[$chains{$selectedchain."start"}];
	$string =~ s/\s$//gi;

	print "<p><strong>" . &Header::escape($string) . "</strong></p>\n";

	# The titles of the columns are in the line after the name of the chain
	my @titles = split(" ", $iplines[$chains{$selectedchain."start"}+1]);

	my $table = UI::Table->new(columns => [ map { { title => $_ } } (@titles, "") ]);

	for (my $i = $chains{$selectedchain."start"}+2; $i <= $chains{$selectedchain."end"}; $i++) {
		my @line = split(" ", $iplines[$i]);

		$table->add_row([
			@line[0 .. 4],

			# Colourise the interfaces and networks
			(map { { html => &Header::colorize(&Header::escape($_)) } } @line[5 .. 8]),

			join(" ", @line[9 .. $#line]),
		]);
	}

	print $table->render();
&Header::closebox();

## MANGLE
&Header::openbox('100%', 'LEFT', _('IPTable Mangles'));

# If the cgi is called the first time the default chain is
# used, otherwise if user selected a chains in the selectboxes
# those one are displayed, it is possible to change all 3 at
# the same time

if ( $cgiparams{'selectedchain'} ne "" ){
	my @multi = split(/\|/,$cgiparams{'selectedchain'});
	$selectedchain = $multi[1];
} else {
	$selectedchain = "PREROUTING";
}

# We´ll get iptables output and examine each line, if the line
# start with an Chain the the name, start- and endline of the
# chain is extracted into a hash

	foreach (&General::system_output({ stderr => 0 }, "/usr/local/bin/getipstat", "-m")) {

		$ipmanlines[$manlines] = $_;

		if ( $_ =~ /^Chain/  ){

			my @chainstring = split(/ /,$_);

			if ( $chainname ne "" ){
				$chainsman{$chainname."end"} = $manlines-2;
			}

			$chainname = $chainstring[1];
			$chainsman{$chainname."start"} = $manlines;
		}

		$manlines++;

	}
	$chainsman{$chainname."end"} = $manlines-1;

# now the chain hash is extracted to get the correct name of the chain
# all chains are displayed as a select box and can be choosen for display
# after this all corresponding lines for the chain are extraced and seperated
# into table rows, sometimes we need to handle leading blank so the offset is
# needed, some lines need to chomp trailing seperators. The interfaces and
# network addresses should be colorized by an extra function to make a nice
# colored gui

	$form->select("selectedchain", undef, selected => $selectedchain,
		options => [ map { s/start$//r } grep { /start$/ } sort keys %chainsman ]);

	$form->submit(_('Update'));

	print $form->fields();

	$string = $ipmanlines[$chainsman{$selectedchain."start"}];
	$string =~ s/\s$//gi;

	print "<p><strong>" . &Header::escape($string) . "</strong></p>\n";

	# The titles of the columns are in the line after the name of the chain
	my @titles = split(" ", $ipmanlines[$chainsman{$selectedchain."start"}+1]);

	my $table = UI::Table->new(columns => [ map { { title => $_ } } (@titles, "") ]);

	for (my $i = $chainsman{$selectedchain."start"}+2; $i <= $chainsman{$selectedchain."end"}; $i++) {
		my @line = split(" ", $ipmanlines[$i]);

		# Mangles with marks need to be converted from hex to number to show the correct QoS class
		$table->add_row([
			@line[0 .. 4],

			# Colourise the interfaces and networks
			(map { { html => &Header::colorize(&Header::escape($_)) } } @line[5 .. 8]),

			join(" ", map { /^0x/ ? hex($_) : $_ } @line[9 .. $#line]),
		]);
	}

	print $table->render();
&Header::closebox();

## NAT
&Header::openbox('100%', 'LEFT', _('IPTable Network Address Translation'));

# If the cgi is called the first time the default chain is
# used, otherwise if user selected a chains in the selectboxes
# those one are displayed, it is possible to change all 3 at
# the same time

if ( $cgiparams{'selectedchain'} ne "" ){
	my @multi = split(/\|/,$cgiparams{'selectedchain'});
	$selectedchain = $multi[2];
} else {
	$selectedchain = "PREROUTING";
}

# We´ll get iptables output and examine each line, if the line
# start with an Chain the the name, start- and endline of the
# chain is extracted into a hash

	foreach (&General::system_output({ stderr => 0 }, "/usr/local/bin/getipstat", "-n")) {

		$ipnatlines[$natlines] = $_;

		if ( $_ =~ /^Chain/  ){

			my @chainstring = split(/ /,$_);

			if ( $chainname ne "" ){
				$chainsnat{$chainname."end"} = $natlines-2;
			}

			$chainname = $chainstring[1];
			$chainsnat{$chainname."start"} = $natlines;
		}

		$natlines++;

	}
	$chainsnat{$chainname."end"} = $natlines-1;

# now the chain hash is extracted to get the correct name of the chain
# all chains are displayed as a select box and can be choosen for display
# after this all corresponding lines for the chain are extraced and seperated
# into table rows, sometimes we need to handle leading blank so the offset is
# needed, some lines need to chomp trailing seperators. The interfaces and
# network addresses should be colorized by an extra function to make a nice
# colored gui

	$form->select("selectedchain", undef, selected => $selectedchain,
		options => [ map { s/start$//r } grep { /start$/ } sort keys %chainsnat ]);

	$form->submit(_('Update'));

	print $form->fields();

	$string = $ipnatlines[$chainsnat{$selectedchain."start"}];
	$string =~ s/\s$//gi;

	print "<p><strong>" . &Header::escape($string) . "</strong></p>\n";

	# The titles of the columns are in the line after the name of the chain
	my @titles = split(" ", $ipnatlines[$chainsnat{$selectedchain."start"}+1]);

	my $table = UI::Table->new(columns => [ map { { title => $_ } } (@titles, "") ]);

	for (my $i = $chainsnat{$selectedchain."start"}+2; $i <= $chainsnat{$selectedchain."end"}; $i++) {
		my @line = split(" ", $ipnatlines[$i]);

		$table->add_row([
			@line[0 .. 4],

			# Colourise the interfaces and networks
			(map { { html => &Header::colorize(&Header::escape($_)) } } @line[5 .. 8]),

			join(" ", @line[9 .. $#line]),
		]);
	}

	print $table->render();
&Header::closebox();

print $form->end();

&Header::closepage();
