#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2008  Michael Tremer & Christian Schmidt                      #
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

use UI::Table;

my %mainsettings = ();

&General::readhash("${General::swroot}/main/settings", \%mainsettings);

&Header::showhttpheaders();
&Header::openpage(_('Status Information'), 1, '');

my @modems = map { (split(/\//, $_))[4] } glob("/sys/class/atm/*/device");
foreach (@modems){
	chomp($_);
	&Header::openbox('100%', 'left',"ATM MODEM $_ State");
	my $table = UI::Table->new(
		columns => [
			{ row_header => 1 },
			{ },
		],
		header => 0,
	);
	my $modem=$_;
	foreach my $file (glob("/sys/class/atm/$modem/parameters/*")) {
		next unless (-f $file);

		my $param = (split(/\//, $file))[6];
		my $value = &General::read_file($file) // "";
		chomp($value);

		# Skip anything that is empty
		next if ($value eq "");

		if (!($param =~"uevent")
		  && !($param =~"resource")
		  && !($param eq "")
 		) {

			$table->add_row([ $param, $value ]);
		}
	}
	foreach my $file (glob("/sys/class/atm/$modem/device/*")) {
		next unless (-f $file);

		my $param = (split(/\//, $file))[6];
		my $value = &General::read_file($file) // "";
		chomp($value);

		# Skip anything that is empty
		next if ($value eq "");

		if (!($param =~"uevent")
		  && !($param =~"modalias")
		  && !($param =~"bInterface")
		  && !($param =~"bAlternateSetting")
		  && !($param =~"bNumEndpoints")
		  && !($param =~"config matches")
		  && !($param =~"resource")
		  && !($param eq "")
 		) {

			$table->add_row([ $param, $value ]);
		}
	}
	print $table->render();
	&Header::closebox();
}
&Header::closepage();
