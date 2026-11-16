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

my %color = ();
my %mainsettings = ();

&General::readhash("${General::swroot}/main/settings", \%mainsettings);
&General::readhash("/srv/web/ipfire/html/themes/ipfire/include/colors.txt", \%color);

&Header::showhttpheaders();
&Header::openpage(_('Status Information'), 1, '');
&Header::openbigbox('100%', 'left');

my @modems = map { (split(/\//, $_))[4] } glob("/sys/class/atm/*/device");
foreach (@modems){
	chomp($_);
	&Header::openbox('100%', 'left',"ATM MODEM $_ State");
	my $lines=0;
	print "<center><table>";
	my $modem=$_;
	foreach my $file (glob("/sys/class/atm/$modem/parameters/*")) {
		next unless (-f $file);

		my $param = (split(/\//, $file))[6];
		my $value = &read_file($file);

		# Skip anything that is empty
		next if ($value eq "");

		if (!($param =~"uevent")
		  && !($param =~"resource")
		  && !($param eq "")
 		) {

			$lines++;
			if ($lines % 2){
		    		print "<tr bgcolor='$color{'color22'}'>";
			}else{
				print "<tr bgcolor='$color{'color20'}'>";
			}
			print "<td align='left'>$param</td><td align='left'>$value</td> ";
		}
	}
	foreach my $file (glob("/sys/class/atm/$modem/device/*")) {
		next unless (-f $file);

		my $param = (split(/\//, $file))[6];
		my $value = &read_file($file);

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

			$lines++;
			if ($lines % 2){
		    		print "<tr bgcolor='$color{'color22'}'>";
			}else{
				print "<tr bgcolor='$color{'color20'}'>";
			}
			print "<td align='left'>$param</td><td align='left'>$value</td> ";
		}
	}
	print "</table><br>\n";
	&Header::closebox();
}
&Header::closebigbox();
&Header::closepage();

sub read_file($) {
	my $file = shift;

	open(my $fh, "<", $file) or return "";
	my $content = do { local $/; <$fh> };
	close($fh);

	# Some files in sysfs cannot be read
	return "" unless (defined $content);

	chomp($content);

	return $content;
}
