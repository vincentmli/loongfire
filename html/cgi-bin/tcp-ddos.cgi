#!/usr/bin/perl
###############################################################################
#                                                                             #
# Copyright (C) 2024-2025  BPFire <vincent.mc.li@gmail.com>                     #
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
require "${General::swroot}/location-functions.pl";
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";

use UI::Form;
use UI::Table;
use UI::Validate;

my %ddossettings = ();
my $errormessage = '';
my %tcp_ports = ();
my $tcp_portfile = "${General::swroot}/ddos/tcp_ports";
my $ddossettingfile = "${General::swroot}/ddos/tcp-ddos-settings";

&get_tcp_ports();

&Header::showhttpheaders();

my %cgiparams = ();
$cgiparams{'ACTION'} = '';
&Header::getcgihash(\%cgiparams);

# Read configuration file.
$ddossettings{'ENABLE_TCP_DDOS'} = 'off';
&General::readhash($ddossettingfile, \%ddossettings);

if ($cgiparams{'ACTION'} eq _('Save'))
{
	my %savedsettings = ();

	# Checkbox pre-selection: a checkbox is only submitted when checked.
	$savedsettings{'ENABLE_TCP_DDOS'} = (($cgiparams{'ENABLE_TCP_DDOS'} // '') eq 'on') ? 'on' : 'off';

	# Loop through our ports array to prevent from non existing ports.
	foreach my $p (values %tcp_ports) {
		$savedsettings{$p} = (($cgiparams{$p} // '') eq 'on') ? 'on' : 'off';
	}

	&General::writehash($ddossettingfile, \%savedsettings);

	if ($savedsettings{'ENABLE_TCP_DDOS'} eq 'on') {
		&General::system('/usr/bin/touch', "${General::swroot}/ddos/enabletcpddos");
		&General::system('/usr/local/bin/tcpddosctrl', 'start');
	} else {
		&General::system('/usr/local/bin/tcpddosctrl', 'stop');
		unlink "${General::swroot}/ddos/enabletcpddos";
	}

	%ddossettings = %savedsettings;
}

&Header::openpage(_('XDP TCP DDoS Configuration'), 1, '');

&Header::errorbox($errormessage);

&Header::openbox('100%', 'left', _('XDP TCP DDoS'));

my $form = UI::Form->new(values => \%ddossettings);

$form->checkbox("ENABLE_TCP_DDOS", _('Enable XDP TCP DDoS Protection'));

$form->section(_('TCP Port'));

my $table = UI::Table->new(
	columns => [
		{ title => _('Enable'),  align => "center", html => 1 },
		{ title => _('Port'),    align => "center" },
		{ title => _('Service') },
	],
	legend => 0,
);

# Sort output based on hash value port number
foreach my $service (sort { $tcp_ports{$a} <=> $tcp_ports{$b} || $a cmp $b } keys %tcp_ports)
{
	my $port = $tcp_ports{$service};

	my $checkbox = "<input type='checkbox' name='" . &Header::escape($port) . "' "
		. &Header::checked($ddossettings{$port} eq 'on') . " />";

	$table->add_row([ $checkbox, $port, $service ]);
}

$form->html($table->render());

$form->submit(_('Save'));

print $form->render();

&Header::closebox();

&Header::closepage();

sub get_tcp_ports()
{
	open(my $fh, '<', $tcp_portfile) or die "Unable to open file: $!";
	while (my $line = <$fh>) {
		chomp $line;
		next if $line =~ /^\s*#/; # Skip comments
		my ($service, $port) = $line =~ /^(\w+)\s+(\d+)\/tcp/;
		if ($service && $port) {
			$tcp_ports{$service} = $port;
		}
	}
	close($fh);
}
