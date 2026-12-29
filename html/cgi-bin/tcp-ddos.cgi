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
my %tcp_ports = ();
my $errormessage = '';
my $successmessage = '';
my $form_port = '';
my $ddossettingfile = "${General::swroot}/ddos/tcp-ddos-settings";
my $enablefile = "${General::swroot}/ddos/enabletcpddos";

# Default setting
$ddossettings{'ENABLE_TCP_DDOS'} = 'off';

# Read configuration file. Custom TCP ports are stored as "<port>=on|off"
# entries next to ENABLE_TCP_DDOS in the same file.
if (-e $ddossettingfile) {
	&General::readhash($ddossettingfile, \%ddossettings);

	foreach my $key (keys %ddossettings) {
		next unless ($key =~ /^\d+$/);

		$tcp_ports{$key} = ($ddossettings{$key} eq 'on') ? 'on' : 'off';
	}
}

&Header::showhttpheaders();

my %cgiparams = ();
$cgiparams{'ACTION'} = '';
&Header::getcgihash(\%cgiparams);

if ($cgiparams{'ACTION'} eq _('Save'))
{
	my $enable = (($cgiparams{'ENABLE_TCP_DDOS'} // '') eq 'on') ? 'on' : 'off';

	&SaveSettings($enable, \%tcp_ports);

	$ddossettings{'ENABLE_TCP_DDOS'} = $enable;

	if ($enable eq 'on') {
		$successmessage = _('XDP TCP DDoS protection enabled.');
	} else {
		$successmessage = _('XDP TCP DDoS protection disabled.');
	}
}
elsif ($cgiparams{'ACTION'} eq _('Add'))
{
	$form_port = $cgiparams{'PORT'} // '';
	$form_port =~ s/^\s+//;
	$form_port =~ s/\s+$//;

	if (!&General::is_number($form_port, 1, 65535)) {
		$errormessage = _('Invalid port. Must be a valid port number.');
	} else {
		# Strip leading zeros so the port is stored in canonical form.
		$form_port = int($form_port);

		if (exists $tcp_ports{$form_port}) {
			$errormessage = &Header::escape(sprintf(_('TCP port %s already exists.'), $form_port));
		} else {
			# New ports are added with XDP protection enabled.
			$tcp_ports{$form_port} = 'on';

			&SaveSettings($ddossettings{'ENABLE_TCP_DDOS'}, \%tcp_ports);

			$successmessage = &Header::escape(sprintf(_('TCP port %s added.'), $form_port));
			$form_port = '';
		}
	}
}
elsif ($cgiparams{'ACTION'} eq 'enable' || $cgiparams{'ACTION'} eq 'disable')
{
	my $port = $cgiparams{'PORT'} // '';

	if (!exists $tcp_ports{$port}) {
		$errormessage = _('Invalid Input');
	} else {
		my $enable = ($cgiparams{'ACTION'} eq 'enable') ? 'on' : 'off';

		$tcp_ports{$port} = $enable;

		&SaveSettings($ddossettings{'ENABLE_TCP_DDOS'}, \%tcp_ports);

		if ($enable eq 'on') {
			$successmessage = &Header::escape(sprintf(_('XDP protection enabled for TCP port %s.'), $port));
		} else {
			$successmessage = &Header::escape(sprintf(_('XDP protection disabled for TCP port %s.'), $port));
		}
	}
}
elsif ($cgiparams{'ACTION'} eq _('Remove'))
{
	my $port = $cgiparams{'PORT'} // '';

	if (!exists $tcp_ports{$port}) {
		$errormessage = _('Invalid Input');
	} else {
		delete $tcp_ports{$port};

		&SaveSettings($ddossettings{'ENABLE_TCP_DDOS'}, \%tcp_ports);

		$successmessage = &Header::escape(sprintf(_('TCP port %s removed.'), $port));
	}
}

&Header::openpage(_('XDP TCP DDoS Configuration'), 1, '');

&Header::errorbox($errormessage);
&Header::infobox($successmessage);

&Header::openbox('100%', 'left', _('XDP TCP DDoS'));

my $form = UI::Form->new(values => \%ddossettings);

$form->checkbox("ENABLE_TCP_DDOS", _('Enable XDP TCP DDoS Protection'));

$form->submit(_('Save'));

print $form->render();

&Header::closebox();

&Header::openbox('100%', 'left', _('Custom TCP Ports'));

my $add_form = UI::Form->new(values => { PORT => $form_port });

$add_form->text("PORT", _('TCP Port'), size => 10, maxlength => 5, placeholder => "1-65535", required => 1,
	help => _('Enter a TCP port number between 1 and 65535 to protect with XDP SYNPROXY.'));
$add_form->submit(_('Add'));

print $add_form->render();

my $table = UI::Table->new(
	columns => [
		{ title => _('TCP Port'), align => "center" },
		{ title => _('XDP Protection'), align => "center", html => 1 },
	],
	empty => _('No custom TCP ports configured.'),
);

foreach my $port (sort { $a <=> $b } keys %tcp_ports)
{
	my $enabled = ($tcp_ports{$port} eq 'on');

	my $status = $enabled
		? "<span class='status is-running'>" . &Header::escape(_('Enabled')) . "</span>"
		: "<span class='status is-stopped'>" . &Header::escape(_('Disabled')) . "</span>";

	my @actions = (
		$enabled
			? { action => "disable", image => "on",  title => _('Deactivate'), hidden => { PORT => $port } }
			: { action => "enable",  image => "off", title => _('Activate'),   hidden => { PORT => $port } },
		{ action => _('Remove'), image => "remove", hidden => { PORT => $port } },
	);

	$table->add_row([ $port, $status ], actions => \@actions);
}

print $table->render();

&Header::closebox();

&Header::closepage();

sub SaveSettings
{
	my ($enable, $ports_ref) = @_;

	my %savedsettings = ( 'ENABLE_TCP_DDOS' => $enable );

	foreach my $port (keys %$ports_ref) {
		$savedsettings{$port} = ($ports_ref->{$port} eq 'on') ? 'on' : 'off';
	}

	&General::writehash($ddossettingfile, \%savedsettings);

	if ($enable eq 'on') {
		&General::system('/usr/bin/touch', $enablefile);
		&General::system('/usr/local/bin/tcpddosctrl', 'start');
	} else {
		&General::system('/usr/local/bin/tcpddosctrl', 'stop');
		unlink $enablefile;
	}
}
