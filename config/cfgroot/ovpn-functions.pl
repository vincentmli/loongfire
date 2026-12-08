#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2026  Antonio Quartulli <antonio@mandelbit.com>               #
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

package OpenVPN;

use strict;
use IO::Socket::UNIX;
use Net::Telnet;

# Returns "CONNECTED" or "DISCONNECTED" for the N2N connection with the
# given name.
#
# The current state alone cannot be trusted: when a new session is started
# while the tunnel is up (a peer that gives up, or just a stray packet from
# the internet), OpenVPN switches the state to AUTH and WAIT and keeps it
# there if that session never completes, although the tunnel keeps working.
#
# Therefore we look at the state history: the tunnel is up if the process
# has reached CONNECTED and has not restarted since. A tunnel that goes down
# is detected by ping-restart, which logs RECONNECTING.
sub n2n_status($) {
	my $name = shift;

	# Connect to the management interface
	my $socket = IO::Socket::UNIX->new(
		Type => SOCK_STREAM,
		Peer => "/var/run/openvpn/${name}-n2n.sock",
	) or return "DISCONNECTED";

	# Talk to it like to a Telnet session
	my $telnet = new Net::Telnet(
		Fhopen     => $socket,
		Telnetmode => 0,
		Timeout    => 3,
		Errmode    => "return",
	);

	# Fetch the state history
	my @output = $telnet->cmd(
		String => "state all",
		Prompt => "/(?:^|\n)(?:END|ERROR:.*)\n/"
	);

	$telnet->close();

	# Collect all states, skipping the banner and any notifications
	my @states;

	foreach my $line (@output) {
		if ($line =~ m/^\d+,([A-Z_]+),/) {
			push(@states, $1);
		}
	}

	return "DISCONNECTED" unless (@states);

	# The history always starts with CONNECTING, unless it has been truncated.
	# A truncated history comes from a process that has not been restarted
	# for a long time, which does not happen to an unconnected tunnel
	# because of ping-restart. OpenVPN keeps the last 100 states only, so
	# ~50 stray packets within one ping-restart interval after a restart
	# could still make a down tunnel look connected.
	my $connected = ($states[0] ne "CONNECTING");

	foreach my $state (@states) {
		if ($state eq "CONNECTED") {
			$connected = 1;

		# The process starts (CONNECTING, logged once), restarts
		# (RECONNECTING) or exits (EXITING)
		} elsif ($state =~ m/^(CONNECTING|RECONNECTING|EXITING)$/) {
			$connected = 0;
		}

		# Any other state (WAIT, AUTH, ...) is either part of the initial
		# connection or an attempt to start a new session that does not
		# affect the existing one
	}

	return $connected ? "CONNECTED" : "DISCONNECTED";
}

1;
