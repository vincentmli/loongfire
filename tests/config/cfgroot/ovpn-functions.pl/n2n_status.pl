#!/usr/bin/perl
#
# Runs OpenVPN::n2n_status() against a fake OpenVPN management interface
# and prints the result.
#
# Usage: n2n_status.pl <ovpn-functions.pl> <data file|--no-server|--close>
#
# The fake management interface sends the banner, waits for "state all"
# and replies with the content of the data file.

use strict;
use warnings;
use IO::Socket::INET;

my ($functions, $mode) = @ARGV;

require $functions;

my $server = IO::Socket::INET->new(
	LocalAddr => "127.0.0.1",
	LocalPort => 0,
	Proto     => "tcp",
	Listen    => 1,
	ReuseAddr => 1,
) or die "Could not create socket: $!\n";

my $port = $server->sockport();

# Nothing listening on the port
if ($mode eq "--no-server") {
	$server->close();
	print OpenVPN::n2n_status($port) . "\n";
	exit 0;
}

my $pid = fork() // die "Could not fork: $!\n";

if ($pid == 0) {
	my $client = $server->accept() or exit 1;

	# Close the connection right away
	if ($mode eq "--close") {
		$client->close();
		exit 0;
	}

	open(my $fh, "<", $mode) or die "Could not open $mode: $!\n";
	my @reply = <$fh>;
	close($fh);

	$client->autoflush(1);
	print $client ">INFO:OpenVPN Management Interface Version 5 -- type 'help' for more info\r\n";

	while (my $line = <$client>) {
		last if ($line =~ m/^state all\r?\n/);
	}

	foreach my $line (@reply) {
		chomp($line);
		print $client "$line\r\n";
	}

	# Wait for the client to disconnect
	while (<$client>) {}

	exit 0;
}

$server->close();

print OpenVPN::n2n_status($port) . "\n";

waitpid($pid, 0);
