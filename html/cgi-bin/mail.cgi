#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2007-2025  IPFire Team  <info@ipfire.org>                     #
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

use MIME::Lite;

#enable only the following on debugging purpose
#use warnings;
#use CGI::Carp 'fatalsToBrowser';

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";

use UI::Form;
use UI::Validate;

#Initialize variables and hashes
my $dmafile="${General::swroot}/dma/dma.conf";
my $authfile="${General::swroot}/dma/auth.conf";
my $mailfile="${General::swroot}/dma/mail.conf";
my %dma=();
my %auth=();
my %mail=();
my %mainsettings=();
my %cgiparams=();
my $errormessage='';

#Read all parameters for site
&Header::getcgihash(\%cgiparams);
&General::readhash("${General::swroot}/main/settings", \%mainsettings);

#Show Headers
&Header::showhttpheaders();

#Check configfiles
if ( -f $dmafile){
	open (FILE, "<", $dmafile) or die $!;
	foreach my $line (<FILE>) {
		$line =~ m/^([A-Z]+)\s+?(.*)?$/;
		my $key = $1;
		my $val = $2;
		$dma{$key}=$val;
	}
	close FILE;
}else{
	&General::write_file($dmafile) or die $!;
}

if (exists $dma{'AUTHPATH'}){
	open (FILE, "<", $dma{'AUTHPATH'}) or die "$dma{'AUTHPATH'} nicht gefunden $! ";
	my $authline;
	foreach my $line (<FILE>) {
		$authline = $line;
	}
	my @part1 = split(/\|/,$authline, 2);
	my @part2 = split(/\:/,$part1[1], 2);
	$auth{'AUTHNAME'} = $part1[0];
	$auth{'AUTHHOST'} = $part2[0];
	$auth{'AUTHPASS'} = $part2[1];
}

if ( -f $mailfile){
	&General::readhash($mailfile, \%mail);
}

#ACTIONS
if ($cgiparams{'ACTION'} eq _('Save')){ #SaveButton on configsite
	# Check fields
	$errormessage = &checkmailsettings();

	if (!$errormessage) {
		#clear hashes
		%auth=();
		%dma=();
		%mail=();

		my @authlines = ();

		#Fill hashes with actual values
		$mail{'USEMAIL'}		= $cgiparams{'USEMAIL'};
		$mail{'SENDER'} 		= $cgiparams{'txt_mailsender'};
		$mail{'RECIPIENT'}		= $cgiparams{'txt_recipient'};

		if ($cgiparams{'txt_mailuser'} && $cgiparams{'txt_mailpass'}) {
			$auth{'AUTHNAME'}		= $cgiparams{'txt_mailuser'};
			$auth{'AUTHPASS'}		= $cgiparams{'txt_mailpass'};
			$auth{'AUTHHOST'}		= $cgiparams{'txt_mailserver'};
			push(@authlines, "$auth{'AUTHNAME'}|$auth{'AUTHHOST'}:$auth{'AUTHPASS'}\n");
		}

		$dma{'SMARTHOST'}		= $cgiparams{'txt_mailserver'};
		$dma{'PORT'}			= $cgiparams{'txt_mailport'};
		$dma{'STARTTLS'}		= '' if ($cgiparams{'mail_tls'} eq 'explicit');
		$dma{'SECURETRANSFER'}	= '' if ($cgiparams{'mail_tls'} eq 'explicit' || $cgiparams{'mail_tls'} eq 'implicit');
		$dma{'SPOOLDIR'}		= "/var/spool/dma";
		$dma{'FULLBOUNCE'}		= '';
		$dma{'MAILNAME'}		= "$mainsettings{'HOSTNAME'}.$mainsettings{DOMAINNAME}";
		$dma{'AUTHPATH'}		= "$authfile" if exists $auth{'AUTHNAME'};

		#Create new configfiles
		&General::writehash("$mailfile", \%mail);
		&General::write_file($dmafile, map { "$_ $dma{$_}\n" } keys %dma)
			or die("Could not open /var/ipfire/dma/dma.conf: $!\n");
		&General::write_file($authfile, @authlines)
			or die("Could not open /var/ipfire/dma/auth.conf: $!\n");

	}
}
if ($cgiparams{'ACTION'} eq _('Send Test Mail')){ #Testmail button on configsite
	&testmail;
}

#Show site
&configsite;

#FUNCTIONS
sub configsite{
	#Open site
	&Header::openpage(_('Mail Service'), 1, '');
	&Header::errorbox($errormessage);
	&Header::openbox('100%', 'left', _('Configuration'));

	# The values of the form (after an error these are the ones that have
	# been submitted)
	my %values = ();
	my $usemail = ($mail{'USEMAIL'} eq 'on');

	if ($errormessage) {
		%values = %cgiparams;
		$usemail = ($cgiparams{'USEMAIL'} eq 'on');

	} else {
		# The selected TLS mode
		my $tls = "disabled";

		if (exists $dma{'STARTTLS'}) {
			$tls = "explicit";
		} elsif (exists $dma{'SECURETRANSFER'}) {
			$tls = "implicit";
		}

		%values = (
			"txt_mailsender" => $mail{'SENDER'},
			"txt_recipient"  => $mail{'RECIPIENT'},
			"txt_mailserver" => $dma{'SMARTHOST'},
			"txt_mailport"   => $dma{'PORT'},
			"txt_mailuser"   => $auth{'AUTHNAME'},
			"txt_mailpass"   => $auth{'AUTHPASS'},
			"mail_tls"       => $tls,
		);
	}

	my $form = UI::Form->new(values => \%values);

	$form->checkbox("USEMAIL", _('Activate Mail Service'), checked => $usemail);

	$form->text("txt_mailsender", _('Mail Sender'), mark_required => 1);
	$form->text("txt_recipient", _('Mail Recipient'), mark_required => 1);
	$form->text("txt_mailserver", _('Mail Server Address'), mark_required => 1);
	$form->text("txt_mailport", _('Mail Server Port'), mark_required => 1);
	$form->text("txt_mailuser", _('Username'));
	$form->password("txt_mailpass", _('Password'), value => $values{'txt_mailpass'});
	$form->select("mail_tls", _('TLS Mode'), options => [
		[ "implicit", _('implicit (TLS)') ],
		[ "explicit", _('explicit (STARTTLS)') ],
		[ "disabled", _('Disabled') ],
	]);

	if (! -z $dmafile && $mail{'USEMAIL'} eq 'on' && !$errormessage) {
		$form->row("", $form->button(_('Send Test Mail')));
	}

	$form->submit(_('Save'));

	print $form->render();

	&Header::closebox();
	&Header::closepage();
	exit 0;
}

sub checkmailsettings {
	#Check if mailserver is an ip address or a domain
	if ($cgiparams{'txt_mailserver'} =~ /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/){
		if (! &Network::check_ip_address($cgiparams{'txt_mailserver'})){
			$errormessage .= _('The mail server must be an IP address or a fully qualified domain name (like mail.example.com).') . "<br>";
			&UI::Validate::mark("txt_mailserver");
		}
	}elsif(! &Network::check_fqdn($cgiparams{'txt_mailserver'}) || $cgiparams{'txt_mailserver'} =~ /\s/){
			$errormessage .= _('The mail server must be an IP address or a fully qualified domain name (like mail.example.com).') . "<br>";
			&UI::Validate::mark("txt_mailserver");
	}

	my @errors = &UI::Validate::check(\%cgiparams, [
		"txt_mailsender" => { type => "email", required => 1, zero_is_empty => 1, message => _('The sender must be an email address (like firewall@example.com).') },
		# USEMAIL is a checkbox
		"USEMAIL"       => { type => "one_of", choices => [ "on" ], message => _('Invalid Input') },
		"txt_mailport"  => { type => "number", min => 1, max => 65535, required => 1,
			message => _('The port of the mail server must be a number between 1 and 65535.') },
		"txt_recipient" => { type => "email", required => 1, message => _('The recipient must be an email address (like admin@example.com).') },

		# The username is followed by "|" in auth.conf and both must fit on one line
		"txt_mailuser"  => { type => "pattern", pattern => qr/[^|\r\n]*/,
			message => _('The username must not contain the character | or line breaks.') },
		"txt_mailpass"  => { type => "pattern", pattern => qr/[^\r\n]*/,
			message => _('The password must not contain line breaks.') },
	]);

	foreach my $error (@errors) {
		$errormessage .= "$error<br>";
	}

	return $errormessage;
}

sub testmail {
	### Create a new multipart message:
	$msg = MIME::Lite->new(
		From	=> $mail{'SENDER'},
		To		=> $mail{'RECIPIENT'},
		#Cc		=> 'some@other.com, some@more.com',
		Subject	=> 'IPFire Testmail',
		Type	=> 'multipart/alternative'
	);

	### Add parts (each "attach" has same arguments as "new"):
	$msg->attach(
		Type	=> 'TEXT',
		Data	=> "This is the IPFire test mail."
	);

	$msg->send_by_sendmail;
}
