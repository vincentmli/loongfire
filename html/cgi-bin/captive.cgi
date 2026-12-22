#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2016  IPFire Team  <alexander.marx@ipfire.org>                #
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

#use strict;
use Encode;
use HTML::Entities();
use PDF::API2;
use constant mm => 25.4 / 72;
use File::LibMagic;
use File::Copy;

# enable only the following on debugging purpose
#use warnings;
#use CGI::Carp 'fatalsToBrowser';

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";

use UI::Form;
use UI::Table;
use UI::Validate;

my %session_times = (
	3600		=> _('One Hour'),
	14400		=> _('4 Hours'),
	28800		=> _('8 Hours'),
	43200		=> _('12 Hours'),
	86400		=> _('24 Hours'),
	604800		=> _('One Week'),
	1209600		=> _('Two Weeks'),
	2592000 	=> _('One Month'),
	31536000	=> _('One Year'),
	0		=> "- @{[ _('Unlimited') ]} -",
);

my $coupons = "${General::swroot}/captive/coupons";
my %couponhash = ();

my $logo = "${General::swroot}/captive/logo.dat";
my $logotmp = "/tmp/logo.tmp";

my %settings=();
my %mainsettings;
my %cgiparams=();
my %netsettings=();
my $errormessage='';
my $clients="${General::swroot}/captive/clients";
my %clientshash=();
my $settingsfile="${General::swroot}/captive/settings";
unless (-e $settingsfile)	{ &General::touch($settingsfile); }

&Header::getcgihash(\%cgiparams);

my @settings_rules = (
	# The colour is written into the stylesheet of the public login page
	"COLOR"        => { type => "pattern", pattern => '#[0-9A-Fa-f]{6}', required => 1,
		message => _('Invalid Input') },
	"ENABLE_GREEN" => { type => "one_of", choices => [ "on", "off" ], message => _('Invalid Input') },
	"ENABLE_BLUE"  => { type => "one_of", choices => [ "on", "off" ], message => _('Invalid Input') },
	"AUTH"         => { type => "one_of", choices => [ "COUPON", "TERMS" ], required => 1,
		message => _('Invalid Input') },
	# The session time is only sent when using terms
	"SESSION_TIME" => { type => "one_of", choices => [ keys %session_times ], message => _('Invalid Input') },
);

my @coupon_rules = (
	"REMARK"       => { type => "remark",
		message => _('Invalid remark. Allowed characters: Upper- and lowercase letters, digits, space, dash, braces, semicolon, pipe and dot.') },
	# Only allow the offered number of coupons and session times
	"COUNT"        => { type => "one_of", choices => [ 1 .. 10, 20, 50, 100 ], required => 1,
		message => _('Invalid Input') },
	"SESSION_TIME" => { type => "one_of", choices => [ keys %session_times ], required => 1,
		message => _('Invalid Input') },
);

&General::readhash("${General::swroot}/main/settings", \%mainsettings);
&General::readhash("$settingsfile", \%settings) if(-f $settingsfile);
&General::readhash("${General::swroot}/ethernet/settings", \%netsettings);

if ($cgiparams{'ACTION'} eq "export-coupons") {
	my $pdf = &generate_pdf();

	&Header::download_headers("captive-portal-coupons.pdf", "application/pdf");

	# Send PDF
	print $pdf;

	exit(0);
}


&Header::showhttpheaders();

if ($cgiparams{'ACTION'} eq _('Save')) {
	my $file = $cgiparams{'logo'};
	if ($file) {
		chomp $file;
		# Save logo to /tmp/ to carry out content type check
		my ($filehandle) = CGI::upload("logo");
		open(FILE, ">$logotmp");
		binmode $filehandle;
		while (<$filehandle>) {
			print FILE;
		}
		close(FILE);
		# Check if the file content type is PNG or JPEG
		my $magic = File::LibMagic->new;
		my $file_info = $magic->info_from_filename($logotmp);
		my $file_mime_type = $file_info->{mime_type};
		if ($file_mime_type ne "image/png" && $file_mime_type ne "image/jpeg") {
			$errormessage = _('Uploaded file has wrong file type')." - ".&Header::escape($file_mime_type);
			&UI::Validate::mark("logo");
			# Remove temporary logo file if there was an error.
			unlink $logotmp;
		}

	}

	my @errors = &UI::Validate::check(\%cgiparams, \@settings_rules);
	$errormessage = $errors[-1] if (@errors);

	$settings{'ENABLE_GREEN'}		= $cgiparams{'ENABLE_GREEN'};
	$settings{'ENABLE_BLUE'}		= $cgiparams{'ENABLE_BLUE'};
	$settings{'AUTH'}				= $cgiparams{'AUTH'};
	$settings{'TITLE'}			= $cgiparams{'TITLE'};
	$settings{'COLOR'}			= $cgiparams{'COLOR'};
	$settings{'SESSION_TIME'}		= $cgiparams{'SESSION_TIME'};

	if (!$errormessage){
		#Check if we need to upload a new logo
		if ($file) {
			# Move uploaded logo file from /tmp/
			File::Copy::move $logotmp, $logo;
		}

		&General::writehash("$settingsfile", \%settings);

		# Save terms
		&General::write_file("/var/ipfire/captive/terms.txt", { layer => ":encoding(UTF-8)" }, $cgiparams{'TERMS'})
			or die("$!");
		$cgiparams{'TERMS'} = "";

		#execute binary to reload firewall rules
		&General::system("/usr/local/bin/captivectrl");

		if ($cgiparams{'ENABLE_BLUE'} eq 'on'){
				&General::system("/usr/local/bin/wirelessctrl");
		}
	}
}

if ($cgiparams{'ACTION'} eq _('Delete Logo')) {
	unlink $logo;
}

if ($cgiparams{'ACTION'} eq _('Generate Coupons')) {
	my @errors = &UI::Validate::check(\%cgiparams, \@coupon_rules);
	$errormessage = $errors[-1] if (@errors);

	if (!$errormessage) {
		# Remember selected values
		foreach my $val (("SESSION_TIME", "COUNT", "REMARK")) {
			$settings{$val} = $cgiparams{$val};
		}
		&General::writehash($settingsfile, \%settings);

		&General::readhasharray($coupons, \%couponhash) if (-e $coupons);
		my $now = time();

		# Expiry time in seconds
		my $expires = $settings{'SESSION_TIME'};

		my $count = $settings{'COUNT'} || 1;
		while($count-- > 0) {
			# Generate a new code
			my $code = &gencode();

			# Check if the coupon code already exists
			foreach my $key (keys %couponhash) {
				if($couponhash{$key}[1] eq $code) {
					# Code already exists, so try again
					$code = "";
					$count++;
					last;
				}
			}

			next if ($code eq "");

			# Get a new key from hash
			my $key = &General::findhasharraykey(\%couponhash);

			# Initialize all fields
			foreach my $i (0 .. 3) { $couponhash{$key}[$i] = ""; }

			$couponhash{$key}[0] = $now;
			$couponhash{$key}[1] = $code;
			$couponhash{$key}[2] = $expires;
			$couponhash{$key}[3] = $settings{'REMARK'};
		}

		# Save everything to disk
		&General::writehasharray($coupons, \%couponhash);
	}
}

if ($cgiparams{'ACTION'} eq 'delete-coupon') {
	#deletes an already generated but unused voucher

	#read all generated vouchers
	&General::readhasharray($coupons, \%couponhash) if (-e $coupons);
	foreach my $key (keys %couponhash) {
		if($cgiparams{'key'} eq $couponhash{$key}[0]){
			#write logenty with decoded remark
			my $rem=HTML::Entities::decode_entities($couponhash{$key}[4]);
			&General::log("Captive", "Delete unused coupon $couponhash{$key}[1] $couponhash{$key}[2] hours valid expires on $couponhash{$key}[3] remark $rem");
			#delete line from hash
			delete $couponhash{$key};
			last;
		}
	}
	#write back hash
	&General::writehasharray($coupons, \%couponhash);
}

if ($cgiparams{'ACTION'} eq 'delete-client') {
	#delete voucher and connection in use

	#read all active clients
	&General::readhasharray($clients, \%clientshash) if (-e $clients);
	foreach my $key (keys %clientshash) {
		if($cgiparams{'key'} eq $clientshash{$key}[0]){
			#prepare log entry with decoded remark
			my $rem=HTML::Entities::decode_entities($clientshash{$key}[7]);
			#write logentry
			&General::log("Captive", "Deleted client in use $clientshash{$key}[1] $clientshash{$key}[2] hours valid expires on $clientshash{$key}[3] remark $rem - Connection will be terminated");
			#delete line from hash
			delete $clientshash{$key};
			last;
		}
	}
	#write back hash
	&General::writehasharray("$clients", \%clientshash);
	#reload firewallrules to kill connection of client
	&General::system("/usr/local/bin/captivectrl");
}

#open webpage, print header and open box
&Header::openpage(_('Captive Portal'), 1, '');

# If an error message exists, show a box with the error message
&Header::errorbox($errormessage);

# Prints the config box on the website
&Header::openbox('100%', 'left', _('Settings'));

my $form = UI::Form->new(values => \%settings, rules => \@settings_rules);

if ($netsettings{'GREEN_DEV'}) {
	$form->checkbox("ENABLE_GREEN", undef,
		label_html => "@{[ _('Activated On') ]} <span class='has-text-zone green'>@{[ _('GREEN') ]}</span>");
}

if ($netsettings{'BLUE_DEV'}) {
	$form->checkbox("ENABLE_BLUE", undef,
		label_html => "@{[ _('Activated On') ]} <span class='has-text-zone blue'>@{[ _('BLUE') ]}</span>");
}

$form->select("AUTH", _('Type of Access'), options => [
	[ "TERMS",  HTML::Entities::decode_entities(_('Terms &amp; Conditions')) ],
	[ "COUPON", _('Coupon') ],
]);

if ($settings{'AUTH'} eq 'TERMS') {
	$form->select("SESSION_TIME", _('Session Expiry Time'),
		options => [ map { [ $_, $session_times{$_} ] } sort { $a <=> $b } keys %session_times ]);
}

$form->section(_('Branding'));

$form->text("TITLE", _('Title of Login Page'));
$form->text("COLOR", _('Brand Color'), type => "color");
$form->file("logo", _('Upload Logo'), help => _('(PNG or JPEG, recommended 1280x720 pixels)'));

if (-e $logo) {
	$form->row(_('Logo Uploaded'), &Header::escape(_('Yes'))
		. " " . $form->button(_('Delete Logo')));
}

$form->textarea("TERMS", undef, value => ($cgiparams{'ACTION'} eq _('Save') && $errormessage) ? $cgiparams{'TERMS'} : &getterms(), cols => 50, rows => 10,
	label_html => _('Terms &amp; Conditions'));

$form->submit(_('Save'));

print $form->render();

&Header::closebox();

#if settings is set to use coupons, the coupon part has to be displayed
if ($settings{'AUTH'} eq 'COUPON') {
	&coupons();
}

# Show active clients
&show_clients();

sub getterms() {
	my $terms = &General::read_file("/var/ipfire/captive/terms.txt", ":encoding(UTF-8)") // "";

	return HTML::Entities::decode_entities($terms);
}

sub gencode(){
	#generate a random code only letters from A-Z except 'O'  and 0-9
	my @chars = ("A".."N", "P".."Z", "0".."9");
	my $randomstring;
	$randomstring .= $chars[rand @chars] for 1..8;
	return $randomstring;
}

sub coupons() {
	# Show all coupons if exist
	if (-s $coupons) {
		&show_coupons();
	}

	&Header::openbox('100%', 'left', _('Generate Coupons'));

	# After an error, the form shows what has been entered
	my $error = ($cgiparams{'ACTION'} eq _('Generate Coupons') && $errormessage);

	my $form = UI::Form->new(values => $error ? \%cgiparams : \%settings, rules => \@coupon_rules);

	$form->select("SESSION_TIME", _('Allowed time for this coupon'),
		options => [ map { [ $_, $session_times{$_} ] } sort { $a <=> $b } keys %session_times ]);
	$form->text("REMARK", _('Remark'), value => $error ? $cgiparams{'REMARK'} : "");
	$form->select("COUNT", _('Number of Coupons'), value => $error ? $cgiparams{'COUNT'} : "",
		options => [ 1 .. 10, 20, 50, 100 ]);

	$form->submit(_('Generate Coupons'));

	print $form->render();

	&Header::closebox();
}

sub cleanup_expired_coupons
{
	my $acttime=time();
	&General::readhasharray($clients, \%clientshash) if (-e $clients);
	foreach my $key (keys %clientshash) {

		#calculate endtime from clientshash
		my $endtime;
		if ($clientshash{$key}[3] > '0'){
			$endtime = $clientshash{$key}[2]+$clientshash{$key}[3];
			if ($acttime > $endtime) {
				delete $clientshash{$key};
			}
		}
	}
	#write back hash
	&General::writehasharray("$clients", \%clientshash);
}

sub show_coupons() {
	&General::readhasharray($coupons, \%couponhash) if (-e $coupons);

	#if there are already generated but unsused coupons, print a table
	&Header::openbox('100%', 'left', _('Issued Coupons'));

	my $table = UI::Table->new(
		columns => [
			{ title => _('Coupon'),      align => "center" },
			{ title => _('Expiry Time'), align => "center" },
			{ title => _('Remark'),      align => "center" },
		],
	);

	foreach my $key (keys %couponhash) {
		my $expirytime = _('Unlimited');
		if ($couponhash{$key}[2] > 0) {
			$expirytime = &General::format_time($couponhash{$key}[2]);
		}

		$table->add_row([
			{ html => "<strong>@{[ &Header::escape($couponhash{$key}[1]) ]}</strong>" },
			$expirytime,
			$couponhash{$key}[3],
		], actions => [
			{ action => "delete-coupon", image => "delete", hidden => { key => $couponhash{$key}[0] } },
		]);
	}

	print $table->render();

	# Download PDF
	print UI::Form::button_bar(
		{ label => _('Export Coupons'), name => undef, hidden => { ACTION => "export-coupons" } },
	);

	&Header::closebox();
}

sub show_clients() {
	# if there are active clients which use coupons show table
	return if ( -z $clients || ! -f $clients );

	&Header::openbox('100%', 'left', _('Clients'));

	my $table = UI::Table->new(
		columns => [
			{ title => _('Coupon'),      align => "center" },
			{ title => _('Activated'),   align => "center" },
			{ title => _('Expiry Time'), align => "center" },
			{ title => _('MAC Address'), align => "center" },
			{ title => _('Remark'),      align => "center" },
		],
	);

	&cleanup_expired_coupons();
	&General::readhasharray($clients, \%clientshash) if (-e $clients);
	foreach my $key (sort {$clientshash{$a}[2] <=> $clientshash{$b}[2]} keys %clientshash) {
		#calculate time from clientshash (starttime)
		my $starttime = sub{sprintf '%02d.%02d.%04d %02d:%02d', $_[3], $_[4]+1, $_[5]+1900, $_[2], $_[1]  }->(localtime($clientshash{$key}[2]));

		#calculate endtime from clientshash
		my $endtime;
		if ($clientshash{$key}[3] eq '0'){
			$endtime=_('Unlimited');
		} else {
			$endtime = sub{sprintf '%02d.%02d.%04d %02d:%02d', $_[3], $_[4]+1, $_[5]+1900, $_[2], $_[1]  }->(localtime($clientshash{$key}[2]+$clientshash{$key}[3]));
		}

		my $coupon = ($clientshash{$key}[4] eq "LICENSE") ? _('T&Cs') : $clientshash{$key}[4];

		$table->add_row([
			{ html => "<strong>@{[ &Header::escape($coupon) ]}</strong>" },
			$starttime,
			$endtime,
			$clientshash{$key}[0],
			$clientshash{$key}[5],
		], actions => [
			{ action => "delete-client", image => "delete", hidden => { key => $clientshash{$key}[0] } },
		]);
	}

	print $table->render();

	&Header::closebox();
}

sub generate_pdf() {
	my $pdf = PDF::API2->new();

	my ($sec, $min, $hour, $mday, $mon, $year, $wday, $yday, $isdst) = gmtime(time);
	my $timestamp = sprintf("D:%04d%02d%02d%02d%02d%02d+00;00", $year+1900, $mon+1, $mday, $hour, $min, $sec);

	$pdf->info(
		"Creator"      => _('IPFire Captive Portal'),
		"Title"        => _('Captive Portal Coupons'),
		"CreationDate" => $timestamp,
		"ModDate"      => $timestamp,
	);

	# Set page size
	$pdf->mediabox("A4");
	$pdf->trimbox(28/mm, 27/mm, 182/mm, 270/mm);

	# Set font
	my $font = $pdf->ttfont("/usr/share/fonts/Ubuntu-R.ttf");

	my $page_h_margin = 27/mm;
	my $page_v_margin = 28/mm;

	my $height = 68/mm;
	my $width  = 91/mm;
	my $margin =  2/mm;

	# Tux Image
	my $tux_image = $pdf->image_png("/srv/web/ipfire/html/captive/assets/ipfire.png");
	my $logo_height = 12/mm;
	my $logo_width  = 12/mm;

	my @coupons = ();
	my %coupon_expiry_times = ();

	# Read coupons
	&General::readhasharray($coupons, \%couponhash) if (-e $coupons);
	foreach my $key (keys %couponhash) {
		$coupon_expiry_times{$couponhash{$key}[1]} = $couponhash{$key}[2];
		push @coupons, $couponhash{$key}[1];
	}

	while (@coupons) {
		# Make a new page
		my $page = $pdf->page();

		# Graphics
		$gfx = $page->gfx();

		# Headline font
		my $f_headline = $page->text();
		$f_headline->font($font, 20);

		# Subheadline font
		my $f_subheadline = $page->text();
		$f_subheadline->font($font, 14);

		# Coupon font
		my $f_coupon = $page->text();
		$f_coupon->font($font, 36);

		# Lifetime
		my $f_lifetime = $page->text();
		$f_lifetime->font($font, 14);

		# Watermark font
		my $f_watermark = $page->text();
		$f_watermark->fillcolor("#666666");
		$f_watermark->font($font, 10);

		my $i = 0;
		while (@coupons && $i < 8) {
			my $coupon = shift @coupons;

			# Box corners
			my $x = ($page_v_margin / 2) + (($i % 2) ? $width : 0);
			my $y = ($page_h_margin / 2) + (int($i / 2) * $height);

			# Weidth and height of the box
			my $w = $width - $margin;
			my $h = $height - $margin;

			# Center
			my $cx = $x + ($w / 2);
			my $cy = $y + ($h / 2);

			# Draw border box
			$gfx->strokecolor("#333333");
			$gfx->linedash(1/mm, 1/mm);
			$gfx->rect($x, $y, $w, $h);
			$gfx->stroke();
			$gfx->endpath();

			# Headline
			$f_headline->translate($cx, ($y + $h - $cy) / 1.7 + $cy);
			$f_subheadline->translate($cx, ($y + $h - $cy) / 2.4 + $cy);

			if ($settings{'TITLE'}) {
				$f_headline->text_center(decode("utf8", $settings{'TITLE'}));
				$f_subheadline->text_center(decode("utf8", _('WiFi Coupon')));
			} else {
				$f_headline->text_center(decode("utf8", _('WiFi Coupon')));
			}

			# Coupon
			$f_coupon->translate($cx, $cy);
			$f_coupon->text_center(decode("utf8", $coupon));

			# Show lifetime
			my $expiry_time = $coupon_expiry_times{$coupon};
			$f_lifetime->translate($cx, $cy - ($y + $h - $cy) / 4);
			if ($expiry_time > 0) {
				my $lifetime = &General::format_time($expiry_time);
				$f_lifetime->text_center(decode("utf8", _('Valid For') . " " . $lifetime));
			} else {
				$f_lifetime->text_center(decode("utf8", _('Unlimited')));
			}

			# Add watermark
			$gfx->image($tux_image, $x + $w - $logo_width - $margin, $y + $margin, $logo_width, $logo_height);
			$f_watermark->translate($x + $w - ($margin * 2) - $logo_width, $y + ($logo_height / 2));
			$f_watermark->text_right("Powered by IPFire");

			$i++;
		}
	}

	# Write out the PDF document
	return $pdf->stringify();
}

&Header::closepage();
