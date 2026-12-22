# SmoothWall CGIs
#
# This code is distributed under the terms of the GPL
#
# (c) The SmoothWall Team
# Copyright (C) 2002 Alex Hudson - getcgihash() rewrite
# Copyright (C) 2002 Bob Grant <bob@cache.ucr.edu> - validmac()
# Copyright (c) 2002/04/13 Steve Bootes - add alias section, helper functions
# Copyright (c) 2002/08/23 Mark Wormgoor <mark@wormgoor.com> validfqdn()
# Copyright (c) 2003/09/11 Darren Critchley <darrenc@telus.net> srtarray()
#
package Header;

use CGI();
use Digest::SHA();
use HTML::Entities();
use Encode;
use Unicode::Normalize;

require "${General::swroot}/graphs.pl";

$|=1; # line buffering

$Header::revision = 'final';
$Header::swroot = '/var/ipfire';
$Header::pagecolour = '#ffffff';
$Header::bordercolour = '#363636';
$Header::table1colour = '#f5f5f5';
$Header::table2colour = '#fafafa';
$Header::colourred = '#993333';
$Header::colourorange = '#FF9933';
$Header::colouryellow = '#FFFF00';
$Header::colourgreen = '#339933';
$Header::colourblue = '#333399';
$Header::colourovpn = '#339999';
$Header::colourfw = '#000000';
$Header::colourvpn = '#990099';
$Header::colourwg = '#ff007f';
$Header::colourerr = '#FF0000';
$Header::viewsize = 150;
$Header::errormessage = '';
my %menuhash = ();
my $menu = \%menuhash;
%settings = ();
my @URI = split('\?', $ENV{'REQUEST_URI'});

### Initialize environment
&General::readhash("${swroot}/main/settings", \%settings);
$hostname = $settings{'HOSTNAME'};

### Initialize language
require "${swroot}/lang.pl";

### Initialize user manual
my %manualpages = ();
&_read_manualpage_hash("${General::swroot}/main/manualpages");

###############################################################################
#
# Returns the HTML of the entries of a menu and whether the page that is being
# shown is one of them (or of their submenus)
# @param the entries
sub _menu_entries($) {
	my $entries = shift;

	my $html   = "";
	my $active = 0;

	foreach my $item (sort keys %$entries) {
		my $entry = $entries->{$item};

		my $link = getlink($entry);
		next if (!is_menu_visible($link) or $link eq '');

		# The entries of the submenu
		my ($children, $child_active) = $entry->{'subMenu'} ? &_menu_entries($entry->{'subMenu'}) : ("", 0);

		# Is this the page that is being shown?
		(my $path = $link) =~ s/\?.*$//;
		my $current = ($path eq ($ENV{'SCRIPT_NAME'} // ""));

		my @classes = ();
		push(@classes, "has-dropdown") if ($children ne "");
		push(@classes, "is-active") if ($current || $child_active);

		$active = 1 if ($current || $child_active);

		$html .= "<li" . (@classes ? " class=\"@classes\"" : "") . ">";
		$html .= "<a href=\"" . &escape($link) . "\"";

		# Add-ons with their own web interface open in a new tab
		if ($entry->{'target'}) {
			$html .= " target=\"" . &escape($entry->{'target'}) . "\" rel=\"noopener\"";
		}

		$html .= " aria-current=\"page\"" if ($current);
		$html .= ">" . $entry->{'caption'} . "</a>";

		$html .= "<ul class=\"navbar-dropdown\">$children</ul>" if ($children ne "");
		$html .= "</li>";
	}

	return ($html, $active);
}

###############################################################################
#
# print menu html elements
sub showmenu() {
	print "<nav class=\"navbar container\">";

	# The button to show the menu on small screens
	print "<button type=\"button\" class=\"navbar-burger\" aria-controls=\"navbar-menu\" aria-expanded=\"false\">"
		. "<span></span><span></span><span></span>"
		. "<span class=\"is-sr-only\">" . &escape(_('Menu')) . "</span></button>";


	print "<ul class=\"navbar-menu\" id=\"navbar-menu\">";
	foreach my $k1 ( sort keys %$menu ) {
		my $link = getlink($menu->{$k1});
		next if (!is_menu_visible($link) or $link eq '');

		my ($children, $active) = $menu->{$k1}->{'subMenu'} ? &_menu_entries($menu->{$k1}->{'subMenu'}) : ("", 0);

		# Every section has an icon (the name of the section is in the key)
		my ($name) = ($k1 =~ m/^\d+\.(.*)$/);
		my $icon = (defined $name && &_sprite_icon("menu-$name")) ? &icon("menu-$name", title => "", alt => "") : "";

		# Sections without a menu are links (like the home page)
		unless ($menu->{$k1}->{'subMenu'}) {
			(my $path = $link) =~ s/\?.*$//;
			my $current = ($path eq ($ENV{'SCRIPT_NAME'} // ""));

			print "<li" . ($current ? " class=\"is-active\"" : "") . "><a href=\"" . &escape($link) . "\""
				. ($current ? " aria-current=\"page\"" : "") . ">" . $icon . $menu->{$k1}->{'caption'} . "</a></li>";

			next;
		}

		print "<li class=\"has-dropdown" . ($active ? " is-active" : "") . "\">"
			. "<a href=\"#\" aria-haspopup=\"true\" aria-expanded=\"false\">" . $icon . $menu->{$k1}->{'caption'} . "</a>";
		print "<ul class=\"navbar-dropdown\">$children</ul>" if ($children ne "");
		print "</li>";
	}

	# The link to the manual is at the far right
	if (my $manual_url = &get_manualpage_url()) {
		print "<li class=\"navbar-help\"><a href=\"" . &escape($manual_url) . "\" target=\"_blank\">"
			. &icon("help", title => _('Online Help (in English)')) . "</a></li>";
	}

	print "</ul></nav>";
}

###############################################################################
#
# print page opening html layout
# @param page title
# @param boh
# @param extra html code for html head section
# @param suppress menu option, can be numeric 1 or nothing.
#		 menu will be suppressed if param is 1
sub openpage {
	my $title = shift;
	my $boh = shift;
	my $extrahead = shift;
	my $suppressMenu = shift // 0;

	my $headline = "IPFire";
	if (($settings{'WINDOWWITHHOSTNAME'} eq 'on') || ($settings{'WINDOWWITHHOSTNAME'} eq '')) {
		$headline = &Header::escape("$settings{'HOSTNAME'}.$settings{'DOMAINNAME'}");
	}

print <<END;
<!DOCTYPE html>
<html lang="$Lang::language"@{[ &_theme_attribute() ]}>
	<head>
	<title>@{[ $title ? "$headline - $title" : $headline ]}</title>
	<meta http-equiv="Content-Type" content="text/html; charset=UTF-8"/>
	<meta name="viewport" content="width=device-width, initial-scale=1"/>
	<meta name="color-scheme" content="@{[ &_theme_schemes() ]}"/>
	<meta name="csrf-token" content="@{[ &csrf_token() ]}"/>
	<link rel="shortcut icon" href="/favicon.ico" />
	<script type="text/javascript" src="/assets/js/jquery.js"></script>
	<script src="@{[ &asset("js/ipfire.js") ]}"></script>

	$extrahead
END

print "<link href=\"" . &asset("css/ipfire.css") . "\" rel=\"stylesheet\" type=\"text/css\" />\n";

print <<END
	</head>
	<body>
		<header class="header container">
			<h1 class="logo">
				<a href="https://www.loongfire.cn">LoongFire_</a>
END
;
	if ($settings{'WINDOWWITHHOSTNAME'} ne 'off') {
		print "&dash; " . &Header::escape("$settings{'HOSTNAME'}.$settings{'DOMAINNAME'}");
	}

print <<END
			</h1>
END
;

	# The traffic on RED is in the top right corner
	if ($settings{'SPEED'} ne 'off') {
		print <<END;
			<div class="header-traffic">
				<strong>@{[ _('RED Traffic:') ]}</strong>
				<span>@{[ &icon("go-down", title => _('In'), class => "is-small") ]} <span id='rx_kbs'>--.-- bit/s</span></span>
				<span>@{[ &icon("go-up", title => _('Out'), class => "is-small") ]} <span id='tx_kbs'>--.-- bit/s</span></span>
			</div>
END
	}

print <<END
		</header>
END
;

unless($suppressMenu) {
	&genmenu();
	&showmenu();
}

print "\t\t<main class=\"main container\">\n";

# Pages without a title (like the home page) have no headline
if ($title || $suppressMenu) {
	print "\t\t\t<header class=\"page-header\">\n";
	print "\t\t\t\t<h1 class=\"title\">$title</h1>\n" if ($title);

	# The link to the manual is in the menu, which some pages do not have
	my $manual_url = &get_manualpage_url();
	if ($suppressMenu && $manual_url) {
		print "\t\t\t\t<a href=\"" . &escape($manual_url) . "\" target=\"_blank\">"
			. &icon("help", title => _('Online Help (in English)')) . "</a>\n";
	}

	print "\t\t\t</header>\n";
}
}

###############################################################################
#
# print page closing html layout

sub closepage () {
	open(FILE, "</etc/system-release");
	my $system_release = <FILE>;
	$system_release =~ s/core/@{[ _('Core-Update') ]} /;
	close(FILE);

print <<END;
		</main>

		<footer class="footer container">
			<span class="is-pulled-right">
			<a href="https://www.loongfire.cn/" target="_blank"><strong>LoongFire.cn</strong></a> &bull;
			<a href="https://www.loongfire.cn/donate" target="_blank">@{[ _('Support the LoongFire project with your donation') ]}</a>
		</span>

			<strong>$system_release</strong>
		</footer>
	</body>
</html>
END
;
}

###############################################################################
#
# The big box does not exist any more. These functions do nothing and are only
# kept so that add-ons that still call them continue to work.
sub openbigbox {
}

sub closebigbox {
}

# Sections

sub opensection($) {
	my $title = shift;

	# Open the section
	print "<section class=\"section\">";

	# Show the title if set
	if ($title) {
		print "	<h2 class=\"title\">${title}</h2>\n";
	}
}

sub closesection() {
	print "</section>";
}

###############################################################################
#
# print box opening html layout
# @param page width
# @param page align
# @param page caption
sub openbox {
	# The width parameter is ignored and should always be '100%'
	my $width = shift;
	my $align = shift;

	# Escale the title
	my $title = &Header::escape(shift);

	my @classes = ("section", "box", @_);

	print "<section class=\"@classes\">\n";

	# Show the title
	if ($title) {
		print "	<h2 class=\"title\">${title}</h2>\n";
	}
}

###############################################################################
#
# print box closing html layout
sub closebox {
	print "</section>";
}

###############################################################################
#
# Prints a text that is shown as it is (e.g. the output of a command)
sub pre($) {
	my $text = shift;

	print "<pre>" . &escape($text) . "</pre>\n";
}

# Returns the individual messages. Messages that have been put together into
# one string are separated by <br>.
sub _messages(@) {
	return grep { /\S/ } map { split(/<br\s*\/?>/i, $_) } grep { defined } @_;
}

# Shows a box with a list of error messages (every message is an item of the
# list, several messages in one string are separated by <br>)
sub errorbox($) {
	my @errors = &_messages(@_);

	# Do nothing if there are no errors
	return unless (@errors);

	# Open a new box
	&openbox('100%', 'left', _('Oops, something went wrong...'), "is-danger");

	# Print all error messages
	print "<ul>\n";
	foreach my $error (@errors) {
		print "<li>$error</li>\n";
	}
	print "</ul>\n";

	# Close the box again
	&closebox();
}

# Shows a box with a list of warnings (like errorbox())
sub warningbox($) {
	my @warnings = &_messages(@_);

	# Do nothing if there are no errors
	return unless (@warnings);

	# Open a new box
	&openbox('100%', 'left', _('Warning'), "is-warning");

	# Print all warning messages
	print "<ul>\n";
	foreach my $warning (@warnings) {
		print "<li>$warning</li>\n";
	}
	print "</ul>\n";

	# Close the box again
	&closebox();
}

# Shows a box with a list of information (like errorbox())
sub infobox($) {
	my @messages = &_messages(@_);

	return unless (@messages);

	&openbox('100%', 'left', _('Information'), "is-info");

	print "<ul>\n";
	foreach my $message (@messages) {
		print "<li>$message</li>\n";
	}
	print "</ul>\n";

	&closebox();
}

# Shows content in tabs (only one of them is visible at a time)
#
# Takes a list of [ title, function ] pairs. The functions print the content
# of their tab. Tabs that have not printed anything are left out.
sub tabs(@) {
	my @tabs = ();

	foreach my $tab (@_) {
		my ($title, $content) = @$tab;

		# Capture everything that is being printed
		open(my $fh, ">", \my $html) or next;
		my $previous = select($fh);
		$content->();
		select($previous);
		close($fh);

		push(@tabs, [ $title, $html ]) if (defined $html && $html =~ /\S/);
	}

	return 0 unless (@tabs);

	print "<nav class=\"tabs\">\n\t<ul>\n";

	my $i = 0;
	foreach my $tab (@tabs) {
		$i++;

		print "\t\t<li><a href=\"#tab-$i\" data-tab>" . &escape($tab->[0]) . "</a></li>\n";
	}

	print "\t</ul>\n</nav>\n";

	# Only the first tab is visible (the others are shown by ipfire.js)
	$i = 0;
	foreach my $tab (@tabs) {
		$i++;

		print "<div class=\"tab-panel\" id=\"tab-$i\"" . ($i > 1 ? " hidden" : "") . ">\n"
			. $tab->[1] . "</div>\n";
	}

	return scalar @tabs;
}

# Shows tabs that are links to other pages (e.g. the views of the logs).
#
#   current - The URL of the page that is being shown (its tab is marked)
#   tabs    - A list of [ title, url ] for each tab
sub tab_links($@) {
	my $current = shift;

	return 0 unless (@_);

	print "<nav class=\"tabs\">\n\t<ul>\n";

	foreach my $tab (@_) {
		my ($title, $url) = @$tab;

		if ($url eq $current) {
			print "\t\t<li><a href=\"" . &escape($url) . "\" class=\"is-active\" aria-current=\"page\">"
				. &escape($title) . "</a></li>\n";
		} else {
			print "\t\t<li><a href=\"" . &escape($url) . "\">" . &escape($title) . "</a></li>\n";
		}
	}

	print "\t</ul>\n</nav>\n";

	return scalar @_;
}

sub graph($) {
	my $title = shift;

	# Open a new section with a title
	&opensection($title);

	&Graphs::makegraphbox(@_);

	# Close the section
	&closesection();
}

# Prints the links to page through a log
#
#   url    - The URL of the page
#   prev   - The index of the previous page or -1 if there is none
#   next   - The index of the next page or -1 if there is none
#   values - A reference to a list of values that are appended to the
#            index in the query string (they will be escaped here)
#   last   - The index of the last page (optional). If given, links to
#            the first and the last page are shown, too.
sub oldernewer($$$$;$) {
	my $url = &Header::escape(shift);
	my $prev = shift;
	my $next = shift;
	my $values = shift;
	my $last = shift;

	my $query = join(",", map { &Header::escape($_) } @$values);

	print "<nav class='pagination'>\n";

	print "<span class='pagination-previous'>";
	if ($prev >= 0) {
		print "<a href='${url}?0,${query}'>@{[ _('First') ]}</a> " if (defined $last);
		print "<a href='${url}?${prev},${query}'>@{[ _('Older') ]}</a>";
	} elsif (defined $last) {
		print "@{[ _('First') ]} @{[ _('Older') ]}";
	} else {
		print _('Older');
	}
	print "</span>\n";

	print "<span class='pagination-next'>";
	if ($next >= 0) {
		print "<a href='${url}?${next},${query}'>@{[ _('Newer') ]}</a>";
		print " <a href='${url}?${last},${query}'>@{[ _('Last') ]}</a>" if (defined $last);
	} elsif (defined $last) {
		print "@{[ _('Newer') ]} @{[ _('Last') ]}";
	} else {
		print _('Newer');
	}
	print "</span>\n";

	print "</nav>\n";
}

# Returns a bar that shows the given percentage (e.g. "42%"). The bar is
# printed if the function is called in void context.
sub percentbar($) {
	my $percent = shift;

	return unless ($percent =~ m/^(\d+)%$/);

	my $html = "<progress class='progress' value='$1' max='100' title='$percent'>$percent</progress>";

	# Print the bar if it is not used otherwise
	print "$html\n" unless (defined wantarray);

	return $html;
}

sub green_used() {
    if ($Network::ethernet{'GREEN_DEV'} && $Network::ethernet{'GREEN_DEV'} ne "") {
        return 1;
    }

    return 0;
}

### Initialize menu
sub genmenu {

    my %subsystemhash = ();
    my $subsystem = \%subsystemhash;

    my %substatushash = ();
    my $substatus = \%substatushash;

    my %subnetworkhash = ();
    my $subnetwork = \%subnetworkhash;

    my %subserviceshash = ();
    my $subservices = \%subserviceshash;

    my %subfirewallhash = ();
    my $subfirewall = \%subfirewallhash;

    my %subipfirehash = ();
    my $subipfire = \%subipfirehash;

    my %sublogshash = ();
    my $sublogs = \%sublogshash;

	# Read all menu files. They are pieces of Perl code which fill the
	# hashes from above and therefore have to be evaluated right here.
	foreach my $file (glob("${swroot}/menu.d/*.menu"), glob("${swroot}/menu.d/*.main")) {
		open(my $fh, "<", $file) or next;
		my $code = do { local $/; <$fh> };
		close($fh);

		eval $code;
		warn "Could not load menu from $file: $@" if ($@);
	}

    if (! &Network::is_zone_available("blue")) {
	$menu->{'05.firewall'}{'subMenu'}->{'70.wireless'}{'enabled'} = 0;
    }
    if ( $Network::ethernet{'CONFIG_TYPE'} =~ /^(1|2|3|4)$/ && $Network::ethernet{'RED_TYPE'} eq 'STATIC' ) {
	$menu->{'03.network'}{'subMenu'}->{'70.aliases'}{'enabled'} = 1;
    }

    if (&Network::is_red_wireless()) {
        $menu->{'01.system'}{'subMenu'}->{'21.wlan'}{'enabled'} = 1;
    }

    if ( $Network::ethernet{'RED_TYPE'} eq "PPPOE" && $Network::ppp{'MONPORT'} ne "" ) {
        $menu->{'02.status'}{'subMenu'}->{'74.modem-status'}{'enabled'} = 1;
    }

	# Disable the Dialup/PPPoE menu item when the RED interface is in IP mode
	# (the "Network" module is loaded by general-functions.pl)
	if(&Network::is_red_mode_ip()) {
		$menu->{'01.system'}{'subMenu'}->{'20.dialup'}{'enabled'} = 0;
	}

    # Disbale unusable things in cloud environments
    if (&General::running_in_cloud()) {
        $menu->{'03.network'}{'subMenu'}->{'30.dhcp'}{'enabled'} = 0;
        $menu->{'03.network'}{'subMenu'}->{'80.macadressmenu'}{'enabled'} = 0;
        $menu->{'03.network'}{'subMenu'}->{'90.wakeonlan'}{'enabled'} = 0;
    }
}

sub showhttpheaders($) {
	my $overwrites = shift;

	my %headers = (
		"Content-Type"  => "text/html; charset=UTF-8",
		"Cache-Control" => "private",

		# Overwrite anything passed
		%$overwrites,
	);

	# Print all headers
	foreach my $header (keys %headers) {
		print "$header: $headers{$header}\n";
	}

	# End headers
	print "\n";
}

sub is_menu_visible($) {
    my $link = shift;
    $link =~ s#\?.*$##;
    return (-e $ENV{'DOCUMENT_ROOT'}."/../$link");
}


sub getlink($) {
    my $root = shift;
    if (! $root->{'enabled'}) {
	return '';
    }
    if ($root->{'uri'} !~ /^$/) {
	my $vars = '';
	if ($root->{'vars'} !~ /^$/) {
	    $vars = '?'. $root->{'vars'};
	}
	if (! is_menu_visible($root->{'uri'})) {
	    return '';
	}
	return $root->{'uri'}.$vars;
    }
    my $submenus = $root->{'subMenu'};
    if (! $submenus) {
	return '';
    }
    foreach my $item (sort keys %$submenus) {
	my $link = getlink($submenus->{$item});
	if ($link ne '') {
	    return $link;
	}
    }
    return '';
}


sub compare_url($) {
    my $conf = shift;

    my $uri = $conf->{'uri'};
    my $vars = $conf->{'vars'};
    my $novars = $conf->{'novars'};

    if ($uri eq '') {
	return 0;
    }
    if ($uri ne $URI[0]) {
	return 0;
    }
    if ($novars) {
	if ($URI[1] !~ /^$/) {
	    return 0;
	}
    }
    if (! $vars) {
	return 1;
    }
    return ($URI[1] eq $vars);
}


sub gettitle($) {
    my $root = shift;

    if (! $root) {
	return '';
    }
    foreach my $item (sort keys %$root) {
	my $val = $root->{$item};
	if (compare_url($val)) {
	    $val->{'selected'} = 1;
	    if ($val->{'title'} !~ /^$/) {
		return $val->{'title'};
	    }
	    return 'EMPTY TITLE';
	}

	my $title = gettitle($val->{'subMenu'});
	if ($title ne '') {
	    $val->{'selected'} = 1;
	    return $title;
	}
    }
    return '';
}

sub getcgihash {
	my ($hash, $params) = @_;
	my $cgi = CGI->new ();
	$hash->{'__CGI__'} = $cgi;
	return if ($ENV{'REQUEST_METHOD'} ne 'POST');
	if (!$params->{'wantfile'}) {
		$CGI::DISABLE_UPLOADS = 1;
		$CGI::POST_MAX        = 1024 * 1024;
	} else {
		$CGI::POST_MAX = 10 * 1024 * 1024;
	}

	$cgi->referer() =~ m/^https?\:\/\/([^\/]+)/;
	my $referer = $1;
	$cgi->url() =~ m/^https?\:\/\/([^\/]+)/;
	my $servername = $1;
	return if ($referer ne $servername);

	# Check the token against cross-site request forgery
	my $token = $cgi->param("CSRF_TOKEN") // "";

	if ($Header::enforce_csrf_token && $token ne &csrf_token()) {
		&General::log("Rejected a request to $ENV{'SCRIPT_NAME'} without a valid CSRF token");
		return;
	}

	### Modified for getting multi-vars, split by |
	%temp = $cgi->Vars();

	# Never store the token
	delete $temp{'CSRF_TOKEN'};
        foreach my $key (keys %temp) {
		$hash->{$key} = $temp{$key};
		$hash->{$key} =~ s/\0/|/g;
		$hash->{$key} =~ s/^\s*(.*?)\s*$/$1/;
        }

	if (($params->{'wantfile'})&&($params->{'filevar'})) {
		$hash->{$params->{'filevar'}} = $cgi->upload
						($params->{'filevar'});
	}
	return;
}

# The file with the secret for the tokens against cross-site request forgery
my $csrf_secret_file = "${General::swroot}/main/csrf-secret";

# Reject any submitted forms without a valid token
$Header::enforce_csrf_token = 1;

# Returns the secret for the tokens against cross-site request forgery (and
# creates it if it does not exist, yet)
sub _csrf_secret() {
	my $secret = &General::read_file($csrf_secret_file);

	unless ($secret) {
		open(my $random, "<", "/dev/urandom") or die "Could not open /dev/urandom: $!";
		read($random, my $bytes, 32) == 32 or die "Could not read random bytes";
		close($random);

		$secret = unpack("H*", $bytes);

		&General::write_file($csrf_secret_file, { mode => 0600 }, $secret)
			or die "Could not write $csrf_secret_file: $!";

		# The web user interface must be able to read the secret
		if ($> == 0) {
			my (undef, undef, $uid, $gid) = getpwnam("nobody");

			chown($uid, $gid, $csrf_secret_file) if (defined $uid);
		}
	}

	return $secret;
}

# Returns the token against cross-site request forgery for the current user
sub csrf_token() {
	return Digest::SHA::hmac_sha256_hex($ENV{'REMOTE_USER'} // "", &_csrf_secret());
}

# Returns a hidden field with the token against cross-site request forgery
# which has to be part of every form that is submitted with POST
sub csrf_field() {
	return "<input type='hidden' name='CSRF_TOKEN' value='" . &csrf_token() . "' />";
}

# Returns the (translated) names of all months
sub month_names() {
	return (_('January'), _('February'), _('March'), _('April'), _('May'),
		_('June'), _('July'), _('August'), _('September'), _('October'),
		_('November'), _('December'));
}

# Prints the HTTP headers to offer a download with the given filename
sub download_headers($;$$) {
	my ($filename, $type, $length) = @_;

	# Replace anything that could break the header
	$filename =~ s/[^A-Za-z0-9._+-]/_/g;

	print "Content-Type: " . ($type // "application/octet-stream") . "\n";
	print "Content-Disposition: attachment; filename=\"$filename\"\n";
	print "Content-Length: $length\n" if (defined $length);
	print "\n";
}

# Sends a file as download. Returns false if the file could not be opened.
sub send_file($;$$) {
	my ($path, $filename, $type) = @_;

	open(my $fh, "<:raw", $path) or return 0;

	# Use the name of the file by default
	$filename //= ($path =~ m/([^\/]+)\z/)[0];

	&download_headers($filename, $type, -s $path);

	binmode(STDOUT);

	while (read($fh, my $buffer, 65536)) {
		print $buffer;
	}

	close($fh);

	return 1;
}

# Returns the marker for required fields
sub required() {
	return &icon("required", title => _('Required Field'), alt => "*");
}

# Returns the image and description of the standard icons
# The icons in /srv/web/ipfire/html/assets/icons/icons.svg (see lfs/lucide)
my %sprite = map { $_ => 1 } qw(
	add apple back busy cancel clock computer copy delete down download edit empty
	eye file folder globe go-down go-up hardware heart help info led linux lock lock-open
	menu-firewall menu-home menu-ipfire menu-logs menu-network menu-proxy menu-services
	menu-status menu-system monitor network new off on package play qr-code
	refresh reload remove required save shield undo up upload vpn wakeup
	warning windows
);

# Status lights are the same icon in different colours
my %sprite_aliases = map { ("led-$_" => "led") } qw(blue gray green red yellow);

# Returns the icon (or the path of the image) and the description of a
# standard icon
sub _icon($) {
	my $icon = shift;

	my %icons = (
		"on"       => [ "on",       _('Enabled (click to disable)') ],
		"off"      => [ "off",      _('Disabled (click to enable)') ],
		"edit"     => [ "edit",     _('Edit') ],
		"remove"   => [ "remove",   _('Remove') ],
		"delete"   => [ "delete",   _('Delete') ],
		"info"     => [ "info",     _('Show') ],
		"download" => [ "download", _('Download') ],
		"add"      => [ "add",      _('Add') ],
		"back"     => [ "back",     _('Back') ],
		"refresh"  => [ "refresh",  _('Refresh') ],
		"reload"   => [ "reload",   _('Refresh') ],
		"busy"     => [ "busy",     _('Active') ],
		"clock"    => [ "clock",    "" ],
		"up"       => [ "up",       _('Up') ],
		"down"     => [ "down",     _('Down') ],
		"save"     => [ "save",     _('Save') ],
		"help"     => [ "help",     _('Help') ],
		"ipfire"   => [ "/images/IPFire.png", "IPFire" ],
	);

	return @{ $icons{$icon} || [ $icon, "" ] };
}

# Returns the name of the icon in the icon file if the image is one of them
sub _sprite_icon($) {
	my $image = shift;

	return undef unless (defined $image);

	return $image if ($sprite{$image} || $sprite_aliases{$image});

	return undef;
}

# Returns an image of an icon
#
# The icon can be one of the standard icons (see _icon()) or the path of
# any image (e.g. a flag). Takes these optional named arguments:
#   title - The tooltip and alternative text (defaults to the description
#           of the standard icon)
#   alt   - The alternative text if it should be different from the title
#   class - Any additional CSS classes (e.g. "flag")
sub icon($%) {
	my ($icon, %args) = @_;

	my ($image, $description) = &_icon($icon);

	my $title = $args{'title'} // $description;
	my $alt   = $args{'alt'} // $title;

	# Icons of the icon file are drawn with the colour of the text
	if (my $name = &_sprite_icon($image)) {
		my $html = "<svg class='" . &escape(join(" ", "icon", "icon-$name", $args{'class'} // ())) . "'";
		$html .= " role='img' aria-label='" . &escape($alt) . "'" if ($alt ne "");
		$html .= " aria-hidden='true'" if ($alt eq "");
		$html .= ">";
		$html .= "<title>" . &escape($title) . "</title>" if ($title ne "");
		$html .= "<use href='" . &asset("icons/icons.svg") . "#" . &escape($sprite_aliases{$name} // $name) . "'></use></svg>";

		return $html;
	}

	my $html = "<img src='" . &escape($image) . "' class='" . &escape(join(" ", "icon", $args{'class'} // ())) . "'";
	$html .= " alt='" . &escape($alt) . "'";
	$html .= " title='" . &escape($title) . "'" if ($title ne "");
	$html .= " />";

	return $html;
}

# Returns a list of facts (e.g. the address of the connection). Takes a list
# of array references with a label (a trailing colon is removed) and the HTML of
# the value.
sub facts(@) {
	my @facts = @_;

	return "" unless (@facts);

	my $html = "<dl class='facts'>\n";

	foreach my $fact (@facts) {
		my ($label, $value) = @$fact;

		$label =~ s/:\s*$//;

		$html .= "\t<dt>" . &escape($label) . "</dt>\n\t<dd>$value</dd>\n";
	}

	return $html . "</dl>\n";
}

# Returns a legend that explains the icons that are being used in a table.
#
# Takes a list of standard icons (see _icon()), array references with an
# image, a description and optionally a class for the icon (e.g. [ $image,
# $description, class => "is-small" ]), or hash references with a description
# and CSS classes that colour it (class, e.g. "zone orange").
#
# The first item can be a hash reference with a label (default: "Legend:").
sub legend(@) {
	my @items = @_;

	my $label = _('Legend:');

	# Take a custom label
	if (ref $items[0] eq "HASH" && exists $items[0]->{'label'}) {
		$label = shift(@items)->{'label'};
	}

	my $legend = "<ul class='legend'>\n\t<li class='legend-title'>" . &escape($label) . "</li>\n";

	foreach my $item (@items) {
		my ($marker, $description);

		# A colour
		if (ref $item eq "HASH") {
			$description = $item->{'description'};

			$marker = "<span class='legend-swatch " . &escape($item->{'class'}) . "'></span>";

		# An image
		} else {
			my ($image, %options);

			if (ref $item eq "ARRAY") {
				($image, $description, %options) = @$item;
			} else {
				($image, $description) = &_icon($item);
			}

			$marker = &icon($image, title => $description, class => $options{'class'});
		}

		$legend .= "\t<li>$marker " . &escape($description) . "</li>\n";
	}

	$legend .= "</ul>\n";

	return $legend;
}

# Returns a small form with an image button which submits an action.
#
# Takes these named arguments:
#   action - The value of the ACTION field
#   image  - A standard icon ("on", "off", "edit", "remove", "info",
#            "download") or the path of an image
#   label  - Shows a button with this text instead of an image
#   title  - The tooltip (defaults to the description of the standard
#            icon or the action)
#   url    - Where the form is submitted to (defaults to the current page)
#   name   - The name of the form (optional)
#   id     - The ID of the form (optional, e.g. for fields outside of it)
#   field  - The name of the field that holds the action (default: ACTION,
#            undef to not send an action, e.g. for buttons to other pages)
#   hidden - A hash reference with additional hidden fields
#   disabled - Disables the button if true
#   confirm  - Asks the user to confirm this question before submitting
sub action_button(%) {
	my %args = @_;

	my ($image, $description) = &_icon($args{'image'});

	my $title = $args{'title'} // ($description || $args{'action'});
	my $url   = $args{'url'} // $ENV{'SCRIPT_NAME'};

	my $form = "<form method='post' action='" . &escape($url) . "'";
	$form .= " name='" . &escape($args{'name'}) . "'" if (defined $args{'name'});
	$form .= " id='" . &escape($args{'id'}) . "'" if (defined $args{'id'});

	if (defined $args{'confirm'}) {
		$form .= " data-confirm='" . &escape($args{'confirm'}) . "'";
	}

	$form .= ">";

	# Add the token against cross-site request forgery
	$form .= &csrf_field();

	my $field = exists $args{'field'} ? $args{'field'} : "ACTION";

	if (defined $field) {
		$form .= "<input type='hidden' name='" . &escape($field) . "' value='" . &escape($args{'action'}) . "' />";
	}

	my %hidden = %{ $args{'hidden'} || {} };

	foreach my $name (sort keys %hidden) {
		$form .= "<input type='hidden' name='" . &escape($name) . "' value='" . &escape($hidden{$name}) . "' />";
	}

	if (defined $args{'label'}) {
		$form .= "<input type='submit' value='" . &escape($args{'label'}) . "'";
		$form .= " title='" . &escape($args{'title'}) . "'" if (defined $args{'title'});
	} else {
		if (&_sprite_icon($image)) {
			$form .= "<button type='submit' class='icon-button' title='" . &escape($title) . "'"
				. " aria-label='" . &escape($title) . "'";
			$form .= " disabled='disabled'" if ($args{'disabled'});
			$form .= ">" . &icon($args{'image'}, title => "", alt => "") . "</button></form>";

			return $form;
		}

		$form .= "<input type='image' src='" . &escape($image) . "' alt='" . &escape($title) . "' title='" . &escape($title) . "'";
	}

	$form .= " disabled='disabled'" if ($args{'disabled'});
	$form .= " />";
	$form .= "</form>";

	return $form;
}

# Returns the options to select a month (0-11)
sub month_options($) {
	my $selected = shift;
	my @names = &month_names();

	return join("", map { "<option value='$_' " . &selected($_ == $selected) . ">$names[$_]</option>\n" } (0 .. 11));
}

# Returns the options to select a day (1-31) and optionally the whole month (0)
sub day_options($;$) {
	my ($selected, $whole_month) = @_;
	my $options = "";

	if ($whole_month) {
		$options .= "<option value='0' " . &selected($selected == 0) . ">@{[ _('All') ]}</option>\n";
	}

	foreach my $day (1 .. 31) {
		$options .= "<option value='$day' " . &selected($day == $selected) . ">$day</option>\n";
	}

	return $options;
}

# Returns the options to select a year between from and to
sub year_options($$$) {
	my ($selected, $from, $to) = @_;

	return join("", map { "<option value='$_' " . &selected($_ == $selected) . ">$_</option>\n" } ($from .. $to));
}

# Returns the attribute to check a checkbox or radio button if the
# condition is true
sub checked($) {
	my $condition = shift;

	return $condition ? "checked='checked'" : "";
}

# Returns the attribute to select an option if the condition is true
sub selected($) {
	my $condition = shift;

	return $condition ? "selected='selected'" : "";
}

# Returns the theme that the user has chosen (light or dark) or nothing, if the
# browser decides
sub _theme() {
	my $theme = $settings{'THEME'} // "";

	return ($theme eq "light" || $theme eq "dark") ? $theme : undef;
}

# Returns the attribute of the page that selects the theme
sub _theme_attribute() {
	my $theme = &_theme();

	return defined $theme ? " data-theme=\"$theme\"" : "";
}

# Returns the colour schemes that the page supports (for the browser)
sub _theme_schemes() {
	return &_theme() // "light dark";
}

# Returns the URL of a file below /assets. The modification time of the file
# is part of it so that browsers load a file again when it has been changed.
sub asset($) {
	my $path = shift;

	my @stat = stat("/srv/web/ipfire/html/assets/${path}");

	return "/assets/${path}" . (@stat ? "?v=$stat[9]" : "");
}

sub escape($) {
	my $s = shift;

	# Return an empty string for undefined values
	return "" unless (defined $s);

	# Decode from UTF-8 as HTML::Entitites::encode_entities
	# does not support it.
	$s = &Encode::decode("UTF-8", $s);

	# Escape any HTML entities
	$s = &HTML::Entities::encode_entities($s);

	# Encode back to UTF-8
	$s = &Encode::encode("UTF-8", $s);

	return $s;
}

sub normalize($) {
	my $s = shift;

	# Remove any special characters
	$s = &Unicode::Normalize::NFKD($s);

	# Remove any whitespace and replace with dash
	$s =~ s/\s+/\-/g;

	return $s;
}

sub connectionstatus
{
    my $iface='';

    my $profileused='';
    unless ($Network::ethernet{'RED_TYPE'} =~ /^(DHCP|STATIC)$/) {
		$profileused="- " . &Header::escape($Network::ppp{'PROFILENAME'});
    }

    my ($timestr, $connstate);

		my $connstate = "<span>@{[ _('Idle') ]} $profileused</span>";

		if (-e "${General::swroot}/red/active") {
			$timestr = &General::age("${General::swroot}/red/active");
			$connstate = "<span>@{[ _('Connected') ]} - (<span>$timestr</span>) $profileused</span>";
		} else {
		  if (open(KEEPCONNECTED, "</var/ipfire/red/keepconnected") == false) {
				$connstate = "<span>@{[ _('Not connected...') ]} $profileused</span>";
			} else {
				$connstate = "<span>@{[ _('Connecting...') ]} $profileused</span>" if (&General::find_pids("pppd"));
			}
		}

    return $connstate;
}

# Returns the given (escaped) string coloured like the zone it belongs to
sub colorize {
	my $string =  $_[0];
	my @array = split(/\//,$string);
	my $string2 = $array[0];
	my $zone;

	if ( $string eq "*" or $string eq "" ){
		return $string;
	} elsif ( $string =~ "ipsec" ){
		$zone = "ipsec";
	} elsif ( $string =~ "tun" ){
		$zone = "openvpn";
	} elsif ( $string =~ "lo" or $string =~ "127.0.0.0" ){
		$zone = "firewall";
	} elsif ( $string =~ $Network::ethernet{'GREEN_DEV'} or &Network::ip_address_in_network($string2, "$Network::ethernet{'GREEN_NETADDRESS'}/$Network::ethernet{'GREEN_NETMASK'}") ){
		$zone = "green";
	} elsif (  $string =~ "ppp0" or $string =~ $Network::ethernet{'RED_DEV'} or $string =~ "0.0.0.0" or $string =~ $Network::ethernet{'RED_ADDRESS'} ){
		$zone = "red";
	} elsif ( $Network::ethernet{'CONFIG_TYPE'}>1 and ( $string =~ $Network::ethernet{'BLUE_DEV'} or &Network::ip_address_in_network($string2, "$Network::ethernet{'BLUE_NETADDRESS'}/$Network::ethernet{'BLUE_NETMASK'}") )){
		$zone = "blue";
	} elsif ( $Network::ethernet{'CONFIG_TYPE'}>2 and ( $string =~ $Network::ethernet{'ORANGE_DEV'} or &Network::ip_address_in_network($string2, "$Network::ethernet{'ORANGE_NETADDRESS'}/$Network::ethernet{'ORANGE_NETMASK'}") )){
		$zone = "orange";
	} else {
		return $string;
	}

	return "<span class='has-text-zone $zone'>$string</span>";
}

# Get user manual URL for a configuration page inside the "/cgi-bin/"
# (reads current page from the environment variables unless defined)
# Returns empty if no URL is available
sub get_manualpage_url() {
	my ($cgifile) = @_;
	$cgifile //= substr($ENV{'SCRIPT_NAME'}, 9); # remove fixed "/cgi-bin/" path

	# Ensure base url is configured
	return unless($manualpages{'BASE_URL'});

	# Return URL
	if($cgifile && defined($manualpages{$cgifile})) {
		return "$manualpages{'BASE_URL'}/$manualpages{$cgifile}";
	}

	# No manual page configured, return nothing
	return;
}

# Private function to load a hash of configured user manual pages from file
# (run check_manualpages.pl to make sure the file is correct)
sub _read_manualpage_hash() {
	my ($filename) = @_;

	open(my $file, "<", $filename) or return; # Fail silent
	while(my $line = <$file>) {
		chomp($line);
		next if(substr($line, 0, 1) eq '#'); # Skip comments
		next if(index($line, '=', 1) == -1); # Skip incomplete lines

		my($left, $value) = split(/=/, $line, 2);
		if($left =~ /^([[:alnum:]\/._-]+)$/) {
			my $key = $1;
			$manualpages{$key} = $value;
		}
	}
	close($file);
}

sub ServiceStatus() {
	my $services = shift;
	my %services = %{ $services };

	# Write the table header
	print <<EOF;
		<table class="table">
			<!-- <thead>
				<tr>
					<th>
						@{[ _('Service') ]}
					</th>

					<th>
						@{[ _('Status') ]}
					</th>

					<th>
						@{[ _('Memory') ]}
					</th>
				</tr>
			</thead> -->

			<tbody>
EOF

	# Find all running processes at once
	my %processes = &General::get_processes();

	foreach my $service (sort keys %services) {
		my %config = %{ $services{$service} };

		my $pidfile = $config{"pidfile"};
		my $process = $config{"process"};

		# Collect all pids
		my @pids = ();

		# Read the PID file or go search...
		if (defined $pidfile) {
			@pids = &General::read_pids("${pidfile}");
		} else {
			@pids = @{ $processes{$process} || [] };
		}

		print <<EOF;
				<tr>
					<th scope="row">
						$service
					</th>
EOF

		# Running?
		if (scalar @pids) {
			# Get memory consumption
			my $mem = &General::get_memory_consumption(@pids);

			# Format memory
			$mem = &General::format_bytes($mem);

			print <<EOF;
					<td class="status is-running">
						@{[ _('RUNNING') ]}
					</td>

					<td class="has-text-right">
						${mem}

						<span title="@{[ _('Resident Set Size') ]}">
							@{[ _('RSS') ]}
						</span>
					</td>
EOF

		# Not Running
		} else {
			print <<EOF;
					<td class="status is-stopped" colspan="2">
						@{[ _('STOPPED') ]}
					</td>
EOF
		}

		print <<EOF;
				</tr>
EOF

	}

	print <<EOF;
		</tbody>
		</table>
EOF
}

1; # End of package "Header"
