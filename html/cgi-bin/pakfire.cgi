#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2007-2022  IPFire Team  <info@ipfire.org>                     #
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
use File::ReadBackwards;
use JSON::PP;
use List::Util qw(any);
use URI;

# enable only the following on debugging purpose
#use warnings;
#use CGI::Carp 'fatalsToBrowser';

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";
require "/opt/pakfire/lib/functions.pl";

use UI::Form;
use UI::Table;
use UI::Validate;

my %cgiparams=();
my $errormessage = '';
my %pakfiresettings = ();
my %mainsettings = ();

# The page mode is used to explictly switch between user interface functions:
my $PM_DEFAULT = 'default'; # Default user interface with command processing
my $PM_LOGREAD = 'logread'; # Log messages viewer (ignores all commands)
my $pagemode = $PM_DEFAULT;

# Get Pakfire status
my %pakfire_status = &Pakfire::status();

# Load general settings
&General::readhash("${General::swroot}/main/settings", \%mainsettings);
&General::readhash("${General::swroot}/pakfire/settings", \%pakfiresettings);

# Snapshots are being created automatically unless they have been disabled
$pakfiresettings{"SNAPSHOTS"} //= "on";

# Get CGI POST request data
$cgiparams{'ACTION'} = '';
$cgiparams{'FORCE'} = '';
$cgiparams{'SNAPSHOTS'} = '';

$cgiparams{'INSPAKS'} = '';
$cgiparams{'DELPAKS'} = '';

&Header::getcgihash(\%cgiparams);

my @rules = (
	"TREE" => { label => _('Repository'), type => "one_of", choices => [ "stable", "testing", "unstable" ],
		required => 1, message => _('Invalid Repository Selected') },
);

# Only allow to install add-ons which are not installed and to remove installed ones
# (the lists are only read if add-ons have been selected)
my @pak_rules = map {
	$_ => { type => "one_of", list_no_empty => qr/\|/, message => _('Invalid Input'),
		choices => ($cgiparams{$_} eq '') ? [] :
			[ keys %{{ &Pakfire::dblist(($_ eq "INSPAKS") ? "notinstalled" : "installed") }} ] }
} ("INSPAKS", "DELPAKS");

if (my ($error) = &UI::Validate::check(\%cgiparams, \@pak_rules)) {
	$errormessage = $error;
	$cgiparams{'ACTION'} = '';
}

# Get CGI GET request data (if available)
if($ENV{'QUERY_STRING'}) {
	my $uri = URI->new($ENV{'REQUEST_URI'});
	my %query = $uri->query_form;

	my $mode = lc($query{'mode'} // '');
	if(($mode eq $PM_DEFAULT) || ($mode eq $PM_LOGREAD)) {
		$pagemode = $mode; # Limit to existing modes
	}
}

### Process AJAX/JSON request ###
if($cgiparams{'ACTION'} eq 'json-getstatus') {
	# Send HTTP headers
	_start_json_output();

	# Read /var/log/messages backwards until a "Pakfire started" header is found,
	# to capture all messages of the last (i.e. current) Pakfire run
	my @messages = ();

	my $log = File::ReadBackwards->new("/var/log/messages");
	if ($log) {
		while (defined(my $line = $log->readline())) {
			next unless ($line =~ /pakfire:/);

			push(@messages, $line);

			last if ($line =~ /Pakfire.*started/);
		}

		$log->close();
	}

	# Test if the log contains an error message (fastest implementation, stops at first match)
	my $failure = any{ index($_, 'ERROR') != -1 } @messages;

	# Collect Pakfire status
	my %status = (
		'running' => &_is_pakfire_busy() || "0",
		'running_since' => (-e "$Pakfire::lockfile") ? (&General::age("$Pakfire::lockfile") || "0s") : "0s",
		'reboot' => ("$pakfire_status{'RebootRequired'}" eq "yes") || "0",
		'failure' => $failure || "0"
	);

	# Start JSON file
	print "{\n";

	foreach my $key (keys %status) {
		my $value = $status{$key};
		print qq{\t"$key": "$value",\n};
	}

	# Print sanitized messages in reverse order as the log has been read backwards
	print qq{\t"messages": [\n};
	for my $index (reverse (0 .. $#messages)) {
		my $line = $messages[$index];
		$line =~ s/[[:cntrl:]<>&\\"]+//g;

		print qq{\t\t"$line"};
		print ",\n" unless $index < 1;
	}
	print "\n\t]\n";

	# Finalize JSON file & stop
	print "}";
	exit;
}

### Process Pakfire install/update commands ###
if(($cgiparams{'ACTION'} ne '') && ($pagemode eq $PM_DEFAULT)) {
	if(&_is_pakfire_busy()) {
		$errormessage = _('Pakfire is already performing a task. Please try again later.');
		$pagemode = $PM_LOGREAD; # Running Pakfire instance found, switch to log viewer mode
	} elsif(($cgiparams{'ACTION'} eq _('Install')) && ($cgiparams{'FORCE'} eq 'on')) {
		my @pkgs = split(/\|/, $cgiparams{'INSPAKS'});
		&General::system_background("/usr/local/bin/pakfire", "install", "--non-interactive", "--no-colors", @pkgs);
		&_http_pagemode_redirect($PM_LOGREAD, 1);
	} elsif(($cgiparams{'ACTION'} eq _('Remove')) && ($cgiparams{'FORCE'} eq 'on')) {
		my @pkgs = split(/\|/, $cgiparams{'DELPAKS'});
		&General::system_background("/usr/local/bin/pakfire", "remove", "--non-interactive", "--no-colors", @pkgs);
		&_http_pagemode_redirect($PM_LOGREAD, 1);
	} elsif($cgiparams{'ACTION'} eq _('Refresh List')) {
		&General::system_background("/usr/local/bin/pakfire", "update", "--force", "--no-colors");
		&_http_pagemode_redirect($PM_LOGREAD, 1);
	} elsif(($cgiparams{'ACTION'} eq _('Upgrade')) && ($cgiparams{'FORCE'} eq 'on')) {
		&General::system_background("/usr/local/bin/pakfire", "upgrade", "-y", "--no-colors");
		&_http_pagemode_redirect($PM_LOGREAD, 1);
	} elsif($cgiparams{'ACTION'} eq _('Save')) {
		$pakfiresettings{"TREE"} = $cgiparams{"TREE"};

		# The snapshots can only be disabled if the system supports them
		if (&Filesystem::has_snapshots()) {
			$pakfiresettings{"SNAPSHOTS"} = ($cgiparams{"SNAPSHOTS"} eq "on") ? "on" : "off";
		}

		# Check for valid input
		$errormessage .= join("", &UI::Validate::check(\%pakfiresettings, \@rules));

		unless ($errormessage) {
			&General::writehash("${General::swroot}/pakfire/settings", \%pakfiresettings);

			# Update lists
			&General::system_background("/usr/local/bin/pakfire", "update", "--force", "--no-colors");
			&_http_pagemode_redirect($PM_LOGREAD, 1);
		}
	}
}

### Start pakfire page ###
&Header::showhttpheaders();

&Header::openpage(_('Pakfire Configuration'), 1);

# Show error message
&Header::errorbox($errormessage);

# Show only log output while Pakfire is running and stop afterwards
if(($pagemode eq $PM_LOGREAD) || (&_is_pakfire_busy())) {
	&Header::openbox("100%", "center", "Pakfire");

	# Translations and settings for the log viewer in ipfire.js
	my $config = JSON::PP->new->canonical->encode({
		"i18n" => {
			"working"        => _('Pakfire is working ... Please wait until all operations have completed successfully.'),
			"finished"       => _('Pakfire has finished! Returning...'),
			"finished error" => _('Pakfire has finished! Errors occurred, please check the log output before proceeding.'),
			"since"          => _('Since'),

			"link_return"    => "<a href=\"@{[ &Header::escape($ENV{'SCRIPT_NAME'}) ]}\">@{[ &Header::escape(_('Return to Pakfire')) ]}</a>",
			"link_reboot"    => "<a href=\"/cgi-bin/shutdown.cgi\">@{[ &Header::escape(_('An Update Requires a Restart')) ]}</a>",
		},

		# Return to the main screen after this delay (in ms)
		"reload" => 3000,
	});

	# Don't let the data end the <script> element
	$config =~ s/\//\\\//g;

	print <<END
<script type="application/json" id="pakfire-config">$config</script>

<section id="pflog-header" class="pakfire-log-header">
	<div>@{[ &Header::icon("busy", title => _('Page is beeing refreshed, please wait.'), alt => _('Active')) ]}</div>
	<div>
		<span id="pflog-status">@{[ _('Pakfire is working ... Please wait until all operations have completed successfully.') ]}</span><br>
		<span id="pflog-time"></span><br>
		<span id="pflog-action"></span>
	</div>
	<div><a href="$ENV{'SCRIPT_NAME'}">@{[ &Header::icon("refresh") ]}</a></div>
</section>

<!-- Pakfire log messages -->
<pre id="pflog-messages" class="pakfire-log"></pre>

END
;

	&Header::closebox();
	&Header::closepage();
	exit;
}

# Show Pakfire install/remove dependencies and confirm form
# (_is_pakfire_busy status was checked before and can be omitted)
if (($cgiparams{'ACTION'} eq _('Install')) && ($pagemode eq $PM_DEFAULT)) {
	&Header::openbox("100%", "center", _('Install'));

	my @pkgs = split(/\|/, $cgiparams{'INSPAKS'});

	print <<END;
	<p>
		@{[ _('Packages to Install:') ]}  <strong>
END

	foreach (my $i = 0; $i < $#pkgs; $i++)
	{
		print &Header::escape($pkgs[$i]) . ", ";
	}
	print &Header::escape($pkgs[$#pkgs]);

	print <<END;
		</strong>
	</p>
	<p>@{[ _('Checking Dependencies...') ]}</p>
END

	my $text = "";

	# get dependencies from pakfire resolvedeps output
	my @pkgs_deps;
	my @errors;
	my @output = &General::system_output("/usr/local/bin/pakfire", "resolvedeps", "--no-colors", @pkgs);
	foreach (@output)
	{
		if ($_ =~ /install/)
		{
			(my $package) = $_ =~ /.+:\s(.+):\s.+:\s.+/;
			(my $dependency) = $_ =~ /.+:\s.+:\s.+:\s(.+)/;
			push @pkgs_deps, "$package:$dependency";
		}
		if ($_ =~ /ERROR/)
		{
			push @errors, $_;
		}
	}

	if (@errors)
	{
		chomp @errors;
		$text .= "\n@{[ _('Errors Occurred:') ]}\n";
		foreach (@errors)
		{
			$text .= ($_) . "\n";
		}
	}

	# get dependencies from metafiles
	my $instdir = "/opt/pakfire/db/installed";
	my @inst_deps = deps_from_metafiles($instdir);
	my $metadir = "/opt/pakfire/db/meta";
	my @meta_deps = deps_from_metafiles($metadir);

	my @all_deps = @inst_deps;
	push @all_deps, @meta_deps;

	my %dedupe;
	@all_deps = grep { ! $dedupe{ $_ }++ } @all_deps;

	# build dependencies tree
	my @pkgs_deps_tree = build_tree(\@pkgs_deps, \@all_deps);
	push @pkgs_deps, @pkgs_deps_tree;
	@pkgs_deps = sort @pkgs_deps;

	my @installed = get_package_names($instdir);

	# display summary
	$text .= "\n@{[ _('Package Dependencies:') ]}\n";
	my $package_display;
	if ($Lang::language =~ m/^ru/)
	{
		$package_display = _('Package:') . " ";
	} else {
		$package_display = sprintf("%-10s", _('Package:'));
	}
	foreach my $i (@pkgs)
	{
		$text .= "\n  $package_display  " . $i . "\n";
		if (grep (/^$i/, @pkgs_deps))
		{
			foreach my $j (@pkgs_deps)
			{
				if (grep (/$i/, $j))
				{
					(my $child) = $j =~ /.+:(.+)/;
					if (grep (/$child/, @installed))
					{
						$text .= "              " . arrow_format($j) . " (@{[ _('Already Installed') ]})\n";
					} else {
						$text .= "              " . arrow_format($j) . "\n";
					}
				}
			}
		} else {
			$text .= "              @{[ _('No dependencies found.') ]}\n";
		}
	}

	my @pkgs_install = @pkgs;
	foreach my $i (@pkgs_deps)
	{
		(my $child) = $i =~ /.+:(.+)/;
		push @pkgs_install, $child;
	}
	my %dedupe;
	@pkgs_install = grep { ! $dedupe{ $_ }++ } @pkgs_install;
	foreach my $i (@installed)
	{
		if (grep (/$i/, @pkgs_install))
		{
			@pkgs_install = grep { $_ ne $i } @pkgs_install;
		}
	}
	@pkgs_install = sort @pkgs_install;

	$text .= "\n@{[ _('Packages to Install:') ]}\n\n";
	foreach (@pkgs_install)
	{
		$text .= "              " . $_ . "\n";
	}

	&Header::pre($text);

	my $form = UI::Form->new(hidden => {
		"INSPAKS" => $cgiparams{'INSPAKS'},
		"FORCE"   => "on",
	});

	$form->submit(_('Install'));
	$form->submit(_('Cancel'));

	print $form->render();

	&Header::closebox();
	&Header::closepage();
	exit;

} elsif (($cgiparams{'ACTION'} eq _('Remove')) && ($pagemode eq $PM_DEFAULT)) {
	&Header::openbox("100%", "center", _('Remove'));

	my @pkgs = split(/\|/, $cgiparams{'DELPAKS'});

	print <<END;
	<p>
		@{[ _('Packages to Remove:') ]}  <strong>
END
        foreach (my $i = 0; $i < $#pkgs; $i++)
        {
                print &Header::escape($pkgs[$i]) . ", ";
        }
        print &Header::escape($pkgs[$#pkgs]);

        print <<END;
		</strong>
	</p>
	<p>@{[ _('Checking Dependencies...') ]}</p>
END

	my $text = "";

 	# get dependencies from metafiles
	my $instdir = "/opt/pakfire/db/installed";
	my @inst_deps = deps_from_metafiles($instdir);

	# get package dependencies
	my @pkgs_deps;
	foreach my $i (@pkgs)
	{
		foreach my $j (@inst_deps)
		{
			(my $child) = $j =~ /.+:(.+)/;
			if (grep(/^$i/, $j))
			{
				push @pkgs_deps, "$i:$child";
			}
		}
	}

	# build dependencies tree
	my @pkgs_deps_tree = build_tree(\@pkgs_deps, \@inst_deps);
	push @pkgs_deps, @pkgs_deps_tree;
	@pkgs_deps = sort @pkgs_deps;

	# add dependencies to list of packages to remove
	my @pkgs_list = @pkgs;
	foreach (@pkgs_deps)
	{
		(my $child) = $_ =~ /.+:(.+)/;
		push @pkgs_list, $child,
	}

	my %dedupe;
	@pkgs_list = grep { ! $dedupe{ $_ }++ } @pkgs_list;
	@pkgs_list = sort @pkgs_list;

	# find packages in use elsewhere
	# omit the package if it's in the list to be removed
	my @pkgs_inuse;
	foreach my $i (@pkgs_list)
	{
		foreach my $j (@inst_deps)
		{
			(my $parent) = $j =~ /(.+):.+/;
			(my $child) = $j =~ /.+:(.+)/;
			if (( $i eq $child ) && ( ! grep(/$parent/, @pkgs_list)))
			{
				push @pkgs_inuse, "$j";
			}
		}
	}

	# build dependencies tree
	my @pkgs_inuse_tree = build_tree(\@pkgs_inuse, \@inst_deps);
	push @pkgs_inuse, @pkgs_inuse_tree;
	@pkgs_inuse = sort @pkgs_inuse;

	# create list of packages to keep
	my @pkgs_keep;
	foreach (@pkgs_inuse)
	{
		(my $child) = $_ =~ /.+:(.+)/;
		push @pkgs_keep, $child;
	}

	my %dedupe;
	@pkgs_keep = grep { ! $dedupe{ $_ }++ } @pkgs_keep;
	@pkgs_keep = sort @pkgs_keep;

	# delete packages that are in use from list of packages to remove
	my @pkgs_remove = @pkgs_list;
	foreach my $i (@pkgs_keep)
	{
		@pkgs_remove = grep { $_ ne $i } @pkgs_remove;
	}

	# create list for pakfire remove command
	my $remove_list = join('|', @pkgs_remove);

	# display summary
	$text .= "\n@{[ _('Package Dependencies:') ]}\n";
	my $package_display;
	if ($Lang::language =~ m/^ru/)
	{
		$package_display = _('Package:') . " ";
	} else {
		$package_display = sprintf("%-10s", _('Package:'));
	}
	foreach my $i (@pkgs)
	{
		$text .= "\n  $package_display  " . $i . "\n";
		if (grep (/^$i/, @pkgs_deps))
		{
			foreach my $j (@pkgs_deps)
			{
				if (grep (/^$i/, $j))
				{
					(my $child) = $j =~ /.+:(.+)/;
					$text .= "              " . arrow_format($j) . "\n";
				}
			}
		} else {
			$text .= "              @{[ _('No dependencies found.') ]}\n";
		}
	}

	if (@pkgs_inuse)
	{
		$text .= "\n@{[ _('Packages in Use:') ]}\n\n";
		foreach (@pkgs_inuse)
		{
			$text .= "              " . arrow_format($_) . "\n";
		}
	}

	if (@pkgs_keep)
	{
		$text .= "\n@{[ _('Packages to Keep Due to Dependencies:') ]}\n\n";
		foreach (@pkgs_keep)
		{
			$text .= "              " . $_ . "\n";
		}

	}

	if (@pkgs_remove)
	{
	        $text .= "\n@{[ _('Packages to Remove:') ]}\n\n";
		foreach (@pkgs_remove)
		{
			$text .= "              " . $_ . "\n";
		}
	}

	&Header::pre($text);

	unless (@pkgs_remove) {
		print "<p class='has-text-danger has-text-centered'>@{[ _('Due to dependencies, no packages can be removed.') ]}</p>\n";
	}

	my $form = UI::Form->new(hidden => {
		"DELPAKS" => $remove_list,
		"FORCE"   => "on",
	});

	$form->submit(_('Remove'), disabled => !@pkgs_remove);
	$form->submit(_('Cancel'));

	print $form->render();

	&Header::closebox();
	&Header::closepage();
	exit;
}

# Show Pakfire upgrades to be done and confirm
# (_is_pakfire_busy status was checked before and can be omitted)
if (($cgiparams{'ACTION'} eq _('Upgrade')) && ($pagemode eq $PM_DEFAULT))
{
	&Header::openbox("100%", "center", _('Upgrade'));

	print "<p>@{[ _('Updating pakfire database, please wait...') ]}</p>\n";
	my @output = &General::system_output("/usr/local/bin/pakfire", "update", "--force", "--no-colors");
	%pakfire_status = &Pakfire::status();

	if (grep(/ERROR/, @output))
	{
		my @errors = grep { /ERROR/ } @output;

		&Header::pre(join("", @errors));
	}

	# All available upgrades
	my @upgrades = ();

	if ($pakfire_status{'CoreUpdateAvailable'} eq "yes")
	{
		push(@upgrades, "@{[ _('Core-Update') ]} -- @{[ &Header::escape($pakfire_status{'CoreVersion'}) ]} -- @{[ _('Release:') ]} @{[ &Header::escape($pakfire_status{'Release'}) ]} -> @{[ &Header::escape($pakfire_status{'AvailableRelease'}) ]}");
	}

	if ($pakfire_status{'PakUpdatesAvailable'} > 0)
	{
		my %upgradelist = &Pakfire::dblist("upgrade");
		foreach my $pak (sort keys %upgradelist)
		{
			push(@upgrades, "@{[ sprintf(_('Update: %s -- Version: %s -> %s -- Release: %s -> %s'), map { &Header::escape($_) } ($pak, $upgradelist{$pak}{'ProgVersion'}, $upgradelist{$pak}{'AvailableProgVersion'}, $upgradelist{$pak}{'Release'}, $upgradelist{$pak}{'AvailableRelease'})) ]}");
		}
	}

	print "<p>" . join("<br>\n", @upgrades) . "</p>\n" if (@upgrades);

	print "<p>@{[ _('Do you want to install all upgrades?') ]}</p>\n";

	my $form = UI::Form->new(hidden => { "FORCE" => "on" });

	$form->submit(_('Upgrade'));
	$form->submit(_('Cancel'));

	print $form->render();

	&Header::closebox();
	&Header::closepage();
	exit;
}

# Show Pakfire main page
&Header::openbox("100%", "left", _('Status'));

# Are there any upgrades?
my $upgrades_available = (($pakfire_status{'CoreUpdateAvailable'} eq "yes") || ($pakfire_status{'PakUpdatesAvailable'} > 0));

if ($upgrades_available) {
	print "<div class='status is-large is-connecting'>" . &Header::escape(_('Upgrades available')) . "</div>\n";
} else {
	print "<div class='status is-large is-connected'>" . &Header::escape(_('Up to date')) . "</div>\n";
}

# The time the lists were last refreshed
if ($pakfire_status{'LastPakListUpdate'} ne "") {
	print "<p class='has-text-centered has-text-muted'>"
		. &Header::escape(sprintf(_('Package list refreshed %s ago'), $pakfire_status{'LastPakListUpdate'})) . "</p>\n";
}

my @facts = (
	[ _('Core-Update-Level:'), &Header::escape($pakfire_status{'Release'}) ],
	[ _('Version'), &Header::escape($pakfire_status{'CoreVersion'}) ],
);

# Don't ask for a restart while pakfire is still running
if (($pakfire_status{'RebootRequired'} eq "yes") && !&_is_pakfire_busy()) {
	push(@facts, [ _('Restart'), "<a href='/cgi-bin/shutdown.cgi'>" . &Header::escape(_('An Update Requires a Restart')) . "</a>" ]);
}

print &Header::facts(@facts);

&Header::closebox();

&Header::openbox("100%", "left", _('Upgrades'));

if ($upgrades_available) {
	my $table = UI::Table->new(
		columns => [
			{ title => _('Name') },
			{ title => _('Installed') },
			{ title => _('Available') },
		],
	);

	if ($pakfire_status{'CoreUpdateAvailable'} eq "yes") {
		$table->add_row([ _('Core-Update'), $pakfire_status{'Release'}, $pakfire_status{'AvailableRelease'} ]);
	}

	if ($pakfire_status{'PakUpdatesAvailable'} > 0) {
		my %upgradelist = &Pakfire::dblist("upgrade");
		foreach my $pak (sort keys %upgradelist) {
			$table->add_row([
				$pak,
				"$upgradelist{$pak}{'ProgVersion'}-$upgradelist{$pak}{'Release'}",
				"$upgradelist{$pak}{'AvailableProgVersion'}-$upgradelist{$pak}{'AvailableRelease'}",
			]);
		}
	}

	print $table->render();
} else {
	print "<p class='has-text-muted'>" . &Header::escape(_('No upgrades available')) . "</p>\n";
}

print UI::Form::button_bar(
	{ label => _('Upgrade'), icon => "up", style => "primary", disabled => !$upgrades_available },
	{ label => _('Refresh List'), icon => "refresh" },
);

&Header::closebox();

&Header::openbox("100%", "left", _('Available Add-ons'));

my %notinstalledlist = &Pakfire::dblist("notinstalled");

if (%notinstalledlist) {
	my $table = UI::Table->new(
		columns => [
			{ title => "", html => 1 },
			{ title => _('Name') },
			{ title => _('Version') },
			{ title => _('Release') },
		],
	);

	foreach my $pak (sort keys %notinstalledlist) {
		$table->add_row([
			"<input type='checkbox' name='INSPAKS' value='" . &Header::escape($pak) . "' data-enable='#installbutton'"
				. " aria-label='" . &Header::escape($pak) . "' />",
			$pak,
			$notinstalledlist{$pak}{'ProgVersion'},
			$notinstalledlist{$pak}{'Release'},
		]);
	}

	my $form = UI::Form->new();

	$form->html("<p class='has-text-muted'>" . &Header::escape(_('Please select one or more add-ons to install.')) . "</p>"
		. $table->render());
	$form->submit(_('Install'), id => "installbutton", icon => "download", style => "primary", disabled => 1);

	print $form->render();
} else {
	print "<p class='has-text-muted'>" . &Header::escape(_('No add-ons available')) . "</p>\n";
}

&Header::closebox();

&Header::openbox("100%", "left", _('Installed Add-ons'));

my %installedlist = &Pakfire::dblist("installed");

if (%installedlist) {
	my $table = UI::Table->new(
		columns => [
			{ title => "", html => 1 },
			{ title => _('Name') },
			{ title => _('Version') },
			{ title => _('Release') },
		],
	);

	foreach my $pak (sort keys %installedlist) {
		$table->add_row([
			"<input type='checkbox' name='DELPAKS' value='" . &Header::escape($pak) . "' data-enable='#removebutton'"
				. " aria-label='" . &Header::escape($pak) . "' />",
			$pak,
			$installedlist{$pak}{'ProgVersion'},
			$installedlist{$pak}{'Release'},
		]);
	}

	my $form = UI::Form->new();

	$form->html("<p class='has-text-muted'>" . &Header::escape(_('Please select one or more add-ons to remove.')) . "</p>"
		. $table->render());
	$form->submit(_('Remove'), id => "removebutton", disabled => 1);

	print $form->render();
} else {
	print "<p class='has-text-muted'>" . &Header::escape(_('No add-ons installed')) . "</p>\n";
}

&Header::closebox();
&Header::openbox("100%", "center", _('Settings'));

my $form = UI::Form->new(values => \%pakfiresettings, rules => \@rules);

$form->select("TREE", _('Repository'), options => [
	[ "stable",   _('Stable') ],
	[ "testing",  _('Testing') ],
	[ "unstable", _('Unstable') ],
]);

# Snapshots are only taken if the system supports them
if (&Filesystem::has_snapshots()) {
	$form->checkbox("SNAPSHOTS", _('Create Snapshots Before and After Core Updates'));
}

$form->submit(_('Save'));

print $form->render();

&Header::closebox();
&Header::closepage();

###--- Internal functions ---###

# Check if pakfire is already running (extend test here if necessary)
sub _is_pakfire_busy {
	# Return immediately if another instance holds the lock
	if(&Pakfire::is_locked()) {
		return 1;
	}

	# Check if a PID of a running pakfire instance is found
	if(&General::find_pids("pakfire")) {
		return 1;
	}

	# Pakfire isn't running
	return 0;
}

# Send HTTP headers
sub _start_json_output {
	print "Cache-Control: no-cache, no-store\n";
	print "Content-Type: application/json\n";
	print "\n"; # End of HTTP headers
}

# Send HTTP 303 redirect headers to change page mode
# GET is always used to display the redirected page, which will remove already processed POST form data.
# Note: Custom headers must be sent before the HTML output is started by &Header::showhttpheaders().
# If switch_mode is set to true, the global page mode variable ("$pagemode") is also updated immediately.
sub _http_pagemode_redirect {
	my ($mode, $switch_mode) = @_;
	$mode //= $PM_DEFAULT;
	$switch_mode //= 0;

	# Send HTTP redirect with GET parameter
	my $location = "https://$ENV{'SERVER_NAME'}:$ENV{'SERVER_PORT'}$ENV{'SCRIPT_NAME'}?mode=${mode}";
	print "Status: 303 See Other\n";
	print "Location: $location\n";

	# Change global page mode
	if($switch_mode) {
		$pagemode = $mode;
	}
}

# search package metafiles in $dir and return array of
# dependencies in parent:child format
sub deps_from_metafiles
{
        my $dir = $_[0];
        my @packages = ();
        my @temp = ();
        my @found_deps = ();
        my @files = glob("$dir/meta-*");

        foreach (@files)
        {
                (my $pak) = $_ =~ /.+\/meta\-([\w\-]+)$/;
                push @packages, $pak;
        }

        foreach my $i (@packages)
        {
                open(META, "<", "$dir/meta-$i") or die "Cannot open file meta-$i:  $!";
                my @data = <META>;
                close(META);

                my $line = '';
                foreach (@data)
                {
                        $line = $_;
                        last if (grep(/Dependencies:/, $line));
                }

                chomp $line;
                @temp = split(' ', $line);
                @temp = grep {$_ ne 'Dependencies:'} @temp;
                foreach (@temp)
                {
                        push @found_deps, "$i:$_";
                }
        }
        return @found_deps;
}

# return package names from a metafile directory
sub get_package_names
{
        my $dir = $_[0];
        my @files = ();
        my @temp = glob("$dir/meta-*");
        foreach (@temp)
        {
                (my $name) = $_ =~ /.+\/meta\-([\w\-]+)$/;
                push @files, $name;
        }
        return @files;
}

# convert a string in 'parent:child:child...' format to
# 'parent -> child -> child -> ...' format
sub arrow_format
{
        my $line = '';
        my @items = split(/:/, $_[0]);
        foreach my $i (@items)
        {
                $line = $line . "$i -> ";
        }
        $line = substr($line, 0, -4);
        return $line;
}

# build dependencies tree from array of package
# dependencies
sub build_tree
{
	my $pref = $_[0];
	my $dref = $_[1];
	my @packages = @$pref;
	my @deps = @$dref;
	my @tree;
	my @temp;

	do
	{
		@temp = ();
		foreach my $i (@packages)
		{
			(my $child) = $i =~ /.+:(.+)/;
			foreach my $j (@deps)
			{
				(my $deps_parent) = $j =~ /(.+):.+/;
				(my $deps_child) = $j =~ /.+:(.+)/;
				if ( $child eq $deps_parent )
				{
					push @temp, "$i:$deps_child";
				}
			}
		}
		push @tree, @temp;
		@packages = @temp;
	} until ( ! (@packages));

	return @tree;
}
