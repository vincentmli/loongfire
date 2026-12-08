# SmoothWall CGIs
#
# This code is distributed under the terms of the GPL
#
# (c) The SmoothWall Team
# Copyright (c) 2002/08/23 Mark Wormgoor <mark@wormgoor.com> Split from header.pl
#
# $Id: lang.pl,v 1.1.2.11 2005/09/10 16:22:50 eoberlander Exp $
#

package Lang;
require '/var/ipfire/general-functions.pl';
use strict;

use Locale::gettext;
use POSIX ();

# The translations of the web user interface are GNU gettext catalogues which
# are being created from the files in the po/ directory of the source tree.
#
# To translate a string, pass the English text to _():
#
#   &Header::openbox('100%', 'left', _('Hostname'));
#
# In an interpolated string or a here document, the call has to be wrapped:
#
#   print "<h1>@{[ _('Hostname') ]}</h1>";
#
# If the same English text has to be translated in different ways, the
# strings can be told apart by a context:
#
#   print _('Broken');
#
# The arguments have to be string literals so that they can be collected by
# tools/update-po. If there is no translation, the English text is returned.

# The text domain of the web user interface
$Lang::textdomain = "ipfire";

# Where the message catalogues are being searched
$Lang::localedir = "/usr/share/locale";

# gettext does not translate anything in the "C" locale and therefore we are
# always running in this one. The language is selected with $LANGUAGE.
$Lang::locale = "en_US.UTF-8";

# The locales that can be selected. The language selects the translation, which
# is the same for all regions, and the region selects the units (e.g. °C or °F).
@Lang::locales = (
	# Locale, native name, English name
	[ "cs_CZ", "Čeština", "Czech" ],
	[ "de_DE", "Deutsch, Deutschland", "German, Germany" ],
	[ "de_AT", "Deutsch, Österreich", "German, Austria" ],
	[ "de_CH", "Deutsch, Schweiz", "German, Switzerland" ],
	[ "en_AU", "English, Australia", "English, Australia" ],
	[ "en_CA", "English, Canada", "English, Canada" ],
	[ "en_IE", "English, Ireland", "English, Ireland" ],
	[ "en_NZ", "English, New Zealand", "English, New Zealand" ],
	[ "en_GB", "English, United Kingdom", "English, United Kingdom" ],
	[ "en_US", "English, United States", "English, United States" ],
	[ "es_AR", "Español, Argentina", "Spanish, Argentina" ],
	[ "es_ES", "Español, España", "Spanish, Spain" ],
	[ "es_MX", "Español, México", "Spanish, Mexico" ],
	[ "fr_BE", "Français, Belgique", "French, Belgium" ],
	[ "fr_CA", "Français, Canada", "French, Canada" ],
	[ "fr_FR", "Français, France", "French, France" ],
	[ "fr_CH", "Français, Suisse", "French, Switzerland" ],
	[ "it_IT", "Italiano, Italia", "Italian, Italy" ],
	[ "it_CH", "Italiano, Svizzera", "Italian, Switzerland" ],
	[ "nl_BE", "Nederlands, België", "Dutch, Belgium" ],
	[ "nl_NL", "Nederlands, Nederland", "Dutch, Netherlands" ],
	[ "pl_PL", "Polski", "Polish" ],
	[ "ru_RU", "Русский", "Russian" ],
	[ "tr_TR", "Türkçe", "Turkish" ],
	[ "zh_CN", "简体中文", "Simplified Chinese" ],
	[ "zh_TW", "繁體中文", "Traditional Chinese" ],
);

# The Chinese translations used to be called "zh" and "tw" which might still
# be found in older backups. The installer and browsers are asking for "zh", too.
my %locales = (
	"tw" => "zh_TW",
	"zh" => "zh_CN",
);

# Older versions have only stored the language. This is the region that we
# assume for them. English is British so that only Americans get Fahrenheit.
my %regions = (
	"cs" => "cs_CZ",
	"de" => "de_DE",
	"en" => "en_GB",
	"es" => "es_ES",
	"fr" => "fr_FR",
	"it" => "it_IT",
	"nl" => "nl_NL",
	"pl" => "pl_PL",
	"ru" => "ru_RU",
	"tr" => "tr_TR",
);

### Initialize language
my %settings = ();
&General::readhash("${General::swroot}/main/settings", \%settings);

# Load the selected language
reload($settings{'LANGUAGE'});

# The selected language as it is being announced to the browser
our $language = &FindWebLanguage($settings{'LANGUAGE'}) || "en";
$language =~ s/_/-/;

#
# Returns the translation of a string, optionally in a context.
#
# Perl forces the name _ into the main package, so that this function can
# be called from everywhere without having to import it.
#
sub _ {
	my ($string, $context) = @_;

	# gettext would return the header of the catalogue for the empty string
	return $string if ($string eq "");

	unless (defined $context) {
		return dgettext($Lang::textdomain, $string);
	}

	# This is how gettext stores strings that have a context
	my $msgid = "${context}\004${string}";

	my $translation = dgettext($Lang::textdomain, $msgid);

	return ($translation eq $msgid) ? $string : $translation;
}

#
# Selects the first language that is available
#
sub reload {
	my @languages = ();

	foreach my $language (@_) {
		my $locale = &FindWebLanguage($language);

		push(@languages, $locale) if ($locale);
	}

	# Add English as fallback
	push(@languages, "en") unless (grep { $_ eq "en" } @languages);

	# gettext walks through $LANGUAGE and uses the first catalogue it can find
	$ENV{'LANGUAGE'} = join(":", @languages);

	&POSIX::setlocale(&POSIX::LC_MESSAGES(), $Lang::locale);

	# The strings are being sent to the browser as UTF-8
	bindtextdomain($Lang::textdomain, $Lang::localedir);
	bind_textdomain_codeset($Lang::textdomain, "UTF-8");

	# This makes gettext notice that $LANGUAGE has changed
	textdomain($Lang::textdomain);
}

#
# Returns the locale of a language, e.g. "de" for "de_DE.UTF-8" or "de-DE"
# and undef if this is not a valid language.
#
sub FindWebLanguage() {
	my $lang = shift;

	# Remove any whitespace
	$lang =~ s/\s//g;

	return $locales{$lang} if (exists $locales{$lang});

	# Split language, country and drop the encoding
	if ($lang =~ m/^([A-Za-z]{2,3})(?:[_\-]([A-Za-z]{2}))?(?:\..*)?$/) {
		my $language = lc($1);
		my $country = uc($2 // "");

		return $locales{$language} if (exists $locales{$language} && !$country);
		return ($country) ? "${language}_${country}" : $language;
	}

	return undef;
}

#
# Returns the locale (e.g. "de_DE.UTF-8") of the language setting for other
# programs, even if only a language (e.g. "de") has been stored.
#
sub FindLocale($) {
	my $setting = shift // "";

	my $locale = &FindWebLanguage($setting);
	return "C" unless ($locale);

	# Assume a region if there is none
	$locale = $regions{$locale} if (exists $regions{$locale});

	# Without an encoding, some locales would be using Latin-1
	return "${locale}.UTF-8";
}

sub DetectBrowserLanguages() {
	my $langs = $ENV{"HTTP_ACCEPT_LANGUAGE"};
	my @results = ();

	foreach my $lang (split /[,;]/, $langs) {
		# Drop all q= arguments
		next if ($lang =~ m/^\s*q=/);

		push(@results, $lang);
	}

	return @results;
}

1;
