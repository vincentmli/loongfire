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

use strict;

# enable only the following on debugging purpose
#use warnings;
#use CGI::Carp 'fatalsToBrowser';

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";

require "${General::swroot}/ids-functions.pl";

use UI::Form;
use UI::Table;
use UI::Validate;

my @squidversion = &General::system_output("/usr/sbin/squid", "-v");
my $http_port='81';
my $https_port='444';

my %mainsettings = ();
&General::readhash("${General::swroot}/main/settings", \%mainsettings);

my %proxysettings=();
my %netsettings=();
my %filtersettings=();
my %xlratorsettings=();
my %stdproxysettings=();
my %mainsettings=();

my @throttle_limits=(64,128,256,512,1024,1536,2048,3072,4096,5120,6144,7168,8192,10240,16384,20480,51200,102400);

my $def_ports_safe="80 # http\n21 # ftp\n443 # https\n563 # snews\n70 # gopher\n210 # wais\n1025-65535 # unregistered ports\n280 # http-mgmt\n488 # gss-http\n591 # filemaker\n777 # multiling http\n800 # Squids port (for icons)\n";
my $def_ports_ssl="443 # https\n563 # snews\n";

my $ncsa_buttontext='';
my $n=0;
my $id=0;
my $line='';
my $user='';
my @userlist=();
my @temp=();
my @templist=();

my $cachemem=0;
my $proxy1='';
my $proxy2='';
my $browser_regexp='';
my $needhup = 0;
my $errormessage='';

my $acldir   = "${General::swroot}/proxy/advanced/acls";
my $ncsadir  = "${General::swroot}/proxy/advanced/ncsa";
my $raddir   = "${General::swroot}/proxy/advanced/radius";
my $identdir = "${General::swroot}/proxy/advanced/ident";
my $credir   = "${General::swroot}/proxy/advanced/cre";

my $userdb = "$ncsadir/passwd";
my $stdgrp = "$ncsadir/standard.grp";
my $extgrp = "$ncsadir/extended.grp";
my $disgrp = "$ncsadir/disabled.grp";

my $mimetypes = "${General::swroot}/proxy/advanced/mimetypes";
my $throttled_urls = "${General::swroot}/proxy/advanced/throttle";

my $cre_enabled = "${General::swroot}/proxy/advanced/cre/enable";
my $cre_groups  = "${General::swroot}/proxy/advanced/cre/classrooms";
my $cre_svhosts = "${General::swroot}/proxy/advanced/cre/supervisors";

my $identhosts = "$identdir/hosts";

my $authdir  = "/usr/lib/squid";
my $errordir = "/usr/lib/squid/errors";

my $acl_src_subnets = "$acldir/src_subnets.acl";
my $acl_src_banned_ip  = "$acldir/src_banned_ip.acl";
my $acl_src_banned_mac = "$acldir/src_banned_mac.acl";
my $acl_src_unrestricted_ip  = "$acldir/src_unrestricted_ip.acl";
my $acl_src_unrestricted_mac = "$acldir/src_unrestricted_mac.acl";
my $acl_src_noaccess_ip  = "$acldir/src_noaccess_ip.acl";
my $acl_src_noaccess_mac = "$acldir/src_noaccess_mac.acl";
my $acl_dst_noauth   = "$acldir/dst_noauth.acl";
my $acl_dst_noauth_dom = "$acldir/dst_noauth_dom.acl";
my $acl_dst_noauth_net = "$acldir/dst_noauth_net.acl";
my $acl_dst_noauth_url = "$acldir/dst_noauth_url.acl";
my $acl_dst_nocache  = "$acldir/dst_nocache.acl";
my $acl_dst_nocache_dom = "$acldir/dst_nocache_dom.acl";
my $acl_dst_nocache_net = "$acldir/dst_nocache_net.acl";
my $acl_dst_nocache_url = "$acldir/dst_nocache_url.acl";
my $acl_dst_throttle = "$acldir/dst_throttle.acl";
my $acl_ports_safe = "$acldir/ports_safe.acl";
my $acl_ports_ssl  = "$acldir/ports_ssl.acl";
my $acl_include = "$acldir/include.acl";

my $acl_dst_noproxy_url = "$acldir/dst_noproxy_url.acl";
my $acl_dst_noproxy_ip = "$acldir/dst_noproxy_ip.acl";

my $updaccelversion  = 'n/a';
my $urlfilterversion = 'n/a';

unless (-d "$acldir")   { mkdir("$acldir"); }
unless (-d "$ncsadir")  { mkdir("$ncsadir"); }
unless (-d "$raddir")   { mkdir("$raddir"); }
unless (-d "$identdir") { mkdir("$identdir"); }
unless (-d "$credir")   { mkdir("$credir"); }

unless (-e $cre_groups)  { &General::touch($cre_groups); }
unless (-e $cre_svhosts) { &General::touch($cre_svhosts); }

unless (-e $userdb) { &General::touch($userdb); }
unless (-e $stdgrp) { &General::touch($stdgrp); }
unless (-e $extgrp) { &General::touch($extgrp); }
unless (-e $disgrp) { &General::touch($disgrp); }

unless (-e $acl_src_subnets)    { &General::touch($acl_src_subnets); }
unless (-e $acl_src_banned_ip)  { &General::touch($acl_src_banned_ip); }
unless (-e $acl_src_banned_mac) { &General::touch($acl_src_banned_mac); }
unless (-e $acl_src_unrestricted_ip)  { &General::touch($acl_src_unrestricted_ip); }
unless (-e $acl_src_unrestricted_mac) { &General::touch($acl_src_unrestricted_mac); }
unless (-e $acl_src_noaccess_ip)  { &General::touch($acl_src_noaccess_ip); }
unless (-e $acl_src_noaccess_mac) { &General::touch($acl_src_noaccess_mac); }
unless (-e $acl_dst_noauth)     { &General::touch($acl_dst_noauth); }
unless (-e $acl_dst_noauth_dom) { &General::touch($acl_dst_noauth_dom); }
unless (-e $acl_dst_noauth_net) { &General::touch($acl_dst_noauth_net); }
unless (-e $acl_dst_noauth_url) { &General::touch($acl_dst_noauth_url); }
unless (-e $acl_dst_nocache)     { &General::touch($acl_dst_nocache); }
unless (-e $acl_dst_nocache_dom) { &General::touch($acl_dst_nocache_dom); }
unless (-e $acl_dst_nocache_net) { &General::touch($acl_dst_nocache_net); }
unless (-e $acl_dst_nocache_url) { &General::touch($acl_dst_nocache_url); }
unless (-e $acl_dst_throttle)  { &General::touch($acl_dst_throttle); }
unless (-e $acl_ports_safe) { &General::touch($acl_ports_safe); }
unless (-e $acl_ports_ssl)  { &General::touch($acl_ports_ssl); }
unless (-e $acl_include) { &General::touch($acl_include); }

unless (-e $mimetypes) { &General::touch($mimetypes); }

my $HAVE_NTLM_AUTH = (-e "/usr/bin/ntlm_auth");

&General::readhash("${General::swroot}/ethernet/settings", \%netsettings);
&General::readhash("${General::swroot}/main/settings", \%mainsettings);

my $green_cidr = "";
if (&Header::green_used() && $netsettings{'GREEN_DEV'}) {
	$green_cidr = &Network::normalize_network("$netsettings{'GREEN_NETADDRESS'}\/$netsettings{'GREEN_NETMASK'}");
}

my $blue_cidr = "";
if (&Network::is_zone_available("blue") && $netsettings{'BLUE_DEV'}) {
	$blue_cidr = &Network::normalize_network("$netsettings{'BLUE_NETADDRESS'}\/$netsettings{'BLUE_NETMASK'}");
}

&Header::showhttpheaders();

$proxysettings{'ACTION'} = '';
$proxysettings{'VALID'} = '';

$proxysettings{'ENABLE'} = 'off';
$proxysettings{'ENABLE_BLUE'} = 'off';
$proxysettings{'TRANSPARENT'} = 'off';
$proxysettings{'TRANSPARENT_BLUE'} = 'off';
$proxysettings{'PROXY_PORT'} = '800';
$proxysettings{'TRANSPARENT_PORT'} = '3128';
$proxysettings{'VISIBLE_HOSTNAME'} = '';
$proxysettings{'ADMIN_MAIL_ADDRESS'} = '';
$proxysettings{'ADMIN_PASSWORD'} = '';
$proxysettings{'ERR_LANGUAGE'} = 'en';
$proxysettings{'ERR_DESIGN'} = 'ipfire';
$proxysettings{'FORWARD_VIA'} = 'off';
$proxysettings{'FORWARD_IPADDRESS'} = 'off';
$proxysettings{'FORWARD_USERNAME'} = 'off';
$proxysettings{'NO_CONNECTION_AUTH'} = 'off';
$proxysettings{'UPSTREAM_PROXY'} = '';
$proxysettings{'UPSTREAM_USER'} = '';
$proxysettings{'UPSTREAM_PASSWORD'} = '';
$proxysettings{'LOGGING'} = 'off';
$proxysettings{'CACHEMGR'} = 'off';
$proxysettings{'LOGQUERY'} = 'off';
$proxysettings{'LOGUSERAGENT'} = 'off';
$proxysettings{'FILEDESCRIPTORS'} = '16384';
$proxysettings{'CACHE_MEM'} = '128';
$proxysettings{'CACHE_SIZE'} = '0';
$proxysettings{'MAX_SIZE'} = '4096';
$proxysettings{'MIN_SIZE'} = '0';
$proxysettings{'MEM_POLICY'} = 'LRU';
$proxysettings{'CACHE_POLICY'} = 'LRU';
$proxysettings{'L1_DIRS'} = '16';
$proxysettings{'OFFLINE_MODE'} = 'off';
$proxysettings{'CACHE_DIGESTS'} = 'off';
$proxysettings{'CLASSROOM_EXT'} = 'off';
$proxysettings{'SUPERVISOR_PASSWORD'} = '';
$proxysettings{'NO_PROXY_LOCAL'} = 'off';
$proxysettings{'NO_PROXY_LOCAL_BLUE'} = 'off';
$proxysettings{'TIME_ACCESS_MODE'} = 'allow';
$proxysettings{'TIME_FROM_HOUR'} = '00';
$proxysettings{'TIME_FROM_MINUTE'} = '00';
$proxysettings{'TIME_TO_HOUR'} = '24';
$proxysettings{'TIME_TO_MINUTE'} = '00';
$proxysettings{'MAX_OUTGOING_SIZE'} = '0';
$proxysettings{'MAX_INCOMING_SIZE'} = '0';
$proxysettings{'THROTTLING_GREEN_TOTAL'} = 'unlimited';
$proxysettings{'THROTTLING_GREEN_HOST'} = 'unlimited';
$proxysettings{'THROTTLING_BLUE_TOTAL'} = 'unlimited';
$proxysettings{'THROTTLING_BLUE_HOST'} = 'unlimited';
$proxysettings{'ASNBL_FASTFLUX_DETECTION'} = 'off';
$proxysettings{'ASNBL_FASTFLUX_THRESHOLD'} = '5';
$proxysettings{'ASNBL_SELECANN_DETECTION'} = 'off';
$proxysettings{'ENABLE_MIME_FILTER'} = 'off';
$proxysettings{'AUTH_METHOD'} = 'none';
$proxysettings{'AUTH_REALM'} = '';
$proxysettings{'AUTH_MAX_USERIP'} = '';
$proxysettings{'AUTH_CACHE_TTL'} = '60';
$proxysettings{'AUTH_IPCACHE_TTL'} = '0';
$proxysettings{'AUTH_CHILDREN'} = '5';
$proxysettings{'NCSA_MIN_PASS_LEN'} = '6';
$proxysettings{'NCSA_BYPASS_REDIR'} = 'off';
$proxysettings{'NCSA_USERNAME'} = '';
$proxysettings{'NCSA_GROUP'} = '';
$proxysettings{'NCSA_PASS'} = '';
$proxysettings{'NCSA_PASS_CONFIRM'} = '';
$proxysettings{'LDAP_BASEDN'} = '';
$proxysettings{'LDAP_TYPE'} = 'ADS';
$proxysettings{'LDAP_SERVER'} = '';
$proxysettings{'LDAP_PORT'} = '389';
$proxysettings{'LDAP_BINDDN_USER'} = '';
$proxysettings{'LDAP_BINDDN_PASS'} = '';
$proxysettings{'LDAP_GROUP'} = '';
$proxysettings{'NTLM_AUTH_GROUP'} = '';
$proxysettings{'NTLM_AUTH_BASIC'} = 'off';
$proxysettings{'NTLM_DOMAIN'} = '';
$proxysettings{'NTLM_PDC'} = '';
$proxysettings{'NTLM_BDC'} = '';
$proxysettings{'NTLM_ENABLE_ACL'} = 'off';
$proxysettings{'NTLM_USER_ACL'} = 'positive';
$proxysettings{'RADIUS_SERVER'} = '';
$proxysettings{'RADIUS_PORT'} = '1812';
$proxysettings{'RADIUS_IDENTIFIER'} = '';
$proxysettings{'RADIUS_SECRET'} = '';
$proxysettings{'RADIUS_ENABLE_ACL'} = 'off';
$proxysettings{'RADIUS_USER_ACL'} = 'positive';
$proxysettings{'IDENT_REQUIRED'} = 'off';
$proxysettings{'IDENT_TIMEOUT'} = '10';
$proxysettings{'IDENT_ENABLE_ACL'} = 'off';
$proxysettings{'IDENT_USER_ACL'} = 'positive';
$proxysettings{'ENABLE_FILTER'} = 'off';
$proxysettings{'ENABLE_UPDXLRATOR'} = 'off';

$ncsa_buttontext = _('Create User');

&Header::getcgihash(\%proxysettings);

if ($proxysettings{'THROTTLING_GREEN_TOTAL'} eq 0) {$proxysettings{'THROTTLING_GREEN_TOTAL'} = 'unlimited';}
if ($proxysettings{'THROTTLING_GREEN_HOST'}  eq 0) {$proxysettings{'THROTTLING_GREEN_HOST'}  = 'unlimited';}
if ($proxysettings{'THROTTLING_BLUE_TOTAL'}  eq 0) {$proxysettings{'THROTTLING_BLUE_TOTAL'}  = 'unlimited';}
if ($proxysettings{'THROTTLING_BLUE_HOST'}   eq 0) {$proxysettings{'THROTTLING_BLUE_HOST'}   = 'unlimited';}

# The rules for the settings which the browser can check, too
my @policies = ("LRU", "heap LFUDA", "heap GDSF", "heap LRU");

my @rules = (
	(map { $_ => { type => "one_of", choices => [ "on", "off" ], message => _('Invalid Input') } }
		('ASNBL_FASTFLUX_DETECTION', 'ASNBL_SELECANN_DETECTION', 'AUTH_ALWAYS_REQUIRED',
		'CACHE_DIGESTS', 'CACHEMGR', 'CLASSROOM_EXT', 'ENABLE_FILTER', 'ENABLE_MIME_FILTER',
		'ENABLE_UPDXLRATOR', 'FORWARD_IPADDRESS', 'FORWARD_USERNAME', 'FORWARD_VIA',
		'IDENT_ENABLE_ACL', 'IDENT_REQUIRED', 'LOGGING', 'LOGQUERY', 'LOGUSERAGENT',
		'NCSA_BYPASS_REDIR', 'NO_CONNECTION_AUTH', 'NO_PROXY_LOCAL', 'NO_PROXY_LOCAL_BLUE',
		'NTLM_AUTH_BASIC', 'NTLM_ENABLE_ACL', 'NTLM_ENABLE_INT_AUTH', 'OFFLINE_MODE', 'RADIUS_ENABLE_ACL',
		'TIME_MON', 'TIME_TUE', 'TIME_WED', 'TIME_THU', 'TIME_FRI', 'TIME_SAT', 'TIME_SUN')),
	"MEM_POLICY"        => { type => "one_of", choices => \@policies, required => 1, message => _('Invalid Input') },
	"CACHE_POLICY"      => { type => "one_of", choices => \@policies, required => 1, message => _('Invalid Input') },
	"L1_DIRS"           => { type => "one_of", choices => [ "16", "32", "64", "128", "256" ], required => 1,
		message => _('Invalid Input') },
	"TIME_ACCESS_MODE"  => { type => "one_of", choices => [ "allow", "deny" ], required => 1, message => _('Invalid Input') },
	"TIME_FROM_HOUR"    => { type => "pattern", pattern => '0\d|1\d|2[0-4]', required => 1, message => _('Invalid Input') },
	"TIME_TO_HOUR"      => { type => "pattern", pattern => '0\d|1\d|2[0-4]', required => 1, message => _('Invalid Input') },
	"TIME_FROM_MINUTE"  => { type => "one_of", choices => [ "00", "15", "30", "45" ], required => 1, message => _('Invalid Input') },
	"TIME_TO_MINUTE"    => { type => "one_of", choices => [ "00", "15", "30", "45" ], required => 1, message => _('Invalid Input') },
	"AUTH_METHOD"       => { type => "one_of", choices => [ "none", "ncsa", "ident", "ldap", "ntlm-auth", "radius" ],
		required => 1, message => _('Invalid Input') },
	(map { $_ => { type => "one_of", choices => [ "positive", "negative" ], required => 1, message => _('Invalid Input') } }
		('NTLM_USER_ACL', 'RADIUS_USER_ACL', 'IDENT_USER_ACL')),
	(map { $_ => { type => "one_of", choices => [ "unlimited", @throttle_limits ], required => 1, message => _('Invalid Input') } }
		('THROTTLING_GREEN_TOTAL', 'THROTTLING_GREEN_HOST', 'THROTTLING_BLUE_TOTAL', 'THROTTLING_BLUE_HOST')),
	"PROXY_PORT"        => { type => "port", required => 1, message => _('Invalid Proxy Port') },
	"TRANSPARENT_PORT"  => { type => "port", required => 1, message => _('Invalid Proxy Port') },
	"FILEDESCRIPTORS"   => { type => "number", min => 1, max => 1048576, required => 1,
		message => _('Wrong Amount of File Descriptors') },
	"CACHE_MEM"         => { type => "number", required => 1, message => _('Invalid Value for Memory Cache Size') },
	"MAX_SIZE"          => { type => "number", required => 1, message => _('Invalid maximum object size.') },
	"MIN_SIZE"          => { type => "number", required => 1, message => _('Invalid minimum object size.') },
	"MAX_OUTGOING_SIZE" => { type => "number", required => 1, message => _('Invalid maximum outgoing size.') },
	"MAX_INCOMING_SIZE" => { type => "number", required => 1, message => _('Invalid maximum incoming size.') },
	"ERR_DESIGN"        => { type => "one_of", choices => [ "ipfire", "squid" ], required => 1, message => _('Invalid Input') },
);

# The rules for the editor of local users
my @user_rules = (
	"NCSA_GROUP"    => { type => "one_of", choices => [ "standard", "extended", "disabled" ], required => 1,
		message => _('Invalid Input') },
	"NCSA_USERNAME" => { required => 1, message => _('Username cannot be empty') },
);

if ($proxysettings{'ACTION'} eq _('User Management'))
{
	$proxysettings{'NCSA_EDIT_MODE'} = 'yes';
}

if ($proxysettings{'ACTION'} eq _('Add'))
{
	$proxysettings{'NCSA_EDIT_MODE'} = 'yes';

	# Don't trust the minimum password length from the form
	my %savedsettings = ('NCSA_MIN_PASS_LEN' => 6);
	if (-e "${General::swroot}/proxy/advanced/settings") {
		&General::readhash("${General::swroot}/proxy/advanced/settings", \%savedsettings);
	}
	$proxysettings{'NCSA_MIN_PASS_LEN'} = $savedsettings{'NCSA_MIN_PASS_LEN'};

	if (length($proxysettings{'NCSA_PASS'}) < $proxysettings{'NCSA_MIN_PASS_LEN'}) {
		$errormessage = sprintf(_('Password must have at least %d characters'), $proxysettings{'NCSA_MIN_PASS_LEN'});
		&UI::Validate::mark("NCSA_PASS");
	}
	if (!($proxysettings{'NCSA_PASS'} eq $proxysettings{'NCSA_PASS_CONFIRM'})) {
		$errormessage = _('Passwords don\'t match');
		&UI::Validate::mark("NCSA_PASS", "NCSA_PASS_CONFIRM");
	}
	if ($proxysettings{'NCSA_USERNAME'} =~ /[\s:[:cntrl:]]/) {
		$errormessage = _('Invalid Username');
		&UI::Validate::mark("NCSA_USERNAME");
	}

	# The first of these errors is shown instead of the errors above
	my @errors = &UI::Validate::check(\%proxysettings, \@user_rules);
	$errormessage = $errors[0] if (@errors);

	if (!$errormessage) {
		$proxysettings{'NCSA_USERNAME'} =~ tr/A-Z/a-z/;
		&adduser($proxysettings{'NCSA_USERNAME'}, $proxysettings{'NCSA_PASS'}, $proxysettings{'NCSA_GROUP'});
	}

	# After an error the username and the group are shown again (but not the passwords)
	unless ($errormessage) {
		$proxysettings{'NCSA_USERNAME'} = '';
		$proxysettings{'NCSA_GROUP'} = '';
	}
	$proxysettings{'NCSA_PASS'} = '';
	$proxysettings{'NCSA_PASS_CONFIRM'} = '';
}

if ($proxysettings{'ACTION'} eq _('Remove'))
{
	$proxysettings{'NCSA_EDIT_MODE'} = 'yes';
	&deluser($proxysettings{'ID'});
}

if ($proxysettings{'ACTION'} eq _('Edit'))
{
	$proxysettings{'NCSA_EDIT_MODE'} = 'yes';
	$ncsa_buttontext = _('Update User');
	@temp = split(/:/,$proxysettings{'ID'});
	$proxysettings{'NCSA_USERNAME'} = $temp[0];
	$proxysettings{'NCSA_GROUP'} = $temp[1];
	$proxysettings{'NCSA_PASS'} = "lEaVeAlOnE";
	$proxysettings{'NCSA_PASS_CONFIRM'} = $proxysettings{'NCSA_PASS'};
}

if (($proxysettings{'ACTION'} eq _('Save')) || ($proxysettings{'ACTION'} eq _('Save and Restart')) || ($proxysettings{'ACTION'} eq _('Save and Reload')))
{
	# The switches of the proxy cannot be empty, but are not required in the browser
	my @checks = (
		(map { $_ => { type => "one_of", choices => [ "on", "off" ], required => 1, message => _('Invalid Input') } }
			('ENABLE', 'TRANSPARENT', 'ENABLE_BLUE', 'TRANSPARENT_BLUE')),
		@rules,
	);

	# The settings of the authentication method
	if ($proxysettings{'AUTH_METHOD'} ne 'none') {
		push(@checks,
			"AUTH_MAX_USERIP"  => { type => "number", min => 1, max => 255,
				message => _('Invalid number of IP addresses per user') },
			"AUTH_CACHE_TTL"   => { type => "number", required => 1,
				message => _('Invalid Value for Authentication Cache TTL') },
			"AUTH_IPCACHE_TTL" => { type => "number", required => 1,
				message => _('Invalid Value for User/IP Cache TTL') },
			"AUTH_CHILDREN"    => { type => "number", min => 1, max => 255, required => 1,
				message => _('Invalid Number of Authentication Processes') },
		);
	}

	if ($proxysettings{'AUTH_METHOD'} eq 'ncsa') {
		push(@checks, "NCSA_MIN_PASS_LEN" => { type => "number", min => 1, max => 255, required => 1,
			message => _('Invalid Value for Password Length') });
	}

	if ($proxysettings{'AUTH_METHOD'} eq 'ident') {
		push(@checks, "IDENT_TIMEOUT" => { type => "number", min => 1, required => 1,
			message => _('Invalid Ident Timeout') });
	}

	if ($proxysettings{'AUTH_METHOD'} eq 'ldap') {
		push(@checks,
			"LDAP_BASEDN" => { required => 1, message => _('LDAP Base DN Required') },
			"LDAP_TYPE"   => { type => "one_of", choices => [ "ADS", "NDS", "V2", "V3" ], required => 1,
				message => _('Invalid Input') },
			"LDAP_PORT"   => { type => "port", required => 1, message => _('Invalid LDAP Port Number') },
		);
	}

	if ($proxysettings{'AUTH_METHOD'} eq 'radius') {
		push(@checks,
			"RADIUS_SERVER" => { type => "ip_address", required => 1, message => _('Invalid IP Address for RADIUS Server') },
			"RADIUS_PORT"   => { type => "port", required => 1, message => _('Invalid RADIUS Port Number') },
			"RADIUS_SECRET" => { required => 1, message => _('RADIUS Shared Secret Required') },
		);
	}

	$errormessage = (&UI::Validate::check(\%proxysettings, \@checks))[0] // "";
	goto ERROR if ($errormessage);

	if($proxysettings{'CACHE_MEM'} > $proxysettings{'CACHE_SIZE'} && $proxysettings{'CACHE_SIZE'} > 0){
		$errormessage = _('The RAM cache size is greater than the hard disk cache size:')." ".&Header::escape($proxysettings{'CACHE_MEM'})." > ".&Header::escape($proxysettings{'CACHE_SIZE'});
		&UI::Validate::mark("CACHE_MEM", "CACHE_SIZE");
		goto ERROR;
	}

	if ($proxysettings{'PROXY_PORT'} eq $proxysettings{'TRANSPARENT_PORT'}) {
		$errormessage = _('The proxy port and the transparent port cannot be equal.');
		&UI::Validate::mark("PROXY_PORT", "TRANSPARENT_PORT");
		goto ERROR;
	}
	if (!($proxysettings{'UPSTREAM_PROXY'} eq ''))
	{
		my @temp = split(/:/,$proxysettings{'UPSTREAM_PROXY'}, -1);
		if ((@temp > 2) || ($temp[0] =~ /[[:cntrl:]]/))
		{
			$errormessage = _('Invalid Upstream Proxy IP/Hostname');
			&UI::Validate::mark("UPSTREAM_PROXY");
			goto ERROR;
		}
		if (!(&Network::check_ip_address($temp[0])))
		{
			if (!(&Network::check_domainname($temp[0])))
			{
				$errormessage = _('Invalid Upstream Proxy IP/Hostname');
				&UI::Validate::mark("UPSTREAM_PROXY");
				goto ERROR;
			}
		}
		if ((@temp == 2) && !(&Network::check_port($temp[1])))
		{
			$errormessage = _('Invalid Proxy Port');
			&UI::Validate::mark("UPSTREAM_PROXY");
			goto ERROR;
		}
        }
	if (($proxysettings{'UPSTREAM_USER'} =~ /[:\s[:cntrl:]]/) || ($proxysettings{'UPSTREAM_PASSWORD'} =~ /[\s[:cntrl:]]/))
	{
		$errormessage = _('Invalid upstream proxy username or password setting');
		&UI::Validate::mark("UPSTREAM_USER", "UPSTREAM_PASSWORD");
		goto ERROR;
	}
	if (!&General::is_number($proxysettings{'CACHE_SIZE'}, 10))
	{
		if (!($proxysettings{'CACHE_SIZE'} eq '0'))
		{
			$errormessage = _('Invalid Value for Hard Disk Cache Size (min 10 MB required)');
			&UI::Validate::mark("CACHE_SIZE");
			goto ERROR;
		}
	}
	my @free = &General::system_output("/usr/bin/free");
	$free[1] =~ m/(\d+)/;
	$cachemem = int $1 / 2048;
	if ($proxysettings{'CACHE_MEM'} > $cachemem) {
		$proxysettings{'CACHE_MEM'} = $cachemem;
	}
	if (!($proxysettings{'TIME_TO_HOUR'}.$proxysettings{'TIME_TO_MINUTE'} gt $proxysettings{'TIME_FROM_HOUR'}.$proxysettings{'TIME_FROM_MINUTE'}))
	{
		$errormessage = _('Invalid Time Restriction');
		&UI::Validate::mark("TIME_FROM_HOUR", "TIME_FROM_MINUTE", "TIME_TO_HOUR", "TIME_TO_MINUTE");
		goto ERROR;
	}
	if (($proxysettings{'ASNBL_FASTFLUX_DETECTION'} eq 'on') || ($proxysettings{'ASNBL_SELECANN_DETECTION'} eq 'on'))
	{
		if (-z $proxysettings{'ASNBL_FASTFLUX_THRESHOLD'}) {
			$errormessage = _('No threshold was given for fast flux detection');
			&UI::Validate::mark("ASNBL_FASTFLUX_THRESHOLD");
			goto ERROR;
		}
		if (!&General::is_number($proxysettings{'ASNBL_FASTFLUX_THRESHOLD'})) {
			$errormessage = _('Supplied fast flux detection threshold is invalid');
			&UI::Validate::mark("ASNBL_FASTFLUX_THRESHOLD");
			goto ERROR;
		}
		if (($proxysettings{'ASNBL_FASTFLUX_THRESHOLD'} < 2) || ($proxysettings{'ASNBL_FASTFLUX_THRESHOLD'} > 10)) {
			$errormessage = _('Supplied fast flux detection threshold is out of bounds');
			&UI::Validate::mark("ASNBL_FASTFLUX_THRESHOLD");
			goto ERROR;
		}
	}
	if (!($proxysettings{'AUTH_METHOD'} eq 'none'))
	{
		unless (($proxysettings{'AUTH_METHOD'} eq 'ident') &&
			($proxysettings{'IDENT_REQUIRED'} eq 'off') &&
			($proxysettings{'IDENT_ENABLE_ACL'} eq 'off'))
		{
			if ($netsettings{'BLUE_DEV'})
			{
				if ((($proxysettings{'ENABLE'} eq 'off') || ($proxysettings{'TRANSPARENT'} eq 'on')) &&
					(($proxysettings{'ENABLE_BLUE'} eq 'off') || ($proxysettings{'TRANSPARENT_BLUE'} eq 'on')))
				{
					$errormessage = _('Web proxy must be running in non-transparent mode for authentication');
					&UI::Validate::mark("ENABLE", "TRANSPARENT", "ENABLE_BLUE", "TRANSPARENT_BLUE");
					goto ERROR;
				}
			} else {
				if (($proxysettings{'ENABLE'} eq 'off') || ($proxysettings{'TRANSPARENT'} eq 'on'))
				{
					$errormessage = _('Web proxy must be running in non-transparent mode for authentication');
					&UI::Validate::mark("ENABLE", "TRANSPARENT", "ENABLE_BLUE", "TRANSPARENT_BLUE");
					goto ERROR;
				}
			}
		}
		if ((!($proxysettings{'AUTH_MAX_USERIP'} eq '')) && ($proxysettings{'AUTH_IPCACHE_TTL'} eq '0'))
		{
			$errormessage = _('Authentication cache TTL may not be 0 when using IP address limits');
			&UI::Validate::mark("AUTH_MAX_USERIP", "AUTH_IPCACHE_TTL");
			goto ERROR;
		}
	}
	if ($proxysettings{'AUTH_METHOD'} eq 'ldap')
	{
		# These values are written in double quotes onto the helper's command line
		foreach my $key ('LDAP_BASEDN', 'LDAP_BINDDN_USER', 'LDAP_GROUP')
		{
			if ($proxysettings{$key} =~ /["\\[:cntrl:]]/)
			{
				$errormessage = _('Invalid Input');
				&UI::Validate::mark($key);
				goto ERROR;
			}
		}
		# The password is written without any quotes
		if ($proxysettings{'LDAP_BINDDN_PASS'} =~ /["'\\\s[:cntrl:]]/)
		{
			$errormessage = _('Invalid Input');
			&UI::Validate::mark("LDAP_BINDDN_PASS");
			goto ERROR;
		}
		if (!&Network::check_ip_address($proxysettings{'LDAP_SERVER'}))
		{
			if (!&Network::check_domainname($proxysettings{'LDAP_SERVER'}))
			{
				$errormessage = _('Invalid IP Address/Hostname for LDAP Server');
				&UI::Validate::mark("LDAP_SERVER");
				goto ERROR;
			}
		}
		if (($proxysettings{'LDAP_TYPE'} eq 'ADS') || ($proxysettings{'LDAP_TYPE'} eq 'NDS'))
		{
			if (($proxysettings{'LDAP_BINDDN_USER'} eq '') || ($proxysettings{'LDAP_BINDDN_PASS'} eq ''))
			{
				$errormessage = _('LDAP bind DN username and password required');
				&UI::Validate::mark("LDAP_BINDDN_USER", "LDAP_BINDDN_PASS");
				goto ERROR;
			}
		}
	}
	if ($proxysettings{'AUTH_METHOD'} eq 'radius')
	{
		# These values are written without any quotes onto the helper's command line
		foreach my $key ('RADIUS_IDENTIFIER', 'RADIUS_SECRET')
		{
			if ($proxysettings{$key} =~ /["'\\\s[:cntrl:]]/)
			{
				$errormessage = _('Invalid Input');
				&UI::Validate::mark($key);
				goto ERROR;
			}
		}
	}

	if (($proxysettings{'VISIBLE_HOSTNAME'} ne '') &&
		(($proxysettings{'VISIBLE_HOSTNAME'} =~ /[[:cntrl:]]/) ||
		!(&Network::check_hostname($proxysettings{'VISIBLE_HOSTNAME'}) || &Network::check_fqdn($proxysettings{'VISIBLE_HOSTNAME'}))))
	{
		$errormessage = _('Invalid hostname.');
		&UI::Validate::mark("VISIBLE_HOSTNAME");
		goto ERROR;
	}
	if (($proxysettings{'ADMIN_MAIL_ADDRESS'} ne '') &&
		(($proxysettings{'ADMIN_MAIL_ADDRESS'} =~ /[[:cntrl:]]/) || !&General::validemail($proxysettings{'ADMIN_MAIL_ADDRESS'})))
	{
		$errormessage = _('Invalid input for email address.');
		&UI::Validate::mark("ADMIN_MAIL_ADDRESS");
		goto ERROR;
	}
	# These values are written into squid.conf as single words or as the rest of the line
	if (($proxysettings{'ADMIN_PASSWORD'} =~ /[\s[:cntrl:]]/) ||
		($proxysettings{'NTLM_AUTH_GROUP'} =~ /["'\s[:cntrl:]]/) ||
		($proxysettings{'AUTH_REALM'} =~ /[[:cntrl:]]/))
	{
		$errormessage = _('Invalid Input');
		&UI::Validate::mark("ADMIN_PASSWORD") if ($proxysettings{'ADMIN_PASSWORD'} =~ /[\s[:cntrl:]]/);
		&UI::Validate::mark("NTLM_AUTH_GROUP") if ($proxysettings{'NTLM_AUTH_GROUP'} =~ /["'\s[:cntrl:]]/);
		&UI::Validate::mark("AUTH_REALM") if ($proxysettings{'AUTH_REALM'} =~ /[[:cntrl:]]/);
		goto ERROR;
	}
	if (($proxysettings{'ERR_LANGUAGE'} !~/^[A-Za-z0-9_-][A-Za-z0-9._-]*\z/) || (! -d "$errordir/$proxysettings{'ERR_LANGUAGE'}"))
	{
		$errormessage = _('Invalid Input');
		&UI::Validate::mark("ERR_LANGUAGE");
		goto ERROR;
	}

	# Quick parent proxy error checking of username and password info. If username password don't both exist give an error.
	$proxy1 = 'YES';
	$proxy2 = 'YES';
	if (($proxysettings{'UPSTREAM_USER'} eq '')) {$proxy1 = '';}
	if (($proxysettings{'UPSTREAM_PASSWORD'} eq '')) {$proxy2 = '';}
	if ($proxysettings{'UPSTREAM_USER'} eq 'PASS')  {$proxy1=$proxy2='PASS'; $proxysettings{'UPSTREAM_PASSWORD'} = '';}
	if (($proxy1 ne $proxy2))
	{
		$errormessage = _('Invalid upstream proxy username or password setting');
		&UI::Validate::mark("UPSTREAM_USER", "UPSTREAM_PASSWORD");
		goto ERROR;
	}

ERROR:
	&check_acls;

	if ($errormessage) {
		$proxysettings{'VALID'} = 'no'; }
	else {
		$proxysettings{'VALID'} = 'yes'; }

	if ($proxysettings{'VALID'} eq 'yes')
	{
		# Determine if suricata may needs to be restarted.
		my $suricata_proxy_ports_changed;

		# Check if the IDS is running
		if(&IDS::ids_is_running()) {
			my %oldproxysettings;

			# Read-in current proxy settings and store them as oldsettings hash.
			&General::readhash("${General::swroot}/proxy/advanced/settings", \%oldproxysettings);

			# Check if the proxy port has been changed.
			unless ($proxysettings{'PROXY_PORT'} eq $oldproxysettings{'PROXY_PORT'}) {
				# Port has changed, suricata needs to be adjusted.
				$suricata_proxy_ports_changed = 1;
			}

			# Check if the transparent port has been changed.
			unless ($proxysettings{'TRANSPARENT_PORT'} eq $oldproxysettings{'TRANSPARENT_PORT'}) {
				# Transparent port has changed, suricata needs to be adjusted.
				$suricata_proxy_ports_changed = 1;
			}
		}

		&write_acls;

		delete $proxysettings{'SRC_SUBNETS'};
		delete $proxysettings{'SRC_BANNED_IP'};
		delete $proxysettings{'SRC_BANNED_MAC'};
		delete $proxysettings{'SRC_UNRESTRICTED_IP'};
		delete $proxysettings{'SRC_UNRESTRICTED_MAC'};
		delete $proxysettings{'DST_NOCACHE'};
		delete $proxysettings{'DST_NOAUTH'};
		delete $proxysettings{'DST_NOPROXY_IP'};
		delete $proxysettings{'DST_NOPROXY_URL'};
		delete $proxysettings{'PORTS_SAFE'};
		delete $proxysettings{'PORTS_SSL'};
		delete $proxysettings{'MIME_TYPES'};
		delete $proxysettings{'NTLM_ALLOW_USERS'};
		delete $proxysettings{'NTLM_DENY_USERS'};
		delete $proxysettings{'RADIUS_ALLOW_USERS'};
		delete $proxysettings{'RADIUS_DENY_USERS'};
		delete $proxysettings{'IDENT_HOSTS'};
		delete $proxysettings{'IDENT_ALLOW_USERS'};
		delete $proxysettings{'IDENT_DENY_USERS'};

		delete $proxysettings{'CRE_GROUPS'};
		delete $proxysettings{'CRE_SVHOSTS'};

		delete $proxysettings{'NCSA_USERNAME'};
		delete $proxysettings{'NCSA_GROUP'};
		delete $proxysettings{'NCSA_PASS'};
		delete $proxysettings{'NCSA_PASS_CONFIRM'};

		$proxysettings{'TIME_MON'} = 'off' unless exists $proxysettings{'TIME_MON'};
		$proxysettings{'TIME_TUE'} = 'off' unless exists $proxysettings{'TIME_TUE'};
		$proxysettings{'TIME_WED'} = 'off' unless exists $proxysettings{'TIME_WED'};
		$proxysettings{'TIME_THU'} = 'off' unless exists $proxysettings{'TIME_THU'};
		$proxysettings{'TIME_FRI'} = 'off' unless exists $proxysettings{'TIME_FRI'};
		$proxysettings{'TIME_SAT'} = 'off' unless exists $proxysettings{'TIME_SAT'};
		$proxysettings{'TIME_SUN'} = 'off' unless exists $proxysettings{'TIME_SUN'};

		$proxysettings{'AUTH_ALWAYS_REQUIRED'} = 'off' unless exists $proxysettings{'AUTH_ALWAYS_REQUIRED'};
		$proxysettings{'NTLM_ENABLE_INT_AUTH'} = 'off' unless exists $proxysettings{'NTLM_ENABLE_INT_AUTH'};

		&General::writehash("${General::swroot}/proxy/advanced/settings", \%proxysettings);

		if (-e "${General::swroot}/proxy/settings") { &General::readhash("${General::swroot}/proxy/settings", \%stdproxysettings); }
		$stdproxysettings{'PROXY_PORT'} = $proxysettings{'PROXY_PORT'};
		$stdproxysettings{'UPSTREAM_PROXY'}    = $proxysettings{'UPSTREAM_PROXY'};
		$stdproxysettings{'UPSTREAM_USER'}     = $proxysettings{'UPSTREAM_USER'};
		$stdproxysettings{'UPSTREAM_PASSWORD'} = $proxysettings{'UPSTREAM_PASSWORD'};
		$stdproxysettings{'ENABLE_FILTER'} = $proxysettings{'ENABLE_FILTER'};
		$stdproxysettings{'ENABLE_UPDXLRATOR'} = $proxysettings{'ENABLE_UPDXLRATOR'};
		&General::writehash("${General::swroot}/proxy/settings", \%stdproxysettings);

		&writeconfig;
		&writepacfile;

		if ($proxysettings{'CACHEMGR'} eq 'on'){&writecachemgr;}

		&General::system ('/usr/local/bin/squidctrl', 'disable');
		unlink "${General::swroot}/proxy/enable";
		unlink "${General::swroot}/proxy/transparent";
		unlink "${General::swroot}/proxy/enable_blue";
		unlink "${General::swroot}/proxy/transparent_blue";

		if ($proxysettings{'ENABLE'} eq 'on') {
			&General::touch("${General::swroot}/proxy/enable");
			&General::system('/usr/local/bin/squidctrl', 'enable'); }
		if ($proxysettings{'TRANSPARENT'} eq 'on' && $proxysettings{'ENABLE'} eq 'on') {
			&General::touch("${General::swroot}/proxy/transparent"); }
		if ($proxysettings{'ENABLE_BLUE'} eq 'on') {
			&General::touch("${General::swroot}/proxy/enable_blue");
			&General::system('/usr/local/bin/squidctrl', 'enable'); }
		if ($proxysettings{'TRANSPARENT_BLUE'} eq 'on' && $proxysettings{'ENABLE_BLUE'} eq 'on') {
			&General::touch("${General::swroot}/proxy/transparent_blue"); }

		if ($proxysettings{'ACTION'} eq _('Save and Restart')) { &General::system('/usr/local/bin/squidctrl', 'restart'); }
		if ($proxysettings{'ACTION'} eq _('Save and Reload')) { &General::system('/usr/local/bin/squidctrl', 'reconfigure'); }

		# Check if the suricata_proxy_ports_changed flag has been set.
		if ($suricata_proxy_ports_changed) {
			# Re-generate HTTP ports file.
			&IDS::generate_http_ports_file();

			# Restart suricata.
			&IDS::call_suricatactrl("restart");
		}
  }
}

if ($proxysettings{'ACTION'} eq _('Clear Cache'))
{
	&General::system('/usr/local/bin/squidctrl', 'flush');
}

if (!$errormessage)
{
 	if (-e "${General::swroot}/proxy/advanced/settings") {
		&General::readhash("${General::swroot}/proxy/advanced/settings", \%proxysettings);
	} elsif (-e "${General::swroot}/proxy/settings") {
		&General::readhash("${General::swroot}/proxy/settings", \%proxysettings);
	}
	&read_acls;
}

# ------------------------------------------------------------------

# Hook to regenerate the configuration files, if cgi got called from command line.
if ($ENV{"REMOTE_ADDR"} eq "") {
        writeconfig();
        exit(0);
}

# -------------------------------------------------------------------

# The settings have been submitted and were rejected, so that unchecked
# switches have been unchecked by the user
my $rejected = ($errormessage && (($proxysettings{'ACTION'} eq _('Save')) ||
	($proxysettings{'ACTION'} eq _('Save and Restart')) || ($proxysettings{'ACTION'} eq _('Save and Reload'))));

my $switch_default = $rejected ? 'off' : 'on';

$proxysettings{'TIME_MON'} = $switch_default unless exists $proxysettings{'TIME_MON'};
$proxysettings{'TIME_TUE'} = $switch_default unless exists $proxysettings{'TIME_TUE'};
$proxysettings{'TIME_WED'} = $switch_default unless exists $proxysettings{'TIME_WED'};
$proxysettings{'TIME_THU'} = $switch_default unless exists $proxysettings{'TIME_THU'};
$proxysettings{'TIME_FRI'} = $switch_default unless exists $proxysettings{'TIME_FRI'};
$proxysettings{'TIME_SAT'} = $switch_default unless exists $proxysettings{'TIME_SAT'};
$proxysettings{'TIME_SUN'} = $switch_default unless exists $proxysettings{'TIME_SUN'};

$proxysettings{'AUTH_ALWAYS_REQUIRED'} = $switch_default unless exists $proxysettings{'AUTH_ALWAYS_REQUIRED'};

$proxysettings{'NTLM_ENABLE_INT_AUTH'} = $switch_default unless exists $proxysettings{'NTLM_ENABLE_INT_AUTH'};

&Header::openpage(_('Advanced Web Proxy Configuration'), 1, '');


&Header::errorbox($errormessage);

if ($squidversion[0] =~ /^Squid\sCache:\sVersion\s/i)
{
	$squidversion[0] =~ s/^Squid\sCache:\sVersion//i;
	$squidversion[0] =~ s/^\s+//g;
	$squidversion[0] =~ s/\s+$//g;
} else {
	$squidversion[0] = _('Unknown');
}

# ===================================================================
#  Main settings
# ===================================================================

unless ($proxysettings{'NCSA_EDIT_MODE'} eq 'yes') {

my $form = UI::Form->new(values => \%proxysettings, rules => \@rules);

# Send the settings that are not shown
my @hidden = ();

unless (-e $cre_enabled) {
	push(@hidden, qw(SUPERVISOR_PASSWORD CRE_GROUPS CRE_SVHOSTS));
}

if ($proxysettings{'AUTH_METHOD'} eq 'none') {
	push(@hidden, qw(
		AUTH_CHILDREN AUTH_CACHE_TTL AUTH_MAX_USERIP
		AUTH_IPCACHE_TTL AUTH_ALWAYS_REQUIRED AUTH_REALM DST_NOAUTH
	));
}

if ($proxysettings{'AUTH_METHOD'} eq 'ident') {
	push(@hidden, qw(
		AUTH_CHILDREN AUTH_CACHE_TTL AUTH_MAX_USERIP
		AUTH_IPCACHE_TTL AUTH_REALM
	));
}

if (!($proxysettings{'AUTH_METHOD'} eq 'ncsa')) {
	push(@hidden, qw(NCSA_MIN_PASS_LEN NCSA_BYPASS_REDIR));
}

if (!($proxysettings{'AUTH_METHOD'} eq 'ident')) {
	push(@hidden, qw(
		IDENT_REQUIRED IDENT_TIMEOUT IDENT_HOSTS IDENT_ENABLE_ACL
		IDENT_USER_ACL IDENT_ALLOW_USERS IDENT_DENY_USERS
	));
}

if (!($proxysettings{'AUTH_METHOD'} eq 'ldap')) {
	push(@hidden, qw(
		LDAP_BASEDN LDAP_TYPE LDAP_SERVER LDAP_PORT LDAP_BINDDN_USER
		LDAP_BINDDN_PASS LDAP_GROUP
	));
}

if (!($proxysettings{'AUTH_METHOD'} eq 'radius')) {
	push(@hidden, qw(
		RADIUS_SERVER RADIUS_PORT RADIUS_IDENTIFIER RADIUS_SECRET
		RADIUS_ENABLE_ACL RADIUS_USER_ACL RADIUS_ALLOW_USERS
		RADIUS_DENY_USERS
	));
}

foreach my $name (@hidden) {
	$form->hidden($name, $proxysettings{$name} // "");
}

print $form->start();

&Header::openbox('100%', 'left', _('Advanced Web Proxy'));

# Common settings
$form->section(_('Common Settings'));

$form->checkbox("ENABLE", undef,
	label_html => &Header::escape(_('Enabled On')) . " <span class='has-text-zone green'>Green</span>:");
$form->checkbox("TRANSPARENT", undef,
	label_html => &Header::escape(_('Transparent On')) . " <span class='has-text-zone green'>Green</span>:");

if ($netsettings{'BLUE_DEV'}) {
	$form->checkbox("ENABLE_BLUE", undef,
		label_html => &Header::escape(_('Enabled On')) . " <span class='has-text-zone blue'>Blue</span>:");
	$form->checkbox("TRANSPARENT_BLUE", undef,
		label_html => &Header::escape(_('Transparent On')) . " <span class='has-text-zone blue'>Blue</span>:");
}

$form->text("PROXY_PORT", _('Proxy Port:'), size => 5, mark_required => 1);
$form->text("TRANSPARENT_PORT", _('Transparent Port:'), size => 5, mark_required => 1);
$form->text("VISIBLE_HOSTNAME", _('Visible Hostname:'));

$form->select("ERR_LANGUAGE", _('Error Messages Language:'),
	options => [ grep { -d "$errordir/$_" } &General::list_directory($errordir) ]);
$form->select("ERR_DESIGN", _('Error Messages Design:'), options => [
	[ "ipfire", "IPFire" ],
	[ "squid",  _('Standard') ],
]);

$form->checkbox("ENABLE_FILTER", undef, label_after => _('Enabled'),
	label_html => "<a href='/cgi-bin/urlfilter.cgi'>" . &Header::escape(_('URL Filter')) . "</a>");
$form->checkbox("ENABLE_UPDXLRATOR", undef, label_after => _('Enabled'),
	label_html => "<a href='/cgi-bin/updatexlrator.cgi'>" . &Header::escape(_('Update Accelerator')) . "</a>");

# Upstream proxy
$form->section(_('Upstream Proxy'));

$form->checkbox("FORWARD_VIA", _('Proxy Address Forwarding:'));
$form->checkbox("FORWARD_IPADDRESS", _('Client IP Address Forwarding:'));
$form->checkbox("FORWARD_USERNAME", _('Username Forwarding:'));
$form->checkbox("NO_CONNECTION_AUTH", _('No Connection Oriented Authentication Forwarding:'));
$form->text("UPSTREAM_PROXY", _('Upstream Proxy (host:port):'));
$form->text("UPSTREAM_USER", _('Upstream Username:'));
$form->password("UPSTREAM_PASSWORD", _('Upstream Password:'), value => $proxysettings{'UPSTREAM_PASSWORD'});

# Logging
$form->section(_('Log Settings'));

$form->checkbox("LOGGING", _('Log Enabled:'));
$form->checkbox("LOGQUERY", _('Log Query Terms:'));
$form->checkbox("LOGUSERAGENT", _('Log User Agents:'));

# Cache
$form->section(_('Cache Management'));

$form->checkbox("CACHEMGR", undef,
	label_html => "<a href='/cgi-bin/cachemgr.cgi' target='_blank'>" . &Header::escape(_('Activate Cache Manager:')) . "</a>");
$form->text("ADMIN_MAIL_ADDRESS", _('Cache Administrator Email:'));
$form->text("ADMIN_PASSWORD", _('Cache Administrator Password:'));
$form->number("FILEDESCRIPTORS", _('Amount of File Descriptors:'), mark_required => 1);
$form->number("CACHE_MEM", _('Memory Cache Size (MB):'), mark_required => 1);
$form->number("CACHE_SIZE", _('Hard Disk Cache Size (MB):'), min => 0, required => 1, mark_required => 1);
$form->number("MIN_SIZE", _('Min Object Size (KB):'), mark_required => 1);
$form->number("MAX_SIZE", _('Max Object Size (KB):'), mark_required => 1);
$form->select("L1_DIRS", _('Number of Level-1 Subdirectories:'), options => [ 16, 32, 64, 128, 256 ]);
$form->select("MEM_POLICY", _('Memory Replacement Policy:'), options => \@policies);
$form->select("CACHE_POLICY", _('Cache Replacement Policy:'), options => \@policies);
$form->checkbox("OFFLINE_MODE", _('Enable Offline Mode:'));
$form->checkbox("CACHE_DIGESTS", _('Enable Cache-Digest Generation:'));
$form->textarea("DST_NOCACHE", _('Do not cache these domains (one per line):'), cols => 32, rows => 6, wrap => "off");

# Destination ports
$form->section(_('Destination Ports'));

$form->textarea("PORTS_SAFE", _('Allowed Standard Ports (one per line):'), mark_required => 1,
	value => $rejected ? $proxysettings{'PORTS_SAFE'} : ($proxysettings{'PORTS_SAFE'} || $def_ports_safe), cols => 32, rows => 6, wrap => "off");
$form->textarea("PORTS_SSL", _('Allowed SSL Ports (one per line):'), mark_required => 1,
	value => $rejected ? $proxysettings{'PORTS_SSL'} : ($proxysettings{'PORTS_SSL'} || $def_ports_ssl), cols => 32, rows => 6, wrap => "off");

# Network based access control
$form->section(_('Network Based Access Control'));

# Allow the local networks by default
my $local_subnets = "";
$local_subnets .= "$green_cidr\n" if (&Header::green_used());
$local_subnets .= "$blue_cidr\n" if (&Network::is_zone_available("blue"));

$form->textarea("SRC_SUBNETS", _('Allowed Subnets (one per line):'), mark_required => 1,
	value => $rejected ? $proxysettings{'SRC_SUBNETS'} : ($proxysettings{'SRC_SUBNETS'} || $local_subnets), cols => 32, rows => 3, wrap => "off");

$line = &Header::escape(_('Disable internal proxy access to GREEN from other subnets'));
$line =~ s/Green/<span class='has-text-zone green'>Green<\/span>/i;
$form->checkbox("NO_PROXY_LOCAL", undef, label_html => "$line:");

if ($netsettings{'BLUE_DEV'}) {
	$line = &Header::escape(_('Disable internal proxy access from BLUE to other subnets'));
	$line =~ s/Blue/<span class='has-text-zone blue'>Blue<\/span>/i;
	$form->checkbox("NO_PROXY_LOCAL_BLUE", undef, label_html => "$line:");
}

$form->textarea("SRC_UNRESTRICTED_IP", _('Unrestricted IP Addresses (one per line):'), cols => 32, rows => 3, wrap => "off");
$form->textarea("SRC_UNRESTRICTED_MAC", _('Unrestricted MAC Addresses (one per line):'), cols => 32, rows => 3, wrap => "off");
$form->textarea("SRC_BANNED_IP", _('Banned IP Addresses (one per line):'), cols => 32, rows => 3, wrap => "off");
$form->textarea("SRC_BANNED_MAC", _('Banned MAC Addresses (one per line):'), cols => 32, rows => 3, wrap => "off");

# Classroom extensions (optional)
if (-e $cre_enabled) {
	$form->section(_('Classroom Extensions'));

	$form->checkbox("CLASSROOM_EXT", _('Enabled:'));

	if ($proxysettings{'CLASSROOM_EXT'} eq 'on') {
		$form->password("SUPERVISOR_PASSWORD", _('Supervisor Password:'),
			value => $proxysettings{'SUPERVISOR_PASSWORD'}, size => 12);
		$form->textarea("CRE_GROUPS", _('Classroom Group Definitions:'), cols => 32, rows => 6, wrap => "off");
		$form->textarea("CRE_SVHOSTS", _('Supervisor IP Addresses (one per line):'), cols => 32, rows => 6, wrap => "off");

		# The supervisors allow and deny access for the classrooms here
		$form->row(_('Web Access Manager:'),
			"<a href='/cgi-bin/webaccess.cgi' target='_blank' rel='noopener'>/cgi-bin/webaccess.cgi</a>");
	}
}

# WPAD
$form->section(_('Web Proxy Auto-Discovery Protocol (WPAD) / Proxy Auto-Config (PAC)'));

$form->textarea("DST_NOPROXY_IP", _('Excluded IP Subnets (one per line):'),
	help => _('e.g. 192.168.2.0/255.255.255.0'), cols => 32, rows => 3, wrap => "off");
$form->textarea("DST_NOPROXY_URL", _('Excluded URLs (one per line):'),
	help => _('e.g. *.ipfire.org*'), cols => 32, rows => 3, wrap => "off");

my $pac_url = &Header::escape("http://$ENV{'SERVER_ADDR'}:81/wpad.dat");
$form->row(_('Open PAC File:'), "<a href='$pac_url' target='_blank'>$pac_url</a>");

# Time restrictions
$form->section(_('Time Restrictions'));

$form->group(_('Access'), [
	{ type => "select", name => "TIME_ACCESS_MODE", options => [
		[ "allow", _('Allow') ],
		[ "deny",  _('Deny') ],
	] },
	map { +{ type => "checkbox", name => $_->[0], label_after => $_->[1] } } (
		[ "TIME_MON", _('Mon') ],
		[ "TIME_TUE", _('Tue') ],
		[ "TIME_WED", _('Wed') ],
		[ "TIME_THU", _('Thu') ],
		[ "TIME_FRI", _('Fri') ],
		[ "TIME_SAT", _('Sat') ],
		[ "TIME_SUN", _('Sun') ],
	),
]);

my @hours = map { sprintf("%02d", $_) } (0 .. 24);
my @minutes = ("00", "15", "30", "45");

$form->group(_('From', 'time'), [
	{ type => "select", name => "TIME_FROM_HOUR", options => \@hours },
	":",
	{ type => "select", name => "TIME_FROM_MINUTE", options => \@minutes },
]);
$form->group(_('To', 'time'), [
	{ type => "select", name => "TIME_TO_HOUR", options => \@hours },
	":",
	{ type => "select", name => "TIME_TO_MINUTE", options => \@minutes },
]);

# Transfer limits
$form->section(_('Transfer Limits'));

$form->number("MAX_INCOMING_SIZE", _('Max Download Size (KB):'), mark_required => 1);
$form->number("MAX_OUTGOING_SIZE", _('Max Upload Size (KB):'), mark_required => 1);

# Download throttling
$form->section(_('Download Throttling'));

my @throttle_options = map { [ $_, "$_ kbit/s" ] } @throttle_limits;
push(@throttle_options, [ "0", _('Unlimited') ]);

# The overall limit on green is shown in Mbit/s from 1024 kbit/s
my @throttle_total_options = map {
	($_ >= 1024) ? [ $_, ($_ / 1024) . " Mbit/s" ] : [ $_, "$_ kbit/s" ]
} @throttle_limits;
push(@throttle_total_options, [ "0", _('Unlimited') ]);

# "unlimited" is submitted as 0
my %throttling = map {
	$_ => ($proxysettings{$_} eq 'unlimited') ? "0" : $proxysettings{$_}
} ('THROTTLING_GREEN_TOTAL', 'THROTTLING_GREEN_HOST', 'THROTTLING_BLUE_TOTAL', 'THROTTLING_BLUE_HOST');

$form->select("THROTTLING_GREEN_TOTAL", undef, options => \@throttle_total_options,
	selected => $throttling{'THROTTLING_GREEN_TOTAL'},
	label_html => &Header::escape(_('Overall Limit On')) . " <span class='has-text-zone green'>Green</span>:");
$form->select("THROTTLING_GREEN_HOST", undef, options => \@throttle_options,
	selected => $throttling{'THROTTLING_GREEN_HOST'},
	label_html => sprintf(&Header::escape(_('Limit per Host on %s:')), "<span class='has-text-zone green'>Green</span>"));

if ($netsettings{'BLUE_DEV'}) {
	$form->select("THROTTLING_BLUE_TOTAL", undef, options => \@throttle_options,
		selected => $throttling{'THROTTLING_BLUE_TOTAL'},
		label_html => &Header::escape(_('Overall Limit On')) . " <span class='has-text-zone blue'>Blue</span>:");
	$form->select("THROTTLING_BLUE_HOST", undef, options => \@throttle_options,
		selected => $throttling{'THROTTLING_BLUE_HOST'},
		label_html => sprintf(&Header::escape(_('Limit per Host on %s:')), "<span class='has-text-zone blue'>Blue</span>"));
}

# MIME type filter
$form->section(_('MIME Type Filter'));

$form->checkbox("ENABLE_MIME_FILTER", _('Enabled:'));

if ($proxysettings{'ENABLE_MIME_FILTER'} eq 'on') {
	$form->textarea("MIME_TYPES", _('Block These MIME Types (one per line):'), cols => 32, rows => 6, wrap => "off");
}

# Anomaly detection
$form->section(_('Anomaly detections based on Autonomous Systems information'));

$form->checkbox("ASNBL_FASTFLUX_DETECTION", _('Deny access to destinations hosted on fast flux setups:'));
$form->text("ASNBL_FASTFLUX_THRESHOLD", _('Threshold:'), size => 2);
$form->checkbox("ASNBL_SELECANN_DETECTION", _('Deny access to destinations hosted on selectively announced networks:'));

# Authentication
$form->section(_('Authentication Method'));

$form->radio("AUTH_METHOD", undef, inline => 1, options => [
	[ "none",      _('None', 'authentication method') ],
	[ "ncsa",      _('Local') ],
	[ "ident",     _('Identd') ],
	[ "ldap",      _('LDAP') ],
	($HAVE_NTLM_AUTH) ? [ "ntlm-auth", _('Windows Active Directory') ] : (),
	[ "radius",    _('RADIUS') ],
]);

if (($proxysettings{'AUTH_METHOD'} ne 'none') && ($proxysettings{'AUTH_METHOD'} ne 'ident')) {
	$form->section(_('Global Authentication Settings'));

	$form->text("AUTH_CHILDREN", _('Number of Authentication Processes:'), size => 5);
	$form->text("AUTH_CACHE_TTL", _('Authentication Cache TTL (in minutes):'), size => 5);
	$form->text("AUTH_MAX_USERIP", _('Limit of IP Addresses per User:'), size => 5);
	$form->text("AUTH_IPCACHE_TTL", _('User/IP Cache TTL (in minutes):'), size => 5);
	$form->checkbox("AUTH_ALWAYS_REQUIRED", _('Require Authentication for Unrestricted Source Addresses:'));
	$form->text("AUTH_REALM", _('Authentication Realm Prompt:'), size => 40);
	$form->textarea("DST_NOAUTH", _('Domains Without Authentication (one per line):'), cols => 32, rows => 6, wrap => "off");
}

# Local users
if ($proxysettings{'AUTH_METHOD'} eq 'ncsa') {
	$form->section(_('Local User Authentication'));

	$form->text("NCSA_MIN_PASS_LEN", _('Minimum Password Length:'), size => 5);
	$form->checkbox("NCSA_BYPASS_REDIR",
		_('Bypass redirection for members of the group') . " '" . _('Extended') . "':");
	$form->row(undef, $form->button(_('User Management'), formnovalidate => 1));
}

# Identd
if ($proxysettings{'AUTH_METHOD'} eq 'ident') {
	$form->section(_('Common Identd Settings'));

	$form->checkbox("IDENT_REQUIRED", _('Require Identd Authentication:'));
	$form->checkbox("AUTH_ALWAYS_REQUIRED", _('Require Authentication for Unrestricted Source Addresses:'));
	$form->text("IDENT_TIMEOUT", _('Ident Timeout (in seconds):'), size => 5);
	$form->textarea("IDENT_HOSTS", _('Ident Aware Hosts (one per line):'),
		value => $rejected ? $proxysettings{'IDENT_HOSTS'} : ($proxysettings{'IDENT_HOSTS'} || $local_subnets), cols => 32, rows => 6, wrap => "off");
	$form->textarea("DST_NOAUTH", _('Domains Without Authentication (one per line):'), cols => 32, rows => 6, wrap => "off");

	$form->section(_('User Based Access Restrictions'));

	$form->checkbox("IDENT_ENABLE_ACL", _('Enabled:'));
	$form->radio("IDENT_USER_ACL", undef, options => [
		[ "positive", _('Use Positive Access Control:') ],
		[ "negative", _('Use Negative Access Control:') ],
	]);
	$form->textarea("IDENT_ALLOW_USERS", _('Authorized Users (one per line)'), cols => 32, rows => 6, wrap => "off");
	$form->textarea("IDENT_DENY_USERS", _('Unauthorized Users (one per line)'), cols => 32, rows => 6, wrap => "off");
}

# Windows Active Directory
if ($proxysettings{'AUTH_METHOD'} eq 'ntlm-auth') {
	$form->section(undef);

	$form->checkbox("NTLM_AUTH_BASIC", _('Allow HTTP Basic Authentication:'));

	$form->section(_('Group Based Access Control'));

	$form->text("NTLM_AUTH_GROUP", _('Required Group:'), size => 37);
}

# LDAP
if ($proxysettings{'AUTH_METHOD'} eq 'ldap') {
	$form->section(_('Common LDAP Settings'));

	$form->text("LDAP_BASEDN", _('Base DN:'), size => 37);
	$form->select("LDAP_TYPE", _('LDAP Type:'), options => [
		[ "ADS", _('Active Directory') ],
		[ "NDS", _('Novell eDirectory') ],
		[ "V2",  _('LDAP Version 2') ],
		[ "V3",  _('LDAP Version 3') ],
	]);
	$form->text("LDAP_SERVER", _('LDAP Server:'), size => 14);
	$form->text("LDAP_PORT", _('Port:'), size => 3);

	$form->section(_('Bind DN Settings'));

	$form->text("LDAP_BINDDN_USER", _('Bind DN Username:'), size => 37);
	$form->password("LDAP_BINDDN_PASS", _('Bind DN Password:'), value => $proxysettings{'LDAP_BINDDN_PASS'}, size => 14);

	$form->section(_('Group Based Access Control'));

	$form->text("LDAP_GROUP", _('Required Group:'), size => 37);
}

# RADIUS
if ($proxysettings{'AUTH_METHOD'} eq 'radius') {
	$form->section(_('Common RADIUS Settings'));

	$form->text("RADIUS_SERVER", _('RADIUS Server:'), size => 14);
	$form->text("RADIUS_PORT", _('Port:'), size => 3);
	$form->text("RADIUS_IDENTIFIER", _('Identifier:'), size => 14);
	$form->password("RADIUS_SECRET", _('Shared Secret:'), value => $proxysettings{'RADIUS_SECRET'}, size => 14);

	$form->section(_('User Based Access Restrictions'));

	$form->checkbox("RADIUS_ENABLE_ACL", _('Enabled:'));
	$form->radio("RADIUS_USER_ACL", undef, options => [
		[ "positive", _('Use Positive Access Control:') ],
		[ "negative", _('Use Negative Access Control:') ],
	]);
	$form->textarea("RADIUS_ALLOW_USERS", _('Authorized Users (one per line)'), cols => 32, rows => 6, wrap => "off");
	$form->textarea("RADIUS_DENY_USERS", _('Unauthorized Users (one per line)'), cols => 32, rows => 6, wrap => "off");
}

$form->submit(_('Save'));
$form->submit(_('Save and Reload'));
$form->submit(_('Save and Restart'));
$form->submit(_('Clear Cache'), formnovalidate => 1);

print $form->fields();

print "<p>@{[ &Header::required() ]} @{[ _('Required Field') ]}</p>\n";

&Header::closebox();

print $form->end();

} else {

# ===================================================================
#  NCSA user management
# ===================================================================

&Header::openbox('100%', 'left', _('Local User Authentication'));

if (-e $extgrp)
{
	foreach $user (&General::read_file($extgrp)) { push(@userlist,$user.":extended"); }
}
if (-e $stdgrp)
{
	foreach $user (&General::read_file($stdgrp)) { push(@userlist,$user.":standard"); }
}
if (-e $disgrp)
{
	foreach $user (&General::read_file($disgrp)) { push(@userlist,$user.":disabled"); }
}

@userlist = sort(@userlist);

my %groups = (
	'standard' => _('Standard'),
	'extended' => _('Extended'),
	'disabled' => _('Disabled'),
);

my $table = UI::Table->new(
	columns => [
		{ title => _('Username'),         align => "center" },
		{ title => _('Group Membership'), align => "center" },
	],
);

# If the password file contains entries, print entries and action icons
if ( ! -z "$userdb" ) {
	foreach $line (@userlist)
	{
		chomp($line);
		@temp = split(/:/,$line);

		$table->add_row([ $temp[0], $groups{$temp[1]} ],
			actions => [
				{ action => _('Edit'),   image => "edit",   hidden => { "ID" => $line } },
				{ action => _('Remove'), image => "remove", hidden => { "ID" => $temp[0] } },
			],
			highlight => ($proxysettings{'ACTION'} eq _('Edit') && $proxysettings{'ID'} eq $line),
		);
	}
}

# There is nothing to show without any users
if ($table->rows()) {
	print "<h6>@{[ _('User Accounts:') ]}</h6>\n";

	print $table->render();
}

my $form = UI::Form->new(
	values => \%proxysettings,
	rules  => \@user_rules,
	title  => _('User Management'),
	hidden => {
		"ACTION"            => _('Add'),
		"NCSA_MIN_PASS_LEN" => $proxysettings{'NCSA_MIN_PASS_LEN'},
	},
);

$form->text("NCSA_USERNAME", _('Username:'), size => 12,
	readonly => ($proxysettings{'ACTION'} eq _('Edit')));

$form->select("NCSA_GROUP", _('Group:'), options => [
	[ "standard", _('Standard') ],
	[ "extended", _('Extended') ],
	[ "disabled", _('Disabled') ],
]);

$form->password("NCSA_PASS", _('Password:'), size => 14,
	value => $proxysettings{'NCSA_PASS'});
$form->password("NCSA_PASS_CONFIRM", _('Password (confirm):'), size => 14,
	value => $proxysettings{'NCSA_PASS_CONFIRM'});

$form->submit($ncsa_buttontext, name => "SUBMIT");

if ($proxysettings{'ACTION'} eq _('Edit')) {
	$form->submit(_('Reset', 'form'), type => "reset");
}

# The button submits the empty form below to open the main page
$form->submit(_('Back to Main Page'), name => undef, form => "proxy-return");

print $form->render();
print "<form method='get' action='@{[ &Header::escape($ENV{'SCRIPT_NAME'}) ]}' id='proxy-return'></form>\n";

&Header::closebox();

}

# ===================================================================


&Header::closepage();

# -------------------------------------------------------------------

sub read_acls
{
	my %acls = (
		'SRC_SUBNETS'          => $acl_src_subnets,
		'SRC_BANNED_IP'        => $acl_src_banned_ip,
		'SRC_BANNED_MAC'       => $acl_src_banned_mac,
		'SRC_UNRESTRICTED_IP'  => $acl_src_unrestricted_ip,
		'SRC_UNRESTRICTED_MAC' => $acl_src_unrestricted_mac,
		'DST_NOCACHE'          => $acl_dst_nocache,
		'DST_NOAUTH'           => $acl_dst_noauth,
		'DST_NOPROXY_IP'       => $acl_dst_noproxy_ip,
		'DST_NOPROXY_URL'      => $acl_dst_noproxy_url,
		'PORTS_SAFE'           => $acl_ports_safe,
		'PORTS_SSL'            => $acl_ports_ssl,
		'MIME_TYPES'           => $mimetypes,
		'RADIUS_ALLOW_USERS'   => "$raddir/radauth.allowusers",
		'RADIUS_DENY_USERS'    => "$raddir/radauth.denyusers",
		'IDENT_ALLOW_USERS'    => "$identdir/identauth.allowusers",
		'IDENT_DENY_USERS'     => "$identdir/identauth.denyusers",
		'IDENT_HOSTS'          => $identhosts,
		'CRE_GROUPS'           => $cre_groups,
		'CRE_SVHOSTS'          => $cre_svhosts,
	);

	foreach my $key (keys %acls) {
		if (-e $acls{$key}) {
			$proxysettings{$key} = &General::read_file($acls{$key});
		}
	}
}

# -------------------------------------------------------------------

sub check_acls
{
	@temp = split(/\n/,$proxysettings{'PORTS_SAFE'});
	undef $proxysettings{'PORTS_SAFE'};
	foreach (@temp)
	{
		s/^\s+//g; s/\s+$//g;
		if ($_)
		{
			$line = $_;
			if (/^[^#]+\s+#\sSquids\sport/) { s/(^[^#]+)(\s+#\sSquids\sport)/$proxysettings{'PROXY_PORT'}\2/; $line=$_; }
			s/#.*//g; s/\s+//g;
			if (/.*-.*-.*/) { $errormessage = _('Invalid Destination Port'); &UI::Validate::mark("PORTS_SAFE"); }
			@templist = split(/-/);
			foreach (@templist) { unless (&Network::check_port($_)) { $errormessage = _('Invalid Destination Port'); &UI::Validate::mark("PORTS_SAFE"); } }
			$proxysettings{'PORTS_SAFE'} .= $line."\n";
		}
	}

	@temp = split(/\n/,$proxysettings{'PORTS_SSL'});
	undef $proxysettings{'PORTS_SSL'};
	foreach (@temp)
	{
		s/^\s+//g; s/\s+$//g;
		if ($_)
		{
			$line = $_;
			s/#.*//g; s/\s+//g;
			if (/.*-.*-.*/) { $errormessage = _('Invalid Destination Port'); &UI::Validate::mark("PORTS_SSL"); }
			@templist = split(/-/);
			foreach (@templist) { unless (&Network::check_port($_)) { $errormessage = _('Invalid Destination Port'); &UI::Validate::mark("PORTS_SSL"); } }
			$proxysettings{'PORTS_SSL'} .= $line."\n";
		}
	}

	@temp = split(/\n/,$proxysettings{'DST_NOCACHE'});
	undef $proxysettings{'DST_NOCACHE'};
	foreach (@temp)
	{
		s/^\s+//g;
		unless (/^#/) { s/\s+//g; }
		if ($_)
		{
			if (/^\./) { $_ = '*'.$_; }
			unless (&Network::check_wildcard_domainname($_)) { $errormessage = _('Invalid URL:') . " " . &Header::escape($_); &UI::Validate::mark("DST_NOCACHE"); }
			$proxysettings{'DST_NOCACHE'} .= $_."\n";
		}
	}

	@temp = split(/\n/,$proxysettings{'SRC_SUBNETS'});
	undef $proxysettings{'SRC_SUBNETS'};
	foreach (@temp)
	{
		s/^\s+//g; s/\s+$//g;
		if ($_)
		{
			unless (&Network::check_subnet($_)) { $errormessage = _('Invalid IP Address or Network Mask:') . " " . &Header::escape($_); &UI::Validate::mark("SRC_SUBNETS"); }
			$proxysettings{'SRC_SUBNETS'} .= $_."\n";
		}
	}

	@temp = split(/\n/,$proxysettings{'SRC_BANNED_IP'});
	undef $proxysettings{'SRC_BANNED_IP'};
	foreach (@temp)
	{
		s/^\s+//g; s/\s+$//g;
		if ($_)
		{
			unless (&Network::check_ip_address_or_subnet($_)) { $errormessage = _('Invalid IP Address or Network Mask'); &UI::Validate::mark("SRC_BANNED_IP"); }
			$proxysettings{'SRC_BANNED_IP'} .= $_."\n";
		}
	}

	@temp = split(/\n/,$proxysettings{'SRC_BANNED_MAC'});
	undef $proxysettings{'SRC_BANNED_MAC'};
	foreach (@temp)
	{
		s/^\s+//g; s/\s+$//g; s/-/:/g;
		if ($_)
		{
			unless (&Network::valid_mac($_)) { $errormessage = _('Invalid MAC Address'); &UI::Validate::mark("SRC_BANNED_MAC"); }
			$proxysettings{'SRC_BANNED_MAC'} .= $_."\n";
		}
	}

	@temp = split(/\n/,$proxysettings{'SRC_UNRESTRICTED_IP'});
	undef $proxysettings{'SRC_UNRESTRICTED_IP'};
	foreach (@temp)
	{
		s/^\s+//g; s/\s+$//g;
		if ($_)
		{
			unless (&Network::check_ip_address_or_subnet($_)) { $errormessage = _('Invalid IP Address or Network Mask'); &UI::Validate::mark("SRC_UNRESTRICTED_IP"); }
			$proxysettings{'SRC_UNRESTRICTED_IP'} .= $_."\n";
		}
	}

	@temp = split(/\n/,$proxysettings{'SRC_UNRESTRICTED_MAC'});
	undef $proxysettings{'SRC_UNRESTRICTED_MAC'};
	foreach (@temp)
	{
		s/^\s+//g; s/\s+$//g; s/-/:/g;
		if ($_)
		{
			unless (&Network::valid_mac($_)) { $errormessage = _('Invalid MAC Address'); &UI::Validate::mark("SRC_UNRESTRICTED_MAC"); }
			$proxysettings{'SRC_UNRESTRICTED_MAC'} .= $_."\n";
		}
	}

	@temp = split(/\n/,$proxysettings{'DST_NOAUTH'});
	undef $proxysettings{'DST_NOAUTH'};
	foreach (@temp)
	{
		s/^\s+//g;
		unless (/^#/) { s/\s+//g; }
		if ($_)
		{
			if (/^\./) { $_ = '*'.$_; }
			$proxysettings{'DST_NOAUTH'} .= $_."\n";
		}
	}

	@temp = split(/\n/,$proxysettings{'DST_NOPROXY_IP'});
	undef $proxysettings{'DST_NOPROXY_IP'};
	foreach (@temp)
	{
			s/^\s+//g; s/\s+$//g;
			if ($_)
			{
					unless (&Network::check_ip_address_or_subnet($_)) { $errormessage = _('WPAD: Invalid IP or subnet for excluded IP subnet'); &UI::Validate::mark("DST_NOPROXY_IP"); }
					$proxysettings{'DST_NOPROXY_IP'} .= $_."\n";
			}
	}

	@temp = split(/\n/,$proxysettings{'DST_NOPROXY_URL'});
	undef $proxysettings{'DST_NOPROXY_URL'};
	foreach (@temp)
	{
			s/^\s+//g;
			unless (/^#/) { s/\s+//g; }
			if ($_)
			{
					if (/^\./) { $_ = '*'.$_; }
					unless (&Network::check_wildcard_domainname($_)) { $errormessage = _('Invalid URL:') . " " . &Header::escape($_); &UI::Validate::mark("DST_NOPROXY_URL"); }
					$proxysettings{'DST_NOPROXY_URL'} .= $_."\n";
			}
	}

	if (($proxysettings{'NTLM_ENABLE_ACL'} eq 'on') && ($proxysettings{'NTLM_USER_ACL'} eq 'positive'))
	{
		@temp = split(/\n/,$proxysettings{'NTLM_ALLOW_USERS'});
		undef $proxysettings{'NTLM_ALLOW_USERS'};
		foreach (@temp)
		{
			s/^\s+//g; s/\s+$//g;
			if ($_) { $proxysettings{'NTLM_ALLOW_USERS'} .= $_."\n"; }
		}
		if ($proxysettings{'NTLM_ALLOW_USERS'} eq '') { $errormessage = _('Access control list cannot be empty'); &UI::Validate::mark("NTLM_ALLOW_USERS"); }
	}

	if (($proxysettings{'NTLM_ENABLE_ACL'} eq 'on') && ($proxysettings{'NTLM_USER_ACL'} eq 'negative'))
	{
		@temp = split(/\n/,$proxysettings{'NTLM_DENY_USERS'});
		undef $proxysettings{'NTLM_DENY_USERS'};
		foreach (@temp)
		{
			s/^\s+//g; s/\s+$//g;
			if ($_) { $proxysettings{'NTLM_DENY_USERS'} .= $_."\n"; }
		}
		if ($proxysettings{'NTLM_DENY_USERS'} eq '') { $errormessage = _('Access control list cannot be empty'); &UI::Validate::mark("NTLM_DENY_USERS"); }
	}

	if (($proxysettings{'IDENT_ENABLE_ACL'} eq 'on') && ($proxysettings{'IDENT_USER_ACL'} eq 'positive'))
	{
		@temp = split(/\n/,$proxysettings{'IDENT_ALLOW_USERS'});
		undef $proxysettings{'IDENT_ALLOW_USERS'};
		foreach (@temp)
		{
			s/^\s+//g; s/\s+$//g;
			if ($_) { $proxysettings{'IDENT_ALLOW_USERS'} .= $_."\n"; }
		}
		if ($proxysettings{'IDENT_ALLOW_USERS'} eq '') { $errormessage = _('Access control list cannot be empty'); &UI::Validate::mark("IDENT_ALLOW_USERS"); }
	}

	if (($proxysettings{'IDENT_ENABLE_ACL'} eq 'on') && ($proxysettings{'IDENT_USER_ACL'} eq 'negative'))
	{
		@temp = split(/\n/,$proxysettings{'IDENT_DENY_USERS'});
		undef $proxysettings{'IDENT_DENY_USERS'};
		foreach (@temp)
		{
			s/^\s+//g; s/\s+$//g;
			if ($_) { $proxysettings{'IDENT_DENY_USERS'} .= $_."\n"; }
		}
		if ($proxysettings{'IDENT_DENY_USERS'} eq '') { $errormessage = _('Access control list cannot be empty'); &UI::Validate::mark("IDENT_DENY_USERS"); }
	}

	if (($proxysettings{'RADIUS_ENABLE_ACL'} eq 'on') && ($proxysettings{'RADIUS_USER_ACL'} eq 'positive'))
	{
		@temp = split(/\n/,$proxysettings{'RADIUS_ALLOW_USERS'});
		undef $proxysettings{'RADIUS_ALLOW_USERS'};
		foreach (@temp)
		{
			s/^\s+//g; s/\s+$//g;
			if ($_) { $proxysettings{'RADIUS_ALLOW_USERS'} .= $_."\n"; }
		}
		if ($proxysettings{'RADIUS_ALLOW_USERS'} eq '') { $errormessage = _('Access control list cannot be empty'); &UI::Validate::mark("RADIUS_ALLOW_USERS"); }
	}

	if (($proxysettings{'RADIUS_ENABLE_ACL'} eq 'on') && ($proxysettings{'RADIUS_USER_ACL'} eq 'negative'))
	{
		@temp = split(/\n/,$proxysettings{'RADIUS_DENY_USERS'});
		undef $proxysettings{'RADIUS_DENY_USERS'};
		foreach (@temp)
		{
			s/^\s+//g; s/\s+$//g;
			if ($_) { $proxysettings{'RADIUS_DENY_USERS'} .= $_."\n"; }
		}
		if ($proxysettings{'RADIUS_DENY_USERS'} eq '') { $errormessage = _('Access control list cannot be empty'); &UI::Validate::mark("RADIUS_DENY_USERS"); }
	}

	@temp = split(/\n/,$proxysettings{'IDENT_HOSTS'});
	undef $proxysettings{'IDENT_HOSTS'};
	foreach (@temp)
	{
		s/^\s+//g; s/\s+$//g;
		if ($_)
		{
			unless (&Network::check_ip_address_or_subnet($_)) { $errormessage = _('Invalid IP Address or Network Mask'); &UI::Validate::mark("IDENT_HOSTS"); }
			$proxysettings{'IDENT_HOSTS'} .= $_."\n";
		}
	}

	@temp = split(/\n/,$proxysettings{'CRE_SVHOSTS'});
	undef $proxysettings{'CRE_SVHOSTS'};
	foreach (@temp)
	{
		s/^\s+//g; s/\s+$//g;
		if ($_)
		{
			unless (&Network::check_ip_address_or_subnet($_)) { $errormessage = _('Invalid IP Address or Network Mask'); &UI::Validate::mark("CRE_SVHOSTS"); }
			$proxysettings{'CRE_SVHOSTS'} .= $_."\n";
		}
	}
}

# -------------------------------------------------------------------

sub write_acls
{
	if (!$proxysettings{'SRC_SUBNETS'})
	{
		my @subnets = ();

		if (&Header::green_used()) {
			push(@subnets, "$green_cidr\n");
		}

		if (&Network::is_zone_available("blue")) {
			push(@subnets, "$blue_cidr\n");
		}

		&General::write_file($acl_src_subnets, @subnets);
	} else { &General::write_file($acl_src_subnets, $proxysettings{'SRC_SUBNETS'}); }

	&General::write_file($acl_src_banned_ip, $proxysettings{'SRC_BANNED_IP'});
	&General::write_file($acl_src_banned_mac, $proxysettings{'SRC_BANNED_MAC'});
	&General::write_file($acl_src_unrestricted_ip, $proxysettings{'SRC_UNRESTRICTED_IP'});
	&General::write_file($acl_src_unrestricted_mac, $proxysettings{'SRC_UNRESTRICTED_MAC'});
	&General::write_file($acl_dst_noauth, $proxysettings{'DST_NOAUTH'});
	&General::write_file($acl_dst_noproxy_ip, $proxysettings{'DST_NOPROXY_IP'});
	&General::write_file($acl_dst_noproxy_url, $proxysettings{'DST_NOPROXY_URL'});

	my @dom = ();
	my @net = ();
	my @url = ();

	@temp = split(/\n/,$proxysettings{'DST_NOAUTH'});
	foreach(@temp)
	{
		unless (/^#/)
		{
			if (/^\*\.\w/)
			{
				s/^\*//;
				push(@dom, "$_\n");
			}
			elsif (&Network::check_ip_address_or_subnet($_))
			{
				push(@net, "$_\n");
			}
			elsif (/\d\d?\d?\.\d\d?\d?\.\d\d?\d?\.\d\d?\d?-\d\d?\d?\.\d\d?\d?\.\d\d?\d?\.\d\d?\d?/)
			{
				push(@net, "$_\n");
			}
			else
			{
				if (/^[fh]tt?ps?:\/\//) { push(@url, "$_\n"); } else { push(@url, "^[fh]tt?ps?://$_\n"); }
			}
		}
	}

	&General::write_file($acl_dst_noauth_net, @net);
	&General::write_file($acl_dst_noauth_dom, @dom);
	&General::write_file($acl_dst_noauth_url, @url);

	&General::write_file($acl_dst_nocache, $proxysettings{'DST_NOCACHE'});

	@dom = ();
	@net = ();
	@url = ();

	@temp = split(/\n/,$proxysettings{'DST_NOCACHE'});
	foreach(@temp)
	{
		unless (/^#/)
		{
			if (/^\*\.\w/)
			{
				s/^\*//;
				push(@dom, "$_\n");
			}
			elsif (&Network::check_ip_address_or_subnet($_))
			{
				push(@net, "$_\n");
			}
			elsif (/\d\d?\d?\.\d\d?\d?\.\d\d?\d?\.\d\d?\d?-\d\d?\d?\.\d\d?\d?\.\d\d?\d?\.\d\d?\d?/)
			{
				push(@net, "$_\n");
			}
			else
			{
				if (/^[fh]tt?ps?:\/\//) { push(@url, "$_\n"); } else { push(@url, "^[fh]tt?ps?://$_\n"); }
			}
		}
	}

	&General::write_file($acl_dst_nocache_net, @net);
	&General::write_file($acl_dst_nocache_dom, @dom);
	&General::write_file($acl_dst_nocache_url, @url);

	&General::write_file($acl_ports_safe, $proxysettings{'PORTS_SAFE'} || $def_ports_safe);
	&General::write_file($acl_ports_ssl, $proxysettings{'PORTS_SSL'} || $def_ports_ssl);

	&General::write_file($acl_dst_throttle, map { "$_\n" } &General::read_file($throttled_urls));

	&General::write_file($mimetypes, $proxysettings{'MIME_TYPES'});
	&General::write_file("$raddir/radauth.allowusers", $proxysettings{'RADIUS_ALLOW_USERS'});
	&General::write_file("$raddir/radauth.denyusers", $proxysettings{'RADIUS_DENY_USERS'});
	&General::write_file("$identdir/identauth.allowusers", $proxysettings{'IDENT_ALLOW_USERS'});
	&General::write_file("$identdir/identauth.denyusers", $proxysettings{'IDENT_DENY_USERS'});
	&General::write_file($identhosts, $proxysettings{'IDENT_HOSTS'});
	&General::write_file($cre_groups, $proxysettings{'CRE_GROUPS'});
	&General::write_file($cre_svhosts, $proxysettings{'CRE_SVHOSTS'});
}

# -------------------------------------------------------------------

sub writepacfile
{
	my %vpnconfig=();
	my %ovpnconfig=();
	&General::readhasharray("${General::swroot}/vpn/config", \%vpnconfig);
	&General::readhasharray("${General::swroot}/ovpn/ovpnconfig", \%ovpnconfig);
	my $fh = &General::open_for_writing("/srv/web/ipfire/html/proxy.pac") or return;
	print $fh "function FindProxyForURL(url, host)\n";
	print $fh "{\n";
	if (($proxysettings{'ENABLE'} eq 'on') || ($proxysettings{'ENABLE_BLUE'} eq 'on'))
	{
		print $fh <<END
if (
     (isPlainHostName(host)) ||
     (isInNet(host, "127.0.0.1", "255.0.0.0")) ||
END
;

	if ($netsettings{'GREEN_DEV'}) {
		print $fh "     (isInNet(host, \"$netsettings{'GREEN_NETADDRESS'}\", \"$netsettings{'GREEN_NETMASK'}\")) ||\n";
	}

	if (&Network::is_zone_available("blue") && $netsettings{'BLUE_DEV'}) {
		print $fh "     (isInNet(host, \"$netsettings{'BLUE_NETADDRESS'}\", \"$netsettings{'BLUE_NETMASK'}\")) ||\n";
	}

	if (&Network::is_zone_available("orange") && $netsettings{'ORANGE_DEV'}) {
		print $fh "     (isInNet(host, \"$netsettings{'ORANGE_NETADDRESS'}\", \"$netsettings{'ORANGE_NETMASK'}\")) ||\n";
	}

	# Additional exceptions for URLs
	# The file has to be created by the user and should contain one entry per line
	# Line-Format: <URL incl. wildcards>
	# e.g. *.ipfire.org*
	if (-s "$acl_dst_noproxy_url") {
		@templist = &General::read_file($acl_dst_noproxy_url);

		foreach (@templist)
		{
			print $fh "     (shExpMatch(url, \"$_\")) ||\n";
		}
	}

	# Additional exceptions for Subnets
	# The file has to be created by the user and should contain one entry per line
	# Line-Format: <IP>/<SUBNET MASK>
	# e.g. 192.168.0.0/255.255.255.0
	if (-s "$acl_dst_noproxy_ip") {
		@templist = &General::read_file($acl_dst_noproxy_ip);

		foreach (@templist)
		{
			@temp = split(/\//);
			print $fh "     (isInNet(host, \"$temp[0]\", \"$temp[1]\")) ||\n";
		}
	}

	foreach my $key (sort { uc($vpnconfig{$a}[1]) cmp uc($vpnconfig{$b}[1]) } keys %vpnconfig) {
		if ($vpnconfig{$key}[0] eq 'on' && $vpnconfig{$key}[3] ne 'host') {
			my @networks = split(/\|/, $vpnconfig{$key}[11]);
			foreach my $network (@networks) {
				my ($vpnip, $vpnsub) = split("/", $network);
				$vpnsub = &Network::convert_prefix2netmask($vpnsub) || $vpnsub;
				next if ($vpnip eq "0.0.0.0" || $vpnsub eq "0.0.0.0");
				print $fh "     (isInNet(host, \"$vpnip\", \"$vpnsub\")) ||\n";
			}
		}
	}

	foreach my $key (sort { uc($ovpnconfig{$a}[1]) cmp uc($ovpnconfig{$b}[1]) } keys %ovpnconfig) {
		if ($ovpnconfig{$key}[0] eq 'on' && $ovpnconfig{$key}[3] ne 'host') {
			my @networks = split(/\|/, $ovpnconfig{$key}[11]);
			foreach my $network (@networks) {
				my ($vpnip, $vpnsub) = split("/", $network);
				$vpnsub = &Network::convert_prefix2netmask($vpnsub) || $vpnsub;
				next if ($vpnip eq "0.0.0.0" || $vpnsub eq "0.0.0.0");
				print $fh "     (isInNet(host, \"$vpnip\", \"$vpnsub\")) ||\n";
			}
		}
	}

	print $fh <<END
     (isInNet(host, "169.254.0.0", "255.255.0.0"))
   )
     return "DIRECT";

 else

END
;
		if ($proxysettings{'ENABLE'} eq 'on')
		{
			print $fh "if (\n";
			print $fh "     (isInNet(myIpAddress(), \"$netsettings{'GREEN_NETADDRESS'}\", \"$netsettings{'GREEN_NETMASK'}\"))";

			undef @templist;
			if (-e "$acl_src_subnets") {
				@templist = &General::read_file($acl_src_subnets, { keep_newlines => 1 });
			}

			foreach (@templist)
			{
				@temp = split(/\//);
				if (
					($temp[0] ne $netsettings{'GREEN_NETADDRESS'}) && ($temp[1] ne $netsettings{'GREEN_NETMASK'}) &&
					($temp[0] ne $netsettings{'BLUE_NETADDRESS'}) && ($temp[1] ne $netsettings{'BLUE_NETMASK'})
					)
				{
					chomp $temp[1];
					my $tempmask = &Network::convert_prefix2netmask($temp[1]);
					print $fh " ||\n     (isInNet(myIpAddress(), \"$temp[0]\", \"$tempmask\"))";
				}
			}

			print $fh "\n";

			print $fh <<END
   )
     return "PROXY $netsettings{'GREEN_ADDRESS'}:$proxysettings{'PROXY_PORT'}";
END
;
		}
		if (($proxysettings{'ENABLE'} eq 'on') && ($proxysettings{'ENABLE_BLUE'} eq 'on') && ($netsettings{'BLUE_DEV'}))
		{
			print $fh "\n else\n\n";
		}
		if (($netsettings{'BLUE_DEV'}) && ($proxysettings{'ENABLE_BLUE'} eq 'on'))
		{
			print $fh <<END
if (
     (isInNet(myIpAddress(), "$netsettings{'BLUE_NETADDRESS'}", "$netsettings{'BLUE_NETMASK'}"))
   )
     return "PROXY $netsettings{'BLUE_ADDRESS'}:$proxysettings{'PROXY_PORT'}";
END
;
		}
	}

	# Fall back to a direct connection if nothing else matched
	print $fh "\n    return \"DIRECT\";\n";
	print $fh "}\n";
	&General::close_file($fh);
}

# -------------------------------------------------------------------

sub writeconfig
{
	my $authrealm;
	my $delaypools;

	if ($proxysettings{'THROTTLING_GREEN_TOTAL'} +
	    $proxysettings{'THROTTLING_GREEN_HOST'}  +
	    $proxysettings{'THROTTLING_BLUE_TOTAL'}  +
	    $proxysettings{'THROTTLING_BLUE_HOST'} gt 0)
	{
		$delaypools = 1; } else { $delaypools = 0;
	}

	if ($proxysettings{'AUTH_REALM'} eq '')
	{
		$authrealm = "IPFire Advanced Proxy Server";
	} else {
		$authrealm = $proxysettings{'AUTH_REALM'};
	}

	$_ = $proxysettings{'UPSTREAM_PROXY'};
        my ($remotehost, $remoteport) = split(/:/,$_);

	if ($remoteport eq '') { $remoteport = 80; }

	my $fh = &General::open_for_writing("${General::swroot}/proxy/squid.conf") or return;
	print $fh <<END
# Do not modify '${General::swroot}/proxy/squid.conf' directly since any changes
# you make will be overwritten whenever you resave proxy settings using the
# web interface!
#
# Instead, modify the file '$acl_include' and
# then restart the proxy service using the web interface. Changes made to the
# 'include.acl' file will propagate to the 'squid.conf' file at that time.

shutdown_lifetime 5 seconds
icp_port 0
httpd_suppress_version_string on
email_err_data off

END
	;

	# Include file with user defined settings.
	if (-e "/etc/squid/squid.conf.pre.local") {
		print $fh "include /etc/squid/squid.conf.pre.local\n\n";
	}

	if (&Header::green_used()) {
		print $fh "http_port $netsettings{'GREEN_ADDRESS'}:$proxysettings{'PROXY_PORT'}";
	} else {
		print $fh "http_port 0.0.0.0:$proxysettings{'PROXY_PORT'}";
	}
	if ($proxysettings{'NO_CONNECTION_AUTH'} eq 'on') { print $fh " no-connection-auth" }
	print $fh "\n";

	if (&Header::green_used() && $proxysettings{'TRANSPARENT'} eq 'on') {
		print $fh "http_port $netsettings{'GREEN_ADDRESS'}:$proxysettings{'TRANSPARENT_PORT'} intercept";
		if ($proxysettings{'NO_CONNECTION_AUTH'} eq 'on') { print $fh " no-connection-auth" }
		print $fh "\n";
	}

	if ($netsettings{'BLUE_DEV'} && $proxysettings{'ENABLE_BLUE'} eq 'on') {
		print $fh "http_port $netsettings{'BLUE_ADDRESS'}:$proxysettings{'PROXY_PORT'}";
		if ($proxysettings{'NO_CONNECTION_AUTH'} eq 'on') { print $fh " no-connection-auth" }
		print $fh "\n";

		if ($proxysettings{'TRANSPARENT_BLUE'} eq 'on') {
			print $fh "http_port $netsettings{'BLUE_ADDRESS'}:$proxysettings{'TRANSPARENT_PORT'} intercept";
			if ($proxysettings{'NO_CONNECTION_AUTH'} eq 'on') { print $fh " no-connection-auth" }
			print $fh "\n";
		}
	}

	if (($proxysettings{'CACHE_SIZE'} > 0) || ($proxysettings{'CACHE_MEM'} > 0))
	{
		print $fh "\n";

		if (!-z $acl_dst_nocache_dom) {
			print $fh "acl no_cache_domains dstdomain \"$acl_dst_nocache_dom\"\n";
			print $fh "cache deny no_cache_domains\n";
		}
		if (!-z $acl_dst_nocache_net) {
			print $fh "acl no_cache_ipaddr dst \"$acl_dst_nocache_net\"\n";
			print $fh "cache deny no_cache_ipaddr\n";
		}
		if (!-z $acl_dst_nocache_url) {
			print $fh "acl no_cache_hosts url_regex -i \"$acl_dst_nocache_url\"\n";
			print $fh "cache deny no_cache_hosts\n";
		}
	}

	print $fh <<END

cache_effective_user squid
umask 022

pid_filename /var/run/squid.pid

cache_mem $proxysettings{'CACHE_MEM'} MB
END
	;
	print $fh "error_directory $errordir/$proxysettings{'ERR_LANGUAGE'}\n\n";

	if ($proxysettings{'OFFLINE_MODE'} eq 'on') {  print $fh "offline_mode on\n\n"; }
	if ($proxysettings{'CACHE_DIGESTS'} eq 'on') {  print $fh "digest_generation on\n\n"; } else {  print $fh "digest_generation off\n\n"; }

	if ((!($proxysettings{'MEM_POLICY'} eq 'LRU')) || (!($proxysettings{'CACHE_POLICY'} eq 'LRU')))
	{
		if (!($proxysettings{'MEM_POLICY'} eq 'LRU'))
		{
			print $fh "memory_replacement_policy $proxysettings{'MEM_POLICY'}\n";
		}
		if (!($proxysettings{'CACHE_POLICY'} eq 'LRU'))
		{
			print $fh "cache_replacement_policy $proxysettings{'CACHE_POLICY'}\n";
		}
		print $fh "\n";
	}

	my @ssl_ports = &General::read_file($acl_ports_ssl);
	foreach (@ssl_ports) {
		print $fh "acl SSL_ports port $_\n";
	}

	my @safe_ports = &General::read_file($acl_ports_safe);
	foreach (@safe_ports) {
		print $fh "acl Safe_ports port $_\n";
	}

	print $fh <<END;
acl IPFire_ips dst 127.0.0.1
acl IPFire_http  port $http_port
acl IPFire_https port $https_port
acl IPFire_networks         src "$acl_src_subnets"
acl IPFire_servers          dst "$acl_src_subnets"
END
	if (&Header::green_used()) {
		print $fh <<END;
acl IPFire_ips              dst $netsettings{'GREEN_ADDRESS'}
acl IPFire_green_network    src $green_cidr
acl IPFire_green_servers    dst $green_cidr
END
	}
	if ($netsettings{'BLUE_DEV'}) { print $fh "acl IPFire_blue_network     src $blue_cidr\n"; }
	if ($netsettings{'BLUE_DEV'}) { print $fh "acl IPFire_blue_servers     dst $blue_cidr\n"; }
	if (!-z $acl_src_banned_ip) { print $fh "acl IPFire_banned_ips       src \"$acl_src_banned_ip\"\n"; }
	if (!-z $acl_src_banned_mac) { print $fh "acl IPFire_banned_mac       arp \"$acl_src_banned_mac\"\n"; }
	if (!-z $acl_src_unrestricted_ip) { print $fh "acl IPFire_unrestricted_ips src \"$acl_src_unrestricted_ip\"\n"; }
	if (!-z $acl_src_unrestricted_mac) { print $fh "acl IPFire_unrestricted_mac arp \"$acl_src_unrestricted_mac\"\n"; }
	print $fh <<END
acl CONNECT method CONNECT
END
	;

	if ($proxysettings{'CACHE_SIZE'} > 0) {
		print $fh <<END
maximum_object_size $proxysettings{'MAX_SIZE'} KB
minimum_object_size $proxysettings{'MIN_SIZE'} KB

cache_dir aufs /var/log/cache $proxysettings{'CACHE_SIZE'} $proxysettings{'L1_DIRS'} 256
END
		;
	} else {
		if ($proxysettings{'CACHE_MEM'} > 0) {
			# always 2% of CACHE_MEM defined as max object size
			print $fh "maximum_object_size_in_memory " . int($proxysettings{'CACHE_MEM'} * 1024 * 0.02) . " KB\n\n";
		} else {
			print $fh "cache deny all\n\n";
	    }
	}

	print $fh <<END
request_body_max_size $proxysettings{'MAX_OUTGOING_SIZE'} KB
END
	;

	if ($proxysettings{'MAX_INCOMING_SIZE'} > 0) {
		if (!-z $acl_src_unrestricted_ip) { print $fh "reply_body_max_size none IPFire_unrestricted_ips\n"; }
		if (!-z $acl_src_unrestricted_mac) { print $fh "reply_body_max_size none IPFire_unrestricted_mac\n"; }
		if ($proxysettings{'AUTH_METHOD'} eq 'ncsa')
		{
			if (!-z $extgrp) { print $fh "reply_body_max_size none for_extended_users\n"; }
		}
	}

	if ( $proxysettings{'MAX_INCOMING_SIZE'} != '0' )
	{
		print $fh "reply_body_max_size $proxysettings{'MAX_INCOMING_SIZE'} KB all\n\n";
	}

	if ($proxysettings{'LOGGING'} eq 'on')
	{
		print $fh <<END
access_log stdio:/var/log/squid/access.log
cache_log /var/log/squid/cache.log
cache_store_log none
END
	;
		if ($proxysettings{'LOGUSERAGENT'} eq 'on') { print $fh "access_log stdio:\/var\/log\/squid\/user_agent.log useragent\n"; }
		if ($proxysettings{'LOGQUERY'} eq 'on') { print $fh "\nstrip_query_terms off\n"; }
	} else {
		print $fh <<END
access_log /dev/null
cache_log /dev/null
cache_store_log none
END
	;}
	print $fh <<END

log_mime_hdrs off
END
	;

	if ($proxysettings{'FORWARD_IPADDRESS'} eq 'on')
	{
		print $fh "forwarded_for on\n";
	} else {
		print $fh "forwarded_for off\n";
	}
	if ($proxysettings{'FORWARD_VIA'} eq 'on')
	{
		print $fh "via on\n";
	} else {
		print $fh "via off\n";
	}
	print $fh "\n";

	if ((!($proxysettings{'AUTH_METHOD'} eq 'none')) && (!($proxysettings{'AUTH_METHOD'} eq 'ident')))
	{
		if ($proxysettings{'AUTH_METHOD'} eq 'ncsa')
		{
			print $fh "auth_param basic program $authdir/basic_ncsa_auth $userdb\n";
			print $fh "auth_param basic children $proxysettings{'AUTH_CHILDREN'}\n";
			print $fh "auth_param basic realm $authrealm\n";
			print $fh "auth_param basic credentialsttl $proxysettings{'AUTH_CACHE_TTL'} minutes\n";
			if (!($proxysettings{'AUTH_IPCACHE_TTL'} eq '0')) { print $fh "\nauthenticate_ip_ttl $proxysettings{'AUTH_IPCACHE_TTL'} minutes\n"; }
		}

		if ($proxysettings{'AUTH_METHOD'} eq 'ldap')
		{
			print $fh "auth_param basic utf8 on\n";
			print $fh "auth_param basic program $authdir/basic_ldap_auth -b \"$proxysettings{'LDAP_BASEDN'}\"";
			if (!($proxysettings{'LDAP_BINDDN_USER'} eq '')) { print $fh " -D \"$proxysettings{'LDAP_BINDDN_USER'}\""; }
			if (!($proxysettings{'LDAP_BINDDN_PASS'} eq '')) { print $fh " -w $proxysettings{'LDAP_BINDDN_PASS'}"; }
			if ($proxysettings{'LDAP_TYPE'} eq 'ADS')
			{
				if ($proxysettings{'LDAP_GROUP'} eq '')
				{
					print $fh " -f \"(\&(objectClass=person)(sAMAccountName=\%s))\"";
				} else {
					print $fh " -f \"(\&(\&(objectClass=person)(sAMAccountName=\%s))(memberOf=$proxysettings{'LDAP_GROUP'}))\"";
				}
				print $fh " -u sAMAccountName -P";
			}
			if ($proxysettings{'LDAP_TYPE'} eq 'NDS')
			{
				if ($proxysettings{'LDAP_GROUP'} eq '')
				{
					print $fh " -f \"(\&(objectClass=person)(cn=\%s))\"";
				} else {
					print $fh " -f \"(\&(\&(objectClass=person)(cn=\%s))(groupMembership=$proxysettings{'LDAP_GROUP'}))\"";
				}
				print $fh " -u cn -P";
			}
			if (($proxysettings{'LDAP_TYPE'} eq 'V2') || ($proxysettings{'LDAP_TYPE'} eq 'V3'))
			{
				if ($proxysettings{'LDAP_GROUP'} eq '')
				{
					print $fh " -f \"(\&(objectClass=person)(uid=\%s))\"";
				} else {
					print $fh " -f \"(\&(\&(objectClass=person)(uid=\%s))(memberOf=$proxysettings{'LDAP_GROUP'}))\"";
				}
				if ($proxysettings{'LDAP_TYPE'} eq 'V2') { print $fh " -v 2"; }
				if ($proxysettings{'LDAP_TYPE'} eq 'V3') { print $fh " -v 3"; }
				print $fh " -u uid -P";
			}
			print $fh " $proxysettings{'LDAP_SERVER'}:$proxysettings{'LDAP_PORT'}\n";
			print $fh "auth_param basic children $proxysettings{'AUTH_CHILDREN'}\n";
			print $fh "auth_param basic realm $authrealm\n";
			print $fh "auth_param basic credentialsttl $proxysettings{'AUTH_CACHE_TTL'} minutes\n";
			if (!($proxysettings{'AUTH_IPCACHE_TTL'} eq '0')) { print $fh "\nauthenticate_ip_ttl $proxysettings{'AUTH_IPCACHE_TTL'} minutes\n"; }
		}

		if ($proxysettings{'AUTH_METHOD'} eq 'ntlm-auth')
		{
			print $fh "auth_param ntlm program /usr/bin/ntlm_auth --helper-protocol=squid-2.5-ntlmssp";
			if ($proxysettings{'NTLM_AUTH_GROUP'}) {
				my $ntlm_auth_group = $proxysettings{'NTLM_AUTH_GROUP'};
				$ntlm_auth_group =~ s/\\/\+/;

				print $fh " --require-membership-of=$ntlm_auth_group";
			}
			print $fh "\n";

			print $fh "auth_param ntlm children $proxysettings{'AUTH_CHILDREN'}\n\n";
			print $fh "auth_param ntlm credentialsttl $proxysettings{'AUTH_CACHE_TTL'} minutes\n\n";

			# BASIC authentication
			if ($proxysettings{'NTLM_AUTH_BASIC'} eq "on") {
				print $fh "auth_param basic program /usr/bin/ntlm_auth --helper-protocol=squid-2.5-basic";
				if ($proxysettings{'NTLM_AUTH_GROUP'}) {
					my $ntlm_auth_group = $proxysettings{'NTLM_AUTH_GROUP'};
					$ntlm_auth_group =~ s/\\/\+/;

					print $fh " --require-membership-of=$ntlm_auth_group";
				}
				print $fh "\n";
				print $fh "auth_param basic children $proxysettings{'AUTH_CHILDREN'}\n";
				print $fh "auth_param basic realm $authrealm\n";
				print $fh "auth_param basic credentialsttl $proxysettings{'AUTH_CACHE_TTL'} minutes\n\n";
			}
		}

		if ($proxysettings{'AUTH_METHOD'} eq 'radius')
		{
			print $fh "auth_param basic program $authdir/basic_radius_auth -h $proxysettings{'RADIUS_SERVER'} -p $proxysettings{'RADIUS_PORT'} ";
			if (!($proxysettings{'RADIUS_IDENTIFIER'} eq '')) { print $fh "-i $proxysettings{'RADIUS_IDENTIFIER'} "; }
			print $fh "-w $proxysettings{'RADIUS_SECRET'}\n";
			print $fh "auth_param basic children $proxysettings{'AUTH_CHILDREN'}\n";
			print $fh "auth_param basic realm $authrealm\n";
			print $fh "auth_param basic credentialsttl $proxysettings{'AUTH_CACHE_TTL'} minutes\n";
			if (!($proxysettings{'AUTH_IPCACHE_TTL'} eq '0')) { print $fh "\nauthenticate_ip_ttl $proxysettings{'AUTH_IPCACHE_TTL'} minutes\n"; }
		}

		print $fh "\n";
		print $fh "acl for_inetusers proxy_auth REQUIRED\n";
		if (($proxysettings{'AUTH_METHOD'} eq 'radius') && ($proxysettings{'RADIUS_ENABLE_ACL'} eq 'on'))
		{
			if ((!-z "$raddir/radauth.allowusers") && ($proxysettings{'RADIUS_USER_ACL'} eq 'positive'))
			{
				print $fh "acl for_acl_users proxy_auth \"$raddir/radauth.allowusers\"\n";
			}
			if ((!-z "$raddir/radauth.denyusers") && ($proxysettings{'RADIUS_USER_ACL'} eq 'negative'))
			{
				print $fh "acl for_acl_users proxy_auth \"$raddir/radauth.denyusers\"\n";
			}
		}
		if ($proxysettings{'AUTH_METHOD'} eq 'ncsa')
		{
			print $fh "\n";
			if (!-z $extgrp) { print $fh "acl for_extended_users proxy_auth \"$extgrp\"\n"; }
			if (!-z $disgrp) { print $fh "acl for_disabled_users proxy_auth \"$disgrp\"\n"; }
		}
		if (!($proxysettings{'AUTH_MAX_USERIP'} eq '')) { print $fh "\nacl concurrent max_user_ip -s $proxysettings{'AUTH_MAX_USERIP'}\n"; }
		print $fh "\n";

		if (!-z $acl_dst_noauth_net) { print $fh "acl to_ipaddr_without_auth dst \"$acl_dst_noauth_net\"\n"; }
		if (!-z $acl_dst_noauth_dom) { print $fh "acl to_domains_without_auth dstdomain \"$acl_dst_noauth_dom\"\n"; }
		if (!-z $acl_dst_noauth_url) { print $fh "acl to_hosts_without_auth url_regex -i \"$acl_dst_noauth_url\"\n"; }
		print $fh "\n";

	}

	if ($proxysettings{'AUTH_METHOD'} eq 'ident')
	{
		if ($proxysettings{'IDENT_REQUIRED'} eq 'on')
		{
			print $fh "acl for_inetusers ident REQUIRED\n";
		}
		if ($proxysettings{'IDENT_ENABLE_ACL'} eq 'on')
		{
			if ((!-z "$identdir/identauth.allowusers") && ($proxysettings{'IDENT_USER_ACL'} eq 'positive'))
			{
				print $fh "acl for_acl_users ident_regex -i \"$identdir/identauth.allowusers\"\n\n";
			}
			if ((!-z "$identdir/identauth.denyusers") && ($proxysettings{'IDENT_USER_ACL'} eq 'negative'))
			{
				print $fh "acl for_acl_users ident_regex -i \"$identdir/identauth.denyusers\"\n\n";
			}
		}
		if (!-z $acl_dst_noauth_net) { print $fh "acl to_ipaddr_without_auth dst \"$acl_dst_noauth_net\"\n"; }
		if (!-z $acl_dst_noauth_dom) { print $fh "acl to_domains_without_auth dstdomain \"$acl_dst_noauth_dom\"\n"; }
		if (!-z $acl_dst_noauth_url) { print $fh "acl to_hosts_without_auth url_regex -i \"$acl_dst_noauth_url\"\n"; }
		print $fh "\n";
	}

	if (($delaypools) && (!-z $acl_dst_throttle)) { print $fh "acl for_throttled_urls url_regex -i \"$acl_dst_throttle\"\n\n"; }

	print $fh "acl within_timeframe time ";
	if ($proxysettings{'TIME_MON'} eq 'on') { print $fh "M"; }
	if ($proxysettings{'TIME_TUE'} eq 'on') { print $fh "T"; }
	if ($proxysettings{'TIME_WED'} eq 'on') { print $fh "W"; }
	if ($proxysettings{'TIME_THU'} eq 'on') { print $fh "H"; }
	if ($proxysettings{'TIME_FRI'} eq 'on') { print $fh "F"; }
	if ($proxysettings{'TIME_SAT'} eq 'on') { print $fh "A"; }
	if ($proxysettings{'TIME_SUN'} eq 'on') { print $fh "S"; }
	print $fh " $proxysettings{'TIME_FROM_HOUR'}:";
	print $fh "$proxysettings{'TIME_FROM_MINUTE'}-";
	print $fh "$proxysettings{'TIME_TO_HOUR'}:";
	print $fh "$proxysettings{'TIME_TO_MINUTE'}\n\n";

	if ((!-z $mimetypes) && ($proxysettings{'ENABLE_MIME_FILTER'} eq 'on')) {
		print $fh "acl blocked_mimetypes rep_mime_type \"$mimetypes\"\n\n";
	}

	if ($proxysettings{'CLASSROOM_EXT'} eq 'on') {
		print $fh <<END

#Classroom extensions
acl IPFire_no_access_ips src "$acl_src_noaccess_ip"
acl IPFire_no_access_mac arp "$acl_src_noaccess_mac"
END
		;
		print $fh "deny_info ";
		if (($proxysettings{'ERR_DESIGN'} eq 'squid') && (-e "$errordir/$proxysettings{'ERR_LANGUAGE'}/ERR_ACCESS_DISABLED"))
		{
			print $fh "ERR_ACCESS_DISABLED";
		} else {
			print $fh "ERR_ACCESS_DENIED";
		}
		print $fh " IPFire_no_access_ips\n";
		print $fh "deny_info ";
		if (($proxysettings{'ERR_DESIGN'} eq 'squid') && (-e "$errordir/$proxysettings{'ERR_LANGUAGE'}/ERR_ACCESS_DISABLED"))
		{
			print $fh "ERR_ACCESS_DISABLED";
		} else {
			print $fh "ERR_ACCESS_DENIED";
		}
		print $fh " IPFire_no_access_mac\n";

		print $fh <<END
http_access deny IPFire_no_access_ips
http_access deny IPFire_no_access_mac
END
	;
	}

	#Insert acl file and replace __VAR__ with correct values
	my $blue_net = ''; #BLUE empty by default
	my $blue_ip = '';
	if ($netsettings{'BLUE_DEV'} && $proxysettings{'ENABLE_BLUE'} eq 'on') {
		$blue_net = "$blue_cidr";
		$blue_ip  = "$netsettings{'BLUE_ADDRESS'}";
	}
	if (!-z $acl_include)
	{
		print $fh "\n#Start of custom includes\n\n";
		foreach (&General::read_file($acl_include, { keep_newlines => 1 })) {
			$_ =~ s/__GREEN_IP__/$netsettings{'GREEN_ADDRESS'}/;
			$_ =~ s/__GREEN_NET__/$green_cidr/;
			$_ =~ s/__BLUE_IP__/$blue_ip/;
			$_ =~ s/__BLUE_NET__/$blue_net/;
			$_ =~ s/__PROXY_PORT__/$proxysettings{'PROXY_PORT'}/;
			print $fh $_;
		}
		print $fh "\n#End of custom includes\n";
	}
	if ((!-z $extgrp) && ($proxysettings{'AUTH_METHOD'} eq 'ncsa') && ($proxysettings{'NCSA_BYPASS_REDIR'} eq 'on')) { print $fh "\nredirector_access deny for_extended_users\n"; }

	print $fh <<END;

#Access to squid:
#local machine, no restriction
http_access allow         localhost

#GUI admin if local machine connects
http_access allow         IPFire_ips IPFire_networks IPFire_http
http_access allow CONNECT IPFire_ips IPFire_networks IPFire_https

#Deny not web services
END

if (@safe_ports) {
	print $fh "http_access deny          !Safe_ports\n";
}

if (@ssl_ports) {
	print $fh "http_access deny  CONNECT !SSL_ports\n";
}

	if ((($proxysettings{'ASNBL_FASTFLUX_DETECTION'} eq 'on') && (!-z $proxysettings{'ASNBL_FASTFLUX_THRESHOLD'})) || ($proxysettings{'ASNBL_SELECANN_DETECTION'} eq 'on')) {
		print $fh "external_acl_type asnblhelper children-max=10 children-startup=2 ttl=86400 %DST /usr/bin/asnbl-helper.py ${General::swroot}/proxy/asnbl-helper.conf\n";
		print $fh "acl asnbl external asnblhelper\n";

		# Use the user-defined URL filter whitelist (if present and populated) for the ASNBL helper as well
		# Necessary for destinations such as fedoraproject.org, but we do not want to maintain a dedicated
		# or hardcoded list for such FQDNs.
		if ((-e "${General::swroot}/urlfilter/blacklists/custom/allowed/domains") && (!-z "${General::swroot}/urlfilter/blacklists/custom/allowed/domains")) {
			print $fh "acl asnbl_whitelisted_destinations dstdomain \"${General::swroot}/urlfilter/blacklists/custom/allowed/domains\"\n";
			print $fh "http_access deny asnbl !asnbl_whitelisted_destinations\n\n";
		} else {
			print $fh "http_access deny asnbl\n\n";
		}

		# Write ASNBL helper configuration file...
		&General::write_file("${General::swroot}/proxy/asnbl-helper.conf", <<END);
#
# This file has been automatically generated. Manual changes will be overwritten.
#

[GENERAL]
LOGLEVEL = INFO
ASNDB_PATH = /var/lib/location/database.db
USE_REPLYMAP = no
AS_DIVERSITY_THRESHOLD = $proxysettings{'ASNBL_FASTFLUX_THRESHOLD'}
BLOCK_SUSPECTED_SELECTIVE_ANNOUNCEMENTS = @{[ ($proxysettings{'ASNBL_SELECANN_DETECTION'} eq 'on') ? "yes" : "no" ]}
BLOCK_DIVERSITY_EXCEEDING_DESTINATIONS = @{[ ($proxysettings{'ASNBL_FASTFLUX_DETECTION'} eq 'on') ? "yes" : "no" ]}
TESTDATA = (10.0.0.1, 0) (127.0.0.1, 0) (fe80::1, 0)
ACTIVE_ASNBLS =
END
    }

if ($proxysettings{'AUTH_METHOD'} eq 'ident')
{
print $fh "#Set ident ACLs\n";
if (!-z $identhosts)
	{
		print $fh "acl on_ident_aware_hosts src \"$identhosts\"\n";
		print $fh "ident_lookup_access allow on_ident_aware_hosts\n";
		print $fh "ident_lookup_access deny all\n";
	} else {
		print $fh "ident_lookup_access allow all\n";
	}
	print $fh "ident_timeout $proxysettings{'IDENT_TIMEOUT'} seconds\n\n";
}

if ($delaypools) {
	print $fh "#Set download throttling\n";

	if ($netsettings{'BLUE_DEV'})
	{
		print $fh "delay_pools 2\n";
	} else {
		print $fh "delay_pools 1\n";
	}

	print $fh "delay_class 1 3\n";
	if ($netsettings{'BLUE_DEV'}) {	print $fh "delay_class 2 3\n"; }

	print $fh "delay_parameters 1 ";
	if ($proxysettings{'THROTTLING_GREEN_TOTAL'} eq 'unlimited')
	{
		print $fh "-1/-1";
	} else {
		print $fh $proxysettings{'THROTTLING_GREEN_TOTAL'} * 125;
		print $fh "/";
		print $fh $proxysettings{'THROTTLING_GREEN_TOTAL'} * 250;
	}

	print $fh " -1/-1 ";
	if ($proxysettings{'THROTTLING_GREEN_HOST'} eq 'unlimited')
	{
		print $fh "-1/-1";
	} else {
		print $fh $proxysettings{'THROTTLING_GREEN_HOST'} * 125;
		print $fh "/";
		print $fh $proxysettings{'THROTTLING_GREEN_HOST'} * 250;
	}
	print $fh "\n";

	if ($netsettings{'BLUE_DEV'})
	{
		print $fh "delay_parameters 2 ";
		if ($proxysettings{'THROTTLING_BLUE_TOTAL'} eq 'unlimited')
		{
			print $fh "-1/-1";
		} else {
			print $fh $proxysettings{'THROTTLING_BLUE_TOTAL'} * 125;
			print $fh "/";
			print $fh $proxysettings{'THROTTLING_BLUE_TOTAL'} * 250;
		}
		print $fh " -1/-1 ";
		if ($proxysettings{'THROTTLING_BLUE_HOST'} eq 'unlimited')
		{
			print $fh "-1/-1";
		} else {
			print $fh $proxysettings{'THROTTLING_BLUE_HOST'} * 125;
			print $fh "/";
			print $fh $proxysettings{'THROTTLING_BLUE_HOST'} * 250;
		}
		print $fh "\n";
	}

	print $fh "delay_access 1 deny  IPFire_ips\n";
	if (!-z $acl_src_unrestricted_ip)  { print $fh "delay_access 1 deny  IPFire_unrestricted_ips\n"; }
	if (!-z $acl_src_unrestricted_mac) { print $fh "delay_access 1 deny  IPFire_unrestricted_mac\n"; }
	if (($proxysettings{'AUTH_METHOD'} eq 'ncsa') && (!-z $extgrp)) { print $fh "delay_access 1 deny  for_extended_users\n"; }

	if ($netsettings{'BLUE_DEV'})
	{
		if (&Header::green_used()) {
			print $fh "delay_access 1 allow IPFire_green_network";
			if (!-z $acl_dst_throttle) { print $fh " for_throttled_urls"; }
			print $fh "\n";
		}
		print $fh "delay_access 1 deny  all\n";
	} else {
		print $fh "delay_access 1 allow all";
		if (!-z $acl_dst_throttle) { print $fh " for_throttled_urls"; }
		print $fh "\n";
	}

	if ($netsettings{'BLUE_DEV'})
	{
		print $fh "delay_access 2 deny  IPFire_ips\n";
		if (!-z $acl_src_unrestricted_ip)  { print $fh "delay_access 2 deny  IPFire_unrestricted_ips\n"; }
		if (!-z $acl_src_unrestricted_mac) { print $fh "delay_access 2 deny  IPFire_unrestricted_mac\n"; }
		if (($proxysettings{'AUTH_METHOD'} eq 'ncsa') && (!-z $extgrp)) { print $fh "delay_access 2 deny  for_extended_users\n"; }
		print $fh "delay_access 2 allow IPFire_blue_network";
		if (!-z $acl_dst_throttle) { print $fh " for_throttled_urls"; }
		print $fh "\n";
		print $fh "delay_access 2 deny  all\n";
	}

	print $fh "delay_initial_bucket_level 100\n";
	print $fh "\n";
}

if (&Header::green_used() && $proxysettings{'NO_PROXY_LOCAL'} eq 'on')
{
	print $fh "#Prevent internal proxy access to Green except IPFire itself\n";
	print $fh "http_access deny IPFire_green_servers !IPFire_ips !IPFire_green_network\n\n";
}

if ($proxysettings{'NO_PROXY_LOCAL_BLUE'} eq 'on')
{
	print $fh "#Prevent internal proxy access from Blue except IPFire itself\n";
	print $fh "http_access allow IPFire_blue_network IPFire_blue_servers\n";
	print $fh "http_access deny  IPFire_blue_network !IPFire_ips IPFire_servers\n\n";
}

	print $fh <<END
#Set custom configured ACLs
END
	;
	if (!-z $acl_src_banned_ip) { print $fh "http_access deny  IPFire_banned_ips\n"; }
	if (!-z $acl_src_banned_mac) { print $fh "http_access deny  IPFire_banned_mac\n"; }

	if ((!-z $acl_dst_noauth) && (!($proxysettings{'AUTH_METHOD'} eq 'none')))
	{
		if (!-z $acl_src_unrestricted_ip)
		{
			if (!-z $acl_dst_noauth_net) { print $fh "http_access allow IPFire_unrestricted_ips to_ipaddr_without_auth\n"; }
			if (!-z $acl_dst_noauth_dom) { print $fh "http_access allow IPFire_unrestricted_ips to_domains_without_auth\n"; }
			if (!-z $acl_dst_noauth_url) { print $fh "http_access allow IPFire_unrestricted_ips to_hosts_without_auth\n"; }
		}
		if (!-z $acl_src_unrestricted_mac)
		{
			if (!-z $acl_dst_noauth_net) { print $fh "http_access allow IPFire_unrestricted_mac to_ipaddr_without_auth\n"; }
			if (!-z $acl_dst_noauth_dom) { print $fh "http_access allow IPFire_unrestricted_mac to_domains_without_auth\n"; }
			if (!-z $acl_dst_noauth_url) { print $fh "http_access allow IPFire_unrestricted_mac to_hosts_without_auth\n"; }
		}
		if (!-z $acl_dst_noauth_net)
		{
			print $fh "http_access allow IPFire_networks";
			if ($proxysettings{'TIME_ACCESS_MODE'} eq 'deny') {
				print $fh " !within_timeframe";
			} else {
				print $fh " within_timeframe"; }
			print $fh " to_ipaddr_without_auth\n";
		}
		if (!-z $acl_dst_noauth_dom)
		{
			print $fh "http_access allow IPFire_networks";
			if ($proxysettings{'TIME_ACCESS_MODE'} eq 'deny') {
				print $fh " !within_timeframe";
			} else {
				print $fh " within_timeframe"; }
			print $fh " to_domains_without_auth\n";
		}
		if (!-z $acl_dst_noauth_url)
		{
			print $fh "http_access allow IPFire_networks";
			if ($proxysettings{'TIME_ACCESS_MODE'} eq 'deny') {
				print $fh " !within_timeframe";
			} else {
				print $fh " within_timeframe"; }
			print $fh " to_hosts_without_auth\n";
		}
	}

	if (($proxysettings{'AUTH_METHOD'} eq 'ident') && ($proxysettings{'IDENT_REQUIRED'} eq 'on') && ($proxysettings{'AUTH_ALWAYS_REQUIRED'} eq 'on'))
	{
		print $fh "http_access deny  !for_inetusers";
		if (!-z $identhosts) { print $fh " on_ident_aware_hosts"; }
		print $fh "\n";
	}

	if (
	     ($proxysettings{'AUTH_METHOD'} eq 'ident') &&
	     ($proxysettings{'AUTH_ALWAYS_REQUIRED'} eq 'on') &&
	     ($proxysettings{'IDENT_ENABLE_ACL'} eq 'on') &&
	     ($proxysettings{'IDENT_USER_ACL'} eq 'negative') &&
	     (!-z "$identdir/identauth.denyusers")
	   )
	{
		print $fh "http_access deny  for_acl_users";
		if (($proxysettings{'AUTH_METHOD'} eq 'ident') && (!-z "$identdir/hosts")) { print $fh " on_ident_aware_hosts"; }
		print $fh "\n";
	}

	if (!-z $acl_src_unrestricted_ip)
	{
		print $fh "http_access allow IPFire_unrestricted_ips";
		if ($proxysettings{'AUTH_ALWAYS_REQUIRED'} eq 'on')
		{
			if ($proxysettings{'AUTH_METHOD'} eq 'ncsa')
			{
				if (!-z $disgrp) { print $fh " !for_disabled_users"; } else { print $fh " for_inetusers"; }
			}
			if (($proxysettings{'AUTH_METHOD'} eq 'ldap') || ($proxysettings{'AUTH_METHOD'} eq 'radius'))
			{
				print $fh " for_inetusers";
			}
			if (($proxysettings{'AUTH_METHOD'} eq 'radius') && ($proxysettings{'RADIUS_ENABLE_ACL'} eq 'on'))
			{
				if ($proxysettings{'RADIUS_ENABLE_ACL'} eq 'on')
				{
					if (($proxysettings{'RADIUS_USER_ACL'} eq 'positive') && (!-z "$raddir/radauth.allowusers"))
					{
						print $fh " for_acl_users";
					}
					if (($proxysettings{'RADIUS_USER_ACL'} eq 'negative') && (!-z "$raddir/radauth.denyusers"))
					{
						print $fh " !for_acl_users";
					}
				} else { print $fh " for_inetusers"; }
			}
		}
		print $fh "\n";
	}

	if (!-z $acl_src_unrestricted_mac)
	{
		print $fh "http_access allow IPFire_unrestricted_mac";
		if ($proxysettings{'AUTH_ALWAYS_REQUIRED'} eq 'on')
		{
			if ($proxysettings{'AUTH_METHOD'} eq 'ncsa')
			{
				if (!-z $disgrp) { print $fh " !for_disabled_users"; } else { print $fh " for_inetusers"; }
			}
			if (($proxysettings{'AUTH_METHOD'} eq 'ldap') || ($proxysettings{'AUTH_METHOD'} eq 'radius'))
			{
				print $fh " for_inetusers";
			}
			if (($proxysettings{'AUTH_METHOD'} eq 'radius') && ($proxysettings{'RADIUS_ENABLE_ACL'} eq 'on'))
			{
				if ($proxysettings{'RADIUS_ENABLE_ACL'} eq 'on')
				{
					if (($proxysettings{'RADIUS_USER_ACL'} eq 'positive') && (!-z "$raddir/radauth.allowusers"))
					{
						print $fh " for_acl_users";
					}
					if (($proxysettings{'RADIUS_USER_ACL'} eq 'negative') && (!-z "$raddir/radauth.denyusers"))
					{
						print $fh " !for_acl_users";
					}
				} else { print $fh " for_inetusers"; }
			}
		}
		print $fh "\n";
	}

	if ($proxysettings{'AUTH_METHOD'} eq 'ncsa')
	{
		if (!-z $disgrp) { print $fh "http_access deny  for_disabled_users\n"; }
		if (!-z $extgrp) { print $fh "http_access allow IPFire_networks for_extended_users\n"; }
	}

	if (
	    (
	     ($proxysettings{'AUTH_METHOD'} eq 'radius') &&
	     ($proxysettings{'RADIUS_ENABLE_ACL'} eq 'on') &&
	     ($proxysettings{'RADIUS_USER_ACL'} eq 'negative') &&
	     (!-z "$raddir/radauth.denyusers")
	    )
		||
	    (
	     ($proxysettings{'AUTH_METHOD'} eq 'ident') &&
	     ($proxysettings{'AUTH_ALWAYS_REQUIRED'} eq 'off') &&
	     ($proxysettings{'IDENT_ENABLE_ACL'} eq 'on') &&
	     ($proxysettings{'IDENT_USER_ACL'} eq 'negative') &&
	     (!-z "$identdir/identauth.denyusers")
	    )
	   )
	{
		print $fh "http_access deny  for_acl_users";
		if (($proxysettings{'AUTH_METHOD'} eq 'ident') && (!-z "$identdir/hosts")) { print $fh " on_ident_aware_hosts"; }
		print $fh "\n";
	}

	if (($proxysettings{'AUTH_METHOD'} eq 'ident') && ($proxysettings{'IDENT_REQUIRED'} eq 'on') && (!-z "$identhosts"))
	{
		print $fh "http_access allow";
		if ($proxysettings{'TIME_ACCESS_MODE'} eq 'deny') {
			print $fh " !within_timeframe";
		} else {
			print $fh " within_timeframe"; }
		print $fh " !on_ident_aware_hosts\n";
	}

	print $fh "http_access allow IPFire_networks";
	if (
	    (
	     ($proxysettings{'AUTH_METHOD'} eq 'radius') &&
	     ($proxysettings{'RADIUS_ENABLE_ACL'} eq 'on') &&
	     ($proxysettings{'RADIUS_USER_ACL'} eq 'positive') &&
	     (!-z "$raddir/radauth.allowusers")
	    )
		||
	    (
	     ($proxysettings{'AUTH_METHOD'} eq 'ident') &&
	     ($proxysettings{'IDENT_REQUIRED'} eq 'on') &&
	     ($proxysettings{'IDENT_ENABLE_ACL'} eq 'on') &&
	     ($proxysettings{'IDENT_USER_ACL'} eq 'positive') &&
	     (!-z "$identdir/identauth.allowusers")
	    )
	   )
	{
		print $fh " for_acl_users";
	} elsif (((!($proxysettings{'AUTH_METHOD'} eq 'none')) && (!($proxysettings{'AUTH_METHOD'} eq 'ident'))) ||
		(($proxysettings{'AUTH_METHOD'} eq 'ident') && ($proxysettings{'IDENT_REQUIRED'} eq 'on'))) {
		print $fh " for_inetusers";
	}
	if ((!($proxysettings{'AUTH_MAX_USERIP'} eq '')) && (!($proxysettings{'AUTH_METHOD'} eq 'none')) && (!($proxysettings{'AUTH_METHOD'} eq 'ident')))
	{
		print $fh " !concurrent";
	}
	if ($proxysettings{'TIME_ACCESS_MODE'} eq 'deny') {
		print $fh " !within_timeframe";
	} else {
		print $fh " within_timeframe"; }
	print $fh "\n";

	print $fh "http_access deny  all\n\n";

	if (($proxysettings{'FORWARD_IPADDRESS'} eq 'off') || ($proxysettings{'FORWARD_VIA'} eq 'off'))
	{
		print $fh "#Strip HTTP Header\n";

		if ($proxysettings{'FORWARD_IPADDRESS'} eq 'off')
		{
			print $fh "request_header_access X-Forwarded-For deny all\n";
			print $fh "reply_header_access X-Forwarded-For deny all\n";
		}
		if ($proxysettings{'FORWARD_VIA'} eq 'off')
		{
			print $fh "request_header_access Via deny all\n";
			print $fh "reply_header_access Via deny all\n";
		}

		print $fh "\n";

	}

	if ((!-z $mimetypes) && ($proxysettings{'ENABLE_MIME_FILTER'} eq 'on')) {
		if (!-z $acl_src_unrestricted_ip)  { print $fh "http_reply_access allow IPFire_unrestricted_ips\n"; }
		if (!-z $acl_src_unrestricted_mac) { print $fh "http_reply_access allow IPFire_unrestricted_mac\n"; }
		if ($proxysettings{'AUTH_METHOD'} eq 'ncsa')
		{
			if (!-z $extgrp) { print $fh "http_reply_access allow for_extended_users\n"; }
		}
		print $fh "http_reply_access deny  blocked_mimetypes\n";
		print $fh "http_reply_access allow all\n\n";
	}

	print $fh "visible_hostname";
	if ($proxysettings{'VISIBLE_HOSTNAME'} eq '')
	{
		print $fh " $mainsettings{'HOSTNAME'}.$mainsettings{'DOMAINNAME'}\n\n";
	} else {
		print $fh " $proxysettings{'VISIBLE_HOSTNAME'}\n\n";
	}

	if (!($proxysettings{'ADMIN_MAIL_ADDRESS'} eq ''))
		{
			print $fh "cache_mgr $proxysettings{'ADMIN_MAIL_ADDRESS'}\n";
		}
	if (!($proxysettings{'ADMIN_PASSWORD'} eq ''))
		{
			print $fh "cachemgr_passwd $proxysettings{'ADMIN_PASSWORD'} all\n";
		}
	print $fh "\n";

	print $fh "max_filedescriptors $proxysettings{'FILEDESCRIPTORS'}\n\n";

	# Write the parent proxy info, if needed.
	if ($remotehost ne '')
	{
		print $fh "cache_peer $remotehost parent $remoteport 3130 default no-query";

		# Enter authentication for the parent cache. Option format is
		# login=user:password   ($proxy1='YES')
		# login=PASS            ($proxy1='PASS')
		# login=*:password      ($proxysettings{'FORWARD_USERNAME'} eq 'on')
		if (($proxy1 eq 'YES') || ($proxy1 eq 'PASS'))
		{
			# Squid accepts URL escapes in the credentials
			print $fh " login=" . &URI::Escape::uri_escape($proxysettings{'UPSTREAM_USER'});
			if ($proxy1 eq 'YES')
			{
				print $fh ":" . &URI::Escape::uri_escape($proxysettings{'UPSTREAM_PASSWORD'});
			}
		}
		elsif ($proxysettings{'FORWARD_USERNAME'} eq 'on') { print $fh " login=*:password"; }

		print $fh "\nalways_direct allow IPFire_ips\n";
		print $fh "never_direct  allow all\n\n";
	}
	if (($proxysettings{'ENABLE_FILTER'} eq 'on') || ($proxysettings{'ENABLE_UPDXLRATOR'} eq 'on'))
	{
		print $fh "url_rewrite_program /usr/sbin/redirect_wrapper\n";
		print $fh "url_rewrite_children ", &General::number_cpu_cores();
		print $fh " startup=", &General::number_cpu_cores();
		print $fh " idle=", &General::number_cpu_cores();
		print $fh " queue-size=", &General::number_cpu_cores() * 32, "\n\n";
	}

	# Include file with user defined settings.
	if (-e "/etc/squid/squid.conf.local") {
		print $fh "include /etc/squid/squid.conf.local\n";
	}
	&General::close_file($fh);
}

# -------------------------------------------------------------------

sub adduser
{
	my ($str_user, $str_pass, $str_group) = @_;
	my @groupmembers=();

	if ($str_pass eq 'lEaVeAlOnE')
	{
		@groupmembers = &General::read_file($userdb, { keep_newlines => 1 });
		foreach $line (@groupmembers) {	if ($line =~ /^\Q$str_user\E:/i) { $str_pass = substr($line,index($line,":")); } }

		# The user does not exist, so there is no password to keep
		return if ($str_pass eq 'lEaVeAlOnE');

		&deluser($str_user);
		&General::append_file($userdb, "$str_user$str_pass");
	} else {
		&deluser($str_user);
		&General::system("/usr/bin/htpasswd", "-bB", "-C 10", "$userdb", "$str_user", "$str_pass");
	}

	if ($str_group eq 'standard') {
		&General::append_file($stdgrp, "$str_user\n");
	} elsif ($str_group eq 'extended') {
		&General::append_file($extgrp, "$str_user\n");
	} elsif ($str_group eq 'disabled') {
		&General::append_file($disgrp, "$str_user\n");
	}

	return;
}

# -------------------------------------------------------------------

sub deluser
{
	my ($str_user) = @_;
	my $groupfile='';
	my @groupmembers=();
	my @templist=();

	foreach $groupfile ($stdgrp, $extgrp, $disgrp)
	{
		undef @templist;
		@groupmembers = &General::read_file($groupfile, { keep_newlines => 1 });
		foreach $line (@groupmembers) { if (!($line =~ /^\Q$str_user\E$/i)) { push(@templist, $line); } }
		&General::write_file($groupfile, @templist);
	}

	undef @templist;
	@groupmembers = &General::read_file($userdb, { keep_newlines => 1 });
	foreach $line (@groupmembers) { if (!($line =~ /^\Q$str_user\E:/i)) { push(@templist, $line); } }
	&General::write_file($userdb, @templist);

	return;
}

# -------------------------------------------------------------------

sub writecachemgr
{
	my @hosts = ();

	if (&Header::green_used()) {
		push(@hosts, "$netsettings{'GREEN_ADDRESS'}:$proxysettings{'PROXY_PORT'}\n");
	}

	&General::write_file("${General::swroot}/proxy/cachemgr.conf", @hosts, "localhost");
  return;
}

# -------------------------------------------------------------------
