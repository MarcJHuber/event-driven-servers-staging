#!/usr/bin/env perl
# $Id$
#
# mavis_tacplus_ldap.pl
# (C)2001-2020 Marc Huber <Marc.Huber@web.de>
# All rights reserved.
#
# TACACS+ backend for libmavis_external.so
# Authenticates/authorizes against LDAP, optionally supports password changes.
# Please use mavis_tacplus-ng_ldap.pl for tac_plus-ng.
#

=pod

Test input for authentication:
0 TACPLUS
4 $USER
8 $PASS
49 AUTH
=

printf "0 TACPLUS\n4 $USER\n8 $PASS\n49 AUTH\n=\n" | this_script.pl

Test input for password change:
0 TACPLUS
4 $USER
8 $PASS
49 CHPW
50 $NEWPASS
=

printf "0 TACPLUS\n4 $USER\n8 $PASS\n49 CHPW\n50 $NEWPASS\n=\n" | this_script.pl

#######

Environment variables:

LDAP_SERVER_TYPE
	One of: generic tacacs_schema microsoft
	Default: tacacs_schema

LDAP_HOSTS
	Space-separated list of LDAP URLs or IP addresses or hostnames
	Examples: "ldap01 ldap02", "ldaps://ads01:636 ldaps://ads02:636"

LDAP_SCOPE
	LDAP search scope (base, one, sub)
	Default: sub

LDAP_BASE
	Base DN of your LDAP server
	Example: "dc=example,dc=com"

LDAP_CONNECT_TIMEOUT
	Timeout for initital connect to remote LDAP server. Default: 5

LDAP_FILTER
	LDAP search filter
	Defaults depend on LDAP_SERVER_TYPE:
	- generic:			"(uid=%s)"
	- tacacs_schema:	"(&(uid=%s)(objectClass=tacacsAccount))"
	- microsoft:		"(&(objectclass=user)(sAMAccountName=%s))"

LDAP_FILTER_CHPW
	LDAP search filter for password changes
	Defaults depend on LDAP_SERVER_TYPE:
	- generic:			"(uid=%s)"
	- tacacs_schema:	"(&(uid=%s)(objectClass=tacacsAccount)(!(tacacsFlag=staticpasswd))"
	- microsoft:		"(&(objectclass=user)(sAMAccountName=%s))"

LDAP_USER
	User to use for LDAP bind if server doesn't permit anonymous searches.
	Default: unset

LDAP_PASSWD
	Password for LDAP_USER
	Default: unset

AD_GROUP_PREFIX
	An AD group starting with this prefix will be used for tacacs group membership.
	Default: tacacs

REQUIRE_AD_GROUP_PREFIX
	If set, user needs to be in one of the AD_GROUP_PREFIX groups.
	Default: unset

UNLIMIT_AD_GROUP_MEMBERSHIP
	If unset, the number of groups a user can be member of is limited to one.
	Default: unset

EXPAND_AD_GROUP_MEMBERSHIP
	If set, AD group memberships will be expanded.
	Default: unset

LDAP_SKIP_STARTTLS
	0: StartTLS on ldap:// URLs, before any bind. A server without
	   StartTLS or a failed StartTLS is a backend error.
	1: no StartTLS on ldap:// URLs; the binds send the passwords in
	   clear text, and a warning goes to stderr.
	ldaps:// URLs do not use StartTLS. USE_TLS is no longer needed,
	because StartTLS is the default.
	ldapi:// URLs (a local Unix socket) use no TLS and give no
	warning, also with LDAP_SKIP_STARTTLS=0.
	Default: 0

FLAG_CHPW
	Permit password changes via this backend. Except for
	LDAP_SERVER_TYPE=microsoft, the server must offer the password
	modify extended operation (RFC 3062) in its root DSE. Without it,
	a password change gets FAIL: "Password change is unsupported."
	Except for LDAP_SERVER_TYPE=microsoft, the backend changes a
	password only on the first server of LDAP_HOSTS, also with
	FLAG_CACHE_CONNECTION. It also does the other steps of the change
	on that server: the LDAP_FILTER_CHPW search, the bind with the old
	password and the attribute checks. If that server does not answer,
	the password change gets a backend error.
	If unset, and FLAG_AUTHORIZE_ONLY is also unset, the backend refuses
	a password change for a user that LDAP_FILTER_CHPW finds, with
	"Password change is not supported.".
	If LDAP_FILTER_CHPW does not find the user, the next module gets
	the password change, also without FLAG_CHPW and FLAG_AUTHORIZE_ONLY.
	With FLAG_AUTHORIZE_ONLY, the next module gets the password change,
	also with FLAG_CHPW. Before that, the backend reads the group and
	profile attributes and adds them to the request for the next
	module: with tacacs_schema, tacacsClient, tacacsMember and
	tacacsProfile (not memberOf); with another server type, only the
	memberOf groups, if the backend uses memberOf (FLAG_USE_MEMBEROF,
	the default for microsoft); else none. If a group check refuses
	the user, the change fails. It does not check shadowExpire and does
	not give it to the next module.
	Default: unset

FLAG_PWPOLICY
	Enforce a simplicistic password policy.
	Default: unset

FLAG_CACHE_CONNECTION
	Keep connection to LDAP server open.
	Default: unset

FLAG_FALLTHROUGH
	If LDAP search fails, try next module (if any).
	Default: unset

FLAG_USE_MEMBEROF
	Use the memberof attribute for determining group membership.
	Default: unset

FLAG_AUTHORIZE_ONLY
	Don't attempt to authenticate users.

TLS_OPTIONS
	Extra options for use with LDAPS or start_tls, in Perl hash syntax.
	See https://metacpan.org/pod/Net::LDAP for details.
	The server certificate is checked ("verify => 'require'") unless
	TLS_OPTIONS sets "verify": it must chain to a trusted CA and match
	the host name of the URL, or "sslserver => 'name'" if set.
	"cafile => '/path/to/ca.pem'" or
	"capath => '/path/to/dir'" names the CA instead of the CAs of the
	system; "verify => 'none'" turns the check off. An invalid value
	stops the back-end.
	Default: unset
	Example: "sslversion => 'tlsv1_2'"

########

Sample configuration:

	id = spawnd {
		listen = {
			port = 49
		}
		spawn = {
			instances min = 1
			instances max = 10
		}
		background = no
	}

	id = tac_plus {
		access log = /var/log/tacacs/%Y/%m/%d/access.log
		accounting log = /var/log/tacacs/%Y/%m/%d/acct.log

		mavis module = external {
			# # Optionally:
			# script out = {
			# 	if (undef($TACMEMBER) && $RESULT == ACK) set RESULT = NAK
			# }

			setenv LDAP_SERVER_TYPE = "microsoft"
			setenv LDAP_HOSTS = "ldaps://ads01:636 ldaps://ads02:636"
			setenv LDAP_BASE = "dc=example,dc=com"
			setenv LDAP_USER = tacacs@example.com
			setenv LDAP_PASSWD = Secret123
			setenv REQUIRE_AD_GROUP_PREFIX = 1
			setenv FLAG_CHPW = 1
			exec = /usr/local/lib/mavis/mavis_tacplus_ldap.pl
		}

		user backend = mavis	# query backend for users
		login backend = mavis	# authenticate login via backend
		pap backend = mavis		# authenticate PAP via backend

		host = world {
			address = ::/0
			prompt = "Welcome\n"
			key = cisco
		}

		host = helpdesklab {
				address = 192.168.34.16/28
		}

# A user will be in the "admin" group if he's member of the
# corresponding "tacacsadmin" ADS group. See $tacacsGroupPrefix
# and $require_tacacsGroupPrefix in the code.

		group = admin {
			default service = permit
			service = shell {
				default command = permit
				default attribute = permit
				set priv-lvl = 15
			}
		}

# A user will be in the "helpdesk" group if he's member of the
# corresponding "tacacshelpdesk" ADS group:

		group = helpdesk {
			default service = permit
			service = shell {
				default command = permit
				default attribute = permit
				set priv-lvl = 1
			}
			enable = deny
			member = admin@helpdesklab
		}
	}

=cut

use lib '/usr/local/lib/mavis/';

use strict;
use Mavis;

my $LDAP_SERVER_TYPE	= 'tacacs_schema';
my $LDAP_MASTER			= ['ldap01'];
my $LDAP_HOSTS			= ['ldap03', 'ldap04', 'ldap01', 'ldap02'];
my @LDAP_BIND			= ();
my $LDAP_BASE			= 'ou=staff,dc=example,dc=com';
my $LDAP_CONNECT_TIMEOUT = 5;
my $LDAP_SCOPE			= 'sub';
my $LDAP_FILTER			= '(uid=%s)';
my $LDAP_FILTER_CHPW	= '(uid=%s)';
my $skip_starttls		= 0;
my $flag_chpass			= undef;
my $flag_pwpolicy		= undef;
my $flag_cacheconn		= undef;
my $flag_fallthrough	= undef;
my $flag_use_memberof	= undef;
my $flag_authorize_only	= undef;
my %tls_options;

my $tacacsGroupPrefix	= 'tacacs';
my $require_tacacsGroupPrefix = undef;
my $unlimit_ad_group_membership = undef;
my $expand_ad_group_membership = undef;

$LDAP_SERVER_TYPE		= $ENV{'LDAP_SERVER_TYPE'} if exists $ENV{'LDAP_SERVER_TYPE'};
$flag_chpass			= $ENV{'FLAG_CHPW'} if exists $ENV{'FLAG_CHPW'};
$flag_pwpolicy			= $ENV{'FLAG_PWPOLICY'} if exists $ENV{'FLAG_PWPOLICY'};
$flag_cacheconn			= $ENV{'FLAG_CACHE_CONNECTION'} if exists $ENV{'FLAG_CACHE_CONNECTION'};
$flag_fallthrough		= $ENV{'FLAG_FALLTHROUGH'} if exists $ENV{'FLAG_FALLTHROUGH'};
$flag_use_memberof		= $ENV{'FLAG_USE_MEMBEROF'} if exists $ENV{'FLAG_USE_MEMBEROF'};
$flag_authorize_only	= $ENV{'FLAG_AUTHORIZE_ONLY'} if exists $ENV{'FLAG_AUTHORIZE_ONLY'};

print STDERR "Default server type is \'$LDAP_SERVER_TYPE\'. You probably need to change that to 'generic' or 'microsoft'.\n" unless exists $ENV{'LDAP_SERVER_TYPE'};

if ($LDAP_SERVER_TYPE eq 'tacacs_schema') {
	$LDAP_FILTER	= '(&(uid=%s)(objectClass=tacacsAccount))';
	$LDAP_FILTER_CHPW = '(&(uid=%s)(objectClass=tacacsAccount)(!(tacacsFlag=staticpasswd)))';
} elsif ($LDAP_SERVER_TYPE eq 'microsoft') {
	$LDAP_FILTER	= '(&(objectclass=user)(sAMAccountName=%s))';
	$LDAP_FILTER_CHPW = $LDAP_FILTER;
	$flag_use_memberof = 1;
} else {
	$LDAP_FILTER	= '(uid=%s)';
	$LDAP_FILTER_CHPW = $LDAP_FILTER;
}

# check the certificate of the server unless TLS_OPTIONS says otherwise, e.g. "verify => 'none'"
if (exists $ENV{'TLS_OPTIONS'}) {
	# no values in the messages (e.g. a key password), also not in a Perl warning
	my @list = do { local $SIG{__WARN__} = sub {}; eval $ENV{'TLS_OPTIONS'} };
	die "invalid TLS_OPTIONS: not a list of Perl key-value pairs\n" if $@ || @list % 2;
	# Remove all leading hyphens before validating options for Net::LDAP.
	while (my ($k, $v) = splice @list, 0, 2) {
		$k =~ s/^-+//;
		$tls_options{$k} = $v;
	}
}
$tls_options{'verify'} = 'require' unless exists $tls_options{'verify'};
# Net::LDAP takes an unknown verify value as 'none'
die "invalid TLS_OPTIONS: verify is not none, optional or require\n"
	unless defined $tls_options{'verify'} && $tls_options{'verify'} =~ /^(?:none|optional|require)\z/i;

# IO::Socket::SSL checks the name with the brackets of an IPv6 address in the URL: give it the address
sub tls_name($) {
	return $_[0] =~ m{^(?:\w+://)?\[([^\]]*)\]} ? (sslserver => $1) : ();
}

# Net::LDAP->new() for each URL until one answers; IO::Socket::SSL dies for a CA file it cannot read
sub ldap_connect {
	my ($hosts, @args) = @_;
	my $error = "no LDAP server";
	for my $url (ref $hosts ? @$hosts : ($hosts)) {
		my $ldap = eval { Net::LDAP->new($url, @args, tls_name($url), %tls_options) or do { $error = $@; undef } };
		return $ldap if $ldap;
		$error = $@ if $@;
	}
	chomp $error;
	print STDERR "no connection to the LDAP server: $error\n";
	return undef;
}

# StartTLS on $ldap: the error, or undef
sub start_tls_error($) {
	my ($ldap) = @_;
	my $mesg = eval { $ldap->start_tls(tls_name($ldap->host), %tls_options) };
	return $@ =~ s/\n\z//r unless $mesg;
	return $mesg->code ? $mesg->error : undef;
}

if (exists $ENV{'LDAP_HOSTS'}) {
	$LDAP_HOSTS	= [];
	for my $h (split /\s+/, $ENV{'LDAP_HOSTS'}) {
		push @$LDAP_HOSTS, $h;
	}
	$LDAP_MASTER = @$LDAP_HOSTS[0];
}

$LDAP_SCOPE			= $ENV{'LDAP_SCOPE'} if exists $ENV{'LDAP_SCOPE'};
$LDAP_BASE			= $ENV{'LDAP_BASE'} if exists $ENV{'LDAP_BASE'};
$LDAP_FILTER		= $ENV{'LDAP_FILTER'} if exists $ENV{'LDAP_FILTER'};
$LDAP_FILTER_CHPW	= $ENV{'LDAP_FILTER_CHPW'} if exists $ENV{'LDAP_FILTER_CHPW'};
$LDAP_CONNECT_TIMEOUT	= $ENV{'LDAP_CONNECT_TIMEOUT'} if exists $ENV{'LDAP_CONNECT_TIMEOUT'};
@LDAP_BIND			= ($ENV{'LDAP_USER'}, password => $ENV{'LDAP_PASSWD'}) if (exists $ENV{'LDAP_USER'} && exists $ENV{'LDAP_PASSWD'});
$flag_use_memberof		= $ENV{'USE_MEMBEROF'} if exists $ENV{'USE_MEMBEROF'};
if (exists $ENV{'LDAP_SKIP_STARTTLS'}) {
	die "invalid LDAP_SKIP_STARTTLS: '$ENV{'LDAP_SKIP_STARTTLS'}' (0 or 1)\n" unless $ENV{'LDAP_SKIP_STARTTLS'} =~ /^[01]\z/;
	$skip_starttls = $ENV{'LDAP_SKIP_STARTTLS'};
}
$tacacsGroupPrefix	= $ENV{'TACACS_GROUP_PREFIX'} if exists $ENV{'TACACS_GROUP_PREFIX'};
$tacacsGroupPrefix	= $ENV{'TACACS_AD_GROUP_PREFIX'} if exists $ENV{'TACACS_AD_GROUP_PREFIX'};
$tacacsGroupPrefix	= $ENV{'AD_GROUP_PREFIX'} if exists $ENV{'AD_GROUP_PREFIX'};
$require_tacacsGroupPrefix = $ENV{'REQUIRE_TACACS_GROUP_PREFIX'} if exists $ENV{'REQUIRE_TACACS_GROUP_PREFIX'};
$require_tacacsGroupPrefix = $ENV{'REQUIRE_TACACS_AD_GROUP_PREFIX'} if exists $ENV{'REQUIRE_TACACS_AD_GROUP_PREFIX'};
$require_tacacsGroupPrefix = $ENV{'REQUIRE_AD_GROUP_PREFIX'} if exists $ENV{'REQUIRE_AD_GROUP_PREFIX'};
$unlimit_ad_group_membership = $ENV{'UNLIMIT_AD_GROUP_MEMBERSHIP'} if exists $ENV{'UNLIMIT_AD_GROUP_MEMBERSHIP'};
$expand_ad_group_membership = $ENV{'EXPAND_AD_GROUP_MEMBERSHIP'} if exists $ENV{'EXPAND_AD_GROUP_MEMBERSHIP'};

unless (defined $flag_use_memberof) {
	foreach my $v ('TACACS_GROUP_PREFIX', 'REQUIRE_TACACS_GROUP_PREFIX', 'UNLIMIT_AD_GROUP_MEMBERSHIP',
				   'EXPAND_AD_GROUP_MEMBERSHIP', 'TACACS_AD_GROUP_PREFIX', 'REQUIRE_TACACS_AD_GROUP_PREFIX',
				   'AD_GROUP_PREFIX', 'REQUIRE_AD_GROUP_PREFIX') {
		printf STDERR "Warning: Environment variable $v will be ignored.\n" if exists $ENV{$v};
	}
}

die "LDAP_HOSTS not defined" unless exists $ENV{'LDAP_HOSTS'};

use Net::LDAP qw(LDAP_INVALID_CREDENTIALS LDAP_CONSTRAINT_VIOLATION LDAP_INSUFFICIENT_ACCESS);
use Net::LDAP::Util qw(escape_filter_value);
use Net::LDAP::Constant qw(LDAP_EXTENSION_PASSWORD_MODIFY);
use Net::LDAP::Extension::SetPassword;
use Net::LDAP::Util qw(escape_filter_value);

if (defined($flag_chpass) && $LDAP_SERVER_TYPE eq 'microsoft') {
	if (eval("require Encode")) {
		import Encode;
	} else {
		$flag_chpass = undef;
		print STDERR "Warning: Encode.pm not found, disabling AD password change functionality.\n";
	}
}

if ((!$skip_starttls || ($ENV{'LDAP_HOSTS'} =~ /ldaps:/))
    && !eval("require IO::Socket::SSL")){
		print STDERR "Warning: IO::Socket::SSL.pm not found. Neither StartTLS nor LDAPS connections will work.\n";
}

if ($skip_starttls && defined($flag_chpass) && $ENV{'LDAP_HOSTS'} !~ /ldaps:/ && $LDAP_SERVER_TYPE eq 'microsoft') {
	print STDERR "Warning: AD password changes require LDAPS.\n";
}

$| = 1;

my ($in);
my $has_extension_password_modify = undef;

$/ = "\n=\n";

my $ldap = undef;

my @V;

# StartTLS on an ldap:// connection, before any bind
sub starttls() {
	return 1 unless $ldap->scheme eq 'ldap';
	if ($skip_starttls) {
		print STDERR "the connection to the LDAP server has no TLS: the binds send the passwords in clear text\n";
		return 1;
	}
	my $error = start_tls_error($ldap);
	return 1 unless defined $error;
	print STDERR "StartTLS: $error\n";
	return 0;
}

# the values go after the values of an earlier module; a refused value (LF) refuses the whole list
sub add_list($$@) {
	my ($i, $attribute, @values) = @_;
	my $q = quote_list($attribute, $V[AV_A_USER], @values);
	$V[$i] = (defined $V[$i] && length $V[$i] && $q ne "\n") ? "$V[$i],$q" : $q if defined $q;
}

sub get_memberof($) {
	my $mesg = $ldap->search(base => $_[0], scope=>'base', filter=>'(objectclass=*)', attrs=>['memberOf']);
	if ($mesg->code){
		$V[AV_A_USER_RESPONSE] = $mesg->error . " (" . __LINE__ . ")";
		goto fatal;
	}
	my $entry = $mesg->entry(0);
	return $entry->get_value('memberOf', asref => 1) if $entry;
	return [ ];
}

sub expand_memberof_sub($$);

sub expand_memberof_sub($$) {
	my ($a, $H) = @_;
	foreach my $m(@$a) {
		unless (exists $H->{$m}) {
			$H->{$m} = 1;
			my $g = get_memberof($m);
			expand_memberof_sub($g, $H);
		}
	}
}

sub expand_memberof($) {
	my %H;
	expand_memberof_sub($_[0], \%H);
	my @res = sort keys %H;
	return \@res;
}

while ($in = <>) {
	my ($a, $result);

	@V = ();
	$result = MAVIS_DEFERRED;

	chomp $in;

	foreach $a (split (/\n/, $in)) {
		next unless $a =~ /^(\d+) (.*)$/;
		$V[$1] = $2;
	}

	if (defined $V[AV_A_TYPE] && $V[AV_A_TYPE] ne AV_V_TYPE_TACPLUS) {
		$result = MAVIS_DOWN;
		goto bye;
	}
	if (!defined $V[AV_A_USER]){
		$V[AV_A_USER_RESPONSE] = "User not set.";
		goto fail;
	}
	if ($V[AV_A_USER] =~ /\(|\)|,|\||&|=|\*/){
		# a user name that this module cannot look up: the next module, if any, decides
		goto down;
	}
	if ($V[AV_A_TACTYPE] eq AV_V_TACTYPE_AUTH && !defined $V[AV_A_PASSWORD]){
		$V[AV_A_USER_RESPONSE] = "Password not set.";
		goto fail;
	}
	if ($V[AV_A_TACTYPE] eq AV_V_TACTYPE_CHPW && (!defined $V[AV_A_PASSWORD]||!defined $V[AV_A_PASSWORD_NEW])){
		$V[AV_A_USER_RESPONSE] = "Old or new password not set";
		goto fail;
	}
	# Net::LDAP refuses a bind with an empty password (an anonymous bind): a wrong password, not a backend error
	if (!defined($flag_authorize_only) && ($V[AV_A_TACTYPE] eq AV_V_TACTYPE_AUTH || $V[AV_A_TACTYPE] eq AV_V_TACTYPE_CHPW)
	    && $V[AV_A_PASSWORD] eq '') {
		$V[AV_A_USER_RESPONSE] = "Password not set.";
		goto fail;
	}
	# an empty new password: the password modify operation would let the server choose one (RFC 3062)
	if (!defined($flag_authorize_only) && $V[AV_A_TACTYPE] eq AV_V_TACTYPE_CHPW && $V[AV_A_PASSWORD_NEW] eq '') {
		$V[AV_A_USER_RESPONSE] = "New password not set.";
		goto fail;
	}

	# the password change of a non-AD server runs on LDAP_MASTER: the LDAP_FILTER_CHPW search runs there too
	my $on_master = $V[AV_A_TACTYPE] eq AV_V_TACTYPE_CHPW && defined($flag_chpass) && !defined($flag_authorize_only)
		&& $LDAP_SERVER_TYPE ne 'microsoft';

	if ($ldap) {
		# Cached LDAP connection still available?
		my $sock = $ldap->socket();
		if ($sock && $on_master && $ldap->uri ne $LDAP_MASTER) {
			# a cached connection to another server
			$ldap->unbind;
			$ldap->disconnect;
			$ldap = undef;
		} elsif ($sock) {
			my ($rin, $ein) = (0, 0);
			vec($rin, fileno($sock), 1) = 1;
			vec($ein, fileno($sock), 1) = 1;
			if (0 < select($rin, undef, $ein, 0)) {
				$ldap->unbind;
				$ldap->disconnect;
				$ldap = undef;
			}
		} else {
			$ldap->unbind;
			$ldap->disconnect;
			$ldap = undef;
		}
	}

	my $retry;
	$retry = $ldap ? 1 : undef;

  retry_once:

	unless ($ldap) {
		$ldap = ldap_connect($on_master ? $LDAP_MASTER : $LDAP_HOSTS, timeout=>$LDAP_CONNECT_TIMEOUT);
		unless ($ldap) {
			$V[AV_A_USER_RESPONSE] = "No answer from LDAP backend.";
			goto fatal;
		}
		unless (starttls()) {
			$V[AV_A_USER_RESPONSE] = "TLS negotiation failed.";
			goto fatal;
		}
	}
	my $authdn = undef;
	my $chpw;
	my $mesg = $ldap->bind(@LDAP_BIND);
	if ($mesg->code && defined($retry)) {
		$retry = undef;
		$ldap->unbind;
		$ldap->disconnect;
		$ldap = undef;
		goto retry_once;
	}
	if ($mesg->code){
		$V[AV_A_USER_RESPONSE] = $mesg->error . " (" . __LINE__ . ")";
		goto fatal;
	}

	$mesg = $ldap->search(base => $LDAP_BASE,
						  filter => sprintf ($V[AV_A_TACTYPE] eq AV_V_TACTYPE_CHPW ? $LDAP_FILTER_CHPW
																				   : $LDAP_FILTER,
											 escape_filter_value($V[AV_A_USER])),
						  scope => $LDAP_SCOPE, attrs => ['1.1']);
	if ($mesg->code){
		goto down if defined($flag_fallthrough);
		$V[AV_A_USER_RESPONSE] = $mesg->error . " (" . __LINE__ . ")";
		goto fatal;
	}
	foreach my $entry ($mesg->entries){
		$authdn = $entry->dn if (!defined $authdn) || (length $entry->dn < length $authdn);
	}
	if ($authdn){
		if (defined($flag_authorize_only)){
			# skip authentication code
		} elsif ($V[AV_A_TACTYPE] eq AV_V_TACTYPE_AUTH){
			$mesg =  $ldap->bind($authdn, password => $V[AV_A_PASSWORD]);
			if ($mesg->code) {
				$V[AV_A_USER_RESPONSE] = $mesg->error . " (" . __LINE__ . ")";
				goto fail if ($mesg->code == LDAP_INVALID_CREDENTIALS || $mesg->code == LDAP_CONSTRAINT_VIOLATION);
				goto fatal;
			}
		} elsif ($V[AV_A_TACTYPE] eq AV_V_TACTYPE_CHPW){
			unless (defined($flag_chpass)) {
				$V[AV_A_USER_RESPONSE] = "Password change is not supported.";
				goto fail;
			}
			if (defined($flag_pwpolicy)) {
				# Reject passwords that are obviously too weak:
				if ($V[AV_A_PASSWORD_NEW] =~ /^.?.?.?.?.?.?.?$/ || $V[AV_A_PASSWORD_NEW] !~ /\d/
				|| $V[AV_A_PASSWORD_NEW] !~ /[a-z]+/ || $V[AV_A_PASSWORD_NEW] !~ /[A-Z]+/){
					$V[AV_A_USER_RESPONSE] =
						"Password must consist of at least 8 characters, ".
						"include an uppercase letter, a lowercase letter ".
						"and a digit.";
					goto fail;
				}
			}

			if ($LDAP_SERVER_TYPE eq 'microsoft') {
				# AD Password change code based on
				#  http://www.letu.edu/people/markroedel/netcccu/activedirectorypasswordchanges.htm
				#  http://search.cpan.org/~gbarr/perl-ldap/lib/Net/LDAP/FAQ.pod#..._in_MS_Active_Directory_?

				$mesg =  $ldap->bind($authdn, password => $V[AV_A_PASSWORD]);

				# from robert.dahlem@gmail.com:
				if ($#LDAP_BIND > -1 && $mesg->code == LDAP_INVALID_CREDENTIALS) {
					# typical answer from Windows Server 2008 R2:
					#	"80090308: LdapErr: DSID-0C0903A9, comment: AcceptSecurityContext error, data 773, v1db1"
					# error values from http://support.microsoft.com/kb/155012
					my $ERROR_PASSWORD_EXPIRED="532";
					my $ERROR_PASSWORD_MUST_CHANGE="773";
					my $m=$mesg->error . " (" . __LINE__ . ")";
					$m =~ s/.*DSID-0C0903A9.*, data ([0-9A-Fa-f]+),.*/$1/;
					if($m eq $ERROR_PASSWORD_MUST_CHANGE || $m eq $ERROR_PASSWORD_EXPIRED) {
						$m = $ldap->bind(@LDAP_BIND);
						$mesg = $m unless $m->code;
					}
				}

				if ($mesg->code) {
					$V[AV_A_USER_RESPONSE] = $mesg->error . " (" . __LINE__ . ")";
					goto fail if ($mesg->code == LDAP_INVALID_CREDENTIALS || $mesg->code == LDAP_CONSTRAINT_VIOLATION);
					goto fatal;
				}
			} else {
				# $ldap is a connection to LDAP_MASTER ($on_master)
				$mesg =  $ldap->bind($authdn, password => $V[AV_A_PASSWORD]);
				if ($mesg->code) {
					$V[AV_A_USER_RESPONSE] = $mesg->error . " (" . __LINE__ . ")";
					goto fail if ($mesg->code == LDAP_INVALID_CREDENTIALS || $mesg->code == LDAP_CONSTRAINT_VIOLATION);
					goto fatal;
				}

				unless (defined $has_extension_password_modify) {
					my $root_dse = $ldap->root_dse;
					# without the root DSE try the extension: the server refuses it if it does not have it
					$has_extension_password_modify =
						$root_dse ? $root_dse->supported_extension(LDAP_EXTENSION_PASSWORD_MODIFY) : 1;
				}

				unless ($has_extension_password_modify) {
					$V[AV_A_USER_RESPONSE] = "Password change is unsupported.";
					goto fail;
				}
			}
			# the old password is correct; the change waits for the checks below
			$chpw = 1;
		}

		$V[AV_A_DN] = $authdn;

		$mesg = $ldap->search(base => $authdn, scope=>'base', filter=>'(objectclass=*)', attrs=>['shadowExpire','tacacsClient','tacacsMember','tacacsProfile','memberOf']);
		# for example after an OpenLDAP ppolicy reset: the user can change the password, but not read the checks
		if ($chpw && $mesg->code == LDAP_INSUFFICIENT_ACCESS) {
			$V[AV_A_USER_RESPONSE] = "Password change is not possible: the server does not let the user read the account.";
			goto fail;
		}
		if ($mesg->code){
			$V[AV_A_USER_RESPONSE] = $mesg->error . " (" . __LINE__ . ")";
			goto fatal;
		}

		my $entry = $mesg->entry(0);
		# a password change needs the checks below
		if ($chpw && !$entry) {
			$V[AV_A_USER_RESPONSE] = "No attributes for $authdn (" . __LINE__ . ")";
			goto fatal;
		}

		if ($LDAP_SERVER_TYPE eq 'tacacs_schema') {
			my $val;
			if (!defined($flag_authorize_only)) {
				$val = $entry->get_value('shadowExpire');
				if ($val && $val > -1 && $val * 86400 < time){
					$V[AV_A_USER_RESPONSE] = "Password has expired.";
					goto fail;
				}
			}

			$val = $entry->get_value('tacacsClient', asref => 1);
			# no quotes: tac_plus reads a "deny" or "permit" before the address only outside quotes
			$V[AV_A_TACCLIENT] = join(',', @$val) if $val;

			$val = $entry->get_value('tacacsMember', asref => 1);
			$V[AV_A_TACMEMBER] = quote_list('TACMEMBER', $V[AV_A_USER], @$val) if $val;

			$val = $entry->get_value('tacacsProfile', asref => 1);
			$V[AV_A_TACPROFILE] = join('_X#x_', @$val) if $val;
			if (defined $V[AV_A_TACPROFILE]) {
				$V[AV_A_TACPROFILE] =~ s/}\s*_X#x_\s*{/ /sg;
			}
		} elsif (defined $flag_use_memberof) {
			my $val = $entry->get_value('memberof', asref => 1);
			if ($#{$val} > -1) {
				$val = expand_memberof($val)
					if defined $expand_ad_group_membership;
				my ($m, @M);
				my @MO = sort grep { /^CN=$tacacsGroupPrefix[^,]*,/i } @$val;
				foreach $m (@MO) {
					my $m2 = "$m";
					$m2 =~ s/^CN=$tacacsGroupPrefix([^,]*),.*$/$1/i;
					if ($m2) {
						push @M, $m2;
						last unless defined($unlimit_ad_group_membership);
					}
				}
				add_list(AV_A_TACMEMBER, 'TACMEMBER', @M);
				add_list(AV_A_MEMBEROF, 'MEMBEROF', @MO);
			}
			if (defined ($require_tacacsGroupPrefix) && !defined($V[AV_A_TACMEMBER])){
				goto fail;
			}
		}
		# a group that the list cannot carry: the answer fails, also with FLAG_AUTHORIZE_ONLY
		goto fail if grep { defined && $_ eq "\n" } @V[AV_A_TACMEMBER, AV_A_MEMBEROF];

		if (defined($flag_authorize_only) && $V[AV_A_TACTYPE] ne AV_V_TACTYPE_INFO){
			# Attributes are set, continue with next module for authentication.
			goto down;
		} else {
			my $val = $entry->get_value('shadowExpire');
			if ($val && $val > -1 && $val * 86400 < time){
				$V[AV_A_USER_RESPONSE] = "Password has expired.";
				goto fail;
			}
			if ($chpw) {
				if ($LDAP_SERVER_TYPE eq 'microsoft') {
					my $opass = Encode::encode("UTF-16LE", '"' . $V[AV_A_PASSWORD] . '"');
					my $npass = Encode::encode("UTF-16LE", '"' . $V[AV_A_PASSWORD_NEW] . '"');
					$mesg = $ldap->modify($authdn, changes => [ delete => [ unicodePwd => $opass ], add => [ unicodePwd => $npass ] ]);
				} else {
					$mesg = $ldap->set_password(oldpasswd => $V[AV_A_PASSWORD], newpasswd => $V[AV_A_PASSWORD_NEW]);
				}
				if ($mesg->code){
					if ($mesg->error =~ /CONSTRAINT_ATT_TYPE/s) {
						$V[AV_A_USER_RESPONSE] = "Password change rejected by policy.";
					} else {
						$V[AV_A_USER_RESPONSE] = $mesg->error;
					}
					print STDERR "chpw for ", $authdn, ": ", $mesg->error, " (" , __LINE__ , ")", "\n";
					# the server refuses the new password (a password policy): a client error
					goto fail if $mesg->code == LDAP_CONSTRAINT_VIOLATION || $mesg->code == LDAP_INSUFFICIENT_ACCESS;
					goto fatal;
				}
				$V[AV_A_USER_RESPONSE] = "Password change was successful.";
			}
			# this module does not check CHAP, MS-CHAP or MFA: the next module, if any, does; the result stays
			goto pass unless grep { $_ eq $V[AV_A_TACTYPE] }
				(AV_V_TACTYPE_AUTH, AV_V_TACTYPE_CHPW, AV_V_TACTYPE_INFO, AV_V_TACTYPE_CHAL);
			$V[AV_A_RESULT] = AV_V_RESULT_OK;
			# the directory checks each password: the daemon must not keep a hash of it
			$V[AV_A_PASSWORD_ONESHOT] = "1" if grep { $_ eq $V[AV_A_TACTYPE] } (AV_V_TACTYPE_AUTH, AV_V_TACTYPE_CHPW);
		}
	} else {
		goto down;
	}
	$result = MAVIS_FINAL;
	goto bye;

fail:
	$V[AV_A_RESULT] = AV_V_RESULT_FAIL;
	$result = MAVIS_FINAL;
	goto bye;

down:
	$V[AV_A_RESULT] = AV_V_RESULT_NOTFOUND;
pass:
	$result = MAVIS_DOWN;
	goto bye;

fatal:
	$result = MAVIS_FINAL;
	$V[AV_A_RESULT] = AV_V_RESULT_ERROR;
	if (defined $ldap) {
		$ldap->unbind;
		$ldap->disconnect;
		$ldap = undef;
	}

bye:
	if (!defined($flag_cacheconn) && defined($ldap)) {
		$ldap->unbind;
		$ldap->disconnect;
		$ldap = undef;
	}
	my ($out) = "";
	for (my $i = 0; $i <= $#V; $i++) {
		if (defined $V[$i]) {
			$V[$i] =~ tr/\n/\r/;
			$V[$i] =~ s/\0//g;
			$out .= sprintf ("%d %s\n", $i, $V[$i]);
		}
	}
	$out .= sprintf ("=%d\n", $result);
	print $out;
}

# vim: ts=4
