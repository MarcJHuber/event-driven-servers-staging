#!/usr/bin/env perl
# $Id$
#
# mavis_tacplus-ng_ldap2.pl
# (C)2001-2023 Marc Huber <Marc.Huber@web.de>
# All rights reserved.
#
# TACACS+ backend for libmavis_external.so
# Authenticates/authorizes against LDAP, optionally supports password changes.
# Suitable for tac_plus-ng only.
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

LDAP_HOSTS
	Space-separated list of LDAP URLs or IP addresses or hostnames
	Examples: "ldap01 ldap02", "ldaps://ads01:636 ldaps://ads02:636"

LDAP_SCOPE
	LDAP search scope (base, one, sub) for users
	Default: sub

LDAP_SCOPE_GROUP
	LDAP search scope (base, one, sub) for groups
	Default: sub

LDAP_SCOPE_POSIXGROUP
	LDAP search scope (base, one, sub) for POSIX groups
	Default: sub

LDAP_BASE
	Base user search DN of your LDAP server
	Example: "dc=example,dc=com"

LDAP_BASE_GROUP
	Base groupe search DN of your LDAP server, defaults to LDAP_BASE
	Example: "dc=example,dc=com"

LDAP_CONNECT_TIMEOUT
	Timeout for initial connect to remote LDAP server. Default: 1 (second)

LDAP_FILTER
	LDAP search filter
	Defaults depend on LDAP_SERVER_TYPE:
	- generic:	"(&(objectclass=posixaccount)(uid=%s))"
	- microsoft:	"(&(objectclass=user)(sAMAccountName=%s))"

LDAP_FILTER_GROUP
	LDAP group search filter
	Default: "(&(objectclass=groupOfNames)(member=%s))"

LDAP_USER
	User to use for LDAP bind if server doesn't permit anonymous searches.
	Default: unset

LDAP_PASSWD
	Password for LDAP_USER
	Default: unset

LDAP_MEMBEROF_REGEX
	Regular expression to derive group names from memberOf
	Default: "^cn=([^,]+),.*"

LDAP_MEMBEROF_FILTER
	Regular expression to limit memberOf lookups.
	Default: unset

LDAP_TACMEMBER
	LDAP attribute with more group names of the user, for TACMEMBER.
	Default: "tacMember"

LDAP_TACMEMBER_MAP_OU
	Map organizational units from user DN to group membership.
	Default: unset

LDAP_SKIP_STARTTLS
	0: StartTLS on ldap:// URLs, before any bind. A server without
	   StartTLS or a failed StartTLS is a backend error.
	1: no StartTLS on ldap:// URLs; the binds send the passwords in
	   clear text, and a warning goes to stderr.
	ldaps:// URLs do not use StartTLS. USE_STARTTLS is no longer
	needed, because StartTLS is the default.
	ldapi:// URLs (a local Unix socket) use no TLS and give no
	warning, also with LDAP_SKIP_STARTTLS=0.
	Default: 0

FLAG_FALLTHROUGH
	If LDAP search fails, try next module (if any). Deprecated.
	Default: unset

FLAG_AUTHORIZE_ONLY
	Look up users and groups in LDAP. Complete INFO requests and pass other requests
	with their LDAP attributes to the next MAVIS module without checking or changing passwords.
	Default: unset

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

LDAP_NESTED_GROUP_DEPTH
	Limit nested group lookups to the given value. Unlimited if unset.
	Example: 2

LDAP_SKIP_MEMBEROF
LDAP_SKIP_POSIXGROUP
LDAP_SKIP_GROUPOFNAMES
	0: never skip the corresponding LDAP group lookups
	1: always skip
	Default: unset

=cut

use lib '/usr/local/lib/mavis/';

use strict;
use Mavis;

my $LDAP_SERVER_TYPE;
my @LDAP_BIND;
my $LDAP_FILTER;
my $LDAP_FILTER_GROUP 		= "(&(objectclass=groupOfNames)(member=%s))";
my $LDAP_HOSTS			= ['ldaps://localhost'];
my $LDAP_BASE			= 'dc=example,dc=com';
my $LDAP_BASE_GROUP		= undef;
my $LDAP_BASE_POSIXGROUP	= undef;
my $LDAP_CONNECT_TIMEOUT 	= 1;
my $LDAP_SCOPE			= 'sub';
my $LDAP_SCOPE_GROUP		= 'sub';
my $LDAP_SCOPE_POSIXGROUP	= 'sub';
my $LDAP_MEMBEROF_REGEX 	= "^cn=([^,]+),.*";
my $LDAP_MEMBEROF_FILTER 	= undef;
my $LDAP_TACMEMBER		= "tacMember";
my $LDAP_TACMEMBER_MAP_OU	= undef;
my $LDAP_NESTED_GROUP_DEPTH	= undef;
my $LDAP_SKIP_MEMBEROF		= undef;
my $LDAP_SKIP_POSIXGROUP	= undef;
my $LDAP_SKIP_GROUPOFNAMES	= undef;
my $skip_starttls		= 0;
my $flag_authorize_only		= exists $ENV{'FLAG_AUTHORIZE_ONLY'};
my %tls_options;
my $LDAP_DEBUG_TIME		= undef;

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
# an empty sslserver is not set: IO::Socket::SSL takes it so on ldaps://, StartTLS then checks no name
delete $tls_options{'sslserver'} unless defined $tls_options{'sslserver'} && length $tls_options{'sslserver'};
# Net::LDAP takes an unknown verify value as 'none'
die "invalid TLS_OPTIONS: verify is not none, optional or require\n"
	unless defined $tls_options{'verify'} && $tls_options{'verify'} =~ /^(?:none|optional|require)\z/i;

# IO::Socket::SSL checks the name with the brackets of an IPv6 address in the URL: give it the address
sub tls_name($) {
	return $_[0] =~ m{^(?:\w+://)?\[([^\]]*)\]} ? (sslserver => $1) : ();
}

# Net::LDAP->new() for each URL until one answers, @args before TLS_OPTIONS; IO::Socket::SSL dies for a CA file it
# cannot read
sub ldap_connect {
	my ($hosts, @args) = @_;
	my $error = "no LDAP server";
	for my $url (ref $hosts ? @$hosts : ($hosts)) {
		my $ldap = eval { Net::LDAP->new($url, tls_name($url), %tls_options, @args) or do { $error = $@; undef } };
		return $ldap if $ldap;
		$error = $@ if $@;
	}
	chomp $error;
	print STDERR "no connection to the LDAP server: $error\n";
	return undef;
}

# StartTLS on $ldap: the error, or undef; @name: sslserver for the certificate check, before TLS_OPTIONS
sub start_tls_error($@) {
	my ($ldap, @name) = @_;
	my $mesg = eval { $ldap->start_tls(tls_name($ldap->host), %tls_options, @name) };
	return $@ =~ s/\n\z//r unless $mesg;
	return $mesg->code ? $mesg->error : undef;
}

@$LDAP_HOSTS		= split /\s+/, $ENV{'LDAP_HOSTS'} if exists $ENV{'LDAP_HOSTS'};
$LDAP_SCOPE		= $ENV{'LDAP_SCOPE'} if exists $ENV{'LDAP_SCOPE'};
$LDAP_BASE		= $ENV{'LDAP_BASE'} if exists $ENV{'LDAP_BASE'};
$LDAP_SCOPE_GROUP	= $LDAP_SCOPE;
$LDAP_BASE_GROUP	= $LDAP_BASE;
$LDAP_BASE_POSIXGROUP	= $LDAP_BASE;
$LDAP_SCOPE_GROUP	= $ENV{'LDAP_SCOPE_GROUP'} if exists $ENV{'LDAP_SCOPE_GROUP'};
$LDAP_SCOPE_POSIXGROUP	= $ENV{'LDAP_SCOPE_POSIXGROUP'} if exists $ENV{'LDAP_SCOPE_POSIXGROUP'};
$LDAP_FILTER_GROUP	= $ENV{'LDAP_FILTER_GROUP'} if exists $ENV{'LDAP_FILTER_GROUP'};
$LDAP_BASE_GROUP	= $ENV{'LDAP_BASE_GROUP'} if exists $ENV{'LDAP_BASE_GROUP'};
$LDAP_BASE_POSIXGROUP	= $ENV{'LDAP_BASE_POSIXGROUP'} if exists $ENV{'LDAP_BASE_POSIXGROUP'};
$LDAP_FILTER		= $ENV{'LDAP_FILTER'} if exists $ENV{'LDAP_FILTER'};
$LDAP_CONNECT_TIMEOUT	= $ENV{'LDAP_CONNECT_TIMEOUT'} if exists $ENV{'LDAP_CONNECT_TIMEOUT'};
@LDAP_BIND		= ($ENV{'LDAP_USER'}, password => $ENV{'LDAP_PASSWD'}) if (exists $ENV{'LDAP_USER'} && exists $ENV{'LDAP_PASSWD'});
if (exists $ENV{'LDAP_SKIP_STARTTLS'}) {
	die "invalid LDAP_SKIP_STARTTLS: '$ENV{'LDAP_SKIP_STARTTLS'}' (0 or 1)\n" unless $ENV{'LDAP_SKIP_STARTTLS'} =~ /^[01]\z/;
	$skip_starttls = $ENV{'LDAP_SKIP_STARTTLS'};
}
$LDAP_MEMBEROF_REGEX	= $ENV{'LDAP_MEMBEROF_REGEX'} if exists $ENV{'LDAP_MEMBEROF_REGEX'};
$LDAP_MEMBEROF_FILTER	= $ENV{'LDAP_MEMBEROF_FILTER'} if exists $ENV{'LDAP_MEMBEROF_FILTER'};
$LDAP_TACMEMBER		= $ENV{'LDAP_TACMEMBER'} if exists $ENV{'LDAP_TACMEMBER'};
$LDAP_TACMEMBER_MAP_OU	= $ENV{'LDAP_TACMEMBER_MAP_OU'} if exists $ENV{'LDAP_TACMEMBER_MAP_OU'};
$LDAP_NESTED_GROUP_DEPTH	= $ENV{'LDAP_NESTED_GROUP_DEPTH'} if exists $ENV{'LDAP_NESTED_GROUP_DEPTH'};

$LDAP_SKIP_MEMBEROF	= $ENV{'LDAP_SKIP_MEMBEROF'} if exists $ENV{'LDAP_SKIP_MEMBEROF'};
$LDAP_SKIP_POSIXGROUP	= $ENV{'LDAP_SKIP_POSIXGROUP'} if exists $ENV{'LDAP_SKIP_POSIXGROUP'};

$LDAP_SKIP_GROUPOFNAMES	= $ENV{'LDAP_SKIP_GROUPOFNAMES'} if exists $ENV{'LDAP_SKIP_GROUPOFNAMES'};
$LDAP_DEBUG_TIME	= $ENV{'LDAP_DEBUG_TIME'} if exists $ENV{'LDAP_DEBUG_TIME'};

# IO::Socket::SSL counts the handshake timeout in whole seconds; this must come before it loads
{ package IO::Socket::SSL; use Time::HiRes qw(time); }
use Net::LDAP qw(LDAP_INVALID_CREDENTIALS LDAP_CONSTRAINT_VIOLATION LDAP_SIZELIMIT_EXCEEDED LDAP_NO_SUCH_OBJECT);
use Net::LDAP::Constant qw(LDAP_EXTENSION_PASSWORD_MODIFY LDAP_CAP_ACTIVE_DIRECTORY);
use Net::LDAP::Extension::SetPassword;
use Net::LDAP::Extra qw(AD);
use Net::LDAP::Util qw(escape_filter_value);
use IO::Socket::SSL;
use Time::Local 'timegm';
use Time::HiRes qw(gettimeofday tv_interval);
use Socket qw(SOL_SOCKET SO_KEEPALIVE);

$| = 1;

my $in;
my $has_extension_password_modify;

$/ = "\n=\n";

my $ldap = undef;
my $user_ldap = undef;

my @V;

# an error of a group search or of the bind before them: the answer has no groups, also not the GIDS of the posixGroup
# lookup, and no list (a value that a reader refuses must not change it to FAIL), as in ldapmavis-mt
sub group_search_error() {
	@V[AV_A_GIDS, AV_A_TACMEMBER, AV_A_MEMBEROF, AV_A_SSHKEY, AV_A_SSHKEYHASH, AV_A_SSHKEYID] = ();
	goto fatal;
}

# A group search without a complete result. A fault in the data of one user (a size limit, missing: a memberOf
# value of a group that the server does not have) fails the answer: a backend error lets the fallback users log in.
sub check_group_search($$) {
	my ($mesg, $missing) = @_;
	my $code = $mesg->code;
	# a continuation reference: entries of another server, which the back-end does not follow
	if ((!$code || $code == LDAP_SIZELIMIT_EXCEEDED) && $mesg->references) {
		$V[AV_A_USER_RESPONSE] = "group search: continuation reference (" . (caller)[2] . ")";
		group_search_error();
	}
	return unless $code;
	$V[AV_A_USER_RESPONSE] = $mesg->error . " (" . (caller)[2] . ")";
	group_search_error() unless $code == LDAP_SIZELIMIT_EXCEEDED || ($missing && $code == LDAP_NO_SUCH_OBJECT);
	user_group_fault();
}

sub user_group_fault() {
	print STDERR "user $V[AV_A_USER]: the group list is not complete, the answer fails\n";
	goto fail;
}

sub expand_groupOfNames($) {
	sub expand_groupOfNames_sub($$$) {
		my $depth = $_[2];
		return if defined($LDAP_NESTED_GROUP_DEPTH) && $LDAP_NESTED_GROUP_DEPTH <= $depth;

		sub get_groupOfNames($$) {
			my ($dn, $H) = @_;
			my @res = ( );
			my $mesg = $ldap->search(base => $LDAP_BASE_GROUP, scope=>$LDAP_SCOPE_GROUP, filter=>sprintf($LDAP_FILTER_GROUP, escape_filter_value($dn)), attrs=>['memberOf']);
			check_group_search($mesg, 0);
			foreach my $entry ($mesg->entries) {
				push @res, $entry->dn unless exists $H->{$entry->dn};
			}
			return @res;
		}
		sub expand_groupOfNames_sub($$$);

		my $H = $_[1];
		foreach my $g (get_groupOfNames($_[0], $H)) {
			unless (exists $H->{$g}) {
				$H->{$g} = 1;
				expand_groupOfNames_sub($g, $H, $depth + 1);
			}
		}
	}
	my %H;
	expand_groupOfNames_sub($_[0], \%H, 0);
	my @res = sort keys %H;
	return \@res;
}

sub expand_memberof($) {
	sub expand_memberof_sub($$$) {
		my $depth = $_[2];
		sub get_memberof($) {
			my $mesg = $ldap->search(base => $_[0], scope=>'base', filter=>'(objectclass=*)', attrs=>['memberOf']);
			check_group_search($mesg, 1);
			my $entry = $mesg->entry(0);
			# the group is not visible: its parent groups are not known
			user_group_fault() unless $entry;
			return $entry->get_value('memberOf', asref => 1) || [ ];
		}
		sub expand_memberof_sub($$$);

		return if defined($LDAP_NESTED_GROUP_DEPTH) && $LDAP_NESTED_GROUP_DEPTH <= $depth;
		my ($a, $H) = @_;
		foreach my $m (@$a) {
			next if defined $LDAP_MEMBEROF_FILTER && $m !~ /$LDAP_MEMBEROF_FILTER/i;
			unless (exists $H->{$m}) {
				$H->{$m} = 1;
				# no search for the parents of a group at the depth limit, as ldapmavis-mt
				next if defined($LDAP_NESTED_GROUP_DEPTH) && $LDAP_NESTED_GROUP_DEPTH <= $depth + 1;
				my $g = get_memberof($m);
				expand_memberof_sub($g, $H, $depth + 1);
			}
		}
	}

	my %H;
	expand_memberof_sub($_[0], \%H, 0);
	my @res = sort keys %H;
	return \@res;
}

# A new connection to LDAP_HOSTS, or to the address of the connection $_[0]; StartTLS on ldap:// unless
# LDAP_SKIP_STARTTLS; undef: USER_RESPONSE
sub ldap_open(;$) {
	my ($peer) = @_;
	my @to = ($LDAP_HOSTS);
	my @name;
	if ($peer) {
		# Net::LDAP drops the socket of a connection that the server closed
		my $sock = $peer->socket;
		unless ($sock && ($peer->scheme eq 'ldapi' || defined $sock->peerhost)) {
			print STDERR "the connection to the LDAP server is closed\n";
			$V[AV_A_USER_RESPONSE] = "No answer from LDAP backend.";
			return undef;
		}
	}
	if ($peer && $peer->scheme eq 'ldapi') {
		@to = ($peer->uri);
	} elsif ($peer) {
		# the address, not the name, which can resolve to another one; the certificate check keeps the name
		@name = (sslserver => $tls_options{'sslserver'} // $peer->host =~ s/^\[(.*)\]\z/$1/r);
		# Net::LDAP->new() decodes %XX in the host (the zone ID of an IPv6 address)
		@to = ($peer->socket->peerhost =~ s/%/%25/gr, scheme => $peer->scheme, port => $peer->socket->peerport, @name);
	}
	my $conn = ldap_connect(@to, timeout=>$LDAP_CONNECT_TIMEOUT);
	unless ($conn) {
		$V[AV_A_USER_RESPONSE] = "No answer from LDAP backend.";
		return undef;
	}
	setsockopt($conn->socket(), SOL_SOCKET, SO_KEEPALIVE, 1);
	if ($conn->scheme eq 'ldap' && $skip_starttls) {
		print STDERR "the connection to the LDAP server has no TLS: the binds send the passwords in clear text\n";
	} elsif ($conn->scheme eq 'ldap') {
		my $error = start_tls_error($conn, @name);
		if (defined $error) {
			print STDERR "StartTLS: $error\n";
			$V[AV_A_USER_RESPONSE] = "TLS negotiation failed.";
			# the socket is plain TCP again: do not use it
			$conn->disconnect;
			return undef;
		}
	}
	return $conn;
}

my $debug_timer;
my $debug_title = "";

sub debug_timer_start($)
{
	return unless $LDAP_DEBUG_TIME;
	$debug_title = $_[0];
	$debug_timer = [gettimeofday];
}

sub debug_timer_stop()
{
	return unless $LDAP_DEBUG_TIME;
	my $line;
	(undef, undef, $line) = caller;
	print STDERR $debug_title , " ($line): " , tv_interval($debug_timer, [gettimeofday]), "\n";
}

# the POSIX time (whole seconds) of an LDAP GeneralizedTime (RFC 4517 3.3.13), undef for another value
sub generalized_time($)
{
	my ($y, $mo, $d, $h, $mi, $s, $fraction, $sign, $zh, $zm) = $_[0] =~
		/^([0-9]{4})([0-9]{2})([0-9]{2})([0-9]{2})(?:([0-9]{2})([0-9]{2})?)?(?:[.,]([0-9]+))?(?:Z|([-+])([0-9]{2})([0-9]{2})?)\z/
		or return undef;
	return undef if ($s // 0) > 60 || ($zh // 0) > 23 || ($zm // 0) > 59;
	# timegm() reads a year below 1000 as an offset from 1900; the calendar repeats every 400 years
	my $cycles = $y < 1000 ? 5 : 0;
	my $t = eval { timegm(0, $mi // 0, $h, $d, $mo - 1, $y + 400 * $cycles) };
	return undef unless defined $t;
	my $unit = defined $s ? 1 : defined $mi ? 60 : 3600;
	my $zone = (($zh // 0) * 60 + ($zm // 0)) * 60;
	$zone = -$zone if defined $sign && $sign eq '-';
	$t -= $cycles * 146097 * 86400 + $zone;
	# a leap second is the last second of a UTC day
	return undef if ($s // 0) == 60 && $t % 86400 != 86340;
	# the whole seconds of the fraction: a decimal carry from the last digit
	my $carry = 0;
	$fraction //= '';
	# substr(), not split(): a long fraction needs no list
	for (my $i = length($fraction) - 1; $i >= 0; $i--) {
		$carry = int((substr($fraction, $i, 1) * $unit + $carry) / 10);
	}
	return $t + ($s // 0) + $carry;
}

# a value for a log line: other bytes than printable ASCII as \xHH
sub printable($)
{
	(my $p = $_[0]) =~ s/([^\x20-\x7e])/sprintf("\\x%02x", ord $1)/ge;
	return $p;
}

# The universal string types of BER that pyasn1 decodes for the Python back-end: [bytes per code unit, highest code point]
my %BER_STRING = (
	(map { $_ => [1, 0x7f] } 0x12, 0x13, 0x16, 0x17, 0x18, 0x1a),	# Numeric, Printable, IA5, Visible String, UTCTime, GeneralizedTime: ASCII
	(map { $_ => [1, 0xff] } 0x07, 0x14, 0x15, 0x19, 0x1b),	# ObjectDescriptor, Teletex, Videotex, Graphic, General String: ISO 8859-1
	0x1e => [2, 0x10ffff],	# BMPString: UTF-16BE
	0x1c => [4, 0x10ffff],	# UniversalString: UTF-32BE
);

# One BER element of a character string type (RFC 4514 hexstring, the bytes) as UTF-8, as ldapmavis-mt reads it with
# liblber. undef: not valid BER, another type, or more bytes after the element.
sub ber_string($) {
	my ($ber) = @_;
	return undef if length($ber) < 2;
	my ($tag, $len) = unpack('CC', $ber);
	my $offset = 2;
	if ($len & 0x80) {
		my $n = $len & 0x7f;
		# as ldapmavis-mt: no indefinite length, a length field of at most 4 bytes
		return undef if $n == 0 || $n > 4 || $n > length($ber) - 2;
		$len = 0;
		foreach my $byte (unpack("x2 C$n", $ber)) {
			$len = $len * 256 + $byte;
			return undef if $len > length($ber);
		}
		$offset += $n;
	}
	return undef unless $len == length($ber) - $offset;
	my $value = substr($ber, $offset);
	if ($tag == 0x0c) {
		# UTF8String: UTF-8 of RFC 3629 (no overlong form, no surrogate, nothing above U+10FFFF)
		return $value =~ /\A(?:[\x00-\x7f]|[\xc2-\xdf][\x80-\xbf]|\xe0[\xa0-\xbf][\x80-\xbf]|[\xe1-\xec\xee\xef][\x80-\xbf]{2}|\xed[\x80-\x9f][\x80-\xbf]|\xf0[\x90-\xbf][\x80-\xbf]{2}|[\xf1-\xf3][\x80-\xbf]{3}|\xf4[\x80-\x8f][\x80-\xbf]{2})*\z/
			? $value : undef;
	}
	my $type = $BER_STRING{$tag} or return undef;
	my ($width, $max) = @$type;
	return undef if length($value) % $width;
	my @units = unpack({1 => 'C*', 2 => 'n*', 4 => 'N*'}->{$width}, $value);
	my @c;
	while (@units) {
		my $c = shift @units;
		if ($width == 2 && $c >= 0xd800 && $c <= 0xdbff && @units && $units[0] >= 0xdc00 && $units[0] <= 0xdfff) {
			$c = 0x10000 + (($c - 0xd800) << 10) + (shift(@units) - 0xdc00);
		}
		return undef if $c > $max || ($c >= 0xd800 && $c <= 0xdfff);
		push @c, $c;
	}
	my $s = join('', map { chr } @c);
	utf8::encode($s);
	return $s;
}

# The memberUid value of the login: the uid value that equals the user name of the request (ignoring case), else the uid
# of the RDN. undef: none fits. No other fallback: an ACL can hide uid values from LDAP_USER, so the only visible value
# can be the name of another user. The user name of the request is no
# fallback: the login filter can match another attribute, and the name can be the uid of another entry.
sub login_uid($$$) {
	my ($uids, $user, $dn) = @_;
	return undef unless @$uids;
	foreach my $u (@$uids) {
		return $u if lc($u) eq lc($user);
	}
	# the uid value in the RDN (also in a multi-valued RDN): the attribute type uid, userid or its OID, the value without
	# the escapes of RFC 4514, or as BER for an unescaped leading "#"
	my ($rdn) = $dn =~ /^((?:\\.|[^\\,])*)/s;
	while ($rdn =~ /\G((?:\\.|[^\\+])*)(\+|\z)/gcs) {
		my ($ava, $separator) = ($1, $2);
		if ($ava =~ /^(?:uid|userid|0\.9\.2342\.19200300\.100\.1\.1)=(.*)\z/is) {
			my $value = $1;
			if ($value =~ /^#/) {
				return undef unless $value =~ /^#((?:[0-9A-Fa-f]{2})+)\z/;
				$value = ber_string(pack('H*', $1));
				return undef unless defined $value;
			} else {
				$value =~ s/\\([0-9A-Fa-f]{2}|.)/length($1) == 2 ? chr(hex($1)) : $1/ges;
			}
			# uid is caseIgnoreMatch (RFC 4519)
			foreach my $u (@$uids) {
				return $u if lc($u) eq lc($value);
			}
			last;
		}
		last if $separator eq '';
	}
	return undef;
}

# The names (each cn) of the posixGroup entries of the user, also without a gidNumber: memberUid makes a user a member
# of a posixGroup. GIDS: the primary gid, then the gidNumber of each memberUid group.
# $uid: the memberUid value (see login_uid()), undef for no memberUid search
sub read_posixgroups($$) {
	my ($entry, $uid) = @_;
	my (@names, @G, $gid_mesg, $uid_mesg);
	my $gidNumber = $entry->get_value('gidNumber');
	# GIDS comes from this lookup only, as in ldapmavis-mt; also for a FAIL after a size limit: the primary gid
	$V[AV_A_GIDS] = $gidNumber;
	if (defined $gidNumber) {
		# no cache: a later change of the posixGroup entries counts at once, as in ldapmavis-mt
		debug_timer_start("ldap gidNumber");
		$gid_mesg = $ldap->search(base => $LDAP_BASE_POSIXGROUP, scope => $LDAP_SCOPE_POSIXGROUP, attrs => ['cn'],
			filter => sprintf('(&(objectclass=posixGroup)(gidNumber=%s))', escape_filter_value($gidNumber)));
		debug_timer_stop;
		# a server error ends the lookup at once; a size limit waits for the memberUid search
		check_group_search($gid_mesg, 0) if $gid_mesg->code != LDAP_SIZELIMIT_EXCEEDED || $gid_mesg->references;
	}
	# memberUid holds the uid of the entry (caseExactIA5Match), not the user name of the request
	if (defined $uid) {
		debug_timer_start("ldap memberUid");
		$uid_mesg = $ldap->search(base => $LDAP_BASE_POSIXGROUP, scope => $LDAP_SCOPE_POSIXGROUP, attrs => ['cn', 'gidNumber'],
			filter => sprintf('(&(objectclass=posixGroup)(memberUid=%s))', escape_filter_value($uid)));
		debug_timer_stop;
		check_group_search($uid_mesg, 0);
	}
	# a size limit of the primary gid search must not hide a server error of the memberUid search, as in ldapmavis-mt
	check_group_search($gid_mesg, 0) if $gid_mesg;

	if ($gid_mesg) {
		@G = ($gidNumber);
		# each posixGroup with the primary gid, with each name
		push @names, map { $_->get_value('cn') } $gid_mesg->entries;
	}
	if ($uid_mesg) {
		foreach my $group ($uid_mesg->entries) {
			push @names, $group->get_value('cn');
			push @G, $group->get_value('gidNumber');
		}
	}
	$V[AV_A_GIDS] = @G ? join(',', @G) : undef;
	return @names;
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
		goto fatal;
	}
	my $tactype = $V[AV_A_TACTYPE] // "";
	# this module checks only AUTH and CHPW and answers INFO: the next module, if any, decides; the result stays
	my $checked = grep { $_ eq $tactype } (AV_V_TACTYPE_AUTH, AV_V_TACTYPE_CHPW, AV_V_TACTYPE_INFO);
	unless ($checked || $flag_authorize_only) {	# FLAG_AUTHORIZE_ONLY: after the LDAP lookup
		$result = MAVIS_DOWN;
		goto bye;
	}
	if ($V[AV_A_USER] =~ /\(|\)|,|\||&|=|\*/){
		# a user name that this module cannot look up: the next module, if any, decides
		goto down;
	}
	if ($V[AV_A_TACTYPE] eq AV_V_TACTYPE_AUTH && !defined $V[AV_A_PASSWORD]){
		$V[AV_A_USER_RESPONSE] = "Password not set.";
		goto fatal;
	}
	if ($V[AV_A_TACTYPE] eq AV_V_TACTYPE_CHPW && (!defined $V[AV_A_PASSWORD]||!defined $V[AV_A_PASSWORD_NEW])){
		$V[AV_A_USER_RESPONSE] = "Old or new password not set";
		goto fatal;
	}
	# Net::LDAP refuses a bind with an empty password (an anonymous bind): a wrong password, not a backend error
	if (!$flag_authorize_only && ($V[AV_A_TACTYPE] eq AV_V_TACTYPE_AUTH || $V[AV_A_TACTYPE] eq AV_V_TACTYPE_CHPW)
	    && $V[AV_A_PASSWORD] eq '') {
		$V[AV_A_USER_RESPONSE] = "Password not set.";
		goto fail;
	}
	# an empty new password: the password modify operation would let the server choose one (RFC 3062)
	if (!$flag_authorize_only && $V[AV_A_TACTYPE] eq AV_V_TACTYPE_CHPW && $V[AV_A_PASSWORD_NEW] eq '') {
		$V[AV_A_USER_RESPONSE] = "New password not set.";
		goto fail;
	}

	if ($ldap) {
# Cached LDAP connection still available?
		my $sock = $ldap->socket();
		if ($sock) {
			my ($rin, $ein) = (0, 0);
			vec($rin, fileno($sock), 1) = 1;
			vec($ein, fileno($sock), 1) = 1;
			if (0 < select($rin, undef, $ein, 0)) {
				printf STDERR "ldap connection detected dead (" . __LINE__ . ")\n";
				$ldap->unbind;
				$ldap->disconnect;
				$ldap = undef;
			}
		} else {
			printf STDERR "ldap connection dead (" . __LINE__ . ")\n";
			$ldap->unbind;
			$ldap->disconnect;
			$ldap = undef;
		}
	}

	my $retry;
	$retry = $ldap ? 1 : undef;

retry_once:

	unless ($ldap) {
		debug_timer_start("ldap init");
		$ldap = ldap_open();
		unless ($ldap) {
			debug_timer_stop;
			goto fatal;
		}
		my $mesg = $ldap->bind(@LDAP_BIND);
		if ($mesg->code){
			$V[AV_A_USER_RESPONSE] = $mesg->error . " (" . __LINE__ . ")";
			debug_timer_stop;
			goto fatal;
		}
		unless (defined $LDAP_SERVER_TYPE) {
			# before root_dse(): is_AD() reuses its cached root DSE, which has no supportedCapabilities
			if ($ldap->is_AD() || $ldap->is_ADAM()) {
				$LDAP_SERVER_TYPE = "microsoft";
				$LDAP_FILTER = '(&(objectclass=user)(sAMAccountName=%s))' unless defined $LDAP_FILTER;
				$LDAP_SKIP_POSIXGROUP = "1" unless defined $LDAP_SKIP_POSIXGROUP;
				$LDAP_SKIP_GROUPOFNAMES = "1" unless defined $LDAP_SKIP_GROUPOFNAMES;
			} else {
				$LDAP_SERVER_TYPE = "generic";
				$LDAP_FILTER = '(&(objectclass=posixAccount)(uid=%s))' unless defined $LDAP_FILTER;
			}
		}
		my $root_dse = $ldap->root_dse;
		# the server can refuse the root DSE to LDAP_USER: the generic type, as in ldapmavis-mt
		printf STDERR "no root DSE: the LDAP server type is generic\n" unless $root_dse;
		my $vendor = $root_dse ? $root_dse->get_value('vendorname') : undef;
		if (defined($vendor) && $vendor =~ /389 Project/ && $#LDAP_BIND < 0) {
			printf STDERR "The 389 directory server will not return the memberOf attribute for anonymous binds. " .
				      "Please set the LDAP_USER and LDAP_PASSWD environment variables.\n";
		}
		debug_timer_stop;
	}

	my $authdn = undef;
	debug_timer_start("ldap bind");
	my $mesg = $ldap->bind(@LDAP_BIND);
	if ($mesg->code && defined($retry)) {
		$retry = undef;
		$ldap->unbind;
		$ldap->disconnect;
		$ldap = undef;
		printf STDERR "ldap retry, due to bind failure (" . __LINE__ . ")\n";
		goto retry_once;
	}
	debug_timer_stop;
	if ($mesg->code){
		$V[AV_A_USER_RESPONSE] = $mesg->error . " (" . __LINE__ . ")";
		goto fatal;
	}
	unless (defined $has_extension_password_modify) {
		my $root_dse = $ldap->root_dse;
		$has_extension_password_modify = $root_dse ? $root_dse->supported_extension(LDAP_EXTENSION_PASSWORD_MODIFY) : 0;
	}
	debug_timer_start("ldap search");
	$mesg = $ldap->search(base => $LDAP_BASE, filter => sprintf($LDAP_FILTER, escape_filter_value($V[AV_A_USER])), scope => $LDAP_SCOPE,
		attrs => ['shadowExpire','memberOf','dn', 'uidNumber', 'gidNumber', 'loginShell', 'homeDirectory', 'sshPublicKey',
			  'krbPasswordExpiration', 'uid', $LDAP_TACMEMBER]);
	debug_timer_stop;
	if ($mesg->count() == 1) {
		my $entry = $mesg->entry(0);

		my $val = [ ];
		$val = $entry->get_value('memberOf', asref => 1) unless defined $LDAP_SKIP_MEMBEROF && $LDAP_SKIP_MEMBEROF eq "1";
		my $memberof = $val;
		$LDAP_SKIP_GROUPOFNAMES = "1" if $#{$memberof} > -1 && !defined $LDAP_SKIP_GROUPOFNAMES;
		$authdn = $entry->dn;
		my @M;
		# AUTH and CHPW read the groups only after the password check: a wrong password causes no group search
		# The group searches run as LDAP_USER for each request type; AUTH binds as LDAP_USER again ($rebind).
		my $read_groups = sub {
			my $rebind = $_[0];
			my $groups = [ ];
			# no bind without a group search: the posixGroup lookup, memberOf values below the depth limit, or the
			# groupOfNames walk
			my $lookup = !defined $LDAP_SKIP_POSIXGROUP || $LDAP_SKIP_POSIXGROUP ne "1";
			# only the uid of the login: another uid value of the entry can be the name of another user
			my @uids = $entry->get_value('uid');
			my $uid = $lookup ? login_uid(\@uids, $V[AV_A_USER], $entry->dn) : undef;
			print STDERR "user $V[AV_A_USER]: no uid value of the entry is the login or the uid of the RDN: no memberUid search\n"
				if $lookup && !defined $uid && @uids;
			my $posix = $lookup && (defined $entry->get_value('gidNumber') || defined $uid);
			my $depth = $LDAP_NESTED_GROUP_DEPTH;
			$rebind = 0 unless $posix || ($#{$memberof} > -1 && (!defined $depth || $depth > 1))
				|| ($#{$memberof} < 0 && (!defined $LDAP_SKIP_GROUPOFNAMES || $LDAP_SKIP_GROUPOFNAMES ne "1")
				    && (!defined $depth || $depth > 0));
			if ($rebind) {
				my $mesg = $ldap->bind(@LDAP_BIND);
				if ($mesg->code) {
					$V[AV_A_USER_RESPONSE] = $mesg->error . " (" . __LINE__ . ")";
					group_search_error();
				}
			}
			# also without a search: GIDS comes from this lookup only
			push @M, read_posixgroups($entry, $uid) if $lookup;
			if ($#{$memberof} > -1) {
				debug_timer_start("ldap expand memberOf");
				$groups = expand_memberof($memberof);
				debug_timer_stop;
			} elsif (!defined $LDAP_SKIP_GROUPOFNAMES || $LDAP_SKIP_GROUPOFNAMES ne "1") {
				debug_timer_start("ldap expand groupOfNames");
				$groups = expand_groupOfNames($entry->dn);
				debug_timer_stop;
			}
			my (@G, @MO);
			foreach my $m (sort @$groups) {
				if ($m =~ /$LDAP_MEMBEROF_REGEX/i) {
					push @G, $1;
					push @MO, $m;
				}
			}
			$V[AV_A_TACMEMBER] = quote_list('TACMEMBER', $V[AV_A_USER], @G, @M) if @G || @M;
			$V[AV_A_MEMBEROF] = quote_list('MEMBEROF', $V[AV_A_USER], @MO) if @MO;
			# a group that the list cannot carry: the answer fails before a password change
			goto fail if grep { defined && $_ eq "\n" } @V[AV_A_TACMEMBER, AV_A_MEMBEROF];
		};
		$V[AV_A_DN] = $authdn;
		$V[AV_A_UID] = $val if $val = $entry->get_value('uidNumber');
		$V[AV_A_SHELL] = $val if $val = $entry->get_value('loginShell');
		$V[AV_A_HOME] = $val if $val = $entry->get_value('homeDirectory');
		$val = $entry->get_value('sshPublicKey', asref => 1);
		$V[AV_A_SSHKEY] = quote_list('SSHKEY', $V[AV_A_USER], @$val) if $val;

		my $authdn = $mesg->entry(0)->dn;

		$val = $entry->get_value($LDAP_TACMEMBER, asref => 1);
		push @M, @$val if $val;

		if (defined $LDAP_TACMEMBER_MAP_OU) {
			# as ldapmavis-mt: skip the RDN of the entry, then each attribute of each RDN, in the LDAP spelling
			my $parent = 0;
			while ($authdn =~ /\G((?:\\.|\\\z|[^\\,+])*)([,+]|\z)/gcs) {
				my ($ava, $separator) = ($1, $2);
				push @M, $1 if $parent && $ava =~ /^ou=(.*)\z/is;
				last if $separator eq '';
				$parent = 1 if $separator eq ',';
			}
		}

		$V[AV_A_GID] = $val if defined($val = $entry->get_value('gidNumber'));

		# Keep the LDAP attributes for the next module. Only INFO ends here.
		if ($flag_authorize_only && $V[AV_A_TACTYPE] ne AV_V_TACTYPE_INFO) {
			$read_groups->(0);
			goto down if $checked;
			$result = MAVIS_DOWN;	# the result stays
			goto bye;
		}

		if ($V[AV_A_TACTYPE] eq AV_V_TACTYPE_AUTH) {
			my $caller_cap_chpw = exists($V[AV_A_CALLER_CAP]) && $V[AV_A_CALLER_CAP] =~ /:chpw:/;
			my $expiry = undef;
			$val = $entry->get_value('shadowExpire');
			if (defined $val) {
				$expiry = 86400 * $val if $val > -1;
			} else {
				$val = $entry->get_value('krbPasswordExpiration');
				if (defined $val) {
					$expiry = generalized_time($val);
					# a malformed value does not refuse the login; the user bind checks the password
					# MAVIS reads stderr lines of up to 8191 bytes
					print STDERR "krbPasswordExpiration \"", printable(substr($val, 0, 64)), length $val > 64 ? "..." : "",
						"\" of ", printable(substr($authdn, 0, 1024)), length $authdn > 1024 ? "..." : "",
						" is not a GeneralizedTime: no expiry\n" unless defined $expiry;
				}
			}
			if (defined $expiry) {
				if ($expiry < time) {
					$V[AV_A_USER_RESPONSE] = "Password has expired.";
					if ($caller_cap_chpw && $has_extension_password_modify) {
						$V[AV_A_PASSWORD_MUSTCHANGE] = 1;
					} else {
						goto fail;
					}
				} else {
					$V[AV_A_PASSWORD_EXPIRY] = $expiry;
				}
			}
			debug_timer_start("ldap user bind");
			$mesg =  $ldap->bind($authdn, password => $V[AV_A_PASSWORD]);
			debug_timer_stop;
			my $code = $mesg->code;
			my $userresponse = undef;
			if ($code == LDAP_INVALID_CREDENTIALS && $LDAP_SERVER_TYPE eq 'microsoft') {
				my %ad_error_codes = (
					"525" => "Invalid credentials.", # "User not found.", actually
					"52e" => "Invalid credentials.",
					"530" => "Not permitted to logon at this time.",
					"531" => "Not permitted to logon at this workstation.",
					"532" => "Password expired.",
					"533" => "Account disabled.",
					"701" => "Account expired.",
					"773" => "User must reset password.",
					"775" => "User account locked.",
				);
				my $m = $mesg->error;
				$m =~ s/.*DSID-.*, data ([0-9A-Fa-f]+),.*/$1/;
				if($caller_cap_chpw && ($m eq "532" || $m eq "773")) {
					$code = 0;
					$V[AV_A_PASSWORD_MUSTCHANGE] = 1;
				} elsif (exists $ad_error_codes{$m}) {
					$userresponse = $ad_error_codes{$m};
				}
			}
			if ($code) {
				$userresponse = $mesg->error unless defined $userresponse;
				$V[AV_A_USER_RESPONSE] = $userresponse;
				goto fail if $mesg->code == LDAP_INVALID_CREDENTIALS || $mesg->code == LDAP_CONSTRAINT_VIOLATION;
				goto fatal;
			}
			$read_groups->(1);
			$V[AV_A_RESULT] = AV_V_RESULT_OK;
			$V[AV_A_PASSWORD_ONESHOT] = "1";
		} elsif ($V[AV_A_TACTYPE] eq AV_V_TACTYPE_CHPW){
			# the user binds on a connection of its own: the group searches stay with LDAP_USER on $ldap, and the
			# user binds once (an OpenLDAP ppolicy grace login counts once, a ppolicy reset permits only the change)
			# the server and the address of $ldap: the user exists there, and the group searches run there
			$user_ldap = ldap_open($ldap);
			unless ($user_ldap) {
				# the next request connects again, maybe to another server of LDAP_HOSTS
				$ldap->disconnect;
				$ldap = undef;
				goto fatal;
			}
			if ($LDAP_SERVER_TYPE eq 'microsoft') {
				# the old password: a bind, or the AD error of a correct password that must change (532, 773)
				$mesg = $user_ldap->bind($authdn, password => $V[AV_A_PASSWORD]);
				if ($mesg->code && !($mesg->code == LDAP_INVALID_CREDENTIALS && $mesg->error =~ /DSID-.*, data (532|773)[, ]/)) {
					$V[AV_A_USER_RESPONSE] = $mesg->error . " (" . __LINE__ . ")";
					goto fail if ($mesg->code == LDAP_INVALID_CREDENTIALS || $mesg->code == LDAP_CONSTRAINT_VIOLATION);
					goto fatal;
				}
				$read_groups->(0);
				# as LDAP_USER, as before
				$mesg = $ldap->change_ADpassword($authdn, $V[AV_A_PASSWORD], $V[AV_A_PASSWORD_NEW]);
			} else {
				unless ($has_extension_password_modify) {
					$V[AV_A_USER_RESPONSE] = "Password change is unsupported.";
					goto fail;
				}
				debug_timer_start("bind chpw");
				$mesg =  $user_ldap->bind($authdn, password => $V[AV_A_PASSWORD]);
				debug_timer_stop;
				if ($mesg->code) {
					$V[AV_A_USER_RESPONSE] = $mesg->error . " (" . __LINE__ . ")";
					goto fail if ($mesg->code == LDAP_INVALID_CREDENTIALS || $mesg->code == LDAP_CONSTRAINT_VIOLATION);
					goto fatal;
				}
				$read_groups->(0);

				$mesg = $user_ldap->set_password(oldpasswd => $V[AV_A_PASSWORD], newpasswd => $V[AV_A_PASSWORD_NEW]);
			}

			if ($mesg->code){
				if ($mesg->error =~ /CONSTRAINT_ATT_TYPE/s) {
					$V[AV_A_USER_RESPONSE] = "Password change rejected by policy.";
				} else {
					$V[AV_A_USER_RESPONSE] = $mesg->error;
				}
				print STDERR "chpw for ", $authdn, ": ", $mesg->error, " (" , __LINE__ , ")", "\n";
				goto fail;
			}
			delete $V[AV_A_PASSWORD_MUSTCHANGE];
			$V[AV_A_USER_RESPONSE] = "Password change was successful.";
			$V[AV_A_PASSWORD_ONESHOT] = "1";
			$V[AV_A_RESULT] = AV_V_RESULT_OK;
		} elsif ($V[AV_A_TACTYPE] eq AV_V_TACTYPE_INFO){
			$read_groups->(0);
			$V[AV_A_RESULT] = AV_V_RESULT_OK;
		}
		$result = MAVIS_FINAL;
		goto bye;
	} else {
		goto down;
	}

fail:
	$V[AV_A_RESULT] = AV_V_RESULT_FAIL;
	$result = MAVIS_FINAL;
	goto bye;

down:
	$V[AV_A_RESULT] = AV_V_RESULT_NOTFOUND;
	$result = MAVIS_DOWN;
	goto bye;

fatal:
	$result = MAVIS_FINAL;
	$V[AV_A_RESULT] = AV_V_RESULT_ERROR;

bye:
	# only an ACK answer has the password state: a next module gets the attributes of a DOWN or ERROR answer
	@V[AV_A_PASSWORD_MUSTCHANGE, AV_A_PASSWORD_EXPIRY] = () unless ($V[AV_A_RESULT] // '') eq AV_V_RESULT_OK;
	if ($user_ldap) {
		$user_ldap->unbind;
		$user_ldap->disconnect;
		$user_ldap = undef;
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
