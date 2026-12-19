#!/usr/bin/python3
# $Id$
#
# mavis_tacplus_ldap.py
# (C)2023 Marc Huber <Marc.Huber@web.de>
# All rights reserved.
#
# TACACS+ NG backend for libmavis_external.so
# Authenticates/authorizes against LDAP, optionally supports password changes.
# Supported servers are AD and OpenLDAP, the latter with memberOf overlay only.
# Password changing for OpenLDAP requires a multi-master configuration.
#
# This script should have feature-parity to mavis_tacplus-ng_ldap.pl, however
# it's more of a proof-of-concept than anything else. I'm not fluent at Python.
#

"""
Test input for authentication:
0 TACPLUS
4 $USER
8 $PASS
49 AUTH
=

printf "0 TACPLUS\n4 $USER\n8 $PASS\n49 AUTH\n=\n" | this_script.py

Test input for password change:
0 TACPLUS
4 $USER
8 $PASS
49 CHPW
50 $NEWPASS
=

printf "0 TACPLUS\n4 $USER\n8 $PASS\n49 CHPW\n50 $NEWPASS\n=\n" | \
 this_script.py

#######

Environment variables:

LDAP_HOSTS
	Space-separated list of LDAP URLs or IP addresses or hostnames
	Examples: "ldap01 ldap02", "ldaps://ads01:636 ldaps://ads02:636"
	Each new connection tries the servers in this order, each one time.
	If no server accepts the connection, the request gets a backend error.
	The user binds use the server and address of the LDAP_USER connection only.

LDAP_SCOPE
	LDAP search scope (BASE, LEVEL, SUBTREE)
	Default: SUBTREE

LDAP_SCOPE_GROUP
	LDAP search scope (BASE, LEVEL, SUBTREE) for groups
	Default: SUBTREE

LDAP_SCOPE_POSIXGROUP
	LDAP search scope (BASE, LEVEL, SUBTREE) for groups
	Default: SUBTREE

LDAP_BASE
	Base DN of your LDAP server
	Example: "dc=example,dc=com"

LDAP_BASE_GROUP
	Base groupe search DN of your LDAP server, defaults to LDAP_BASE
	Example: "dc=example,dc=com"

LDAP_BASE_POSIXGROUP
	Base POSIX groups search DN of your LDAP server, defaults to LDAP_BASE
	Example: "dc=example,dc=com"

LDAP_CONNECT_TIMEOUT
	Timeout in seconds for the connect and for each answer of the LDAP
	server. A value that is not a positive integer stops the back-end
	with a message on stderr.
	Default: 5

LDAP_FILTER
	LDAP search filter; {} is the user name (str.format()). A filter
	with %s is a printf format, as for the other back-ends: %s is the
	user name, %% is a %, and a brace is a brace. Such a filter must
	have %s exactly once and no other % conversion, or the back-end
	stops with a message on stderr.
	Defaults depend on LDAP_SERVER_TYPE (which is auto-detected):
	- generic:	"(&(objectclass=posixaccount)(uid={}))"
	- microsoft:	"(&(objectclass=user)(sAMAccountName={}))"

LDAP_FILTER_GROUP
	LDAP group search filter; {} or %s is the DN of the user, then of
	each group for nested groups, see LDAP_FILTER
	Default: "(&(objectclass=groupOfNames)(member={}))"

LDAP_USER
	User DN to use for LDAP bind if server doesn't permit anonymous searches.
	Default: unset

LDAP_PASSWD
	Password for LDAP_USER
	Default: unset

LDAP_MEMBEROF_REGEX
	Regular expression to derive group names from memberOf
	Default: "^cn=([^,]+),.*"

LDAP_MEMBEROF_FILTER
	Regular expression to limit membership lookups.
	Default: unset

LDAP_TACMEMBER
	LDAP attribute with more group names of the user, for TACMEMBER.
	Default: "tacMember"

LDAP_TACMEMBER_MAP_OU
	Map organizational units from user DN to group membership.
	Default: unset

TLS_OPTIONS
	Keyword arguments of ldap3.Tls for LDAPS and STARTTLS; the names of
	the Python ssl module can be used.
	See https://ldap3.readthedocs.io/en/latest/ssltls.html for details.
	The server certificate is checked against the CAs of the system
	(validate=ssl.CERT_REQUIRED) unless TLS_OPTIONS sets "validate";
	"ca_certs_file='/path/to/ca.pem'" names the CA, and
	"validate=ssl.CERT_NONE" turns the check off.
	An invalid TLS_OPTIONS stops the back-end with a message on stderr;
	the message does not show the values.
	Default: unset
	Example: "ca_certs_file='/etc/ssl/ldap-ca.pem'"

LDAP_SKIP_STARTTLS
	0: StartTLS is mandatory on ldap:// URLs and on host names or IP
	   addresses without a URL scheme
	1: no StartTLS; the binds send the passwords in clear text
	Any other value stops the back-end with a message on stderr.
	StartTLS comes before the bind of LDAP_USER on each new connection.
	A server without StartTLS or a failed StartTLS is a backend error.
	A connection without TLS gives a warning on stderr.
	Default: 0

LDAP_NESTED_GROUP_DEPTH
	Limit nested group lookups to the given value. Unlimited if unset.
	A value that is not a non-negative integer stops the back-end with
	a message on stderr.
	Example: 2

LDAP_SKIP_MEMBEROF
LDAP_SKIP_POSIXGROUP
LDAP_SKIP_GROUPOFNAMES
	0: never skip the corresponding LDAP group lookups
	1: always skip
	Other values have the effect of 0.
	Default: unset
"""

import os, sys, re, ldap3, time, datetime, socket, ssl
from ldap3.utils.conv import escape_bytes, escape_filter_chars
from mavis import (Mavis, quote_list, is_utf8,
	MAVIS_DOWN, MAVIS_FINAL,
	AV_V_RESULT_OK, AV_V_RESULT_ERROR, AV_V_RESULT_FAIL,
	AV_V_RESULT_NOTFOUND, AV_A_RESULT, AV_A_TACTYPE, AV_V_TACTYPE_CHAL
)

# A helper function to evaluate environment variables: #######################
def eval_env(var, dflt):
	globals()[var] = os.getenv(var) or dflt
	return globals()[var]

# A filter with %s is a printf format, as for the other back-ends; other filters are for str.format():
def filter_env(var, dflt):
	f = eval_env(var, dflt)
	if f is None or '%s' not in f:
		return
	if not re.fullmatch(r'(?:[^%]|%%)*%s(?:[^%]|%%)*', f):
		sys.exit("invalid {}: {!r} (%s exactly once and no other % conversion; %% for a %)".format(var, f))
	globals()[var] = re.sub(r'%%|%s', lambda m: '%' if m.group() == '%%' else '{}', f.replace('{', '{{').replace('}', '}}'))

# Environment variable evaluation ############################################
eval_env('LDAP_BASE', 'dc=example,dc=local')
eval_env('LDAP_BASE_GROUP', LDAP_BASE)
eval_env('LDAP_BASE_POSIXGROUP', LDAP_BASE)
eval_env('LDAP_USER', None)
eval_env('LDAP_PASSWD', None)
filter_env('LDAP_FILTER', None)
filter_env('LDAP_FILTER_GROUP', '(&(objectclass=groupOfNames)(member={}))')
eval_env('LDAP_SCOPE', 'SUBTREE')
eval_env('LDAP_SCOPE_GROUP', LDAP_SCOPE)
eval_env('LDAP_SCOPE_POSIXGROUP', LDAP_SCOPE)
# ldap3 packs the receive timeout as a C integer; an empty value is invalid, not the default
LDAP_CONNECT_TIMEOUT = os.getenv('LDAP_CONNECT_TIMEOUT', '5')
try:
	ldap_connect_timeout = int(LDAP_CONNECT_TIMEOUT)
except ValueError:
	ldap_connect_timeout = 0
if ldap_connect_timeout < 1:
	sys.exit("invalid LDAP_CONNECT_TIMEOUT: {!r} (seconds, a positive integer)".format(LDAP_CONNECT_TIMEOUT))
memberof_regex = re.compile('(?i)' + eval_env('LDAP_MEMBEROF_REGEX', '^cn=([^,]+),.*'))
memberof_filter = re.compile('(?i)' + eval_env('LDAP_MEMBEROF_FILTER', '.'))
eval_env('LDAP_TACMEMBER', 'tacMember')
ou_regex = re.compile('(?i)^ou=(.+)$')
eval_env('LDAP_TACMEMBER_MAP_OU', None)
# an empty value is invalid, not unset
LDAP_NESTED_GROUP_DEPTH = ldap_nested_group_depth = os.getenv('LDAP_NESTED_GROUP_DEPTH')
if ldap_nested_group_depth is not None:
	try:
		ldap_nested_group_depth = int(ldap_nested_group_depth)
	except ValueError:
		ldap_nested_group_depth = -1
	if ldap_nested_group_depth < 0:
		sys.exit("invalid LDAP_NESTED_GROUP_DEPTH: {!r} (a non-negative integer)".format(LDAP_NESTED_GROUP_DEPTH))
# as in the Perl back-end: only "1" skips, and an empty value is set (no automatic skip)
LDAP_SKIP_MEMBEROF = os.getenv('LDAP_SKIP_MEMBEROF')
LDAP_SKIP_POSIXGROUP = os.getenv('LDAP_SKIP_POSIXGROUP')
LDAP_SKIP_GROUPOFNAMES = os.getenv('LDAP_SKIP_GROUPOFNAMES')
# only dict() and the ssl module are visible to TLS_OPTIONS; the messages do not show its values (a key password)
try:
	tls_options = eval("dict(" + eval_env('TLS_OPTIONS', '') + ")", {"__builtins__": {}, "dict": dict, "ssl": ssl})
except Exception as e:
	sys.exit("invalid TLS_OPTIONS: {}".format(type(e).__name__))
try:
	tls = ldap3.Tls(**{"validate": ssl.CERT_REQUIRED, **tls_options})
except Exception as e:
	sys.exit("invalid TLS_OPTIONS ({}): {}".format(", ".join(sorted(tls_options)), e))
# an empty value is invalid, not the default
LDAP_SKIP_STARTTLS = os.getenv('LDAP_SKIP_STARTTLS', '0')
if LDAP_SKIP_STARTTLS not in ('0', '1'):
	sys.exit("invalid LDAP_SKIP_STARTTLS: {!r} (0 or 1)".format(LDAP_SKIP_STARTTLS))
ldap_skip_starttls = LDAP_SKIP_STARTTLS == '1'
eval_env('LDAP_HOSTS', 'ldaps://localhost')
servers = []
for server in LDAP_HOSTS.split():
	server_object = ldap3.Server(server, get_info=ldap3.DSA, tls=tls, connect_timeout=ldap_connect_timeout)
	servers.append(server_object)
# ldap3 waits POOLING_LOOP_TIMEOUT also after the last cycle of a ServerPool
ldap3.set_config_parameter('POOLING_LOOP_TIMEOUT', 0)

# Default to OpenLDAP: #######################################################
conn = None

# StartTLS on ldap:// unless LDAP_SKIP_STARTTLS is set: #######################
def start_tls(c):
	if not ldap_skip_starttls:
		try:
			if not c.start_tls(read_server_info=False):
				raise ldap3.core.exceptions.LDAPStartTLSError(c.last_error)
		except Exception as e:
			raise ldap3.core.exceptions.LDAPStartTLSError("StartTLS: {}".format(e))
		return
	print("the connection to the LDAP server has no TLS: the binds send the passwords in clear text",
		file=sys.stderr)

# Bind as LDAP_USER, or anonymously if it is unset: #########################
def ldap_bind(c):
	# rebind() keeps the user and password of the last bind, also of a failed one
	c.user, c.password = LDAP_USER, LDAP_PASSWD
	c.authentication = ldap3.SIMPLE if LDAP_USER else ldap3.ANONYMOUS
	# the server detection reads the root DSE once, at the start
	return c.bind(read_server_info=False)

# The server of the connection c, with only the address of c: a name can resolve to another address
class AddressServer(ldap3.Server):
	def __init__(self, c):
		s = c.server
		super().__init__(s.name, get_info=s.get_info, tls=s.tls, connect_timeout=s.connect_timeout)
		# the entries of ldap3 (getaddrinfo() and two availability fields); proto 0 also fits AF_UNIX
		self.address = [[c.socket.family, socket.SOCK_STREAM, 0, '', c.socket.getpeername(), None, None]]

	@property
	def address_info(self):
		return self.address

# A new connection to LDAP_HOSTS or to server, bound as LDAP_USER unless bind is False; TLS comes first:
def ldap_connect(bind=True, server=None):
	# no referrals: ldap3 binds to the referral host with the credentials of this connection, as ldapmavis-mt
	# a pool for each connection: a ServerPool keeps a reference to each connection that used it
	# active=1: one try for each server, then a backend error (active=True waits until a server answers)
	c = ldap3.Connection(server or ldap3.ServerPool(servers, ldap3.FIRST, active=1),
		receive_timeout=ldap_connect_timeout, auto_referrals=False)
	try:
		c.open(read_server_info=False)
		if not c.server.ssl:
			start_tls(c)
		c.socket.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
		if bind and not ldap_bind(c):
			raise ldap3.core.exceptions.LDAPBindError("{}: {}".format(LDAP_USER, c.last_error))
	except Exception as e:
		print(e, file=sys.stderr)
		# closes the socket without an unbind request on a connection that can be in a failed TLS handshake
		c.strategy.close()
		# a failed open leaves the socket, and close() skips it
		if c.socket is not None:
			c.socket.close()
		raise
	return c

# The user binds have a connection of their own, so conn stays bound as LDAP_USER:
user_conn = None

# The user binds on the server and the address of conn: the user exists there, and the group searches run there
def user_bind(dn, password):
	global user_conn
	peer = conn.socket.getpeername()
	if user_conn is not None and not user_conn.closed:
		try:
			if user_conn.socket.getpeername() == peer:
				return user_conn.rebind(user=dn, password=password, read_server_info=False)
		except (ldap3.core.exceptions.LDAPException, OSError) as e:
			# the server can have closed the connection (a restart, an idle timeout): bind on a new one
			print(e, file=sys.stderr)
		user_conn.strategy.close()
	# an error here closes conn too (backend_error()): the next request connects to LDAP_HOSTS again
	user_conn = ldap_connect(bind=False, server=AddressServer(conn))
	return user_conn.rebind(user=dn, password=password, read_server_info=False)

def search_error(r, description=None):
	return ldap3.core.exceptions.LDAPOperationResult(result=r['result'], description=description or r['description'],
		dn=r['dn'], message=r['message'], response_type=r['type'])

# The user search; noSuchObject (no such base) and a referral (not followed) have no entries, other results are errors:
SEARCH_EMPTY = (ldap3.core.results.RESULT_SUCCESS, ldap3.core.results.RESULT_NO_SUCH_OBJECT,
	ldap3.core.results.RESULT_REFERRAL)

def ldap_search(**kwargs):
	conn.search(**kwargs)
	if conn.result['result'] not in SEARCH_EMPTY:
		raise search_error(conn.result)

# A group list that the data of one user leaves incomplete: FAIL (a backend error lets the fallback users log in)
class GroupListIncomplete(Exception):
	pass

# A group search; missing: noSuchObject (the base does not exist) is a fault of the user data, not of the server
def group_search(missing=False, **kwargs):
	conn.search(**kwargs)
	r = conn.result
	# a continuation reference: entries on another server, which the back-end does not follow
	if (r['result'] in (ldap3.core.results.RESULT_SUCCESS, ldap3.core.results.RESULT_SIZE_LIMIT_EXCEEDED)
			and any(e['type'] == 'searchResRef' for e in conn.response)):
		raise search_error(r, "continuation reference")
	if r['result'] == ldap3.core.results.RESULT_SUCCESS:
		return
	if (r['result'] == ldap3.core.results.RESULT_SIZE_LIMIT_EXCEEDED
			or (missing and r['result'] == ldap3.core.results.RESULT_NO_SUCH_OBJECT)):
		raise GroupListIncomplete("{}: {}".format(kwargs['search_base'], r['description']))
	raise search_error(r)

# A helper function for resolving nested groupOfNames groups: ################
# Breadth first: each group comes at its shallowest depth, so the depth limit does not depend on the search order.
def expand_groupOfNames(g):
	H = { }
	# depth 1: the groups of the user, as in the memberOf walk
	level, depth = [g], 0
	while level and (ldap_nested_group_depth is None or depth < ldap_nested_group_depth):
		depth += 1
		found = [ ]
		for m in level:
			group_search(search_base = LDAP_BASE_GROUP,
				search_filter = LDAP_FILTER_GROUP.format(escape_filter_chars(m)),
				search_scope=LDAP_SCOPE_GROUP, attributes = ['dn'])
			for e in conn.entries:
				if not e.entry_dn in H and memberof_regex.match(e.entry_dn):
					H[e.entry_dn] = True
					found.append(e.entry_dn)
		level = found
	return H.keys()

# A helper function for resolving nested memberOf groups: ####################
# breadth first: each group gets its search at its lowest depth, so the order of the memberOf values does not matter
def expand_memberof(g):
	H = { }
	level, depth = dict.fromkeys(g), 0
	while level and (ldap_nested_group_depth is None or depth < ldap_nested_group_depth):
		parents = { }
		for m in level:
			if m in H or not memberof_regex.match(m) or not memberof_filter.match(m):
				continue
			H[m] = True
			# no search for the parents of a group at the depth limit, as ldapmavis-mt
			if ldap_nested_group_depth is not None and ldap_nested_group_depth <= depth + 1:
				continue
			group_search(missing=True, search_base = m, search_filter = '(objectclass=*)',
				search_scope=ldap3.BASE, attributes = ['memberOf'])
			if len(conn.entries) == 0:
				raise GroupListIncomplete("{}: not visible".format(m))
			for e in conn.entries:
				parents.update(dict.fromkeys(e.memberOf))
		level, depth = parents, depth + 1
	return H.keys()


# The universal character string types of BER that ldapmavis-mt and the Perl back-end decode: the codec of each tag
BER_STRING = {0x0c: 'utf-8', 0x1e: 'utf-16-be', 0x1c: 'utf-32-be',
	**dict.fromkeys((0x12, 0x13, 0x16, 0x17, 0x18, 0x1a), 'ascii'),
	**dict.fromkeys((0x07, 0x14, 0x15, 0x19, 0x1b), 'latin-1')}


# One primitive BER element of a character string type (bytes) as a string. None: not valid BER, another type, or more
# bytes after the element
def ber_string(ber):
	if len(ber) < 2 or ber[0] not in BER_STRING:
		return None
	n, offset = ber[1], 2
	if n & 0x80:
		# as ldapmavis-mt: no indefinite length, a length field of at most 4 bytes
		offset += n & 0x7f
		if not 2 < offset <= min(6, len(ber)):
			return None
		n = int.from_bytes(ber[2:offset], 'big')
	if n != len(ber) - offset:
		return None
	try:
		return ber[offset:].decode(BER_STRING[ber[0]])
	except UnicodeDecodeError:
		return None


# An RFC 4514 attribute value without its escapes; a hex pair is one byte of UTF-8; "#": a BER character string.
# None: not UTF-8, or not a character string
def dn_unescape(value):
	if value.startswith('#'):
		return ber_string(bytes.fromhex(value[1:])) if re.fullmatch(r'#(?:[0-9A-Fa-f]{2})+', value) else None
	try:
		return re.sub(rb'\\([0-9A-Fa-f]{2}|.)', lambda m: bytes.fromhex(m.group(1).decode()) if len(m.group(1)) == 2
			else m.group(1), value.encode(), flags=re.S).decode()
	except UnicodeDecodeError:
		return None

# The memberUid value of the login: the uid value equal to the user name, else the uid value of the RDN (ignoring case)
def login_uid(uids, user, dn):
	# ldap3 gives a value that is not UTF-8 as bytes: it is not a login
	uids = [u for u in uids if isinstance(u, str)]
	# ASCII case only (bytes.lower()), as the other back-ends: "ß" is not "ss", U+212A is not "k"
	for u in uids:
		if u.encode().lower() == user.encode().lower():
			return u
	# the uid of the first RDN, also of a multi-valued one; not ldap3 parse_dn(), which refuses "#" in a value and an OID
	rdn = re.match(r'(?:\\.|[^\\,])*', dn, re.S).group()
	for ava in re.findall(r'(?:\\.|[^\\+])+', rdn, re.S):
		m = re.match(r'(?i)(?:uid|userid|0\.9\.2342\.19200300\.100\.1\.1)=(.*)', ava, re.S | re.A)
		if m:
			value = dn_unescape(m.group(1))
			return None if value is None else next((u for u in uids if u.encode().lower() == value.encode().lower()), None)
	return None


# A helper function to improve human readability of LDAP responses: ##########
data_regex = re.compile(r',\s+data\s+([^,]+),')

ad_error_codes = {
	"525": "Invalid credentials.", # "User not found.", actually
	"52e": "Invalid credentials.",
	"530": "Not permitted to logon at this time.",
	"531": "Not permitted to logon at this workstation.",
	"532": "Password expired.",
	"533": "Account disabled.",
	"701": "Account expired.",
	"773": "User must reset password.",
	"775": "User account locked.",
}

# as av_list_set_malformed() of libmavis: a malformed list (a LF) and a FAIL; the daemon then permits nothing
def list_refused(D, set_list, error):
	print(error, file=sys.stderr)
	set_list("\n")
	D.write(MAVIS_FINAL, AV_V_RESULT_FAIL, None)

def translate_ldap_error(conn):
	m = data_regex.search(conn.result["message"])
	if m:
		c = m.group(1)
		if c in ad_error_codes:
			return "Permission denied: " + ad_error_codes[c]

	message = conn.result["description"]
	if conn.result["message"] != "":
		message += ": " + conn.result["message"]
	if message == "invalidCredentials":
		return "Permission denied."
	return "Permission denied (" + message.replace("\n", "") + ")."


# RFC 4517 3.3.13: a fraction is of the last unit; the zone is Z or +HH[MM] / -HH[MM]
GENERALIZED_TIME = re.compile(rb"([0-9]{4})([0-9]{2})([0-9]{2})([0-9]{2})(?:([0-9]{2})([0-9]{2})?)?"
	rb"(?:[.,]([0-9]+))?(?:Z|([+-])([0-9]{2})([0-9]{2})?)")
EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)

def generalized_time(value):
	"""The POSIX time (whole seconds) of an LDAP GeneralizedTime (bytes), or None for another value."""
	m = GENERALIZED_TIME.fullmatch(value)
	if not m:
		return None
	year, month, day, hour, minute, second, fraction, sign, zone_hour, zone_minute = m.groups()
	if int(second or 0) > 60 or int(zone_hour or 0) > 23 or int(zone_minute or 0) > 59:
		return None
	zone = datetime.timedelta(hours=int(zone_hour or 0), minutes=int(zone_minute or 0))
	# datetime has no year 0; the calendar repeats every 400 years (146097 days)
	shift = 400 if year == b"0000" else 0
	try:
		t = datetime.datetime(int(year) + shift, int(month), int(day), int(hour), int(minute or 0),
			tzinfo=datetime.timezone(-zone if sign == b"-" else zone))
	except ValueError:
		return None
	seconds = (t - EPOCH) // datetime.timedelta(seconds=1) - 146097 * 86400 * shift // 400
	# a leap second is the last second of a UTC day
	if second == b"60" and seconds % 86400 != 86340:
		return None
	unit = 1 if second else 60 if minute else 3600
	# the whole seconds of the fraction: a decimal carry from the last digit
	carry = 0
	for digit in reversed(fraction or b""):
		carry = ((digit - 48) * unit + carry) // 10
	return seconds + int(second or 0) + carry

def printable(value):
	"""value (str or bytes) for a log line: other bytes than printable ASCII as \\xHH."""
	return "".join(chr(b) if 32 <= b < 127 else f"\\x{b:02x}" for b in
		(value.encode() if isinstance(value, str) else value))

# An LDAP exception in a request: ERROR, and the next request opens a new connection, with StartTLS
def backend_error(D, e):
	print(e, file=sys.stderr)
	conn.strategy.close()
	D.write(MAVIS_FINAL, AV_V_RESULT_ERROR, "No answer from LDAP backend.")

LDAP_SERVER_TYPE=None
try_once = True

# The main loop: #############################################################
while True:
	D = Mavis()
	if not D.is_tacplus():
		continue
	# this module does not check CHAP, MS-CHAP or MFA: the next module, if any, does; the result stays
	if not (D.is_tacplus_authc or D.is_tacplus_authz or D.av_pairs[AV_A_TACTYPE] == AV_V_TACTYPE_CHAL):
		D.write(MAVIS_DOWN, D.av_pairs.get(AV_A_RESULT), None)
		continue
	if not D.valid():
		continue
	# LDAP strings are UTF-8 (RFC 4511 4.1.2): no entry has a user name that is not
	if not is_utf8(D.user):
		D.write(MAVIS_DOWN, AV_V_RESULT_NOTFOUND, None)
		continue

	if try_once:
		try:
			conn = ldap_connect()
		except Exception:
			# ldap_connect() writes the error and closes the connection
			D.write(MAVIS_FINAL, AV_V_RESULT_ERROR, "No answer from LDAP backend.")
			continue
		try:
			conn.refresh_server_info()
			info = conn.server.info
			if info is None:
				# the server can refuse the root DSE to LDAP_USER: the generic type, as in ldapmavis-mt
				print("no root DSE: the LDAP server type is generic", file=sys.stderr)
			# Check for MS AD LDAP
			elif '1.2.840.113556.1.4.800' in map(lambda x: x[0], info.supported_features):
				LDAP_SERVER_TYPE = "microsoft"
				if LDAP_FILTER == None:
					LDAP_FILTER = '(&(objectclass=user)(sAMAccountName={}))'
				LDAP_USER = conn.user
				if LDAP_SKIP_POSIXGROUP is None:
					LDAP_SKIP_POSIXGROUP = "1"
				if LDAP_SKIP_GROUPOFNAMES is None:
					LDAP_SKIP_GROUPOFNAMES = "1"

			if info is not None and info.vendor_name != None:
				if (LDAP_USER == None or LDAP_PASSWD == None) and '389 Project' in info.vendor_name:
					print('\
The 389 directory server will not return the memberOf attribute for anonymous binds. \
Please set the LDAP_USER and LDAP_PASSWD environment variables.', file=sys.stderr)

			has_extension_password_modify = None
			if info is not None and '1.3.6.1.4.1.4203.1.11.1' in map(lambda x: x[0], info.supported_extensions):
				has_extension_password_modify = 1

			if LDAP_SERVER_TYPE == None:
				LDAP_SERVER_TYPE="generic"
				if LDAP_FILTER == None:
					LDAP_FILTER = '(&(objectclass=posixaccount)(uid={}))'
			try_once = False
		except Exception as e:
			# the next request opens a new connection
			backend_error(D, e)
			continue

	elif conn.closed:
		# bind() would open a new socket without StartTLS
		try:
			conn = ldap_connect()
		except Exception:
			D.write(MAVIS_FINAL, AV_V_RESULT_ERROR, "No answer from LDAP backend.")
			continue

	else:
		# a bind per request: a closed connection gives ERROR here, and the next request opens a new one
		try:
			bound = ldap_bind(conn)
		except (ldap3.core.exceptions.LDAPException, OSError) as e:
			backend_error(D, e)
			continue
		if not bound:
			D.write(MAVIS_FINAL, AV_V_RESULT_ERROR, "LDAP bind failure.")
			continue

	# a search or a password change that fails is a backend error, not the end of the back-end
	try:
		ldap_search(search_base=LDAP_BASE, search_scope=LDAP_SCOPE,
			search_filter=LDAP_FILTER.format(escape_filter_chars(D.user)),
			attributes=["memberOf", "shadowExpire", "uidNumber", "gidNumber",
				"loginShell", "homeDirectory", "sshPublicKey", "krbPasswordExpiration",
				"uid", LDAP_TACMEMBER])
		if len(conn.entries) == 0:
			D.write(MAVIS_DOWN, AV_V_RESULT_NOTFOUND, None)
			continue
		elif len(conn.entries) != 1:
			D.write(MAVIS_FINAL, AV_V_RESULT_FAIL, "User name not unique.")
			continue

		entry = conn.entries[0]

		user_msg = None
		if D.is_tacplus_authc:
			if LDAP_SERVER_TYPE == "generic":
				expiry = None
				if len (entry.shadowExpire) > 0:
					if int(entry.shadowExpire[0]) > -1:
						expiry = int(entry.shadowExpire[0]) * 86400
				else:
					if len (entry.krbPasswordExpiration) > 0:
						# the bytes: ldap3 gives a value that is not UTF-8 as bytes, others as str
						value = entry.krbPasswordExpiration.raw_values[0]
						expiry = generalized_time(value)
						# a malformed value does not refuse the login; the user bind checks the password
						if expiry is None:
							# MAVIS reads stderr lines of up to 8191 bytes
							dn = entry.entry_dn.encode()
							print(f'krbPasswordExpiration "{printable(value[:64])}{"..." if len(value) > 64 else ""}" '
								f'of {printable(dn[:1024])}{"..." if len(dn) > 1024 else ""} is not a GeneralizedTime: no expiry',
								file=sys.stderr, flush=True)
				if expiry is not None:
					if expiry < time.time():
						user_msg = "Password has expired."
						if D.get_caller_cap_chpw() and has_extension_password_modify is not None:
							D.password_mustchange(True)
						else:
							D.write(MAVIS_FINAL, AV_V_RESULT_FAIL, user_msg)
							continue
					else:
						D.set_expiry(expiry)
		# before the group walk: a wrong password is a FAIL also if a group search fails
			bound = user_bind(entry.entry_dn, D.password)
			chpw_conn = user_conn
			if not bound:
				if (LDAP_SERVER_TYPE == "microsoft" and D.get_caller_cap_chpw()
					and user_conn.result["result"] == ldap3.core.results.RESULT_INVALID_CREDENTIALS
					and re.search(r"DSID-.*, data (532|773)[, ]", user_conn.result["message"])):
					D.password_mustchange(True)
					user_msg = translate_ldap_error(user_conn)
					# the failed bind left user_conn anonymous (RFC 4511 4.2.1), and AD refuses the change there
					chpw_conn = conn
				else:
					D.write(MAVIS_FINAL, AV_V_RESULT_FAIL, translate_ldap_error(user_conn))
					continue

		D.set_dn(entry.entry_dn)

		if len(entry.uidNumber) > 0:
			D.set_uid(entry.uidNumber[0])
		if len(entry.loginShell) > 0:
			D.set_shell(entry.loginShell[0])
		if len(entry.homeDirectory) > 0:
			D.set_home(entry.homeDirectory[0])

		L = None
		# LDAP_SKIP_MEMBEROF=1: as a user without memberOf, as in the Perl back-end and ldapmavis-mt
		if len(entry.memberOf) > 0 and LDAP_SKIP_MEMBEROF != "1":
			L = expand_memberof(entry.memberOf)
		elif LDAP_SKIP_GROUPOFNAMES != "1":
			L = expand_groupOfNames(entry.entry_dn)

		TACMEMBER = [];

		if L is not None:
			try:
				value = quote_list(D.user, "MEMBEROF", L)
			except ValueError as e:
				list_refused(D, D.set_memberof, e)
				continue
			if value:
				D.set_memberof(value)
			TACMEMBER.extend([memberof_regex.sub(r'\1', l) for l in L])
		TACMEMBER.extend(entry[LDAP_TACMEMBER])

		if LDAP_TACMEMBER_MAP_OU != None:
			for ou in entry.entry_dn.split(','):
				r = ou_regex.match(ou)
				if r:
					TACMEMBER.append(r.group(1))

		if len(entry.gidNumber) > 0:
			D.set_gid(entry.gidNumber[0])
		# also without a gidNumber: memberUid makes a user a member of a posixGroup
		if LDAP_SKIP_POSIXGROUP != "1":
			GIDS = []
			if len(entry.gidNumber) > 0:
				GIDS.append(entry.gidNumber[0])
				group_search(search_base=LDAP_BASE_POSIXGROUP, search_scope=LDAP_SCOPE_POSIXGROUP,
					search_filter='(&(objectclass=posixGroup)(gidNumber={}))'.format(escape_bytes(entry.gidNumber[0])),
					attributes=["cn"])
				# each posixGroup with the primary gid, with each name
				for e in conn.entries:
					TACMEMBER.extend(e.cn)
			# memberUid holds the uid of the login (caseExactIA5Match): not the user name, not another uid value
			uid = login_uid(entry.uid, D.user, entry.entry_dn)
			if uid is not None:
				group_search(search_base=LDAP_BASE_POSIXGROUP, search_scope=LDAP_SCOPE_POSIXGROUP,
					search_filter='(&(objectclass=posixGroup)(memberUid={}))'.format(escape_bytes(uid)),
					attributes=["cn", "gidNumber"])
				for e in conn.entries:
					TACMEMBER.extend(e.cn)
					GIDS.extend(e.gidNumber)
			elif len(entry.uid) > 0:
				print("user {}: no uid value of the entry is the login or the uid of the RDN: no memberUid search"
					.format(D.user), file=sys.stderr)
			# GIDS comes from this lookup only; Mavis.write() does not send an empty value
			D.set_gids(",".join(GIDS))

		try:
			value = quote_list(D.user, "TACMEMBER", TACMEMBER)
		except ValueError as e:
			list_refused(D, D.set_tacmember, e)
			continue
		if value:
			D.set_tacmember(value)

		value = quote_list(D.user, "SSHKEY", entry.sshPublicKey)
		if value:
			D.set_sshpubkey(value)

		# the password change comes last: a failed group search leaves the old password
		if D.is_tacplus_chpw:
			if LDAP_SERVER_TYPE != "microsoft" and has_extension_password_modify is None:
				D.write(MAVIS_FINAL, AV_V_RESULT_FAIL, "Password change is unsupported.")
				continue
			if chpw_conn is user_conn:
				# the server can have closed user_conn in the group walk; no new bind on a good one (ppolicy grace logins)
				try:
					# "Who am I?" (RFC 4532); extended() sends it also if the root DSE does not list it
					user_conn.extended('1.3.6.1.4.1.4203.1.11.3')
				except (ldap3.core.exceptions.LDAPException, OSError) as e:
					print(e, file=sys.stderr)
					user_conn.strategy.close()
					if not user_bind(entry.entry_dn, D.password):
						D.write(MAVIS_FINAL, AV_V_RESULT_FAIL, translate_ldap_error(user_conn))
						continue
					chpw_conn = user_conn
			if ((LDAP_SERVER_TYPE == "microsoft"
					and not chpw_conn.extend.microsoft.modify_password(
					entry.entry_dn, D.password_new, D.password))
				or  (LDAP_SERVER_TYPE == "generic"
					and not chpw_conn.extend.standard.modify_password (
					entry.entry_dn, D.password, D.password_new))):
				D.write(MAVIS_FINAL, AV_V_RESULT_FAIL, translate_ldap_error(chpw_conn))
				continue
			user_msg = "Password change was successful."
			D.password_mustchange(False)

		if D.is_tacplus_authc:
			D.remember_password(False)

		D.write(MAVIS_FINAL, AV_V_RESULT_OK, user_msg)
	except GroupListIncomplete as e:
		print(e, file=sys.stderr)
		print("user {}: the group list is not complete, the answer fails".format(D.user), file=sys.stderr)
		D.write(MAVIS_FINAL, AV_V_RESULT_FAIL, None)
	except (ldap3.core.exceptions.LDAPSASLPrepError, UnicodeEncodeError) as e:
		# ldap3 refuses the password or the new password (RFC 4013; bytes that are not UTF-8), before it sends it
		print("user {}: {}".format(D.user, e), file=sys.stderr)
		D.write(MAVIS_FINAL, AV_V_RESULT_FAIL, "Password has a character that is not permitted.")
	except (ldap3.core.exceptions.LDAPException, OSError) as e:
		backend_error(D, e)

# End
