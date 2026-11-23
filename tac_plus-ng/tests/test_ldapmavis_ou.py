"""OU membership from LDAP parent RDNs through ldapmavis-mt."""

import os
import tempfile
import unittest

from tactest import DaemonTestCase
from test_ldapmavis import BASE, LDAPMAVIS, MODULE, READER, SLAPD, Slapd, setenv, slapd_arg


@unittest.skipUnless(os.access(SLAPD, os.X_OK), "no OpenLDAP slapd")
@unittest.skipUnless(os.path.exists(LDAPMAVIS), "the build has no ldapmavis-mt (OpenLDAP or pthreads missing)")
class LdapOuMapping(DaemonTestCase):
    CONFIG = None

    def test_map_ou_in_multivalued_rdn(self):
        """Map each OU in a parent RDN and keep the DN spelling of its escaped values."""
        entries = rf"""
dn: cn=lab+ou=qa\+lab,ou=people,{BASE}
objectClass: organizationalUnit
objectClass: extensibleObject
ou: qa+lab
cn: lab

dn: ou=ops+uid=west,cn=lab+ou=qa\+lab,ou=people,{BASE}
objectClass: organizationalUnit
objectClass: extensibleObject
ou: ops
uid: west

dn: uid=vera+ou=leaf,ou=ops+uid=west,cn=lab+ou=qa\+lab,ou=people,{BASE}
objectClass: inetOrgPerson
objectClass: extensibleObject
uid: vera
ou: leaf
cn: Vera
sn: Vera
userPassword: verapw
"""
        workdir = os.path.dirname(self.scratch_file("slapd", ""))
        slapd = Slapd(tempfile.mkdtemp(prefix="slapd-", dir=workdir), entries)
        self.addCleanup(slapd.stop)
        slapd.start()
        module = MODULE.substitute(module="external-mt", url=slapd.url, base=BASE, uid="%s",
                                   extra=setenv({"LDAP_USER": READER, "LDAP_PASSWD": "readerpw",
                                                 "LDAP_TACMEMBER_MAP_OU": "1", "LDAP_SKIP_STARTTLS": "1"}),
                                   exec=f'"{LDAPMAVIS}" "ldapmavis-mt"')
        # slapd sends the plus sign as a hex escape in the DN.
        escaped_ou = slapd_arg(r"qa\2Blab")
        d = self.start_daemon(module + f"""
    user backend = mavis
    login backend = mavis
    group ops {{ }}
    group people {{ }}
    group leaf {{ }}
    group {escaped_ou} {{ }}
    ruleset {{
        rule {{
            script {{
                if (member == ops && member == people && member == {escaped_ou} && member != leaf) {{
                    permit
                }}
                deny
            }}
        }}
    }}
""")
        with d.connect() as c:
            r = c.ascii_login("vera", "verapw")
        self.assertEqual(r.status_name, "PASS", r)
