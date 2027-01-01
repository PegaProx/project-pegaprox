# -*- coding: utf-8 -*-
"""
PegaProx LDAP Authentication - Layer 4
"""

import copy
import json
import logging
import re
import time
import hashlib
import base64
import uuid
from datetime import datetime

from pegaprox.core.db import get_db
from pegaprox.globals import users_db
from pegaprox.models.permissions import ROLE_VIEWER, ROLE_ADMIN, ROLE_USER

def get_ldap_settings() -> dict:
    """Get LDAP configuration from server settings"""
    from pegaprox.api.helpers import load_server_settings
    settings = load_server_settings()
    config = {
        'enabled': settings.get('ldap_enabled', False),
        'server': settings.get('ldap_server', ''),
        'port': settings.get('ldap_port', 389),
        'use_ssl': settings.get('ldap_use_ssl', False),
        'use_starttls': settings.get('ldap_use_starttls', False),
        'bind_dn': settings.get('ldap_bind_dn', ''),
        'bind_password': get_db()._decrypt(settings.get('ldap_bind_password', '')),  # MK: Decrypt - stored encrypted since 0.6.5
        'base_dn': settings.get('ldap_base_dn', ''),
        'user_filter': settings.get('ldap_user_filter', '(&(objectClass=person)(sAMAccountName={username}))'),
        'username_attribute': settings.get('ldap_username_attribute', 'sAMAccountName'),
        'email_attribute': settings.get('ldap_email_attribute', 'mail'),
        'display_name_attribute': settings.get('ldap_display_name_attribute', 'displayName'),
        'group_base_dn': settings.get('ldap_group_base_dn', ''),
        'group_filter': settings.get('ldap_group_filter', '(&(objectClass=group)(member={user_dn}))'),
        'admin_group': settings.get('ldap_admin_group', ''),
        'user_group': settings.get('ldap_user_group', ''),
        'viewer_group': settings.get('ldap_viewer_group', ''),
        'default_role': settings.get('ldap_default_role', ROLE_VIEWER),
        'auto_create_users': settings.get('ldap_auto_create_users', True),
        # NS: Mar 2026 - default off, most AD envs use internal CAs not in system trust store (#108)
        # MK Nov 2026 - on for a new setup, and such a CA goes into ldap_ca_cert now
        # (load_server_settings keeps an older directory on what it had)
        'verify_tls': settings.get('ldap_verify_tls', False),
        'ca_cert': settings.get('ldap_ca_cert', '') or '',
        # MK: Feb 2026 - Custom group→role mappings for custom roles & tenants
        # Format: [{"group_dn": "CN=...", "role": "custom_role_name", "tenant": "tenant_id", "permissions": [...]}]
        'group_mappings': settings.get('ldap_group_mappings', []),
    }
    # NS: Feb 2026 - Debug log when LDAP is enabled but looks misconfigured
    if config['enabled'] and (not config['server'] or not config['base_dn']):
        # Dump raw DB values for the missing fields
        try:
            db = get_db()
            cursor = db.conn.cursor()
            cursor.execute("SELECT key, value FROM server_settings WHERE key IN ('ldap_server', 'ldap_base_dn')")
            raw_rows = {row['key']: row['value'] for row in cursor.fetchall()}
            logging.warning(f"[LDAP] Settings loaded but incomplete: enabled={config['enabled']}, "
                           f"server='{config['server']}', base_dn='{config['base_dn']}'. "
                           f"Raw DB values: {raw_rows}")
        except Exception as e:
            logging.warning(f"[LDAP] Settings loaded but incomplete: enabled={config['enabled']}, "
                           f"server='{config['server']}', base_dn='{config['base_dn']}'. "
                           f"DB keys present: {[k for k in settings if k.startswith('ldap_')]} (raw dump failed: {e})")
    return config


# MK Nov 2026 - room for a root and a few intermediates. A whole system bundle is not what
# the field is for, the system trust store is used when it is empty
LDAP_CA_CERT_MAX = 64 * 1024

LDAP_TLS_HINT = ('If the directory certificate comes from an internal CA, paste that CA '
                 'certificate into "CA Certificate" in the LDAP settings. Turning off "Verify TLS '
                 'Certificate" is the last resort: anyone on the network path can then pose as '
                 'the directory.')


# MK Nov 2026 - the body is base64 and whitespace only, so a match cannot run on over the
# next marker: '(.*?)' tried every END from every BEGIN, and a field of BEGIN markers alone
# took over a second of the hub. A block with anything else in it stays outside and is
# turned down as text besides the certificates
_CERT_BLOCK = re.compile(r'-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]*)-----END CERTIFICATE-----')


def ldap_ca_cert_clean(value):
    """The CA certificate field as it is stored, and why it cannot be stored.

    Returns (pem, None) or ('', error). Empty is fine. Otherwise the text is one or more
    BEGIN/END CERTIFICATE blocks with nothing but whitespace around them, each block has to
    load as a certificate the way ldap3 will load it, and what is stored is the blocks
    written out again. Text around them, a private key above all, is turned down rather
    than kept: the field goes out with every settings read and every backup."""
    if value is None:
        return '', None
    if not isinstance(value, str):
        return '', 'The LDAP CA certificate must be PEM text'
    text = value.strip()
    if not text:
        return '', None
    if len(text) > LDAP_CA_CERT_MAX:
        return '', (f'The LDAP CA certificate is larger than {LDAP_CA_CERT_MAX // 1024} KB. Paste '
                    f'the CA that issued the directory certificate, not a whole bundle.')
    unreadable = ('The LDAP CA certificate could not be read. Paste one or more PEM certificates, '
                  'each starting with -----BEGIN CERTIFICATE-----.')
    outside = _CERT_BLOCK.sub('', text)
    if re.search(r'private\s*key', outside, re.I):
        return '', ('The LDAP CA certificate field holds a private key. Paste only the CA '
                    'certificate, the key stays on the CA.')
    if outside.strip():
        return '', ('The LDAP CA certificate field holds text besides the certificates. Paste only '
                    'the -----BEGIN CERTIFICATE----- blocks.')
    import binascii
    import ssl
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding
    blocks = []
    for body in _CERT_BLOCK.findall(text):
        # one certificate per block, parsed as such: an empty block decodes to nothing,
        # which ssl took for no CA data at all and stored, and every TLS login failed on it
        try:
            cert = x509.load_der_x509_certificate(base64.b64decode(''.join(body.split()), validate=True))
            blocks.append(cert.public_bytes(Encoding.PEM).decode().strip())
        except (binascii.Error, ValueError, TypeError):
            return '', unreadable
    if not blocks:
        return '', unreadable
    pem = '\n'.join(blocks)
    try:
        ssl.create_default_context(cadata=pem)
    except (ssl.SSLError, ValueError):
        return '', unreadable
    return pem, None


def ldap_ca_cert_error(value):
    """Why `value` cannot be the CA certificate of the directory, None when it can."""
    return ldap_ca_cert_clean(value)[1]


def ldap_split_server(value):
    """(host, use_ssl, port) of a server field. use_ssl and port are None unless the field
    is an ldap:// or ldaps:// URL, whose scheme ldap3 takes over the LDAPS toggle and whose
    port over the port setting. The host comes back without the scheme, as ldap3 reads it."""
    text = str(value or '').strip()
    low = text.lower()
    if low.startswith('ldaps://'):
        use_ssl, rest = True, text[8:]
    elif low.startswith('ldap://'):
        use_ssl, rest = False, text[7:]
    else:
        return text, None, None
    rest = rest.rstrip('/')
    port = None
    if rest.startswith('['):
        host, sep, tail = rest[1:].partition(']')
        if sep:
            rest = host
            if tail.startswith(':') and tail[1:].isdecimal():
                port = int(tail[1:])
    elif rest.count(':') == 1:
        host, _, tail = rest.partition(':')
        if tail.isdecimal():
            rest, port = host, int(tail) or None
    return rest, use_ssl, port


def ldap_transport(server, use_ssl, use_starttls, verify):
    """What a login with these settings runs over: ('ldaps' | 'starttls' | 'plain', checked).

    MK Nov 2026 - read the way ldap_authenticate and ldap3 act on them, not off the toggles
    alone: a scheme in the server wins over the LDAPS toggle, STARTTLS is skipped while that
    toggle is on, and the certificate is only checked when one of the toggles built the Tls
    (LDAPS through the scheme alone runs on ldap3's default, which checks nothing). The tab
    note and the test say this, so they do not call a plain bind checked."""
    scheme_ssl = ldap_split_server(server)[1]
    ssl_on = bool(use_ssl) if scheme_ssl is None else scheme_ssl
    if ssl_on:
        kind = 'ldaps'
    elif use_starttls and not use_ssl:
        kind = 'starttls'
    else:
        kind = 'plain'
    return kind, kind != 'plain' and bool(verify) and bool(use_ssl or use_starttls)


def ldap_tls(use_tls, verify, ca_cert=''):
    """The ldap3 Tls for LDAPS or STARTTLS, None for plain LDAP.

    With the check on, the certificate is checked against the pasted CA when there is one
    (and only against it), against the system trust store when there is none."""
    if not use_tls:
        return None
    import ssl
    from ldap3 import Tls
    if not verify:
        return Tls(validate=ssl.CERT_NONE)
    ca = str(ca_cert or '').strip()
    if ca:
        return Tls(validate=ssl.CERT_REQUIRED, ca_certs_data=ca)
    return Tls(validate=ssl.CERT_REQUIRED)


def _is_ip(host):
    import ipaddress
    try:
        ipaddress.ip_address(str(host).strip('[]'))
        return True
    except ValueError:
        return False


def ldap_tls_hint(err, server=''):
    """What an admin can do about a failed TLS handshake, '' when `err` is something else."""
    import ssl
    text = str(err).lower()
    # ldap3's own host name check, after a handshake the CA was fine with. It matches DNS
    # names only on newer Pythons, so an IP address in the server field never passes there
    if "doesn't match any name" in text:
        if _is_ip(ldap_split_server(server)[0]):
            return ('The certificate is checked against the server name, and the IP address in '
                    'the server field did not pass that check. Enter the DNS name the directory '
                    'certificate carries.')
        return ('The directory certificate does not name this server. Enter the DNS name the '
                'certificate was issued for.')
    if 'certificate has expired' in text or 'not yet valid' in text:
        return 'The directory certificate has expired or is not valid yet. Renew it on the directory.'
    if isinstance(err, ssl.SSLError) or 'certificate' in text or 'ssl' in text or 'tls' in text:
        return LDAP_TLS_HINT
    return ''


LDAP_REFERRAL_HINT = ('The directory referred the search to another server, and PegaProx does not '
                      'follow that referral (with the certificate check on, it would reach that '
                      'server unchecked). Use the Global Catalog port (3268, or 3269 with LDAPS) or a '
                      'base DN inside the domain of this server.')


def ldap_bind_answer(conn):
    """What the directory answered a bind with, for the log and the test."""
    result = getattr(conn, 'result', None) or {}
    return f"{result.get('result', '?')} {result.get('description') or ''}".strip()


def ldap_referrals(conn):
    """The referral URLs the last search on `conn` answered with instead of entries."""
    out = []
    result = getattr(conn, 'result', None) or {}
    if result.get('result') == 10:
        out.extend(result.get('referrals') or [])
    for ref in getattr(conn, 'response', None) or []:
        if isinstance(ref, dict) and ref.get('type') == 'searchResRef':
            out.extend(ref.get('uri') or [])
    return [str(r) for r in out]


# MK Jan 2027 - the answers of a search the directory could not finish this time: time, size
# and admin limit, busy, unavailable, other. None of them says "in no group". ldap3 raises
# 11, 51, 52 and 80, and hands 3 and 4 back as the result beside the entries sent so far
LDAP_SEARCH_CUT_SHORT = (3, 4, 11, 51, 52, 80)
# what the root DSE of Active Directory and of AD LDS lists among its capabilities. Those
# know the chain rule, so a nested group search they fail did not run
LDAP_AD_CAPABILITIES = ('1.2.840.113556.1.4.800', '1.2.840.113556.1.4.1851')
# the nested group search walks the membership graph and is the slow one of a sign-in: it
# gets more than the 10 s the connection waits for an answer otherwise
LDAP_NESTED_SEARCH_TIMEOUT = 30


def ldap_is_active_directory(server):
    """Whether the root DSE `server` read names Active Directory (or AD LDS)."""
    try:
        features = getattr(getattr(server, 'info', None), 'supported_features', None) or []
        oids = {f[0] if isinstance(f, (tuple, list)) else str(f) for f in features}
    except Exception:
        return False
    return any(o in oids for o in LDAP_AD_CAPABILITIES)


def ldap_search_cut_short(conn, err=None, active_directory=False, follows_referrals=True):
    """Whether the last search on `conn`, or `err` when it raised, left its entries short
    of the whole answer.

    Any failure does on Active Directory, which knows every filter PegaProx sends, but a
    referral while referrals are not followed (the certificate is checked): a base another
    domain holds is referred at every sign-in, as before. Elsewhere a directory refuses the
    AD chain rule as such, at every sign-in, and that says nothing about the groups: there
    only an answer from LDAP_SEARCH_CUT_SHORT, a lost connection or a timeout does."""
    if err is None:
        code = (getattr(conn, 'result', None) or {}).get('result')
        if active_directory:
            return code not in (0, None) and (follows_referrals or code != 10)
        return code in LDAP_SEARCH_CUT_SHORT
    if active_directory:
        return True
    from ldap3.core.exceptions import LDAPOperationResult, LDAPCommunicationError, LDAPResponseTimeoutError
    if isinstance(err, LDAPOperationResult):
        return err.result in LDAP_SEARCH_CUT_SHORT
    return isinstance(err, (LDAPCommunicationError, LDAPResponseTimeoutError, OSError))


# auth_source values an LDAP login owns and may therefore refresh. Mirrors
# OIDC_AUTH_SOURCES in oidc.py: 'local', 'oidc' and 'entra' rows belong to somebody
# else and must never be adopted by a directory login. MK Sep 2026
LDAP_AUTH_SOURCES = ('ldap',)

# MK Dec 2026 - the attributes that name a directory entry for good. A move to another OU
# or a rename changes the DN, never these. In the order they are taken: Active Directory,
# OpenLDAP (and 389 DS with its entryUUID plugin), 389 DS, FreeIPA
LDAP_ENTRY_ID_ATTRIBUTES = ('objectGUID', 'entryUUID', 'nsUniqueId', 'ipaUniqueID')


def ldap_entry_id_attributes(server):
    """The id attributes the user search may ask `server` for.

    ldap3 checks every requested name against the schema it read from the server and
    raises on one it does not know, and AD has no entryUUID, OpenLDAP no objectGUID. So
    only those the schema has; without a schema all of them, and the server leaves out
    the ones it does not know (RFC 4511 4.5.1.8)."""
    schema = getattr(server, 'schema', None)
    known = getattr(schema, 'attribute_types', None) if schema is not None else None
    if not known:
        return list(LDAP_ENTRY_ID_ATTRIBUTES)
    return [a for a in LDAP_ENTRY_ID_ATTRIBUTES if a in known]


def _entry_id_value(attribute, raw):
    """One id value as stored: objectGUID as the usual GUID string (it comes as 16 bytes,
    the first three fields little-endian), the others as the text they are, lower case."""
    if isinstance(raw, str):
        raw = raw.encode('utf-8')
    if not isinstance(raw, (bytes, bytearray)) or not raw or len(raw) > 128:
        return ''
    raw = bytes(raw)
    if attribute == 'objectGUID' and len(raw) == 16:
        return str(uuid.UUID(bytes_le=raw))
    try:
        return raw.decode('utf-8').strip().strip('{}').strip().lower()
    except UnicodeDecodeError:
        return raw.hex()


def _raw_values(entry, attribute):
    getter = getattr(entry, 'entry_raw_attribute', None)
    if getter is None:
        return []
    try:
        return list(getter(attribute) or [])
    except Exception:
        return []


def ldap_entry_identity(entry, username_attribute):
    """(ids, names) of a search result entry.

    ids are 'attribute:value' for each id attribute the entry came with, in the order of
    LDAP_ENTRY_ID_ATTRIBUTES; the first one is what an account stores (ldap_entry_id).
    names are the values of the username attribute, lower case: more than one where the
    attribute holds several (a uid with two values)."""
    ids = []
    for attribute in LDAP_ENTRY_ID_ATTRIBUTES:
        values = _raw_values(entry, attribute)
        value = _entry_id_value(attribute, values[0]) if values else ''
        if value:
            ids.append(f'{attribute}:{value}')
    names = []
    for raw in _raw_values(entry, username_attribute):
        name = raw.decode('utf-8', 'replace') if isinstance(raw, (bytes, bytearray)) else str(raw)
        name = name.strip().lower()
        if name and name not in names:
            names.append(name)
    return ids, names


def ldap_authenticate(username: str, password: str) -> dict:
    """Authenticate user against LDAP/Active Directory
    
    Returns dict with user info on success, or {'error': '...'} on failure.
    NS: We do a two-step bind: first with service account to find the user DN,
    then re-bind with the user's own credentials to verify password.
    """
    ldap_config = get_ldap_settings()
    
    if not ldap_config['enabled']:
        return {'error': 'LDAP not enabled'}
    
    if not ldap_config['server'] or not ldap_config['base_dn']:
        # NS: Feb 2026 - Better diagnostic: tell them WHAT is missing
        missing = []
        if not ldap_config['server']:
            missing.append('server')
        if not ldap_config['base_dn']:
            missing.append('base_dn')
        logging.warning(f"[LDAP] LDAP not configured - missing: {', '.join(missing)}. "
                       f"Check that LDAP settings have been saved (not just tested). "
                       f"enabled={ldap_config['enabled']}, server='{ldap_config['server']}', base_dn='{ldap_config['base_dn']}'")
        return {'error': 'LDAP not configured'}
    
    # NS: SECURITY - Reject empty passwords (LDAP servers allow unauthenticated bind with empty password!)
    if not password or not password.strip():
        logging.warning(f"[LDAP] Rejected empty password for user '{username}'")
        return {'error': 'Invalid LDAP credentials'}
    
    # MK: SECURITY - Sanitize username against LDAP injection
    # LDAP special chars that can manipulate filters: * ( ) \ / NUL
    ldap_dangerous_chars = ['*', '(', ')', '\\', '\x00', '/', '\n', '\r']
    for char in ldap_dangerous_chars:
        if char in username:
            logging.warning(f"[LDAP] Rejected username with LDAP injection chars: '{username[:20]}'")
            return {'error': 'Invalid username characters'}
    
    try:
        import ldap3
        from ldap3 import Server, Connection, ALL, SUBTREE
        from ldap3.utils.conv import escape_filter_chars  # NS: Proper LDAP escaping
    except ImportError:
        logging.error("[LDAP] ldap3 module not installed. Run: pip install ldap3")
        return {'error': 'LDAP module not installed'}
    
    server_url = ldap_config['server']
    port = int(ldap_config['port'])
    # MK Nov 2026 - ldap3 follows a referral on a connection of its own, built without the
    # CA and the check: from LDAPS an ldap:// referral binds in plain text, after STARTTLS it
    # runs STARTTLS checking nothing. With the check on that would undo it, so referrals are
    # not followed then. Without the check they still are, so installs that rely on them (a
    # base DN at the forest root) keep working. That is not free: LDAPS without the check
    # only keeps out someone who listens, and an ldap:// referral gives up even that
    follow = not ldap_transport(server_url, ldap_config['use_ssl'], ldap_config['use_starttls'],
                                ldap_config.get('verify_tls', False))[1]
    
    try:
        # MK: Build server with optional TLS
        # NS: Feb 2026 - SECURITY: configurable TLS cert verification (default CERT_NONE for backwards compat)
        tls_config = None
        if ldap_config['use_ssl'] or ldap_config['use_starttls']:
            verify_tls = ldap_config.get('verify_tls', False)
            if not verify_tls:
                logging.warning("[LDAP] TLS certificate verification disabled - MITM risk")
            tls_config = ldap_tls(True, verify_tls, ldap_config.get('ca_cert', ''))
        else:
            # MK Sep 2026 - the warning above only fires INSIDE the TLS branch, so the one
            # configuration that has no protection at all was the only one that said nothing.
            # Both toggles defaulted to off, which made this the state an operator landed in by
            # filling in a server and a bind DN and touching nothing else (a setup from before
            # Nov 2026 still runs on those defaults, see load_server_settings). Three binds follow
            # on this connection and the middle one carries the END USER'S password, not just
            # ours. Refusing outright would break installs that run LDAP on a trusted segment
            # on purpose, so this says it loudly instead and leaves that call to a release.
            logging.warning(
                "[LDAP] neither ldap_use_ssl nor ldap_use_starttls is set for %s:%s - the "
                "service-account bind DN and password, every user password checked against "
                "this directory, and the group lookup all cross the network in plaintext. "
                "Enable LDAPS or STARTTLS in Settings unless this link is physically trusted.",
                server_url, port)
        
        server = Server(server_url, port=port, use_ssl=ldap_config['use_ssl'], 
                       tls=tls_config, get_info=ALL, connect_timeout=10)
        
        # Step 1: Bind with service account to search for user
        bind_dn = ldap_config['bind_dn']
        bind_password = ldap_config['bind_password']
        
        # NS: STARTTLS has to happen BEFORE bind! auto_bind was sending creds in plaintext
        # MK found this during the Feb audit... pretty bad tbh
        use_starttls = ldap_config['use_starttls'] and not ldap_config['use_ssl']
        
        if bind_dn and bind_password:
            conn = Connection(server, user=bind_dn, password=bind_password, raise_exceptions=True,
                              auto_referrals=follow)
        else:
            # Anonymous bind (some LDAP servers allow this)
            conn = Connection(server, raise_exceptions=True, auto_referrals=follow)
        
        conn.open()
        if use_starttls:
            conn.start_tls()
        # MK Nov 2026 - bind() raises on a refusal like a wrong password, but some answers
        # (a referral, a SASL step, compare or limit results) come back as False, and all
        # three binds below went on as if they had worked. A bind counts when it says so
        if not conn.bind():
            logging.warning(f"[LDAP] The directory did not accept the service account bind: {ldap_bind_answer(conn)}")
            return {'error': 'LDAP authentication failed'}
        
        # Step 2: Search for user
        # NS: SECURITY - Use ldap3's escape_filter_chars to prevent LDAP injection
        safe_username = escape_filter_chars(username)
        user_filter = ldap_config['user_filter'].replace('{username}', safe_username)
        search_base = ldap_config['base_dn']
        
        attributes = [
            ldap_config['username_attribute'],
            ldap_config['email_attribute'],
            ldap_config['display_name_attribute'],
            'memberOf',  # NS: AD stores group membership directly on user
            # Issue #70 (abyss1): 'dn' is NOT a valid LDAP attribute -- AD rejects it.
            # entry_dn is always returned implicitly by ldap3.
        ]
        # MK Dec 2026 - and the id of the entry, which tells the login which account it has
        attributes += [a for a in ldap_entry_id_attributes(server) if a not in attributes]

        conn.search(search_base, user_filter, search_scope=SUBTREE, attributes=attributes)
        
        if not conn.entries:
            refs = ldap_referrals(conn)
            conn.unbind()
            if refs:
                logging.warning(f"[LDAP] The search for '{username}' was referred to {', '.join(refs)}, "
                                f"which is not followed{' with the certificate check on' if not follow else ''}. "
                                f"Use the Global Catalog port (3268/3269) or a base DN inside the domain.")
            logging.info(f"[LDAP] User '{username}' not found in directory")
            return {'error': 'User not found in LDAP'}
        
        user_entry = conn.entries[0]
        user_dn = str(user_entry.entry_dn)
        entry_ids, entry_names = ldap_entry_identity(user_entry, ldap_config['username_attribute'])
        # a refused bind names the entry it was tried on as well: the login counts a wrong
        # password against that entry's account, however the name was spelled
        refused = {'error': 'Invalid LDAP credentials', 'username': username, 'user_dn': user_dn,
                   'entry_ids': entry_ids, 'entry_names': entry_names}

        # Extract user attributes
        email = str(user_entry[ldap_config['email_attribute']]) if ldap_config['email_attribute'] in user_entry else ''
        display_name = str(user_entry[ldap_config['display_name_attribute']]) if ldap_config['display_name_attribute'] in user_entry else username
        
        # Get group memberships from memberOf attribute (AD style)
        member_of = []
        # MK Jan 2027 - False once a group lookup below did not go through, and never True
        # again. member_of then holds what had arrived, and the mapping of that is no
        # verdict: no group maps to the default role without a tenant, and a tenant's custom
        # role or a pool grant on a group is what holds an account in. ldap_build_user_row
        # leaves the stored access as it is then, as oidc_build_user_row does
        groups_complete = True
        if 'memberOf' in user_entry:
            member_of = [str(g) for g in user_entry['memberOf']]

        # MK Apr 2026 (#353) — AD's `memberOf` only returns DIRECT group memberships.
        # Users inheriting Built-in/Users via nested groups (Domain Users → Builtin/Users)
        # don't show up here, so role mappings to those groups silently fall back to
        # the default role. AD supports LDAP_MATCHING_RULE_IN_CHAIN (OID 1.2.840.113556.1.4.1941)
        # which walks the membership chain. We try it best-effort; on non-AD LDAP the
        # filter is rejected with operationsError and we keep the direct list.
        active_directory = ldap_is_active_directory(server)
        try:
            base_for_groups = ldap_config.get('group_base_dn') or ldap_config.get('base_dn')
            if base_for_groups and user_dn:
                chain_filter = f'(&(objectClass=group)(member:1.2.840.113556.1.4.1941:={escape_filter_chars(user_dn)}))'
                try:
                    conn.socket.settimeout(LDAP_NESTED_SEARCH_TIMEOUT)
                except Exception:
                    pass
                conn.search(search_base=base_for_groups, search_filter=chain_filter,
                            search_scope=SUBTREE, attributes=['cn'])
                if ldap_search_cut_short(conn, active_directory=active_directory, follows_referrals=follow):
                    groups_complete = False
                    logging.warning(f"[LDAP] The nested group search for '{username}' was answered "
                                    f"{ldap_bind_answer(conn)} - the stored access is kept")
                nested = [str(e.entry_dn) for e in conn.entries]
                if nested:
                    seen = {g.lower() for g in member_of}
                    for g in nested:
                        if g.lower() not in seen:
                            member_of.append(g)
                            seen.add(g.lower())
                    logging.info(f"[LDAP] AD nested-group expansion added {len(nested)} group(s) for '{username}'")
        except Exception as _chain_err:
            if ldap_search_cut_short(conn, _chain_err, active_directory):
                groups_complete = False
                logging.warning(f"[LDAP] The nested group search for '{username}' failed: {_chain_err} "
                                f"- the stored access is kept")
            else:
                # OpenLDAP doesn't implement the IN_CHAIN matching rule - that's fine.
                logging.debug(f"[LDAP] nested group search unsupported (OK on non-AD): {_chain_err}")

        conn.unbind()
        
        # Step 3: Verify user's password by binding with their credentials
        # LW: This is the actual authentication step
        try:
            user_conn = Connection(server, user=user_dn, password=password, raise_exceptions=True,
                                   auto_referrals=follow)
            user_conn.open()
            if use_starttls:
                user_conn.start_tls()
            if not user_conn.bind():
                logging.info(f"[LDAP] Password verification failed for '{username}': "
                             f"the directory answered {ldap_bind_answer(user_conn)}")
                return refused
            user_conn.unbind()
        except Exception as bind_err:
            logging.info(f"[LDAP] Password verification failed for '{username}': {bind_err}")
            return refused
        
        # Step 4: If we also need to search for groups separately (not via memberOf)
        if not member_of and ldap_config['group_base_dn']:
            try:
                group_conn = Connection(server, user=bind_dn, password=bind_password, raise_exceptions=True,
                                        auto_referrals=follow)
                group_conn.open()
                if use_starttls:
                    group_conn.start_tls()
                if not group_conn.bind():
                    raise RuntimeError(f"the service account bind was answered {ldap_bind_answer(group_conn)}")
                group_filter = ldap_config['group_filter'].replace('{user_dn}', escape_filter_chars(user_dn))
                group_conn.search(ldap_config['group_base_dn'], group_filter, 
                                search_scope=SUBTREE, attributes=['cn'])  # Issue #70: removed 'dn' -- entry_dn is implicit
                # a time or size limit and a referral come back as the result, not raised:
                # the entries that came with one are not the user's groups. But a group base
                # another domain holds is referred at every sign-in while no referral is
                # followed (the certificate is checked), the same base the nested search
                # is referred from: no group is read there, as before
                code = (group_conn.result or {}).get('result')
                if code == 10 and not follow:
                    refs = ldap_referrals(group_conn)
                    logging.warning(f"[LDAP] The group search for '{username}' was referred to "
                                    f"{', '.join(refs) or 'another server'}, which is not followed with "
                                    f"the certificate check on - no group is read below "
                                    f"{ldap_config['group_base_dn']}. Use the Global Catalog port "
                                    f"(3268/3269) or a group base DN inside the domain.")
                elif code != 0:
                    raise RuntimeError(f"the search was answered {ldap_bind_answer(group_conn)}")
                member_of = [str(entry.entry_dn) for entry in group_conn.entries]
                group_conn.unbind()
            except Exception as e:
                groups_complete = False
                logging.warning(f"[LDAP] Group search failed: {e} - the stored access is kept")
        
        # Step 5: Map LDAP groups to PegaProx roles
        role = ldap_config['default_role']
        tenant = None
        extra_permissions = []
        tenant_permissions = {}
        
        # NS: Case-insensitive group DN comparison (AD is case-insensitive)
        member_of_lower = [g.lower() for g in member_of]
        
        # MK: Check built-in group mappings first (admin > user > viewer priority)
        admin_group = ldap_config['admin_group'].strip()
        user_group = ldap_config['user_group'].strip()
        viewer_group = ldap_config['viewer_group'].strip()
        
        if admin_group and admin_group.lower() in member_of_lower:
            role = ROLE_ADMIN
        elif user_group and user_group.lower() in member_of_lower:
            role = ROLE_USER
        elif viewer_group and viewer_group.lower() in member_of_lower:
            role = ROLE_VIEWER
        
        # LW: Feb 2026 - Custom group mappings (override built-in if matched)
        # These can map to custom roles, assign tenants, and add specific permissions
        custom_mappings = ldap_config.get('group_mappings', [])
        for mapping in custom_mappings:
            map_group = (mapping.get('group_dn') or '').strip()
            if map_group and map_group.lower() in member_of_lower:
                # Custom mapping matched
                if mapping.get('role'):
                    role = mapping['role']
                if mapping.get('tenant'):
                    tenant = mapping['tenant']
                if mapping.get('permissions'):
                    extra_permissions.extend(mapping['permissions'])
                # NS: Support per-tenant role assignment
                if mapping.get('tenant') and mapping.get('tenant_role'):
                    tenant_permissions[mapping['tenant']] = {
                        'role': mapping['tenant_role'],
                        'extra': mapping.get('permissions', [])  # MK: Must be 'extra' to match get_user_permissions()
                    }
                logging.info(f"[LDAP] Custom group mapping matched: {map_group} → role={mapping.get('role')}, tenant={mapping.get('tenant')}")
        
        # Clean up display values
        if email and (email.startswith('[') or email == '[]'):
            email = ''
        if display_name and (display_name.startswith('[') or display_name == '[]'):
            display_name = username
        
        logging.info(f"[LDAP] User '{username}' authenticated successfully (role={role}, groups={len(member_of)})")
        
        return {
            'success': True,
            'username': username,
            'email': email,
            'display_name': display_name,
            'role': role,
            'tenant': tenant,
            'permissions': extra_permissions,
            'tenant_permissions': tenant_permissions,
            'groups': member_of,
            'groups_complete': groups_complete,
            'user_dn': user_dn,
            'entry_ids': entry_ids,
            'entry_names': entry_names,
            'auth_source': 'ldap'
        }
        
    except Exception as e:
        import ssl as _ssl
        # NS: Mar 2026 - catch TLS errors specifically so the user gets a useful hint (#108)
        # MK Nov 2026 - ldap3 folds the ssl error of a refused handshake into the exception it
        # raises, so those land here. Its own host name check does not raise an ssl error:
        # during STARTTLS a name that does not match came as a plain LDAPStartTLSError and read
        # as a failed login
        try:
            from ldap3.core.exceptions import LDAPSocketOpenError, LDAPStartTLSError, LDAPCertificateError
            _tls_errors = (_ssl.SSLError, LDAPSocketOpenError, LDAPStartTLSError, LDAPCertificateError)
        except ImportError:
            _tls_errors = (_ssl.SSLError,)
        if isinstance(e, _tls_errors):
            logging.error(f"[LDAP] TLS/certificate error: {e}")
            # MK Nov 2026 - this sent everyone to switch the check off, which is the one
            # setting that lets a machine on the path answer for the directory
            hint = ldap_tls_hint(e, server_url)
            return {'error': 'LDAP connection failed - TLS/certificate error.' + (' ' + hint if hint else '')}
        logging.error(f"[LDAP] Authentication error: {e}")
        return {'error': 'LDAP authentication failed'}  # MK: Don't leak internal error details


def _owned_by_the_directory(row):
    return (isinstance(row, dict) and row.get('auth_source', 'local') in LDAP_AUTH_SOURCES
            and not row.get('fed_home'))


def _same_text(value):
    return str(value or '').strip().lower()


def ldap_entry_account(ldap_result: dict, users: dict, typed: str = ''):
    """Which account the directory entry behind `ldap_result` signs in to.

    Returns (account, refused, holders). `ldap_result` is what ldap_authenticate() gave,
    for a sign-in or for a refused bind, `users` the users table the caller loaded and
    `typed` the name from the login form. Nothing is read or written here, so a standby
    can ask as well.

    MK Dec 2026 - the account was the typed name and nothing else. Where the user filter
    finds one person under several values (account name or mail, a uid with two values),
    each spelling got an account of its own, and the second factor, the disabled flag and
    the lockout of one did not hold for the other. An account belongs to the entry now,
    much as an OIDC account belongs to its subject. The accounts that hold the entry are
    the directory's own (never local, OIDC, Entra or a federation mirror) that store its
    id (ldap_entry_id), those without an id yet that store its DN, and the account of the
    typed name:

      * the typed name is an account the directory does not own: (typed, None, []), local
        auth decides as before;
      * one holder: (that account, None, [it]), however the name was spelled;
      * several: (None, 'several', them). Nothing tells which is the right one, and
        taking the typed one would leave the way around the other's second factor open;
      * none, and an account of the directory carries the entry's own name (its username
        attribute) but neither its id nor its DN: (None, 'untied', [that account]). It
        is most likely this person's account from before a move, and a new account
        under another spelling would have none of its second factor. Signing in once
        under the account's name ties it to the entry;
      * none at all: (typed, None, []), a first sign-in named as typed.

    holders are the accounts whose lockout the sign-in answers to and a wrong password
    counts against.
    """
    typed = str(ldap_result.get('username') or typed or '').lower()
    if typed in users and not _owned_by_the_directory(users[typed]):
        return typed, None, []
    dn = _same_text(ldap_result.get('user_dn'))
    ids = {_same_text(i) for i in (ldap_result.get('entry_ids') or []) if _same_text(i)}

    held = set()
    for name, row in users.items():
        if not _owned_by_the_directory(row):
            continue
        stored = _same_text(row.get('ldap_entry_id'))
        if stored:
            if stored in ids:
                held.add(name)
        elif dn and _same_text(row.get('ldap_dn')) == dn:
            held.add(name)
    if typed in users:
        held.add(typed)

    if len(held) > 1:
        holders = sorted(held)
        logging.warning(f"[LDAP] '{typed}' was found as the directory entry '{ldap_result.get('user_dn')}', "
                        f"which more than one account belongs to: {', '.join(holders)} - sign-in "
                        f"refused under every name. Delete all of them but one.")
        return None, 'several', holders
    if held:
        account = held.pop()
        return account, None, [account]

    untied = sorted({n for n in (ldap_result.get('entry_names') or [])
                     if n != typed and n in users and _owned_by_the_directory(users[n])})
    if untied:
        logging.warning(f"[LDAP] '{typed}' was found as the directory entry '{ldap_result.get('user_dn')}', "
                        f"whose own name is the account {', '.join(untied)}, stored with another "
                        f"directory id or DN - no second account is made for it. A sign-in as "
                        f"{untied[0]} ties that account to the entry, or delete it if it is "
                        f"somebody else's.")
        return None, 'untied', untied
    return typed, None, []


def ldap_build_user_row(ldap_result: dict, existing: dict = None):
    """The row a directory login would store for this user, without storing it.

    `existing` is the row held now, or None for a first sign-in. None comes back when
    that row belongs to another identity source; the caller leaves it alone then. With
    `groups_complete` False in the result, a held row comes back with the role, tenant,
    permissions and groups it has, and a first sign-in gets None: there is nothing to
    tell what such an account may reach (auth_login answers it before asking).

    MK Sep 2026 (#625) - split out of ldap_provision_user so a standby can ask what the
    directory says without writing it down: its users table is replaced with the
    active's at every sync, so a write there is undone a few seconds later.
    """
    username = ldap_result['username'].lower()

    # MK Nov 2026 - a mirror of another federation member belongs to its home: the home's
    # password signs it in, never this directory, in either state of the switch. The
    # standby branch of the login asks this same question.
    if existing is not None and existing.get('fed_home'):
        logging.warning(f"[LDAP] '{username}' is mirrored from another federation member - "
                        f"the directory does not sign it in")
        return None

    if existing is not None:
        # MK Sep 2026 - this asked two questions and got both slightly wrong.
        #
        # `existing_source == 'local'` let an OIDC or Entra row be adopted by an LDAP
        # login. The comment above OIDC_AUTH_SOURCES states the rule from the other
        # side - 'local' and 'ldap' rows must never be adopted by an OIDC login - and
        # the same holds mirrored: whoever controls the directory should not be able
        # to take over an account that belongs to a different identity provider by
        # creating a matching name in it. Only rows this login already owns.
        #
        # `and users[username].get('password_hash')` meant a local account WITHOUT a
        # stored password was adopted: an account whose only credential is a security
        # key has no password_hash, and neither does one created but never given a
        # password. Both were takeable.
        existing_source = existing.get('auth_source', 'local')
        if existing_source not in LDAP_AUTH_SOURCES:
            logging.warning(f"[LDAP] Rejected provisioning for '{username}' - the account "
                            f"belongs to '{existing_source}', not to this directory")
            return None

        # Update the existing LDAP user with fresh LDAP info - on a copy, so the row
        # the caller handed in stays what it was
        user = copy.deepcopy(existing)
        user['display_name'] = ldap_result.get('display_name', username)
        user['email'] = ldap_result.get('email', user.get('email', ''))
        user['auth_source'] = 'ldap'
        user['ldap_dn'] = ldap_result.get('user_dn', '')
        # MK Dec 2026 - the id the login matches the entry by (ldap_entry_account); a
        # directory that gives none leaves the stored one as it is
        entry_id = _entry_id_of(ldap_result)
        if entry_id:
            user['ldap_entry_id'] = entry_id
        if not ldap_result.get('groups_complete', True):
            # MK Jan 2027 - the groups were not all read: role, tenant, permissions and
            # groups stay what the last complete lookup gave. The rows load_users hands
            # over carry no groups, so those are read by name
            logging.warning(f"[LDAP] The groups of '{username}' could not be read - its stored "
                            f"role, tenant, permissions and groups are kept")
            user['groups'] = get_db().get_user_directory_groups(username)
            return user
        user['role'] = ldap_result.get('role', user.get('role', ROLE_VIEWER))
        user['last_ldap_sync'] = datetime.now().isoformat()
        
        # MK: Sync tenant assignment from LDAP group mapping
        #
        # MK Sep 2026 - `if tenant:` only ever ASSIGNED. Take a user out of the mapped
        # group and the mapping produces nothing, so the old tenant stayed put and with
        # it access to that tenant's clusters - the same one-way sync the permissions
        # below had before August.
        #
        # But clearing it outright would be wrong too: an admin can set tenant_id by
        # hand, and that is not LDAP's to take away. So track what LDAP itself assigned,
        # exactly like ldap_permissions right below, and only ever revoke our own.
        _new_tenant = ldap_result.get('tenant') or ''
        _prev_tenant = user.get('ldap_tenant') or ''
        if _new_tenant:
            user['tenant_id'] = _new_tenant   # NS: Must be tenant_id (not tenant) for code compatibility
            user['ldap_tenant'] = _new_tenant
        elif _prev_tenant and user.get('tenant_id') == _prev_tenant:
            # LDAP put them there and LDAP no longer says so
            from pegaprox.utils.rbac import DEFAULT_TENANT_ID as _DT
            user['tenant_id'] = _DT
            user['ldap_tenant'] = ''
            logging.info(f"[LDAP] '{username}' is no longer mapped to tenant "
                         f"'{_prev_tenant}' - moved back to the default tenant")
        
        # NS Aug 2026 (Aikido pentest) — LDAP is authoritative on each sync. The old code only
        # ever UNIONED group perms in, so dropping a user from a mapped group never revoked the
        # grant. Track what LDAP last granted (ldap_permissions) separately from any manually
        # added perms, and rebuild only OUR own grants: strip the previous LDAP set, re-add the
        # current one. Runs unconditionally so an empty result (all groups removed) revokes.
        new_ldap_perms = list(ldap_result.get('permissions') or [])
        prev_ldap_perms = set(user.get('ldap_permissions', []) or [])
        base_perms = [p for p in (user.get('permissions', []) or []) if p not in prev_ldap_perms]
        user['permissions'] = list(dict.fromkeys(base_perms + new_ldap_perms))  # ordered, deduped
        user['ldap_permissions'] = new_ldap_perms
        
        # NS Aug 2026 (Aikido pentest) — same authoritative rebuild for tenant-scoped grants:
        # revoke the LDAP-owned tenant entries that are no longer in the current mapping, then
        # (re)apply the fresh ones. Manually-set tenants LDAP never touched are left intact.
        new_ldap_tp = dict(ldap_result.get('tenant_permissions') or {})
        prev_ldap_tp_keys = set(user.get('ldap_tenant_permissions', {}) or {})
        tp = dict(user.get('tenant_permissions', {}) or {})
        for _t in prev_ldap_tp_keys - set(new_ldap_tp):
            tp.pop(_t, None)
        tp.update(new_ldap_tp)
        user['tenant_permissions'] = tp
        user['ldap_tenant_permissions'] = new_ldap_tp
        # MK Oct 2026 (#940) - the memberships this login saw, replacing the stored ones.
        # Pool grants on a group read them from here; nothing stored them before, so such
        # a grant matched nobody. Replaced, not merged: a group the directory dropped stops
        # granting with this sign-in.
        user['groups'] = _directory_groups_of(ldap_result)
    elif not ldap_result.get('groups_complete', True):
        logging.warning(f"[LDAP] No account is created for '{username}': its groups could not be read")
        return None
    else:
        # Create new user
        user = {
            'role': ldap_result.get('role', ROLE_VIEWER),
            'enabled': True,
            'display_name': ldap_result.get('display_name', username),
            'email': ldap_result.get('email', ''),
            'password_hash': '',  # NS: No local password for LDAP users
            'password_salt': '',
            'permissions': ldap_result.get('permissions', []),
            # NS Aug 2026 (Aikido pentest) — record what LDAP granted so the first re-sync can
            # authoritatively revoke it if the group mapping later changes (see the update path).
            'ldap_permissions': list(ldap_result.get('permissions', []) or []),
            'ldap_tenant_permissions': dict(ldap_result.get('tenant_permissions', {}) or {}),
            'tenant_id': ldap_result.get('tenant', ''),  # NS: Must be tenant_id
            # the update path only takes back a tenant it knows LDAP assigned, and this
            # is the sign-in that assigned it
            'ldap_tenant': ldap_result.get('tenant') or '',
            'tenant_permissions': ldap_result.get('tenant_permissions', {}),
            'theme': '',
            'language': '',
            'auth_source': 'ldap',
            'ldap_dn': ldap_result.get('user_dn', ''),
            'ldap_entry_id': _entry_id_of(ldap_result),
            'last_ldap_sync': datetime.now().isoformat(),
            'created_at': datetime.now().isoformat(),
            'groups': _directory_groups_of(ldap_result),
        }
    return user


def _entry_id_of(ldap_result):
    """The id an account of this entry stores, '' for a directory that gives none."""
    for i in ldap_result.get('entry_ids') or []:
        if isinstance(i, str) and i.strip():
            return i.strip()
    return ''


def _directory_groups_of(ldap_result):
    """The group DNs of an ldap_authenticate() result, deduplicated case-insensitively."""
    out, seen = [], set()
    for g in ldap_result.get('groups') or []:
        if isinstance(g, str) and g.strip() and g.strip().lower() not in seen:
            seen.add(g.strip().lower())
            out.append(g.strip())
    return out


def ldap_provision_user(ldap_result: dict) -> dict:
    from pegaprox.utils.auth import load_users, save_users
    """Create or update a local user from LDAP authentication result
    
    LW: JIT (Just-In-Time) provisioning - user account is created on first login
    MK: LDAP users have auth_source='ldap' and no local password
    NS: Feb 2026 - Also syncs tenant, permissions, and tenant_permissions from group mappings
    """
    username = ldap_result['username'].lower()
    users = load_users()
    existing = users.get(username)
    user = ldap_build_user_row(ldap_result, existing)
    if user is None:
        return None  # Caller should handle None return
    users[username] = user
    if existing is not None:
        logging.info(f"[LDAP] Updated existing user '{username}' from LDAP (role={user['role']}, tenant={user.get('tenant')})")
    else:
        logging.info(f"[LDAP] Provisioned new user '{username}' from LDAP (role={ldap_result.get('role', ROLE_VIEWER)}, tenant={ldap_result.get('tenant')})")
    
    save_users(users)
    return users[username]


