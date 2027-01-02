# MK: Mar 2026 - Lightweight ACME client for ACME-compatible CAs (#96, #249)
# Supports Let's Encrypt + custom ACME endpoints (StepCA, etc)
# Uses only cryptography + requests (no extra deps), HTTP-01 challenge

import os
import json
import time
import logging
import hashlib
import base64
import re
import requests
import secrets
import ssl
from urllib.parse import urlparse

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding, utils
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

ACME_DIRECTORY_PROD = 'https://acme-v02.api.letsencrypt.org/directory'
ACME_DIRECTORY_STAGING = 'https://acme-staging-v02.api.letsencrypt.org/directory'
CLOUDFLARE_API_BASE = 'https://api.cloudflare.com/client/v4'
_CF_ID_RE = re.compile(r'^[A-Za-z0-9_-]{1,64}$')

# challenge tokens currently being served — { token: key_authorization }
_pending_challenges = {}

# DNS-01 requests waiting for the admin to publish the TXT record.
_pending_dns_challenges = {}


def _acme_ssl_context():
    """Trust the full system store as well as Requests' usual public CAs."""
    context = ssl.create_default_context()
    context.load_verify_locations(cafile=requests.certs.where())
    return context


class _AcmeTrustAdapter(requests.adapters.HTTPAdapter):
    """Use system trust unless Requests receives an explicit CA bundle path."""

    def __init__(self):
        """Build a certificate-verifying context for ACME HTTPS requests."""
        self._acme_context = _acme_ssl_context()
        super().__init__()

    def build_connection_pool_key_attributes(self, request, verify, cert=None):
        """Keep Requests' bundle overrides ahead of the system trust context."""
        host, pool = super().build_connection_pool_key_attributes(request, verify, cert)
        if verify is True or verify is None:
            pool['ssl_context'] = self._acme_context
        return host, pool


def _acme_request(method, url, **kwargs):
    """Send an ACME request with system trust and Requests' environment overrides."""
    _guard_acme_url(url)
    with requests.Session() as session:
        session.mount('https://', _AcmeTrustAdapter())
        # NS Jan 2027 - a directory, an order or a chain is a few KB: nothing past 64 KB is
        # read, and a chain that long is more than OpenSSL takes from a server anyway. The
        # URLs come from the CA's directory, so no path of theirs gets the bound of a listing
        from pegaprox.utils.sanitization import bound_answers
        bound_answers(session, 64 * 1024, small_paths=(), listing_paths=None)
        return session.request(method, url, **kwargs)


def _b64url(data):
    """Base64url encode without padding"""
    if isinstance(data, str):
        data = data.encode('utf-8')
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def _b64url_decode(s):
    s = s + '=' * (4 - len(s) % 4)
    return base64.urlsafe_b64decode(s)


def _load_or_create_account_key(key_path):
    """Load existing account key or generate a new one"""
    if os.path.exists(key_path):
        with open(key_path, 'rb') as f:
            return serialization.load_pem_private_key(f.read(), password=None)

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    os.makedirs(os.path.dirname(key_path), exist_ok=True)
    with open(key_path, 'wb') as f:
        f.write(key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()
        ))
    os.chmod(key_path, 0o600)
    return key


def _jwk_thumbprint(account_key):
    """Compute JWK thumbprint (RFC 7638)"""
    pub = account_key.public_key().public_numbers()
    jwk = {
        'e': _b64url(pub.e.to_bytes((pub.e.bit_length() + 7) // 8, 'big')),
        'kty': 'RSA',
        'n': _b64url(pub.n.to_bytes((pub.n.bit_length() + 7) // 8, 'big')),
    }
    jwk_json = json.dumps(jwk, sort_keys=True, separators=(',', ':'))
    digest = hashlib.sha256(jwk_json.encode('utf-8')).digest()
    return _b64url(digest)


def _jws_header(account_key, url, nonce, kid=None):
    """Build JWS protected header"""
    header = {'alg': 'RS256', 'nonce': nonce, 'url': url}
    if kid:
        header['kid'] = kid
    else:
        pub = account_key.public_key().public_numbers()
        header['jwk'] = {
            'kty': 'RSA',
            'e': _b64url(pub.e.to_bytes((pub.e.bit_length() + 7) // 8, 'big')),
            'n': _b64url(pub.n.to_bytes((pub.n.bit_length() + 7) // 8, 'big')),
        }
    return header


def _signed_request(url, payload, account_key, nonce, kid=None):
    """Send a JWS-signed POST to an ACME endpoint.

    RFC 8555 6.5: a CA refuses a nonce with badNonce and a fresh one in Replay-Nonce,
    and the client should send the request again with that. Some CAs refuse a share of
    nonces on purpose, so without this a renewal failed now and then and waited a day."""
    resp = _post_jws(url, payload, account_key, nonce, kid)
    fresh = resp.headers.get('Replay-Nonce')
    if resp.status_code == 400 and fresh and _problem_type(resp) == 'urn:ietf:params:acme:error:badNonce':
        logging.info(f"[ACME] The CA refused the nonce for {url}, sending again with its fresh one")
        resp = _post_jws(url, payload, account_key, fresh, kid)
    return resp


def _problem_type(resp):
    try:
        problem = resp.json()
    except ValueError:
        return None
    return problem.get('type') if isinstance(problem, dict) else None


def _post_jws(url, payload, account_key, nonce, kid=None):
    """One JWS-signed POST to an ACME endpoint"""
    header = _jws_header(account_key, url, nonce, kid)
    protected = _b64url(json.dumps(header))

    if payload is None:
        # POST-as-GET
        payload_b64 = ''
    else:
        payload_b64 = _b64url(json.dumps(payload))

    sign_input = f"{protected}.{payload_b64}".encode('ascii')
    signature = account_key.sign(sign_input, padding.PKCS1v15(), hashes.SHA256())

    body = {
        'protected': protected,
        'payload': payload_b64,
        'signature': _b64url(signature),
    }
    _guard_acme_url(url)
    resp = _acme_request('POST', url, json=body,
                         headers={'Content-Type': 'application/jose+json'},
                         timeout=30, allow_redirects=False)
    return resp


def _acme_allow_private():
    """NS Aug 2026 (#685) — opt-in to allow an ACME directory on a private/internal address
    (e.g. an in-house StepCA on RFC1918). Off by default, so the SSRF guard still blocks
    private/loopback targets; when on, ONLY private-range blocking is relaxed — cloud-metadata
    endpoints stay blocked regardless. Mirrors alert_webhook_allow_private / oidc_allow_private_ip."""
    try:
        from pegaprox.api.helpers import load_server_settings
        return bool((load_server_settings() or {}).get('acme_allow_private_ca', False))
    except Exception:
        return False


def _guard_acme_url(url):
    """M-8/M-9 (security audit): every ACME follow-on URL pulled out of the
    directory doc (newNonce/newAccount/newOrder/finalize/certificate/authz/
    challenge) must pass the SAME SSRF guard as the directory itself — a
    hostile/MITM'd directory response could point them at 169.254.169.254 /
    RFC1918. Public CAs (Let's Encrypt) are unaffected. An internal CA (#685)
    is allowed only when the operator opted in. Raises SsrfError."""
    from pegaprox.utils.url_security import sanitize_outbound_url
    return sanitize_outbound_url(url, allow_private=_acme_allow_private())  # https-only


def _get_nonce(directory):
    """Fetch a replay nonce from the ACME server using the configured CA trust."""
    _guard_acme_url(directory['newNonce'])
    resp = _acme_request('HEAD', directory['newNonce'], timeout=10,
                         allow_redirects=False)
    return resp.headers['Replay-Nonce']


def get_challenge_response(token):
    """Return the key authorization for a pending challenge token"""
    return _pending_challenges.get(token)


def _get_directory_url(staging=False, directory_url=None):
    """Resolve the ACME directory URL, defaulting to Let's Encrypt."""
    custom = (directory_url or '').strip()
    if custom:
        return custom
    return ACME_DIRECTORY_STAGING if staging else ACME_DIRECTORY_PROD


def _dns01_value(key_authorization):
    """Return the DNS-01 TXT value for a key authorization."""
    return _b64url(hashlib.sha256(key_authorization.encode('utf-8')).digest())


def _dns01_record_name(domain):
    """Return the DNS-01 TXT record name for an ACME identifier."""
    identifier = (domain or '').strip().rstrip('.')
    if identifier.startswith('*.'):
        identifier = identifier[2:]
    return f"_acme-challenge.{identifier}".rstrip('.')


def _rfc2136_algorithm(name):
    """Map a UI algorithm name to dnspython's TSIG algorithm constants."""
    import dns.tsig
    algorithms = {
        'hmac-md5': getattr(dns.tsig, 'HMAC_MD5', None),
        'hmac-sha1': getattr(dns.tsig, 'HMAC_SHA1', None),
        'hmac-sha224': getattr(dns.tsig, 'HMAC_SHA224', None),
        'hmac-sha256': getattr(dns.tsig, 'HMAC_SHA256', None),
        'hmac-sha384': getattr(dns.tsig, 'HMAC_SHA384', None),
        'hmac-sha512': getattr(dns.tsig, 'HMAC_SHA512', None),
    }
    return algorithms.get((name or 'hmac-sha512').lower())


def _rfc2136_update(config, dns_name, dns_value, action='present'):
    """Create or remove the ACME DNS-01 TXT record via RFC 2136 dynamic DNS."""
    try:
        import dns.name
        import dns.query
        import dns.tsigkeyring
        import dns.update
    except ImportError:
        return {'success': False, 'message': 'dnspython is required for RFC 2136 DNS updates'}

    nameserver = (config.get('nameserver') or '').strip()
    zone = (config.get('zone') or '').strip().rstrip('.')
    key_name = (config.get('key_name') or '').strip()
    secret = (config.get('secret') or '').strip()
    algorithm_name = (config.get('algorithm') or 'hmac-sha512').strip().lower()
    port = int(config.get('port') or 53)
    ttl = int(config.get('ttl') or 60)

    if not nameserver or not zone or not key_name or not secret:
        return {'success': False, 'message': 'RFC 2136 nameserver, zone, key name and secret are required'}

    algorithm = _rfc2136_algorithm(algorithm_name)
    if not algorithm:
        return {'success': False, 'message': 'Unsupported RFC 2136 TSIG algorithm'}

    # MK Jan 2027 - the nameserver was dialled as given. It sits on the LAN or on this host
    # as a rule, so those stay open; link-local, where the cloud metadata services answer,
    # does not
    from pegaprox.utils.url_security import infra_target_refusal
    refusal = infra_target_refusal(nameserver, label='RFC 2136 nameserver')
    if refusal:
        return {'success': False, 'message': refusal}

    try:
        zone_name = dns.name.from_text(zone + '.')
        record_name = dns.name.from_text(dns_name.rstrip('.') + '.').relativize(zone_name)
        keyring = dns.tsigkeyring.from_text({key_name: secret})
        update = dns.update.Update(zone_name, keyring=keyring, keyname=key_name, keyalgorithm=algorithm)

        if action == 'delete':
            update.delete(record_name, 'TXT', dns_value)
        else:
            update.replace(record_name, ttl, 'TXT', dns_value)

        dns.query.tcp(update, nameserver, port=port, timeout=10)
        return {'success': True}
    except Exception as e:
        logging.error(f"[ACME] RFC 2136 update failed: {e}")
        return {'success': False, 'message': f'RFC 2136 DNS update failed: {e}'}


def _cloudflare_safe_id(value):
    """Return a Cloudflare zone/record/account id, or '' if it is not a safe path segment."""
    value = (value or '').strip()
    return value if value and _CF_ID_RE.match(value) else ''


def _normalize_dns_host(name):
    """Strip wildcards, trailing dots, and the _acme-challenge prefix from a hostname."""
    host = (name or '').strip().rstrip('.').lower()
    if host.startswith('*.'):
        host = host[2:]
    if host.startswith('_acme-challenge.'):
        host = host[len('_acme-challenge.'):]
    return host


def _cloudflare_zone_candidates(dns_name, zone_hint=None):
    """Return zone names to try, most-specific first (certbot-style label walking)."""
    candidates = []

    def add(name):
        host = _normalize_dns_host(name)
        if not host:
            return
        labels = host.split('.')
        for i in range(0, max(0, len(labels) - 1)):
            guess = '.'.join(labels[i:])
            if guess not in candidates:
                candidates.append(guess)

    add(zone_hint)
    add(dns_name)
    return candidates


def _txt_contents_match(stored, expected):
    """Compare TXT rdata, ignoring optional Cloudflare quoting."""
    left = (stored or '').strip().strip('"')
    right = (expected or '').strip().strip('"')
    return left == right


def _cloudflare_api(token, method, path, params=None, json_body=None):
    """Call the public Cloudflare API. Base URL is hardcoded to avoid SSRF."""
    url = CLOUDFLARE_API_BASE + path
    headers = {
        'Authorization': f'Bearer {token}',
        'Content-Type': 'application/json',
    }
    try:
        resp = requests.request(
            method, url, headers=headers, params=params, json=json_body,
            timeout=20, allow_redirects=False,
        )
    except Exception as e:
        logging.error(f"[ACME] Cloudflare API request failed: {e}")
        return {'success': False, 'message': f'Cloudflare API request failed: {e}'}

    try:
        payload = resp.json()
    except Exception:
        return {'success': False, 'message': f'Cloudflare API returned HTTP {resp.status_code}', 'status_code': resp.status_code}

    # MK Aug 2026 (#691 follow-up) — a non-object JSON body (list/null/string from a proxy or a
    # weird error) would make payload.get() below throw; that AttributeError could propagate out
    # of the cleanup finally and leave the TXT record behind. Treat anything non-dict as failure.
    if not isinstance(payload, dict):
        return {'success': False, 'message': f'Cloudflare API returned an unexpected body (HTTP {resp.status_code})', 'status_code': resp.status_code}

    if not payload.get('success'):
        errors = payload.get('errors') or []
        detail = '; '.join(
            (err.get('message') if isinstance(err, dict) else str(err)) or 'unknown error'
            for err in errors
        ) or f'HTTP {resp.status_code}'
        return {
            'success': False,
            'message': f'Cloudflare API error: {detail}',
            'status_code': resp.status_code,
        }
    return {'success': True, 'result': payload.get('result'), 'status_code': resp.status_code}


def _cloudflare_resolve_zone(config, dns_name):
    """Resolve the Cloudflare zone id from an override or by walking the domain."""
    token = (config.get('token') or '').strip()
    cached = _cloudflare_safe_id(config.get('_cloudflare_zone_id'))
    if cached:
        return {'success': True, 'zone_id': cached}

    raw_zone_id = (config.get('zone_id') or '').strip()
    if raw_zone_id:
        zone_id = _cloudflare_safe_id(raw_zone_id)
        if not zone_id:
            return {'success': False, 'message': 'Invalid Cloudflare zone ID'}
        config['_cloudflare_zone_id'] = zone_id
        return {'success': True, 'zone_id': zone_id}

    account_id = _cloudflare_safe_id(config.get('account_id'))
    params_base = {'status': 'active', 'per_page': 50}
    if account_id:
        params_base['account.id'] = account_id
    elif (config.get('account_id') or '').strip():
        return {'success': False, 'message': 'Invalid Cloudflare account ID'}

    last_error = None
    for name in _cloudflare_zone_candidates(dns_name, config.get('cloudflare_zone')):
        listed = _cloudflare_api(token, 'GET', '/zones', params={**params_base, 'name': name})
        if not listed.get('success'):
            status = listed.get('status_code')
            if status in (401, 403):
                return {
                    'success': False,
                    'message': (
                        f"{listed.get('message')}. Use a token with Zone → DNS → Edit; "
                        "if auto-detect fails, set the Zone ID override."
                    ),
                }
            last_error = listed
            continue
        zones = listed.get('result') or []
        if len(zones) == 1:
            zone_id = _cloudflare_safe_id((zones[0] or {}).get('id'))
            if not zone_id:
                return {'success': False, 'message': 'Cloudflare returned an invalid zone ID'}
            config['_cloudflare_zone_id'] = zone_id
            return {'success': True, 'zone_id': zone_id, 'zone_name': (zones[0] or {}).get('name')}
        if len(zones) > 1:
            return {'success': False, 'message': 'Multiple Cloudflare zones matched; set a Zone ID override'}

    if last_error:
        return {'success': False, 'message': last_error.get('message') or 'Cloudflare zone lookup failed'}
    return {
        'success': False,
        'message': 'Could not find a Cloudflare zone for this domain. Set the zone name or Zone ID.',
    }


def _cloudflare_update(config, dns_name, dns_value, action='present'):
    """Create or remove the ACME DNS-01 TXT record via the Cloudflare DNS API."""
    token = (config.get('token') or '').strip()
    if not token:
        return {'success': False, 'message': 'Cloudflare API token is required'}

    resolved = _cloudflare_resolve_zone(config, dns_name)
    if not resolved.get('success'):
        return resolved
    zone_id = resolved['zone_id']
    record_name = (dns_name or '').strip().rstrip('.')

    if action == 'delete':
        rec_id = _cloudflare_safe_id(config.get('_cloudflare_record_id'))
        if not rec_id:
            listed = _cloudflare_api(
                token, 'GET', f'/zones/{zone_id}/dns_records',
                params={'type': 'TXT', 'name': record_name, 'per_page': 100},
            )
            if not listed.get('success'):
                return listed
            for rec in listed.get('result') or []:
                if _txt_contents_match((rec or {}).get('content'), dns_value):
                    rec_id = _cloudflare_safe_id((rec or {}).get('id'))
                    if rec_id:
                        break
        if not rec_id:
            logging.info("[ACME] Cloudflare TXT record already absent")
            return {'success': True}
        deleted = _cloudflare_api(token, 'DELETE', f'/zones/{zone_id}/dns_records/{rec_id}')
        if not deleted.get('success'):
            return deleted
        config.pop('_cloudflare_record_id', None)
        return {'success': True}

    try:
        ttl = max(60, min(86400, int(config.get('ttl') or 60)))
    except (TypeError, ValueError):
        ttl = 60

    created = _cloudflare_api(
        token, 'POST', f'/zones/{zone_id}/dns_records',
        json_body={'type': 'TXT', 'name': record_name, 'content': dns_value, 'ttl': ttl},
    )
    if not created.get('success'):
        return created
    rec_id = _cloudflare_safe_id((created.get('result') or {}).get('id'))
    if rec_id:
        config['_cloudflare_record_id'] = rec_id
    return {'success': True}


_AUTOMATED_DNS_UPDATERS = {
    'rfc2136': ('RFC 2136', _rfc2136_update),
    'cloudflare': ('Cloudflare', _cloudflare_update),
}


def _run_automated_dns01(provider_name, updater, dns_config, dns_name, dns_value, context, dns_challenge, domain, ssl_dir):
    """Present the TXT record, wait, validate, then always try to clean it up."""
    dns_config = dns_config or {}
    update_result = updater(dns_config, dns_name, dns_value, action='present')
    if not update_result.get('success'):
        return update_result

    try:
        propagation_seconds = max(0, min(600, int(dns_config.get('propagation_seconds') or 30)))
    except (TypeError, ValueError):
        propagation_seconds = 30

    result = None
    try:
        if propagation_seconds:
            logging.info(f"[ACME] Waiting {propagation_seconds}s for {provider_name} DNS propagation")
            time.sleep(propagation_seconds)
        result = _validate_challenge(
            context['authz_url'],
            dns_challenge['url'],
            context['account_key'],
            context['nonce'],
            context['kid'],
        )
    finally:
        # MK Aug 2026 — the cleanup runs in a finally, so a *raised* updater (not just a
        # failure dict) would propagate out and mask the validation result / abort finalization,
        # leaving the challenge TXT behind. The non-dict guard in _cloudflare_api covers the one
        # known CF trigger; wrap the whole call so no updater can ever swallow the real outcome.
        try:
            cleanup = updater(dns_config, dns_name, dns_value, action='delete')
            if not cleanup.get('success'):
                logging.warning(f"[ACME] {provider_name} TXT cleanup failed: {cleanup.get('message')}")
        except Exception as cleanup_err:
            logging.warning(f"[ACME] {provider_name} TXT cleanup raised, ignoring: {cleanup_err}")

    if not result or not result.get('success'):
        return result or {'success': False, 'message': f'{provider_name} DNS-01 validation failed'}

    return _finalize_order(
        domain,
        ssl_dir,
        context['order'],
        context['order_url'],
        context['account_key'],
        result['nonce'],
        context['kid'],
    )


def _validate_challenge(authz_url, challenge_url, account_key, nonce, kid, token=None):
    """Notify ACME that the selected challenge is ready and poll authorization."""
    ch_resp = _signed_request(challenge_url, {}, account_key, nonce, kid)
    nonce = ch_resp.headers.get('Replay-Nonce', nonce)

    for attempt in range(30):
        time.sleep(2)
        poll_resp = _signed_request(authz_url, None, account_key, nonce, kid)
        nonce = poll_resp.headers.get('Replay-Nonce', nonce)
        authz_status = poll_resp.json()

        status = authz_status.get('status')
        if status == 'valid':
            logging.info("[ACME] Challenge validated!")
            return {'success': True, 'nonce': nonce}
        if status == 'invalid':
            ch_errors = []
            for ch in authz_status.get('challenges', []):
                if ch.get('error'):
                    ch_errors.append(ch['error'].get('detail', str(ch['error'])))
            if token:
                _pending_challenges.pop(token, None)
            return {'success': False, 'message': f"Challenge failed: {'; '.join(ch_errors) or 'unknown error'}"}

    if token:
        _pending_challenges.pop(token, None)
    return {'success': False, 'message': 'Challenge validation timed out (60s)'}


def _acme_problem(resp):
    """The CA's reason from the problem document of a refused request, else the HTTP status."""
    try:
        err = resp.json()
    except ValueError:
        err = None
    if isinstance(err, dict) and err.get('detail'):
        return f"{err['detail']} (HTTP {resp.status_code})"
    return f"HTTP {resp.status_code}"


def _no_answer(url, err):
    """A request to the CA that got no HTTP answer, said with the CA it went to. The raw
    text was "('Connection aborted.', RemoteDisconnected(...))", with no step and no CA."""
    host = urlparse(url).netloc or url
    if isinstance(err, requests.Timeout):
        return f"no answer from the CA at {host} in time"
    if isinstance(err, requests.ConnectionError):
        return f"no answer from the CA at {host}, the connection was closed or refused"
    return f"no answer from the CA at {host} ({type(err).__name__})"


# one whole PEM certificate: base64 and line breaks between its two lines, nothing else
_PEM_CERT_RE = re.compile(r'-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----')


def _issued_by(cert, issuer):
    """True if issuer is named as the issuer of cert and its key signed cert."""
    try:
        cert.verify_directly_issued_by(issuer)
        return True
    except (ValueError, TypeError, InvalidSignature):
        return False


def _cert_names(cert):
    """The DNS names a certificate is for: its SAN, else its CN."""
    try:
        names = cert.extensions.get_extension_for_class(
            x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        names = [a.value for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
    return {str(n).lower().rstrip('.') for n in names}


def _cert_label(cert):
    """A certificate's subject, or its names when the subject is empty."""
    return cert.subject.rfc4514_string() or ', '.join(sorted(_cert_names(cert)))


def _checked_chain(chain_pem, domain_key, domain):
    """The certificates of a downloaded chain, the end-entity one first, or ValueError.

    RFC 8555 9.1: the body holds PEM certificates and nothing else, the end-entity one
    first, each one certified by the one after it, and the first has to carry the key and
    the name we put in the CSR. Anything else (an error page from a proxy, a key block, a
    body cut off on the way) is not written over the pair the listener serves."""
    labels = re.findall(r'-----BEGIN ([^-\r\n]*)-----', chain_pem)
    if not chain_pem.lstrip().startswith('-----BEGIN CERTIFICATE-----') or set(labels) != {'CERTIFICATE'}:
        raise ValueError('the CA did not answer with a PEM certificate chain')
    blocks = _PEM_CERT_RE.findall(chain_pem)
    # a body cut inside a header line ('-----BEGIN CERT') has no label to find, so every
    # BEGIN and END there is has to belong to a whole block
    if not len(blocks) == chain_pem.count('-----BEGIN') == chain_pem.count('-----END'):
        raise ValueError('the certificate chain is cut off')
    if _PEM_CERT_RE.sub('', chain_pem).strip():
        raise ValueError('the certificate chain carries text outside its certificates')
    try:
        chain = [x509.load_pem_x509_certificate(b.encode()) for b in blocks]
    except ValueError:
        raise ValueError('a certificate of the chain does not parse')
    for cert, issuer in zip(chain, chain[1:]):
        if not _issued_by(cert, issuer):
            raise ValueError(f"the certificate chain does not link up: {_cert_label(issuer)} "
                             f"did not issue {_cert_label(cert)}")
    spki = (serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    if chain[0].public_key().public_bytes(*spki) != domain_key.public_key().public_bytes(*spki):
        raise ValueError('the certificate is not for the key of this request')
    if domain.lower().rstrip('.') not in _cert_names(chain[0]):
        raise ValueError(f'the certificate is not for {domain}')
    return chain


def _served_chain(cert_path):
    """The certificates of the pair served now, [] if there is none to read."""
    try:
        with open(cert_path, 'rb') as f:
            return x509.load_pem_x509_certificates(f.read())
    except (OSError, ValueError):
        return []


def _trusted_issuer(cert):
    """True if a root this host trusts (system store and Requests' bundle) issued cert."""
    try:
        context = _acme_ssl_context()
        anchors = zip(context.get_ca_certs(), context.get_ca_certs(binary_form=True))
    except (ssl.SSLError, OSError):
        return False
    wanted = sorted(str(a.value) for a in cert.issuer)
    for info, der in anchors:
        # only the roots with the issuer's name get parsed, a store has odd ones
        if sorted(v for rdn in info.get('subject', ()) for _, v in rdn) != wanted:
            continue
        try:
            ca = x509.load_der_x509_certificate(der)
        except ValueError:
            continue
        if ca.subject == cert.issuer and _issued_by(cert, ca):
            return True
    return False


def _dropped_intermediate(chain, served):
    """The name of an intermediate the served chain carries and the new one leaves out, or None.

    A renewal from the same issuer that comes back shorter is taken only if it still ends
    at its anchor: a self-signed certificate, an issuer the served chain never sent as an
    intermediate either (a private CA that signs from its root), or a root this host
    trusts (a CA that stops sending a cross-signed root). Without an intermediate we used
    to send, clients that hold only the root fail on the new chain."""
    if not served or served[0].issuer != chain[0].issuer or len(chain) >= len(served):
        return None
    top = chain[-1]
    if top.issuer == top.subject:
        return None
    if not any(c.subject == top.issuer and c.issuer != c.subject for c in served):
        return None
    if _trusted_issuer(top):
        return None
    return top.issuer.rfc4514_string()


def _finalize_order(domain, ssl_dir, order, order_url, account_key, nonce, kid):
    """Generate the domain key/CSR, finalize the ACME order, and save cert files."""
    domain_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domain)]))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(domain)]), critical=False)
        .sign(domain_key, hashes.SHA256())
    )
    csr_der = csr.public_bytes(serialization.Encoding.DER)

    finalize_url = order['finalize']
    fin_payload = {'csr': _b64url(csr_der)}
    fin_resp = _signed_request(finalize_url, fin_payload, account_key, nonce, kid)
    nonce = fin_resp.headers.get('Replay-Nonce', nonce)

    if fin_resp.status_code not in (200, 201):
        return {'success': False, 'message': f"Finalize failed: {_acme_problem(fin_resp)}"}

    order_data = fin_resp.json()
    for attempt in range(15):
        if order_data.get('status') == 'valid' and order_data.get('certificate'):
            break
        time.sleep(2)
        poll_resp = _signed_request(order_url, None, account_key, nonce, kid)
        nonce = poll_resp.headers.get('Replay-Nonce', nonce)
        order_data = poll_resp.json()
    else:
        return {'success': False, 'message': 'Timed out waiting for certificate'}

    cert_url = order_data['certificate']
    try:
        cert_resp = _signed_request(cert_url, None, account_key, nonce, kid)
    except requests.RequestException as e:
        return {'success': False, 'message': f"Certificate download failed: {_no_answer(cert_url, e)}"}
    cert_pem = cert_resp.text or ''

    # A renewal writes into the dir the listener loads from. A rate limit or a proxy page
    # here used to land in cert.pem with a fresh key next to it, and the next start had no
    # pair to load. Nothing is replaced until the chain parses and fits our key.
    if cert_resp.status_code != 200:
        return {'success': False, 'message': f"Certificate download failed: {_acme_problem(cert_resp)}"}
    cert_path = os.path.join(ssl_dir, 'cert.pem')
    key_path = os.path.join(ssl_dir, 'key.pem')
    try:
        chain = _checked_chain(cert_pem, domain_key, domain)
    except ValueError as e:
        return {'success': False, 'message': f"Certificate download failed: {e}"}
    missing = _dropped_intermediate(chain, _served_chain(cert_path))
    if missing:
        return {'success': False, 'message': f"Certificate download failed: the chain leaves out "
                f"the intermediate {missing} that the served chain carries"}
    cert_obj = chain[0]
    expires = cert_obj.not_valid_after_utc.isoformat()

    os.makedirs(ssl_dir, exist_ok=True)

    from pegaprox.app import _write_atomic
    try:
        with open(key_path, 'rb') as f:
            old_key = f.read()
    except OSError:
        old_key = None
    # each file in one rename, the key first
    _write_atomic(key_path, domain_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()
    ), 0o600)
    try:
        _write_atomic(cert_path, cert_pem.encode(), 0o644)
    except OSError:
        # the disk filled up in between: the old certificate gets its key back
        if old_key is not None:
            _write_atomic(key_path, old_key, 0o600)
        raise

    logging.info(f"[ACME] Certificate saved! Expires: {expires}")
    return {
        'success': True,
        'message': f"Certificate issued for {domain}",
        'cert_path': cert_path,
        'key_path': key_path,
        'expires': expires,
    }


def _create_order(domain, email, ssl_dir, staging=False, directory_url=None):
    """Create an ACME order and return the selected authorization context."""
    acme_url = _get_directory_url(staging=staging, directory_url=directory_url)
    account_key_path = os.path.join(ssl_dir, 'acme_account.key')

    env = 'custom' if (directory_url or '').strip() else ('staging' if staging else 'production')
    logging.info(f"[ACME] Starting certificate request for {domain} ({env}) via {acme_url}")
    try:
        from pegaprox.utils.url_security import sanitize_outbound_url, SsrfError
        sanitize_outbound_url(acme_url, allow_private=_acme_allow_private())
    except SsrfError as guard_err:
        return {'success': False, 'message': f'ACME directory URL rejected: {guard_err} '
                '(set "Allow private/internal ACME CA" in SSL settings if this is an internal CA)'}

    dir_resp = _acme_request('GET', acme_url, timeout=15,
                             allow_redirects=False)  # M-8: no redirect to internal
    dir_resp.raise_for_status()
    directory = dir_resp.json()

    account_key = _load_or_create_account_key(account_key_path)

    nonce = _get_nonce(directory)
    reg_payload = {'termsOfServiceAgreed': True}
    if email:
        reg_payload['contact'] = [f'mailto:{email}']

    reg_resp = _signed_request(directory['newAccount'], reg_payload, account_key, nonce)
    nonce = reg_resp.headers.get('Replay-Nonce', nonce)
    kid = reg_resp.headers.get('Location')
    # 201 for a new account, 200 for the one this key has already (RFC 8555 7.3). A refusal
    # (a contact the CA does not take, a rate limit) carries no Location and says why
    if reg_resp.status_code not in (200, 201) or not kid:
        return {'success': False, 'message': f"Account registration failed: {_acme_problem(reg_resp)}"}
    logging.info(f"[ACME] Account registered/found: {kid}")

    order_payload = {'identifiers': [{'type': 'dns', 'value': domain}]}
    order_resp = _signed_request(directory['newOrder'], order_payload, account_key, nonce, kid)
    nonce = order_resp.headers.get('Replay-Nonce', nonce)

    if order_resp.status_code not in (200, 201):
        # MK Jan 2027 - the reason of a problem document, never the rest of the answer: a
        # newOrder or finalize url the directory named on another host handed its body back
        return {'success': False, 'message': f"Order failed: {_acme_problem(order_resp)}"}

    order = order_resp.json()
    authz_url = order['authorizations'][0]
    authz_resp = _signed_request(authz_url, None, account_key, nonce, kid)
    nonce = authz_resp.headers.get('Replay-Nonce', nonce)
    # a refusal here is a problem document without challenges, and looking for one in
    # it said "No HTTP-01 challenge offered", which is not what went wrong
    if authz_resp.status_code != 200:
        return {'success': False, 'message': f"Authorization fetch failed: {_acme_problem(authz_resp)}"}
    try:
        authz = authz_resp.json()
    except ValueError:
        authz = None
    if not isinstance(authz, dict):
        return {'success': False, 'message': 'Authorization fetch failed: the CA did not answer with an authorization'}

    return {
        'success': True,
        'account_key': account_key,
        'nonce': nonce,
        'kid': kid,
        'order': order,
        'order_url': order_resp.headers.get('Location', ''),
        'authz_url': authz_url,
        'authz': authz,
    }


def request_certificate(domain, email, ssl_dir, staging=False, directory_url=None, challenge_type='http-01', dns_provider='manual', dns_config=None):
    """
    Request an ACME certificate via HTTP-01 challenge.
    Supports Let's Encrypt and custom ACME endpoints (StepCA, etc).

    Returns dict with 'success', 'message', optionally 'cert_path', 'key_path', 'expires'.
    The caller must ensure /.well-known/acme-challenge/<token> is served on port 80.
    """
    try:
        if challenge_type == 'dns-01':
            return prepare_dns01_challenge(
                domain, email, ssl_dir, staging=staging, directory_url=directory_url,
                dns_provider=dns_provider, dns_config=dns_config
            )
        if challenge_type != 'http-01':
            return {'success': False, 'message': 'Invalid ACME challenge type'}

        context = _create_order(domain, email, ssl_dir, staging=staging, directory_url=directory_url)
        if not context.get('success'):
            return context
        account_key = context['account_key']
        nonce = context['nonce']
        kid = context['kid']
        order = context['order']
        order_url = context['order_url']
        authz_url = context['authz_url']
        authz = context['authz']

        http_challenge = None
        for ch in authz.get('challenges', []):
            if ch['type'] == 'http-01':
                http_challenge = ch
                break

        if not http_challenge:
            return {'success': False, 'message': 'No HTTP-01 challenge offered by ACME server'}

        # Step 6: Prepare challenge response
        token = http_challenge['token']
        thumbprint = _jwk_thumbprint(account_key)
        key_authorization = f"{token}.{thumbprint}"

        # Make it available via the Flask route
        _pending_challenges[token] = key_authorization
        logging.info(f"[ACME] Challenge token set, waiting for validation...")

        result = _validate_challenge(authz_url, http_challenge['url'], account_key, nonce, kid, token=token)
        if not result.get('success'):
            return result
        nonce = result['nonce']

        _pending_challenges.pop(token, None)
        return _finalize_order(domain, ssl_dir, order, order_url, account_key, nonce, kid)

    except Exception as e:
        logging.error(f"[ACME] Certificate request failed: {e}")
        # cleanup pending challenge
        _pending_challenges.clear()
        return {'success': False, 'message': str(e)}


def prepare_dns01_challenge(domain, email, ssl_dir, staging=False, directory_url=None, dns_provider='manual', dns_config=None):
    """Prepare a DNS-01 challenge and return the TXT record the admin must create."""
    try:
        context = _create_order(domain, email, ssl_dir, staging=staging, directory_url=directory_url)
        if not context.get('success'):
            return context

        dns_challenge = None
        for ch in context['authz'].get('challenges', []):
            if ch['type'] == 'dns-01':
                dns_challenge = ch
                break

        if not dns_challenge:
            return {'success': False, 'message': 'No DNS-01 challenge offered by ACME server'}

        token = dns_challenge['token']
        key_authorization = f"{token}.{_jwk_thumbprint(context['account_key'])}"
        state_id = secrets.token_urlsafe(24)
        dns_name = _dns01_record_name(domain)
        dns_value = _dns01_value(key_authorization)

        automated = _AUTOMATED_DNS_UPDATERS.get(dns_provider)
        if automated:
            provider_name, updater = automated
            return _run_automated_dns01(
                provider_name, updater, dns_config, dns_name, dns_value,
                context, dns_challenge, domain, ssl_dir,
            )
        if dns_provider != 'manual':
            return {'success': False, 'message': 'Unsupported DNS-01 provider'}

        _pending_dns_challenges[state_id] = {
            **context,
            'domain': domain,
            'challenge_url': dns_challenge['url'],
            'expires_at': time.time() + 3600,
        }

        logging.info(f"[ACME] DNS-01 challenge prepared for {domain}")
        return {
            'success': False,
            'pending_dns': True,
            'message': 'Create the DNS TXT record, wait for propagation, then continue validation.',
            'challenge_id': state_id,
            'dns_name': dns_name,
            'dns_value': dns_value,
        }
    except Exception as e:
        logging.error(f"[ACME] DNS-01 preparation failed: {e}")
        return {'success': False, 'message': str(e)}


def complete_dns01_challenge(challenge_id, ssl_dir):
    """Continue a pending DNS-01 challenge after the TXT record has propagated."""
    context = _pending_dns_challenges.get(challenge_id)
    if not context:
        return {'success': False, 'message': 'DNS-01 challenge was not found or has expired'}
    if context.get('expires_at', 0) < time.time():
        _pending_dns_challenges.pop(challenge_id, None)
        return {'success': False, 'message': 'DNS-01 challenge expired; request a new challenge'}

    try:
        result = _validate_challenge(
            context['authz_url'],
            context['challenge_url'],
            context['account_key'],
            context['nonce'],
            context['kid'],
        )
        if not result.get('success'):
            return result

        _pending_dns_challenges.pop(challenge_id, None)
        return _finalize_order(
            context['domain'],
            ssl_dir,
            context['order'],
            context['order_url'],
            context['account_key'],
            result['nonce'],
            context['kid'],
        )
    except Exception as e:
        logging.error(f"[ACME] DNS-01 completion failed: {e}")
        return {'success': False, 'message': str(e)}


def get_cert_info(ssl_dir):
    """Get info about the current SSL certificate (issuer, expiry, etc.)"""
    cert_path = os.path.join(ssl_dir, 'cert.pem')
    if not os.path.exists(cert_path):
        return None

    try:
        with open(cert_path, 'rb') as f:
            cert = x509.load_pem_x509_certificate(f.read())

        issuer_cn = ''
        for attr in cert.issuer:
            if attr.oid == NameOID.COMMON_NAME:
                issuer_cn = attr.value
                break

        subject_cn = ''
        for attr in cert.subject:
            if attr.oid == NameOID.COMMON_NAME:
                subject_cn = attr.value
                break

        # MK Oct 2026 - a certificate may name its hosts in the SAN only (ACME CAs leave
        # the CN out more and more): the subject is then the first of them
        try:
            domains = cert.extensions.get_extension_for_class(
                x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            domains = []
        if not subject_cn and domains:
            subject_cn = domains[0]

        # check if it's a Let's Encrypt cert
        issuer_org = ''
        for attr in cert.issuer:
            if attr.oid == NameOID.ORGANIZATION_NAME:
                issuer_org = attr.value
                break

        import datetime
        now = datetime.datetime.now(datetime.timezone.utc)
        expires = cert.not_valid_after_utc
        days_left = (expires - now).days

        return {
            'subject': subject_cn,
            'domains': domains,
            'issuer': issuer_cn,
            'issuer_org': issuer_org,
            'expires': expires.isoformat(),
            'days_left': days_left,
            'is_letsencrypt': 'let' in issuer_org.lower() and 'encrypt' in issuer_org.lower(),
            'is_self_signed': cert.issuer == cert.subject,
            'valid': days_left > 0,
        }
    except Exception as e:
        logging.error(f"[ACME] Failed to read cert info: {e}")
        return None


def check_and_renew(domain, email, ssl_dir, staging=False, days_before=30, directory_url=None, challenge_type='http-01', dns_provider='manual', dns_config=None):
    """Check if cert needs renewal and renew if so. Returns True if renewed."""
    info = get_cert_info(ssl_dir)
    if not info:
        return False

    # renew any ACME-managed cert (LE or custom CA), skip only self-signed
    if info.get('is_self_signed'):
        return False

    if info['days_left'] > days_before:
        logging.debug(f"[ACME] Cert still valid for {info['days_left']} days, no renewal needed")
        return False

    logging.info(f"[ACME] Cert expires in {info['days_left']} days, renewing...")

    result = request_certificate(
        domain, email, ssl_dir, staging=staging, directory_url=directory_url,
        challenge_type=challenge_type, dns_provider=dns_provider, dns_config=dns_config
    )
    if result['success']:
        logging.info(f"[ACME] Renewal successful! New expiry: {result.get('expires')}")
        return True
    if result.get('pending_dns'):
        logging.info(
            f"[ACME] DNS-01 renewal challenge pending for {domain}: "
            f"{result.get('dns_name')} TXT {result.get('dns_value')}"
        )
        return False
    else:
        logging.error(f"[ACME] Renewal failed: {result['message']}")
        return False
