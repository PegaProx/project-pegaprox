# -*- coding: utf-8 -*-
"""
PegaProx VMware/vCenter Integration - Layer 5
Connects to vCenter Server or standalone ESXi hosts via REST API.
"""

import os
import json
import time
import logging
import threading
import ssl
import base64
import re
import http.client
import requests
from datetime import datetime
from urllib.parse import urlparse, urlunparse
from xml.parsers import expat
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

from pegaprox.core.db import get_db
from pegaprox.globals import vmware_managers
# MK Jan 2027 - each REST call below waits for its complete answer connect plus read timeout
# long and no more: requests counts its timeout per read, and a host that let a byte out
# every few seconds held the live VM lists of every ESXi server behind it, and the login
from pegaprox.utils.concurrent import whole_answer, HubTurns
from pegaprox.utils.sanitization import answer_bound

# NS Jan 2027 - the REST calls have no session to hang a bound on: each takes this. A list of
# 4000 guests is 0.28 MB, and 8 MB of JSON already costs the loop half a second to parse
_ANSWER_HOOKS = {'response': [answer_bound(8 * 1024 * 1024)]}


# MK Dec 2026 - the socket layer refuses a timeout past about 9.2e9 s (it counts in
# nanoseconds), and with 1e100 set every SOAP connect failed; a day is long enough for any read
SOAP_TIMEOUT_MAX = 86400.0


def _soap_call_timeout() -> float:
    """Seconds a SOAP call may go without a byte from the host (PEGAPROX_VMWARE_SOAP_TIMEOUT,
    default 300). A value that is no positive number keeps the default, one above
    SOAP_TIMEOUT_MAX counts as that."""
    try:
        value = float(os.environ.get('PEGAPROX_VMWARE_SOAP_TIMEOUT', '').strip() or 300)
    except ValueError:
        return 300.0
    if not 0 < value < float('inf'):
        return 300.0
    return min(value, SOAP_TIMEOUT_MAX)


def esxi_target_refusal(host, allow_loopback: bool = True) -> str:
    """Why PegaProx will not dial an ESXi host somebody typed in, or '' when it may.

    MK Oct 2026 - add, update and test-connection dialled any host, and the error of the
    attempt told whether something listened there. Same rule as the PBS twin: the LAN stays
    open, link-local and cloud metadata never, loopback for a global admin only.
    The host goes into https://{host}:{port}/ as it is, so it has to be a bare name or
    address (IPv6 in brackets is fine). A '/', '@' or '#' would move the URL to a host
    the check never looked at.
    """
    import ipaddress
    from pegaprox.utils.url_security import infra_target_refusal

    host = host.strip() if isinstance(host, str) else ''
    bare = host[1:-1] if host.startswith('[') and host.endswith(']') else host
    if not re.fullmatch(r'[A-Za-z0-9._:-]+', bare):
        return 'Invalid ESXi host'
    # a colon or brackets only make sense around an IPv6 address
    if ':' in bare or bare != host:
        try:
            ipaddress.IPv6Address(bare)
        except ValueError:
            return 'Invalid ESXi host'
    return infra_target_refusal(bare, allow_loopback=allow_loopback, label='ESXi host')


def verified_key_pin(host, port=443):
    """'sha256//<base64>' of the public key the ESXi host at host:port shows, for the
    --pinnedpubkey of a curl on a Proxmox node. Read over a connection checked as the REST
    calls below check theirs with ssl_verify on: requests' CA bundle (REQUESTS_CA_BUNDLE or
    CURL_CA_BUNDLE where set) and the host name. Raises where that check fails.

    MK Jan 2027 - the nodes hold none of the CAs PegaProx trusts; with the key pinned their
    curl refuses any other peer, and nothing has to be installed there."""
    from pegaprox.core.esxi_guestops import pinned_key
    # what requests does with verify=True
    ca = os.environ.get('REQUESTS_CA_BUNDLE') or os.environ.get('CURL_CA_BUNDLE') or requests.certs.where()
    return pinned_key(host, port, verify=ca)


# --- a SOAP session that bounds what the ESXi host may answer ------------------------------
#
# NS Jan 2027 - the session pyVim's SmartConnect builds offers gzip and hands every answer to
# pyvmomi's parser as it comes, of any length. pyvmomi goes by the answer's Content-Encoding,
# so it unpacks gzip it never asked for, and its parser adds each 8 KB piece of text to all
# the text since the last opening tag, copying it each time. All of that runs on the hub
# without a turn for anybody: 25 KB of gzip holding 24 MB of white space stopped PegaProx for
# every user of every tenant for seconds at each poll. SmartConnect has no argument for any
# of it, so the session is built here in pyVim's steps, over connections that bound the answer.

def _soap_mb_env(name, default):
    try:
        return max(1, int(os.environ.get(name, '').strip() or default))
    except ValueError:
        return default


SOAP_ANSWER_CAP = _soap_mb_env('PEGAPROX_VMWARE_SOAP_ANSWER_MB', 32) * 1024 * 1024
# per value, in characters: the text pyvmomi copies again with every piece, so its cost grows
# with the square; far under the cap on the answer, which a large inventory of short values needs
SOAP_TEXT_CAP = _soap_mb_env('PEGAPROX_VMWARE_SOAP_TEXT_KB', 1024) * 1024
SOAP_VERSIONS_CAP = 256 * 1024      # /sdk/vimServiceVersions.xml, a real host sends a few KB


def _soap_watch():
    """A parser of its own for one answer, which sees each piece before pyvmomi's does. It
    refuses a DTD (its entities make much text out of a few KB, as gzip does, and SOAP has no
    use for one) and a value with more than SOAP_TEXT_CAP of text, counted as pyvmomi keeps it:
    from the last opening tag, not the last closing one."""
    run = [0]

    def tag(name, attrs):
        run[0] = 0

    def text(data):
        run[0] += len(data)
        if run[0] > SOAP_TEXT_CAP:
            raise http.client.HTTPException(
                f'the host answered with more than {SOAP_TEXT_CAP >> 10} KB of text in one value '
                f'(PEGAPROX_VMWARE_SOAP_TEXT_KB)')

    def doctype(*args):
        raise http.client.HTTPException('the host answered with a DTD, which SOAP does not allow')

    parser = expat.ParserCreate()
    parser.buffer_text = True
    parser.StartElementHandler = tag
    parser.CharacterDataHandler = text
    parser.StartDoctypeDeclHandler = doctype
    return parser


class _SoapResponse(http.client.HTTPResponse):
    """One answer of the host on the SOAP session: uncompressed, so the host pays for each
    byte there is to parse, no longer than SOAP_ANSWER_CAP, each piece past _soap_watch first,
    and a turn for the hub on every read, since pyvmomi reads a few KB at a time and finds
    them waiting."""

    def begin(self):
        super().begin()
        self._unread, self._watch, self._turns = SOAP_ANSWER_CAP, _soap_watch(), HubTurns()
        encoding = (self.getheader('Content-Encoding') or 'identity').strip().lower()
        if encoding != 'identity':
            raise http.client.HTTPException(
                f'the host answered with Content-Encoding {encoding[:20]}, which was not asked for')

    def read(self, amt=None):
        if amt is None or amt < 0:
            # all that is left, piece by piece, so none of it goes round the limits
            return b''.join(iter(lambda: self.read(65536), b''))
        data = super().read(amt)
        self._unread -= len(data)
        if self._unread < 0:
            raise http.client.HTTPException(
                f'the host answered with more than {SOAP_ANSWER_CAP >> 20} MB (PEGAPROX_VMWARE_SOAP_ANSWER_MB)')
        if data:
            self._watch.Parse(data, False)
            # an opening tag still open is held back by expat and no handler sees it: one tag
            # of megabytes cost pyvmomi as much as that much text
            if SOAP_ANSWER_CAP - self._unread - self._watch.CurrentByteIndex > SOAP_TEXT_CAP:
                raise http.client.HTTPException('the host answered with too long a tag')
        self._turns.take()
        return data


class _SoapConnection(http.client.HTTPSConnection):
    response_class = _SoapResponse


def _soap_versions(host, port, ssl_context, timeout):
    """The API versions the host's /sdk/vimServiceVersions.xml lists, an empty set without one.
    pyVim reads the file unbounded and with no timeout; here it is read through the bounded
    answer and under a much smaller cap, since it becomes an element tree."""
    from xml.etree import ElementTree

    conn = _SoapConnection(host, port=port, timeout=timeout, context=ssl_context)
    try:
        conn.request('GET', '/sdk/vimServiceVersions.xml')
        resp = conn.getresponse()
        if resp.status != 200:
            return set()
        body = resp.read(SOAP_VERSIONS_CAP + 1)
        if len(body) > SOAP_VERSIONS_CAP:
            raise http.client.HTTPException(
                f'the host answered with more than {SOAP_VERSIONS_CAP >> 10} KB of API versions')
        root = ElementTree.fromstring(body)
    except (ElementTree.ParseError, expat.ExpatError):
        return set()
    finally:
        conn.close()
    if root.tag != 'namespaces' or root.get('version') != '1.0':
        return set()
    return {v.text for ns in root.findall('namespace')
            for v in ns.findall('version') + ns.findall('priorVersions/version')}


def SmartConnect(host, user, pwd, port=443, sslContext=None, disableSslCertValidation=False,
                 httpConnectionTimeout=None):
    """pyVim.connect.SmartConnect with the arguments PegaProx passes it, over connections that
    bound what the host answers (see above). Logged in, on the newest API version the host and
    pyvmomi share."""
    from pyVim.connect import getSslContext, parse_hostport
    from pyVmomi import SoapStubAdapter, vim
    from pyVmomi.VmomiSupport import GetServiceVersions, versionIdMap

    timeout = httpConnectionTimeout or _soap_call_timeout()
    host, port = parse_hostport(host, port)
    sslContext = getSslContext(host, sslContext, disableSslCertValidation)
    offered = _soap_versions(host, port, sslContext, timeout)
    version = next((v for v in GetServiceVersions('vim25') if versionIdMap[v] in offered), None)
    if version is None:
        raise Exception(f'{host}:{port} is down or is not a VIM server')

    stub = SoapStubAdapter(host, int(port), version=version, sslContext=sslContext,
                           acceptCompressedResponses=False, httpConnectionTimeout=timeout)
    stub.scheme = _SoapConnection
    si = vim.ServiceInstance('ServiceInstance', stub)
    si.RetrieveContent().sessionManager.Login(user, pwd, None)
    return si


# the guest families of the REST guest identity, as the SOAP API names them
_REST_GUEST_FAMILY = {'WINDOWS': 'windowsGuest', 'LINUX': 'linuxGuest', 'NETWARE': 'netwareGuest',
                      'SOLARIS': 'solarisGuest', 'DARWIN': 'darwinGuestFamily', 'OTHER': 'otherGuestFamily'}


class VMwareManager:
    """Manages connection to a vCenter Server or standalone ESXi host.
    
    NS: Uses vSphere REST API (available since vSphere 6.5+).
    For older ESXi hosts, falls back to SOAP-based approach via requests.
    This is intentionally pyvmomi-free to avoid the heavy dependency.
    """
    
    def __init__(self, vmware_id: str, config: dict):
        self.id = vmware_id
        self.name = config.get('name', 'ESXi server')
        self.host = config.get('host', '')
        self.port = int(config.get('port', 443))
        self.username = config.get('username', 'administrator@vsphere.local')
        self.password = config.get('password', '')
        self.server_type = config.get('server_type', 'vcenter')  # 'vcenter' or 'esxi'
        # NS Jan 2027 - True or False only: requests reads a string given as verify= as a CA
        # bundle file on this host and opens it
        self.ssl_verify = bool(config.get('ssl_verify', False))
        self.enabled = config.get('enabled', True)
        self.linked_clusters = config.get('linked_clusters', [])
        self.notes = config.get('notes', '')
        
        self.connected = False
        self.last_error = None
        self.session_id = None
        self.api_version = None
        self.server_info = {}
        self._api_style = 'modern'  # 'modern' (/api/) or 'legacy' (/rest/)
        self._connection_type = 'rest'  # 'rest' or 'soap' (pyvmomi)
        self._si = None  # pyvmomi ServiceInstance
        self._soap_content = None  # pyvmomi ServiceContent
        self._base_url = f"https://{self.host}:{self.port}"
        self._connect_lock = threading.Lock()  # Prevent concurrent reconnect attempts
        self._connect_fail_count = 0  # Track consecutive failures for log suppression
        # NS Apr 2026 — session-keepalive plumbing. Customers reported PegaProx
        # losing the ESXi connection after ~30 min of low UI activity. ESXi defaults
        # to a 30-min idle timeout on REST/SOAP sessions, so we ping the server
        # every PING_INTERVAL seconds to keep the session warm and detect stale
        # sessions early instead of failing the next user action.
        self._last_ping = 0.0
        self._last_ping_ok = 0.0
    
    def connect(self) -> bool:
        """Establish session with vCenter/ESXi via REST API.
        
        Compatible with:
        - vCenter Server 6.5+ / 7.x / 8.x / 9.x (VCF 9)
        - Standalone ESXi 6.5+ / 7.x / 8.x / 9.x
        
        NS: The /api/session endpoint was introduced in vSphere 6.5.
        For ESXi 9 (VCF 9) the API is the same, but some endpoints
        moved under VCF-specific paths. We handle both transparently.
        Older ESXi (pre-6.5) uses /rest/com/vmware/cis/session instead.
        """
        try:
            import requests
            import urllib3
            if not self.ssl_verify:
                urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
            
            # Try modern /api/session first (vSphere 7.0+)
            with whole_answer(self._base_url, timeout=15):
                resp = requests.post(
                    f"{self._base_url}/api/session",
                    auth=(self.username, self.password),
                    headers={'Content-Type': 'application/json'},
                    verify=self.ssl_verify,
                    timeout=15,
                    allow_redirects=False, hooks=_ANSWER_HOOKS
                )
            
            if resp.status_code == 201:
                self.session_id = resp.json()
                self._api_style = 'modern'  # /api/ prefix
            elif resp.status_code in (400, 404, 500, 502, 503):
                first_error = resp.status_code
                # Fallback to legacy REST endpoint (vSphere 6.5-6.7 or standalone ESXi)
                legacy_ok = False
                for legacy_path in [
                    '/rest/com/vmware/cis/session',
                    '/api/session',  # retry with different headers
                ]:
                    try:
                        headers = {'Content-Type': 'application/json'}
                        if legacy_path == '/api/session':
                            # Some ESXi need this header for /api/session
                            headers['vmware-use-header-authn'] = 'true'
                            headers['Authorization'] = 'Basic ' + __import__('base64').b64encode(f"{self.username}:{self.password}".encode()).decode()
                            with whole_answer(self._base_url, timeout=15):
                                resp = requests.post(
                                    f"{self._base_url}{legacy_path}",
                                    headers=headers,
                                    verify=self.ssl_verify,
                                    timeout=15,
                                    allow_redirects=False, hooks=_ANSWER_HOOKS
                                )
                        else:
                            with whole_answer(self._base_url, timeout=15):
                                resp = requests.post(
                                    f"{self._base_url}{legacy_path}",
                                    auth=(self.username, self.password),
                                    headers=headers,
                                    verify=self.ssl_verify,
                                    timeout=15,
                                    allow_redirects=False, hooks=_ANSWER_HOOKS
                                )
                        if resp.status_code in (200, 201):
                            try:
                                data = resp.json()
                                self.session_id = data.get('value', data) if isinstance(data, dict) else data
                            except:
                                self.session_id = resp.text.strip().strip('"')
                            self._api_style = 'legacy' if '/rest/' in legacy_path else 'modern'
                            legacy_ok = True
                            break
                    except:
                        continue
                
                if not legacy_ok:
                    # Check if host is reachable at all
                    reachable = False
                    try:
                        # ESXi sends / on to /ui/, any answer below 500 is enough here
                        with whole_answer(self._base_url, timeout=10):
                            check = requests.get(f"{self._base_url}/", verify=self.ssl_verify, timeout=10,
                                                 allow_redirects=False, hooks=_ANSWER_HOOKS)
                        reachable = check.status_code < 500 or check.status_code == 503
                    except:
                        pass
                    
                    if first_error == 503 or (reachable and first_error in (500, 502)):
                        self.last_error = (
                            f'ESXi REST API not available (HTTP {first_error}). '
                            f'Make sure the REST API is enabled on {self.host}. '
                            f'For standalone ESXi run: /etc/init.d/restAPIService start'
                        )
                    elif not reachable:
                        self.last_error = f'Cannot reach {self.host}:{self.port}'
                    else:
                        self.last_error = f'All authentication methods failed (first error: HTTP {first_error})'
                    
                    self.connected = False
                    logging.info(f"[VMware:{self.id}] REST API failed ({self.last_error}), trying SOAP/pyvmomi...")
            elif resp.status_code == 401:
                self.last_error = 'Authentication failed - check username/password'
                self.connected = False
                logging.warning(f"[VMware:{self.id}] Connection failed: {self.last_error}")
                return False
            else:
                self.last_error = self._redirect_error(resp) or f'Connection failed: HTTP {resp.status_code}'
                self.connected = False
                logging.warning(f"[VMware:{self.id}] Connection failed: {self.last_error}")
                return False
            
            if not self.session_id:
                # REST didn't get a session (e.g. 503 block fell through) - let SOAP handle it
                pass
            else:
                self.connected = True
                self.last_error = None
            
                # Validate: can we actually fetch data? (standalone ESXi often returns
                # 400 on /api/vcenter/* endpoints despite valid session)
                validation_ok = False
                for test_path in ['/api/vcenter/vm', '/api/vcenter/host', '/rest/vcenter/vm']:
                    try:
                        with whole_answer(self._base_url, timeout=10):
                            test_resp = requests.get(
                                f"{self._base_url}{test_path}",
                                headers=self._headers(),
                                verify=self.ssl_verify, timeout=10, allow_redirects=False, hooks=_ANSWER_HOOKS)
                        if test_resp.status_code == 200:
                            validation_ok = True
                            break
                    except:
                        pass
                
                if not validation_ok:
                    logging.warning(f"[VMware:{self.id}] REST session created but data calls fail - switching to SOAP")
                    self.connected = False
                    self.session_id = None
                    # Fall through to SOAP below
                else:
                    # Detect server version
                    try:
                        info = self.api_get('/api/appliance/system/version')
                        if 'error' not in info:
                            self.server_info = info.get('data', info)
                            self.api_version = self.server_info.get('version', 'unknown')
                        else:
                            self.api_version = 'connected'
                            about = self.api_get('/api/vcenter/system/config/version' if self._api_style == 'modern' else '/rest/vcenter/system/config/version')
                            if 'error' not in about:
                                self.api_version = about.get('data', {}).get('version', self.api_version)
                    except Exception:
                        self.api_version = 'connected'
                    
                    logging.info(f"[VMware:{self.id}] Connected to {self.host} ({self.server_type}, API: {self.api_version}, style: {self._api_style})")
                    return True
                
        except requests.exceptions.SSLError as e:
            self.last_error = f'SSL error: {e}. Try disabling SSL verification.'
            self.connected = False
        except requests.exceptions.ConnectionError:
            self.last_error = f'Cannot connect to {self.host}:{self.port}'
            self.connected = False
        except Exception as e:
            self.last_error = str(e)
            self.connected = False
        
        # REST API failed - try SOAP/pyvmomi fallback (works on ALL ESXi versions)
        rest_error = self.last_error
        if self._connect_soap():
            return True
        
        # Both REST and SOAP failed
        self.last_error = f"REST: {rest_error} | SOAP: {self.last_error}"
        fail_count = getattr(self, '_connect_fail_count', 0)
        if fail_count < 2:
            logging.warning(f"[VMware:{self.id}] Connection failed: {self.last_error}")
        return False
    
    def _connect_soap(self) -> bool:
        """Fallback connection via pyvmomi SOAP API (works on all ESXi/vCenter versions)."""
        try:
            # H6 (scale audit): SmartConnect takes no connect timeout, so a dark
            # host makes it hang on the ~127s OS TCP connect. Pre-flight a TCP probe
            # with a short timeout and bail fast if the host is unreachable.
            import socket as _sock
            try:
                _probe = _sock.create_connection(
                    (self.host, int(self.port or 443)),
                    timeout=float(os.environ.get('PEGAPROX_VMWARE_CONNECT_TIMEOUT', '8')))
                _probe.close()
            except Exception as _pe:
                self.last_error = f"host unreachable ({_pe})"
                logging.debug(f"[VMware:{self.id}] SOAP pre-flight TCP probe failed: {_pe}")
                return False
            from pyVmomi import vim
            import ssl
            
            ssl_context = None
            if not self.ssl_verify:
                ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ssl_context.check_hostname = False
                ssl_context.verify_mode = ssl.CERT_NONE
            
            logging.debug(f"[VMware:{self.id}] SOAP connecting to {self.host}:{self.port}")
            
            # MK Dec 2026 - and pyVmomi sets no socket timeout of its own without
            # httpConnectionTimeout: a host that keeps TCP up but lets its API hang held every
            # SOAP call for good, and every push and keepalive after it opened another one.
            # Generous, a large inventory takes its time to answer; it only has to end.
            self._si = SmartConnect(
                host=self.host,
                user=self.username,
                pwd=self.password,
                port=self.port,
                sslContext=ssl_context,
                disableSslCertValidation=(not self.ssl_verify),
                httpConnectionTimeout=_soap_call_timeout(),
            )
            # every *_Task and guest operation asks the guard of an automatic group (#625)
            from pegaprox.core import ha_transport
            ha_transport.guard_soap(self._si)

            self._soap_content = self._si.RetrieveContent()
            self._connection_type = 'soap'
            self.connected = True
            self.last_error = None
            self._consecutive_400s = 0
            
            # Get version info
            about = self._soap_content.about
            self.api_version = about.version if about else 'connected'
            self.server_info = {
                'version': about.version if about else '',
                'build': about.build if about else '',
                'fullName': about.fullName if about else '',
            }
            
            logging.info(f"[VMware:{self.id}] Connected via SOAP/pyvmomi to {self.host} ({self.server_type}, v{self.api_version})")
            return True
            
        except ImportError:
            self.last_error = 'pyvmomi not installed. Run: pip install pyvmomi'
            logging.warning(f"[VMware:{self.id}] pyvmomi not available for SOAP fallback")
            return False
        except Exception as e:
            err_str = str(e)
            fail_count = getattr(self, '_connect_fail_count', 0)
            # Clean up verbose pyvmomi error messages
            if 'InvalidLogin' in err_str or 'incorrect user name or password' in err_str:
                self.last_error = f'Login failed for {self.username}@{self.host} - check password in VMware settings'
                self._last_connect_error_type = 'auth'
                if fail_count < 2:
                    logging.warning(f"[VMware:{self.id}] SOAP login failed - wrong username/password for {self.username}@{self.host}")
            elif 'No route' in err_str or 'ConnectionRefused' in err_str or 'Connection refused' in err_str or 'timed out' in err_str:
                self.last_error = f'Cannot reach {self.host}:{self.port}'
                self._last_connect_error_type = 'network'
                if fail_count < 2:
                    logging.warning(f"[VMware:{self.id}] SOAP connection failed: {err_str[:120]}")
                elif fail_count % 10 == 0:
                    logging.info(f"[VMware:{self.id}] Still unreachable ({fail_count} attempts)")
            else:
                self.last_error = err_str[:200]
                if fail_count < 3:
                    logging.warning(f"[VMware:{self.id}] SOAP connection failed: {err_str[:200]}")
            return False
    
    def _soap_get_container(self, obj_type, recursive=True):
        """Helper to get all objects of a type via SOAP."""
        # NS Apr 2026 — self-heal stale SOAP sessions. Long-running V2P jobs
        # (hours) used to silently fail when the ESXi session expired mid-flight;
        # we now ensure_connected once before the call, and if the call still
        # throws NotAuthenticated we mark the manager disconnected so the next
        # operation reconnects cleanly instead of looping on a dead session.
        if not self._soap_content:
            self.ensure_connected()
            if not self._soap_content:
                return []
        try:
            from pyVmomi import vim
            container = self._soap_content.rootFolder
            view_type = [obj_type]
            container_view = self._soap_content.viewManager.CreateContainerView(
                container, view_type, recursive
            )
            # MK Dec 2026 - a read that timed out left the view on the host, and every retry
            # made one more for the life of the session
            try:
                objects = container_view.view
            finally:
                try:
                    container_view.Destroy()
                except Exception as e:
                    logging.debug(f"[VMware:{self.id}] SOAP container view not destroyed: {e}")
            return objects
        except Exception as e:
            err = str(e)
            logging.debug(f"[VMware:{self.id}] SOAP container error: {err}")
            if 'NotAuthenticated' in err or 'session' in err.lower() or 'expired' in err.lower():
                logging.info(f"[VMware:{self.id}] SOAP session looks stale - tearing down for reconnect")
                self.connected = False
                self._si = None
                self._soap_content = None
            return []
    
    def _soap_get_managed_object(self, obj_type, moid):
        """Get a specific managed object by its MoId."""
        try:
            objects = self._soap_get_container(obj_type)
            for obj in objects:
                if obj._moId == moid:
                    return obj
        except:
            pass
        return None
    
    def _headers(self) -> dict:
        return {'vmware-api-session-id': self.session_id} if self.session_id else {}

    def _redirect_error(self, resp) -> str:
        """The error for an answer that redirects, '' for any other.

        No request in this class follows a redirect (allow_redirects=False on each one).
        The host check looked at the configured host only, a Location can name any other
        host or plain http, and a 307 would send the body and the session id along.
        """
        code = getattr(resp, 'status_code', None)
        if code in (301, 302, 303, 307, 308):
            return f'ESXi host {self.host} answered with a redirect (HTTP {code}), which PegaProx does not follow'
        return ''

    def _build_validated_url(self, path: str, query: str = '') -> str:
        """Build the full vSphere URL from base + path with defensive validation.

        MK May 2026 (Aikido #489 manual port) — every caller passes a hardcoded
        path literal (e.g. '/api/vcenter/vm') or an f-string with internally-
        looked-up IDs, so there's no real SSRF surface today. This is
        defense-in-depth: reject `..` traversal segments before the URL is
        built so a future refactor that lets external input near `path` can't
        weaponise it. URL is reconstructed via urlparse() to drop any sneaky
        query/fragment that might be inside `path`.
        """
        if not path.startswith('/'):
            raise ValueError('path must start with /')
        # MK Nov 2026 - urlunparse writes a '?' or '#' in the path out as it is, and requests
        # then reads what follows as the query or drops it: a VM id 'vm-12?' (or 'vm-12#')
        # from the route turned the delete of one snapshot into the delete of the VM. The
        # query a call needs comes in `query`
        if '?' in path or '#' in path:
            raise ValueError("a '?' or '#' in the path")
        # and a '.' or '..' segment anywhere, the last one too: a snapshot id '..' made
        # .../vm/vm-12/snapshots/.. a DELETE of .../vm/vm-12/ once urllib3 folded it away,
        # and '%2e%2e' went out as '..' as well. The old check wanted a '/' after the dots
        from pegaprox.utils.sanitization import url_path_climbs
        if url_path_climbs(path):
            raise ValueError('path traversal blocked')
        parsed = urlparse(self._base_url)._replace(path=path, query=query, fragment='')
        return urlunparse(parsed)

    def api_get(self, path: str, params: dict = None) -> dict:
        """GET request to vSphere REST API"""
        try:
            import requests
            try:
                url = self._build_validated_url(path)
            except ValueError as ve:
                return {'error': f'invalid path: {ve}'}
            with whole_answer(url, timeout=30):
                resp = requests.get(
                    url,
                    headers=self._headers(),
                    params=params,
                    verify=self.ssl_verify,
                    timeout=30,
                    allow_redirects=False, hooks=_ANSWER_HOOKS
                )
            if resp.status_code == 401:
                # Session expired, try reconnect
                if self.connect():
                    with whole_answer(url, timeout=30):
                        resp = requests.get(url, headers=self._headers(), params=params,
                                            verify=self.ssl_verify, timeout=30, allow_redirects=False, hooks=_ANSWER_HOOKS)
            if resp.status_code == 200:
                try:
                    self._consecutive_400s = 0  # Reset on success
                    return {'data': resp.json()}
                except Exception:
                    return {'data': resp.text}
            if resp.status_code == 400:
                self._consecutive_400s = getattr(self, '_consecutive_400s', 0) + 1
            return {'error': self._redirect_error(resp) or f'HTTP {resp.status_code}: {resp.text[:200]}',
                    'status_code': resp.status_code}
        except Exception as e:
            return {'error': str(e)}
    
    def api_post(self, path: str, data: dict = None, query: str = '') -> dict:
        """POST request to vSphere REST API"""
        try:
            try:
                url = self._build_validated_url(path, query)
            except ValueError as ve:
                return {'error': f'invalid path: {ve}'}
            # asked at the exit and once its connection is up in an automatic group (#625)
            from pegaprox.core import ha_transport
            with whole_answer(url, timeout=60):
                resp = ha_transport.http(
                    'POST', url,
                    headers={**self._headers(), 'Content-Type': 'application/json'},
                    json=data,
                    verify=self.ssl_verify,
                    timeout=60,
                    allow_redirects=False, hooks=_ANSWER_HOOKS
                )
            if resp.status_code == 401:
                if self.connect():
                    # the same call once more: checked again, the lease may be gone by now
                    with whole_answer(url, timeout=60):
                        resp = ha_transport.http('POST', url, again=True,
                                                 headers={**self._headers(), 'Content-Type': 'application/json'},
                                                 json=data, verify=self.ssl_verify, timeout=60,
                                                 allow_redirects=False, hooks=_ANSWER_HOOKS)
            if resp.status_code in (200, 201, 204):
                try:
                    return {'data': resp.json()}
                except Exception:
                    return {'data': 'ok'}
            return {'error': self._redirect_error(resp) or f'HTTP {resp.status_code}: {resp.text[:200]}',
                    'status_code': resp.status_code}
        except Exception as e:
            return {'error': str(e)}
    
    def api_delete(self, path: str) -> dict:
        """DELETE request to vSphere REST API"""
        try:
            try:
                url = self._build_validated_url(path)
            except ValueError as ve:
                return {'error': f'invalid path: {ve}'}
            from pegaprox.core import ha_transport
            with whole_answer(url, timeout=30):
                resp = ha_transport.http(
                    'DELETE', url,
                    headers=self._headers(),
                    verify=self.ssl_verify,
                    timeout=30,
                    allow_redirects=False, hooks=_ANSWER_HOOKS
                )
            if resp.status_code in (200, 204):
                return {'data': 'ok'}
            return {'error': self._redirect_error(resp) or f'HTTP {resp.status_code}: {resp.text[:200]}'}
        except Exception as e:
            return {'error': str(e)}
    
    # -- VMs --
    
    def get_vms(self) -> dict:
        """List all VMs from vCenter/ESXi"""
        if self._connection_type == 'soap':
            return self._soap_get_vms()
        return self.api_get('/api/vcenter/vm')
    
    def _soap_get_vms(self) -> dict:
        """List VMs via pyvmomi SOAP API."""
        try:
            from pyVmomi import vim
            vms = self._soap_get_container(vim.VirtualMachine)
            result = []
            for vm in vms:
                try:
                    cfg = vm.config
                    runtime = vm.runtime
                    guest = vm.guest
                    result.append({
                        'vm': vm._moId,
                        'name': cfg.name if cfg else vm.name,
                        'power_state': str(runtime.powerState).replace('powered', 'POWERED_').upper() if runtime else 'UNKNOWN',
                        'cpu_count': cfg.hardware.numCPU if cfg and cfg.hardware else 0,
                        'memory_size_MiB': cfg.hardware.memoryMB if cfg and cfg.hardware else 0,
                        'guest_OS': cfg.guestFullName if cfg else '',
                    })
                except:
                    result.append({'vm': getattr(vm, '_moId', '?'), 'name': getattr(vm, 'name', '?'), 'power_state': 'UNKNOWN'})
            return {'data': result}
        except Exception as e:
            return {'error': str(e)}
    
    def get_vm(self, vm_id: str) -> dict:
        """Get detailed info about a specific VM"""
        if self._connection_type == 'soap':
            return self._soap_get_vm(vm_id)
        return self.api_get(f'/api/vcenter/vm/{vm_id}')
    
    def _soap_get_vm(self, vm_id: str) -> dict:
        try:
            from pyVmomi import vim
            vm = self._soap_get_managed_object(vim.VirtualMachine, vm_id)
            if not vm:
                return {'error': 'VM not found'}
            cfg = vm.config
            runtime = vm.runtime
            guest = vm.guest
            summary = vm.summary
            
            # Extract disk info from hardware devices
            disks = {}
            scsi_controllers = {}
            nics = {}
            ide_controllers = {}
            sata_controllers = {}
            
            if cfg and cfg.hardware and cfg.hardware.device:
                for dev in cfg.hardware.device:
                    # SCSI Controllers
                    if isinstance(dev, vim.vm.device.VirtualSCSIController):
                        ctrl_type = type(dev).__name__
                        # Map VMware controller types to Proxmox equivalents
                        pve_type = 'virtio-scsi-single'  # default
                        if 'ParaVirtualSCSI' in ctrl_type or 'PVSCSI' in ctrl_type.upper():
                            pve_type = 'pvscsi'
                        elif 'LsiLogicSAS' in ctrl_type:
                            pve_type = 'lsi'
                        elif 'LsiLogic' in ctrl_type:
                            pve_type = 'lsi'
                        elif 'BusLogic' in ctrl_type:
                            pve_type = 'lsi'
                        scsi_controllers[dev.key] = {
                            'type': ctrl_type,
                            'pve_type': pve_type,
                            'bus_number': getattr(dev, 'busNumber', 0),
                            'label': dev.deviceInfo.label if dev.deviceInfo else ctrl_type,
                        }
                    
                    # IDE Controllers
                    elif isinstance(dev, vim.vm.device.VirtualIDEController):
                        ide_controllers[dev.key] = {
                            'type': 'ide',
                            'bus_number': getattr(dev, 'busNumber', 0),
                        }
                    
                    # SATA Controllers
                    elif isinstance(dev, vim.vm.device.VirtualSATAController):
                        sata_controllers[dev.key] = {
                            'type': 'sata',
                            'bus_number': getattr(dev, 'busNumber', 0),
                        }
                    
                    # Network adapters
                    elif isinstance(dev, vim.vm.device.VirtualEthernetCard):
                        nic_type = type(dev).__name__
                        pve_model = 'e1000'  # safe default
                        if 'Vmxnet3' in nic_type:
                            pve_model = 'vmxnet3'
                        elif 'Vmxnet2' in nic_type:
                            pve_model = 'vmxnet3'  # closest Proxmox equivalent
                        elif 'E1000e' in nic_type or 'E1000E' in nic_type:
                            pve_model = 'e1000e'
                        elif 'E1000' in nic_type:
                            pve_model = 'e1000'
                        elif 'Pcnet' in nic_type:
                            pve_model = 'e1000'  # PCnet not available, use e1000
                        
                        mac = getattr(dev, 'macAddress', '') or ''
                        network_name = ''
                        if hasattr(dev, 'backing') and dev.backing:
                            if hasattr(dev.backing, 'network') and dev.backing.network:
                                network_name = dev.backing.network.name
                            elif hasattr(dev.backing, 'deviceName'):
                                network_name = dev.backing.deviceName or ''
                        
                        # MK Dec 2026 - the device key: a network change names the NIC by it, 0 is the first one
                        nics[dev.key] = {
                            'key': dev.key,
                            'type': nic_type,
                            'pve_model': pve_model,
                            'mac_address': mac,
                            'network': network_name,
                            'label': dev.deviceInfo.label if dev.deviceInfo else nic_type,
                        }
                    
                    # Disks
                    elif isinstance(dev, vim.vm.device.VirtualDisk):
                        key = str(dev.key)
                        backing = dev.backing
                        vmdk_file = ''
                        thin = False
                        datastore_name = ''
                        if backing:
                            vmdk_file = getattr(backing, 'fileName', '') or ''
                            thin = getattr(backing, 'thinProvisioned', False) or False
                            if hasattr(backing, 'datastore') and backing.datastore:
                                datastore_name = backing.datastore.name
                        # MK Oct 2026 - a disk that runs on a snapshot of the VM has a parent
                        # backing: its current state is in the delta file, not in the base
                        snapshot_delta = bool(getattr(backing, 'parent', None)) if backing else False
                        cap_bytes = getattr(dev, 'capacityInBytes', 0) or (getattr(dev, 'capacityInKB', 0) * 1024)
                        
                        # Detect which bus this disk is on
                        ctrl_key = getattr(dev, 'controllerKey', None)
                        disk_bus = 'scsi'  # default
                        if ctrl_key in ide_controllers:
                            disk_bus = 'ide'
                        elif ctrl_key in sata_controllers:
                            disk_bus = 'sata'
                        
                        disks[key] = {
                            'label': dev.deviceInfo.label if dev.deviceInfo else f'Disk {key}',
                            'capacity': cap_bytes,
                            'bus': disk_bus,
                            'controller_key': ctrl_key,
                            'unit_number': getattr(dev, 'unitNumber', 0),
                            'backing': {
                                'vmdk_file': vmdk_file,
                                'thin_provisioned': thin,
                                'datastore': datastore_name,
                                'snapshot_delta': snapshot_delta,
                            }
                        }
            
            # Detect firmware (BIOS vs EFI)
            firmware = 'bios'
            secure_boot = False
            if cfg:
                fw = getattr(cfg, 'firmware', '') or ''
                if 'efi' in str(fw).lower():
                    firmware = 'efi'
                # MK: Apr 2026 — detect Secure Boot for OVMF pre-enrolled-keys (#222)
                try:
                    boot_opts = getattr(cfg, 'bootOptions', None)
                    if boot_opts and getattr(boot_opts, 'efiSecureBootEnabled', False):
                        secure_boot = True
                except: pass

            # MK: extended detection for migration wizard (#222)
            guest_id = getattr(cfg, 'guestId', '') if cfg else ''
            cores_per_socket = 1
            cpu_count = 0
            if cfg and cfg.hardware:
                cpu_count = cfg.hardware.numCPU or 0
                cores_per_socket = getattr(cfg.hardware, 'numCoresPerSocket', 1) or 1
            sockets = max(1, cpu_count // cores_per_socket) if cores_per_socket else 1

            notes = ''
            try: notes = getattr(cfg, 'annotation', '') or ''
            except: pass

            # scan for TPM device
            has_tpm = False
            if cfg and cfg.hardware and cfg.hardware.device:
                for dev in cfg.hardware.device:
                    if 'VirtualTPM' in type(dev).__name__:
                        has_tpm = True
                        break
            
            # Determine primary SCSI controller type
            primary_scsi = 'virtio-scsi-single'
            primary_scsi_vmware = 'LSI Logic'
            if scsi_controllers:
                # Use the controller with lowest bus number
                primary = min(scsi_controllers.values(), key=lambda c: c.get('bus_number', 99))
                primary_scsi = primary.get('pve_type', 'virtio-scsi-single')
                primary_scsi_vmware = primary.get('type', 'unknown')
            
            # Determine primary NIC model
            primary_nic = 'e1000'
            primary_nic_vmware = 'E1000'
            if nics:
                primary_n = list(nics.values())[0]
                primary_nic = primary_n.get('pve_model', 'e1000')
                primary_nic_vmware = primary_n.get('type', 'unknown')
            
            # Determine disk bus
            primary_disk_bus = 'scsi'
            if disks:
                first_disk = list(disks.values())[0]
                primary_disk_bus = first_disk.get('bus', 'scsi')
            
            return {'data': {
                'vm': vm._moId,
                'name': cfg.name if cfg else vm.name,
                'power_state': str(runtime.powerState).replace('powered', 'POWERED_').upper() if runtime else 'UNKNOWN',
                # hot_add_enabled as in the REST detail, the settings tab shows it
                'cpu': {'count': cpu_count, 'sockets': sockets, 'cores_per_socket': cores_per_socket,
                        'hot_add_enabled': bool(getattr(cfg, 'cpuHotAddEnabled', False))},
                'memory': {'size_MiB': cfg.hardware.memoryMB if cfg and cfg.hardware else 0,
                           'hot_add_enabled': bool(getattr(cfg, 'memoryHotAddEnabled', False))},
                'guest_OS': cfg.guestFullName if cfg else '',
                'guest_id': guest_id,
                'hardware': {
                    'version': cfg.version if cfg else '',
                    'firmware': firmware,
                    'secure_boot': secure_boot,
                    'has_tpm': has_tpm,
                    'scsi_controller': primary_scsi_vmware,
                    'scsi_controller_pve': primary_scsi,
                    'nic_type': primary_nic_vmware,
                    'nic_type_pve': primary_nic,
                    'disk_bus': primary_disk_bus,
                },
                'notes': notes,
                'controllers': {
                    'scsi': list(scsi_controllers.values()),
                    'sata': list(sata_controllers.values()),
                    'ide': list(ide_controllers.values()),
                },
                'nics': list(nics.values()),
                'disks': disks,
                'guest_info': {
                    'ip_address': guest.ipAddress if guest else None,
                    'host_name': guest.hostName if guest else None,
                    'tools_status': str(guest.toolsStatus) if guest and guest.toolsStatus else None,
                } if guest else None,
            }}
        except Exception as e:
            return {'error': str(e)}
    
    def vm_power_action(self, vm_id: str, action: str) -> dict:
        """Power action on VM: start, stop, suspend, reset"""
        if self._connection_type == 'soap':
            return self._soap_vm_power(vm_id, action)
        return self.api_post(f'/api/vcenter/vm/{vm_id}/power/{action}')
    
    def _soap_vm_power(self, vm_id: str, action: str) -> dict:
        try:
            from pyVmomi import vim
            vm = self._soap_get_managed_object(vim.VirtualMachine, vm_id)
            if not vm:
                return {'error': 'VM not found'}
            task = None
            if action == 'start':
                task = vm.PowerOn()
            elif action == 'stop':
                task = vm.PowerOff()
            elif action == 'suspend':
                task = vm.Suspend()
            elif action == 'reset':
                task = vm.Reset()
            else:
                return {'error': f'Unknown action: {action}'}
            return {'data': {'task': str(task) if task else 'ok'}}
        except Exception as e:
            return {'error': str(e)}
    
    def get_vm_guest_info(self, vm_id: str) -> dict:
        """Get guest OS info (IP, hostname, tools status)"""
        if self._connection_type == 'soap':
            try:
                from pyVmomi import vim
                vm = self._soap_get_managed_object(vim.VirtualMachine, vm_id)
                if not vm or not vm.guest:
                    return {'data': {}}
                g = vm.guest
                return {'data': {
                    'ip_address': g.ipAddress,
                    'host_name': g.hostName,
                    'family': str(g.guestFamily) if g.guestFamily else None,
                    'full_name': g.guestFullName,
                    'tools_status': str(g.toolsStatus) if g.toolsStatus else None,
                    'tools_version': g.toolsVersion,
                }}
            except Exception as e:
                return {'error': str(e)}
        return self.api_get(f'/api/vcenter/vm/{vm_id}/guest/identity')
    
    # -- Snapshots --
    
    def get_snapshots(self, vm_id: str) -> dict:
        """List snapshots for a VM"""
        if self._connection_type == 'soap':
            return self._soap_get_snapshots(vm_id)
        return self.api_get(f'/api/vcenter/vm/{vm_id}/snapshots')  # vSphere 8+
    
    def _soap_get_snapshots(self, vm_id: str) -> dict:
        # MK May 2026 (#393) — ESXi 8 sometimes returns a stale .snapshot tree
        # (None or pre-create) for ~1-2s after CreateSnapshot_Task completes.
        # Re-fetch the VM via a fresh container view up to 3x before giving
        # up on "no snapshots" — keeps the UI consistent with the ESXi view.
        try:
            from pyVmomi import vim
            import time as _t
            last_err = None
            for attempt in range(3):
                try:
                    vm = self._soap_get_managed_object(vim.VirtualMachine, vm_id)
                    if not vm:
                        if attempt == 2:
                            return {'data': []}
                        _t.sleep(0.5)
                        continue
                    snap_tree = vm.snapshot
                    if not snap_tree or not snap_tree.rootSnapshotList:
                        # No snapshots in the tree.  Retry briefly in case the
                        # property collector is still catching up post-create.
                        if attempt < 2:
                            _t.sleep(0.5)
                            continue
                        return {'data': []}
                    result = []
                    def _walk_snaps(snap_list):
                        for snap in snap_list:
                            result.append({
                                'snapshot': str(snap.snapshot._moId) if snap.snapshot else '',
                                'name': snap.name,
                                'description': snap.description or '',
                                'create_time': snap.createTime.isoformat() if snap.createTime else '',
                                'power_state': str(snap.state).replace('powered', 'POWERED_').upper() if snap.state else '',
                            })
                            if snap.childSnapshotList:
                                _walk_snaps(snap.childSnapshotList)
                    _walk_snaps(snap_tree.rootSnapshotList)
                    return {'data': result}
                except Exception as e:
                    last_err = e
                    if attempt < 2:
                        _t.sleep(0.5)
                        continue
                    break
            return {'error': str(last_err) if last_err else 'snapshot listing failed'}
        except Exception as e:
            return {'error': str(e)}
    
    def create_snapshot(self, vm_id: str, name: str, description: str = '', memory: bool = False, quiesce: bool = True) -> dict:
        """Create a snapshot. NS Apr 2026 — added SOAP path; REST returned 200 but did
        nothing on SOAP-fallback connections, breaking V2P snapshot_zero pre-sync."""
        if self._connection_type == 'soap':
            return self._soap_create_snapshot(vm_id, name, description, memory, quiesce)
        return self.api_post(f'/api/vcenter/vm/{vm_id}/snapshots', data={
            'spec': {'name': name, 'description': description, 'memory': memory, 'quiesce': quiesce}
        })

    def _soap_create_snapshot(self, vm_id: str, name: str, description: str = '',
                                memory: bool = False, quiesce: bool = True) -> dict:
        """NS Apr 2026 — fire CreateSnapshot_Task and verify by polling get_snapshots
        instead of polling the task object. pyvmomi's task.info.state caching has been
        unreliable in our environment — task gets created and snapshot appears, but
        task.info.state never transitions to 'success' from our viewpoint."""
        try:
            from pyVmomi import vim
            vm = self._soap_get_managed_object(vim.VirtualMachine, vm_id)
            if not vm:
                return {'error': 'VM not found'}
            try:
                task = vm.CreateSnapshot_Task(name=name, description=description,
                                               memory=memory, quiesce=quiesce)
            except Exception as e:
                return {'error': f'CreateSnapshot_Task call failed: {e}'}
            # Poll snapshot tree directly for the named entry (more reliable than task.info)
            import time as _t
            def _walk(snaps):
                for s in snaps:
                    if s.name == name:
                        return s
                    if s.childSnapshotList:
                        r = _walk(s.childSnapshotList)
                        if r: return r
                return None
            for _ in range(60):  # 60s should be plenty — direct vim-cmd takes ~2s
                _t.sleep(1)
                # MK Nov 2026 - a refused snapshot (a question pending on the VM, another task
                # running) said "did not appear within 60s" and kept ESXi's reason to itself
                try:
                    if str(task.info.state) == 'error':
                        return {'error': f"snapshot refused: {getattr(task.info.error, 'msg', task.info.error)}"}
                except Exception:
                    pass
                try:
                    # Re-fetch VM to refresh snapshot tree
                    vm2 = self._soap_get_managed_object(vim.VirtualMachine, vm_id)
                    if vm2 and vm2.snapshot:
                        found = _walk(vm2.snapshot.rootSnapshotList)
                        if found:
                            return {'data': {'snapshot_moid': str(found.snapshot._moId), 'name': name}}
                except Exception:
                    continue
            return {'error': f'snapshot "{name}" did not appear within 60s after CreateSnapshot_Task call'}
        except Exception as e:
            return {'error': str(e)}
    
    def delete_snapshot(self, vm_id: str, snapshot_id: str) -> dict:
        """Delete a specific snapshot"""
        if self._connection_type == 'soap':
            return self._soap_delete_snapshot(vm_id, snapshot_id)
        return self.api_delete(f'/api/vcenter/vm/{vm_id}/snapshots/{snapshot_id}')

    def _soap_delete_snapshot(self, vm_id: str, snapshot_id: str) -> dict:
        """NS Apr 2026 — SOAP fallback. snapshot_id can be snapshot _moId or name."""
        try:
            from pyVmomi import vim
            vm = self._soap_get_managed_object(vim.VirtualMachine, vm_id)
            if not vm or not vm.snapshot:
                return {'error': 'VM or snapshot tree not found'}
            target = None
            def _walk(snaps):
                nonlocal target
                for s in snaps:
                    if str(s.snapshot._moId) == snapshot_id or s.name == snapshot_id:
                        target = s.snapshot
                        return
                    if s.childSnapshotList:
                        _walk(s.childSnapshotList)
            _walk(vm.snapshot.rootSnapshotList)
            if not target:
                return {'error': f'snapshot {snapshot_id} not found'}
            t = target.RemoveSnapshot_Task(removeChildren=False, consolidate=True)
            import time as _t
            for _ in range(120):
                _t.sleep(1)
                # JB Nov 2026 (#1249) - the state is the plain word, the suffix test never matched
                state = str(t.info.state)
                if state == 'success':
                    return {'data': 'deleted'}
                if state == 'error':
                    return {'error': f'remove failed: {getattr(t.info.error, "msg", t.info.error)}'}
            return {'error': 'remove timed out'}
        except Exception as e:
            return {'error': str(e)}

    # -- Change tracking --
    # MK Nov 2026 - the Snapshot-Iterative migration asks ESXi which areas of a disk were written
    # since a change id and copies only those. Only the SOAP API has the calls for it.

    def _soap_vm(self, vm_id):
        if self._connection_type != 'soap':
            return None, 'change tracking is only reachable over the SOAP API of the host'
        from pyVmomi import vim
        vm = self._soap_get_managed_object(vim.VirtualMachine, vm_id)
        return (vm, None) if vm else (None, 'VM not found')

    @staticmethod
    def _soap_named_snapshot(vm, name):
        """The snapshot object called `name`, None when there is none. Two of that name are an
        error: which one a caller meant cannot be told."""
        found = []

        def _walk(snaps):
            for s in snaps or []:
                if s.name == name:
                    found.append(s.snapshot)
                _walk(s.childSnapshotList)
        if vm.snapshot:
            _walk(vm.snapshot.rootSnapshotList)
        if len(found) > 1:
            raise ValueError(f'{len(found)} snapshots are called {name}')
        return found[0] if found else None

    def change_tracking_state(self, vm_id: str) -> dict:
        """Whether the VM can track changes and does, and for each disk (by key) its file,
        its disk mode and whether it maps a raw device."""
        try:
            from pyVmomi import vim
            vm, err = self._soap_vm(vm_id)
            if err:
                return {'error': err}
            disks = {}
            for dev in (vm.config.hardware.device if vm.config else []):
                if isinstance(dev, vim.vm.device.VirtualDisk):
                    b = dev.backing
                    disks[str(dev.key)] = {
                        'file': getattr(b, 'fileName', '') or '',
                        'mode': getattr(b, 'diskMode', '') or '',
                        'raw': isinstance(b, vim.vm.device.VirtualDisk.RawDiskMappingVer1BackingInfo),
                    }
            return {'data': {
                'supported': bool(getattr(vm.capability, 'changeTrackingSupported', False)),
                'enabled': bool(getattr(vm.config, 'changeTrackingEnabled', False)),
                'disks': disks,
            }}
        except Exception as e:
            return {'error': getattr(e, 'msg', None) or str(e)}

    def set_change_tracking(self, vm_id: str, enabled: bool) -> dict:
        """Turn change tracking on or off. A running VM starts tracking at its next snapshot,
        that is when ESXi opens the tracking files."""
        try:
            from pyVmomi import vim
            vm, err = self._soap_vm(vm_id)
            if err:
                return {'error': err}
            t = vm.ReconfigVM_Task(spec=vim.vm.ConfigSpec(changeTrackingEnabled=bool(enabled)))
            import time as _t
            for _ in range(60):
                _t.sleep(1)
                if str(t.info.state) == 'error':
                    return {'error': f'reconfigure failed: {getattr(t.info.error, "msg", t.info.error)}'}
                # the config is read back, the task state alone has lagged before (see above)
                vm2 = self._soap_get_managed_object(vim.VirtualMachine, vm_id)
                if vm2 and vm2.config and bool(vm2.config.changeTrackingEnabled) == bool(enabled):
                    return {'data': 'ok'}
            return {'error': f"change tracking is still {'off' if enabled else 'on'} after 60s"}
        except Exception as e:
            return {'error': getattr(e, 'msg', None) or str(e)}

    def snapshot_disk_state(self, vm_id: str, snapshot_name: str) -> dict:
        """{disk key: {'file', 'change_id'}} of the disks as the snapshot holds them. The file is
        the state of the disk at the snapshot, which stays as it is while the snapshot exists;
        the change id marks that state for changed_disk_areas, '' without change tracking."""
        try:
            from pyVmomi import vim
            vm, err = self._soap_vm(vm_id)
            if err:
                return {'error': err}
            snap = self._soap_named_snapshot(vm, snapshot_name)
            if snap is None:
                return {'error': f'snapshot {snapshot_name} not found'}
            out = {}
            for dev in snap.config.hardware.device:
                if isinstance(dev, vim.vm.device.VirtualDisk):
                    out[str(dev.key)] = {'file': getattr(dev.backing, 'fileName', '') or '',
                                         'change_id': getattr(dev.backing, 'changeId', '') or ''}
            return {'data': out}
        except Exception as e:
            return {'error': getattr(e, 'msg', None) or str(e)}

    def changed_disk_areas(self, vm_id: str, disk_key, change_id: str, capacity: int,
                           snapshot_name: str = None) -> dict:
        """[(start, length), ...] in bytes: what was written to the disk since change_id, as the
        named snapshot holds the disk, or as the disk is now without one. ESXi answers the
        second only for a powered off VM. It answers in parts, so this asks on from where
        each answer ended until the whole disk is covered."""
        try:
            vm, err = self._soap_vm(vm_id)
            if err:
                return {'error': err}
            snap = None
            if snapshot_name:
                snap = self._soap_named_snapshot(vm, snapshot_name)
                if snap is None:
                    return {'error': f'snapshot {snapshot_name} not found'}
            areas, off = [], 0
            while off < int(capacity):
                r = vm.QueryChangedDiskAreas(snapshot=snap, deviceKey=int(disk_key),
                                             startOffset=off, changeId=change_id)
                areas += [(int(a.start), int(a.length)) for a in (r.changedArea or [])]
                end = int(r.startOffset) + int(r.length)
                if end <= off:
                    return {'error': f'the answer for offset {off} covered nothing'}
                off = end
            return {'data': areas}
        except Exception as e:
            return {'error': getattr(e, 'msg', None) or str(e)}

    def shutdown_guest(self, vm_id: str) -> dict:
        """Ask the guest OS to shut down. Needs running guest tools; returns at once, the
        caller waits for the power state."""
        try:
            vm, err = self._soap_vm(vm_id)
            if err:
                return {'error': err}
            if str(getattr(vm.guest, 'toolsRunningStatus', '')) != 'guestToolsRunning':
                return {'error': 'the guest tools are not running'}
            vm.ShutdownGuest()
            return {'data': 'ok'}
        except Exception as e:
            return {'error': getattr(e, 'msg', None) or str(e)}

    # -- Guest operations (MK Nov 2026, the Windows preparation of an ESXi migration) --

    def guest_state(self, vm_id: str) -> dict:
        """{'data': {power_state, tools_running, ops_ready, family, full_name, soap}} of a guest.
        SOAP only knows whether the guest operations are ready; over REST ops_ready is None."""
        if self._connection_type != 'soap':
            got = self.get_vm(vm_id)
            if 'error' in got:
                return got
            d = got.get('data') or {}
            info = self.get_vm_guest_info(vm_id).get('data') or {}
            # MK Nov 2026 - REST names the family WINDOWS and gives the full name as a message
            # object: the review called a Windows guest no Windows and showed the object as its
            # OS. Both as SOAP gives them
            fam = info.get('family') if isinstance(info, dict) else None
            fam = _REST_GUEST_FAMILY.get(str(fam).upper(), str(fam)) if fam else None
            full = info.get('full_name') if isinstance(info, dict) else None
            if isinstance(full, dict):
                full = full.get('default_message')
            return {'data': {'power_state': d.get('power_state'), 'tools_running': None, 'ops_ready': None,
                             'family': fam, 'full_name': full or d.get('guest_OS'), 'soap': False}}
        try:
            vm, err = self._soap_vm(vm_id)
            if err:
                return {'error': err}
            g = vm.guest
            power = str(getattr(vm.runtime, 'powerState', '') or '')
            return {'data': {
                'power_state': {'poweredOn': 'POWERED_ON', 'poweredOff': 'POWERED_OFF',
                                'suspended': 'SUSPENDED'}.get(power, power.upper() or None),
                'tools_running': str(getattr(g, 'toolsRunningStatus', '')) == 'guestToolsRunning',
                'ops_ready': bool(getattr(g, 'guestOperationsReady', False)),
                'family': str(g.guestFamily) if getattr(g, 'guestFamily', None) else None,
                'full_name': getattr(g, 'guestFullName', None),
                'installer_mounted': bool(getattr(vm.runtime, 'toolsInstallerMounted', False)),
                'soap': True,
            }}
        except Exception as e:
            # MK Dec 2026 - the answer goes out of the login check route: the kind of fault,
            # what it said in the log
            logging.warning(f"[VMware:{self.id}] guest state of {vm_id}: {getattr(e, 'msg', None) or e}")
            return {'error': f"the ESXi API call failed ({type(e).__name__.rsplit('.', 1)[-1]})"}

    def mount_tools_installer(self, vm_id: str) -> dict:
        """The installer CD of the ESXi guest tools into the guest (the way back of a migration
        given up after the Windows preparation uninstalled them)"""
        try:
            vm, err = self._soap_vm(vm_id)
            if err:
                return {'error': err}
            vm.MountToolsInstaller()
            return {'data': 'ok'}
        except Exception as e:
            return {'error': getattr(e, 'msg', None) or str(e)}

    def unmount_tools_installer(self, vm_id: str) -> dict:
        try:
            vm, err = self._soap_vm(vm_id)
            if err:
                return {'error': err}
            vm.UnmountToolsInstaller()
            return {'data': 'ok'}
        except Exception as e:
            return {'error': getattr(e, 'msg', None) or str(e)}

    # -- Hosts --
    
    def get_hosts(self) -> dict:
        """List all ESXi hosts (from vCenter, or self for standalone)"""
        if self._connection_type == 'soap':
            return self._soap_get_hosts()
        return self.api_get('/api/vcenter/host')
    
    def _soap_get_hosts(self) -> dict:
        try:
            from pyVmomi import vim
            hosts = self._soap_get_container(vim.HostSystem)
            result = []
            for h in hosts:
                try:
                    runtime = h.runtime
                    hw = h.hardware
                    result.append({
                        'host': h._moId,
                        'name': h.name,
                        'connection_state': str(runtime.connectionState).upper() if runtime else 'UNKNOWN',
                        'power_state': str(runtime.powerState).upper() if runtime else 'UNKNOWN',
                        'cpu_cores': hw.cpuInfo.numCpuCores if hw and hw.cpuInfo else 0,
                        'memory_bytes': hw.memorySize if hw else 0,
                    })
                except:
                    result.append({'host': getattr(h, '_moId', '?'), 'name': h.name, 'connection_state': 'CONNECTED'})
            return {'data': result}
        except Exception as e:
            return {'error': str(e)}
    
    def get_host(self, host_id: str) -> dict:
        """Get host details"""
        return self.api_get(f'/api/vcenter/host/{host_id}')
    
    # -- Datastores --
    
    def get_datastores(self) -> dict:
        """List all datastores"""
        if self._connection_type == 'soap':
            return self._soap_get_datastores()
        return self.api_get('/api/vcenter/datastore')
    
    def _soap_get_datastores(self) -> dict:
        try:
            from pyVmomi import vim
            stores = self._soap_get_container(vim.Datastore)
            result = []
            for ds in stores:
                try:
                    summ = ds.summary
                    result.append({
                        'datastore': ds._moId,
                        'name': ds.name,
                        'type': str(summ.type) if summ else 'UNKNOWN',
                        'capacity': summ.capacity if summ else 0,
                        'free_space': summ.freeSpace if summ else 0,
                    })
                except:
                    result.append({'datastore': getattr(ds, '_moId', '?'), 'name': ds.name})
            return {'data': result}
        except Exception as e:
            return {'error': str(e)}
    
    def get_datastore(self, ds_id: str) -> dict:
        """Get datastore details"""
        return self.api_get(f'/api/vcenter/datastore/{ds_id}')
    
    # -- Networks --
    
    def get_networks(self) -> dict:
        """List all networks"""
        if self._connection_type == 'soap':
            return self._soap_get_networks()
        return self.api_get('/api/vcenter/network')
    
    def _soap_get_networks(self) -> dict:
        try:
            from pyVmomi import vim
            nets = self._soap_get_container(vim.Network)
            result = []
            for net in nets:
                try:
                    result.append({
                        'network': net._moId,
                        'name': net.name,
                        'type': type(net).__name__,
                    })
                except:
                    result.append({'network': getattr(net, '_moId', '?'), 'name': net.name})
            return {'data': result}
        except Exception as e:
            return {'error': str(e)}
    
    # -- Clusters (vCenter) --
    
    def get_vcenter_clusters(self) -> dict:
        """List vCenter compute clusters"""
        return self.api_get('/api/vcenter/cluster')
    
    # -- Datacenters --
    
    def get_datacenters(self) -> dict:
        """List datacenters"""
        return self.api_get('/api/vcenter/datacenter')
    
    # -- Resource Pools --
    
    def get_resource_pools(self) -> dict:
        """List resource pools"""
        return self.api_get('/api/vcenter/resource-pool')
    
    # -- VM Console --
    
    def get_vm_console_ticket(self, vm_id: str) -> dict:
        """Get a console ticket for a VM. Tries multiple methods:
        1. REST WebMKS ticket (vCenter 7+)
        2. SOAP AcquireTicket (all versions)
        3. Direct ESXi HTML5 console URL
        """
        # Method 1: REST API WebMKS (vCenter 7+)
        if self._connection_type != 'soap':
            for ticket_type in ['WEBMKS', 'MKS']:
                result = self.api_post(f'/api/vcenter/vm/{vm_id}/console/tickets', data={
                    'spec': {'type': ticket_type}
                })
                if 'error' not in result:
                    data = result.get('data', {})
                    ticket = data.get('ticket', data.get('value', ''))
                    if isinstance(ticket, dict):
                        ticket_str = ticket.get('ticket', '')
                        host = ticket.get('host', self.host)
                        port = ticket.get('port', 443)
                    else:
                        ticket_str = str(ticket)
                        host = self.host
                        port = 443
                    if ticket_str:
                        return {'data': {
                            'ticket': ticket_str,
                            'host': host,
                            'port': port,
                            'type': ticket_type,
                            'url': f"wss://{host}:{port}/ticket/{ticket_str}",
                            'web_url': f"https://{self.host}:{self.port}/ui/webconsole.html?vmId={vm_id}&vmName=&serverGuid=&host={host}&sessionTicket={ticket_str}&thumbprint=",
                        }}
        
        # Method 2: SOAP AcquireTicket (works on all versions incl. ESXi)
        if self._connection_type == 'soap' or self._si:
            try:
                from pyVmomi import vim
                vm = self._soap_get_managed_object(vim.VirtualMachine, vm_id)
                if vm:
                    # Try webmks first, then mks
                    for ttype in ['webmks', 'mks']:
                        try:
                            ticket = vm.AcquireTicket(ttype)
                            if ticket and ticket.ticket:
                                host = ticket.host or self.host
                                port = ticket.port or 443
                                ssl_tp = getattr(ticket, 'sslThumbprint', '') or ''
                                # Build URLs
                                wmks_url = f"wss://{host}:{port}/ticket/{ticket.ticket}"
                                # ESXi has built-in HTML console
                                web_url = f"https://{self.host}:{self.port}/ui/#/console/{vm_id}"
                                # VMRC protocol link
                                vmrc_url = f"vmrc://clone:{ticket.ticket}@{host}:{port}/?moid={vm_id}"
                                return {'data': {
                                    'ticket': ticket.ticket,
                                    'host': host,
                                    'port': port,
                                    'type': ttype,
                                    'ssl_thumbprint': ssl_tp,
                                    'url': wmks_url,
                                    'web_url': web_url,
                                    'vmrc_url': vmrc_url,
                                    'cfgFile': getattr(ticket, 'cfgFile', ''),
                                }}
                        except Exception:
                            continue
                    
                    # Fallback: try AcquireMksTicket (older API)
                    try:
                        ticket = vm.AcquireMksTicket()
                        if ticket and ticket.ticket:
                            return {'data': {
                                'ticket': ticket.ticket,
                                'host': ticket.host or self.host,
                                'port': ticket.port or 902,
                                'type': 'mks_legacy',
                                'url': f"wss://{ticket.host or self.host}:{ticket.port or 902}/ticket/{ticket.ticket}",
                                'web_url': f"https://{self.host}:{self.port}/ui/#/console/{vm_id}",
                                'vmrc_url': f"vmrc://clone:{ticket.ticket}@{ticket.host or self.host}:{ticket.port or 902}/?moid={vm_id}",
                            }}
                    except Exception:
                        pass
            except Exception as e:
                logging.warning(f"[VMware:{self.id}] SOAP console ticket failed: {e}")
        
        # Method 3: Direct URL fallback (no ticket needed for ESXi web UI)
        web_url = f"https://{self.host}:{self.port}/ui/#/host/vms/{vm_id}/console" if self.server_type == 'esxi' else f"https://{self.host}:{self.port}/ui/app/vm;nav=v/urn:vmomi:VirtualMachine:{vm_id}/console"
        return {'data': {
            'ticket': '',
            'type': 'direct_url',
            'host': self.host,
            'web_url': web_url,
            'vmrc_url': f"vmrc://{self.username}@{self.host}/?moid={vm_id}",
        }}
    
    # -- VM Configuration --
    
    def update_vm_config(self, vm_id: str, config: dict) -> dict:
        """Update VM configuration (CPU, RAM, notes, etc).
        VM should be powered off for most changes.
        config keys: cpu_count, memory_mb, notes, num_cores_per_socket
        """
        if self._connection_type == 'soap':
            return self._soap_update_vm_config(vm_id, config)
        # MK Nov 2026 - the REST API has no call for this. The POST, and the notes PATCH after
        # it, went to the VM itself, which takes neither (CPU and memory are PATCHes on
        # .../hardware/cpu and .../hardware/memory, the notes are not in the REST model), and a
        # notes-only edit was refused as no change at all. Same answer as update_vm_network.
        return {'error': 'Configuration change requires SOAP/pyvmomi connection'}
    
    def _soap_update_vm_config(self, vm_id: str, config: dict) -> dict:
        """Update VM config via pyvmomi."""
        try:
            from pyVmomi import vim
            vm = self._soap_get_managed_object(vim.VirtualMachine, vm_id)
            if not vm:
                return {'error': 'VM not found'}
            
            spec = vim.vm.ConfigSpec()
            changed = False
            
            if 'cpu_count' in config:
                spec.numCPUs = int(config['cpu_count'])
                changed = True
            if 'num_cores_per_socket' in config:
                spec.numCoresPerSocket = int(config['num_cores_per_socket'])
                changed = True
            if 'memory_mb' in config:
                spec.memoryMB = int(config['memory_mb'])
                changed = True
            if 'notes' in config:
                spec.annotation = str(config['notes'])
                changed = True
            if 'name' in config:
                spec.name = str(config['name'])
                changed = True
            
            # Hot-add settings
            if 'cpu_hot_add' in config:
                spec.cpuHotAddEnabled = bool(config['cpu_hot_add'])
                changed = True
            if 'memory_hot_add' in config:
                spec.memoryHotAddEnabled = bool(config['memory_hot_add'])
                changed = True
            
            if not changed:
                return {'error': 'No configuration changes specified'}
            
            task = vm.ReconfigVM_Task(spec=spec)
            # Wait for completion
            import time as _t
            for _ in range(60):
                if task.info.state in ('success', 'error'):
                    break
                _t.sleep(0.5)
            
            if task.info.state == 'success':
                return {'data': 'ok'}
            err_msg = str(task.info.error) if task.info.error else 'Unknown error'
            return {'error': f'Reconfigure failed: {err_msg}'}
        except Exception as e:
            return {'error': str(e)}
    
    def update_vm_network(self, vm_id: str, nic_key: int, network_name: str) -> dict:
        """Change a VM NIC's network."""
        if self._connection_type == 'soap':
            return self._soap_update_vm_network(vm_id, nic_key, network_name)
        return {'error': 'Network change requires SOAP/pyvmomi connection'}
    
    def _soap_update_vm_network(self, vm_id: str, nic_key: int, network_name: str) -> dict:
        """Change VM network via pyvmomi."""
        try:
            from pyVmomi import vim
            vm = self._soap_get_managed_object(vim.VirtualMachine, vm_id)
            if not vm:
                return {'error': 'VM not found'}
            
            # Find the NIC
            nic_device = None
            if vm.config and vm.config.hardware and vm.config.hardware.device:
                for dev in vm.config.hardware.device:
                    if isinstance(dev, vim.vm.device.VirtualEthernetCard):
                        if dev.key == nic_key or nic_key == 0:
                            nic_device = dev
                            break
            if not nic_device:
                return {'error': f'NIC with key {nic_key} not found'}
            
            # Find the target network
            networks = self._soap_get_container(vim.Network)
            target_net = None
            for net in networks:
                if net.name == network_name:
                    target_net = net
                    break
            if not target_net:
                return {'error': f'Network "{network_name}" not found'}
            
            # Build spec
            nic_spec = vim.vm.device.VirtualDeviceSpec()
            nic_spec.operation = vim.vm.device.VirtualDeviceSpec.Operation.edit
            nic_spec.device = nic_device
            
            if isinstance(target_net, vim.dvs.DistributedVirtualPortgroup):
                dvs_port = vim.dvs.PortConnection()
                dvs_port.portgroupKey = target_net.key
                dvs_port.switchUuid = target_net.config.distributedVirtualSwitch.uuid
                nic_device.backing = vim.vm.device.VirtualEthernetCard.DistributedVirtualPortBackingInfo()
                nic_device.backing.port = dvs_port
            else:
                nic_device.backing = vim.vm.device.VirtualEthernetCard.NetworkBackingInfo()
                nic_device.backing.network = target_net
                nic_device.backing.deviceName = network_name
            
            config_spec = vim.vm.ConfigSpec()
            config_spec.deviceChange = [nic_spec]
            
            task = vm.ReconfigVM_Task(spec=config_spec)
            import time as _t
            for _ in range(30):
                if task.info.state in ('success', 'error'):
                    break
                _t.sleep(0.5)
            
            if task.info.state == 'success':
                return {'data': 'ok'}
            return {'error': f'Network change failed: {task.info.error}'}
        except Exception as e:
            return {'error': str(e)}
    
    def update_vm_boot_order(self, vm_id: str, boot_order: list) -> dict:
        """Set VM boot order. boot_order: list of 'disk', 'cdrom', 'net', 'floppy'"""
        if self._connection_type == 'soap':
            return self._soap_update_boot_order(vm_id, boot_order)
        return {'error': 'Boot order change requires SOAP/pyvmomi connection'}
    
    def _soap_update_boot_order(self, vm_id: str, boot_order: list) -> dict:
        try:
            from pyVmomi import vim
            vm = self._soap_get_managed_object(vim.VirtualMachine, vm_id)
            if not vm:
                return {'error': 'VM not found'}
            
            spec = vim.vm.ConfigSpec()
            boot_spec = vim.vm.BootOptions()
            
            order = []
            for item in boot_order:
                if item == 'disk':
                    order.append(vim.vm.BootOptions.BootableDiskDevice(deviceKey=0))
                elif item == 'cdrom':
                    order.append(vim.vm.BootOptions.BootableCdromDevice())
                elif item == 'net':
                    order.append(vim.vm.BootOptions.BootableEthernetDevice(deviceKey=0))
                elif item == 'floppy':
                    order.append(vim.vm.BootOptions.BootableFloppyDevice())
            
            if order:
                boot_spec.bootOrder = order
            spec.bootOptions = boot_spec
            
            task = vm.ReconfigVM_Task(spec=spec)
            import time as _t
            for _ in range(30):
                if task.info.state in ('success', 'error'):
                    break
                _t.sleep(0.5)
            if task.info.state == 'success':
                return {'data': 'ok'}
            return {'error': f'Boot order change failed: {task.info.error}'}
        except Exception as e:
            return {'error': str(e)}
    
    # -- Folders --
    
    def get_folders(self, folder_type: str = None) -> dict:
        """List folders. type can be: VIRTUAL_MACHINE, HOST, DATASTORE, NETWORK, DATACENTER"""
        params = {}
        if folder_type:
            params['filter.type'] = folder_type
        return self.api_get('/api/vcenter/folder', params=params)
    
    # -- Tags & Categories --
    
    def get_tag_categories(self) -> dict:
        """List tag categories"""
        return self.api_get('/api/cis/tagging/category')
    
    def get_tags(self, category_id: str = None) -> dict:
        """List tags, optionally filtered by category"""
        if category_id:
            return self.api_post(f'/api/cis/tagging/tag/id:{{category_id}}', query='~action=list-tags-for-category')
        return self.api_get('/api/cis/tagging/tag')
    
    def get_vm_tags(self, vm_id: str) -> dict:
        """List tags attached to a VM"""
        return self.api_post('/api/cis/tagging/tag-association', query='~action=list-attached-tags', data={
            'object_id': {'type': 'VirtualMachine', 'id': vm_id}
        })
    
    # -- Performance / Monitoring --
    
    def get_vm_stats(self, vm_id: str) -> dict:
        """Get VM performance statistics (CPU, memory, disk, network)
        Uses MOB/stats endpoint available in most vSphere versions"""
        # Try vStats API first (vSphere 7+)
        result = self.api_get(f'/api/vcenter/vm/{vm_id}')
        return result
    
    # -- Storage Policies --
    
    def get_storage_policies(self) -> dict:
        """List VM storage policies"""
        return self.api_get('/api/vcenter/storage/policies')
    
    # -- Content Libraries --
    
    def get_content_libraries(self) -> dict:
        """List content libraries"""
        return self.api_get('/api/content/library')
    
    def get_library_items(self, library_id: str) -> dict:
        """List items in a content library"""
        return self.api_get('/api/content/library/item', params={'library_id': library_id})
    
    # -- Alarms --
    
    def get_alarms(self) -> dict:
        """Get triggered alarms (if available via REST)"""
        return self.api_get('/api/appliance/health/system')
    
    def get_appliance_health(self) -> dict:
        """Get vCenter appliance health status"""
        result = {}
        for component in ['system', 'load', 'mem', 'swap', 'storage', 'database-storage', 'software-packages']:
            resp = self.api_get(f'/api/appliance/health/{component}')
            if 'error' not in resp:
                result[component] = resp.get('data', resp)
        return {'data': result}
    
    # -- VM Operations --
    
    def rename_vm(self, vm_id: str, new_name: str) -> dict:
        """Rename a VM"""
        return self.api_post(f'/api/vcenter/vm/{vm_id}', query='~action=rename', data={'name': new_name})
    
    def clone_vm(self, vm_id: str, name: str, folder: str = None, resource_pool: str = None, datastore: str = None) -> dict:
        """Clone a VM (instant clone or full clone depending on vSphere version)"""
        spec = {
            'name': name,
            'source': vm_id,
        }
        placement = {}
        if folder:
            placement['folder'] = folder
        if resource_pool:
            placement['resource_pool'] = resource_pool
        if datastore:
            placement['datastore'] = datastore
        if placement:
            spec['placement'] = placement
        return self.api_post('/api/vcenter/vm', query='~action=clone', data={'spec': spec})
    
    def delete_vm(self, vm_id: str) -> dict:
        """Delete a VM (must be powered off)"""
        return self.api_delete(f'/api/vcenter/vm/{vm_id}')
    
    # -- Summary / Dashboard --
    
    # ================================================================
    # LIVE MIGRATION - VMware to Proxmox (Near-Zero-Downtime)
    # NS: Feb 2026 - Rewritten to use SSHFS + qm importdisk (real approach)
    # Works with VMFS 5, VMFS 6, vSAN, NFS datastores
    # ================================================================
    
    def get_vm_disks_for_export(self, vm_id: str) -> dict:
        """Get VM disk layout with VMDK paths for migration planning.
        Returns the datastore paths needed for SSHFS-based disk copy."""
        vm_detail = self.get_vm(vm_id)
        if 'error' in vm_detail:
            return vm_detail
        data = vm_detail.get('data', {})
        disks = []
        if isinstance(data.get('disks'), dict):
            for key, disk in data['disks'].items():
                if isinstance(disk, dict):
                    backing = disk.get('backing', {})
                    disks.append({
                        'key': key,
                        'label': disk.get('label', key),
                        'capacity_bytes': disk.get('capacity', 0),
                        'capacity_gb': round(disk.get('capacity', 0) / (1024**3), 1) if disk.get('capacity') else 0,
                        'thin': backing.get('thin_provisioned', False),
                        'vmdk_file': backing.get('vmdk_file', ''),
                        'snapshot_delta': backing.get('snapshot_delta'),
                    })
        # MK Nov 2026 - the network adapters as well, so a migration plan can offer a network
        # for each. The SOAP answer lists them, the REST one keys them by device id
        raw_nics = data.get('nics')
        if isinstance(raw_nics, dict):
            raw_nics = [v for _k, v in sorted(raw_nics.items(), key=lambda kv: int(kv[0]) if str(kv[0]).isdigit() else 0)
                        if isinstance(v, dict)]
        nics = []
        for n in raw_nics if isinstance(raw_nics, list) else []:
            if isinstance(n, dict):
                backing = n.get('backing') if isinstance(n.get('backing'), dict) else {}
                nics.append({'label': n.get('label', '') or '',
                             'network': n.get('network') or backing.get('network_name') or '',
                             'mac_address': n.get('mac_address', '') or ''})
        cpu = data.get('cpu', {})
        mem = data.get('memory', {})
        return {'data': {
            'vm_id': vm_id,
            'name': data.get('name', ''),
            'power_state': data.get('power_state', ''),
            'cpu_count': cpu.get('count', 0) if isinstance(cpu, dict) else data.get('cpu_count', 0),
            'memory_mb': mem.get('size_MiB', 0) if isinstance(mem, dict) else data.get('memory_size_MiB', 0),
            'guest_os': data.get('guest_OS', ''),
            # JB Nov 2026 (#1253) - the migration dialog reads these from the plan: without them
            # an EFI guest said "Auto (bios)", while the migration read them from get_vm itself
            'guest_OS': data.get('guest_OS', ''),
            'hardware': data.get('hardware') or {},
            'disks': disks,
            'nics': nics,
            'total_disk_gb': sum(d.get('capacity_gb', 0) for d in disks),
        }}
    
    def create_migration_snapshot(self, vm_id: str) -> dict:
        """Create quiesced snapshot so base VMDK becomes read-only.
        The VM continues running, writing to a delta file.
        This lets us copy the base VMDK safely via SSHFS."""
        return self.create_snapshot(vm_id, '_pegaprox_migration_snap',
            'PegaProx live migration - do not delete manually', False, True)
    
    def delete_migration_snapshot(self, vm_id: str) -> dict:
        """Delete the migration snapshot, consolidating delta back into base.
        Called after VM is stopped during cutover phase."""
        snaps = self.get_snapshots(vm_id)
        if 'data' in snaps:
            snap_list = snaps['data'] if isinstance(snaps['data'], list) else []
            for s in snap_list:
                if s.get('name') == '_pegaprox_migration_snap':
                    return self.delete_snapshot(vm_id, str(s.get('snapshot', s.get('id', ''))))
        return {'data': 'no migration snapshot found'}

    def get_summary(self) -> dict:
        """Get a summary of the entire vCenter/ESXi environment"""
        summary = {
            'vms': {'total': 0, 'powered_on': 0, 'powered_off': 0, 'suspended': 0},
            'hosts': {'total': 0, 'connected': 0},
            'datastores': {'total': 0},
            'networks': {'total': 0},
        }
        
        # VMs
        vms = self.get_vms()
        if 'data' in vms and isinstance(vms['data'], list):
            summary['vms']['total'] = len(vms['data'])
            for vm in vms['data']:
                ps = vm.get('power_state', '')
                if ps == 'POWERED_ON': summary['vms']['powered_on'] += 1
                elif ps == 'POWERED_OFF': summary['vms']['powered_off'] += 1
                elif ps == 'SUSPENDED': summary['vms']['suspended'] += 1
        
        # Hosts
        hosts = self.get_hosts()
        if 'data' in hosts and isinstance(hosts['data'], list):
            summary['hosts']['total'] = len(hosts['data'])
            summary['hosts']['connected'] = sum(1 for h in hosts['data'] if h.get('connection_state') == 'CONNECTED')
        
        # Datastores
        ds = self.get_datastores()
        if 'data' in ds and isinstance(ds['data'], list):
            summary['datastores']['total'] = len(ds['data'])
        
        # Networks
        nets = self.get_networks()
        if 'data' in nets and isinstance(nets['data'], list):
            summary['networks']['total'] = len(nets['data'])
        
        # Health (vCenter only)
        if self.server_type == 'vcenter':
            health = self.get_appliance_health()
            if 'data' in health:
                summary['health'] = health['data']
        
        return {'data': summary}
    
    # NS Apr 2026 — keep idle ESXi sessions alive. ESXi default idle timeout
    # is 30 minutes; without a periodic touch a "connected" manager will silently
    # become unusable and the *next* user action absorbs the reconnect latency.
    PING_INTERVAL = 240  # seconds; well below the 30-min idle timeout

    def _ping_session(self) -> bool:
        """Cheap session-validity probe. Returns True if the session still works.

        On failure, marks the manager disconnected so ensure_connected() will
        reconnect on the next call. Doesn't reconnect itself (cheap path).
        """
        if not self.connected:
            return False
        now = time.time()
        try:
            if self._connection_type == 'soap' and self._si is not None:
                # CurrentTime is the canonical pyvmomi keepalive — almost free,
                # and refreshes session-idle on the server side
                _ = self._si.CurrentTime()
                self._last_ping = now
                self._last_ping_ok = now
                return True
            elif self.session_id:
                import requests
                # GET /api/session returns the session token info; very cheap
                path = '/api/session' if self._api_style == 'modern' else '/rest/com/vmware/cis/session'
                with whole_answer(self._base_url, timeout=8):
                    resp = requests.get(
                        f"{self._base_url}{path}",
                        headers=self._headers(),
                        verify=self.ssl_verify,
                        timeout=8,
                        allow_redirects=False, hooks=_ANSWER_HOOKS,
                    )
                self._last_ping = now
                if resp.status_code in (200, 201):
                    self._last_ping_ok = now
                    return True
                if resp.status_code in (401, 403, 404):
                    logging.info(f"[VMware:{self.id}] Session ping returned HTTP {resp.status_code} - marking stale")
                    self.connected = False
                    self.session_id = None
                    return False
                # Other errors: don't tear down — could be transient
                return True
        except Exception as e:
            self._last_ping = now
            err = str(e)[:120]
            # Network/SSL failures: don't tear down on first miss, but log
            logging.info(f"[VMware:{self.id}] Session ping failed: {err}")
            # After two consecutive failed pings (>= 2*PING_INTERVAL stale window), force reconnect
            if self._last_ping_ok and (now - self._last_ping_ok) > (self.PING_INTERVAL * 2):
                logging.warning(f"[VMware:{self.id}] No successful ping in {int(now - self._last_ping_ok)}s - marking stale")
                self.connected = False
                self.session_id = None
                self._si = None
                return False
            return True
        return True

    def ensure_connected(self) -> bool:
        """Ensure we have a valid session, reconnect if needed.

        Also detects stale REST sessions (ESXi returns 400/401 for data calls
        even though session was created) and switches to SOAP if needed.
        Thread-safe with lock to prevent concurrent reconnect storms.
        """
        if self.connected and (self.session_id or self._connection_type == 'soap'):
            # Quick health check: if we've seen repeated 400s, force reconnect
            if getattr(self, '_consecutive_400s', 0) >= 3:
                logging.warning(f"[VMware:{self.id}] REST API returning 400s - forcing SOAP reconnect")
                self._consecutive_400s = 0
                self._try_soap_fallback()
                return self.connected
            # Periodic ping to detect stale sessions before user-facing calls fail
            now = time.time()
            if (now - getattr(self, '_last_ping', 0)) > self.PING_INTERVAL:
                self._ping_session()
                if not self.connected:
                    # Ping detected a stale session; fall through to reconnect path
                    pass
                else:
                    return True
            else:
                return True
        
        # Cooldown check (lock-free fast path)
        now = time.time()
        last_attempt = getattr(self, '_last_connect_attempt', 0)
        last_error_type = getattr(self, '_last_connect_error_type', '')
        
        if last_error_type == 'auth' and (now - last_attempt) < 300:
            return False  # Auth failures: only retry every 5 minutes
        if last_error_type == 'network' and (now - last_attempt) < 120:
            return False  # Network unreachable: retry every 2 minutes
        if (now - last_attempt) < 60:
            return False  # Other failures: retry every 60s
        
        # Use lock to prevent multiple threads from reconnecting simultaneously
        if not self._connect_lock.acquire(blocking=False):
            return False  # Another thread is already reconnecting
        
        try:
            # Re-check after acquiring lock (another thread may have connected)
            if self.connected and (self.session_id or self._connection_type == 'soap'):
                return True
            
            self._last_connect_attempt = time.time()
            
            # Only log first failure and every 5th retry to reduce spam
            fail_count = getattr(self, '_connect_fail_count', 0)
            if fail_count == 0 or fail_count % 5 == 0:
                logging.info(f"[VMware:{self.id}] Session lost, reconnecting...{f' (attempt #{fail_count+1})' if fail_count > 0 else ''}")
            
            result = self.connect()
            
            # Track error type for cooldown
            if not result and self.last_error:
                self._connect_fail_count = fail_count + 1
                err = str(self.last_error)
                if 'Login failed' in err or 'InvalidLogin' in err or 'incorrect' in err:
                    self._last_connect_error_type = 'auth'
                elif 'No route' in err or 'Cannot connect' in err or 'Cannot reach' in err or 'Connection refused' in err:
                    self._last_connect_error_type = 'network'
                else:
                    self._last_connect_error_type = 'other'
            else:
                self._last_connect_error_type = ''
                self._connect_fail_count = 0
            
            return result
        finally:
            self._connect_lock.release()
    
    def _try_soap_fallback(self):
        """Switch to SOAP (pyvmomi) when REST API fails."""
        logging.info(f"[VMware:{self.id}] Switching to SOAP/pyvmomi...")
        self.connected = False
        self.session_id = None
        return self._connect_soap()
    
    # -- DRS/HA Cluster Management --
    
    def get_cluster_detail(self, cluster_id: str) -> dict:
        """Get detailed cluster info including DRS and HA config."""
        if self._connection_type == 'soap':
            return self._soap_get_cluster_detail(cluster_id)
        return self.api_get(f'/api/vcenter/cluster/{cluster_id}')
    
    def _soap_get_cluster_detail(self, cluster_id: str) -> dict:
        try:
            from pyVmomi import vim
            cluster = self._soap_get_managed_object(vim.ClusterComputeResource, cluster_id)
            if not cluster:
                return {'error': f'Cluster {cluster_id} not found'}
            cfg = cluster.configuration
            drs = cfg.drsConfig if cfg else None
            ha = cfg.dasConfig if cfg else None
            hosts = []
            for h in (cluster.host or []):
                try:
                    hosts.append({
                        'host': h._moId, 'name': h.name,
                        'connection_state': str(h.runtime.connectionState).upper() if h.runtime else 'UNKNOWN',
                        'maintenance': getattr(h.runtime, 'inMaintenanceMode', False) if h.runtime else False,
                    })
                except:
                    hosts.append({'host': getattr(h, '_moId', '?'), 'name': getattr(h, 'name', '?')})
            return {'data': {
                'cluster': cluster_id, 'name': cluster.name,
                'total_cpu': cluster.summary.totalCpu if cluster.summary else 0,
                'total_memory': cluster.summary.totalMemory if cluster.summary else 0,
                'num_hosts': cluster.summary.numHosts if cluster.summary else 0,
                'drs_enabled': drs.enabled if drs else False,
                'drs_automation': str(drs.defaultVmBehavior).upper() if drs and drs.defaultVmBehavior else 'MANUAL',
                'drs_vmotion_rate': drs.vmotionRate if drs else 3,
                'ha_enabled': ha.enabled if ha else False,
                'ha_admission_control': ha.admissionControlEnabled if ha else False,
                'ha_host_monitoring': str(ha.hostMonitoring).upper() if ha and ha.hostMonitoring else 'DISABLED',
                'hosts': hosts,
            }}
        except Exception as e:
            return {'error': str(e)}
    
    def set_cluster_drs(self, cluster_id: str, enabled: bool, automation: str = None) -> dict:
        """Enable/disable DRS on a cluster."""
        if self._connection_type == 'soap':
            return self._soap_set_cluster_drs(cluster_id, enabled, automation)
        spec = {'drs_enabled': enabled}
        if automation:
            spec['drs_default_vm_behavior'] = automation
        return self.api_post(f'/api/vcenter/cluster/{cluster_id}', spec)
    
    def _soap_set_cluster_drs(self, cluster_id: str, enabled: bool, automation: str = None) -> dict:
        try:
            from pyVmomi import vim
            cluster = self._soap_get_managed_object(vim.ClusterComputeResource, cluster_id)
            if not cluster:
                return {'error': f'Cluster {cluster_id} not found'}
            spec = vim.cluster.ConfigSpecEx()
            spec.drsConfig = vim.cluster.DrsConfigInfo()
            spec.drsConfig.enabled = enabled
            if automation:
                bmap = {'FULLY_AUTOMATED': vim.cluster.DrsConfigInfo.DrsBehavior.fullyAutomated,
                        'PARTIALLY_AUTOMATED': vim.cluster.DrsConfigInfo.DrsBehavior.partiallyAutomated,
                        'MANUAL': vim.cluster.DrsConfigInfo.DrsBehavior.manual}
                spec.drsConfig.defaultVmBehavior = bmap.get(automation.upper(), vim.cluster.DrsConfigInfo.DrsBehavior.manual)
            task = cluster.ReconfigureComputeResource_Task(spec=spec, modify=True)
            import time as _t
            for _ in range(30):
                if task.info.state in ('success', 'error'): break
                _t.sleep(1)
            if task.info.state == 'success':
                return {'data': 'ok'}
            return {'error': f'Task failed: {task.info.error}'}
        except Exception as e:
            return {'error': str(e)}
    
    def set_cluster_ha(self, cluster_id: str, enabled: bool) -> dict:
        """Enable/disable HA on a cluster."""
        if self._connection_type == 'soap':
            return self._soap_set_cluster_ha(cluster_id, enabled)
        spec = {'ha_enabled': enabled}
        return self.api_post(f'/api/vcenter/cluster/{cluster_id}', spec)
    
    def _soap_set_cluster_ha(self, cluster_id: str, enabled: bool) -> dict:
        try:
            from pyVmomi import vim
            cluster = self._soap_get_managed_object(vim.ClusterComputeResource, cluster_id)
            if not cluster:
                return {'error': f'Cluster {cluster_id} not found'}
            spec = vim.cluster.ConfigSpecEx()
            spec.dasConfig = vim.cluster.DasConfigInfo()
            spec.dasConfig.enabled = enabled
            if enabled:
                spec.dasConfig.hostMonitoring = 'enabled'
                spec.dasConfig.admissionControlEnabled = True
            task = cluster.ReconfigureComputeResource_Task(spec=spec, modify=True)
            import time as _t
            for _ in range(30):
                if task.info.state in ('success', 'error'): break
                _t.sleep(1)
            if task.info.state == 'success':
                return {'data': 'ok'}
            return {'error': f'Task failed: {task.info.error}'}
        except Exception as e:
            return {'error': str(e)}
    
    def get_vcenter_clusters_detailed(self) -> dict:
        """List clusters with DRS/HA status."""
        if self._connection_type == 'soap':
            return self._soap_get_clusters_detailed()
        clusters = self.api_get('/api/vcenter/cluster')
        if 'error' in clusters:
            return clusters
        enriched = []
        for c in (clusters.get('data', []) if isinstance(clusters.get('data'), list) else []):
            cid = c.get('cluster', c.get('id', ''))
            detail = self.get_cluster_detail(cid)
            enriched.append({**c, **(detail.get('data', {}) if 'data' in detail else {})})
        return {'data': enriched}
    
    def _soap_get_clusters_detailed(self) -> dict:
        try:
            from pyVmomi import vim
            clusters = self._soap_get_container(vim.ClusterComputeResource)
            result = []
            for cl in clusters:
                try:
                    cfg = cl.configuration
                    drs = cfg.drsConfig if cfg else None
                    ha = cfg.dasConfig if cfg else None
                    result.append({
                        'cluster': cl._moId, 'name': cl.name,
                        'num_hosts': cl.summary.numHosts if cl.summary else 0,
                        'total_cpu': cl.summary.totalCpu if cl.summary else 0,
                        'total_memory': cl.summary.totalMemory if cl.summary else 0,
                        'drs_enabled': drs.enabled if drs else False,
                        'drs_automation': str(drs.defaultVmBehavior).upper() if drs and drs.defaultVmBehavior else 'MANUAL',
                        'ha_enabled': ha.enabled if ha else False,
                        'ha_admission_control': ha.admissionControlEnabled if ha else False,
                    })
                except:
                    result.append({'cluster': getattr(cl, '_moId', '?'), 'name': cl.name})
            return {'data': result}
        except Exception as e:
            return {'error': str(e)}
    
    def get_vm_performance(self, vm_id: str) -> dict:
        """Get VM performance metrics."""
        if self._connection_type == 'soap':
            return self._soap_get_vm_perf(vm_id)
        return {'data': {}}
    
    def _soap_get_vm_perf(self, vm_id: str) -> dict:
        try:
            from pyVmomi import vim
            vm = self._soap_get_managed_object(vim.VirtualMachine, vm_id)
            if not vm:
                return {'error': 'VM not found'}
            qs = vm.summary.quickStats if vm.summary else None
            if not qs:
                return {'data': {}}
            return {'data': {
                'cpu_usage_mhz': getattr(qs, 'overallCpuUsage', 0) or 0,
                'memory_usage_mb': getattr(qs, 'guestMemoryUsage', 0) or 0,
                'memory_active_mb': getattr(qs, 'activeMemory', 0) or 0,
                'memory_ballooned_mb': getattr(qs, 'balloonedMemory', 0) or 0,
                'uptime_seconds': getattr(qs, 'uptimeSeconds', 0) or 0,
                'disk_committed': vm.summary.storage.committed if vm.summary and vm.summary.storage else 0,
                'disk_uncommitted': vm.summary.storage.uncommitted if vm.summary and vm.summary.storage else 0,
            }}
        except Exception as e:
            return {'error': str(e)}
    
    def get_datastore_detail(self, ds_id: str) -> dict:
        """Get detailed datastore info including VMs."""
        if self._connection_type == 'soap':
            return self._soap_get_ds_detail(ds_id)
        return self.api_get(f'/api/vcenter/datastore/{ds_id}')
    
    def _soap_get_ds_detail(self, ds_id: str) -> dict:
        try:
            from pyVmomi import vim
            ds = self._soap_get_managed_object(vim.Datastore, ds_id)
            if not ds:
                return {'error': 'Datastore not found'}
            summ = ds.summary
            vm_list = []
            for vm in (ds.vm or []):
                try:
                    vm_list.append({
                        'vm': vm._moId, 'name': vm.name,
                        'power_state': str(vm.runtime.powerState).replace('powered', 'POWERED_').upper() if vm.runtime else 'UNKNOWN',
                    })
                except:
                    vm_list.append({'vm': getattr(vm, '_moId', '?'), 'name': getattr(vm, 'name', '?')})
            host_list = []
            for hm in (ds.host or []):
                try:
                    host_list.append({'host': hm.key._moId, 'name': hm.key.name})
                except:
                    pass
            return {'data': {
                'datastore': ds_id, 'name': ds.name,
                'type': str(summ.type) if summ else 'UNKNOWN',
                'capacity': summ.capacity if summ else 0,
                'free_space': summ.freeSpace if summ else 0,
                'accessible': summ.accessible if summ else False,
                'url': str(summ.url) if summ else '',
                'vms': vm_list, 'hosts': host_list,
                'multiple_host_access': summ.multipleHostAccess if summ else False,
            }}
        except Exception as e:
            return {'error': str(e)}

    # -- Serialization --
    
    def to_dict(self) -> dict:
        """Convert to dict for API response (no secrets)"""
        return {
            'id': self.id,
            'name': self.name,
            'host': self.host,
            'port': self.port,
            'username': self.username,
            'server_type': self.server_type,
            'ssl_verify': self.ssl_verify,
            'enabled': self.enabled,
            'connected': self.connected,
            'last_error': self.last_error,
            'api_version': self.api_version,
            'server_info': self.server_info,
            'linked_clusters': self.linked_clusters,
            'notes': self.notes,
        }


def load_vmware_servers(only=None):
    """Load all VMware server configs from DB and create managers. `only` limits it to
    those ids (a warm standby rebuilding a few, core/ha.py reload_managers)."""
    global vmware_managers
    try:
        db = get_db()
        cursor = db.conn.cursor()
        cursor.execute("SELECT * FROM vmware_servers WHERE enabled = 1")
        rows = cursor.fetchall()
        if only is not None:
            rows = [r for r in rows if r['id'] in only]

        for row in rows:
            row_dict = dict(row)
            vmware_id = row_dict['id']
            
            password = ''
            if row_dict.get('pass_encrypted'):
                try:
                    password = db._decrypt(row_dict['pass_encrypted'])
                    # NS: Feb 2026 - SECURITY: only log safe metadata, never password chars
                    logging.debug(f"[VMware:{vmware_id}] Password loaded: len={len(password)}, encrypted=True")
                except Exception as e:
                    logging.warning(f"[VMware:{vmware_id}] Password decryption FAILED: {e}")
                    password = ''
            else:
                logging.warning(f"[VMware:{vmware_id}] No encrypted password in DB!")
            
            username = row_dict.get('username', 'administrator@vsphere.local')
            logging.warning(f"[VMware:{vmware_id}] Connecting as '{username}' to {row_dict.get('host', '?')}")
            
            config = {
                'name': row_dict.get('name', 'ESXi server'),
                'host': row_dict.get('host', ''),
                'port': row_dict.get('port', 443),
                'username': username,
                'password': password,
                'server_type': row_dict.get('server_type', 'vcenter'),
                'ssl_verify': bool(row_dict.get('ssl_verify', 0)),
                'enabled': bool(row_dict.get('enabled', 1)),
                'linked_clusters': json.loads(row_dict.get('linked_clusters', '[]')),
                'notes': row_dict.get('notes', ''),
            }
            
            mgr = VMwareManager(vmware_id, config)
            vmware_managers[vmware_id] = mgr
            if config['enabled']:
                # H6 (scale audit): connect in the background. A serial connect()
                # per host on the startup thread blocked BEFORE the web port opened,
                # so one unreachable ESXi host delayed login for every admin. Spawn
                # it like the PVE daemon loop; the manager is already registered so
                # the UI shows it connecting.
                try:
                    import gevent
                    gevent.spawn(mgr.connect)
                except Exception:
                    mgr.connect()

        logging.info(f"[VMware] Loaded {len(rows)} VMware servers (connecting in background)")
    except Exception as e:
        logging.warning(f"[VMware] Failed to load VMware servers: {e}")


def save_vmware_server(vmware_id: str, config: dict):
    """Save a VMware server config to DB"""
    db = get_db()
    cursor = db.conn.cursor()
    
    pass_encrypted = ''
    if config.get('password') and config['password'] != '********':
        pass_encrypted = db._encrypt(config['password'])

    # MK Sep 2026 - linked_clusters decides who may reach this server (check_vmware_access),
    # and an EMPTY list means "reachable by everyone" for backwards compatibility. Writing
    # config.get('linked_clusters', []) turned an update that simply did not mention the
    # field into a silent grant of the whole ESXi server to every tenant. Same rule and same
    # reason as the PBS side: omission preserves, only an explicit list replaces.
    _prev = cursor.execute("SELECT linked_clusters FROM vmware_servers WHERE id = ?",
                           (vmware_id,)).fetchone()
    if 'linked_clusters' in config:
        linked_json = json.dumps(list(config.get('linked_clusters') or []))
    else:
        linked_json = (_prev[0] if _prev else None) or '[]'

    cursor.execute('''
        INSERT OR REPLACE INTO vmware_servers 
        (id, name, host, port, username, pass_encrypted, server_type,
         ssl_verify, enabled, linked_clusters, notes, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                COALESCE((SELECT created_at FROM vmware_servers WHERE id = ?), ?), ?)
    ''', (
        vmware_id, config.get('name', 'ESXi server'), config.get('host', ''), int(config.get('port', 443)),
        config.get('username', 'administrator@vsphere.local'),
        pass_encrypted or (cursor.execute("SELECT pass_encrypted FROM vmware_servers WHERE id = ?", (vmware_id,)).fetchone() or [''])[0],
        config.get('server_type', 'vcenter'),
        int(bool(config.get('ssl_verify', False))),  # as VMwareManager reads it
        int(config.get('enabled', True)), linked_json,
        config.get('notes', ''),
        vmware_id, datetime.now().isoformat(), datetime.now().isoformat(),
    ))
    db.conn.commit()



