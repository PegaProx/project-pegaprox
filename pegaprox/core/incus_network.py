# -*- coding: utf-8 -*-
"""
Incus networks - Layer 5
The managed networks of an Incus cluster, and whether its members answer.

MK Dec 2026 - Incus support, phase 2 (#542). Mixed into IncusManager:

  get_network_list      the managed networks a member has, for the NIC dialogs (a NIC of an
                        Incus guest joins a managed network, incus_policy)
  get_cluster_networks  {'networks', 'storage_assignments'} as PegaProxManager answers it:
                        the networks and pools with the guests that use them, from their
                        used_by lists (two calls, not one per guest), kept for 30 s
  create_network        a bridge: a pending row on every member, then the finalize with the
                        config; the pending rows are taken back when one fails. Guided: the
                        addresses, NAT, DHCP, the DNS domain and the MTU, no host interface
  delete_network        refused while a guest or a profile uses it
  connection_check      the check button: the certificate PegaProx uses and the one it pins,
                        each address PegaProx dials (GET /1.0 with its timing), each member
                        (GET /1.0?target=), the versions and the API extensions phase 2
                        relies on. Reads only; one check of a cluster at a time

Writes are refused without a Caller (403, fail closed), for a confined one and for a
certificate restricted to some projects. Reads answer an UnreadList or UnreadDict when they
were not read.
"""

import ipaddress
import re
import time
from datetime import datetime, timezone

from pegaprox.core import incus_policy as pol
from pegaprox.core.incus_client import (
    LIST_CAP, IncusClient, IncusError, IncusNameError, api_path, network_path, valid_network_name,
)
from pegaprox.core.incus_guests import STATUS, _failure, _text
from pegaprox.core.incus_storage import (
    _lost, _refused, claim, failure_of, infra_refusal, instance_of, release, unread_of,
)

OVERVIEW_TTL = 30.0
CHECK_TIMEOUT = (4.0, 6.0)      # connect, read of one probe
CHECK_TOTAL = 10.0
CHECK_DEADLINE = 30.0
SLOW_MS = 2000
CERT_WARN_DAYS = 30
# what phase 2 relies on, and what stops working without each
PHASE2_EXTENSIONS = {
    'custom_volume_iso': 'ISO uploads', 'storage_volumes_all_projects': 'the volume lists in one call',
    'instance_create_start': 'starting a new guest at once', 'operation_wait': 'waiting for operations',
    'cloud_init': 'cloud-init keys', 'instance_get_full': 'the guest view in one call',
    'images_all_projects': 'the image lists in one call', 'agent_config_drive': 'the agent drive of VMs',
}
NET_KEYS = ('ipv4.address', 'ipv4.nat', 'ipv4.dhcp', 'ipv6.address', 'ipv6.nat', 'ipv6.dhcp', 'dns.domain',
            'bridge.mtu')
_BOOL_KEYS = ('ipv4.nat', 'ipv4.dhcp', 'ipv6.nat', 'ipv6.dhcp')
_DOMAIN_RE = re.compile(r'^(?=.{1,253}\Z)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
                        r'(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\Z')


def network_config(config):
    """The config of a guided bridge as Incus takes it (strings), or ValueError."""
    if config is None:
        return {}
    if not isinstance(config, dict):
        raise ValueError('config is an object')
    out = {}
    for key, value in config.items():
        if key not in NET_KEYS:
            raise ValueError(f'A guided bridge takes no {_text(key, 40)}: {", ".join(NET_KEYS)}')
        if value is None or value == '':
            continue
        if isinstance(value, bool):
            value = 'true' if value else 'false'
        elif isinstance(value, int):
            value = str(value)
        if not isinstance(value, str):
            raise ValueError(f'{key} is text')
        value = value.strip()
        if key in _BOOL_KEYS:
            if value not in ('true', 'false'):
                raise ValueError(f'{key} is true or false')
        elif key == 'dns.domain':
            if not _DOMAIN_RE.match(value):
                raise ValueError('dns.domain is a domain name')
        elif key == 'bridge.mtu':
            if not value.isdigit() or not 1280 <= int(value) <= 9000:
                raise ValueError('bridge.mtu is a number from 1280 to 9000')
        elif value not in ('auto', 'none'):
            value = _address(key, value)
        out[key] = value
    return out


def _address(key, value):
    v6 = key.startswith('ipv6')
    if '/' not in value:
        raise ValueError(f'{key} is auto, none or the address of the bridge with its prefix, as '
                         f'{"fd42:1::1/64" if v6 else "10.70.0.1/24"}')
    try:
        iface = ipaddress.ip_interface(value)
    except ValueError:
        raise ValueError(f'{key}: {_text(value, 60)} is no address with a prefix') from None
    if iface.version != (6 if v6 else 4):
        raise ValueError(f'{key} is an IPv{6 if v6 else 4} address')
    low, high = (48, 120) if v6 else (8, 30)
    if not low <= iface.network.prefixlen <= high:
        raise ValueError(f'{key}: the prefix is /{low} to /{high}')
    ip = iface.ip
    if ip == iface.network.network_address or (not v6 and ip == iface.network.broadcast_address):
        raise ValueError(f'{key}: give the address of the bridge in the network, as '
                         f'{"fd42:1::1/64" if v6 else "10.70.0.1/24"}')
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        raise ValueError(f'{key}: {ip} is no address a bridge may have')
    return str(iface)


def _overlap(cfg, networks):
    """The managed network whose subnet the new one overlaps, None for none."""
    mine = []
    for key in ('ipv4.address', 'ipv6.address'):
        if cfg.get(key) not in (None, 'auto', 'none'):
            mine.append(ipaddress.ip_interface(cfg[key]).network)
    for n in networks:
        for text in (n.get('ipv4'), n.get('ipv6')):
            try:
                net = ipaddress.ip_interface(text).network if text and '/' in text else None
            except ValueError:
                net = None
            if net is not None and any(m.version == net.version and m.overlaps(net) for m in mine):
                return n['name'], str(text)
    return None


def _days_left(cert_pem):
    from pegaprox.core.incus_identity import cert_not_after
    try:
        end = cert_not_after(cert_pem)
    except Exception:
        return None, None
    if end is None:
        return None, None
    if isinstance(end, (int, float)):
        end = datetime.fromtimestamp(end, timezone.utc)
    if end.tzinfo is None:
        end = end.replace(tzinfo=timezone.utc)
    return end.isoformat(timespec='seconds'), (end - datetime.now(timezone.utc)).total_seconds() / 86400


def _item(kind, status, item_id=None, hint=None, **extra):
    out = {'id': item_id or kind, 'kind': kind, 'status': status, 'hint': hint}
    out.update(extra)
    return out


class IncusNetworkMixin:
    """Managed networks and the connection check (see the module docstring)."""

    # -- reads ---------------------------------------------------------------------------

    def get_network_list(self, node):
        """The managed networks of the member `node`, for the NIC dialogs: iface, name, type,
        active (Created), status, cidr, cidr6, nat, comments, and whether a user and a
        confined caller may put a NIC on it (incus_policy). Unmanaged host interfaces are
        left out: a NIC on one is an admin's raw device. An UnreadList while not read."""
        from pegaprox.core.manager import UnreadList
        bad = self._st_unread(UnreadList, 'members', 'storage')
        if bad is not None:
            return bad
        api = self._member_api_name(node)
        if api is None:
            return _failure(f'{_text(node, 64)} is no member of this cluster', 404)
        out = []
        for n in self._cache.get('networks') or ():
            if not n['managed'] or (n['locations'] and api not in n['locations'] and node not in n['locations']):
                continue
            created = n['status'] == 'Created'
            out.append({'iface': n['name'], 'name': n['name'], 'type': n['type'], 'managed': True, 'active': created,
                        'status': n['status'], 'cidr': n['ipv4'], 'cidr6': n['ipv6'], 'nat': n['nat'],
                        'comments': n['description'], 'source': 'incus',
                        'user_may_join': created and n['type'] in pol.USER_NETWORK_TYPES,
                        'confined_may_join': created and n['type'] in pol.CONFINED_NETWORK_TYPES})
        return out

    def get_member_networks(self, node):
        """What the member `node` has, as Incus lists it there (?target): the managed networks
        and the host interfaces Incus does not manage, for the Network tab of the member:
        iface, name, type, managed, active, status, cidr, cidr6, nat, description. Live, read
        only; an UnreadList when it was not read. MK Dec 2026"""
        from pegaprox.core.manager import UnreadList
        bad = self._st_unread(UnreadList, 'members')
        if bad is not None:
            return bad
        m = self._st_member(node)
        if m is None:
            return _failure(f'{_text(node, 64)} is no member of this cluster', 404)
        if m['status'] == 'Offline':
            return UnreadList(f'{node} is offline', offline=True)
        # networks are a project's: a restricted certificate asks in one of its own
        project = ((self._cache.get('projects') or [None])[0]) if self.restricted else None
        if self.restricted and not project:
            return UnreadList('this certificate sees no project to read the networks in')
        try:
            rows = self._client.get(api_path('networks'), recursion=1, target=self._target(m['api']), project=project,
                                    max_bytes=LIST_CAP)
        except IncusError as e:
            return unread_of(UnreadList, e, f'the networks of {node}')
        if not isinstance(rows, list):
            return UnreadList(f'Incus answered the networks of {node} without a list')
        out = []
        for n in rows:
            if not isinstance(n, dict) or not isinstance(n.get('name'), str):
                continue
            managed = n.get('managed') is True
            cfg = n.get('config') if isinstance(n.get('config'), dict) else {}
            status = _text(n.get('status'), 32)
            # the config stays here, as in the cache: it can hold a BGP password or a tunnel secret
            out.append({'iface': _text(n['name'], 64), 'name': _text(n['name'], 64), 'type': _text(n.get('type'), 32),
                        'managed': managed, 'active': status == 'Created' or not managed, 'status': status,
                        'cidr': _text(cfg.get('ipv4.address'), 64) if managed else '',
                        'cidr6': _text(cfg.get('ipv6.address'), 64) if managed else '',
                        'nat': managed and cfg.get('ipv4.nat') == 'true', 'description': _text(n.get('description'))})
        return out

    def get_cluster_networks(self):
        """{'networks': [...], 'storage_assignments': [...]} in the shape of PegaProxManager:
        each network with its members (nodes) and the guests on it (vms: vmid, name, node,
        status, type), each pool with the guests using it. From the used_by lists of the
        networks and pools (Incus names no NIC there, so iface and slot are None). Kept for
        OVERVIEW_TTL. An UnreadDict when it was not read."""
        from pegaprox.core.manager import UnreadDict
        bad = self._st_unread(UnreadDict, 'members', 'storage')
        if bad is not None:
            return bad
        held = self.__dict__.get('_net_overview')
        now = time.monotonic()
        if held is not None and now - held[0] < OVERVIEW_TTL:
            return held[1]
        client = self._client
        project = ((self._cache.get('projects') or [None])[0]) if self.restricted else None
        try:
            nets = [] if self.restricted and not project else client.get(
                api_path('networks'), recursion=1, project=project, max_bytes=LIST_CAP) or []
            pools = client.get(api_path('storage-pools'), recursion=1, max_bytes=LIST_CAP) or []
        except IncusError as e:
            return unread_of(UnreadDict, e, 'the networks of this cluster')
        by_key = {(g.project, g.name): g for g in (self._cache.get('guests') or {}).values()}
        members = [m['name'] for m in self._cache.get('members') or ()]

        def guests(used, slot):
            rows, seen = [], set()
            for key in filter(None, map(instance_of, used if isinstance(used, list) else ())):
                g = by_key.get(key)
                if g is None or g.vmid in seen:
                    continue
                seen.add(g.vmid)
                rows.append({'vmid': g.vmid, 'name': g.name, 'node': self.node_of(g.location),
                             'status': STATUS.get(g.status, 'unknown'),
                             'type': 'qemu' if g.itype == 'virtual-machine' else 'lxc', slot: None})
            return rows
        networks = []
        for n in nets if isinstance(nets, list) else ():
            if not isinstance(n, dict) or not isinstance(n.get('name'), str):
                continue
            managed = n.get('managed') is True
            if not managed and n.get('type') != 'bridge':
                continue
            cfg = n.get('config') if isinstance(n.get('config'), dict) else {}
            locs = [x for x in (n.get('locations') or []) if isinstance(x, str)]
            v4 = _text(cfg.get('ipv4.address'), 64)
            networks.append({'name': _text(n['name'], 64), 'type': _text(n.get('type'), 32), 'managed': managed,
                             'cidr': v4 if '/' in v4 else '', 'address': v4.split('/')[0] if '/' in v4 else '',
                             'nat': cfg.get('ipv4.nat') == 'true',
                             'gateway': '', 'bridge_ports': '', 'comments': _text(n.get('description')),
                             'autostart': 1, 'active': 1 if (n.get('status') == 'Created' or not managed) else 0,
                             'status': _text(n.get('status'), 32),
                             'nodes': [self.node_of(x) for x in locs] if locs else list(members),
                             'vms': guests(n.get('used_by'), 'iface')})
        stores = []
        for p in pools if isinstance(pools, list) else ():
            if not isinstance(p, dict) or not isinstance(p.get('name'), str):
                continue
            rows = guests(p.get('used_by'), 'slot')
            if rows:
                stores.append({'storage': _text(p['name'], 64), 'vms': rows})
        out = {'networks': sorted(networks, key=lambda n: n['name']),
               'storage_assignments': sorted(stores, key=lambda s: s['storage'])}
        self.__dict__['_net_overview'] = (now, out)
        return out

    # -- create and delete ---------------------------------------------------------------

    def _net_take_back(self, client, name):
        """Delete the network `name` a failed create left Pending or Errored. (True, '') once
        it is gone, (False, why) when it stays."""
        try:
            net = client.get(network_path(name))
        except IncusError as e:
            if e.status == 404:
                return True, ''
            return False, e.message
        if not isinstance(net, dict) or net.get('managed') is not True or net.get('status') == 'Created':
            return False, 'it is no network this create left'
        try:
            client.delete(network_path(name))
        except IncusError as e:
            return False, e.message
        return True, ''

    def _net_not_made(self, e, what):
        out = failure_of(e, f'{what}: ')
        out['taken_back'] = False
        self.invalidate('storage')
        return out

    def _net_failed(self, client, name, e, what):
        gone, why = self._net_take_back(client, name)
        out = failure_of(e, f'{what}: ')
        if gone:
            out['error'] += '. The pending network was taken back'
        else:
            out['error'] += (f'. The network {name} is left on the cluster ({why}), delete it when every member '
                             f'is online')
            self.logger.warning(f'Network {name} not taken back after a failed create: {why}')
        out['taken_back'] = gone
        self.invalidate('storage')
        return out

    def create_network(self, name, config=None, *, description='', caller=None):
        """Create the bridge network `name` on every member.

        config: ipv4.address and ipv6.address (auto, none or the bridge's address with its
                prefix), ipv4.nat, ipv4.dhcp, ipv6.nat, ipv6.dhcp (true or false),
                dns.domain, bridge.mtu; what is not given Incus picks (a free subnet, NAT)

        A pending row per member, then the finalize with the config; the pending rows are
        taken back when one fails, never when the finalize got no answer (504
        INCUS_NETWORK_UNKNOWN: Incus may still be at it). A standalone server or a cluster of
        one member gets the network in one call. Refused while a member is offline, for a name a network or a
        host interface has, and for a subnet another managed network has."""
        why = infra_refusal(self, caller)
        if why:
            return why.result()
        if not valid_network_name(name) or name == 'none':
            return _failure('A network name is letters, digits, - _ and ., at most 15, and not none', 400)
        if not isinstance(description, str) or len(description) > 500:
            return _failure('description is text of at most 500 characters', 400)
        try:
            cfg = network_config(config)
        except ValueError as e:
            return _failure(str(e), 400)
        client = self._client
        if client is None or not self.is_connected:
            return _failure('The Incus cluster is not connected', 503)
        if 'members' not in self._step_ok or 'storage' not in self._step_ok:
            return _failure('The members and networks were not read yet', 503)
        members = list(self._cache.get('members') or ())
        down = [m['name'] for m in members if not self._st_online(m)]
        if down:
            return _failure(f'{", ".join(down)} {"is" if len(down) == 1 else "are"} offline: a network is made on '
                            f'every member, and Incus takes nothing back while one is down', 409)
        hit = _overlap(cfg, [n for n in self._cache.get('networks') or () if n['managed']])
        if hit:
            out = _failure(f'The subnet overlaps network {hit[0]} ({hit[1]})', 409)
            out['code'] = 'INCUS_SUBNET_IN_USE'
            return out
        if not claim(self.id, 'network', name):
            return _failure(f'A create of network {name} runs already', 409)
        try:
            return self._net_create(client, name, cfg, description, [m['api'] for m in members])
        finally:
            release(self.id, 'network', name)

    def _net_create(self, client, name, cfg, description, members):
        try:
            client.get(network_path(name))
            out = _failure(f'A network or host interface {name} exists already', 409)
            out['code'] = 'INCUS_NETWORK_EXISTS'
            return out
        except IncusNameError:
            return _failure('Invalid network name', 400)
        except IncusError as e:
            if e.status != 404:
                return failure_of(e, 'The network could not be checked: ')
        body = {'name': name, 'type': 'bridge', 'config': cfg, 'description': description}
        rows = self._clustered() and len(members) > 1
        if rows:
            for i, member in enumerate(members):
                # counts as made before it goes out, the take-back deletes every row
                try:
                    client.post(api_path('networks'), {'name': name, 'type': 'bridge', 'config': {}}, target=member)
                except IncusError as e:
                    what = f'Defining network {name} on {self.node_of(member)} failed'
                    if i == 0 and _refused(e):
                        # the first row refused: nothing of this create is there to take back
                        return self._net_not_made(e, what)
                    return self._net_failed(client, name, e, what)
        try:
            client.post(api_path('networks'), body, total=120.0, timeout=(5.0, 110.0))
        except IncusError as e:
            if not rows and _refused(e):
                return self._net_not_made(e, f'Creating network {name} failed')
            if _lost(e):
                # no answer: Incus goes on creating the bridges without the client, a take-back
                # now would delete the network under that work
                self.invalidate('storage')
                self.__dict__.pop('_net_overview', None)
                self.logger.warning(f'Network {name}: Incus did not answer the create ({e.message}), it may still run')
                return {'success': False, 'http_status': 504, 'code': 'INCUS_NETWORK_UNKNOWN',
                        'error': f'Incus did not answer the create of network {name}: it may still be setting it '
                                 f'up on the members. Look at the network list before you retry, or delete the '
                                 f'network there if it stays Errored or Pending'}
            return self._net_failed(client, name, e, f'Creating network {name} failed')
        # read before the answer: the overlap check of the next create counts this one
        self.refresh_now('storage')
        self.__dict__.pop('_net_overview', None)
        nodes = [self.node_of(m) for m in members]
        self.logger.info(f'Network {name} (bridge) created on {", ".join(nodes)}')
        return {'success': True, 'message': f'Network {name} created',
                'data': {'name': name, 'type': 'bridge', 'config': dict(cfg), 'members': nodes}}

    def delete_network(self, name, *, caller=None):
        """Delete the managed network `name`: refused while a guest or a profile uses it, and
        for a host interface Incus only lists."""
        why = infra_refusal(self, caller)
        if why:
            return why.result()
        if not valid_network_name(name):
            return _failure('Invalid network name', 400)
        client = self._client
        if client is None or not self.is_connected:
            return _failure('The Incus cluster is not connected', 503)
        # MK Dec 2026 - the claim of the create, which holds it until every member has it
        if not claim(self.id, 'network', name):
            return _failure(f'A create or delete of network {name} runs, try again when it is done', 409)
        try:
            return self._net_delete(client, name)
        finally:
            release(self.id, 'network', name)

    def _net_delete(self, client, name):
        try:
            net = client.get(network_path(name))
        except IncusError as e:
            if e.status == 404:
                return _failure(f'Network {name} not found', 404)
            return failure_of(e, f'Network {name} could not be read: ')
        if not isinstance(net, dict) or net.get('managed') is not True:
            return _failure(f'{name} is a host interface, Incus does not manage it', 400)
        used = [u for u in (net.get('used_by') or []) if isinstance(u, str)]
        if used:
            out = _failure(f'Network {name} is in use ({len(used)} guest{"s" if len(used) != 1 else ""} or '
                           f'profile{"s" if len(used) != 1 else ""})', 409)
            out['code'] = 'INCUS_NETWORK_IN_USE'
            return out
        try:
            client.delete(network_path(name))
        except IncusError as e:
            return failure_of(e, f'Deleting network {name} failed: ')
        self.invalidate('storage')
        self.__dict__.pop('_net_overview', None)
        self.logger.info(f'Network {name} deleted')
        return {'success': True, 'message': f'Network {name} deleted'}

    # -- the connection check ------------------------------------------------------------

    def _chk_identity(self, ident):
        if not ident:
            return [_item('identity', 'fail', hint='no_identity',
                          detail=self.connection_error or 'No Incus certificate is stored for this cluster')]
        items = []
        until, days = _days_left(ident.get('client_cert_pem'))
        status = 'fail' if days is not None and days <= 0 else 'warn' if days is not None and days < CERT_WARN_DAYS \
            else 'ok'
        items.append(_item('identity', status, hint={'ok': None, 'warn': 'cert_expires_soon',
                                                     'fail': 'cert_expired'}[status],
                           name=self.cert_name, fingerprint=(self.client_fingerprint or '')[:16],
                           restricted=bool(self.restricted), projects=list(self.projects)[:50], expires=until))
        until, days = _days_left(ident.get('server_cert_pem'))
        status = 'warn' if days is not None and days < CERT_WARN_DAYS else 'ok'
        items.append(_item('server_cert', status, hint='server_cert_expires_soon' if status == 'warn' else None,
                           fingerprint=(self.server_fingerprint or '')[:16], expires=until))
        return items

    def _chk_host(self, ident, host, port):
        """One address PegaProx dials: GET /1.0 on a client of its own, with its timing."""
        from pegaprox.core.incus_identity import version_refusal
        label = f'{host}:{port}'
        client, started = None, time.monotonic()
        try:
            client = IncusClient(host, port, ident['client_cert_pem'], ident['client_key_pem'],
                                 ident['server_cert_pem'], cluster_id=self.id, timeout=CHECK_TIMEOUT)
            info = client.server(total=CHECK_TOTAL)
        except IncusError as e:
            hint = 'api_cert_changed' if e.code == 'INCUS_CERT_CHANGED' else \
                'api_timeout' if e.code == 'INCUS_TIMEOUT' else 'api_unreachable'
            return _item('api_host', 'fail', item_id=f'api:{label}', hint=hint, host=label, detail=e.message)
        finally:
            if client is not None:
                client.close()
        ms = int((time.monotonic() - started) * 1000)
        env = info.get('environment') if isinstance(info.get('environment'), dict) else {}
        out = {'host': label, 'ms': ms, 'member': _text(env.get('server_name'), 64),
               'version': _text(env.get('server_version'), 32)}
        if info.get('auth') != 'trusted':
            return _item('api_host', 'fail', item_id=f'api:{label}', hint='api_untrusted', **out)
        refused = version_refusal(info)
        if refused:
            return _item('api_host', 'fail', item_id=f'api:{label}', hint='api_version_refused',
                         detail=refused[1], **out)
        return _item('api_host', 'warn' if ms > SLOW_MS else 'ok', item_id=f'api:{label}',
                     hint='api_slow' if ms > SLOW_MS else None, **out)

    def _chk_member(self, client, m):
        """One member, asked through the connection (GET /1.0?target=)."""
        name = m['name']
        base = {'member': name, 'incus_status': m['status'], 'message': m['message'],
                'address': self.member_node_ip(name)}
        if m['status'] == 'Offline':
            return _item('member', 'fail', item_id=f'member:{name}', hint='member_offline', **base)
        started = time.monotonic()
        try:
            info = client.get(api_path(), target=self._target(m['api']), total=CHECK_TOTAL)
        except IncusError as e:
            return _item('member', 'fail', item_id=f'member:{name}', hint='member_unreachable', detail=e.message,
                         **base)
        if not isinstance(info, dict) or info.get('auth') != 'trusted':
            return _item('member', 'fail', item_id=f'member:{name}', hint='api_untrusted', **base)
        env = info.get('environment') if isinstance(info.get('environment'), dict) else {}
        drivers = sorted({_text(d.get('Name'), 32) for d in env.get('storage_supported_drivers') or ()
                          if isinstance(d, dict) and d.get('Name')})
        base.update(ms=int((time.monotonic() - started) * 1000), version=_text(env.get('server_version'), 32),
                    kernel=_text(env.get('kernel_version'), 64),
                    os=' '.join(x for x in (_text(env.get('os_name'), 64), _text(env.get('os_version'), 32)) if x),
                    storage_drivers=drivers)
        if base['address'] is None and m['api'] != 'none':
            return _item('member', 'warn', item_id=f'member:{name}', hint='member_address_refused', **base)
        if m['status'] == 'Evacuated':
            return _item('member', 'warn', item_id=f'member:{name}', hint='member_evacuated', **base)
        return _item('member', 'ok', item_id=f'member:{name}', **base)

    def connection_check(self):
        """The connection check of this cluster: {'cluster_type': 'incus', 'connected',
        'checked_at', 'duration_ms', 'summary': {ok, warn, fail, skip}, 'items'}, the items
        {id, kind, status, hint, ...} as the check of Proxmox VE has them (kinds identity,
        server_cert, api_host, api_fallbacks, member, versions, extensions). Reads only.
        A failure (409) while another check of this cluster runs."""
        if not claim(self.id, 'check'):
            out = _failure('A connection check of this cluster runs already', 409)
            out['code'] = 'INCUS_CHECK_RUNNING'
            return out
        try:
            return self._chk_run()
        finally:
            release(self.id, 'check')

    def _chk_run(self):
        started = time.monotonic()
        ident = self._identity
        items = self._chk_identity(ident)
        connected = bool(self.is_connected and self._client is not None)
        hosts = self._candidates() if ident else []
        if hosts:
            got = self._each_member(lambda h: self._chk_host(ident, h['host'], h['port']),
                                    [{'name': f'{h}:{p}', 'host': h, 'port': p} for h, p in hosts],
                                    deadline=CHECK_DEADLINE)
            for h, p in hosts:
                res = got.get(f'{h}:{p}')
                if not isinstance(res, dict):
                    res = _item('api_host', 'fail', item_id=f'api:{h}:{p}', hint='api_timeout', host=f'{h}:{p}',
                                detail='no answer in time' if res is None else _text(res, 200))
                items.append(res)
        elif ident:
            items.append(_item('api_host', 'fail', hint='api_no_host',
                               detail='No address of this cluster may be dialled'))
        members = list(self._cache.get('members') or ()) if 'members' in self._step_ok else []
        if len(hosts) == 1 and len(members) > 1:
            items.append(_item('api_fallbacks', 'warn', hint='api_no_fallback', nodes_total=len(members)))
        if not connected or not members:
            reason = 'needs_connection' if not connected else 'members_unread'
            for kind in ('member', 'versions', 'extensions'):
                items.append(_item(kind, 'skip', hint=reason, detail=self.connection_error or ''))
        else:
            client = self._client
            got = self._each_member(lambda m: self._chk_member(client, m), members, deadline=CHECK_DEADLINE)
            rows = []
            for m in members:
                res = got.get(m['name'])
                if not isinstance(res, dict):
                    res = _item('member', 'fail', item_id=f"member:{m['name']}", hint='member_unreachable',
                                member=m['name'], detail='no answer in time' if res is None else _text(res, 200))
                rows.append(res)
            items.extend(rows)
            versions = sorted({r['version'] for r in rows if r.get('version')})
            items.append(_item('versions', 'warn' if len(versions) > 1 else 'ok',
                               hint='versions_mixed' if len(versions) > 1 else None, versions=versions))
            have = set((self.server or {}).get('api_extensions') or ())
            missing = {k: v for k, v in PHASE2_EXTENSIONS.items() if k not in have}
            items.append(_item('extensions', 'warn' if missing else 'ok',
                               hint='extensions_missing' if missing else None, missing=sorted(missing),
                               affects=[missing[k] for k in sorted(missing)]))
        summary = {'ok': 0, 'warn': 0, 'fail': 0, 'skip': 0}
        for it in items:
            summary[it['status']] = summary.get(it['status'], 0) + 1
        return {'cluster_type': 'incus', 'connected': connected,
                'checked_at': datetime.now(timezone.utc).isoformat(timespec='seconds'),
                'duration_ms': int((time.monotonic() - started) * 1000), 'summary': summary, 'items': items}
