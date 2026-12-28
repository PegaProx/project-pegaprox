# -*- coding: utf-8 -*-
"""The settings of an Incus cluster that Incus keeps itself - MK Dec 2026

Incus support, phase 3b (#542). Under /api/clusters/<cluster_id>; a cluster that is no
Incus cluster gets 400 ONLY_ON_INCUS:

  PUT .../incus/healing   cluster.healing_threshold of Incus (core/incus_ha.py set_healing),
                          sent with the ETag of GET /1.0 read right before it; an admin's
                          with ha.config who is not confined. Refused without a remote
                          pool unless accept_local

The HA status and the balancer of an Incus cluster go through the routes of
api/clusters.py.

MK Dec 2026 - phase 4b:

  POST .../incus/identity/rotate          a new client certificate for PegaProx (an admin's,
                                          not limited to a tenant or to clusters, with the
                                          cluster's name typed as the confirm); the old one
                                          leaves the trust store only once the new one was
                                          read back as working (core/incus_identity.rotate)
  DELETE .../incus/identity/old-certificates/<fp>
                                          an old certificate a rotation could not see removed
                                          off the list (removed first where it can be)
  GET  .../incus/members/<m>/hardware     what /1.0/resources says of one member, on demand
                                          (node.view, not for a confined caller)

Each route lives under /api/clusters/<cluster_id>, so the route gate of
core/incus_routes.py refuses it on an Incus cluster until it is listed there.
"""

import logging
import time
from contextlib import contextmanager

from flask import Blueprint, jsonify, request

from pegaprox.api.helpers import (check_cluster_access, get_connected_manager, incus_admin_gate, incus_failed,
                                  incus_member_refusal, incus_missing, require_unconfined, unread_failure)
from pegaprox.core import ha
from pegaprox.core import incus_storage as _claims
from pegaprox.core.incus_client import IncusError
from pegaprox.core.incus_identity import RotationRefused
from pegaprox.core.incus_policy import caller_of, caller_refusal
from pegaprox.globals import cluster_managers
from pegaprox.models.permissions import ROLE_ADMIN
from pegaprox.utils.audit import get_client_ip, log_audit
from pegaprox.utils.auth import build_authz_user, require_auth

bp = Blueprint('incus_cluster', __name__)

ONLY_ON_INCUS = {'error': 'Only available on an Incus cluster', 'code': 'ONLY_ON_INCUS'}
ROTATE_CLAIM = 'identity_rotate'
# a rotation whose old certificate could be neither confirmed removed nor read back keeps
# its claim this long, or until a read shows what became of it
LOST_HOLD = 300.0


@bp.route('/api/clusters/<cluster_id>/incus/healing', methods=['PUT'])
@require_auth(roles=[ROLE_ADMIN], perms=['ha.config'])
def set_healing(cluster_id):
    """Set how long a member of an Incus cluster is down before Incus heals it

    Admin only, with ha.config, and not for a caller confined to some guests. Body:
    {"healing_threshold": seconds (0 switches healing off, at most 604800), "accept_local":
    false}. Incus raises a threshold below cluster.offline_threshold to it, the answer says
    so. Refused with 409 INCUS_NO_REMOTE_POOL when no storage pool is remote (Incus would
    evacuate a member that stays down and bring none of its guests back) unless
    accept_local is true, 409 INCUS_CHANGED when the cluster settings changed twice while
    it was sent, 403 INCUS_RESTRICTED for a certificate restricted to projects, 400
    INCUS_NOT_CLUSTERED on a standalone server.
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    cerr = require_unconfined(cluster_id)
    if cerr:
        return cerr
    mgr = cluster_managers.get(cluster_id)
    if mgr is None:
        return jsonify({'error': 'Cluster not found'}), 404
    if getattr(mgr, 'cluster_type', None) != 'incus':
        return jsonify(ONLY_ON_INCUS), 400
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({'error': 'Expected a JSON object', 'code': 'INVALID_BODY'}), 400
    _mgr, err = get_connected_manager(cluster_id)
    if err:
        return err
    fn = getattr(mgr, 'set_healing', None)
    if not callable(fn):
        return incus_missing()
    session = getattr(request, 'session', None) or {}
    username = session.get('user', '')
    result = fn(body, caller=caller_of(build_authz_user(username, session), cluster_id))
    if not isinstance(result, dict) or not result.get('success'):
        return incus_failed(result)
    if result.get('changed'):
        log_audit(username, 'ha.healing_changed',
                  f"Incus healing threshold {result['previous']} s -> {result['healing_threshold']} s"
                  + (' with no remote pool (accept_local)' if result.get('local_only') else ''),
                  ip_address=get_client_ip(), cluster=getattr(mgr.config, 'name', None) or cluster_id,
                  cluster_id=cluster_id)
    return jsonify(result)


# -- the client certificate of PegaProx (phase 4b) --------------------------------------------

def _signs_in(mgr):
    """True when Incus takes the certificate the manager connects with now, False when it
    says it does not, None when that could not be read."""
    client = getattr(mgr, '_client', None)
    if client is None:
        return None
    try:
        return client.server().get('auth') == 'trusted'
    except IncusError:
        return None


def _old_cert_state(mgr, fingerprint):
    """What Incus shows of a certificate PegaProx took out of its trust store: 'gone' (404),
    'there', or None when it could not be read (not connected, no answer)."""
    return mgr.old_certificate_state(fingerprint)


def _rotation_failure(e):
    """(status, code) of a rotation that raised: Incus not reached 503, else 502 with the
    code Incus' answer or the check of the new certificate gave."""
    if e.code in ('INCUS_UNREACHABLE', 'INCUS_TIMEOUT', 'INCUS_TLS'):
        return 503, e.code
    return 502, e.code or 'INCUS_API_ERROR'


def _while_sign_in_unread(mgr):
    """What keeps the claim of a failed rotation: while it cannot be read whether the old
    certificate still signs in."""
    def alive():
        return _signs_in(mgr) is None
    return alive


def _while_old_unread(mgr, fp):
    """What keeps the claim of a rotation whose old certificate could not be read back."""
    def alive():
        return _old_cert_state(mgr, fp) is None
    return alive


@contextmanager
def _installed(mgr, cluster_id):
    """The store of a rotation's new pair, under the lock a re-configure swaps the manager
    under: one that installed another manager meanwhile (with a token) is not written over."""
    from pegaprox.api.clusters import _adding
    with _adding:
        if cluster_managers.get(cluster_id) is not mgr:
            raise IncusError('The cluster was re-configured while its certificate was rotated', code='CLUSTER_CHANGED')
        yield


def _rotation_refused(mgr, e, username, name, was, cluster_id):
    """(response, keep) of a rotation that raised. keep: what tells whether its claim stays
    (the old certificate may not sign in and that cannot be read yet), None to let it go."""
    if isinstance(e, IncusError) and e.code == 'CLUSTER_CHANGED':
        # the manager it ran on was replaced: its new pair was not stored, and was taken
        # back or put on the list of the cluster (core/incus.py _after_failed_rotation)
        return (jsonify({'error': f'The certificate was not rotated: {e.message}. The new certificate was not '
                                  'stored', 'code': e.code, 'rotated': False}), 409), None
    if isinstance(e, IncusError):
        (status, code), why = _rotation_failure(e), e.message
    else:
        logging.exception(f'[INCUS] rotation of the client certificate of {cluster_id} failed')
        status, code, why = 500, 'INCUS_ROTATE_FAILED', 'PegaProx could not finish it'
    still, keep = _signs_in(mgr), None
    if still is True:
        said = 'PegaProx still signs in with the old certificate'
    else:
        # the swap of a restricted certificate may have gone through in Incus: not known
        keep = _while_sign_in_unread(mgr)
        said = ('PegaProx could not confirm that it still signs in with the old certificate; it tries the new one '
                'when it connects again, and if the cluster stays offline, re-configure it with a new trust token')
        # D18: an outcome that is not known has its row, with the fingerprint only
        log_audit(username, 'incus.identity.rotate_unknown',
                  f"Rotation of the certificate PegaProx signs in to {name} with failed ({code}), and "
                  f"whether the old certificate {was[:12]}... still signs in is not known",
                  ip_address=get_client_ip(), cluster=name, cluster_id=cluster_id)
    return (jsonify({'error': f'The certificate was not rotated: {why}. {said}', 'code': code,
                     'rotated': False, 'signs_in': still}), status), keep


def _rotated(mgr, result, username, name, cluster_id):
    """(response, keep) of a rotation that went through: the old certificate read back
    where Incus did not confirm its removal, the audit row, the answer."""
    from pegaprox.core.incus_identity import cert_not_after
    new_fp, old_fp = result.identity.fingerprint, result.old_fingerprint
    removed, read_back, warnings, seen, keep = bool(result.old_removed), False, [], None, None
    if not removed:
        seen = _old_cert_state(mgr, old_fp)
        if seen == 'gone':
            removed = read_back = True
            mgr.drop_old_certificate(old_fp, audit=False)
        elif seen == 'there':
            warnings.append(f'Incus still trusts the old certificate {old_fp}: remove it there '
                            f'(incus config trust remove {old_fp})')
        else:
            warnings.append(f'Incus did not confirm that the old certificate {old_fp} was removed, and it could '
                            f'not be read back: it may still be trusted (incus config trust remove {old_fp})')
            keep = _while_old_unread(mgr, old_fp)
    connected = bool(getattr(mgr, 'is_connected', False))
    if not connected:
        warnings.append('PegaProx did not connect with the new certificate yet: '
                        f'{getattr(mgr, "connection_error", None) or "no answer"}')
    try:
        not_after = cert_not_after(result.identity.cert_pem).isoformat()
    except Exception:
        not_after = None
    log_audit(username, 'incus.identity.rotated',
              f"Rotated the certificate PegaProx signs in to {name} with: {old_fp[:12]}... -> {new_fp[:12]}... "
              f"({result.method}), old certificate "
              + ('removed' if removed else 'still trusted' if seen == 'there' else 'removal not confirmed'),
              ip_address=get_client_ip(), cluster=name, cluster_id=cluster_id)
    out = {'success': True, 'fingerprint': new_fp, 'old_fingerprint': old_fp, 'method': result.method,
           'old_removed': removed, 'not_after': not_after, 'connected': connected,
           'message': 'The certificate PegaProx signs in with was rotated' + (
               ', the old one was removed' if removed else ', the old one may still be trusted'),
           'warnings': warnings}
    if read_back:
        out['read_back'] = True
    return jsonify(out), keep


def _identity_admin(cluster_id, what):
    """(mgr, caller, username, None) of an admin's write to the identity of an Incus cluster,
    or (None, None, None, the refusal): not confined, not limited to a tenant or clusters."""
    mgr, err = incus_admin_gate(cluster_id, what)
    if err:
        return None, None, None, err
    session = getattr(request, 'session', None) or {}
    username = session.get('user', '')
    caller = caller_of(build_authz_user(username, session), cluster_id)
    why = caller_refusal(caller, cluster_id)
    if why:
        return None, None, None, (jsonify({'error': why.message, 'code': why.code}), why.http)
    if not caller.is_admin:
        return None, None, None, (jsonify({'error': 'Only an administrator rotates the certificate of an Incus '
                                                    'cluster', 'code': 'INCUS_ADMIN_ONLY'}), 403)
    return mgr, caller, username, None


@bp.route('/api/clusters/<cluster_id>/incus/identity/rotate', methods=['POST'])
@require_auth(roles=[ROLE_ADMIN])
def rotate_identity(cluster_id):
    """Rotate the client certificate PegaProx signs in to an Incus cluster with

    Admin only, for an account that is not limited to a tenant or to clusters. Body:
    {"confirm": "<the cluster's name as PegaProx shows it>"}. A new key and certificate
    are made and stored as pending, then added to the trust store of Incus under the name
    of the old one, checked to sign in and stored; only then is the old certificate
    removed. A certificate restricted to projects replaces itself instead, checked the
    same way; should PegaProx stop after Incus took it, the next connect signs in with the
    pending one and stores it. When Incus does not confirm the removal, the old certificate
    is read back: old_removed is true only when Incus said or showed it gone, false means
    it may still be trusted, the warnings name its fingerprint and the cluster list shows
    it under incus_old_certificates until it is seen gone or an admin clears it
    (DELETE .../incus/identity/old-certificates/<fingerprint>). The server certificate of
    Incus is not changed.

    400 INCUS_CONFIRM_MISMATCH when confirm is not the cluster's name, 409
    INCUS_ROTATE_BUSY while another rotation or a re-configure without a token of this
    cluster runs, or the outcome of a rotation is not known yet, 409 before anything is
    sent to Incus: INCUS_OLD_CERTIFICATES_FULL while 16 old certificates are listed,
    INCUS_ROTATION_NOT_STORED while PegaProx signs in with the pending certificate of a
    rotation that did not finish and could not store it yet, or while a pending one an
    earlier rotation left beside the stored one could not be settled (unrestricted it goes
    on incus_old_certificates unless Incus shows it gone, restricted it is dropped while
    the stored one signs in); 409 CLUSTER_CHANGED when the cluster was re-configured with
    a token meanwhile (the new certificate is not stored),
    503 while the cluster is not connected or Incus does not answer, 502 with the code of
    a refusal (INCUS_UNTRUSTED: Incus did not take the new certificate), 500
    INCUS_ROTATE_FAILED when PegaProx could not finish it itself. A rotation that failed
    leaves the old certificate in use and says whether PegaProx still signs in with it
    (signs_in); where that is not known the audit row incus.identity.rotate_unknown says
    so and the claim stays until a read tells. A new certificate Incus took and is not
    seen to have dropped again goes on incus_old_certificates (audit row
    incus.identity.new_listed).
    """
    from pegaprox.core.federation import LeaseRefused
    mgr, _caller, username, refused = _identity_admin(
        cluster_id, 'Rotating the certificate PegaProx signs in to an Incus cluster with')
    if refused:
        return refused
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({'error': 'Expected a JSON object', 'code': 'INVALID_BODY'}), 400
    name = getattr(mgr.config, 'name', None) or cluster_id
    confirm = body.get('confirm')
    if not isinstance(confirm, str) or confirm != name:
        return jsonify({'error': 'Type the name of the cluster to confirm the rotation',
                        'code': 'INCUS_CONFIRM_MISMATCH'}), 400
    _mgr, err = get_connected_manager(cluster_id)
    if err:
        return err
    if not callable(getattr(mgr, 'rotate_identity', None)):
        return incus_missing()
    if not _claims.claim(cluster_id, ROTATE_CLAIM):
        return jsonify({'error': 'A rotation of this certificate is under way, or the outcome of the last one is '
                                 'not known yet', 'code': 'INCUS_ROTATE_BUSY'}), 409
    keep = None
    was = str(getattr(mgr, 'client_fingerprint', '') or '')
    try:
        try:
            result = mgr.rotate_identity(fence=lambda: _installed(mgr, cluster_id), user=username)
        except (ha.NoLease, LeaseRefused):
            raise
        except RotationRefused as e:
            return jsonify({'error': e.message, 'code': e.code, 'rotated': False}), 409
        except Exception as e:
            # MK Dec 2026 - any failure, not only Incus' own (the store of the new identity too)
            answer, keep = _rotation_refused(mgr, e, username, name, was, cluster_id)
            return answer
        answer, keep = _rotated(mgr, result, username, name, cluster_id)
        return answer
    finally:
        if keep is None:
            _claims.release(cluster_id, ROTATE_CLAIM)
        else:
            until = time.monotonic() + LOST_HOLD
            _claims.hold_while(cluster_id, ROTATE_CLAIM, lambda: time.monotonic() < until and keep())


@bp.route('/api/clusters/<cluster_id>/incus/identity/old-certificates/<fingerprint>', methods=['DELETE'])
@require_auth(roles=[ROLE_ADMIN])
def clear_old_certificate(cluster_id, fingerprint):
    """Take an old certificate of a rotation off the list of the cluster

    Admin only, for an account that is not limited to a tenant or to clusters. For a
    fingerprint the cluster list shows under incus_old_certificates: an old client
    certificate of PegaProx that a rotation left in the trust store of Incus without
    seeing it removed. While the cluster is connected it is read first, and an
    unrestricted certificate removes it from the trust store; the mark goes in any case.
    One listed under the server pinned before a re-configure with a token pinned another
    (incus_old_certificates_elsewhere names that server) is not read: the server pinned
    now cannot say it is gone from the other trust store. 200 {success, fingerprint,
    state}: gone (Incus shows none), removed (PegaProx removed it now) or cleared (Incus
    may still trust it; the audit row says so). 404 INCUS_NO_OLD_CERTIFICATE for one that
    is not on the list, 409 INCUS_ROTATE_BUSY while a rotation runs.
    """
    from pegaprox.core.incus_identity import forget, normalize_fingerprint
    mgr, _caller, username, refused = _identity_admin(
        cluster_id, 'Clearing an old certificate PegaProx signed in to an Incus cluster with')
    if refused:
        return refused
    fp = normalize_fingerprint(fingerprint)
    listed = mgr.old_certificates()
    if listed is None:
        return jsonify({'error': 'The old certificates of this cluster could not be read',
                        'code': 'INCUS_NO_IDENTITY'}), 503
    if not fp or fp not in listed:
        return jsonify({'error': 'No such old certificate on the list of this cluster',
                        'code': 'INCUS_NO_OLD_CERTIFICATE'}), 404
    if not _claims.claim(cluster_id, ROTATE_CLAIM):
        return jsonify({'error': 'A rotation of this certificate is under way, or the outcome of the last one is '
                                 'not known yet', 'code': 'INCUS_ROTATE_BUSY'}), 409
    elsewhere = mgr.old_certificates_elsewhere()
    try:
        state = None if elsewhere is None or fp in elsewhere else mgr.old_certificate_state(fp)
        if state == 'there' and not mgr.restricted and forget(mgr._client, fp):
            state = 'removed'
        how = state if state in ('gone', 'removed') else 'cleared'
        mgr.drop_old_certificate(fp, how, user=username)
    finally:
        _claims.release(cluster_id, ROTATE_CLAIM)
    return jsonify({'success': True, 'fingerprint': fp, 'state': how})


# -- the hardware of a member (phase 4b) ------------------------------------------------------

@bp.route('/api/clusters/<cluster_id>/incus/members/<member>/hardware', methods=['GET'])
@require_auth(perms=['node.view'])
def member_hardware(cluster_id, member):
    """The hardware of one member of an Incus cluster

    What GET /1.0/resources of Incus says of the member: CPU sockets, memory and NUMA
    nodes, GPUs, network cards with their ports, disks, USB and PCI devices, and the
    system, firmware, board and chassis (no serial or UUID of the system). Read when it
    is asked, kept 30 s; lists are cut (32 GPUs, 64 cards of 16 ports, 256 disks, 128
    USB, 256 PCI devices, texts of 128 characters) and `cut` says how many rows each lost.
    No BMC and no sensors. node.view, and not for a caller confined to some guests.

    404 INCUS_NOT_A_MEMBER for a name that is no member, 503 while the cluster is not
    connected, its members were not read or the member is offline (INCUS_MEMBER_OFFLINE),
    403 INCUS_RESTRICTED when Incus refuses the certificate the read, 502 or 504 when
    Incus did not answer it.
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    cerr = require_unconfined(cluster_id)
    if cerr:
        return cerr
    mgr = cluster_managers.get(cluster_id)
    if mgr is None:
        return jsonify({'error': 'Cluster not found'}), 404
    if getattr(mgr, 'cluster_type', None) != 'incus':
        return jsonify(ONLY_ON_INCUS), 400
    bad = incus_member_refusal(mgr, member)
    if bad:
        return bad
    fn = getattr(mgr, 'get_member_hardware', None)
    if not callable(fn):
        return incus_missing()
    got = fn(member)
    bad = unread_failure(got, f'the hardware of {member}')
    if bad:
        return bad
    if not isinstance(got, dict) or not got.get('success'):
        return incus_failed(got)
    return jsonify(got)
