# -*- coding: utf-8 -*-
"""What the routes share that change nodes through an agreed plan - MK Nov 2026

Such a change is read first as a plan with a digest, nothing touched (core/nodejobs.py
digest), then started with {consent: {accepted: true, digest}}, and runs as a job on the
active instance; the job reads the plan again and stops when the digest differs. A
standby refuses what it would have to ask the nodes itself. The QDevice routes
(api/qnetd.py) work this way.
"""

from flask import jsonify

from pegaprox.core import nodejobs


def standby_refusal(message):
    """(answer, 503) on a standby instance, else None."""
    from pegaprox.core import ha
    if ha.is_standby():
        return jsonify({'error': message}), 503
    return None


def digest_of(value):
    """`value` when it is a digest as a plan gives it, else None."""
    return value if isinstance(value, str) and nodejobs.DIGEST_RE.match(value) else None


def agreed_digest(consent):
    """The digest of a consent {accepted: true, digest}; None for anything less: a
    missing or unticked accepted, a digest that is not one."""
    if isinstance(consent, dict) and consent.get('accepted') is True:
        return digest_of(consent.get('digest'))
    return None


def consent_refusal(message, cluster_id=None):
    body = {'error': message, 'code': 'consent_required'}
    if cluster_id is not None:
        body['cluster_id'] = cluster_id
    return jsonify(body), 400
