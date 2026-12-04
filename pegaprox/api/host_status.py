# -*- coding: utf-8 -*-
"""GET /api/host/status - the values of the host this PegaProx runs on.

MK Dec 2026 (#1133) - stage 1 of the ticket, the half without a pixel: the route hands out
what background/host_status.py samples. The panel with its charts, the members of an HA
group side by side and the alerts on a host that runs low on disk or memory follow in the
later stages.

Administrators only, and not one a tenant mapping lowers where they live: the load, the
memory and the free space of the host the control plane runs on are the installation's and
no tenant's. Two gates hold that: the role check of the route, and behind it the bar of
the HA routes (unconfined_admin) as a second one of its own, which fails closed. Every
instance answers for its own host, a standby too: the route is in no forwarding list of
core/ha.py, so what a standby answers is its own host and not the active's.

The same values are the host series of /api/metrics (api/metrics_exporter.py), and there
they follow the gate of the scrape like every other series: whoever may scrape, by an admin
token, by metrics.view or through metrics_public, reads them. They name no path and no host.
"""

import logging

from flask import Blueprint, jsonify, request

from pegaprox.models.permissions import ROLE_ADMIN
from pegaprox.utils.auth import require_auth

bp = Blueprint('host_status', __name__)


def _refuse_confined():
    """403 unless the caller is an administrator the HA routes are open to (unconfined_admin):
    the second gate behind the role check, which fails closed where the first let somebody
    through by accident. None when they may see the host."""
    try:
        from pegaprox.api.ha import unconfined_admin
        session = getattr(request, 'session', None) or {}
        if unconfined_admin(session.get('user', ''), session) is True:
            return None
    except Exception as e:
        logging.warning(f"[host-status] could not resolve who asks for the host: {e}")
    return jsonify({'error': 'The host of PegaProx is shown to administrators who are not '
                             'limited to a tenant or to specific clusters',
                    'code': 'HOST_STATUS_ADMIN_ONLY'}), 403


@bp.route('/api/host/status', methods=['GET'])
@require_auth(roles=[ROLE_ADMIN])
def get_host_status():
    """The values of the host this PegaProx runs on, and its last 24 hours

    The host PegaProx runs on and the process itself, sampled once a minute (interval) by
    background/host_status.py: only that loop reads the host, a request reads nothing
    itself. now is the newest sample, a minute old at the most as a rule, and ts says when
    it was taken; it is null in the moments between a start and the first sample. history
    holds the samples of the last 24 hours (kept points at the most) column by column, ts
    first and then every field of now, the oldest first and as many points as this process
    has collected: the history is in memory and starts anew with the process. history=0
    leaves the columns out.

    The fields: cpu_percent is the cpu in use between two samples, 0 to 100; cpu_count the
    cpus this process may run on; load1, load5 and load15 the load average of the host;
    mem_total and mem_available, swap_total and swap_free the bytes of the memory and of
    the swap of the host; disk_total_config, disk_free_config, disk_total_database,
    disk_free_database, disk_total_logs and disk_free_logs the size and the free bytes of
    the file systems the configuration, the database and the logs are on; uptime the
    seconds since the host booted and process_uptime those since this process started; rss
    the resident memory of the process in bytes; open_fds the file descriptors it has open
    and max_fds how many it may; threads and greenlets how many it runs, a greenlet counted
    from its start since the app was created until it ends; sse_clients and ws_clients the
    entries of the two registries of the live feed, the streams to the browsers and among
    the SSE ones the feeds to another site of the federation; db_bytes the database file
    with its write-ahead log.

    A value that could not be read is null, never 0. instance says which instance answered
    (instance_id, role): every instance of an HA group answers for its own host, a standby
    too, and nothing is forwarded to the active. The answer names no path and no host."""
    denied = _refuse_confined()
    if denied:
        return denied
    from pegaprox.background import host_status
    from pegaprox.core import ha
    out = {'interval': host_status.INTERVAL, 'kept': host_status.KEEP,
           'instance': {'instance_id': ha.instance_id(), 'role': ha.role()}}
    with_history = request.args.get('history', '1') != '0'
    now, samples = host_status.take(with_history)
    out['now'] = now
    if with_history:
        columns = {'ts': [sample['ts'] for sample in samples]}
        for field in host_status.FIELDS:
            columns[field] = [sample.get(field) for sample in samples]
        out['history'] = columns
    return jsonify(out)
