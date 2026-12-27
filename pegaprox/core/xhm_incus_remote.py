# -*- coding: utf-8 -*-
"""
Incus to Incus moves - Layer 5
A cold move of a guest between two Incus clusters, the direction incus_to_incus of the
Cross-Hypervisor Migration (core/xhm.py runs it as its task), for VMs and containers alike.

MK Dec 2026 - Incus support, phase 4a (#542). Functions, no state of their own:

  plan_incus_to_incus(source_cluster_id, source_node, source_vmid, target_cluster_id, *,
                      vm_type, caller, target_caller)
                 what the dialog shows before anything is written, asked of both clusters
                 without a write (IncusManager.remote_move_check): the guest (its root disk,
                 NICs, backups), the blocks that refuse the move whatever is chosen, what
                 the start must say (restart for a running guest, drop_backups for one with
                 backups whose source goes), warnings, what the target offers (projects,
                 pools, members, networks) and a network map to start from
  run_incus_to_incus(task)
                 the task around remote_move of the source's manager: the stop with
                 restart, the pull, the read-back on the target, the start (start_after),
                 the source removed last when remove_source asks for it. The fields of the
                 start it reads besides those of every direction: restart (true or false,
                 anything else is false) and drop_backups (the names of the backups that may
                 go with a source that goes, anything else names none)

The target members must reach the source on the address PegaProx uses for it, on its API
port: when they cannot, the move fails with the error Incus gives and the source stays as
it was. No relay through PegaProx.
"""

import logging
import re

from pegaprox.core.incus_client import scrub
from pegaprox.core.incus_policy import drop_names

logger = logging.getLogger(__name__)

_OP_PATH_RE = re.compile(r'/1\.0/operations/[^\s"\'<>?&]+')


def _incus(mgr):
    return getattr(mgr, 'cluster_type', None) == 'incus' and callable(getattr(mgr, 'remote_move', None))


def _managers(source_cluster_id, target_cluster_id):
    from pegaprox.globals import cluster_managers
    return cluster_managers.get(source_cluster_id), cluster_managers.get(target_cluster_id)


def plan_incus_to_incus(source_cluster_id, source_node, source_vmid, target_cluster_id, *, vm_type, caller,
                        target_caller):
    """The plan of a move of an Incus guest to another Incus cluster (module docstring):
    {direction, vm_type, guest, blocks, needs, warnings, target, network_map}, or a refusal
    {'error', 'http_status', 'code'}. source_node is not looked at: the guest is found by
    its vmid."""
    src, tgt = _managers(source_cluster_id, target_cluster_id)
    if not _incus(src) or not _incus(tgt):
        return {'error': 'Source and target must be Incus clusters', 'http_status': 400, 'code': 'INCUS_BAD_REQUEST'}
    try:
        vmid = int(source_vmid)
    except (TypeError, ValueError):
        return {'error': 'Invalid source_vmid', 'http_status': 400}
    got = src.remote_move_check(vmid, vm_type, tgt, caller=caller, target_caller=target_caller)
    if not isinstance(got, dict) or got.get('success') is False:
        return got if isinstance(got, dict) else {'error': 'The plan failed', 'http_status': 500}
    return dict(got, direction='incus_to_incus', vm_type=vm_type)


def run_incus_to_incus(task):
    """Run the move of the XHMigrationTask `task` (module docstring). Every exit ends the
    task completed or failed; a text that reaches it carries no secret and no operation."""
    try:
        _run(task)
    except Exception as e:
        said = _OP_PATH_RE.sub('/1.0/operations/[hidden]', scrub(f'{type(e).__name__}: {e}'))
        logger.error(f'[XHM:{task.id}] incus_to_incus broke off: {said[:300]}')
        task.set_phase('failed', error='The move broke off, see the server log')
    finally:
        if task.status == 'running':
            task.set_phase('failed', error='The move ended without an outcome, see the server log')


def _run(task):
    src, tgt = _managers(task.source_cluster, task.target_cluster)
    if not _incus(src) or not _incus(tgt):
        task.set_phase('failed', error='Source and target must be Incus clusters of this PegaProx')
        return
    try:
        vmid = int(task.source_vmid)
    except (TypeError, ValueError):
        task.set_phase('failed', error='Invalid source_vmid')
        return
    cfg = task.config if isinstance(task.config, dict) else {}
    keep = task.remove_source is not True
    task.log(f"Incus to Incus: {task.vm_type} {vmid} to {getattr(tgt.config, 'name', None) or task.target_cluster}"
             f"/{task.target_project or 'default'}, pool {task.target_storage}"
             + (f', member {task.target_member}' if task.target_member else '')
             + ('' if keep else ', the source goes once the copy stands'))
    result = src.remote_move(vmid, task.vm_type, tgt, project=task.target_project or 'default',
                             pool=task.target_storage, member=task.target_member or None,
                             network_map=task.network_map, keep_source=keep, caller=task.caller,
                             target_caller=task.target_caller, name=task.vm_name or None,
                             restart=cfg.get('restart') is True, drop_backups=drop_names(cfg.get('drop_backups')) or [],
                             start=task.start_after is True, cancel=task.cancel_event, log=task.log,
                             step=task.set_phase, ip=task.ip or None)
    if not isinstance(result, dict) or not result.get('success'):
        task.set_phase('failed', error=(result or {}).get('error') or 'The move failed')
        return
    task.target_vmid = result.get('vmid')
    if result.get('node'):
        task.target_node = result['node']
    for w in result.get('warnings') or ():
        task.log(f'Warning: {w}')
    task.log(result.get('message') or 'Moved')
    task.set_phase('completed')
