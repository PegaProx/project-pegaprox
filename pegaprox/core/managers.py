# -*- coding: utf-8 -*-
"""
Cluster manager factory - Layer 5
The one place that turns a cluster_type into a manager.

MK Dec 2026 - the start, a resume, an HA reload, the add and the re-configure route each
had their own `if xcpng ... else PegaProxManager`, and any type nobody named there got a
Proxmox VE manager, stored under the wrong type ('esxi' did). Now a type that is not one
of CLUSTER_TYPES builds nothing. The classes are looked up when a manager is built, not
imported here, so the start does not import what it does not run.
"""

CLUSTER_TYPES = ('proxmox', 'xcpng', 'incus')
DEFAULT_TYPE = 'proxmox'


class UnknownClusterType(ValueError):
    """A cluster_type PegaProx has no manager for."""

    code = 'UNKNOWN_CLUSTER_TYPE'

    def __init__(self, ctype):
        self.cluster_type = ctype
        shown = ctype if isinstance(ctype, str) and len(ctype) <= 40 else type(ctype).__name__
        super().__init__(f'Unknown cluster type: {shown!r}')


def cluster_type_of(data, default=DEFAULT_TYPE):
    """The cluster_type a request body or a stored row names, `default` when it names none.
    Not checked: build_manager refuses what is not one of CLUSTER_TYPES."""
    if not isinstance(data, dict) or data.get('cluster_type') in (None, ''):
        return default
    return data['cluster_type']


def known_type(ctype):
    return isinstance(ctype, str) and ctype in CLUSTER_TYPES


def build_manager(cluster_id, config, ctype, identity=None):
    """A new, not yet started manager of `ctype` for `config` (a PegaProxConfig).

    identity: for an Incus cluster the identity to connect with (as db.incus_get_identity
    returns it), when it is not the stored one yet - an add or a re-enrol. Raises
    UnknownClusterType for any type that is not in CLUSTER_TYPES."""
    if ctype == 'proxmox':
        from pegaprox.core import manager
        return manager.PegaProxManager(cluster_id, config)
    if ctype == 'xcpng':
        from pegaprox.core import xcpng
        return xcpng.XcpngManager(cluster_id, config)
    if ctype == 'incus':
        from pegaprox.core import incus
        return incus.IncusManager(cluster_id, config, identity=identity)
    raise UnknownClusterType(ctype)
