"""The API reference describes every body field the VM and container create read.

The create routes take over fifty body fields each (pool, tags, disk limits, the import of a
disk, container mount options, ...). docs/openapi.json described their bodies as a generic
object, so a client had the docstrings and the source to go by. The bodies, the
query strings of the reads the create dialog makes and the answers are hand-written parts now
(pegaprox/api/create_openapi.py). This test reads the functions that build the PVE
parameters and fails when they take a field the part does not describe.
"""
import importlib
import inspect
import re

import pytest

from pegaprox.core import manager

NODE = '/api/clusters/{cluster_id}/nodes/{node}'
# what a create body holds: cfg.get('x'), cfg['x'], _given(cfg, 'x', ...) and the like
_READ = re.compile(r"""(?:\b{var}\.get\(|\b{var}\[|_given\({var}, )'([a-z0-9_]+)'""")


def _parts():
    return importlib.import_module('pegaprox.api.create_openapi').parts()


def _reads(var, *funcs):
    pattern = re.compile(_READ.pattern.format(var=var))
    return {key for f in funcs for key in pattern.findall(inspect.getsource(f))}


def _options(func):
    """the option names a disk or volume helper asks its get() for"""
    return set(re.findall(r"""\bget\('([a-z0-9_]+)'\)""", inspect.getsource(func)))


def _schema(kind, preview=False):
    part = _parts()[(f"{NODE}/{kind}{'/preview' if preview else ''}", 'post')]
    return part['requestBody']['content']['application/json']['schema']


@pytest.mark.parametrize('preview', [False, True], ids=['create', 'preview'])
def test_every_field_of_the_vm_create_is_described(preview):
    props = _schema('qemu', preview)['properties']
    extra = props['additional_disks']['items']['properties']
    body = _reads('cfg', manager.vm_create_params, manager._guest_placement, manager._vm_nic, manager.ha_create_plan)
    body |= {'vmid', 'startup_order', 'startup_up', 'startup_down'}
    body |= {f'disk_{o}' for o in _options(manager._drive_advanced) | {'import_from'}}
    assert sorted(body - set(props)) == []
    disk = _reads('add', manager.vm_create_params) | _options(manager._drive_advanced) | {'import_from'}
    assert sorted(disk - set(extra)) == []


@pytest.mark.parametrize('preview', [False, True], ids=['create', 'preview'])
def test_every_field_of_the_container_create_is_described(preview):
    props = _schema('lxc', preview)['properties']
    mp = props['additional_disks']['items']['properties']
    body = _reads('cfg', manager.ct_create_params, manager._guest_placement, manager.ha_create_plan)
    body |= _reads('ct_config', manager.ct_root_credentials) | {'ssh_public_keys', 'ssh_key'}
    body |= {'vmid', 'startup_order', 'startup_up', 'startup_down', 'nesting', 'keyctl', 'fuse', 'mknod'}
    body |= {f'rootfs_{o}' for o in _options(manager._ct_volume_options) - {'ro'}}
    assert sorted(body - set(props)) == []
    volume = _reads('mp', manager.ct_create_params) | _options(manager._ct_volume_options)
    assert sorted(volume - set(mp)) == []


def test_the_enums_are_the_ones_the_checks_use():
    vm = _schema('qemu')['properties']
    assert vm['ostype']['enum'] == list(manager.QEMU_OSTYPES)
    assert vm['disk_aio']['enum'] == list(manager.QEMU_AIO)
    assert vm['cpu_flags']['propertyNames']['enum'] == list(manager.QEMU_VM_CPU_FLAGS)
    ct = _schema('lxc')['properties']
    assert ct['rootfs_mountoptions']['items']['enum'] == list(manager.CT_ROOTFS_MOUNT_OPTIONS)
    assert ct['additional_disks']['items']['properties']['mountoptions']['items']['enum'] == \
        list(manager.CT_MOUNT_OPTIONS)


def test_the_reads_of_the_dialog_name_their_query():
    parts = _parts()
    assert [q['name'] for q in parts[(f'{NODE}/nextid', 'get')]['query']] == ['vmid']
    assert [q['name'] for q in parts[('/api/clusters/{cluster_id}/pools', 'get')]['query']] == ['members']


def test_the_generator_puts_them_on_the_routes(api):
    from pegaprox.cli.gen_openapi import build
    live = build(api.app)
    for kind in ('qemu', 'lxc'):
        for path in (f'{NODE}/{kind}', f'{NODE}/{kind}/preview'):
            op = live[path]['post']
            assert op['requestBody']['content']['application/json']['schema']['properties'], path
            assert {'200', '400', '403', '409'} <= set(op['responses']), path
            assert op['x-pegaprox-permissions'] == ['vm.create'], path
