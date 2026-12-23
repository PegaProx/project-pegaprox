# -*- coding: utf-8 -*-
"""What docs/openapi.json says about the VM and container create beyond the route table:
the bodies, the query strings of the reads the create dialog makes, and every answer -
MK Dec 2026

The create bodies are the fields vm_create_params and ct_create_params read; each is checked
against the format Proxmox VE has for it before a PVE parameter is built, and a refusal names
its field. tests/test_openapi_create_parts_name_every_body_field.py reads those functions and
fails when a field they take is not described here. See pegaprox/api/ocfs2_openapi.py for
what a part may hold, and run

  python -m pegaprox.cli.gen_openapi -o docs/openapi.json

after a change here.
"""
import copy

NODE = '/api/clusters/{cluster_id}/nodes/{node}'

_INVALID_400 = ("code INVALID_CREATE: a value Proxmox VE would not take, with 'field', the body field it is "
                "about ('disk_size', 'additional_disks[1].size'); code UNSUPPORTED: a container on XCP-ng or "
                "ESXi, a preview off Proxmox VE; or what Proxmox VE answered, in 'error'")
_REFUSED_403 = ("Insufficient permissions; code MISSING_PERMISSION with 'required' (vm.start for start, "
                "ha.config for ha_enabled, pool.assign for pool, storage.view for an import, vm.config for "
                "what only root@pam may set); code "
                "TENANT_VMID_RANGE (field vmid); a tenant quota that blocks, with 'quota'; code "
                "PVE_ROOT_REQUIRED with 'reason' (token, not_root, no_password) for what only root@pam may "
                "set; or the caller does not reach the whole cluster")


# a body without vmid from a tenant with a VMID range gets the lowest free ID of the range, the one
# GET .../nextid offers
_CONFLICT_409 = ("code OCFS2_FILL_LOCKED: a new volume on an OCFS2 datastore at its fill limit, or an imported "
                 "image whose size cannot be read for one; code TENANT_VMID_RANGE (field vmid, 'range'): no "
                 "vmid given and no free ID in the caller's tenant range")
_NO_PICK_503 = ("code TENANT_VMID_RANGE (field vmid, 'range'): no vmid given, and the guests of the cluster "
                "could not be read to pick a free ID in the caller's tenant range")


def _s(kind, text, **more):
    return {'type': kind, 'description': text, **more}


# MK Dec 2026 - a switch of the create is read as the dialogs and older clients send it
# (manager._switched_on/_switched_off): a schema of booleans only refused what the server takes
_SWITCH_FORMS = ("; true or false, or 1 or 0, or text: '0', 'false', 'off' and 'no' are off, "
                 "any other text is on")


def _flag(text):
    return {'description': text + _SWITCH_FORMS,
            'oneOf': [{'type': 'boolean'}, {'type': 'integer', 'enum': [0, 1]}, {'type': 'string'}]}


def _general():
    """What a VM and a container share of PVE's General step"""
    return {
        'vmid': _s('integer', "the ID, left out: the next free one, the lowest free one of the caller's tenant "
                             'range where the caller has one', minimum=100, maximum=999999999),
        'pool': _s('string', 'a resource pool the cluster lists (pve-poolid, up to three levels); needs pool.assign'),
        'tags': {'description': "a list of pve-tags, or one string split on ';', ',' and blanks; 64 at most",
                 'oneOf': [{'type': 'array', 'items': {'type': 'string'}, 'maxItems': 64}, {'type': 'string'}]},
        'description': _s('string', 'the notes', maxLength=8192),
        'startup_order': _s('integer', 'start/shutdown order', minimum=0),
        'startup_up': _s('integer', 'seconds before the next guest starts', minimum=0),
        'startup_down': _s('integer', 'seconds the shutdown may take', minimum=0),
        'protection': _flag('protection=1'),
        'onboot': _flag('start at boot'),
        'start': _flag('start after the create; needs vm.start'),
        'ha_enabled': _flag('add the guest to HA; needs ha.config'),
        'ha_group': _s('string', 'an HA group of the cluster (pve-configid)'),
    }


def _vm_disk(prefix):
    """The options of a new VM disk; prefix 'disk_' for the first one"""
    from pegaprox.core.manager import QEMU_BUS_SLOTS, QEMU_DISK_FORMATS, QEMU_DISK_CACHE, QEMU_AIO
    limit = 'MB/s from 1, up to three decimals'
    ops = 'operations per second from 10'
    out = {
        f'{prefix}format': _s('string', 'a format the storage takes', enum=list(QEMU_DISK_FORMATS)),
        f'{prefix}cache': _s('string', 'cache mode', enum=list(QEMU_DISK_CACHE)),
        f'{prefix}discard': _flag('discard=on'),
        f'{prefix}iothread': _flag('iothread=1 on VirtIO Block, and on SCSI behind VirtIO SCSI single'),
        f'{prefix}ssd': _flag('ssd=1, not on VirtIO Block'),
        f'{prefix}ro': _flag('read-only, SCSI and VirtIO Block only'),
        f'{prefix}backup': _flag('false: backup=0'),
        f'{prefix}replicate': _flag('false: replicate=0'),
        f'{prefix}aio': _s('string', 'async IO', enum=list(QEMU_AIO)),
        f'{prefix}import_from': _s('string', 'fill the disk from an image of an import storage of the node '
                                             '(storage:import/name.qcow2, .raw or .vmdk); no size then; '
                                             'needs storage.view'),
    }
    for key in ('mbps_rd', 'mbps_wr'):
        out[f'{prefix}{key}'] = _s('number', limit, minimum=1)
        out[f'{prefix}{key}_max'] = _s('number', f'burst, needs {prefix}{key} and is at least it', minimum=1)
    for key in ('iops_rd', 'iops_wr'):
        out[f'{prefix}{key}'] = _s('integer', ops, minimum=10)
        out[f'{prefix}{key}_max'] = _s('integer', f'burst, needs {prefix}{key} and is at least it', minimum=10)
    bus = _s('string', 'bus; the slot is the next free one of it, after ide2/ide3', enum=list(QEMU_BUS_SLOTS))
    return out, bus


def vm_body():
    from pegaprox.core.manager import (QEMU_OSTYPES, QEMU_BIOS, QEMU_SCSI_HW, QEMU_NIC_MODELS,
                                       QEMU_VM_CPU_FLAGS, QEMU_DISK_FORMATS)
    first, bus = _vm_disk('disk_')
    extra, _ = _vm_disk('')
    extra.update({'type': bus, 'storage': _s('string', "a storage with 'images' content, default the first "
                                                       "disk's"),
                  'size': {'description': 'GiB, at least 0.001 (default 32)', 'type': ['number', 'string']}})
    props = dict(_general())
    props.update({
        'name': _s('string', 'a DNS name; empty: vm-<id>'),
        'memory': _s('integer', 'MiB (default 2048)', minimum=16),
        'ballooning': _flag('false: balloon=0'),
        'min_memory': _s('integer', 'MiB, the balloon minimum, at most memory', minimum=0),
        'shares': _s('integer', 'memory shares below the memory', minimum=0, maximum=50000),
        'allow_ksm': _flag('false: allow-ksm=0 (qemu-server 9.0.30 on the node)'),
        'cores': _s('integer', 'cores per socket (default 2)', minimum=1),
        'sockets': _s('integer', 'default 1', minimum=1),
        'cpu': _s('string', 'a CPU model, like x86-64-v2-AES or host'),
        'cpu_flags': {'type': 'object', 'description': "VM-specific flags of qemu-server to '+' or '-'; "
                                                       'nested-virt needs qemu-server 9.0.27',
                      'propertyNames': {'enum': list(QEMU_VM_CPU_FLAGS)},
                      'additionalProperties': {'enum': ['+', '-', '', None]}},
        'vcpus': _s('integer', 'active vCPUs, at most sockets x cores', minimum=1),
        'cpulimit': _s('number', '0 to 128, two decimals; 0 none', minimum=0, maximum=128),
        'cpuunits': _s('integer', 'CPU weight, 100 the default', minimum=1, maximum=10000),
        'cpu_affinity': _s('string', 'host CPUs like 0,5,8-11; only root@pam may set it, the create goes '
                                     'through a root@pam login or is a 403 PVE_ROOT_REQUIRED'),
        'numa': _flag('numa=1'),
        'ostype': _s('string', 'guest OS type', enum=list(QEMU_OSTYPES)),
        'bios': _s('string', 'firmware', enum=list(QEMU_BIOS)),
        'efi_disk': _flag('false: an OVMF VM without efidisk0 (default true)'),
        'efi_storage': _s('string', "EFI disk storage, default the first disk's"),
        'efi_format': _s('string', 'EFI disk format', enum=list(QEMU_DISK_FORMATS)),
        'efi_pre_enroll': _flag('pre-enrolled-keys=1'),
        'tpm_storage': _s('string', 'a TPM state on this storage'),
        'tpm_version': _s('string', 'TPM version', enum=['v1.2', 'v2.0']),
        'tpm_format': _s('string', 'TPM state format', enum=list(QEMU_DISK_FORMATS)),
        'machine': _s('string', 'q35, pc (or i440fx) or a pinned version like pc-q35-10.1+pve1', maxLength=40),
        'vga': _s('string', 'a display type like std, qxl, virtio or serial0 (serialN gets its port)'),
        'agent': _flag('agent=1'),
        'scsihw': _s('string', 'SCSI controller, sent whenever a SCSI disk is there', enum=list(QEMU_SCSI_HW)),
        'cd_mode': _s('string', 'the CD drive: an ISO, the node\'s drive (administrators only), or no media; '
                                'left out, iso when an ISO is given', enum=['iso', 'cdrom', 'none']),
        'iso': _s('string', 'storage:iso/name.iso'),
        'virtio_iso': _s('string', 'a second CD drive (ide3) with this ISO, for the VirtIO drivers'),
        'storage': _s('string', "the first disk's storage, one with 'images' content"),
        'disk_size': {'description': 'GiB of the first disk, at least 0.001 (default 32); none with '
                                     'disk_import_from', 'type': ['number', 'string']},
        'disk_type': bus,
        **first,
        'additional_disks': {'type': 'array', 'description': 'more disks, numbered per bus',
                             'items': {'type': 'object', 'properties': extra}},
        'net_none': _flag('no network device; the net_* fields are not read'),
        'net_model': _s('string', 'NIC model', enum=list(QEMU_NIC_MODELS)),
        'net_bridge': _s('string', 'bridge or VNet (default vmbr0)'),
        'net_tag': _s('integer', 'VLAN tag', minimum=1, maximum=4094),
        'net_firewall': _flag('firewall=1'),
        'net_macaddr': _s('string', 'a unicast MAC address, not all zero'),
        'net_mtu': _s('integer', '1 (the bridge\'s) or 576 to 65520',
                      anyOf=[{'enum': [1]}, {'minimum': 576, 'maximum': 65520}]),
        'net_rate': _s('number', 'MB/s', minimum=0),
        'net_queues': _s('integer', 'packet queues, VirtIO only', minimum=1, maximum=64),
        'net_disconnect': _flag('link_down=1'),
    })
    return {'type': 'object', 'properties': props}


def ct_body():
    from pegaprox.core.manager import CT_MOUNT_OPTIONS, CT_ROOTFS_MOUNT_OPTIONS
    acl = {'description': 'ACLs: 1 on, 0 off, empty the default', 'enum': ['', '1', '0', True, False, 1, 0]}

    def volume(prefix, options, mount_point):
        out = {
            f'{prefix}quota': _flag('quota=1; needs a privileged container on a storage other than ZFS'),
            f'{prefix}acl': acl,
            f'{prefix}mountoptions': {'type': 'array', 'description': 'mount options',
                                      'items': {'enum': list(options)}},
            f'{prefix}replicate': _flag('false: replicate=0'),
        }
        if mount_point:
            out['ro'] = _flag('read-only')
        return out
    mp = {
        'storage': _s('string', "a storage with 'rootdir' content, default the root disk's"),
        'size': {'description': 'GiB (default 8)', 'type': ['number', 'string']},
        'path': _s('string', 'absolute path in the container, unique (default /mnt/data<N>)'),
        'backup': _flag('in backups (default true)'),
        'idmap': _s('string', "'passthrough' or u:1000:1000:1;g:1000:1000:1 (pve-container 6.1.6)"),
        'keepattrs': _flag('keepattrs=1 (pve-container 6.1.2)'),
        **volume('', CT_MOUNT_OPTIONS, True),
    }
    props = dict(_general())
    props.update({
        'hostname': _s('string', 'a DNS name; empty: ct-<id>'),
        'name': _s('string', 'the hostname where hostname is missing (the client portal sends it so)'),
        'template': _s('string', 'storage:vztmpl/name of the template'),
        # MK Dec 2026 - an empty password counts as none (ct_root_credentials), so it does not
        # stand in the way of a key; one that is set has 5 characters at least and no NUL
        'password': _s('string', 'root password, 5 characters at least, empty for none; it or a key is needed',
                       anyOf=[{'maxLength': 0}, {'minLength': 5, 'pattern': '^[^\\u0000]*$'}]),
        'ssh_public_keys': _s('string', 'one OpenSSH public key a line, 64 KiB at most'),
        'ssh_key': _s('string', 'ssh_public_keys by its older name; the first that holds a key counts'),
        # not a switch like the others: only false, 0 and '0' make it privileged
        'unprivileged': _s('boolean', "default true; always sent; false, 0 or '0' make a privileged container"),
        'nesting': _flag('nesting=1'),
        'keyctl': _flag('keyctl=1; root@pam only'),
        'fuse': _flag('fuse=1; root@pam only'),
        'mknod': _flag('mknod=1; root@pam only'),
        'mount': _s('string', 'file systems like nfs;cifs; root@pam only'),
        'memory': _s('integer', 'MiB (default 512)', minimum=16),
        'swap': _s('integer', 'MiB (default 512)', minimum=0),
        'cores': _s('integer', 'default 1', minimum=1),
        'cpulimit': _s('number', '0 to 8192, two decimals; 0 none', minimum=0, maximum=8192),
        'cpuunits': _s('integer', 'CPU weight, 100 the default', minimum=1, maximum=10000),
        'storage': _s('string', "the root disk's storage, one with 'rootdir' content"),
        'disk_size': {'description': 'GiB of the root disk (default 8)', 'type': ['number', 'string']},
        **volume('rootfs_', CT_ROOTFS_MOUNT_OPTIONS, False),
        'additional_disks': {'type': 'array', 'description': 'mount points mp0, mp1, ...',
                             'items': {'type': 'object', 'properties': mp}},
        'net_name': _s('string', 'device name in the container (default eth0)', pattern='^[A-Za-z0-9_.-]{1,15}$'),
        'net_bridge': _s('string', 'bridge or VNet (default vmbr0)'),
        'net_ip_type': _s('string', 'IPv4: dhcp (default), static, manual', enum=['dhcp', 'static', 'manual']),
        'net_ip': _s('string', 'IPv4/CIDR with static'),
        'net_gw': _s('string', 'IPv4 gateway with static'),
        'net_ip6_type': _s('string', 'IPv6: dhcp (default), slaac, static (empty address: unconfigured), manual',
                           enum=['dhcp', 'slaac', 'static', 'manual']),
        'net_ip6': _s('string', 'IPv6/CIDR with static'),
        'net_gw6': _s('string', 'IPv6 gateway with static'),
        'net_tag': _s('integer', 'VLAN tag', minimum=1, maximum=4094),
        'net_firewall': _flag('firewall=1'),
        'net_disconnected': _flag('link_down=1'),
        'net_macaddr': _s('string', 'a unicast MAC address, not all zero'),
        'net_mtu': _s('integer', 'MTU', minimum=64, maximum=65535),
        'net_rate': _s('number', 'MB/s', minimum=0),
        'net_host_managed': _flag('host-managed=1 (pve-container 6.0.15; no SLAAC)'),
        'dns_domain': _s('string', 'DNS names, separated by spaces'),
        'dns_servers': _s('string', 'IP addresses, separated by spaces'),
    })
    # a template, and a root password or an SSH key to get in with (ct_root_credentials): a field
    # that is there counts only with something in it, a key only with more than blanks
    return {'type': 'object', 'properties': props, 'required': ['template'],
            'anyOf': copy.deepcopy(CT_CREDENTIAL)}


CT_CREDENTIAL = [
    {'required': ['password'], 'properties': {'password': {'minLength': 1}}},
    {'required': ['ssh_public_keys'], 'properties': {'ssh_public_keys': {'pattern': '\\S'}}},
    {'required': ['ssh_key'], 'properties': {'ssh_key': {'pattern': '\\S'}}},
]


def _body(schema):
    return {'required': True, 'content': {'application/json': {'schema': schema}}}


def parts():
    """{(openapi path, method): part} of every route described here."""
    out = {}
    for kind, body in (('qemu', vm_body), ('lxc', ct_body)):
        what = 'VM' if kind == 'qemu' else 'container'
        out[(f'{NODE}/{kind}', 'post')] = {
            'requestBody': _body(body()),
            'responses': {
                '200': f'{{success, vmid, task, warnings?}}: the {what} is being created; a failed HA add '
                       'after it comes back in warnings',
                '400': _INVALID_400,
                '403': _REFUSED_403,
                '404': 'Cluster not found',
                '409': _CONFLICT_409,
                '502': 'code PVE_ROOT_LOGIN_FAILED: the root@pam login for what only root@pam may set failed',
                '503': _NO_PICK_503,
            },
        }
        out[(f'{NODE}/{kind}/preview', 'post')] = {
            'requestBody': _body(body()),
            'responses': {
                '200': '{params, hidden, ha: {how, group}, root: {needed, via}, quota: {ok, enforce, violations} '
                       'or null, warnings}: params are the parameters the create would send to Proxmox VE, '
                       "with '***' for every key listed in hidden",
                '400': _INVALID_400 + '; a VM ID the cluster has (field vmid)',
                '403': _REFUSED_403,
                '404': 'Cluster not found',
                '409': _CONFLICT_409,
                '503': _NO_PICK_503,
            },
        }
    out[(f'{NODE}/nextid', 'get')] = {
        'query': [{'name': 'vmid', 'required': False, 'schema': {'type': 'integer', 'minimum': 100,
                                                                    'maximum': 999999999},
                   'description': 'check this ID instead: {vmid, free, in_range, range, reason}'}],
        'responses': {
            '200': '{vmid, range}: the next free ID, inside the tenant range [start, end] where the caller '
                   'has one (range null otherwise); with vmid {vmid, free (null: PVE gave no answer), '
                   'in_range, range, reason}',
            '400': 'vmid is no whole number from 100 to 999999999, or Proxmox VE gave no next ID',
            '403': 'Insufficient permissions; with vmid, the caller does not reach the whole cluster',
            '404': 'Cluster not found',
            '409': '{error, range}: no free ID in the tenant range',
            '503': 'The tenant table or the guests of the cluster could not be read',
        },
    }
    out[('/api/clusters/{cluster_id}/pools', 'get')] = {
        'query': [{'name': 'members', 'required': False, 'schema': {'type': 'string', 'enum': ['0']},
                   'description': '0: poolid and comment only, no member request per pool'}],
    }
    return out
