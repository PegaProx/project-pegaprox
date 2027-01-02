"""A VM create on an XCP-ng pool that answers with a failure leaves no VM on the pool.

create_vm cloned and provisioned the template, then read vcpus and memory of the body: a memory
of 1.5 raised int() with the clone already made, and the answer was a 400. The route takes a
failed create for one that made nothing: no vm.create audit entry, the quota hold given back,
and the VM, with its 64 vCPUs, showed up at the next inventory read. The ISO/PXE way did the
same and had made the new disk as well by the time an unknown iso_uuid raised.

The sizes are read before the clone now (1.5 is 1.5 GiB, as a number of GiB below 4096 always
was), a later step that fails takes the clone and its disks back, and what the pool refuses to
remove is audited as vm.create_failed.
"""
import logging

import pytest

CID = 'xcp_1'
NULL = 'OpaqueRef:NULL'


class _Ns:
    def __init__(self, pool, name):
        self._pool, self._name = pool, name

    def __getattr__(self, method):
        if self._name == 'Async':
            return _Ns(self._pool, f'Async.{method}')
        return lambda *a: self._pool.call(f'{self._name}.{method}', *a)


class _Pool:
    """The part of XAPI a create uses: VMs, the VBDs they have and the VDIs those point at.
    An Async call is a task that is over once asked about, with the plain call's answer."""

    def __init__(self, fail=()):
        self.vms = {'tpl': {'uuid': 'tpl-uuid', 'name_label': 'debian', 'is_a_template': True},
                    'builtin': {'uuid': 'b-uuid', 'name_label': 'Other install media', 'is_a_template': True}}
        self.vbds, self.vdis, self.calls, self.fail = {}, {'iso': 'iso-uuid'}, [], set(fail)
        self.tasks = []

    def __getattr__(self, name):
        return _Ns(self, name)

    def call(self, method, *a):
        if method.startswith('Async.'):
            try:
                self.tasks.append(('success', f'<value>{self.call(method[6:], *a)}</value>'))
            except RuntimeError as e:
                self.tasks.append(('failure', [str(e)]))
            return f'task{len(self.tasks) - 1}'
        self.calls.append(method)
        if method in self.fail:
            raise RuntimeError(f'{method} refused')
        answer = getattr(type(self), method.replace('.', '_'), None)
        return answer(self, *a) if answer else ''

    def task_get_status(self, ref):
        return self.tasks[int(ref[4:])][0]

    def task_get_result(self, ref):
        return self.tasks[int(ref[4:])][1]

    def task_get_error_info(self, ref):
        return self.tasks[int(ref[4:])][1]

    def VM_get_by_uuid(self, uuid):
        return next(r for r, v in self.vms.items() if v['uuid'] == uuid)

    def VM_get_by_name_label(self, name):
        return [r for r, v in self.vms.items() if v['name_label'] == name]

    def VM_get_is_a_template(self, ref):
        return self.vms[ref]['is_a_template']

    def VM_get_all(self):
        return list(self.vms)

    def VM_get_record(self, ref):
        return self.vms[ref]

    def VM_get_uuid(self, ref):
        return self.vms[ref]['uuid']

    def VM_clone(self, ref, name):
        self.vms['new'] = dict(self.vms[ref], name_label=name, uuid='new-uuid')
        return 'new'

    def VM_provision(self, ref):
        self.vms[ref]['is_a_template'] = False
        self.vdis['disk0'] = 'disk0-uuid'
        self.vbds['vbd0'] = {'VM': ref, 'VDI': 'disk0', 'type': 'Disk'}

    def VM_get_VBDs(self, ref):
        return [r for r, v in self.vbds.items() if v['VM'] == ref]

    def VM_get_VIFs(self, ref):
        return []

    def VM_destroy(self, ref):
        del self.vms[ref]
        self.vbds = {r: v for r, v in self.vbds.items() if v['VM'] != ref}

    def VBD_get_record(self, ref):
        return self.vbds[ref]

    def VBD_create(self, rec):
        self.vbds[f'vbd{len(self.vbds)}'] = rec

    def VDI_create(self, rec):
        self.vdis['scratch'] = 'scratch-uuid'
        return 'scratch'

    def VDI_get_by_uuid(self, uuid):
        return next(r for r, u in self.vdis.items() if u == uuid)

    def VDI_destroy(self, ref):
        del self.vdis[ref]

    def SR_get_all(self):
        return ['sr']

    def SR_get_type(self, ref):
        return 'lvm'

    def network_get_by_uuid(self, uuid):
        return 'net'


def _xcp(pool):
    from pegaprox.core.xcpng import XcpngManager
    m = object.__new__(XcpngManager)
    m.id, m.logger, m._cached_vms = CID, logging.getLogger('test.xcpng'), None
    m._api = lambda: pool
    return m


TEMPLATE = {'template': 'debian', 'name': 'ghost', 'vcpus': 64}
ISO = {'install_method': 'iso', 'name': 'ghost', 'vcpus': 64, 'iso_uuid': 'iso-uuid'}
GiB = 1024 ** 3


@pytest.mark.parametrize('body', [
    dict(TEMPLATE, memory='1x'), dict(TEMPLATE, memory='nan'), dict(TEMPLATE, memory='inf'),
    dict(TEMPLATE, vcpus='many'), dict(TEMPLATE, vcpus=[64]), dict(ISO, memory='1x'),
    dict(ISO, vcpus={'n': 64}), dict(ISO, disk_size='big'), dict(ISO, disk_size=None),
    dict(ISO, disk_size=0),
])
def test_a_value_that_is_no_number_is_refused_before_anything_is_made(body):
    pool = _Pool()
    r = _xcp(pool).create_vm('xcp1', body)
    assert r['success'] is False and 'vcpus must be a whole number' in r['error'], r
    assert 'VM.clone' not in pool.calls and 'new' not in pool.vms


@pytest.mark.parametrize('body', [dict(TEMPLATE, memory=1.5), dict(ISO, memory='1.5G', disk_size='8.5')])
def test_a_memory_of_one_and_a_half_is_one_and_a_half_gib(db, body):
    class _Limits(_Pool):
        def VM_set_memory_limits(self, ref, *values):
            self.limits = values

    pool = _Limits()
    r = _xcp(pool).create_vm('xcp1', body)
    assert r['success'] is True, r
    assert pool.limits == (str(int(1.5 * GiB)),) * 4


@pytest.mark.parametrize('body, failing', [
    (TEMPLATE, 'VM.provision'),
    (dict(TEMPLATE, memory='2G'), 'VM.set_memory_limits'),
    (dict(TEMPLATE, memory=1.5), 'VM.set_memory_limits'),
    (dict(TEMPLATE, network='net-uuid'), 'VIF.create'),
    (TEMPLATE, 'VM.get_uuid'),
    (ISO, 'VM.set_VCPUs_max'),
    (ISO, 'VBD.create'),                            # the new disk exists and hangs on no VBD
    (dict(ISO, iso_uuid='no-such-iso'), None),      # VDI.get_by_uuid has no such VDI
    (ISO, 'VM.set_HVM_boot_params'),                # the ISO is in the drive by then
])
def test_a_step_that_fails_after_the_clone_takes_the_vm_and_its_disks_back(db, body, failing):
    pool = _Pool(fail=[failing] if failing else [])
    x = _xcp(pool)
    x._cached_vms = ['an inventory without the clone']
    r = x.create_vm('xcp1', body)
    assert r['success'] is False and 'left_behind' not in r
    assert 'VM.clone' in pool.calls
    assert sorted(pool.vms) == ['builtin', 'tpl']
    assert pool.vdis == {'iso': 'iso-uuid'}         # no disk of it is left, the ISO was never its own
    assert not pool.vbds
    assert x._cached_vms is None


@pytest.mark.parametrize('body', [dict(TEMPLATE, memory='2G', network='net-uuid'), ISO])
def test_a_create_that_works_is_left_alone(db, body):
    pool = _Pool()
    r = _xcp(pool).create_vm('xcp1', body)
    assert r['success'] is True and r['uuid'] == 'new-uuid'
    assert pool.vms['new']['name_label'] == 'ghost'
    assert 'VM.destroy' not in pool.calls and 'VDI.destroy' not in pool.calls


def test_what_the_pool_will_not_take_back_is_named_in_the_answer():
    pool = _Pool(fail=['VM.set_VCPUs_max', 'VM.destroy'])
    r = _xcp(pool).create_vm('xcp1', TEMPLATE)
    assert r['success'] is False and r['left_behind'] == 'ghost'
    assert 'VM.set_VCPUs_max refused' in r['error'] and 'could not be removed' in r['error']


class TestRoute:
    def _post(self, api, seed, result):
        fake = api.make_fake_manager(CID, cluster_type='xcpng', create_vm=result)
        fake.is_connected = True
        api.set_manager(CID, fake)
        user = seed.user('acme', role='viewer', permissions=['vm.create', 'xapi.vm.create'])
        return api.as_user(user).post(f'/api/clusters/{CID}/nodes/xcp1/qemu', json={'name': 'ghost'})

    def _audit(self, db):
        return [tuple(r) for r in db.conn.execute(
            "SELECT user, action, details FROM audit_log WHERE action LIKE 'vm.create%'")]

    def test_a_failed_create_that_left_a_part_behind_is_audited(self, api, seed, db):
        r = self._post(api, seed, {'success': False, 'error': 'VM.set_VCPUs_max refused', 'left_behind': 'ghost'})
        assert r.status_code == 400
        (user, action, details), = self._audit(db)
        assert (user, action) == ('acme', 'vm.create_failed')
        assert 'ghost' in details and 'xcp1' in details and 'VM.set_VCPUs_max refused' in details

    def test_a_failed_create_that_left_nothing_is_not(self, api, seed, db):
        r = self._post(api, seed, {'success': False, 'error': 'Template not found: debian'})
        assert r.status_code == 400
        assert self._audit(db) == []
