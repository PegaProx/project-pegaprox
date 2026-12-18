"""The client portal page: answers of an earlier session, the search, and a CD that is no ISO.

  - a guest list or the create options that come in after a logout, or after another account
    signed in on the same page, are dropped: the next account never sees the guests, the
    quota or the usage of the one before. An answer of the session that asked still lands.
  - the search finds a guest by every address the page shows of it, the IPv6 ones of its
    details included.
  - a CD drive that holds a disc of the node or a volume that is no ISO has no name to show,
    and the page still says something is in it and offers the eject.

Runs the REAL functions out of portal.html under node, with stand-ins for what they call.
MK Dec 2026
"""
import json
import pathlib
import re
import shutil
import subprocess

import pytest

_HTML = pathlib.Path(__file__).resolve().parent.parent / 'plugins' / 'client_portal' / 'portal.html'

pytestmark = pytest.mark.skipif(shutil.which('node') is None, reason='node not installed')


def _src():
    return _HTML.read_text(encoding='utf-8')


def _fn(name):
    """A top-level function of the page, from its first line to its closing brace."""
    m = re.search(r'^(?:async )?function ' + name + r'\(.*?^\}$', _src(), re.M | re.S)
    assert m, f'{name} is no longer where this test looks for it'
    return m.group(0)


def _const(name):
    m = re.search(r'^const ' + name + r'\s*=.*;$', _src(), re.M)
    assert m, f'{name} is no longer where this test looks for it'
    return m.group(0)


def _node(script):
    out = subprocess.run(['node', '-e', script], capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout.strip().splitlines()[-1])


# --- answers of an earlier session -------------------------------------------------------------

_SESSION = r'''
let S = {sid: 'A', vms: [], details: {}, snaps: {}, rrd: {}, quota: null, usage: null, loading: false,
         sel: null, cfg: {}, ctOpts: null, vmOpts: null, destroyOpts: null};
const P = '/p';
const render = () => {};
const curVm = () => null;
const keyOf = (v) => v.cluster_id + '/' + v.vmid;
let gate = null;
const pending = [];
function api(url) {
  return new Promise((done) => pending.push(() => done({ok: true, json: async () => ANSWERS[url.slice(3)]})));
}
const ANSWERS = {
  'my-vms': {vms: [{cluster_id: 'c', vmid: 100, name: 'a-web', status: 'running'}],
             quota: {vms: 5}, usage: {vms: 1}},
  'config': {portal_title: 'A'},
  'ct/create-options': {enabled: true, quota: {vms: 5}, usage: {vms: 1}},
  'vm/create-options': {enabled: true, quota: {vms: 5}, usage: {vms: 1}},
  'vm/destroy-options': {enabled: true},
};
async function drain() { while (pending.length) { pending.shift()(); await new Promise((r) => setTimeout(r, 0)); } }
'''


def _session(body):
    return _node(_SESSION + _fn('loadCfg') + '\n' + _fn('loadVMs') + '\n(async () => {' + body + '})();')


def test_a_guest_list_of_the_account_before_does_not_reach_the_next_one():
    got = _session('''
        const asked = loadVMs();
        // signed out and B signed in while A's list was on its way
        S.sid = 'B'; S.vms = [{cluster_id: 'c', vmid: 200, name: 'b-db', status: 'stopped'}];
        S.quota = {vms: 2}; S.usage = {vms: 0}; S.loading = false;
        await drain(); await asked;
        console.log(JSON.stringify({vms: S.vms.map((v) => v.vmid), quota: S.quota, usage: S.usage}));
    ''')
    assert got == {'vms': [200], 'quota': {'vms': 2}, 'usage': {'vms': 0}}, got


def test_the_create_options_of_the_account_before_do_not_reach_the_next_one():
    got = _session('''
        const asked = loadCfg();
        await new Promise((r) => setTimeout(r, 0));
        S.sid = 'B';
        await drain(); await asked;
        console.log(JSON.stringify({ct: S.ctOpts, vm: S.vmOpts, destroy: S.destroyOpts}));
    ''')
    assert got == {'ct': None, 'vm': None, 'destroy': None}, got


def test_the_answers_of_the_session_that_asked_still_land():
    got = _session('''
        const lists = loadVMs(); await drain(); await lists;
        const opts = loadCfg(); await drain(); await opts;
        console.log(JSON.stringify({vms: S.vms.map((v) => v.vmid), quota: S.quota, loading: S.loading,
                                    vm: !!S.vmOpts, title: S.cfg.portal_title}));
    ''')
    assert got == {'vms': [100], 'quota': {'vms': 5}, 'loading': False, 'vm': True, 'title': 'A'}, got


def test_a_logout_frees_the_sign_in_button_and_forgets_the_create_options():
    """The list still on its way is dropped and does not end the loading itself any more."""
    logout = _fn('logout')
    teardown = re.search(r'\.then\(function\(\)\{(.*)\}\);\n\}$', logout, re.S)
    assert teardown, 'the teardown of logout is no longer where this test looks for it'
    body = teardown.group(1)
    assert 'S.loading=false' in body.replace(' ', '')
    for key in ('S.ctOpts=null', 'S.vmOpts=null', 'S.destroyOpts=null'):
        assert key in body.replace(' ', ''), key


# --- the search ---------------------------------------------------------------------------------

def test_the_search_finds_a_guest_by_an_ipv6_address_of_its_details():
    script = ('const IPV4=' + _const('IPV4').split('=', 1)[1] + '\nconst IPV6=' + _const('IPV6').split('=', 1)[1]
              + '\n' + _const('keyOf') + '\n' + _fn('ipsOf') + '\n' + _fn('getFilteredVMs') + r'''
        const S = {filterStatus: 'all', searchQuery: '',
                   vms: [{cluster_id: 'c', vmid: 100, name: 'web', status: 'running', ips: ['203.0.113.10']},
                         {cluster_id: 'c', vmid: 101, name: 'mail', status: 'running', ips: ['203.0.113.11']}],
                   details: {'c/100': {data: {ipv4: ['203.0.113.10'], ipv6: ['2001:db8::10/64']}}}};
        const found = (q) => { S.searchQuery = q; return getFilteredVMs().map((v) => v.vmid); };
        console.log(JSON.stringify([found('2001:db8::10'), found('2001:DB8'), found('203.0.113.11'), found('mail')]));
    ''')
    assert _node(script) == [[100], [100], [101], [101]]


# --- a CD that is no ISO -----------------------------------------------------------------------

_CD = r'''
const S = {cfg: {allow_iso_mount: true}, isos: {all: {data: []}}, details: {}};
const IC = {disc: ''};
const esc = (s) => String(s == null ? '' : s);
const jsArg = (v) => JSON.stringify(String(v));
const mayGuest = () => true;
const diskItems = () => '';
const failLine = () => '';
const skelItem = () => '';
const renderIsoList = () => '';
const modalHead = (t) => t;
const keyOf = (v) => v.cluster_id + '/' + v.vmid;
'''
_VM = {'cluster_id': 'c', 'vmid': 100, 'type': 'qemu', 'name': 'web'}


def _cd(details):
    script = (_CD + _const('isoName') + '\n' + _fn('renderDisksTab') + '\n' + _fn('renderIsoModal') + '\n'
              + 'const v = ' + json.dumps(_VM) + ', d = ' + json.dumps(details) + ';\n'
              + "S.details['c/100'] = {data: d}; S.modal = {vm: v, isos: []};\n"
              + 'console.log(JSON.stringify({tab: renderDisksTab(v, {data: d}), modal: renderIsoModal()}));')
    return _node(script)


def test_a_disc_that_is_no_iso_can_be_ejected_and_is_not_called_empty():
    got = _cd({'cdrom': None, 'cdrom_drive': 'ide2', 'cdrom_media': True})
    assert 'Eject' in got['tab'] and 'pUnmountIso("c",100,"ide2")' in got['tab'], got['tab']
    assert 'The drive is empty' not in got['tab'] and 'no ISO' in got['tab'], got['tab']
    assert 'Eject' in got['modal'] and 'no ISO' in got['modal'], got['modal']


def test_an_iso_shows_its_name_and_an_empty_drive_offers_no_eject():
    named = _cd({'cdrom': 'local:iso/rescue.iso', 'cdrom_drive': 'ide2', 'cdrom_media': True})
    assert 'rescue.iso' in named['tab'] and 'Eject' in named['tab']
    empty = _cd({'cdrom': None, 'cdrom_drive': None, 'cdrom_media': False})
    assert 'The drive is empty' in empty['tab'] and 'Eject' not in empty['tab'] and 'Eject' not in empty['modal']
