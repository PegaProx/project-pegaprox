"""Answers that come back late, for another cluster, node, guest or limit, land nowhere in the web UI,
and what an admin has to read or acknowledge stays tied to what was shown.

Source checks of web/src, and the pure parts run with node:
- the guest permissions of one guest are read again for another guest or account, not on every render
  (cr_vm.js);
- the classic create dialog drops the storage list of a node left meanwhile (create_modals.js);
- the ESXi hosts and the refusal of a linked site are dropped when the cluster changed (storage.js);
- a site recovery delete that got no answer says so and only a closed prompt is quiet, and the yes for
  diverged guests names them (dashboard.js);
- the HA status keeps a status that came after a newer failure, and the VIP baseline moves only to what
  a save sent (settings_modal.js);
- the profile-created screen says what a bond or VLAN needs of the ISO (settings_modal.js);
- the snapshot warning stays until it is closed and speaks the page's language when coded;
- a clone storage picked while the fast clone check was out stays picked, and a node named like a
  property of Object is no refused migration target (vm_modals.js);
- the narrow three-column rule of the OCFS2 tiles names the container root, and so outweighs their
  default rule, which comes after it (index.html.original).
What runs in the browser or in node has tests of its own: the newest read of the guest menu
(test_guest_permissions_take_only_the_newest_read_ui.py), the site recovery roles per cluster
(test_sr_roles_stay_with_the_cluster_they_were_read_for_ui.py), Show older and the fast clone follower
(test_dashboard_late_answers_say_nothing_over_newer_ones_ui.py), the ticket of the polling console
(test_vnc_poll_console_answers_with_its_own_ticket_ui.py) and the reviewed VIP warnings
(test_ha_vip_ticks_go_with_the_member_they_were_given_for_ui.py).
MK Dec 2026
"""
import json
import os
import re
import shutil
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as f:
        return f.read()


def _fn(src, head, end):
    a = src.index(head)
    return src[a:src.index(end, a)]


def _node(code):
    if not shutil.which('node'):
        pytest.skip('needs node')
    run = subprocess.run(['node', '-'], input=code, capture_output=True, text=True, timeout=60)
    assert run.returncode == 0, run.stderr[-2000:]
    return json.loads(run.stdout)


# --- guests and clusters ------------------------------------------------------------------------

def test_the_permissions_of_a_guest_are_read_again_for_another_guest_not_for_a_render():
    hook = _fn(_read('web', 'src', 'cr_vm.js'), 'function useCrVmGuestPerms(', '\n        }\n')
    # the caller's fetcher is new on every render: it is kept in a ref, not a dependency
    assert 'fetcher.current = authFetch;' in hook
    assert '}, [has, clusterId, vmid, kind, who]);' in hook
    assert 'authFetch, clusterId' not in hook.split('useEffect(')[1].split('return got;')[0].split('}, [')[1]


def test_the_classic_create_dialog_drops_the_storage_list_of_a_node_left_meanwhile():
    fetch = _fn(_read('web', 'src', 'create_modals.js'), 'const fetchStorageList = async () => {', '\n            };\n')
    assert 'const my = ++storageSeq.current;' in fetch
    assert fetch.count('if (my !== storageSeq.current) return;') == 2
    assert fetch.index('if (my !== storageSeq.current) return;') < fetch.index('setStorageList(list);')
    assert 'if (my === storageSeq.current) setStorageLoaded(true);' in fetch


def test_the_esxi_refusal_and_hosts_belong_to_their_cluster():
    src = _read('web', 'src', 'storage.js')
    reset = _fn(src, 'activeClusterIdRef.current = clusterId;', '}, [clusterId]);')
    assert "setEsxiRefused('');" in reset
    fetch = _fn(src, 'const fetchEsxiHosts = async () => {', 'const connectEsxiHost = async')
    assert 'const cid = clusterId;' in fetch
    assert fetch.count('if (activeClusterIdRef.current !== cid) return;') == 4
    assert fetch.index('if (activeClusterIdRef.current !== cid) return;') < fetch.index('setEsxiHosts(hosts);')
    refused = fetch[fetch.index('} else if (r) {'):]
    assert refused.index('if (activeClusterIdRef.current !== cid) return;') < refused.index('setEsxiRefused(')


def _esxi_hosts_run(answer, switch_at):
    """fetchEsxiHosts of the Corporate Redesigned storage view in node, with a cluster switch at
    one point of the read: 'never', 'while the why is read' or 'while the request is out'.
    Returns the host errors it set."""
    fetch = _fn(_read('web', 'src', 'storage.js'), 'const fetchEsxiHosts = async () => {', 'const connectEsxiHost = async')
    return _node(f"""
const out = [];
const activeClusterIdRef = {{ current: 'c1' }};
const clusterId = 'c1', API_URL = '/api', isCorpRedesigned = true;
const t = (k) => k;
const setEsxiHosts = () => out.push('hosts'), setEsxiRefused = () => {{}};
const setCrEsxiErr = (f) => out.push(f({{ hosts: '', vms: '' }}).hosts);
const crReadWhy = async () => {{ if ({json.dumps(switch_at)} === 'why') activeClusterIdRef.current = 'c2'; return 'refused by c1'; }};
const authFetch = async () => {{
    if ({json.dumps(switch_at)} === 'request') {{ activeClusterIdRef.current = 'c2'; throw new Error('gone'); }}
    return {json.dumps(answer)} === 'ok' ? {{ ok: true, json: async () => [] }} : {{ ok: false, status: 403 }};
}};
console.error = () => {{}};
{fetch}
fetchEsxiHosts().then(() => process.stdout.write(JSON.stringify(out)));
""")


def test_an_esxi_host_error_of_the_cluster_before_is_not_shown_for_the_next():
    # LW Dec 2026 - the refusal and a failed read of the hosts landed after a switch, on the next
    # cluster: the hosts themselves were already dropped
    assert _esxi_hosts_run('refused', 'never') == ['refused by c1']
    assert _esxi_hosts_run('refused', 'why') == []
    assert _esxi_hosts_run('ok', 'request') == []


def test_a_delete_without_an_answer_is_reported_and_only_a_closed_prompt_is_quiet():
    dash = _read('web', 'src', 'dashboard.js')
    forced = _fn(dash, 'const srForced = async (r, url) => {', '\n            };\n')
    assert 'if (!name) return SR_CANCELLED;' in forced and 'return null' not in forced
    assert "const SR_CANCELLED = 'cancelled';" in dash
    for handler in ('const handleDeletePlan = async', 'const handleRemoveVm = async'):
        body = _fn(dash, handler, '\n            };\n')
        assert 'if (r === SR_CANCELLED) return;' in body and 'if (r === null) return;' not in body
        # a null answer falls through to the failure toast
        assert "addToast(e.error ||" in body


def test_the_yes_for_diverged_guests_names_them_and_another_one_asks_again():
    dlg = _fn(_read('web', 'src', 'dashboard.js'), 'function SrConfirmDialog(', 'const title = action ===')
    assert 'body.accept_diverged_vmids = diverged.map(v => v.vmid);' in dlg
    assert "const divergedKey = diverged.map(v => v.vmid).join(',');" in dlg
    assert 'useEffect(() => { setAckDiverged(false); }, [divergedKey]);' in dlg


def test_the_ocfs2_switches_take_only_the_newest_read_and_stay_still_while_one_is_out():
    src = _read('web', 'src', 'settings_modal.js')
    block = _fn(src, 'function Ocfs2SwitchesSection(', '// PegaProx - Settings Modal')
    load = _fn(block, 'const load = useCallback(async (keep) => {', '}, [getAuthHeaders, t]);')
    assert 'const my = ++seq.current;' in load and 'setLoading(true);' in load
    assert load.index('if (my !== seq.current) return;') < load.index('setRead(got);')
    # a Retry clicked twice, or a refresh, does not take a draft away: what was turned is laid over it
    assert "setDraft(keep && typeof keep === 'object' ? { ...got, ...keep } : got);" in load
    assert 'const locked = haStandby || saving || loading || stale;' in block
    assert 'disabled={locked}' in block


# --- HA and settings ----------------------------------------------------------------------------

def test_a_status_that_left_before_a_newer_failure_is_still_shown():
    src = _read('web', 'src', 'settings_modal.js')
    load = _fn(src, 'const failedSeq = useRef(0);', 'useEffect(() => { load(); }, []);')
    fail = load[:load.index('const data = await r.json();')]
    assert 'failedSeq.current = seq;' in fail and 'shownSeq.current = seq;' not in fail
    assert 'if (seq > failedSeq.current) setLoadError(\'\');' in load


def test_the_vip_baseline_moves_only_to_what_the_save_sent():
    src = _read('web', 'src', 'settings_modal.js')
    took = _fn(src, 'function haVipTook(vip, payload) {', '\n        }\n') + '\n        }\n'
    cfg = {'enabled': True, 'v4': '192.0.2.10', 'v6': '', 'hostname': 'pp.example', 'announce_s': 60}
    sent = dict(cfg, interfaces={'a' * 32: 'ens18'})
    got = _node(took + 'process.stdout.write(JSON.stringify([' + ','.join([
        'haVipTook(%s, %s)' % (json.dumps({'config': cfg, 'interfaces': {'a' * 32: 'ens18'}}), json.dumps(sent)),
        # another admin's address, interface or switch right after: not this save's state
        'haVipTook(%s, %s)' % (json.dumps({'config': dict(cfg, v4='192.0.2.11'), 'interfaces': {'a' * 32: 'ens18'}}), json.dumps(sent)),
        'haVipTook(%s, %s)' % (json.dumps({'config': cfg, 'interfaces': {'a' * 32: 'ens19'}}), json.dumps(sent)),
        'haVipTook(%s, %s)' % (json.dumps({'config': dict(cfg, enabled=False), 'interfaces': {'a' * 32: 'ens18'}}), json.dumps(sent)),
        'haVipTook(%s, %s)' % (json.dumps({'config': None}), json.dumps(sent)),
    ]) + ']));')
    assert got == [True, False, False, False, False]
    send = _fn(src, 'const send = async (dry) => {', 'load();\n                    return;')
    assert 'if (seen.current && now && form0 === opened.current && haVipTook(now, payload)) {' in send


def test_the_profile_created_screen_says_what_a_bond_or_vlan_needs_of_the_iso():
    src = _read('web', 'src', 'settings_modal.js')
    box = _fn(src, 'function AutoInstallTokenBox({ t, reveal, onCopied, onDismiss, isoNote }) {', '\n        }\n')
    # the requirement stands where the hint for older ISO tools (token in access logs) would
    assert box.index('{isoNote') < box.index("t('autoInstallOldIsoHint')")
    assert '? <div className="text-[11px] text-yellow-300 mt-1" data-ai-iso-note="">{isoNote}</div>' in box
    assert "isoNote={bondVlan(draft) ? t('autoInstallBondVlanIso') : ''} />" in src


# --- the snapshot warning -----------------------------------------------------------------------

def test_the_snapshot_warning_stays_until_it_is_closed():
    ui = _read('web', 'src', 'ui.js')
    toast = _fn(ui, "function Toast({ message, type = 'success', onClose, sticky = false }) {", '\n        }\n')
    assert 'if (sticky) return undefined;' in toast and 'data-toast-close' in toast
    dash = _read('web', 'src', 'dashboard.js')
    add = _fn(dash, "const addToast = (message, type = 'success', typeAfterDetail) => {", '\n            };\n')
    assert 'if (sticky) return;' in add and add.index('if (sticky) return;') < add.index('setTimeout(')
    assert 'sticky: toast.sticky' in dash
    for path in (('web', 'src', 'vm_config.js'), ('web', 'src', 'vm_modals.js'), ('web', 'src', 'dashboard.js')):
        src = _read(*path)
        assert "{ type: 'warning', sticky: true }" in src, path
        assert "done.warning, 'warning'" not in src and "body.warning, 'warning'" not in src, path


def test_a_coded_snapshot_warning_speaks_the_language_of_the_page():
    src = _read('web', 'src', 'vm_config.js')
    fn = _fn(src, 'function snapshotWarningText(done, t) {', '\n        }\n') + '\n        }\n'
    t = "const t = (k) => ({ ocfs2SnapshotInQcow2: 'VM {vmid} auf {storages}' })[k] || k;\n"
    got = _node(t + fn + 'process.stdout.write(JSON.stringify([' + ','.join([
        "snapshotWarningText({ warning: 'english', warning_code: 'ocfs2_snapshot_in_qcow2', warning_params: { vmid: 101, storages: ['san-a', 'san-b'] } }, t)",
        "snapshotWarningText({ warning: 'english only' }, t)",
        "snapshotWarningText({ warning_code: 'ocfs2_snapshot_in_qcow2', warning_params: { vmid: 1, storages: [] }, warning: 'fallback' }, t)",
        'snapshotWarningText(null, t)',
    ]) + ']));')
    assert got == ['VM 101 auf san-a, san-b', 'english only', 'fallback', '']


# --- clone and migrate --------------------------------------------------------------------------

def test_a_clone_storage_picked_while_the_check_was_out_stays_picked():
    src = _read('web', 'src', 'vm_modals.js')
    clone = _fn(src, 'function CloneVmModal(', 'const noDatastores = ')
    assert 'if (fastCloneOffer(d).offer && !storagePicked.current) {' in clone
    pick = _fn(clone, 'const pickStorage = (name) => {', '};')
    assert 'storagePicked.current = true;' in pick


def test_a_node_named_like_a_property_of_object_is_no_refused_target():
    src = _read('web', 'src', 'vm_modals.js')
    line = src[src.index('const idRefused = '):]
    line = line[:line.index(';\n')]
    assert 'Object.prototype.hasOwnProperty.call(snapCheck.refused_targets, targetNode)' in line
    expr = line[len('const idRefused = '):]
    got = _node('const targetNode = "constructor"; const snapCheck = { refused_targets: {} };\n'
                'const a = ' + expr + ';\n'
                'const b = (() => { const targetNode = "pve2"; const snapCheck = { refused_targets: { pve2: { version: "9.2" } } }; return ' + expr + '; })();\n'
                'process.stdout.write(JSON.stringify([a, b]));')
    assert got == [None, {'version': '9.2'}]


# --- the OCFS2 tiles ----------------------------------------------------------------------------

def test_the_three_column_tile_rule_outweighs_the_default_one():
    css = _read('web', 'index.html.original')
    pre = 'body[data-layout="corporate"][data-corp-variant="redesigned"] '
    css.index(pre + '.cr-oc-tiles { grid-template-columns: repeat(auto-fit, minmax(128px, 1fr)); }')
    # a container query adds no specificity: the narrow rule names the container root too, so it wins
    # over the default rule that comes after it
    assert '@container cr-oc (max-width: 779px) { ' + pre + '.cr-oc .cr-oc-tiles { grid-template-columns: repeat(3, minmax(0, 1fr)); } }' in css
    assert len(re.findall(r'\.cr-oc-tiles \{ grid-template-columns', css)) == 2
