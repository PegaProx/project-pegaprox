"""The OCFS2 dialogs of Corporate Redesigned (web/src/cr_ocfs2.js, cr_ocfs2_ops.js) keep what a save took
and what a read said.

The datastore options: a fill limit the first request saved is not sent again when only the heartbeat
preference failed, and a reclamation job the first request started is followed next to the error of
the part that was refused. The new domain: a heartbeat pick a read again no longer offers is named
and goes with one click. The guest disk timeouts: the guests left for later stay listed after a call
for the next batch, which only names those. The lock waits: an open dialog stays on the node of the
click. The support bundle: a collection that failed is shown as failed, not as running.

The component logic runs in node over the stand-in hooks of the OCFS2 panel tests. MK Dec 2026
"""
import pytest

from test_ocfs2_panel_reads_the_cache_and_plans_every_write_ui import JOB_ID, _fn
from test_ocfs2_panel_state_follows_the_latest_answer_ui import DATA, HB, HOOKS, _big, _head, _logic, _lun, _read, _run, _wizard
from test_ocfs2_panel_gives_each_datastore_its_options_and_finishes_what_stopped_ui import _options


@pytest.fixture(scope='module')
def mod():
    return _read('web', 'src', 'cr_ocfs2.js')


@pytest.fixture(scope='module')
def ops():
    return _read('web', 'src', 'cr_ocfs2_ops.js')


# --- the datastore options ---------------------------------------------------------------------

def test_a_retry_after_a_refused_preference_sends_the_preference_only(mod):
    got = _options(mod, """
    let v = render(CrOcStoreOptionsDialog, P(ON));
    v.setFill('92');
    v.setPref('exclude');
    v = render(CrOcStoreOptionsDialog, P(ON));
    let saving = v.save();
    await settle();
    await answer('/datastores/san-ds1/options', 200, { success: true, datastore: {} });
    await answer('/luns/', 500, { error: 'the LUN record is busy' });
    await saving;
    v = render(CrOcStoreOptionsDialog, P(ON));
    const after = { body: v.body, changed: v.changed, why: v.why };
    saving = v.save();
    await settle();
    await answer('/luns/', 200, { success: true, lun: {} });
    await saving;
    return { after, puts: puts(), closed };
""")
    # the fill limit is saved: it is not offered again, the preference is
    assert got['after'] == {'body': {}, 'changed': True, 'why': 'ocfs2DsOptionsHalf'}, got['after']
    puts = got['puts']
    assert len(puts) == 3, puts
    assert puts[0] == ['/api/clusters/c1/ocfs2/datastores/san-ds1/options', {'fill_limit': 92}]
    assert puts[1] == puts[2] == [f'/api/clusters/c1/ocfs2/luns/{DATA}', {'region_pref': 'exclude'}]
    assert got['closed'] == 1


def test_a_reclamation_job_is_followed_when_another_option_is_refused(mod):
    got = _options(mod, """
    let v = render(CrOcStoreOptionsDialog, P(ON));
    v.edit('space_reclaim', 'off');
    v.edit('preallocation', 'metadata');
    v = render(CrOcStoreOptionsDialog, P(ON));
    let saving = v.save();
    await settle();
    // the job started first, then the preallocation was refused: the answer carries both
    await answer('/options', 409, { error: 'metadata is refused here', job_id: '%(job)s', job: {} });
    await saving;
    v = render(CrOcStoreOptionsDialog, P(ON));
    const refused = { job: v.jobId, why: v.why, told };
    return { refused };
""" % {'job': JOB_ID})
    assert got['refused'] == {'job': JOB_ID, 'why': 'metadata is refused here', 'told': 1}


def test_a_reclamation_job_is_followed_when_the_preference_fails_after_it(mod):
    got = _options(mod, """
    let v = render(CrOcStoreOptionsDialog, P(ON));
    v.edit('space_reclaim', 'off');
    v.setPref('exclude');
    v = render(CrOcStoreOptionsDialog, P(ON));
    const saving = v.save();
    await settle();
    await answer('/options', 202, { success: true, job_id: '%(job)s', job: {} });
    await answer('/luns/', 500, { error: 'the LUN record is busy' });
    await saving;
    v = render(CrOcStoreOptionsDialog, P(ON));
    return { job: v.jobId, why: v.why, closed };
""" % {'job': JOB_ID})
    assert got == {'job': JOB_ID, 'why': 'ocfs2DsOptionsHalf', 'closed': 0}


def test_the_dialog_shows_the_job_and_the_error_side_by_side(mod):
    dlg = _fn(mod, 'CrOcStoreOptionsDialog')
    body = dlg[dlg.index('{jobId ? ('):]
    job = body[:body.index(') : (')]
    assert '<CrOcJob clusterId={clusterId} jobId={jobId}' in job and '{why && <CrNcState id="oc-ds-options" kind="error">{why}</CrNcState>}' in job


# --- the heartbeat picks of a new domain -------------------------------------------------------

def test_a_heartbeat_pick_a_read_again_no_longer_offers_is_named_and_dropped(mod):
    luns = [_big(DATA), _lun(HB[0]), _lun(HB[1]), _lun(HB[2])]
    got = _wizard(mod, """
    await toLuns();
    w.pickLun(DATA);
    w.setLunArray('array-c');
    again();
    w.toggleHb(HB[0], true);
    w.toggleHb(HB[1], true);
    w.labelHb(HB[0], 'array-a');
    w.labelHb(HB[1], 'array-b');
    again();
    const before = { hb: w.hb.map(h => h.wwid).sort(), gone: w.hbGone };
    // read again: HB[0] is gone, HB[1] is no longer eligible
    w.readLuns();
    await answer('/luns', 200, { luns: [LUNS[0], { ...LUNS[2], eligible: false }, LUNS[3]] });
    again();
    const gone = w.hbGone.slice().sort();
    w.dropGone();
    again();
    return { before, gone, after: { hb: w.hb.map(h => h.wwid), gone: w.hbGone } };
""", luns, more=('hbGone', 'dropGone', 'readLuns'))
    assert HB[0] in got['before']['hb'] and HB[1] in got['before']['hb'] and got['before']['gone'] == []
    assert got['gone'] == sorted([HB[0], HB[1]])
    assert HB[0] not in got['after']['hb'] and HB[1] not in got['after']['hb'] and got['after']['gone'] == []


def test_a_picked_heartbeat_lun_can_always_be_unticked(mod):
    wiz = _fn(mod, 'CrOcWizard')
    box = wiz[wiz.index('data-cr-oc-hb={l.wwid}'):wiz.index('onChange={e => toggleHb(l.wwid, e.target.checked)}')]
    # disabled only for a LUN not picked: one no longer eligible stays removable
    assert 'disabled={!hb.some(h => h.wwid === l.wwid) && (l.eligible !== true || l.wwid === lun || hb.length >= CR_OC_HB[1])}' in box


# --- the guest disk timeouts -------------------------------------------------------------------

def _timeouts(core, ops, scenario):
    pure = ops[ops.index('        const CR_OCS_TARGETS'):ops.index('        // --- the parts')]
    logic = _logic(ops, 'CrOcGuestTimeouts', '\n            if (d.managed !== true || !full || !can.timeouts) return null;',
                   ['check', 'read', 'pending'])
    return _run(HOOKS + _head(core) + pure + logic + """
const d = { domain: 'pp1', managed: true };
const GATE = { admin: true, live: true, write: true, domain: true };
const P = () => ({ clusterId: 'c1', d, gate: GATE, full: true, onChanged: () => {} });
const guest = (vmid) => ({ vmid, node: 'node1', name: 'g' + vmid, os: 'linux', disks: [{ dev: 'sda', seconds: 30 }], ok: false });
const over = (vmid) => ({ vmid, code: 'over_limit', reason: 'more than 50 running guests' });
const range = (a, n) => Array.from({ length: n }, (_, i) => a + i);
async function scenario() {
%s
}""" % scenario)


def test_the_guests_left_for_later_stay_after_a_call_for_the_next_batch(mod, ops):
    got = _timeouts(mod, ops, """
    let v = render(CrOcGuestTimeouts, P());
    v.read();
    // 151 running: 50 checked, 101 over the limit
    await answer('/guest-timeouts', 200, { recommended_s: 180, checked: range(1, 50).map(guest), unchecked: range(51, 101).map(over) });
    v = render(CrOcGuestTimeouts, P());
    const first = v.pending.length;
    v.read(v.pending.slice(0, 50));
    const url = asked[asked.length - 1].url;
    // the call names those 50 and lists nothing of the others; one of them ran out of time
    await answer('/guest-timeouts', 200, { recommended_s: 180, checked: range(51, 49).map(guest),
                                            unchecked: [{ vmid: 100, code: 'no_time', reason: 'no time was left for it' }] });
    v = render(CrOcGuestTimeouts, P());
    return { first, url, left: v.pending };
""")
    assert got['first'] == 101
    assert got['url'].endswith('&guests=' + ','.join(str(v) for v in range(51, 101)))
    # the 51 never asked, then the one that ran out of time
    assert got['left'] == list(range(101, 152)) + [100]


# --- the lock waits and the support bundle -----------------------------------------------------

def test_an_open_lock_dialog_stays_on_the_node_of_the_click(ops):
    cell = _fn(ops, 'CrOcLockCell')
    assert "onClick={() => setOpen(s.node)}" in cell
    assert '<CrOcLocksDialog clusterId={clusterId} storeid={ds.storeid} node={open}' in cell
    assert 'node={s.node}' not in cell


def test_a_failed_collection_is_shown_as_failed(mod, ops):
    pure = ops[ops.index('        const CR_OCS_TARGETS'):ops.index('        // --- the parts')]
    logic = _logic(ops, 'CrOcBundleDialog', '\n            const b = bundle;', ['id', 'bundle', 'start'])
    bid = '0123456789abcdef'
    got = _run(HOOKS + _head(mod) + pure + "const crOcsName = (d) => d.domain;\n" + logic + """
const P = { clusterId: 'c1', d: { domain: 'pp1', nodes: { node1: {} } }, onClose: () => {} };
async function scenario() {
    let v = render(CrOcBundleDialog, P);
    v.start();
    await settle();
    await answer('/support-bundles', 202, { success: true, bundle_id: '%(bid)s', bundle: { id: '%(bid)s', state: 'running', nodes: {} } });
    v = render(CrOcBundleDialog, P);
    await settle();
    // the collection failed: a 200 with its error
    await answer('/support-bundles/%(bid)s', 200, { id: '%(bid)s', state: 'failed', error: 'node1 did not answer', nodes: {} });
    v = render(CrOcBundleDialog, P);
    return { state: v.bundle && v.bundle.state, error: v.bundle && v.bundle.error };
}""" % {'bid': bid})
    assert got == {'state': 'failed', 'error': 'node1 did not answer'}
