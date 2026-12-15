"""The site recovery role of a guest goes with the cluster it was read for (dashboard.js useSrRole).

Guest 100 on Testi is the copy a failover left at the source: its view says so and Start is off.
Guest 100 on Remote is an ordinary guest. A view that stays mounted while its cluster changes
(the hook gets another clusterId) read the roles of the new cluster, and until that read answered,
or for good when it got no answer, it kept those of the cluster before: a banner that was not true
and a Start that was off for nothing.

The dashboard of today mounts the guest view anew on a cluster switch (its content is keyed by the
cluster), so this runs the hook itself in node, with a stand-in for React's useState and useEffect
that renders it the way React does, and fetch answered per cluster.
MK Dec 2026
"""
import json
import os
import shutil
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HELD = {'100': {'role': 'source_held', 'plan_id': 'p1', 'plan': 'DR-Plan-One', 'cluster': 'c2',
                'cluster_name': 'Remote', 'vmid': 9100, 'since': '2026-12-01T08:00:00'}}

# React as far as the hook uses it: a state slot per useState, an effect per useEffect that runs
# after the render and again (its cleanup first) when a dependency changed
RUNTIME = """
let slots = [], at = 0, after = [];
const useState = (init) => {
    const k = at++;
    if (!(k in slots)) slots[k] = typeof init === 'function' ? init() : init;
    return [slots[k], (v) => { slots[k] = typeof v === 'function' ? v(slots[k]) : v; }];
};
const useEffect = (fn, deps) => {
    const k = at++;
    const prev = slots[k];
    if (prev && deps.every((d, j) => d === prev.deps[j])) return;
    slots[k] = { deps };
    after.push(() => { if (prev && typeof prev.cleanup === 'function') prev.cleanup(); slots[k].cleanup = fn(); });
};
const useAuth = () => ({ getAuthHeaders: () => ({}) });
const API_URL = '/api';
const setInterval = () => 0, clearInterval = () => {};
const settle = () => new Promise((ok) => setTimeout(ok, 20));
"""


def _hook():
    with open(os.path.join(ROOT, 'web', 'src', 'dashboard.js'), encoding='utf-8') as fh:
        src = fh.read()
    start = src.index('        const SR_ROLES_TTL = ')
    return src[start:src.index('        function srGuestKind(', start)]


def _run(remote):
    """[role of 100 on c1 once read, role of 100 right after the switch to c2, role once c2's read
    is over], with c2's roles answered `remote`: 'none' (an empty map), 'refused' (fetch rejects)
    or 'held' (no answer at all)."""
    if not shutil.which('node'):
        pytest.skip('needs node')
    code = RUNTIME + _hook() + """
const REMOTE = """ + json.dumps(remote) + """;
const fetch = (url) => {
    if (url.endsWith('/c1')) return Promise.resolve({ ok: true, json: async () => (""" + json.dumps(HELD) + """) });
    if (REMOTE === 'refused') return Promise.reject(new TypeError('Failed to fetch'));
    if (REMOTE === 'held') return new Promise(() => {});
    return Promise.resolve({ ok: true, json: async () => ({}) });
};
const render = (cid, vmid) => { at = 0; after = []; const out = useSrRole(cid, vmid); after.forEach((f) => f()); return out; };
(async () => {
    const out = [];
    render('c1', 100);
    await settle();
    out.push(render('c1', 100));
    out.push(render('c2', 100));
    await settle();
    out.push(render('c2', 100));
    process.stdout.write(JSON.stringify(out));
})().catch((e) => { console.error(e); process.exit(3); });
"""
    run = subprocess.run(['node', '-'], input=code, capture_output=True, text=True, timeout=60)
    assert run.returncode == 0, run.stderr[-2000:]
    return json.loads(run.stdout)


@pytest.mark.parametrize('remote', ['none', 'refused', 'held'])
def test_the_held_copy_of_one_cluster_is_not_said_of_the_same_id_on_another(remote):
    on_c1, switched, read = _run(remote)
    assert on_c1 and on_c1['role'] == 'source_held'
    assert switched is None, f"right after the switch the view still had Testi's role ({remote})"
    assert read is None, f"once Remote's read was over the view still had Testi's role ({remote})"
