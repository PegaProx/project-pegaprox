# -*- coding: utf-8 -*-
"""Which kernels OCFS2 ran on, and what a node boots next - MK Dec 2026

Pure functions, no database and no node: the caller hands in the admin entries and those
the kernel checks left on its cluster (ocfs2_state.kernel_entries()) and the probe's boot
section.

A kernel is rated by status():
  tested     the exact release is in SHIPPED, an admin entry, or passed a kernel check on
             this very cluster (source cluster)
  patch      another release of a listed series (X.Y) - passes only as a canary. A series is
             listed by a shipped release in it or by an admin entry for the series; an admin
             entry for an exact release and a cluster entry rate their release and nothing else
  untested   its series is listed nowhere
  bad        BAD names it, by release or by series, or a kernel check on this cluster failed
             with it; that beats every other entry
  unknown    no release, or one that is not a kernel release

A cluster entry rates for its own cluster only: an entry of another cluster in the list is
read as if it were not there. It never carries crash, path loss or fencing.

SHIPPED holds what PegaProx ran its own tests on, with the exact `uname -r` of the test
nodes. It stays empty until those runs are done: a release in it that nobody ran is the
one mistake this list must not make, and _check_entry() refuses what looks guessed.

ISSUES holds OCFS2 problems PegaProx works around rather than refuses. issues() tells which
of them a release has: all of them, until a release that carries the fix is marked for its
series, and only a release of SHIPPED can be marked.
"""

import re

from pegaprox.core import ocfs2_probe

# bumped with every change of SHIPPED, BAD or ISSUES, so a status can say which list it used
LIST_VERSION = '2026-12-19'

# what a test run covers; an entry needs at least the first three
CHECKS = ('mount', 'reboot', 'crash', 'path_loss', 'mixed_kernels', 'fence')
CHECKS_NEEDED = ('mount', 'reboot', 'crash')
# what only a lab run checks; a kernel check on a cluster never claims it
LAB_ONLY = ('crash', 'path_loss', 'fence')

# {'release': exact uname -r, 'result': 'ok', 'checked': 'YYYY-MM-DD', 'checks': (...),
#  'note': str}, filled from the test runs only
SHIPPED = ()
# {'release' or 'series', 'why'}: kernels with a known OCFS2 problem
BAD = ()
# {'id', 'title', 'why', 'seen' (releases it was reproduced on), 'fixed' ({series: the first
# release of it that carries the fix})}: problems every listed kernel has until one is marked
ISSUES = (
    {'id': 'dio_growth_stale',
     'title': 'a direct write that grows a file can be lost',
     'why': 'a direct write that allocates a new cluster past the end of a file can be lost, and the cluster can '
            'show old data of a deleted file, also of another guest; images with their full length from the start '
            '(preallocation metadata, falloc or full, raw) keep guests clear of it',
     'seen': ('7.0.2-6-pve', '7.0.14-26-pve', '7.0.14-30-pve'),
     'fixed': {}},
    {'id': 'dio_fill_crash_loss',
     'title': 'a direct write into unwritten space can be lost when its node crashes',
     'why': 'a direct write into space a disk had not written before (preallocation metadata or falloc, a thin '
            'disk) can be lost when its node crashes, although the flush after it was answered: the change that '
            'maps the space is committed later; disks with preallocation full write in place and keep it',
     'seen': ('7.0.14-26-pve',),
     'fixed': {}},
    {'id': 'dead_time_rejoin',
     'title': 'a node back inside the dead time is never evicted',
     'why': 'with global heartbeat a node that crashed and starts its heartbeat again inside the dead time is never '
            'evicted, and every datastore of the domain stands still on the other nodes; node bundle 6 holds the '
            'heartbeat back after a boot until the dead time is over',
     'seen': ('7.0.14-26-pve', '7.0.14-30-pve'),
     'fixed': {}},
    {'id': 'region_drop_failed_mark',
     'title': 'a removed failed region still counts as failed',
     'why': 'a heartbeat region removed after it failed keeps counting as failed, so one more failed region can fence '
            'a node while most of its regions run; the region PegaProx takes back in the same job clears the mark, and '
            'so does a reboot of the node',
     'seen': ('7.0.6-2-pve', '7.0.14-26-pve'),
     'fixed': {}},
    {'id': 'suballoc_reclaim_deadlock',
     'title': 'deleting files can hang a datastore on every node',
     'why': 'a delete that empties a group of an inode or extent allocator hands it back to the global bitmap inside '
            'its transaction and waits there for the bitmap lock, while the journal commit and the writers wait for '
            'it; the other nodes then wait for the bitmap too. Only a reboot of the hung nodes ends it, localalloc '
            'does not help; fixed upstream by 107451a4d732',
     'seen': ('7.0.2-6-pve', '7.0.14-30-pve'),
     'fixed': {}},
)
# MK Dec 2026 - issues the default layout does not keep the guests clear of (a write the guest
# flushed is lost on any preallocation but full): their note names the datastores and the way out
ADVICE_ISSUES = ('dio_fill_crash_loss',)
ISSUE_ID_RE = re.compile(r'^[a-z][a-z0-9_]{2,40}\Z')
ISSUE_TEXT_MAX = 400

MODULES = ocfs2_probe.BOOT_MODULES
STATES = ('tested', 'patch', 'untested', 'bad', 'unknown')
# what the reboot gate holds; 'patch' passes under the canary rule (kernel_verdict)
HOLDS = ('bad', 'untested', 'unknown', 'not_ready')

# a Proxmox VE kernel as uname -r prints it, e.g. 7.0.14-26-pve; a series is X.Y
RELEASE_RE = re.compile(r'^[0-9]+\.[0-9]+\.[0-9]+-[0-9]+-pve\Z')
SERIES_RE = re.compile(r'^[0-9]{1,4}\.[0-9]{1,4}\Z')
_KVER = re.compile(r'^[0-9][A-Za-z0-9.+_~-]{0,63}\Z')
_DATE = re.compile(r'^20[0-9]{2}-[01][0-9]-[0-3][0-9]\Z')
NOTE_MAX = 200

# GRUB entry ids (grub-mkconfig's 10_linux) and menu titles that name a kernel
_GRUB_ID = re.compile(r'gnulinux-([0-9][A-Za-z0-9.+_~-]{0,63})-(?:advanced|recovery|init-)')
_GRUB_TITLE = re.compile(r'with[ ?]Linux[ ?]([0-9][A-Za-z0-9.+_~-]{0,63})')


def _check_entry(e, bad=False):
    """The entry as it is, or ValueError. A shipped release must be complete as uname -r
    prints it - '7.0.14', '7.0' or '7.0.*' are what someone writes who did not look."""
    if not isinstance(e, dict):
        raise ValueError('a kernel entry is a dict')
    if bad:
        rel, ser = e.get('release'), e.get('series')
        if (rel is None) == (ser is None):
            raise ValueError('a known bad kernel names a release or a series')
        if rel is not None and not RELEASE_RE.match(str(rel)):
            raise ValueError(f'not a kernel release as uname -r prints it: {rel!r}')
        if ser is not None and not SERIES_RE.match(str(ser)):
            raise ValueError(f'not a kernel series: {ser!r}')
        if not isinstance(e.get('why'), str) or not e['why'].strip() or len(e['why']) > NOTE_MAX:
            raise ValueError('a known bad kernel says why')
        return e
    extra = set(e) - {'release', 'result', 'checked', 'checks', 'note'}
    if extra:
        raise ValueError(f'a kernel entry with keys it does not have: {sorted(extra)}')
    if not isinstance(e.get('release'), str) or not RELEASE_RE.match(e['release']):
        raise ValueError(f"not a kernel release as uname -r prints it: {e.get('release')!r}")
    if e.get('result') != 'ok':
        raise ValueError('a tested kernel has the result ok; a failing one goes into BAD')
    if not isinstance(e.get('checked'), str) or not _DATE.match(e['checked']):
        raise ValueError('a tested kernel carries the date of its run')
    if e['checked'] > LIST_VERSION:
        raise ValueError('a run dated after the list it is in did not happen yet')
    checks = e.get('checks')
    if not isinstance(checks, tuple) or not set(CHECKS_NEEDED) <= set(checks) or not set(checks) <= set(CHECKS):
        raise ValueError(f'a tested kernel ran at least {", ".join(CHECKS_NEEDED)}')
    if not isinstance(e.get('note', ''), str) or len(e.get('note', '')) > NOTE_MAX:
        raise ValueError('the note of a kernel entry is text up to 200 characters')
    return e


def _check_issue(e, shipped):
    """The issue as it is, or ValueError. A fix is marked by the first release of a series that
    carries it, and only with a release the test runs saw."""
    if not isinstance(e, dict) or set(e) != {'id', 'title', 'why', 'seen', 'fixed'}:
        raise ValueError('an issue has id, title, why, seen and fixed')
    if not isinstance(e['id'], str) or not ISSUE_ID_RE.match(e['id']):
        raise ValueError(f"not an issue id: {e['id']!r}")
    for k in ('title', 'why'):
        if not isinstance(e[k], str) or not e[k].strip() or len(e[k]) > ISSUE_TEXT_MAX:
            raise ValueError(f'an issue says its {k}')
    if not isinstance(e['seen'], tuple) or not e['seen'] or \
            not all(isinstance(r, str) and RELEASE_RE.match(r) for r in e['seen']):
        raise ValueError('an issue names the releases it was seen on as uname -r prints them')
    if not isinstance(e['fixed'], dict):
        raise ValueError('the fix of an issue is {series: first release}')
    for ser, rel in e['fixed'].items():
        if not isinstance(rel, str) or not RELEASE_RE.match(rel) or series(rel) != ser:
            raise ValueError(f'not a release of the series {ser}: {rel!r}')
        if rel not in shipped:
            raise ValueError(f'{rel} carries a fix only once it ran in the tests (SHIPPED)')
    return e


def _check_lists():
    seen = set()
    for e in SHIPPED:
        _check_entry(e)
        if e['release'] in seen:
            raise ValueError(f"{e['release']} is listed twice")
        seen.add(e['release'])
    for e in BAD:
        _check_entry(e, bad=True)
    ids = set()
    for e in ISSUES:
        _check_issue(e, seen)
        if e['id'] in ids:
            raise ValueError(f"the issue {e['id']} is listed twice")
        ids.add(e['id'])
    for i in ADVICE_ISSUES:
        if i not in ids:
            raise ValueError(f'the issue {i} to advise on is not listed')


def series(release):
    """'X.Y' of a kernel release by its numbers, never by its text: 7.1 is not a prefix of
    7.10.2. None for anything that does not start with two numbers."""
    m = re.match(r'^([0-9]{1,4})\.([0-9]{1,4})(?:[.+_~-]|\Z)', release) if isinstance(release, str) else None
    return f'{int(m.group(1))}.{int(m.group(2))}' if m else None


_check_lists()


def issues(release):
    """The ISSUES `release` has: each one whose fix is not marked for its series at a release
    up to it. A text that is no kernel release has them all, it cannot be told otherwise."""
    out = []
    ok = isinstance(release, str) and _KVER.match(release)
    for e in ISSUES:
        first = e['fixed'].get(series(release)) if ok else None
        if first and ocfs2_probe._kver_key(release) >= ocfs2_probe._kver_key(first):
            continue
        out.append(e)
    return out


def issue_list():
    """Every issue for a list to show: [{'id', 'title', 'why', 'seen' [release], 'fixed'
    {series: release}}]."""
    return [{'id': e['id'], 'title': e['title'], 'why': e['why'], 'seen': list(e['seen']),
             'fixed': dict(e['fixed'])} for e in ISSUES]


def _admin(admin):
    """[(kernel, entry dict)] of the admin entries, dicts with 'kernel' or plain strings, in
    their order. One that is neither a release nor a series is left out, and so is what a
    kernel check left (source cluster)."""
    out = []
    for a in admin or ():
        if isinstance(a, dict) and a.get('source') == 'cluster':
            continue
        k = a.get('kernel') if isinstance(a, dict) else a
        if isinstance(k, str) and (SERIES_RE.match(k) or _KVER.match(k)):
            out.append((k, a if isinstance(a, dict) else {'kernel': k}))
    return out


def _checked(admin, cluster):
    """{release: entry} of the kernel checks of `cluster` among the entries; nothing without
    a cluster."""
    if not cluster:
        return {}
    return {a['kernel']: a for a in admin or ()
            if isinstance(a, dict) and a.get('source') == 'cluster' and a.get('cluster_id') == cluster
            and isinstance(a.get('kernel'), str) and a.get('result') in ('ok', 'bad')}


def status(release, admin=(), cluster=None):
    """{'state': one of STATES, 'series', 'source' ('shipped' | 'admin' | 'cluster' | 'bad' |
    None), 'entry' (the entry that decided it, or None), 'note', 'list_version'} of a kernel
    release. `admin` is what ocfs2_state.kernel_entries() returns (list_kernels() alone does
    too); the kernel checks count only for `cluster`."""
    out = {'state': 'unknown', 'series': None, 'source': None, 'entry': None, 'note': '',
           'list_version': LIST_VERSION}
    if not isinstance(release, str) or not _KVER.match(release):
        return out
    ser = out['series'] = series(release)
    for e in BAD:
        if e.get('release') == release or (e.get('series') and series(e['series']) == ser):
            out.update(state='bad', source='bad', entry=e, note=e['why'])
            return out
    mine = _checked(admin, cluster).get(release)
    if mine is not None and mine['result'] == 'bad':
        out.update(state='bad', source='cluster', entry=mine, note=mine.get('why') or 'its kernel check failed')
        return out
    admins = _admin(admin)
    exact = [('shipped', e) for e in SHIPPED if e['release'] == release] + \
        [('admin', a) for k, a in admins if k == release] + ([('cluster', mine)] if mine is not None else [])
    if exact:
        src, e = exact[0]
        out.update(state='tested', source=src, entry=e, note=e.get('note', '') if src != 'cluster' else '')
        return out
    # a series is listed by a shipped release in it or by an admin entry for the series itself;
    # an exact release an admin listed rates that release and nothing else
    listed = [('shipped', e) for e in SHIPPED if series(e['release']) == ser] + \
        [('admin', a) for k, a in admins if SERIES_RE.match(k) and series(k) == ser]
    if ser and listed:
        src, e = listed[0]
        out.update(state='patch', source=src, entry=e, note=e.get('note', ''))
    elif ser:
        out['state'] = 'untested'
    return out


def listing(admin=()):
    """Every entry for a list to show, by kernel: [{'kernel', 'kind' ('release' | 'series'),
    'source' ('shipped' | 'admin' | 'cluster'), 'result' ('ok' | 'bad'), 'note', 'checked',
    'checks', 'added_by', 'added_at', 'cluster_id', 'node', 'soak_minutes'}]. Known bad kernels
    come with result 'bad' and why as the note. A kernel check's entry is one per cluster: the
    checks it passed (never crash, path_loss or fence), its node and soak, why as the note;
    cluster_id, node and soak_minutes are None on every other row."""
    out = []
    more = {'cluster_id': None, 'node': None, 'soak_minutes': None}
    for e in SHIPPED:
        out.append(dict(more, kernel=e['release'], kind='release', source='shipped', result='ok',
                        note=e.get('note', ''), checked=e['checked'], checks=list(e['checks']), added_by='',
                        added_at=''))
    for e in BAD:
        k = e.get('release') or e.get('series')
        out.append(dict(more, kernel=k, kind='release' if e.get('release') else 'series', source='shipped',
                        result='bad', note=e['why'], checked='', checks=[], added_by='', added_at=''))
    for k, a in _admin(admin):
        out.append(dict(more, kernel=k, kind='series' if SERIES_RE.match(k) else 'release', source='admin',
                        result='ok', note=a.get('note', ''), checked='', checks=[],
                        added_by=a.get('added_by', ''), added_at=a.get('added_at', '')))
    for a in admin or ():
        if not (isinstance(a, dict) and a.get('source') == 'cluster' and isinstance(a.get('kernel'), str)
                and _KVER.match(a['kernel'])):
            continue
        at = a.get('checked_at') or ''
        out.append({'kernel': a['kernel'], 'kind': 'release', 'source': 'cluster',
                    'result': 'bad' if a.get('result') == 'bad' else 'ok', 'note': a.get('why') or '',
                    'checked': at[:10], 'checks': [c for c in a.get('checks') or () if c not in LAB_ONLY],
                    'added_by': a.get('checked_by') or '', 'added_at': at, 'cluster_id': a.get('cluster_id'),
                    'node': a.get('node'), 'soak_minutes': a.get('soak_minutes')})
    out.sort(key=lambda r: (ocfs2_probe._kver_key(r['kernel']), r['source'], r['cluster_id'] or ''))
    return out


def _grub_kernel(entry, installed):
    """The kernel a GRUB default or saved entry boots: (release, resolved). Entry 0 and
    the top entry boot the newest; an id or title names its kernel; anything else - another
    number, a submenu path by numbers - cannot be told from the probe."""
    if entry in (None, '', '0') or re.match(r'^gnulinux-simple-[0-9a-fA-F-]+\Z', entry or ''):
        return _newest(installed), True
    last = entry.split('>')[-1]
    for rx in (_GRUB_ID, _GRUB_TITLE):
        m = rx.search(last)
        if m:
            return m.group(1), True
    return None, False


def _newest(installed):
    return max(installed, key=ocfs2_probe._kver_key) if installed else None


def next_boot(boot):
    """{'kernel' str|None, 'source' ('next-boot-pin' | 'pin' | 'grub' | 'newest' | 'unknown'),
    'candidates' [release]} of a probe's boot section. In the order the boot tools use:
    proxmox-boot-tool's one-time pin, its pin, the environment's next_entry (GRUB boots it once
    whatever GRUB_DEFAULT says), GRUB's default (with 'saved' the environment's saved_entry),
    else the newest installed kernel.

    When this cannot be told - a pin or entry naming a kernel that is not installed, a GRUB
    entry by number - kernel is None and candidates holds every installed kernel: each of
    them must then pass. Without a whole list of them (the section unknown, the list cut, a
    vmlinuz whose name is no release) candidates is empty too, and nothing passes."""
    unknown = {'kernel': None, 'source': 'unknown', 'candidates': []}
    if not isinstance(boot, dict) or boot.get('state') != 'ok':
        return unknown
    installed = sorted(boot.get('kernels') or {}, key=ocfs2_probe._kver_key, reverse=True)
    if not boot.get('more') and not boot.get('odd'):
        unknown['candidates'] = installed
    if boot.get('more') or not installed:
        return unknown

    def pick(kernel, source):
        if kernel in installed:
            return {'kernel': kernel, 'source': source, 'candidates': [kernel]}
        return unknown

    if boot.get('nextpin'):
        return pick(boot['nextpin'], 'next-boot-pin')
    if boot.get('pin'):
        return pick(boot['pin'], 'pin')
    env = boot.get('grubenv') or {}
    dflt = boot.get('grubdefault')
    # MK Dec 2026 - the grub.cfg of Debian sets default to next_entry before it looks at
    # GRUB_DEFAULT: a one-time entry boots with GRUB_DEFAULT=0 as well
    if env.get('next_entry'):
        dflt = env['next_entry']
    elif dflt == 'saved':
        # no saved entry: GRUB boots its entry 0, the newest
        dflt = env.get('saved_entry') or ''
    if dflt is not None and dflt != '0':
        kernel, resolved = _grub_kernel(dflt, installed)
        if not resolved:
            return unknown
        # an odd vmlinuz could be the newest: then "newest" says nothing
        if boot.get('odd') and kernel == _newest(installed):
            return unknown
        return pick(kernel, 'grub')
    if boot.get('odd'):
        return unknown
    return pick(_newest(installed), 'newest')


def unpinned(boot):
    """next_boot() of a node once no proxmox-boot-tool pin holds it, GRUB's default at the
    newest kernel as Proxmox VE sets it up. The probe reads GRUB_DEFAULT with the file the
    pin writes, so a default of the node's own is not seen here: the guard that lifts a pin
    on this notices it at the next look and keeps the pin from then on."""
    if not isinstance(boot, dict):
        return next_boot(boot)
    return next_boot(dict(boot, nextpin=None, pin=None, grubdefault=None))


def readiness(boot, kernel):
    """{'vmlinuz', 'initrd' bool, 'missing' [module] or None (modinfo could not tell),
    'ready' bool} of `kernel` in a probe's boot section: OCFS2 comes up after a boot into it
    only with its initrd and every module of MODULES."""
    k = ((boot or {}).get('kernels') or {}).get(kernel) if (boot or {}).get('state') == 'ok' else None
    if k is None:
        return {'vmlinuz': False, 'initrd': False, 'missing': None, 'ready': False}
    missing = None if k.get('missing') is None else list(k['missing'])
    return {'vmlinuz': True, 'initrd': bool(k.get('initrd')), 'missing': missing,
            'ready': bool(k.get('initrd')) and missing == []}


def _canary(kernel, node, others):
    """None when `kernel` may boot on `node`, else why not. The first node of the domain on
    a kernel is the canary; every further one needs each node already running it healthy
    and through a live O_DIRECT probe at this very look."""
    for other, (state, running, odirect) in sorted((others or {}).items()):
        if other == node or running != kernel:
            continue
        if state != 'healthy':
            return f'{other} runs {kernel} and is {state or "not readable"}'
        if odirect is not True:
            return f'{other} runs {kernel} and its datastores did not pass the O_DIRECT probe'
    return None


def kernel_verdict(boot, node, others, admin=(), cluster=None):
    """Whether `node` may reboot, as far as its kernel goes: {'ok' bool, 'code' str|None,
    'message', 'kernel', 'source', 'state', 'candidates', 'series_change' bool}.

    others: {node: (member state, running kernel, O_DIRECT probe passed)} of the other
    domain nodes; `cluster` the cluster whose kernel checks count. The codes: ocfs2_kernel_unknown,
    ocfs2_kernel_not_ready,
    ocfs2_kernel_bad, ocfs2_kernel_untested, ocfs2_kernel_canary_failed. A patch release
    of a listed series passes like a tested one, under the same canary rule. series_change
    says the node leaves the series every other node runs; it is for the log only."""
    nb = next_boot(boot)
    out = {'ok': False, 'code': None, 'message': '', 'kernel': nb['kernel'], 'source': nb['source'],
           'state': None, 'candidates': nb['candidates'], 'series_change': False}
    if not isinstance(boot, dict) or boot.get('state') != 'ok':
        out.update(code='ocfs2_kernel_unknown',
                   message=f'What {node} boots next could not be read: {(boot or {}).get("error") or "no answer"}.')
        return out
    todo = [nb['kernel']] if nb['kernel'] else list(nb['candidates'])
    if not todo:
        why = ('lists more kernels in /boot than the probe reads' if boot.get('more') else
               'has a file in /boot whose kernel cannot be named' if boot.get('odd') else
               'lists no kernel in /boot that it could boot')
        out.update(code='ocfs2_kernel_unknown', message=f'What {node} boots next cannot be told: it {why}.')
        return out
    lead = '' if nb['kernel'] else f'What {node} boots next cannot be told, so every installed kernel counts. '
    states = set()
    for k in todo:
        r = readiness(boot, k)
        if not r['ready']:
            what = (['the initrd'] if not r['initrd'] else []) + \
                (['what modinfo says of the OCFS2 modules'] if r['missing'] is None else r['missing'])
            out.update(code='ocfs2_kernel_not_ready', state='not_ready', kernel=k,
                       message=f'{lead}{node} would boot {k} without {", ".join(what)}: OCFS2 would not come up.')
            return out
        st = status(k, admin, cluster)
        if st['state'] == 'bad':
            out.update(code='ocfs2_kernel_bad', state='bad', kernel=k,
                       message=f'{lead}{node} would boot {k}, a kernel with a known OCFS2 problem: {st["note"]}. '
                               f'Pin another one with proxmox-boot-tool kernel pin.')
            return out
        if st['state'] in ('untested', 'unknown'):
            out.update(code='ocfs2_kernel_untested', state=st['state'], kernel=k,
                       message=f'{lead}{node} would boot {k}, which is not on the list of kernels OCFS2 ran on. '
                               f'Check {k} on this cluster (OCFS2 panel, Kernel), mark {k} as tested '
                               f'(administrators) once OCFS2 ran with it, or pin a tested kernel with '
                               f'proxmox-boot-tool kernel pin.')
            return out
        why = _canary(k, node, others)
        if why:
            out.update(code='ocfs2_kernel_canary_failed', state=st['state'], kernel=k,
                       message=f'{lead}{why}: {node} waits until that node is well again.')
            return out
        states.add(st['state'])
    out['state'] = 'patch' if 'patch' in states else 'tested'
    mine = series(nb['kernel']) if nb['kernel'] else None
    theirs = {series(r) for n, (_s, r, _o) in (others or {}).items() if r and n != node}
    out['series_change'] = bool(mine and theirs and mine not in theirs)
    out.update(ok=True, message=f'{node} boots {nb["kernel"] or "one of its installed kernels"}, '
                                f'which OCFS2 can run on.')
    return out
