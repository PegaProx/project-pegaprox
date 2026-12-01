# -*- coding: utf-8 -*-
"""Which kernels OCFS2 ran on, and what a node boots next - MK Dec 2026

Pure functions, no database and no node: the caller hands in the admin entries
(ocfs2_state.list_kernels()) and the probe's boot section.

A kernel is rated by status():
  tested     the exact release is in SHIPPED or an admin entry
  patch      another release of a listed series (X.Y) - passes only as a canary
  untested   its series is listed nowhere
  bad        BAD names it, by release or by series; that beats every other entry
  unknown    no release, or one that is not a kernel release

SHIPPED holds what PegaProx ran its own tests on, with the exact `uname -r` of the test
nodes. It stays empty until those runs are done: a release in it that nobody ran is the
one mistake this list must not make, and _check_entry() refuses what looks guessed.
"""

import re

from pegaprox.core import ocfs2_probe

# bumped with every change of SHIPPED or BAD, so a status can say which list it used
LIST_VERSION = '2026-12-01'

# what a test run covers; an entry needs at least the first three
CHECKS = ('mount', 'reboot', 'crash', 'path_loss', 'mixed_kernels', 'fence')
CHECKS_NEEDED = ('mount', 'reboot', 'crash')

# {'release': exact uname -r, 'result': 'ok', 'checked': 'YYYY-MM-DD', 'checks': (...),
#  'note': str}, filled from the test runs only
SHIPPED = ()
# {'release' or 'series', 'why'}: kernels with a known OCFS2 problem
BAD = ()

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


def _check_lists():
    seen = set()
    for e in SHIPPED:
        _check_entry(e)
        if e['release'] in seen:
            raise ValueError(f"{e['release']} is listed twice")
        seen.add(e['release'])
    for e in BAD:
        _check_entry(e, bad=True)


_check_lists()


def series(release):
    """'X.Y' of a kernel release by its numbers, never by its text: 7.1 is not a prefix of
    7.10.2. None for anything that does not start with two numbers."""
    m = re.match(r'^([0-9]{1,4})\.([0-9]{1,4})(?:[.+_~-]|\Z)', release) if isinstance(release, str) else None
    return f'{int(m.group(1))}.{int(m.group(2))}' if m else None


def _admin(admin):
    """[(kernel, entry dict)] of the admin entries, dicts with 'kernel' or plain strings, in
    their order. One that is neither a release nor a series is left out."""
    out = []
    for a in admin or ():
        k = a.get('kernel') if isinstance(a, dict) else a
        if isinstance(k, str) and (SERIES_RE.match(k) or _KVER.match(k)):
            out.append((k, a if isinstance(a, dict) else {'kernel': k}))
    return out


def status(release, admin=()):
    """{'state': one of STATES, 'series', 'source' ('shipped' | 'admin' | 'bad' | None),
    'entry' (the entry that decided it, or None), 'note', 'list_version'} of a kernel release.
    `admin` is what ocfs2_state.list_kernels() returns."""
    out = {'state': 'unknown', 'series': None, 'source': None, 'entry': None, 'note': '',
           'list_version': LIST_VERSION}
    if not isinstance(release, str) or not _KVER.match(release):
        return out
    ser = out['series'] = series(release)
    for e in BAD:
        if e.get('release') == release or (e.get('series') and series(e['series']) == ser):
            out.update(state='bad', source='bad', entry=e, note=e['why'])
            return out
    admins = _admin(admin)
    exact = [('shipped', e) for e in SHIPPED if e['release'] == release] + \
        [('admin', a) for k, a in admins if k == release]
    if exact:
        src, e = exact[0]
        out.update(state='tested', source=src, entry=e, note=e.get('note', ''))
        return out
    # a series is listed by any entry in it, a shipped release or what an admin added
    listed = [('shipped', e) for e in SHIPPED if series(e['release']) == ser] + \
        [('admin', a) for k, a in admins if series(k) == ser]
    if ser and listed:
        src, e = listed[0]
        out.update(state='patch', source=src, entry=e, note=e.get('note', ''))
    elif ser:
        out['state'] = 'untested'
    return out


def listing(admin=()):
    """Every entry for a list to show, by kernel: [{'kernel', 'kind' ('release' | 'series'),
    'source' ('shipped' | 'admin'), 'result' ('ok' | 'bad'), 'note', 'checked', 'checks',
    'added_by', 'added_at'}]. Known bad kernels come with result 'bad' and why as the note."""
    out = []
    for e in SHIPPED:
        out.append({'kernel': e['release'], 'kind': 'release', 'source': 'shipped', 'result': 'ok',
                    'note': e.get('note', ''), 'checked': e['checked'], 'checks': list(e['checks']),
                    'added_by': '', 'added_at': ''})
    for e in BAD:
        k = e.get('release') or e.get('series')
        out.append({'kernel': k, 'kind': 'release' if e.get('release') else 'series', 'source': 'shipped',
                    'result': 'bad', 'note': e['why'], 'checked': '', 'checks': [], 'added_by': '', 'added_at': ''})
    for k, a in _admin(admin):
        out.append({'kernel': k, 'kind': 'series' if SERIES_RE.match(k) else 'release', 'source': 'admin',
                    'result': 'ok', 'note': a.get('note', ''), 'checked': '', 'checks': [],
                    'added_by': a.get('added_by', ''), 'added_at': a.get('added_at', '')})
    out.sort(key=lambda r: (ocfs2_probe._kver_key(r['kernel']), r['source']))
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
    proxmox-boot-tool's one-time pin, its pin, GRUB's default (and with 'saved' the
    environment's next_entry, then saved_entry), else the newest installed kernel.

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
    dflt = boot.get('grubdefault')
    if dflt is not None and dflt != '0':
        if dflt == 'saved':
            env = boot.get('grubenv') or {}
            dflt = env.get('next_entry') or env.get('saved_entry')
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


def kernel_verdict(boot, node, others, admin=()):
    """Whether `node` may reboot, as far as its kernel goes: {'ok' bool, 'code' str|None,
    'message', 'kernel', 'source', 'state', 'candidates', 'series_change' bool}.

    others: {node: (member state, running kernel, O_DIRECT probe passed)} of the other
    domain nodes. The codes: ocfs2_kernel_unknown, ocfs2_kernel_not_ready,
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
        st = status(k, admin)
        if st['state'] == 'bad':
            out.update(code='ocfs2_kernel_bad', state='bad', kernel=k,
                       message=f'{lead}{node} would boot {k}, a kernel with a known OCFS2 problem: {st["note"]}. '
                               f'Pin another one with proxmox-boot-tool kernel pin.')
            return out
        if st['state'] in ('untested', 'unknown'):
            out.update(code='ocfs2_kernel_untested', state=st['state'], kernel=k,
                       message=f'{lead}{node} would boot {k}, which is not on the list of kernels OCFS2 ran on. '
                               f'Mark {k} as tested (OCFS2 panel, administrators) once OCFS2 ran with it, or pin a '
                               f'tested kernel with proxmox-boot-tool kernel pin.')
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
