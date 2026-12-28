# -*- coding: utf-8 -*-
"""
Incus profiles - Layer 5
The profiles of an Incus cluster: read by whoever reaches the project, made, changed,
renamed and removed by an admin.

MK Dec 2026 - Incus support, phase 4b (#542). Mixed into IncusManager:

  profiles_project   the project whose profiles a project uses: itself with
                     features.profiles, else default. Incus reads and writes the profiles
                     of default there, whatever ?project= says (project.ProfileProject).
                     One GET of the project
  get_profiles       the profiles a project uses, masked as the config of a guest is, with
                     the guests that use each; a confined caller counts and sees named only
                     the guests it may view
  get_profile        one of them with the ETag of its GET, for the editor
  create_profile, update_profile, rename_profile, delete_profile
                     an admin's writes (D14)

Each write goes the same way: an admin's Caller (403 without), the names, the project whose
profiles it touches (one read of the project), a claim on that project and the name, one
read of the profile as Incus has it now (config, devices, used_by and the ETag of that
read), the policy (incus_policy.check_profile) and the confirm, then the call: sent once,
to that project by name (?project=default where the write lands there).

  confirm_used   needed when the profile has users (Incus applies a change to the running
                 ones at once, doProfileUpdate) and when the write lands in another project
                 than the one asked for. Without it 409 INCUS_PROFILE_CONFIRM with confirm
                 {used_by, lands_in}, and nothing is sent
  If-Match       a change is a diff against the profile as read now (a masked value never
                 comes back) and goes with the ETag the editor showed. One that is not the
                 ETag of the read is 409 INCUS_CHANGED before anything is sent, and Incus
                 checks it again at the PUT (its 412 is INCUS_CHANGED too). Incus checks
                 nothing without If-Match, so no change goes without one
  a lost answer  no answer, or a 5xx once the call reached Incus, is read back and never
                 sent again. A profile that reads as the write made it is the write done
                 ('read_back': True); one that reads as before is a write that did not
                 happen; one that reads as neither changed under it. When the read fails as
                 well the outcome is unknown: 504 INCUS_PROFILE_UNKNOWN, and the claim stays
                 LOST_HOLD seconds or until a read of the profile answers
  default        never renamed or deleted (403, Incus refuses it too). A profile with users
                 is not deleted (409 INCUS_PROFILE_IN_USE, no confirm helps)

A change Incus saved but could not apply to every guest (500 "The following instances failed
to update (profile change still saved)") is a saved change: 'applied_to_all': False, Incus'
text in 'warnings'. One whose answer was lost and that reads back as saved while guests use
the profile is 'applied_to_all': None: whether they took it is not known. No write cleans
up after itself: a profile is never deleted to undo a create. The audit rows are the
routes' (api/incus_profiles_api.py).
"""

import time

from pegaprox.core import incus_policy as pol
from pegaprox.core import incus_storage as _st
from pegaprox.core.incus_client import LIST_CAP, IncusError, api_path, profile_path, valid_project
from pegaprox.core.incus_guests import MASK, _failure, masked_config, masked_devices
# the hold of a write whose outcome is not known and the reading of an ETag, as for a project
from pegaprox.core.incus_projects import LOST_HOLD, SETTLE_READ, etag_hex
from pegaprox.core.incus_storage import failure_of, instance_of, unread_of

PROFILES_MAX = 2000
USED_BY_NAMES_MAX = 200
USED_BY_MAX = 50000             # the used_by of one profile looked at (as MAX_INSTANCES)
WARNING_MAX = 2000
CLAIM_KIND = 'profile'

ETAG_REQUIRED = 'INCUS_ETAG_REQUIRED'
CHANGED = 'INCUS_CHANGED'
CONFIRM = 'INCUS_PROFILE_CONFIRM'
IN_USE = 'INCUS_PROFILE_IN_USE'
DEFAULT = 'INCUS_PROFILE_DEFAULT'
EXISTS = 'INCUS_PROFILE_EXISTS'
BUSY = 'INCUS_PROFILE_BUSY'
UNKNOWN = 'INCUS_PROFILE_UNKNOWN'
# a lost answer that the read back shows as a write that did not happen
LOST = 'INCUS_PROFILE_LOST'
NO_PROFILE = 'INCUS_NO_PROFILE'
NO_PROJECT = 'INCUS_NO_PROJECT'
RESTRICTED = 'INCUS_RESTRICTED'
OFFLINE = 'INCUS_OFFLINE'

# what Incus says of a change it saved and could not apply everywhere (profiles_utils.go),
# and of a root pool a guest still takes from the profile
STILL_SAVED = 'profile change still saved'
ROOT_RELIED = "relies on this profile's root disk device"
_TRUE = ('true', '1', 'yes', 'on')      # util.IsTrue
_VERBS = {'created': 'create', 'updated': 'change', 'renamed': 'rename', 'deleted': 'delete'}


def _texts(d):
    return {k: v for k, v in d.items() if isinstance(k, str) and isinstance(v, str)} if isinstance(d, dict) else {}


def state_of(prof):
    """(config, description, devices) of a profile, what its ETag covers and what a read
    back is held against. An empty value is none: Incus keeps none."""
    prof = prof if isinstance(prof, dict) else {}
    cfg = {k: v for k, v in _texts(prof.get('config')).items() if v != ''}
    raw = prof.get('devices') if isinstance(prof.get('devices'), dict) else {}
    devs = {k: _texts(v) for k, v in raw.items() if isinstance(k, str) and isinstance(v, dict)}
    desc = prof.get('description') if isinstance(prof.get('description'), str) else ''
    return cfg, desc, devs


def used_count(prof):
    """How many guests the used_by of a profile names, as Incus answered it."""
    used = prof.get('used_by') if isinstance(prof, dict) else None
    return len(used) if isinstance(used, list) else 0


def _settles_by_reading(e):
    """True for a failed call whose outcome only a read can tell: no answer, a 5xx, an
    answer that was cut or no API answer. A 4xx is a refusal that changed nothing; a TLS
    failure, a changed server certificate and a bad name sent nothing."""
    if isinstance(e.status, int) and 400 <= e.status < 500:
        return False
    return e.code not in ('INCUS_TLS', 'INCUS_CERT_CHANGED', 'INCUS_BAD_NAME')


def _bad(text, field=None):
    out = dict(_failure(text, 400), code=pol.BAD_REQUEST)
    if field:
        out['field'] = field
    return out


def _plural(n, word):
    return f'{n} {word}' + ('' if n == 1 else 's')


def _guests_use(n):
    """'1 guest uses', '2 guests use'."""
    return f'{_plural(n, "guest")} {"uses" if n == 1 else "use"}'


def _config_problem(cfg, field='config'):
    if not isinstance(cfg, dict):
        return _bad(f'{field} is an object of keys and their text values', field)
    if len(cfg) > pol.PROFILE_KEYS_MAX:
        return _bad(f'A profile takes at most {pol.PROFILE_KEYS_MAX} keys', field)
    for k, v in cfg.items():
        if not pol.valid_key(k):
            return _bad(f'Invalid config key: {str(k)[:80]}', field)
        if not isinstance(v, str):
            return _bad(f'{k}: a config value is text', field)
        if v == MASK:
            return _bad(f'{k} is shown masked ({MASK}): a masked value is never written back. Leave the key out '
                        f'to keep it, or give it a new value', field)
    return None


def _devices_problem(devs, field='devices'):
    if not isinstance(devs, dict):
        return _bad(f'{field} is an object of devices by their names', field)
    if len(devs) > pol.PROFILE_DEVICES_MAX:
        return _bad(f'A profile takes at most {pol.PROFILE_DEVICES_MAX} devices', field)
    for name, dev in devs.items():
        if not pol.valid_device_name(name):
            return _bad(f'Invalid device name: {str(name)[:80]}', field)
        if not isinstance(dev, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in dev.items()):
            return _bad(f'{name}: a device is an object of text fields', field)
        masked = sorted(k for k, v in dev.items() if v == MASK)
        if masked:
            return _bad(f'{name}: {", ".join(masked)[:120]} is shown masked ({MASK}): a masked value is never '
                        f'written back. Give the device whole with its values, or leave it out to keep it', field)
    return None


def _names_problem(names, field, check):
    if not isinstance(names, (list, tuple)) or len(names) > pol.PROFILE_KEYS_MAX:
        return _bad(f'{field} is a list of names', field)
    for n in names:
        if not check(n):
            return _bad(f'{field}: invalid name {str(n)[:80]}', field)
    return None


def confirm_refusal(name, asked, eff, used_by, verb, new_name=None):
    """The 409 of a write that needs confirm_used, None for one that needs none: guests use
    the profile, or the write lands in the profiles of another project than the one asked.
    verb: make, change, rename or delete."""
    parts = []
    if used_by and verb == 'rename':
        parts.append(f'{_guests_use(used_by)} profile {name}; their profile lists name it {new_name} '
                     f'once it is renamed')
    elif used_by:
        parts.append(f'{_guests_use(used_by)} profile {name}, and Incus applies a change to the running '
                     f'ones at once')
    if eff != asked:
        parts.append(f'project {asked} has no profiles of its own: this {verb}s profile {name} of project {eff}, '
                     f'which every project without profiles of its own uses')
    if not parts:
        return None
    text = '. '.join(p[0].upper() + p[1:] for p in parts)
    out = dict(_failure(f'{text}. Confirm to go on', 409), code=CONFIRM)
    out['confirm'] = {'used_by': used_by, 'lands_in': eff}
    return out


def _unknown(name, eff, verb, asked):
    return dict(_failure(f'Incus did not answer the {verb} of profile {name} in project {eff}, and the profile '
                         f'could not be read back: whether the {verb} happened is not known. It was not sent '
                         f'again. Read the profile before you retry', 504),
                code=UNKNOWN, name=name, project=eff, asked=asked, outcome='unknown')


def _not_done(name, verb):
    return dict(_failure(f'Incus did not answer the {verb} of profile {name}, and the profile reads as it was '
                         f'before: the {verb} did not happen. It was not sent again; try once more', 504), code=LOST)


def _refused_5xx(e, name, eff):
    """The failure of a 5xx that a read back showed changed nothing: Incus' text with the
    code of what it says."""
    from pegaprox.core.incus_projects import LIMIT_REFUSED, limit_refused
    text = e.message
    if limit_refused(text):
        return dict(_failure(text, 403), code=LIMIT_REFUSED)
    if ROOT_RELIED in text or 'currently in use' in text:
        return dict(_failure(text, 409), code=IN_USE)
    if 'already exists' in text:
        return dict(_failure(text, 409), code=EXISTS)
    if "doesn't exist" in text:
        return dict(_failure(f'No profile {name} in project {eff}: {text}', 404), code=NO_PROFILE)
    return dict(_failure(text, 502), code=e.code or 'INCUS_API_ERROR')


def _refused(e, name, eff, missing=NO_PROFILE):
    """The failure of a call Incus refused (a 4xx) or that never left (TLS, a bad name)."""
    if e.status == 400:
        return dict(_failure(e.message, 400), code=pol.BAD_REQUEST)
    if e.status == 403:
        code = DEFAULT if '"default" profile cannot be' in e.message else RESTRICTED
        return dict(_failure(e.message, 403), code=code)
    if e.status == 404:
        what = f'No project {eff}' if missing == NO_PROJECT else f'No profile {name} in project {eff}'
        return dict(_failure(f'{what}: {e.message}', 404), code=missing)
    if e.status == 409:
        return dict(_failure(e.message, 409), code=e.code or 'INCUS_API_ERROR')
    return failure_of(e)


class IncusProfilesMixin:
    """The profiles of an Incus cluster (see the module docstring)."""

    # -- what every call needs -------------------------------------------------------------

    def _prf_client(self):
        client = self._client
        return client if client is not None and self.is_connected else None

    def _prf_project(self, client, project):
        """(the project whose profiles `project` uses, None) or (None, IncusError) of one
        GET of the project; default without a call."""
        if project == 'default':
            return 'default', None
        try:
            got = client.get(api_path('projects', project))
        except IncusError as e:
            return None, e
        cfg = got.get('config') if isinstance(got, dict) else None
        if not isinstance(cfg, dict):
            return None, IncusError(f'Incus answered project {project} with something else', status=502,
                                    code='INCUS_BAD_RESPONSE')
        return (project if str(cfg.get('features.profiles', '')).lower() in _TRUE else 'default'), None

    def _prf_project_failure(self, e, project):
        if e.status == 404:
            return dict(_failure(f'This cluster has no project {project}', 404), code=NO_PROJECT, field='project')
        if e.status == 403:
            return dict(_failure(e.message, 403), code=RESTRICTED, field='project')
        return failure_of(e, f'Project {project} could not be read: ')

    def _prf_restricted(self, project, what=None):
        if self.restricted and project not in self.projects:
            return dict(_failure(f"The certificate of this cluster is restricted to the project"
                                 f"{'s' if len(self.projects) != 1 else ''} {', '.join(self.projects) or '(none)'}: "
                                 f"{what or f'not to project {project}'}", 403), code=RESTRICTED, field='project')
        return None

    def profiles_project(self, project):
        """The project whose profiles `project` uses (itself with features.profiles, else
        default), or a failure dict: 400 for no project name, 403 for one the certificate
        may not read, 404 for none, 503/502 when Incus did not answer. One GET of the
        project; an unread one is never default."""
        if not isinstance(project, str) or not valid_project(project):
            return _bad('Invalid project', 'project')
        client = self._prf_client()
        if client is None:
            return dict(_failure('The Incus cluster is not connected', 503), code=OFFLINE)
        refused = self._prf_restricted(project)
        if refused:
            return refused
        eff, e = self._prf_project(client, project)
        return self._prf_project_failure(e, project) if e is not None else eff

    def _prf_read(self, client, eff, name, quick=False):
        """(profile, etag hex) as Incus has it now, (None, None) for none of that name.
        Raises IncusError for a read that did not answer. quick: the bound of a read a held
        claim asks, inside the next write's claim (SETTLE_READ)."""
        kw = {'total': SETTLE_READ, 'timeout': (5.0, SETTLE_READ)} if quick else {}
        try:
            prof, etag = client.get_etag(profile_path(name), project=eff, **kw)
        except IncusError as e:
            if e.status == 404:
                return None, None
            raise
        if not isinstance(prof, dict):
            raise IncusError(f'Incus answered profile {name} with something else', status=502,
                             code='INCUS_BAD_RESPONSE')
        return prof, etag_hex(etag)

    def _prf_users(self, prof, scope=None, turns=None):
        """(count, names, vmids) of the guests that use a profile, from its used_by. scope:
        None for a caller who sees every guest, else may_view(vmid, vm_type) of a confined
        one: a guest it does not answer True for, and one PegaProx has no vmid for, is
        neither counted nor named. turns: a HubTurns of the list it is part of, else one of
        its own (the default profile of 10k guests names each of them)."""
        if turns is None:
            from pegaprox.utils.concurrent import HubTurns
            turns = HubTurns()
        used = prof.get('used_by') if isinstance(prof.get('used_by'), list) else []
        keys = self._cache.get('guest_keys') or {}
        guests = self._cache.get('guests') or {}
        count, names, vmids = 0, [], []
        for i, url in enumerate(used[:USED_BY_MAX]):
            if i % 500 == 0:
                turns.take()
            hit = instance_of(url)
            if hit is None:
                continue
            vmid = keys.get(hit)
            if scope is not None:
                g = guests.get(vmid) if vmid is not None else None
                if g is None or scope(vmid, 'qemu' if g.itype == 'virtual-machine' else 'lxc') is not True:
                    continue
            count += 1
            if len(names) < USED_BY_NAMES_MAX:
                names.append(f'{hit[0]}/{hit[1]}')
            if vmid is not None and len(vmids) < USED_BY_NAMES_MAX:
                vmids.append(vmid)
        return count, names, vmids

    def _prf_row(self, prof, scope=None, turns=None):
        count, names, vmids = self._prf_users(prof, scope, turns)
        cfg, desc, devs = state_of(prof)
        cfg = {k: v[:pol.VALUE_MAX] for k, v in cfg.items()}
        return {'name': str(prof.get('name') or '')[:64], 'description': desc[:pol.FIELD_MAX],
                'config': masked_config(cfg), 'devices': masked_devices(devs), 'used_by': count,
                'used_by_names': names, 'vmids': vmids}

    # -- reads -----------------------------------------------------------------------------

    def _prf_read_gate(self, caller, project, may_view):
        """(client, scope) of a read of the profiles of `project`, or what to answer: a
        failure dict, or an UnreadDict while a confined caller's guests cannot be told."""
        from pegaprox.core.manager import UnreadDict
        why = pol.caller_refusal(caller, self.id)
        if why:
            return why.result()
        if not isinstance(project, str) or not valid_project(project):
            return _bad('Invalid project', 'project')
        client = self._prf_client()
        if client is None:
            return UnreadDict('the cluster is not connected', offline=True)
        refused = self._prf_restricted(project)
        if refused:
            return refused
        if not caller.confined:
            return client, None
        # what it may view is counted from the guest list read last: not read is no guest
        if 'instances' not in self._step_ok or self.step_stale('instances'):
            return UnreadDict('the guests of this cluster were not read lately')
        return client, (may_view if callable(may_view) else (lambda vmid, vm_type=None: False))

    def _prf_read_failure(self, e, what):
        from pegaprox.core.manager import UnreadDict
        if e.status == 403:
            return dict(_failure(e.message, 403), code=RESTRICTED)
        if e.status == 404:
            return dict(_failure(e.message, 404), code=NO_PROJECT)
        return unread_of(UnreadDict, e, what)

    def _prf_read_project(self, client, project):
        """(eff, None) or (None, the answer) of a read: an unread project is an UnreadDict."""
        from pegaprox.core.manager import UnreadDict
        eff, e = self._prf_project(client, project)
        if e is None:
            return eff, None
        if e.status in (403, 404):
            return None, self._prf_project_failure(e, project)
        return None, unread_of(UnreadDict, e, f'project {project} could not be read')

    def get_profiles(self, project='default', *, caller, may_view=None):
        """{'project', 'profiles_project', 'shared', 'may_edit', 'profiles': [{'name',
        'description', 'config', 'devices', 'used_by', 'used_by_names', 'vmids'}], 'cut'}
        of the profiles `project` uses (one read of the project, one list of the profiles
        with recursion), masked as a guest's config is. A confined caller (may_view its
        vm.view of a guest) counts and sees named only the guests it may view. An UnreadDict
        when Incus did not answer, a failure dict for a refusal."""
        from pegaprox.core.manager import UnreadDict
        got = self._prf_read_gate(caller, project, may_view)
        if not isinstance(got, tuple):
            return got
        client, scope = got
        eff, answer = self._prf_read_project(client, project)
        if answer is not None:
            return answer
        try:
            # by the project asked for: Incus answers the profiles it uses, and a restricted
            # certificate sees those it inherits from default only that way (GetPermissionChecker)
            rows = client.get(api_path('profiles'), project=project, recursion=1, max_bytes=LIST_CAP)
        except IncusError as e:
            return self._prf_read_failure(e, f'the profiles of project {eff} could not be read')
        if not isinstance(rows, list):
            return UnreadDict(f'Incus answered the profiles of project {eff} with something else', status=502)
        # the default profile of 10k guests names each of them: the hub gets its turns
        from pegaprox.utils.concurrent import HubTurns
        turns = HubTurns()
        out = [self._prf_row(r, scope, turns) for r in rows[:PROFILES_MAX]
               if isinstance(r, dict) and pol.valid_profile_name(r.get('name'))]
        out.sort(key=lambda r: (r['name'] != 'default', r['name']))
        return {'project': project, 'profiles_project': eff, 'shared': eff != project, 'may_edit': caller.is_admin,
                'profiles': out, 'cut': len(rows) > PROFILES_MAX}

    def get_profile(self, name, project='default', *, caller, may_view=None):
        """One profile as get_profiles has it, with 'project', 'profiles_project', 'shared',
        'may_edit' and 'etag' (the hex of the ETag of this read, what a change sends back).
        404 INCUS_NO_PROFILE for none of that name."""
        got = self._prf_read_gate(caller, project, may_view)
        if not isinstance(got, tuple):
            return got
        client, scope = got
        if not pol.valid_profile_name(name):
            return _bad('Invalid profile name', 'name')
        eff, answer = self._prf_read_project(client, project)
        if answer is not None:
            return answer
        try:
            prof, etag = self._prf_read(client, project, name)
        except IncusError as e:
            return self._prf_read_failure(e, f'profile {name} could not be read')
        if prof is None:
            return dict(_failure(f'No profile {name} in project {eff}', 404), code=NO_PROFILE)
        row = self._prf_row(prof, scope)
        row.update(project=project, profiles_project=eff, shared=eff != project, may_edit=caller.is_admin, etag=etag)
        return row

    # -- the write path --------------------------------------------------------------------

    def _prf_write_gate(self, caller, project, names, verb):
        """(client, None) of an admin's write in `project`, or (None, failure dict); asks
        nothing of Incus. names: (field, name) of each profile the write names."""
        why = pol.caller_refusal(caller, self.id)
        if why:
            return None, why.result()
        if not caller.is_admin:
            return None, dict(_failure(f'Only an admin {verb}s a profile of an Incus cluster', 403), code=pol.ADMIN_ONLY)
        if not isinstance(project, str) or not valid_project(project):
            return None, _bad('Invalid project', 'project')
        for field, name in names:
            if not pol.valid_profile_name(name):
                return None, _bad('A profile name is 1 to 63 letters, digits, ".", "_" or "-", and begins with a '
                                  'letter or a digit', field)
        client = self._prf_client()
        if client is None:
            return None, dict(_failure('The Incus cluster is not connected', 503), code=OFFLINE)
        return client, self._prf_restricted(project)

    def _prf_eff_for_change(self, client, project, verb):
        """(eff, None) or (None, failure) of a write of a profile: a restricted certificate
        makes or changes no profile of a project outside its own (Incus answers 403 'User
        does not have permission for project "default"')."""
        eff, e = self._prf_project(client, project)
        if e is not None:
            return None, self._prf_project_failure(e, project)
        refused = self._prf_restricted(eff, f'it may not {verb} the profiles of project {eff}, which project '
                                            f'{project} uses')
        return (None, refused) if refused else (eff, None)

    def _prf_claim(self, eff, *names):
        """The claim keys of (eff, name) for each name, taken in one go, None while one of
        them is held (another write of it runs, or the outcome of one is not known)."""
        held = []
        for n in names:
            key = f'{eff}/{n}'
            if not _st.claim(self.id, CLAIM_KIND, key):
                self._prf_release(held)
                return None
            held.append(key)
        return held

    def _prf_release(self, held):
        # a claim kept by _prf_hold is not let go here (incus_storage.release)
        for key in held:
            _st.release(self.id, CLAIM_KIND, key)

    def _prf_hold(self, held, eff, names):
        """Keep the claims of a write whose outcome is not known: until a read of every
        profile it names answers, at most LOST_HOLD seconds."""
        until = time.monotonic() + LOST_HOLD

        def alive():
            if time.monotonic() >= until:
                return False
            try:
                client = self._client
                for n in names:
                    self._prf_read(client, eff, n, quick=True)
            except Exception:
                return True
            return False
        for key in held:
            _st.hold_while(self.id, CLAIM_KIND, alive, key)

    def _prf_busy(self, name, eff):
        return dict(_failure(f'Another write of profile {name} in project {eff} is under way, or the outcome of '
                             f'the last one is not known yet', 409), code=BUSY)

    def _prf_unread(self, e, name):
        out = failure_of(e, f'Profile {name} could not be read: ')
        if out['http_status'] == 403:
            out['code'] = RESTRICTED
        return out

    def _prf_done(self, client, eff, name, action, asked, *, before=0, read=None, read_back=False, warnings=(),
                  applied=True, **extra):
        """The answer of a write that went through. read: (profile, etag) read after it
        already (a read back), else it is read here once: the ETag the editor goes on with
        and the guests that use it now. applied: True, False (Incus said not every guest took
        it) or None (not known)."""
        warnings = list(warnings)
        prof = etag = None
        if action != 'deleted':
            if read is None:
                try:
                    read = self._prf_read(client, eff, name)
                except IncusError as e:
                    warnings.append(f'Profile {name} could not be read after the {_VERBS[action]}: {e.message}')
                    read = (None, None)
            prof, etag = read
        used = 0 if action == 'deleted' else (self._prf_users(prof)[0] if prof is not None else None)
        if used and used > before and action in ('updated', 'renamed'):
            warnings.append(f'{_guests_use(used)} profile {name} now: the {_VERBS[action]} reaches them')
        if (before or used) and action in ('updated', 'renamed'):
            # their expanded config and their profile lists are those of before
            self.refresh_now('instances')
        what = {'created': f'made in project {eff}', 'updated': f'of project {eff} changed',
                'renamed': f'of project {eff} renamed from {extra.get("old_name")}',
                'deleted': f'of project {eff} deleted'}[action]
        message = f'Profile {name} {what}'
        if read_back:
            message += ' (Incus did not answer clearly; read back)'
        if applied is False:
            message += ', and not every guest took it'
        elif applied is None:
            message += '; whether every guest took it is not known'
        out = {'success': True, 'name': name, 'project': eff, 'asked': asked, 'action': action, 'etag': etag,
               'used_by': used, 'applied_to_all': None if applied is None else bool(applied),
               'warnings': [str(w)[:WARNING_MAX] for w in warnings],
               'message': message}
        if read_back:
            out['read_back'] = True
        out.update(extra)
        return out

    # -- create ----------------------------------------------------------------------------

    def create_profile(self, name, project='default', *, description='', config=None, devices=None,
                       confirm_used=False, caller):
        """A new profile `name` (D14, an admin's) in the profiles `project` uses: the answer of
        a write, with action 'created'. A project without features.profiles makes it in default:
        that needs confirm_used. 409 INCUS_PROFILE_EXISTS for a name that is there, 504
        INCUS_PROFILE_UNKNOWN for a create whose answer and read back both failed."""
        client, err = self._prf_write_gate(caller, project, (('name', name),), 'make')
        if err:
            return err
        description = '' if description is None else description
        config = {} if config is None else config
        devices = {} if devices is None else devices
        if not isinstance(description, str):
            return _bad('A description is text', 'description')
        bad = _config_problem(config) or _devices_problem(devices)
        if bad:
            return bad
        config = {k: v for k, v in config.items() if v != ''}
        body = {'name': name, 'description': description, 'config': config, 'devices': devices}
        refused = pol.check_profile(caller, {}, body)
        if refused:
            return refused.result()
        eff, refused = self._prf_eff_for_change(client, project, 'make')
        if refused:
            return refused
        refused = confirm_refusal(name, project, eff, 0, 'make')
        if refused and confirm_used is not True:
            return refused
        held = self._prf_claim(eff, name)
        if held is None:
            return self._prf_busy(name, eff)
        try:
            try:
                there, _etag = self._prf_read(client, eff, name)
            except IncusError as e:
                return self._prf_unread(e, name)
            if there is not None:
                return dict(_failure(f'Project {eff} has a profile {name} already', 409), code=EXISTS, field='name')
            try:
                client.post(api_path('profiles'), body, project=eff)
            except IncusError as e:
                if not _settles_by_reading(e):
                    return _refused(e, name, eff, missing=NO_PROJECT)
                self.logger.warning(f'Create of profile {eff}/{name}: no clear answer ({e.message}), reading it back')
                try:
                    read = self._prf_read(client, eff, name)
                except IncusError:
                    self._prf_hold(held, eff, (name,))
                    return _unknown(name, eff, 'create', project)
                if read[0] is None:
                    return _not_done(name, 'create') if e.status is None else _refused_5xx(e, name, eff)
                if 'already exists' in e.message or state_of(read[0]) != state_of(body):
                    return dict(_failure(f'Project {eff} has a profile {name} now, and not as this create asked '
                                         f'for it: someone else made it, or changed the one this create made',
                                         409), code=EXISTS, field='name')
                return self._prf_done(client, eff, name, 'created', project, read=read, read_back=True,
                                      warnings=[e.message] if e.status else ())
            self.logger.info(f'Profile {eff}/{name} created')
            return self._prf_done(client, eff, name, 'created', project)
        finally:
            self._prf_release(held)

    # -- update ----------------------------------------------------------------------------

    def update_profile(self, name, project='default', *, etag, description=None, config=None, delete=(),
                       devices=None, delete_devices=(), confirm_used=False, caller):
        """Change profile `name` (D14, an admin's) by a diff against it as read now: config
        sets keys ('' removes one), delete removes keys, devices sets devices whole,
        delete_devices removes them, description replaces it. etag: the one the editor
        showed (428 INCUS_ETAG_REQUIRED without, 409 INCUS_CHANGED when the profile is not
        that any more). The answer of a write with action 'updated', changed_keys and changed_devices
        (names, never values) and description_changed. A profile with users, and one of another
        project than the one asked, needs confirm_used. A change that changes nothing sends
        nothing: applied_to_all is None then while guests use the profile (not read)."""
        client, err = self._prf_write_gate(caller, project, (('name', name),), 'change')
        if err:
            return err
        if etag in (None, ''):
            return dict(_failure(f'A change of profile {name} goes with the ETag of the profile as it was shown: '
                                 f'load it and send its etag', 428), code=ETAG_REQUIRED, field='etag')
        want = etag_hex(etag)
        if want is None:
            return _bad('etag is the ETag of the profile as it was shown', 'etag')
        config = {} if config is None else config
        devices = {} if devices is None else devices
        delete = () if delete is None else delete
        delete_devices = () if delete_devices is None else delete_devices
        if description is not None and not isinstance(description, str):
            return _bad('A description is text', 'description')
        bad = _config_problem(config) or _devices_problem(devices) \
            or _names_problem(delete, 'delete', pol.valid_key) \
            or _names_problem(delete_devices, 'delete_devices', pol.valid_device_name)
        if bad:
            return bad
        both = sorted(set(config) & set(delete)) or sorted(set(devices) & set(delete_devices))
        if both:
            return _bad(f'{both[0][:80]} is both set and removed')
        eff, refused = self._prf_eff_for_change(client, project, 'change')
        if refused:
            return refused
        held = self._prf_claim(eff, name)
        if held is None:
            return self._prf_busy(name, eff)
        try:
            try:
                prof, cur = self._prf_read(client, eff, name)
            except IncusError as e:
                return self._prf_unread(e, name)
            if prof is None:
                return dict(_failure(f'No profile {name} in project {eff}', 404), code=NO_PROFILE)
            if cur is None:
                return dict(_failure(f'Incus answered profile {name} without an ETag: PegaProx sends no change it '
                                     f'cannot bind to the profile as it was read', 502), code='INCUS_BAD_RESPONSE')
            if cur != want:
                return dict(_failure(f'Profile {name} changed since it was loaded: load it again and make the '
                                     f'change on what it is now', 409), code=CHANGED)
            old_cfg, old_desc, old_devs = state_of(prof)
            new_cfg = dict(old_cfg)
            for k, v in config.items():
                if v == '':
                    new_cfg.pop(k, None)
                else:
                    new_cfg[k] = v
            for k in delete:
                new_cfg.pop(k, None)
            new_devs = {n: dict(d) for n, d in old_devs.items()}
            new_devs.update({n: dict(d) for n, d in devices.items()})
            for n in delete_devices:
                new_devs.pop(n, None)
            new_desc = old_desc if description is None else description
            old = {'config': old_cfg, 'description': old_desc, 'devices': old_devs}
            body = {'config': new_cfg, 'description': new_desc, 'devices': new_devs}
            refused = pol.check_profile(caller, old, body)
            if refused:
                return refused.result()
            keys = sorted(k for k in set(old_cfg) | set(new_cfg) if old_cfg.get(k) != new_cfg.get(k))
            devs = sorted(n for n in set(old_devs) | set(new_devs) if old_devs.get(n) != new_devs.get(n))
            users = used_count(prof)
            if not keys and not devs and new_desc == old_desc:
                # MK Dec 2026 - the saved profile says nothing of its guests: one that did not take
                # an earlier change is not read here, so with guests it is not known
                return {'success': True, 'name': name, 'project': eff, 'asked': project, 'action': 'updated',
                        'changed': False, 'etag': cur, 'used_by': self._prf_users(prof)[0],
                        'applied_to_all': None if users else True, 'warnings': [],
                        'message': 'Nothing to change' + ('; whether every guest has the profile as it is saved '
                                                          'is not known' if users else '')}
            refused = confirm_refusal(name, project, eff, users, 'change')
            if refused and confirm_used is not True:
                return refused
            changed = {'changed_keys': keys, 'changed_devices': devs, 'description_changed': new_desc != old_desc}
            try:
                client.put(profile_path(name), body, project=eff, etag=f'"{want}"')
            except IncusError as e:
                if e.status == 412:
                    return dict(_failure(f'Profile {name} changed while the change was sent: load it again and '
                                         f'make the change on what it is now', 409), code=CHANGED)
                if not _settles_by_reading(e):
                    return _refused(e, name, eff)
                self.logger.warning(f'Change of profile {eff}/{name}: no clear answer ({e.message}), reading it back')
                self.invalidate('instances')
                try:
                    read = self._prf_read(client, eff, name)
                except IncusError:
                    self._prf_hold(held, eff, (name,))
                    return dict(_unknown(name, eff, 'change', project), **changed)
                if read[0] is None:
                    return dict(_failure(f'Profile {name} of project {eff} is gone: it was deleted while the change '
                                         f'was sent', 404), code=NO_PROFILE)
                now = state_of(read[0])
                if now == state_of(body):
                    why = []
                    if e.status is not None:
                        why.append(e.message)
                    elif users:
                        why.append('Incus did not answer: whether every guest that uses the profile took the '
                                   'change is not known')
                    # MK Dec 2026 - only Incus' own word says a guest did not take it; a lost
                    # answer with guests that use the profile is not known either way
                    applied = False if STILL_SAVED in e.message else (True if users == 0 else None)
                    return self._prf_done(client, eff, name, 'updated', project, before=users, read=read,
                                          read_back=True, warnings=why, applied=applied, **changed)
                if now == (old_cfg, old_desc, old_devs):
                    return _not_done(name, 'change') if e.status is None else _refused_5xx(e, name, eff)
                return dict(_failure(f'Profile {name} was changed by someone else while this change was sent: '
                                     f'whether this one went through cannot be told. Load it again', 409),
                            code=CHANGED)
            self.logger.info(f'Profile {eff}/{name} changed: {", ".join(keys + devs) or "description"}')
            return self._prf_done(client, eff, name, 'updated', project, before=users, **changed)
        finally:
            self._prf_release(held)

    # -- rename ----------------------------------------------------------------------------

    def rename_profile(self, name, new_name, project='default', *, confirm_used=False, caller):
        """Rename profile `name` to `new_name` (D14, an admin's): the answer of a
        write with action 'renamed' and old_name. default is never renamed (403 INCUS_PROFILE_DEFAULT); a used
        one needs confirm_used, as one of another project than the one asked does. Both
        names are claimed, and a lost answer reads both back."""
        client, err = self._prf_write_gate(caller, project, (('name', name), ('new_name', new_name)), 'rename')
        if err:
            return err
        if name == 'default':
            return dict(_failure('The default profile is never renamed', 403), code=DEFAULT)
        if new_name == name:
            return _bad('The new name is the name it has', 'new_name')
        eff, refused = self._prf_eff_for_change(client, project, 'rename')
        if refused:
            return refused
        held = self._prf_claim(eff, name, new_name)
        if held is None:
            return self._prf_busy(name, eff)
        try:
            try:
                prof, _cur = self._prf_read(client, eff, name)
                taken = self._prf_read(client, eff, new_name)[0] if prof is not None else None
            except IncusError as e:
                return self._prf_unread(e, name)
            if prof is None:
                return dict(_failure(f'No profile {name} in project {eff}', 404), code=NO_PROFILE)
            if taken is not None:
                return dict(_failure(f'Project {eff} has a profile {new_name} already', 409), code=EXISTS,
                            field='new_name')
            users = used_count(prof)
            refused = confirm_refusal(name, project, eff, users, 'rename', new_name)
            if refused and confirm_used is not True:
                return refused
            try:
                client.post(profile_path(name), {'name': new_name}, project=eff)
            except IncusError as e:
                if not _settles_by_reading(e):
                    return _refused(e, name, eff)
                self.logger.warning(f'Rename of profile {eff}/{name}: no clear answer ({e.message}), reading it back')
                try:
                    old_now = self._prf_read(client, eff, name)[0]
                    read = self._prf_read(client, eff, new_name)
                except IncusError:
                    self._prf_hold(held, eff, (name, new_name))
                    return dict(_unknown(name, eff, 'rename', project), new_name=new_name)
                if old_now is None and read[0] is not None and state_of(read[0]) == state_of(prof):
                    return self._prf_done(client, eff, new_name, 'renamed', project, before=users, read=read,
                                          read_back=True, warnings=[e.message] if e.status else (), old_name=name)
                if old_now is not None and state_of(old_now) == state_of(prof):
                    # still there as it was: not renamed (a new name taken meanwhile is Incus' 500)
                    return _not_done(name, 'rename') if e.status is None else _refused_5xx(e, name, eff)
                return dict(_failure(f'Profiles {name} and {new_name} of project {eff} changed while the rename was '
                                     f'sent: whether it went through cannot be told. Load them again', 409),
                            code=CHANGED)
            self.logger.info(f'Profile {eff}/{name} renamed to {new_name}')
            return self._prf_done(client, eff, new_name, 'renamed', project, before=users, old_name=name)
        finally:
            self._prf_release(held)

    # -- delete ----------------------------------------------------------------------------

    def delete_profile(self, name, project='default', *, confirm_used=False, caller):
        """Delete profile `name` (D14, an admin's): the answer of a write, action 'deleted'. default
        never (403 INCUS_PROFILE_DEFAULT), one with users never (409 INCUS_PROFILE_IN_USE;
        Incus checks it again in the transaction of the delete), one of another project
        than the one asked with confirm_used."""
        client, err = self._prf_write_gate(caller, project, (('name', name),), 'delete')
        if err:
            return err
        if name == 'default':
            return dict(_failure('The default profile is never deleted', 403), code=DEFAULT)
        eff, refused = self._prf_eff_for_change(client, project, 'delete')
        if refused:
            return refused
        held = self._prf_claim(eff, name)
        if held is None:
            return self._prf_busy(name, eff)
        try:
            try:
                prof, _cur = self._prf_read(client, eff, name)
            except IncusError as e:
                return self._prf_unread(e, name)
            if prof is None:
                return dict(_failure(f'No profile {name} in project {eff}', 404), code=NO_PROFILE)
            users = used_count(prof)
            if users:
                return dict(_failure(f'{_guests_use(users)} profile {name}: a profile in use is not '
                                     f'deleted', 409), code=IN_USE, used_by=users)
            refused = confirm_refusal(name, project, eff, 0, 'delete')
            if refused and confirm_used is not True:
                return refused
            try:
                client.delete(profile_path(name), project=eff)
            except IncusError as e:
                if not _settles_by_reading(e):
                    return _refused(e, name, eff)
                self.logger.warning(f'Delete of profile {eff}/{name}: no clear answer ({e.message}), reading it back')
                try:
                    now = self._prf_read(client, eff, name)[0]
                except IncusError:
                    self._prf_hold(held, eff, (name,))
                    return _unknown(name, eff, 'delete', project)
                if now is None:
                    return self._prf_done(client, eff, name, 'deleted', project, read_back=True,
                                          warnings=[e.message] if e.status else ())
                return _not_done(name, 'delete') if e.status is None else _refused_5xx(e, name, eff)
            self.logger.info(f'Profile {eff}/{name} deleted')
            return self._prf_done(client, eff, name, 'deleted', project)
        finally:
            self._prf_release(held)
