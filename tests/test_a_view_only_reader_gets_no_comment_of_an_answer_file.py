"""A view-only reader of an installation profile gets no comment of its answer file.

redact_answer blanked a line only when its key was one of the secret keys, then
checked what was left against the values of the parsed file. The parser drops
comments, so `#root-password = "..."`, the clear password an editor commented out
once its hash was in place, went to every account with autoinstall.view and without
autoinstall.manage, one line above the blanked hash. Every comment is blanked whole
now. An account that may edit the profile still reads the comments as written.
"""
import json
import tomllib

import pytest

from pegaprox.utils.sha512_crypt import sha512_crypt


ANSWER = """\
[global]
keyboard = "de"
country = "de"
fqdn = "pve01.lab.example.com"
mailto = "root@example.com"
timezone = "Europe/Berlin"
root-password = "hunter2-in-the-rack"

[network]
source = "from-dhcp"

[disk-setup]
filesystem = "ext4"
disk-list = ["sda"]
"""

SECRET = 'tulip-crane-harbor-41'
HASHED = sha512_crypt(SECRET, 'rackseven0123456')
SSH_KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ7 ops#1'


def _admin(api, seed):
    return api.as_user(seed.user('root', role='admin'))


def _viewer(api, seed):
    return api.as_user(seed.user('watcher', role='viewer', permissions=['autoinstall.view']))


def _create(client, answer):
    r = client.post('/api/auto-install/profiles', json={'name': 'rack-7 node', 'answer': answer})
    assert r.status_code == 201, r.data
    return r.get_json()


def _hashed_instead(answer):
    return answer.replace('root-password = "hunter2-in-the-rack"',
                          '#root-password = "%s"\nroot-password-hashed = "%s"' % (SECRET, HASHED))


# (label, a value of the file the reader must still get, answer file)
COMMENTED = [
    ('the clear line commented out', '', _hashed_instead(ANSWER)),
    ('with a blank after the hash sign', '',
     _hashed_instead(ANSWER).replace('#root-password', '# root-password')),
    ('after a value', '',
     ANSWER.replace('keyboard = "de"', 'keyboard = "de"  # root is %s' % SECRET)),
    ('after a string that holds a hash sign', 'root#1@example.com',
     ANSWER.replace('mailto = "root@example.com"', "mailto = 'root#1@example.com'  # %s" % SECRET)),
    ('after a multi-line string closed on four quotes', SSH_KEY + ' "rack"',
     ANSWER.replace('keyboard = "de"',
                    'keyboard = "de"\nroot-ssh-keys = ["""%s "rack""""]  # %s' % (SSH_KEY, SECRET))),
    ('after a comment with a quote in it', '',
     ANSWER.replace('keyboard = "de"', 'keyboard = "de"  # don\'t "lose\n# %s' % SECRET)),
    ('inside an array', 'sda',
     ANSWER.replace('disk-list = ["sda"]', 'disk-list = [  # %s\n  "sda",\r\n]  # %s' % (SECRET, HASHED))),
    ('an old subscription key', '',
     ANSWER.replace('timezone = "Europe/Berlin"', 'timezone = "Europe/Berlin"\n#subscription-key = "%s"' % SECRET)),
]


@pytest.mark.parametrize('label,kept,answer', COMMENTED, ids=[c[0] for c in COMMENTED])
def test_a_comment_reaches_no_view_only_reader(api, seed, label, kept, answer):
    assert SECRET not in json.dumps(tomllib.loads(answer)), 'the secret is only in a comment'
    created = _create(_admin(api, seed), answer)
    body = _viewer(api, seed).get(f"/api/auto-install/profiles/{created['id']}").get_json()
    assert body['answer_redacted'] is True
    shown = body['answer']
    assert SECRET not in shown and HASHED not in shown, (label, shown)
    # the reader still gets the file itself, and a hash sign that is part of a string stays
    decoded = tomllib.loads(shown)
    assert decoded['global']['fqdn'] == 'pve01.lab.example.com', (label, shown)
    assert kept in json.dumps(decoded, ensure_ascii=False).replace('\\"', '"'), (label, shown)


def test_whoever_may_edit_the_file_still_reads_its_comments(api, seed):
    answer = _hashed_instead(ANSWER).replace('keyboard = "de"', 'keyboard = "de"  # rack 7, row B')
    admin = _admin(api, seed)
    created = _create(admin, answer)
    body = admin.get(f"/api/auto-install/profiles/{created['id']}").get_json()
    assert body['answer_redacted'] is False
    assert body['answer'] == answer


def test_a_file_without_comments_reads_as_before(api, seed):
    created = _create(_admin(api, seed), ANSWER)
    shown = _viewer(api, seed).get(f"/api/auto-install/profiles/{created['id']}").get_json()['answer']
    assert shown == ANSWER.rstrip('\n').replace('"hunter2-in-the-rack"', '"********"')
