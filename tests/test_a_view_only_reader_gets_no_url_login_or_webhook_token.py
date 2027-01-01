"""A view-only reader of an installation profile gets no login or token out of a URL,
and no auth-token of a webhook section.

redact_answer knew a secret by its key alone, and only the root passwords and the
subscription key were on the list. A user:password@ in first-boot.url, a ?token= in
a URL and the auth-token of a [post-installation-webhook] section went out as
stored, in a reply marked answer_redacted, and callback_url and
callback_effective_url never passed through it at all. Host and path stay visible,
so the reader can still tell which script is fetched and who is told. Whoever may
edit the profile gets every field exactly as stored.
"""
import json
import tomllib

import pytest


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

URL_LOGIN = 'Mirror-Pass-51'
HOOK_TOKEN = 'cmdb-hook-token-7d41e9'
FIRST_BOOT = 'https://provision:%s@mirror.example.net/pve/first-boot.sh' % URL_LOGIN
ELSEWHERE = ANSWER + ('\n[first-boot]\nsource = "from-url"\nordering = "fully-up"\nurl = "%s"\n'
                      '\n[post-installation-webhook]\nurl = "https://cmdb.example.net/api/hosts/installed"\n'
                      'auth-token = "%s"\n' % (FIRST_BOOT, HOOK_TOKEN))


def _admin(api, seed):
    return api.as_user(seed.user('root', role='admin'))


def _viewer(api, seed):
    return api.as_user(seed.user('watcher', role='viewer', permissions=['autoinstall.view']))


def _create(client, **over):
    payload = {'name': 'rack-7 node', 'answer': ANSWER}
    payload.update(over)
    r = client.post('/api/auto-install/profiles', json=payload)
    assert r.status_code == 201, r.data
    return r.get_json()


def _shown(api, seed, pid):
    return _viewer(api, seed).get(f'/api/auto-install/profiles/{pid}').get_json()


def test_view_only_gets_neither_the_webhook_token_nor_the_login_of_a_url(api, seed):
    created = _create(_admin(api, seed), answer=ELSEWHERE)
    body = _shown(api, seed, created['id'])
    assert body['answer_redacted'] is True
    assert URL_LOGIN not in body['answer'] and HOOK_TOKEN not in body['answer'], body['answer']
    shown = tomllib.loads(body['answer'])
    assert shown['first-boot']['url'] == 'https://%s@mirror.example.net/pve/first-boot.sh' % '[REDACTED]'
    assert shown['post-installation-webhook']['url'] == 'https://cmdb.example.net/api/hosts/installed'
    assert shown['post-installation-webhook']['auth-token'] == '********'
    kept = _admin(api, seed).get(f"/api/auto-install/profiles/{created['id']}").get_json()
    assert kept['answer'] == ELSEWHERE and kept['answer_redacted'] is False


URL_SPELLINGS = [
    ('user part only', 'url = "https://%s@mirror.example.net/pve/first-boot.sh"' % URL_LOGIN),
    ('literal string', "url = '%s'" % FIRST_BOOT),
    ('escaped @', 'url = "%s"' % FIRST_BOOT.replace('@', '\\u0040')),
    ('scheme in capitals', 'url = "%s"' % FIRST_BOOT.replace('https', 'HTTPS')),
    ('@ in the password', 'url = "%s"' % FIRST_BOOT.replace(URL_LOGIN, 'p@' + URL_LOGIN)),
    ('no path', 'url = "%s"' % FIRST_BOOT.replace('/pve/first-boot.sh', '')),
    # spellings a parser of the browser kind reads as https://provision:...@mirror... all the same
    ('one slash', 'url = "%s"' % FIRST_BOOT.replace('://', ':/')),
    ('no slashes', 'url = "%s"' % FIRST_BOOT.replace('://', ':')),
    ('backslashes', "url = '%s'" % FIRST_BOOT.replace('://', ':\\\\')),
    ('a tab in the slashes', 'url = "%s"' % FIRST_BOOT.replace('://provision:', ':/\\t/')),
    ('another scheme', 'url = "%s"' % FIRST_BOOT.replace('https', 'ftp')),
    ('token in the query', 'url = "https://mirror.example.net/first-boot.sh?token=%s&v=2"' % URL_LOGIN),
    ('escaped ?', 'url = "https://mirror.example.net/first-boot.sh\\u003ftoken=%s"' % URL_LOGIN),
    ('in a comment', 'url = "https://mirror.example.net/first-boot.sh"\n# was %s' % FIRST_BOOT),
]


@pytest.mark.parametrize('label,line', URL_SPELLINGS, ids=[s[0] for s in URL_SPELLINGS])
def test_no_spelling_of_a_url_secret_reaches_a_view_only_reader(api, seed, label, line):
    answer = ELSEWHERE.replace('url = "%s"' % FIRST_BOOT, line)
    assert answer != ELSEWHERE
    assert URL_LOGIN in json.dumps(tomllib.loads(answer)) or label == 'in a comment'
    created = _create(_admin(api, seed), answer=answer)
    shown = _shown(api, seed, created['id'])['answer']
    assert URL_LOGIN not in shown, (label, shown)
    try:
        decoded = tomllib.loads(shown)
    except tomllib.TOMLDecodeError:
        decoded = {}
    assert URL_LOGIN not in json.dumps(decoded), (label, shown)


@pytest.mark.parametrize('form', [
    'post-installation-webhook = { url = "https://cmdb.example.net/h", auth-token = "%s" }\n',
    '[post-installation-webhook]\nurl = "https://cmdb.example.net/h"\n"auth-token" = "%s"\n',
    '[post-installation-webhook]\nurl = "https://cmdb.example.net/h"\nauth_token = "%s"\n',
], ids=['inline table', 'quoted key', 'snake_case'])
def test_any_spelling_of_the_webhook_token_reaches_no_view_only_reader(api, seed, form):
    answer = ANSWER.replace('[network]', (form % HOOK_TOKEN) + '\n[network]', 1)
    assert HOOK_TOKEN in json.dumps(tomllib.loads(answer))
    created = _create(_admin(api, seed), answer=answer)
    assert HOOK_TOKEN not in _shown(api, seed, created['id'])['answer']


def test_a_url_without_a_secret_is_shown_as_it_is(api, seed):
    answer = ELSEWHERE.replace(FIRST_BOOT, 'https://mirror.example.net:8443/first-boot.sh?v=2')
    # an '@' with no login in front: the mail address and the comment of an SSH key
    answer = answer.replace('[network]', 'root-ssh-keys = ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 ops@laptop"]\n\n[network]', 1)
    created = _create(_admin(api, seed), answer=answer)
    shown = _shown(api, seed, created['id'])['answer']
    assert 'url = "https://mirror.example.net:8443/first-boot.sh?v=2"' in shown
    assert 'mailto = "root@example.com"' in shown and 'ops@laptop' in shown


def test_view_only_gets_the_callback_url_without_its_login(api, seed):
    callback = 'https://installer:%s@proxy.example.com/api/auto-install/progress?key=%s' % (URL_LOGIN, HOOK_TOKEN)
    admin = _admin(api, seed)
    created = _create(admin, callback_url=callback)
    w = _viewer(api, seed)
    listed = w.get('/api/auto-install/profiles')
    one = w.get(f"/api/auto-install/profiles/{created['id']}")
    for r in (listed, one):
        assert r.status_code == 200
        text = r.get_data(as_text=True)
        assert URL_LOGIN not in text and HOOK_TOKEN not in text, text
    got = one.get_json()
    assert got['callback_url'] == 'https://proxy.example.com/api/auto-install/progress?key=[REDACTED]'
    assert got['callback_effective_url'] == got['callback_url']
    # an account that may edit gets the stored value: the form posts it back on every save
    assert admin.get('/api/auto-install/profiles').get_json()['profiles'][0]['callback_url'] == callback
    mine = admin.get(f"/api/auto-install/profiles/{created['id']}").get_json()
    assert mine['callback_url'] == callback and mine['callback_effective_url'] == callback


def test_a_callback_login_that_cannot_be_taken_off_is_not_shown_at_all(api, seed):
    # with three slashes urlsplit finds no host and so no login; a fetcher finds both
    created = _create(_admin(api, seed), callback_url='https:///installer:%s@proxy.example.com/progress' % URL_LOGIN)
    w = _viewer(api, seed)
    for r in (w.get('/api/auto-install/profiles'), w.get(f"/api/auto-install/profiles/{created['id']}")):
        assert URL_LOGIN not in r.get_data(as_text=True)
    assert _shown(api, seed, created['id'])['callback_url'] == '[REDACTED]'


def test_view_only_gets_a_callback_url_without_a_secret_as_it_is(api, seed):
    callback = 'https://proxy.example.com:8443/api/auto-install/progress?site=rack7'
    created = _create(_admin(api, seed), callback_url=callback)
    w = _viewer(api, seed)
    assert w.get('/api/auto-install/profiles').get_json()['profiles'][0]['callback_url'] == callback
    got = _shown(api, seed, created['id'])
    assert got['callback_url'] == callback and got['callback_effective_url'] == callback
    # and the URL we build ourselves for a profile that names none
    plain = _create(_admin(api, seed), name='rack-8 node')
    ours = _shown(api, seed, plain['id'])['callback_effective_url']
    assert ours.endswith('/api/auto-install/progress') and 'REDACTED' not in ours
