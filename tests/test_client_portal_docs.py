"""docs/client-portal.md names every setting the plugin ships with.

An update keeps a plugin's config.json, so an install from before a setting never gets it
in the file; the page is where a hoster learns the key. It has to list each key of the
shipped config.json, the vm_create block key by key, and the README has to lead there. It
also says what the container create does, and that the VM create asks whose template it is
again right before the clone.
"""
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


def test_every_shipped_setting_is_on_the_page():
    cfg = json.loads(_read('plugins', 'client_portal', 'config.json'))
    doc = _read('docs', 'client-portal.md')

    missing = [k for k in list(cfg) + list(cfg['vm_create']) if f'`{k}`' not in doc]
    assert not missing, f'not on docs/client-portal.md: {missing}'


def test_the_page_says_what_a_hoster_has_to_know():
    doc = _read('docs', 'client-portal.md')

    assert 'Take a template out of `vm_create.templates` before you\ndelete it' in doc
    assert 'An update never touches a plugin\'s `config.json`' in doc
    assert "**The template's network cards as they are.**" in doc
    assert 'is granted to them when it is' in doc


def test_the_page_says_what_the_container_create_does_and_when_the_template_is_asked():
    doc = _read('docs', 'client-portal.md')

    assert '## Customers create containers' in doc
    assert "**Its ID comes from the tenant's VMID range**" in doc
    # the button follows the create's cluster check, a pool's cluster not counting
    assert ('A\n  cluster they reach only through a pool does not count. Without that the button is not\n'
            '  shown and the create is refused with 403.') in doc
    assert 'a quota that cannot be checked refuses the create with 503' in doc
    assert 'has a `portal.ct_create_failed` line with its ID' in doc
    assert 'Whose template it is is asked once more\n  right before the clone' in doc
    assert 'Unicode line or paragraph separator' in doc
    # the slots of the default tenant are shared, and the page keeps saying so
    assert 'tenant that is two for all of its accounts together' in doc


def test_the_readme_leads_there():
    assert '([docs](docs/client-portal.md))' in _read('README.md')
