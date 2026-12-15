"""A restore names the server settings restored only when their save went through.

The answer of a restore whose save of the server settings failed carried the error
'Server settings: could not be saved' and next to it restored.server_settings true, and the
restore dialog lists every key under restored beneath its green Restored heading, a true one
with a check mark and a false one with nothing after it. Where the save failed the key is
now left out and only the error names the server settings; a save that went through and a
dry run still say true.

Next to it the answer named under secrets_to_enter the secrets those settings left empty,
and the dialog asked for them as for a restore that landed. A failed save names none.
"""
import io
import json

import pytest

from test_sec_low_migrations import _ADMIN_PW, _BACKUP_PW, _admin_with_password


def _restore(client, mode, dry_run=False):
    import pegaprox.api.settings as settings_api
    data = {'version': 'test', 'export_date': '2026-12-01T10:00:00',
            'server_settings': {'smtp_host': 'mail.example', 'smtp_port': 587,
                                'smtp_user': 'alerts', 'smtp_password': ''}}
    blob = settings_api._encrypt_backup(json.dumps(data), _BACKUP_PW)
    r = client.post('/api/config/restore', content_type='multipart/form-data',
                    data={'user_password': _ADMIN_PW, 'backup_password': _BACKUP_PW, 'mode': mode,
                          'dry_run': 'true' if dry_run else 'false',
                          'backup_file': (io.BytesIO(blob), 'x.pegabackup')})
    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    return r.get_json()


@pytest.mark.parametrize('mode', ['merge', 'overwrite'])
def test_a_save_that_failed_is_not_named_restored(api, seed, monkeypatch, mode):
    import pegaprox.api.settings as settings_api
    admin = _admin_with_password(api, seed)
    monkeypatch.setattr(settings_api, 'save_server_settings', lambda settings: False)

    res = _restore(admin, mode)

    assert 'Server settings: could not be saved' in res['errors'], res
    assert 'server_settings' not in res['restored'], res
    assert 'secrets_to_enter' not in res, 'the dialog asks for secrets of settings that were not written'


@pytest.mark.parametrize('mode', ['merge', 'overwrite'])
def test_a_save_that_went_through_and_a_dry_run_are(api, seed, mode):
    from pegaprox.api.helpers import load_server_settings
    admin = _admin_with_password(api, seed)

    res = _restore(admin, mode, dry_run=True)
    assert res['restored'].get('server_settings') is True and not res['errors'], res
    assert res.get('secrets_to_enter') == [{'setting': 'smtp_password'}], res
    assert load_server_settings().get('smtp_host') != 'mail.example'

    res = _restore(admin, mode)
    assert res['restored'].get('server_settings') is True and not res['errors'], res
    assert res.get('secrets_to_enter') == [{'setting': 'smtp_password'}], res
    assert load_server_settings().get('smtp_host') == 'mail.example'
