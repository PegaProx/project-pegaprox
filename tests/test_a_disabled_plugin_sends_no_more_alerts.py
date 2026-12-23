"""A plugin that is unloaded takes its alert handler with it.

The notifications plugin hangs its handler into the list every alert is handed to
(pegaprox.globals._notification_handlers) when it registers. Unloading a plugin, which a
disable and a reload do, dropped its routes and its module but left the handler there:
the disabled plugin went on sending every alert to ntfy and Apprise until a restart, and
loading it again added the new module's function next to the old one, so each alert went
out twice. The real plugin is loaded here the way the plugin manager loads it. MK
"""
import shutil
from pathlib import Path

import pytest

import pegaprox.api.plugins as plugins_api
from pegaprox.globals import _notification_handlers

ROOT = Path(__file__).resolve().parent.parent


def _mine():
    return [h for h in _notification_handlers
            if str(getattr(h, '__module__', '')).startswith('plugins.notifications')]


@pytest.fixture
def plugin_dir(tmp_path, monkeypatch):
    shutil.copytree(ROOT / 'plugins' / 'notifications', tmp_path / 'notifications')
    monkeypatch.setattr(plugins_api, 'PLUGINS_DIR', str(tmp_path))
    before = list(_notification_handlers)
    yield tmp_path
    plugins_api.unload_plugin('notifications')
    _notification_handlers[:] = before


def test_an_unloaded_plugin_leaves_no_handler_behind(plugin_dir):
    ok, err = plugins_api.load_plugin(None, 'notifications')
    assert ok, err
    assert len(_mine()) == 1

    plugins_api.unload_plugin('notifications')

    assert _mine() == [], 'the disabled plugin still gets every alert'


def test_loading_it_again_leaves_one_handler(plugin_dir):
    for _ in range(3):
        ok, err = plugins_api.load_plugin(None, 'notifications')
        assert ok, err
        plugins_api.unload_plugin('notifications')
    ok, err = plugins_api.load_plugin(None, 'notifications')
    assert ok, err

    assert len(_mine()) == 1, f'{len(_mine())} handlers: each alert goes out that often'


def test_the_handlers_of_pegaprox_itself_stay(plugin_dir):
    def core_handler(*a, **kw):
        return None
    core_handler.__module__ = 'pegaprox.api.push'
    _notification_handlers.append(core_handler)
    ok, err = plugins_api.load_plugin(None, 'notifications')
    assert ok, err

    plugins_api.unload_plugin('notifications')

    assert core_handler in _notification_handlers
    _notification_handlers.remove(core_handler)
