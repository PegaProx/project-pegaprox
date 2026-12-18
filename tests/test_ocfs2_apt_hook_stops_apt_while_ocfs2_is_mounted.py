"""The apt hook of the OCFS2 nodes (packaging/ocfs2/ocfs2-apt-hook, run by DPkg::Pre-Install-Pkgs
with version 3 of apt's package list):

  * while an OCFS2 filesystem is mounted it stops any action on ocfs2-tools and on the packages
    domain.conf holds with it, removals included
  * other packages pass, and with nothing mounted everything passes; /dlm (ocfs2_dlmfs) is no
    OCFS2 mount
  * mounted and a list it cannot read (no version, no end of the configuration, garbage):
    it stops apt rather than guess
  * the apt.conf snippet runs it with version 3

MK Nov 2026
"""
import os

import pytest

from _ocfs2_scripts import PKG, ScriptNode

CONF = 'VERSION 3\nAPT::Architecture=amd64\nDir::Etc=etc/apt/\n\n'


def _line(pkg, action='/var/cache/apt/archives/x.deb'):
    return f'{pkg} 1.8.8-3 amd64 same < 1.8.8-4 amd64 same {action}\n'


@pytest.fixture
def node(tmp_path):
    n = ScriptNode(os.path.realpath(tmp_path))
    n.f('proc/self/mounts', 'ocfs2_dlmfs /dlm ocfs2_dlmfs rw,relatime 0 0\n'
                            '/dev/mapper/x /mnt/pve/ocfsdata ocfs2 rw,relatime,heartbeat=global 0 0\n')
    return n


@pytest.mark.parametrize('pkg, action', [
    ('ocfs2-tools', '/var/cache/apt/archives/ocfs2-tools_1.8.8-4_amd64.deb'),
    ('ocfs2-tools', '**REMOVE**'),
    ('ocfs2-tools:amd64', '**CONFIGURE**'),
    ('libglib2.0-0t64', '/var/cache/apt/archives/libglib.deb'),
])
def test_while_mounted_it_stops_apt_on_a_held_ocfs2_package(node, pkg, action):
    out = node.run_file('ocfs2-apt-hook', data=CONF + _line('vim') + _line(pkg, action))
    assert out.returncode == 1
    assert 'keeps apt off ' + pkg.split(':')[0] in out.stderr and '/mnt/pve/ocfsdata' in out.stderr


def test_other_packages_pass_and_without_a_mount_everything_passes(node):
    assert node.run_file('ocfs2-apt-hook', data=CONF + _line('vim') + _line('libc-bin')).returncode == 0
    node.f('proc/self/mounts', 'ocfs2_dlmfs /dlm ocfs2_dlmfs rw,relatime 0 0\n')
    assert node.run_file('ocfs2-apt-hook', data=CONF + _line('ocfs2-tools', '**REMOVE**')).returncode == 0
    assert node.run_file('ocfs2-apt-hook', data='garbage').returncode == 0


@pytest.mark.parametrize('data', ['', 'VERSION 1\n\nocfs2-tools\n', 'garbage\n',
                                  'VERSION 3\nAPT::Architecture=amd64\nocfs2-tools 1 amd64 same < 2 amd64 same x\n'])
def test_while_mounted_a_list_it_cannot_read_stops_apt(node, data):
    out = node.run_file('ocfs2-apt-hook', data=data)
    assert out.returncode == 1 and 'stopping' in out.stderr


def test_a_broken_domain_conf_still_guards_ocfs2_tools(node):
    node.f('etc/pegaprox/ocfs2/domain.conf', 'HELD=$(reboot),Libc6\n')
    assert node.run_file('ocfs2-apt-hook', data=CONF + _line('libglib2.0-0t64')).returncode == 0
    assert node.run_file('ocfs2-apt-hook', data=CONF + _line('ocfs2-tools')).returncode == 1


def test_apt_runs_the_hook_with_version_3_of_its_list():
    with open(os.path.join(PKG, 'apt-90-pegaprox-ocfs2')) as fh:
        text = fh.read()
    assert 'DPkg::Pre-Install-Pkgs { "/usr/lib/pegaprox/ocfs2-apt-hook"; };' in text
    assert 'DPkg::Tools::Options::/usr/lib/pegaprox/ocfs2-apt-hook::Version "3";' in text


def test_a_domain_conf_that_cannot_be_read_stops_apt_and_a_missing_one_guards_ocfs2_tools(node):
    # MK Dec 2026 - an unreadable file is no empty HELD list: the packages held with ocfs2-tools
    # are not known then, so nothing passes
    conf = node.path('etc/pegaprox/ocfs2/domain.conf')
    os.unlink(conf)
    os.mkdir(conf)
    out = node.run_file('ocfs2-apt-hook', data=CONF + _line('libglib2.0-0t64'))
    assert out.returncode == 1 and 'cannot be read' in out.stderr and 'stopping' in out.stderr
    os.rmdir(conf)
    assert node.run_file('ocfs2-apt-hook', data=CONF + _line('libglib2.0-0t64')).returncode == 0
    assert node.run_file('ocfs2-apt-hook', data=CONF + _line('ocfs2-tools')).returncode == 1
