"""firstboot.cmd, the first boot of a Windows guest moved from ESXi (core/v2p_firstboot.cmd).

MK Nov 2026 - the one-shot SYSTEM service PegaProxFirstBoot (offline preparation) or the scheduled
task of the in-guest preparation start it. It runs at a boot nobody watches, so it uses console
tools only: no PowerShell an execution policy (AllSigned, RemoteSigned by group policy) could stop,
except the one signature check back on ESXi that nothing else on Windows can do.
cmd does not run here; these pin what the script does, in which order, and that every value it
reads is one data_cmd() writes. The naming rule of the project is checked over every new file of
the feature.
"""
import pathlib
import re

import pytest

from pegaprox.core import v2p_winprep, v2p_winprep_node as nh

ROOT = pathlib.Path(__file__).resolve().parent.parent
CMD = (ROOT / 'pegaprox' / 'core' / 'v2p_firstboot.cmd').read_text(encoding='ascii')
LINES = CMD.splitlines()
NEW_FILES = ['pegaprox/core/v2p_firstboot.cmd', 'pegaprox/core/v2p_winprep.py', 'pegaprox/core/v2p_winprep_node.py',
             'pegaprox/core/v2p_twostage.py', 'pegaprox/core/v2p_guestprep.py', 'pegaprox/core/v2p_guestprep.ps1',
             'pegaprox/core/esxi_guestops.py', 'docs/esxi-windows-prep.md']


def _label(name):
    m = re.search(rf'^:{re.escape(name)}\s*$', CMD, re.M)
    assert m, f'no label :{name}'
    return m.start()


def _section(start, end):
    return CMD[_label(start):_label(end)]


# --------------------------------------------------------------------------- the file

# the words of the project's naming rule, spelled so this file does not carry them
VENDOR, MGMT = 'vm' + 'ware', 'vc' + 'enter'
# identifiers and paths that keep the word on purpose
_KEPT = ('_mgr', 'manager', '_managers', '_id', '.py', '_vms', '_bulk', '.vm.', 'api')


@pytest.mark.parametrize('rel', NEW_FILES)
def test_the_new_files_keep_the_naming_rule_and_have_no_em_dash(rel):
    text = (ROOT / rel).read_text(encoding='utf-8')
    assert '\u2014' not in text
    low = text.lower()
    for m in re.finditer(VENDOR, low):
        around = low[max(0, m.start() - 12):m.end() + 12]
        assert any(k in around for k in _KEPT), f'{rel} names the vendor: {around!r}'
    assert MGMT not in low


@pytest.mark.parametrize('rel', ['pegaprox/core/v2p_firstboot.cmd', 'pegaprox/core/v2p_guestprep.ps1'])
def test_the_guest_scripts_are_ascii(rel):
    (ROOT / rel).read_bytes().decode('ascii')


def test_the_guest_gets_crlf_line_ends_and_the_same_lines():
    raw = v2p_winprep.firstboot_bytes()
    assert raw.count(b'\r\n') == raw.count(b'\n') and raw.endswith(b'\r\n')
    assert raw.decode('ascii').splitlines() == LINES


def test_every_goto_and_call_target_exists():
    targets = set(re.findall(r'\b(?:goto|call)\s+:(\w+)', CMD, re.I)) - {'eof'}
    for t in targets:
        _label(t)


def test_the_parentheses_of_every_block_close():
    depth = 0
    for n, line in enumerate(LINES, 1):
        s = line.strip()
        if s.lower().startswith('rem') or s.startswith('::'):
            continue
        s = re.sub(r'"[^"]*"', '""', s)
        s = s.replace('(OI)(CI)', '').replace('echo(', 'echo ')
        depth += s.count('(') - s.count(')')
        assert depth >= 0, f'line {n} closes a block nobody opened: {line}'
    assert depth == 0


def test_powershell_only_for_the_signature_check_on_esxi_and_no_console_input():
    code = '\n'.join(ln for ln in LINES if not ln.lstrip().lower().startswith('rem'))
    back = _section('tools_back', 'network')
    outside = code.replace('\n'.join(ln for ln in back.splitlines() if not ln.lstrip().lower().startswith('rem')), '')
    assert 'powershell' not in outside.lower()
    runs = [ln for ln in back.splitlines() if '"!PSX!"' in ln]
    assert len(runs) == 1 and '-ExecutionPolicy Bypass' in runs[0] and '-NoProfile -NonInteractive' in runs[0]
    assert r'-File "%W%\Prepare-KvmMigration.ps1" -Mode ToolsMedia -WorkDir "%W%"' in runs[0]
    low = CMD.lower()
    # timeout.exe fails without a console (session 0), ping waits instead
    assert not re.search(r'^\s*timeout\b', CMD, re.M | re.I) and 'ping -n ' in CMD
    assert '%cd%' not in low, 'CD is cmd\'s current folder'


def test_the_folder_is_locked_by_sid_before_anything_in_it_runs():
    lock = CMD.index('icacls "%W%" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F')
    data = CMD.index('call "%W%\\firstboot-data.cmd"')
    assert lock < data
    assert 'icacls "%W%" /setowner *S-1-5-32-544' in CMD
    # the grants a file written on Linux carries (Everyone) or a user of the guest left go too:
    # /grant:r only replaces the grants of the SIDs it names. On the folder /remove:g takes them,
    # every file in it is reset to what it inherits from the folder (no explicit grant stays)
    strip = CMD.index('icacls "%W%" /remove:g *S-1-1-0 *S-1-5-11 *S-1-5-32-545 *S-1-5-4 /C /Q')
    reset = CMD.index('icacls "%W%\\*" /reset /T /C /Q')
    assert lock < strip < reset < data
    code = [ln for ln in LINES if not ln.lstrip().lower().startswith('rem')]
    assert not [ln for ln in code if 'icacls' in ln and ('Administrators' in ln or 'SYSTEM:' in ln)]


# --------------------------------------------------------------------------- on Proxmox VE

def test_the_steps_on_kvm_run_in_order_and_the_service_goes_last():
    kvm = _section('kvm', 'source')
    order = ['set "MSIARGS=/i "%W%\\%KM_DRIVER_MSI%"', 'set "MSIARGS=/i "%W%\\%KM_AGENT_MSI%"',
             'sc config %%s start= boot', 'call :network', 'pnputil /remove-device', 'set "MSIARGS=/x %KM_TOOLS_CODE%',
             'call :report kvm', 'schtasks /delete /tn PegaProxKvmFirstBoot /f', 'sc delete PegaProxFirstBoot']
    at = [kvm.index(x) for x in order]
    assert at == sorted(at), list(zip(order, at))


def test_each_step_runs_once():
    for marker in ('drivers.done', 'agent.done', 'net.done', 'devices.done', 'tools.done'):
        assert f'if exist "%W%\\{marker}"' in CMD and f'"%W%\\{marker}"' in CMD.replace('(echo done>', '')


def test_the_old_interface_loses_its_address_before_the_new_one_gets_it_and_only_on_kvm():
    apply = _section('apply', 'report')
    clear = apply.index('reg add "!K!" /v EnableDHCP /t REG_DWORD /d 1 /f')
    assert apply.index('if "%TARGET%"=="MAC" (') < clear < apply.index('netsh interface ipv4 set address name=!IDX!')
    for v in ('IPAddress', 'SubnetMask', 'DefaultGateway', 'DefaultGatewayMetric'):
        assert v in apply
    assert 'reg add "!K!" /v NameServer /t REG_SZ /d "" /f' in apply
    assert r'Services\Tcpip\Parameters\Interfaces\!KM_NIC%N%_GUID!' in apply


def test_the_address_goes_by_mac_first_then_by_order_and_carries_gateways_and_dns():
    assign = _section('assign', 'apply')
    assert assign.index('set "NBY%%n=mac"') < assign.index('set "NBY%%n=order"')
    apply = _section('apply', 'report')
    assert 'netsh interface ipv4 add address name=!IDX! address=!KM_NIC%N%_IP%%k! mask=!KM_NIC%N%_MASK%%k!' in apply
    assert 'gateway=!KM_NIC%N%_GW%%k!' in apply and 'gwmetric=' in apply
    assert 'netsh interface ipv4 set dnsservers name=!IDX! source=static address=%%d register=primary validate=no' in apply
    assert 'netsh interface ipv4 add dnsservers name=!IDX! address=%%d index=!D!' in apply


def test_the_interface_list_of_route_print_gives_index_and_mac():
    # the format the scan relies on (the same in every display language)
    sample = ['===========================================================================',
              'Interface List',
              ' 12...bc 24 11 aa bb cc ......Red Hat VirtIO Ethernet Adapter',
              '  7...bc 24 11 00 00 02 ......Red Hat VirtIO Ethernet Adapter #2',
              '  1...........................Software Loopback Interface 1',
              ' 14...00 00 00 00 00 00 00 e0 Microsoft ISATAP Adapter']
    pattern = '^ *[0-9][0-9]*\\.\\.\\.[0-9a-f][0-9a-f] .. .. .. .. .. \\.'
    assert f'findstr /r /i /c:"{pattern}"' in CMD
    # findstr's . is any character as in Python; the scan then wants exactly 12 characters
    pat = re.compile(pattern, re.I)
    got = []
    for line in sample:
        if pat.search(line):
            toks = [t for t in line.split('.') if t != '']   # tokens=1,2 delims=.
            mac = toks[1].replace(' ', '')
            if len(mac) == 12:
                got.append((toks[0].replace(' ', ''), mac))
    assert got == [('12', 'bc2411aabbcc'), ('7', 'bc2411000002')]


def test_the_esxi_guest_tools_go_only_without_a_device_on_their_drivers():
    tools = _section('tools', 'finish')
    uninstall = tools.index('set "MSIARGS=/x %KM_TOOLS_CODE% /qn /norestart REBOOT=ReallySuppress')
    assert tools.index('if not "%KM_TOOLS_UNINSTALL%"=="1" (') < uninstall
    assert tools.index('call :bound pvscsi') < uninstall and tools.index('call :bound vmxnet3ndis6') < uninstall
    # when it fails the service is disabled, never left spinning
    assert 'sc config VMTools start= disabled' in tools
    assert 'call :okcode 0 1605 1641 3010' in tools


def test_tools_the_in_guest_preparation_uninstalled_are_reported_removed_not_kept():
    # a lab run after the in-guest preparation reported "ESXi guest tools: kept" and logged "left
    # installed", while its stage 2 had uninstalled them before the shutdown. That path hands
    # the uninstall to stage 2 (KM_TOOLS_UNINSTALL=0), so this step only says what it finds.
    # The block ran on cmd.exe of a Windows Server 2025 guest: VMTools there -> kept, gone ->
    # absent, gone with released.flag -> removed.
    tools = _section('tools', 'finish')
    skip = tools[tools.index('if not "%KM_TOOLS_UNINSTALL%"=="1" ('):tools.index('call :bound pvscsi')]
    assert skip.index('sc query VMTools >nul 2>&1') < skip.index('if errorlevel 1 (')
    gone = skip[skip.index('if errorlevel 1 ('):skip.index(') else (')]
    assert 'set "TOOLS=absent"' in gone
    assert gone.index('if exist "%W%\\released.flag" (') < gone.index('set "TOOLS=removed"')
    assert 'set "TOOLS=' not in skip[skip.index(') else ('):], 'VMTools still there: kept, as set at the start'


def test_old_devices_are_removed_only_where_pnputil_can():
    dev = _section('devices', 'tools')
    assert dev.index('if not "%KM_REMOVE_DEVICES%"=="1" (') < dev.index('pnputil /remove-device "!KM_OLDDEV%%n!"')
    assert nh.REMOVE_DEVICE_BUILD == 19041


def test_a_package_name_that_is_empty_never_deletes_the_folder():
    for line in LINES:
        if 'del /q' in line and 'MSI%' in line:
            assert line.lstrip().startswith('if defined KM_'), line


def test_an_address_that_did_not_go_back_is_tried_again_at_the_next_boots():
    fin = _section('finish', 'source')
    assert 'set "STATE=partial"' in fin and 'if !BOOTS! geq 3 set "STATE=failed"' in fin
    assert fin.index('if "!STATE!"=="partial" (') < fin.index('sc delete PegaProxFirstBoot')


# --------------------------------------------------------------------------- back on ESXi

def test_on_esxi_it_acts_only_after_the_guest_was_released():
    src = _section('source', 'tools_back')
    assert src.index('if not exist "%W%\\released.flag" exit /b 0') < src.index('call :boots')
    assert 'set "TARGET=SRCMAC"' in src
    assert src.index('call :tools_back') < src.index('call :network')
    assert 'sc delete PegaProxFirstBoot' not in src


def test_a_folder_that_is_a_link_runs_nothing_and_writes_nothing():
    head = CMD[:_label('nodata')]
    check = head.index('if not "!WATTR:l=!"=="!WATTR!" exit /b 1')
    assert head.index('for %%I in ("%W%") do set "WATTR=%%~aI"') < check
    # before the log, the icacls walk and the data: all of them would go through the link
    assert check < head.index('icacls "%W%"') and check < head.index('call "%W%\\firstboot-data.cmd"')
    assert 'call :log' not in head[:check]


def test_the_tools_come_back_silently_and_only_from_a_checked_copy():
    back = _section('tools_back', 'network')
    assert 'set "TCD=%W%\\tools-setup.exe"' in back
    assert 'start "" /wait "!TCD!" /s /v"/qn REBOOT=R"' in back
    # nothing found on a drive is started: no drive letters, no file name of the CD here
    assert 'for %%d in' not in back and 'setup64.exe' not in back and ':\\' not in back.replace('%W%\\', '')
    assert back.index('-Mode ToolsMedia') < back.index('if not errorlevel 1 if exist "!TCD!" set "FOUND=1"') < \
        back.index('start "" /wait "!TCD!"')
    assert back.count('set "TCD=') == 1, 'the path run is never anything but the copy'
    assert back.index('start "" /wait "!TCD!"') < back.rindex('del /q "!TCD!"')


def test_the_script_name_is_the_one_the_in_guest_preparation_copies_there():
    from pegaprox.core import v2p_guestprep
    ps = (ROOT / 'pegaprox' / 'core' / 'v2p_guestprep.ps1').read_text(encoding='ascii')
    assert "$SCRIPT_NAME = 'Prepare-KvmMigration.ps1'" in ps and v2p_guestprep.SCRIPT_NAME == 'Prepare-KvmMigration.ps1'
    assert CMD.count('Prepare-KvmMigration.ps1') >= 2


def test_auto_mode_tells_kvm_from_esxi_and_leaves_kvm_to_the_service():
    head = CMD[:_label('nodata')]
    assert 'if /i "%MODE%"=="auto" if not "%PLATFORM%"=="kvm" goto :source' in head
    assert 'sc query PegaProxFirstBoot' in head
    plat = _section('platform', 'boots')
    assert 'QEMU' in plat and 'Standard PC' in plat


# --------------------------------------------------------------------------- the data contract

def test_every_value_the_script_reads_is_one_the_data_holds():
    read = set()
    for name in re.findall(r'KM_(?:[A-Z0-9_]|%%[a-z]|%N%|%TARGET%)+', CMD):
        if '%TARGET%' in name:
            continue        # KM_NICn_MAC on Proxmox, KM_NICn_SRCMAC on ESXi: asserted below
        read.add(re.sub(r'\d+', 'n', re.sub(r'%%[a-z]|%N%', 'n', name)).rstrip('_'))
    moved = [{'guid': '{11111111-2222-3333-4444-555555555555}', 'mac': '005056aabbcc', 'target_mac': 'bc2411000001',
              'instance': r'PCI\VEN_15AD&DEV_07B0&SUBSYS_07B015AD&REV_01\FF565000CCBBAAFE00',
              'ipv4': [{'ip': '10.0.0.5', 'prefix': 24}, {'ip': '10.0.0.6', 'prefix': 24}],
              'gateway': [{'ip': '10.0.0.1', 'metric': 1}, {'ip': '10.0.0.2', 'metric': 0}], 'dns': ['1.1.1.1']}]
    data = nh.data_cmd('t1', 20348, moved, 'a.msi', 'b.msi', '{ABCDEF01-2345-6789-ABCD-EF0123456789}', True,
                       [moved[0]['instance']]).decode()
    written = {re.sub(r'\d+', 'n', k) for k in re.findall(r'set "(KM_[A-Z0-9_]+)=', data)}
    # KM_NICn_<TARGET> is KM_NICn_MAC on Proxmox and KM_NICn_SRCMAC on ESXi
    missing = {r for r in read if r not in written and r not in ('KM_NICn', 'KM_NICn_n')}
    assert not missing, missing
    assert {'KM_NICn_MAC', 'KM_NICn_SRCMAC'} <= written


# --------------------------------------------------------------------------- what a step reports

def test_an_old_device_counts_as_removed_only_when_pnputil_removed_it():
    # MK Dec 2026 - a failed pnputil said removed, and an older build's skip read as removed later
    dev = _section('devices', 'tools')
    assert 'set /p DEVS=<"%W%\\devices.done"' in dev and 'set "DEVS=removed"\n    goto :tools' not in dev
    skip = dev[dev.index('if not "%KM_REMOVE_DEVICES%"=="1" ('):dev.index('if not defined KM_OLDDEVS')]
    assert 'set "DEVS=skipped"' in skip and '(echo skipped)>"%W%\\devices.done"' in skip
    loop = dev[dev.index('for /l %%n in (1,1,%KM_OLDDEVS%) do ('):]
    assert 'if not exist "%W%\\olddev%%n.done"' in loop
    assert loop.index('set "RC=!errorlevel!"') < loop.index('call :okcode 0 3010') < \
        loop.index('(echo done)>"%W%\\olddev%%n.done"')
    assert 'set "DEVS=partial"' in loop
    assert 'if "!DEVS!"=="removed" (echo removed>"%W%\\devices.done")' in dev
    assert 'if "!DEVS!"=="partial" if !BOOTS! geq 3 (echo partial>"%W%\\devices.done")' in dev


def test_a_driver_or_agent_package_that_failed_keeps_the_first_boot_for_the_next_boot():
    kvm = _section('kvm', 'source')
    drv = kvm[kvm.index('set "MSIARGS=/i "%W%\\%KM_DRIVER_MSI%"'):kvm.index('\n:agent\n')]
    assert drv.index('set "DRV=failed"') < drv.index('set "DRV=installed"')
    agent = kvm[kvm.index('set "MSIARGS=/i "%W%\\%KM_AGENT_MSI%"'):kvm.index('\n:agent_start\n')]
    assert agent.index('sc query QEMU-GA') < agent.index('set "AGT=failed"') < agent.index('set "AGT=installed"')
    fin = _section('finish', 'source')
    assert 'if "!DRV!"=="failed" set "STATE=partial"' in fin and 'if "!AGT!"=="failed" set "STATE=partial"' in fin
    # the packages and the service stay while the state is partial
    assert fin.index('if "!STATE!"=="partial" (\n    set "MSG=') < fin.index('del /q "%W%\\%KM_DRIVER_MSI%"')
    assert '"drivers":"!DRV!","agent":"!AGT!"' in _section('report', 'msiexec')


def test_back_on_esxi_the_recovery_stays_pending_until_the_guest_tools_are_back():
    src = _section('source', 'tools_back')
    net = src.index('call :network')
    check = src.index('sc query VMTools >nul 2>&1', net)
    assert check < src.index('set "TOOLS=missing"') < src.index('call :report esxi')
    assert src.index('if !BOOTS! geq 5 set "STATE=failed"') < src.index('call :report esxi')
    assert src.index('if "!STATE!"=="partial" (\n    set "MSG=') < src.index('del /q "%W%\\released.flag"')


def test_a_nic_is_applied_only_when_each_of_its_settings_went_on():
    apply = _section('apply', 'report')
    assert 'set "NICERR="' in apply
    for what in ('address !KM_NIC%N%_IP%%k!', 'gateway !KM_NIC%N%_GW%%k!', 'dns %%d'):
        assert f'if errorlevel 1 set "NICERR=!NICERR! {what}"' in apply, what
    # the DNS fallback without validate=no is what counts, the first try may fail on old Windows
    dns = apply[apply.index('for %%d in (!KM_NIC%N%_DNS!) do ('):]
    first = dns.index('register=primary validate=no')
    assert first < dns.index('register=primary >>') < dns.index('if errorlevel 1 set "NICERR=!NICERR! dns %%d"')
    assert 'if errorlevel 1 set "REGERR=1"' in apply and 'if defined REGERR set "NICERR=!NICERR! old interface"' in apply
    bad = apply[apply.index('if defined NICERR ('):apply.index('"applied":true')]
    assert 'set "NET_OK=0"' in bad and '"applied":false' in bad and 'goto :eof' in bad


def test_back_on_esxi_the_service_a_failed_uninstall_disabled_is_turned_on_again():
    # MK Dec 2026 - Live Mirror boots the guest on Proxmox VE from the source's own disks: the
    # service the first boot there disabled stayed off on ESXi while the guest counted as restored
    kvm = _section('tools', 'tools_done')
    src = _section('source', 'tools_back')
    on = _section('tools_on', 'network')
    assert 'set "TOOLS=disabled"' in kvm and '(echo !TOOLS!)>"%W%\\tools.done"' in CMD
    assert src.index('if exist "%W%\\tools.done" call :tools_on') < src.index('call :network')
    # only the one the first boot disabled, never one an admin disabled
    assert on.index('if not "!WAS!"=="disabled" goto :eof') < on.index('sc config VMTools start= auto')
    assert on.index('sc config VMTools start= auto') < on.index('sc start VMTools') < \
        on.index('del /q "%W%\\tools.done"')
    # still off: the recovery stays pending for the next boot
    assert src.index('if "!TOOLS!"=="disabled" set "STATE=partial"') < src.index('call :report esxi')
