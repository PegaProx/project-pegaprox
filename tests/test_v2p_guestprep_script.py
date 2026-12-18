"""The PowerShell script of the in-guest Windows preparation (core/v2p_guestprep.ps1).

MK Nov 2026 - PegaProx runs it in the source guest over the ESXi guest operations when a Windows
login is given, and an admin can download it (GET /api/vmware/guest-prep-script) and run it by
hand: the same bytes both ways. It does not run here (no PowerShell on the test hosts; when pwsh
is on PATH, it is parsed). These pin what it must and must never do.
"""
import json
import pathlib
import re
import shutil
import subprocess

import pytest

from pegaprox.core import v2p_guestprep as gp

ROOT = pathlib.Path(__file__).resolve().parent.parent
PS = (ROOT / 'pegaprox' / 'core' / 'v2p_guestprep.ps1').read_text(encoding='ascii')


def _fn(name):
    m = re.search(rf'^function {re.escape(name)}\b.*?^}}', PS, re.M | re.S)
    assert m, name
    return m.group(0)


def test_the_automatic_run_and_the_download_are_the_same_bytes():
    assert gp.script_bytes() == (ROOT / 'pegaprox' / 'core' / 'v2p_guestprep.ps1').read_bytes()
    assert gp.SCRIPT_FILE.endswith('v2p_guestprep.ps1')


def test_it_ships_with_the_updater():
    files = json.loads((ROOT / 'version.json').read_text())['update_files']
    for f in ('pegaprox/core/v2p_guestprep.ps1', 'pegaprox/core/v2p_firstboot.cmd', 'pegaprox/core/v2p_guestprep.py',
              'pegaprox/core/v2p_winprep.py', 'pegaprox/core/v2p_winprep_node.py', 'pegaprox/core/v2p_twostage.py',
              'pegaprox/core/esxi_guestops.py'):
        assert f in files, f


def test_the_modes_and_the_log():
    assert "[ValidateSet('Probe', 'Start', 'Run', 'Manual', 'ToolsMedia')]" in PS
    assert "(Join-Path $env:ProgramData 'KVMMigration')" in PS and "'migrate.log'" in PS


def test_nothing_is_run_from_text():
    low = PS.lower()
    for bad in ('invoke-expression', 'iex ', '-encodedcommand', 'downloadstring', 'downloadfile', 'start-bitstransfer',
                'invoke-webrequest', 'net.webclient'):
        assert bad not in low, bad
    assert 'ConvertFrom-Json' in PS


def test_the_work_folder_is_locked_by_sid():
    init = _fn('Initialize-WorkDir')
    assert "*{0}:(OI)(CI)F' -f $SID_SYSTEM" in init and "'/inheritance:r', '/grant:r'" in init
    assert "$SID_SYSTEM = 'S-1-5-18'" in PS and "$SID_ADMINS = 'S-1-5-32-544'" in PS
    assert 'Administrators:' not in init and 'SYSTEM:' not in init
    assert 'ReparsePoint' in init


def test_the_drivers_go_into_the_driver_store_both_ways():
    stage1 = _fn('Invoke-Stage1')
    assert "'/add-driver', (Join-Path $root '*.inf'), '/subdirs', '/install'" in stage1
    assert "@('-i', '-a', $inf.FullName)" in stage1


def test_the_tasks_run_as_system_and_the_first_boot_one_runs_firstboot_cmd():
    assert PS.count("New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest") == 2
    fb = _fn('Register-FirstBootTask')
    assert 'New-ScheduledTaskTrigger -AtStartup' in fb and "'firstboot.cmd'" in fb and 'auto' in fb
    assert 'cmd.exe' in fb and 'powershell' not in fb.lower()
    assert 'FirstBoot' not in re.search(r"ValidateSet\([^)]*\)", PS).group(0)


def test_the_guest_tools_are_found_through_the_service_folder_not_their_name():
    find = _fn('Find-GuestToolsUninstall')
    assert 'Get-GuestToolsProgram' in find and 'InstallLocation' in find and 'WindowsInstaller' in find
    assert "Name='VMTools'" in _fn('Get-GuestToolsProgram')
    assert 'DisplayName' not in find


def test_stage_two_records_the_release_first_then_releases_the_address_before_the_uninstall():
    # MK Dec 2026 - released.flag is what the first boot task back on ESXi goes by: written
    # after the release, a failed write left a released guest nothing would put back
    s2 = _fn('Invoke-Stage2')
    flag = s2.index("$flag = Join-Path $WorkDir 'released.flag'")
    check = s2.index("$recorded = (([IO.File]::ReadAllText($flag)) -eq 'released')")
    gate = s2.index('if ($recorded) {')
    rel = s2.index('Clear-StaticIPv4')
    unin = s2.index('Uninstall-GuestTools')
    reg = s2.index('Clear-InterfaceRegistry')
    assert flag < check < gate < rel < unin < reg < s2.index('shutdown.exe')
    # without the record nothing destructive runs, the guest still shuts down for the copy
    other = s2[s2.index('} else {', gate):s2.index("if (-not $Shutdown)")]
    assert 'Clear-StaticIPv4' not in other and 'Uninstall-GuestTools' not in other


def test_a_shutdown_that_was_refused_is_asked_again_and_else_fails_the_run():
    s2 = _fn('Invoke-Stage2')
    after = s2[s2.index("$rc = Invoke-Native 'shutdown.exe'"):]
    assert '@(0, 1190) -notcontains $rc' in after and 'Stop-Computer -Force -ErrorAction Stop' in after
    assert after.index("Write-Status 'failed'") < after.index('throw (') < after.index('Remove-PegaTask $TASK_PREPARE')
    assert "Invoke-Native 'shutdown.exe' @('/s', '/t', '5', '/f', '/d', 'p:4:1') | Out-Null" not in s2


def test_an_adapter_counts_as_released_only_when_windows_said_so():
    clear = _fn('Clear-StaticIPv4')
    assert '$code = [int]$r.ReturnValue' in clear and '@(0, 1) -notcontains $code' in clear
    assert clear.index('@(0, 1) -notcontains $code') < clear.index('$n++')
    assert "throw ('{0} adapter(s) released, still static: {1}'" in clear


def test_a_go_first_seen_after_the_deadline_is_not_taken():
    run = _fn('Invoke-Run')
    loop = run[run.index('while ($true) {'):run.index('if ($why) {')]
    assert loop.index('Test-Path -LiteralPath $abort') < loop.index('(Get-Date) -ge $deadline') < \
        loop.index('Test-Path -LiteralPath $go')


def test_the_san_policy_of_a_guest_that_stays_on_esxi_goes_back():
    s1 = _fn('Invoke-Stage1')
    step = s1[s1.index("'data disks online on the new controller'"):]
    assert step.index("'sanpolicy.txt'") < step.index("SetValue('SanPolicy', 1")
    assert "if ($null -eq $was) { $text = 'none' }" in step
    back = _fn('Restore-SanPolicy')
    assert "@('none', '1', '2', '3', '4') -notcontains $was" in back and "DeleteValue('SanPolicy', $false)" in back
    run = _fn('Invoke-Run')
    for part in (run[run.index('} catch {'):run.index("Write-Status 'ready'")],
                 run[run.index('if ($why) {'):run.index("Write-Status 'stage2'")]):
        assert 'Restore-SanPolicy' in part
    assert 'Restore-SanPolicy' in _fn('Invoke-Manual')
    # and back on ESXi after a switchover the first boot task does it
    cmd = (ROOT / 'pegaprox' / 'core' / 'v2p_firstboot.cmd').read_text(encoding='ascii')
    src = cmd[cmd.index('\n:source'):cmd.index('\n:tools_back')]
    assert 'if exist "%W%\\sanpolicy.txt" call :san_back' in src
    san = cmd[cmd.index('\n:san_back'):cmd.index('\n:network')]
    assert 'for %%v in (none 1 2 3 4) do if "!SANWAS!"=="%%v" set "SANOK=1"' in san
    assert san.index('if not defined SANOK goto :eof') < san.index('reg add "!PK!" /v SanPolicy /t REG_DWORD')


def test_the_run_waits_for_go_or_abort_within_its_deadline():
    run = _fn('Invoke-Run')
    assert "'go.flag'" in run and "'abort.flag'" in run and 'go_wait_seconds' in run
    assert run.index("Write-Status 'ready'") < run.index('Invoke-Stage2')
    # the abort and the deadline take the tasks away and change nothing destructive
    ab = run[run.index('if ($why) {'):run.index("Write-Status 'stage2'")]
    assert 'Remove-PegaTask $TASK_FIRSTBOOT' in ab and 'Invoke-Stage2' not in ab


def test_the_network_saved_in_stage_one_is_tagged_with_the_run_and_the_device():
    s1 = _fn('Invoke-Stage1')
    assert "source = 'guest'; run = $Cfg.run" in s1
    assert 'PNPDeviceID' in _fn('Get-Adapters') and 'instance =' in _fn('Get-Adapters')


def test_an_automatic_gateway_metric_stays_automatic():
    # GatewayCostMetric is 0 for the automatic metric: kept as 0, firstboot.cmd then gives netsh
    # no gwmetric. A truthiness test turned it into an explicit 1.
    ad = _fn('Get-Adapters')
    assert '$metric = 0' in ad and '$null -ne $m[$i]' in ad
    assert '-and $m[$i])' not in ad and '$metric = 1' not in ad


def test_the_files_the_node_trusts_belong_to_the_administrators():
    # the node takes netconfig.json and released.flag of the copied disk only when SYSTEM or the
    # Administrators own them; a run by hand on a client writes them as the admin's own account
    s1, s2 = _fn('Invoke-Stage1'), _fn('Invoke-Stage2')
    assert s1.index("Write-JsonFile (Join-Path $WorkDir 'netconfig.json')") < \
        s1.index("Set-AdminOwner (Join-Path $WorkDir 'netconfig.json')")
    assert s2.index("[IO.File]::WriteAllText($flag, 'released'") < s2.index('Set-AdminOwner $flag')
    own = _fn('Set-AdminOwner')
    assert "'/setowner', ('*' + $SID_ADMINS)" in own and 'throw' in own


def test_stage_one_saves_the_signer_of_the_guest_tools_through_their_service():
    s1 = _fn('Invoke-Stage1')
    step = s1[s1.index("'signer of the ESXi guest tools'"):s1.index("'first boot task'")]
    assert 'Get-GuestToolsProgram' in step and 'Get-SignerOrg' in step and "'tools-signer.txt'" in step
    assert '-BestEffort' in step
    prog = _fn('Get-GuestToolsProgram')
    assert "Name='VMTools'" in prog and 'DisplayName' not in prog
    sig = _fn('Get-SignerOrg')
    assert "$sig.Status -ne 'Valid'" in sig and 'Get-AuthenticodeSignature -FilePath $Path' in sig
    assert "'tools-signer.txt', 'tools-setup.exe'" in _fn('Remove-StaleFiles')


def test_the_tools_media_mode_takes_only_a_signed_installer_from_a_cd_drive_and_checks_its_copy():
    tm = _fn('Invoke-ToolsMedia')
    assert "[string]$d.DriveType -ne 'CDRom'" in tm and '[IO.DriveInfo]::GetDrives()' in tm
    assert "'tools-signer.txt'" in tm and 'exit 3' in tm
    first = tm.index('(Get-SignerOrg $src) -ne $want')
    copy = tm.index('Copy-Item -LiteralPath $src -Destination $dest -Force')
    again = tm.index('(Get-SignerOrg $dest) -eq $want')
    assert first < copy < again < tm.index('exit 0')
    assert "$dest = Join-Path $WorkDir 'tools-setup.exe'" in tm
    # the copy goes when the check of the copy fails, and nothing here starts an installer
    assert 'Remove-Item -LiteralPath $dest' in tm and 'Start-Process' not in tm and 'Invoke-Installer' not in tm
    assert "'ToolsMedia' { Invoke-ToolsMedia }" in PS


def test_the_probe_tells_a_filtered_token_from_an_account_that_is_no_administrator():
    # on the lab (Windows Server 2025, UAC on) a local administrator other than the built-in one
    # got its full token through the guest operations, and an account outside the Administrators
    # was refused with the UAC text all the same; whoami lists the Administrators SID of a
    # filtered token for deny only, and none for an account that is no member
    fa = _fn('Test-FilteredAdmin')
    assert '& whoami.exe /groups /fo csv /nh' in fa and "'\"' + $SID_ADMINS + '\"'" in fa
    probe = _fn('Invoke-Probe')
    gate = probe[probe.index('if (-not (Test-Elevated))'):probe.index('Initialize-WorkDir')]
    assert gate.index('$filtered = Test-FilteredAdmin') < gate.index('if ($filtered) { exit 10 }') < \
        gate.index('exit 11')


def test_the_tools_media_mode_takes_setup_exe_on_64_bit_when_there_is_no_setup64_exe():
    # the guest tools ISO of ESXi 8.0.3 holds setup.exe alone, a 64-bit installer: a lab
    # rollback that looked for setup64.exe only left the guest without its tools and network
    tm = _fn('Invoke-ToolsMedia')
    assert "if ($arch -ne 'x86') { $names = @('setup64.exe', 'setup.exe') }" in tm
    assert "$names = @('setup.exe')" in tm
    pick = tm[tm.index('foreach ($n in $names)'):tm.index('if (-not $src) { continue }')]
    assert 'Test-Path -LiteralPath $p -PathType Leaf' in pick and 'break' in pick


def test_the_config_from_pegaprox_is_typed_data():
    rc = _fn('Read-Config')
    assert "$run -notmatch '^[A-Za-z0-9-]{1,64}$'" in rc and '$NAME_RE' in rc and '-is [bool]' in rc


@pytest.mark.skipif(not shutil.which('pwsh'), reason='no PowerShell on this host')
def test_powershell_parses_it():
    path = ROOT / 'pegaprox' / 'core' / 'v2p_guestprep.ps1'
    cmd = ("$e=$null; [System.Management.Automation.Language.Parser]::ParseFile('%s',[ref]$null,[ref]$e) | Out-Null; "
           "if ($e) { $e | ForEach-Object { $_.Message }; exit 1 }" % path)
    out = subprocess.run(['pwsh', '-NoProfile', '-Command', cmd], capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stdout + out.stderr
