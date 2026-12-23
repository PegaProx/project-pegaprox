# -*- coding: utf-8 -*-
"""What a node says about its multipath maps, read the same way wherever it is asked - MK Nov 2026

The multipath status and Easy Setup of the datacenter routes and the OCFS2 probe send the
same probe text to a node and read its answer with the same functions, so a map, its paths
and whether Proxmox VE manages multipath there mean one thing in both places.
"""

import re

# a conf.d file name or a WWID that goes into a path we hand out; anything else is shown
# as '?' or gets no path at all
SAFE_NAME = re.compile(r'^[A-Za-z0-9._:@+-]{1,128}\Z')
DM_DEV = re.compile(r'^dm-[0-9]{1,6}\Z')
FIELDS = ('uid', 'bin', 'pkg', 'active', 'conf', 'pvefs', 'pvecfg')

# What this section reads of a node, in one command. Map names, WWIDs and device names
# come back as text and are matched in Python; nothing a node answers is put into a
# command again. /etc/pve/multipath.cfg and its overrides live on pmxcfs, so they are the
# same on every node of the cluster, and pvestatd marks what it writes to conf.d with its
# header. With /etc/pve not mounted neither can be seen: that is "cannot tell", never
# "not managed". A conf.d file name goes out with anything unprintable as '?', so a newline
# in one cannot start a line of its own (an '#end' that hides the files after it).
STATE_PROBE = r'''export LC_ALL=C
printf 'uid=%s\n' "$(id -u)"
if command -v multipathd >/dev/null 2>&1; then echo bin=1; else echo bin=0; fi
printf 'pkg=%s\n' "$(dpkg-query -W -f='${Status}' multipath-tools 2>/dev/null)"
printf 'active=%s\n' "$(systemctl is-active multipathd 2>/dev/null)"
if [ -f /etc/multipath.conf ]; then echo conf=1; else echo conf=0; fi
if mountpoint -q /etc/pve 2>/dev/null; then echo pvefs=1; else echo pvefs=0; fi
if [ -e /etc/pve/multipath.cfg ] || [ -e /etc/pve/multipath-overrides.conf ]; then echo pvecfg=1; else echo pvecfg=0; fi
for f in /etc/multipath/conf.d/*.conf; do
  [ -f "$f" ] || continue
  if head -n 5 -- "$f" 2>/dev/null | grep -q '^# Managed by Proxmox VE\.'; then m=1; else m=0; fi
  n=${f##*/}
  printf 'confd=%s %s\n' "$m" "${n//[![:print:]]/?}"
done
'''

# the maps with their paths and the size of each dm device. A section starts with a line
# of its own beginning with '#', which no map name can (multipath.conf takes it for a
# comment); the empty line before each exit code keeps it off a last line that came
# without a newline
MAPS_PROBE = r'''if [ "$(systemctl is-active multipathd 2>/dev/null)" = active ]; then
  echo '#maps'
  multipathd show maps raw format '%n %w %d %N' 2>/dev/null
  printf '\n#maps_rc=%s\n' "$?"
  echo '#paths'
  multipathd show paths raw format '%m %d %t %T %s' 2>/dev/null
  printf '\n#paths_rc=%s\n' "$?"
  echo '#sizes'
  for b in /sys/block/dm-*; do
    [ -r "$b/size" ] && printf '%s %s\n' "${b##*/}" "$(cat "$b/size")"
  done
fi
'''


def parse(out):
    """(fields, sections) of a probe answer: the key=value lines before the first section,
    and per section its lines and the exit code the node gave for it. ValueError when the
    answer did not come to its end (cut off, truncated, or not a probe answer at all)."""
    fields, sections, cur, ended = {}, {}, None, False
    for line in str(out or '').splitlines():
        if line.startswith('#'):
            tag, sep, val = line[1:].partition('=')
            if tag == 'end' and not sep:
                ended = True
                break
            if sep and tag.endswith('_rc'):
                sec = sections.get(tag[:-3])
                if sec is not None:
                    sec['rc'] = val.strip()
                cur = None
            else:
                cur = sections.setdefault(tag, {'lines': [], 'rc': None})['lines']
            continue
        if cur is not None:
            if line.strip():
                cur.append(line)
            continue
        key, sep, val = line.partition('=')
        if not sep:
            continue
        if key == 'confd':
            fields.setdefault('confd', []).append(val)
        else:
            fields[key] = val.strip()
    if not ended:
        raise ValueError('the answer ended early')
    return fields, sections


def state(fields):
    """What the probe says about the package, the service, the configuration and who
    manages it. ValueError for an answer that misses a line."""
    missing = [k for k in FIELDS if k not in fields]
    if missing:
        raise ValueError(f"the answer misses {', '.join(missing)}")
    if fields['uid'] != '0':
        raise ValueError(f"the probe ran as uid {fields['uid'][:12] or '?'}, not as root")
    conf_d, marked = [], False
    for entry in fields.get('confd', []):
        mark, _sp, name = entry.partition(' ')
        marked = marked or mark == '1'
        # only the list is cut: a Proxmox VE file past the 256th still counts
        if len(conf_d) < 256:
            conf_d.append(name if SAFE_NAME.match(name) else '?')
    if marked or fields['pvecfg'] == '1':
        managed = True
    elif fields['pvefs'] == '1':
        managed = False
    else:
        managed = None
    # dpkg's ${Status} is "want ok state": a package on hold reads "hold ok installed"
    pkg = fields['pkg'].split()
    return {
        'installed': fields['bin'] == '1',
        'package_installed': len(pkg) == 3 and pkg[1] == 'ok' and pkg[2] == 'installed',
        'package_state': fields['pkg'][:60],
        'running': fields['active'] == 'active',
        'service_state': fields['active'][:30],
        'config_exists': fields['conf'] == '1',
        'conf_d': conf_d,
        'managed_by_pve': managed,
    }


def listed(sec):
    """The lines of a section. multipathd answers a list with nothing in it, no maps or no
    paths, with the one line "ok"; a map line has four fields and a path line five, so
    that line alone is an empty list."""
    lines = sec['lines']
    return [] if [ln.strip() for ln in lines] == ['ok'] else lines


def devices(sections):
    """(devices, totals, problem) from the maps, paths and sizes the node listed.

    A path belongs to the map whose name is exactly its first field. The old shell grep
    took every path whose map name began with the name: mpatha also got the paths of
    mpathaa (from the 27th LUN on), an alias db those of db2."""
    totals = {'paths_total': 0, 'paths_active': 0, 'paths_failed': 0}
    maps, paths, sizes = sections.get('maps'), sections.get('paths'), sections.get('sizes')
    if maps is None or paths is None or sizes is None:
        return [], totals, 'multipathd answered only in part'
    if maps['rc'] != '0':
        return [], totals, f"multipathd did not list its maps (exit code {maps['rc'] or '?'})"
    if paths['rc'] != '0':
        return [], totals, f"multipathd did not list its paths (exit code {paths['rc'] or '?'})"
    odd = 0
    by_map = {}
    for line in listed(paths):
        parts = line.split()
        if len(parts) < 4:
            odd += 1
            continue
        # the checker states "i/o pending" and "i/o timeout" are two words
        if parts[3] == 'i/o' and len(parts) > 4 and parts[4] in ('pending', 'timeout'):
            parts[3:5] = [f'i/o {parts[4]}']
        by_map.setdefault(parts[0], []).append({
            'device': parts[1],
            'dm_state': parts[2],
            'path_state': parts[3],
            'host': parts[4] if len(parts) > 4 else '',
        })
    size_of = {}
    for line in sizes['lines']:
        parts = line.split()
        if len(parts) == 2 and DM_DEV.match(parts[0]) and parts[1].isdigit():
            size_of[parts[0]] = int(parts[1]) * 512
    devices = []
    for line in listed(maps):
        parts = line.split()
        if len(parts) != 4 or not DM_DEV.match(parts[2]) or not parts[3].isdigit():
            odd += 1
            continue
        name, wwid, dm_dev, nr = parts
        mine = by_map.get(name, [])
        # MK Dec 2026 - maps and paths are two reads: a path that went in between leaves the
        # map counting more active paths than the path list shows. The smaller count holds
        nr_active = min(int(nr), sum(1 for p in mine if p['dm_state'] == 'active'))
        for p in mine:
            if p['dm_state'] == 'active':
                totals['paths_active'] += 1
            elif p['dm_state'] == 'failed':
                totals['paths_failed'] += 1
            totals['paths_total'] += 1
        size_bytes = size_of.get(dm_dev, 0)
        devices.append({
            'name': name,
            'wwid': wwid,
            # the name that is the same on every node; mpathX is not
            'by_id': f'/dev/disk/by-id/dm-uuid-mpath-{wwid}' if SAFE_NAME.match(wwid) else None,
            'dm_device': dm_dev,
            'active_paths': nr_active,
            'total_paths': len(mine),
            'paths': mine,
            'size_bytes': size_bytes,
            'size_gb': round(size_bytes / (1024**3), 2) if size_bytes else 0,
            'status': 'healthy' if nr_active >= 2 else ('degraded' if nr_active == 1 else 'failed'),
        })
    problem = f'{odd} line(s) of the multipathd answer could not be read' if odd else None
    return devices, totals, problem
