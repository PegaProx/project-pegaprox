"""OCFS2 jobs and the helpers that write and read the domains.

  a) A job holds its claim from its start until it ends; a second job for the same claim
     is refused with the id of the holder, also after the lease of the first ran out (the
     next active marks such a job interrupted, nothing else lets go of it). Jobs with
     other claims run side by side. An end is written once and frees claim and lease.
  b) The step log keeps no secret: the values a job hides, a private key and a long run
     of base64 come out the way nodejobs takes them out, a line is cut at MESSAGE_MAX and
     the log stops at LOG_MAX lines.
  c) The jobs that ended more than 90 days ago go with their logs; a running one stays
     however old it is.
  d) The write helpers refuse what no node could take before the database sees it, and a
     LUN or a volume in two places: a datastore on a heartbeat LUN, a heartbeat LUN another
     domain formatted, a LUN of another domain's datastore, a region UUID another domain
     heartbeats on.
  e) The reads: one domain only from its own cluster, the WWIDs every domain uses, the
     names of all domains. A table that cannot be read raises, it never reads as "no
     domains".

MK Nov 2026
"""
import json
import time
from datetime import datetime, timezone

import pytest

from pegaprox.core import ocfs2_files as F
from pegaprox.core import ocfs2_state as st
from pegaprox.core.nodejobs import LOG_MAX, MESSAGE_MAX
from test_ocfs2_schema_refuses_rows_no_node_could_hold import fs_uuid, region, seed_domain, wwid

CLAIM = 'domain:pptest000001'
DAY = 86400
NOW = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc).timestamp()


# --- a) claims -----------------------------------------------------------------------------

def test_a_second_job_for_the_same_claim_is_refused_with_the_holder(db):
    first = st.start_job('c1', 'grow', CLAIM, 'inst-a', 60)
    with pytest.raises(st.ClaimHeld) as e:
        st.start_job('c1', 'add-node', CLAIM, 'inst-b', 60)
    assert e.value.job_id == first
    assert [j['id'] for j in st.list_jobs('c1')] == [first]


def test_a_lease_that_ran_out_does_not_let_go_of_the_claim(db, monkeypatch):
    first = st.start_job('c1', 'grow', CLAIM, 'inst-a', 60)
    assert st.get_job(first)['lease_until'] <= int(time.time()) + 60
    later = time.time() + 3600
    monkeypatch.setattr(st.time, 'time', lambda: later)
    with pytest.raises(st.ClaimHeld):
        st.start_job('c1', 'grow', CLAIM, 'inst-b', 60)


def test_other_claims_run_side_by_side_and_an_end_frees_the_claim(db):
    a = st.start_job('c1', 'grow', CLAIM, 'inst-a', 60)
    b = st.start_job('c1', 'grow', 'domain:pptest000002', 'inst-a', 60)
    assert st.finish_job(a, 'failed', 'stopped by the admin') is True
    assert st.finish_job(a, 'done') is False                 # written once
    job = st.get_job(a)
    assert (job['state'], job['holder'], job['lease_until'], job['error']) == \
        ('failed', '', 0, 'stopped by the admin')
    assert job['finished_at']
    c = st.start_job('c1', 'grow', CLAIM, 'inst-b', 60)
    assert st.get_job(b)['state'] == 'running' and st.get_job(c)['holder'] == 'inst-b'


@pytest.mark.parametrize('state', ['running', 'ok', ''])
def test_a_job_ends_in_one_of_the_end_states(db, state):
    a = st.start_job('c1', 'grow', CLAIM, 'inst-a', 60)
    with pytest.raises(st.Ocfs2StateError):
        st.finish_job(a, state)
    assert st.get_job(a)['state'] == 'running'


@pytest.mark.parametrize('kw', [
    {'claim': 'pptest000001'}, {'claim': 'domain:pp test'}, {'kind': 'Grow'}, {'holder': ''},
    {'lease_seconds': 5}, {'lease_seconds': 7200}, {'lease_seconds': '60'}, {'cluster_id': ''},
    {'domain': 'nope'}, {'digest': 'xyz'},
])
def test_a_job_with_a_value_it_cannot_have_is_not_started(db, kw):
    args = dict(cluster_id='c1', kind='grow', claim=CLAIM, holder='inst-a', lease_seconds=60)
    args.update(kw)
    extra = {k: args.pop(k) for k in ('domain', 'digest') if k in args}
    with pytest.raises(st.Ocfs2StateError):
        st.start_job(args['cluster_id'], args['kind'], args['claim'], args['holder'], args['lease_seconds'], **extra)
    assert st.list_jobs('c1') == []


# --- b) the step log -----------------------------------------------------------------------

PEM = '-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----'
BLOB = ('QWxhZGRpbjpvcGVuIHNlc2FtZQ' * 12)


def test_the_step_log_keeps_no_secret(db):
    job = st.start_job('c1', 'create', CLAIM, 'inst-a', 60)
    st.log_job_step(job, 'login', 'ok', 'chap secret Hunter2-chap went to node11', hidden=('Hunter2-chap',))
    st.log_job_step(job, 'key', 'ok', f'node said {PEM} and {BLOB}')
    st.log_job_step(job, 'pw Hunter2-chap', 'ok', 'two\nlines Hunter2-chap', hidden=['Hunter2-chap', None, ''])
    st.finish_job(job, 'failed', 'login with Hunter2-chap refused', hidden=('Hunter2-chap',))

    raw = db.conn.execute('SELECT steps, error FROM ocfs2_jobs WHERE id = ?', (job,)).fetchone()
    text = raw[0] + raw[1]
    assert 'Hunter2-chap' not in text and 'PRIVATE KEY' not in text and BLOB[:60] not in text
    steps = st.get_job(job)['steps']
    assert steps[0]['message'] == 'chap secret *** went to node11'
    assert '[private key]' in steps[1]['message'] and '[blob]' in steps[1]['message']
    assert steps[2]['step'] == 'pw ***' and steps[2]['message'] == 'two lines ***'
    assert st.get_job(job)['error'] == 'login with *** refused'


def test_a_line_is_cut_and_the_log_stops_when_it_is_full(db):
    job = st.start_job('c1', 'create', CLAIM, 'inst-a', 60)
    assert st.log_job_step(job, 'long', 'ok', 'x ' * MESSAGE_MAX) is True
    assert len(st.get_job(job)['steps'][0]['message']) == MESSAGE_MAX
    steps = [{'at': '2026-11-29T12:00:00+00:00', 'step': 's', 'state': 'ok', 'message': ''}] * LOG_MAX
    db.conn.execute('UPDATE ocfs2_jobs SET steps = ? WHERE id = ?', (json.dumps(steps), job))
    db.conn.commit()
    assert st.log_job_step(job, 'one more', 'ok', 'lost') is False
    assert len(st.get_job(job)['steps']) == LOG_MAX
    assert st.log_job_step('0' * 16, 'x', 'ok') is False


# --- c) 90 days ----------------------------------------------------------------------------

def _aged(db, job, days, state='done'):
    at = datetime.fromtimestamp(NOW - days * DAY, timezone.utc).isoformat(timespec='seconds')
    db.conn.execute('UPDATE ocfs2_jobs SET state = ?, finished_at = ?, updated_at = ?, created_at = ? WHERE id = ?',
                    (state, None if state == 'running' else at, at, at, job))
    db.conn.commit()


def test_jobs_that_ended_more_than_ninety_days_ago_go(db):
    jobs = {}
    for label, days, state in (('old', 91, 'done'), ('young', 89, 'failed'), ('edge-in', 90 - 1 / DAY, 'partial'),
                               ('edge-out', 90 + 1 / DAY, 'interrupted'), ('running', 400, 'running')):
        jobs[label] = st.start_job('c1', 'grow', f'domain:pp{label[:4]}', 'inst-a', 60)
        _aged(db, jobs[label], days, state)

    assert st.prune_jobs(now=NOW) == 2

    left = {j['id'] for j in st.list_jobs('c1')}
    assert left == {jobs['young'], jobs['edge-in'], jobs['running']}


def test_a_job_without_an_end_time_goes_by_its_last_update(db):
    job = st.start_job('c1', 'grow', CLAIM, 'inst-a', 60)
    _aged(db, job, 120)
    db.conn.execute("UPDATE ocfs2_jobs SET state = 'interrupted', finished_at = NULL WHERE id = ?", (job,))
    db.conn.commit()
    assert st.prune_jobs(now=NOW) == 1 and st.get_job(job) is None


# --- d) the write helpers ------------------------------------------------------------------

HB = {'wwid': wwid(8, 1), 'uuid': region(8, 1), 'role': 'heartbeat', 'array_key': 'array-1', 'array_source': 'admin'}
DOMAIN = dict(cluster_id='c1', name='ppcheck00001', threshold=31, nodes=[], luns=[HB])


def _hb(**kw):
    return [dict(HB, **kw)]


@pytest.mark.parametrize('kw', [
    {'name': 'ppCHECK00001'}, {'name': 'check0000001'}, {'cluster_id': ''}, {'cluster_id': 5},
    {'threshold': 2}, {'threshold': 62}, {'threshold': True}, {'threshold': 31.0},
    {'luns': []}, {'luns': [dict(HB, wwid=wwid(8, i), uuid=region(8, i)) for i in range(33)]},
    {'luns': _hb(wwid='/dev/sdb')}, {'luns': [{'wwid': wwid(8, 1), 'role': 'heartbeat'}]},
    {'luns': _hb(path='/dev/sdb')}, {'luns': [HB, dict(HB, uuid=region(8, 2))]},
    {'luns': [HB, dict(HB, wwid=wwid(8, 2))]}, {'luns': _hb(array_key='a\nb')}, {'luns': _hb(array_key='a,b')},
    {'luns': _hb(uuid='xyz')}, {'luns': _hb(origin='datastore')}, {'luns': _hb(origin='kept', former_storeid='9x')},
    {'luns': _hb(array_source='guess')}, {'luns': _hb(region_pref='always')},
    # a region of role datastore without the datastore it names
    {'luns': _hb(role='datastore')}, {'luns': 'nope'},
    {'nodes': 'node1'}, {'nodes': [{'node': 'node1', 'number': 1, 'ip': '10.0.0.1'},
                                   {'node': 'node2', 'number': 1, 'ip': '10.0.0.2'}]},
    {'display_name': 'x' * 65}, {'display_name': 'tab\there'}, {'region_target': 2}, {'region_target': 6},
    {'region_target': '4'}, {'primary_array': 'a,b'}, {'placement_ack': 'x' * 81},
    {'aio_autofix': 1}, {'pause_on_error': 1}, {'ha_expected': 'yes'}, {'created_by': 'x' * 200},
    {'datastore': 'ds1'}, {'datastore': {'storeid': 'ds1'}},
])
def test_a_domain_no_node_could_take_is_refused_before_the_database(db, kw):
    with pytest.raises(st.Ocfs2StateError):
        st.insert_domain(**dict(DOMAIN, **kw))
    assert st.list_domains() == []


def test_a_domain_keeps_the_region_of_a_heartbeat_lun_in_one_form(db):
    st.insert_domain(**dict(DOMAIN, luns=_hb(uuid='b1c2d3e4-0a0b-4c0d-8e0f-a1b2c3d4e5f6')))
    assert st.get_domain('ppcheck00001')['regions'][0]['uuid'] == 'B1C2D3E40A0B4C0D8E0FA1B2C3D4E5F6'


@pytest.mark.parametrize('node,number,ip', [
    ('node.example', 1, '10.0.0.1'), ('-n', 1, '10.0.0.1'), ('node1', 255, '10.0.0.1'), ('node1', True, '10.0.0.1'),
    ('node1', 1, '010.0.0.1'), ('node1', 1, '10.0.0'), ('node1', 1, '0.0.0.0'), ('node1', 1, '127.0.0.1'),
    ('node1', 1, '224.0.0.1'), ('node1', 1, '255.255.255.255'), ('node1', 1, '::1'), ('node1', 1, ' 10.0.0.1'),
])
def test_a_node_no_domain_could_take_is_refused(db, node, number, ip):
    st.insert_domain(**DOMAIN)
    with pytest.raises(st.Ocfs2StateError):
        st.insert_domain_node('ppcheck00001', node, number, ip)
    assert st.get_domain('ppcheck00001')['nodes'] == []


def test_a_node_of_a_domain_that_is_not_there_is_refused(db):
    with pytest.raises(st.Ocfs2StateError, match='no domain'):
        st.insert_domain_node('ppnone000001', 'node1', 1, '10.0.0.1')


DATASTORE = dict(storeid='ds1', wwid=wwid(8, 0xd0), fs_uuid=fs_uuid(8), slots=8, cluster_size=1048576,
                 size_bytes=10 ** 11, localalloc_mb=4096, snapshot_mode='internal')


@pytest.mark.parametrize('kw', [
    {'snapshot_mode': None}, {'snapshot_mode': 'chain'}, {'snapshot_mode': 'Internal'}, {'fill_limit': 79},
    {'fill_limit': 96}, {'fill_limit': 90.0}, {'cluster_size': 2048}, {'cluster_size': 4096.0},
    {'cluster_size': True}, {'slots': 0}, {'slots': 256}, {'size_bytes': 0}, {'localalloc_mb': -1},
    {'localalloc_mb': 40000}, {'fs_uuid': 'not-a-uuid'}, {'fs_uuid': ''}, {'wwid': '../sda'},
    {'storeid': 'a'}, {'storeid': '9ds'}, {'storeid': 'ds/1'},
])
def test_a_datastore_no_node_could_take_is_refused(db, kw):
    st.insert_domain(**DOMAIN)
    with pytest.raises(st.Ocfs2StateError):
        st.insert_datastore('ppcheck00001', **dict(DATASTORE, **kw))
    assert st.get_domain('ppcheck00001')['datastores'] == []


def test_a_datastore_takes_a_volume_uuid_in_either_form_and_keeps_one(db):
    st.insert_domain(**DOMAIN)
    st.insert_datastore('ppcheck00001', **dict(DATASTORE, fs_uuid='c0ffee00-1234-4abc-9def-0123456789ab'))
    ds = st.get_domain('ppcheck00001')['datastores'][0]
    assert ds['fs_uuid'] == 'C0FFEE0012344ABC9DEF0123456789AB' and ds['fill_limit'] == 90


def test_a_datastore_on_a_heartbeat_lun_is_refused(db):
    st.insert_domain(**DOMAIN)
    with pytest.raises(st.Ocfs2StateError, match='belongs to domain ppcheck00001'):
        st.insert_datastore('ppcheck00001', **dict(DATASTORE, wwid=wwid(8, 1)))


def test_a_lun_of_another_domain_is_refused_in_either_role(db):
    other = seed_domain(1, 'c2')
    taken = st.get_domain(other)
    with pytest.raises(st.Ocfs2StateError, match=other):
        st.insert_domain(**dict(DOMAIN, luns=_hb(wwid=taken['datastores'][0]['wwid'])))
    with pytest.raises(st.Ocfs2StateError, match=other):
        st.insert_domain(**dict(DOMAIN, luns=_hb(wwid=taken['regions'][2]['wwid'])))
    # the volume counts as well: the same region on another LUN is a copy of it
    with pytest.raises(st.Ocfs2StateError, match=other):
        st.insert_domain(**dict(DOMAIN, luns=_hb(uuid=taken['regions'][1]['uuid'])))
    with pytest.raises(st.Ocfs2StateError, match=other):
        st.insert_domain(**dict(DOMAIN, luns=_hb(uuid=taken['datastores'][0]['fs_uuid'])))
    assert st.list_domains('c1') == []
    st.insert_domain(**DOMAIN)
    with pytest.raises(st.Ocfs2StateError, match=other):
        st.insert_datastore('ppcheck00001', **dict(DATASTORE, wwid=taken['regions'][0]['wwid']))
    with pytest.raises(st.Ocfs2StateError):
        st.insert_datastore('ppcheck00001', **dict(DATASTORE, wwid=taken['datastores'][0]['wwid']))
    with pytest.raises(st.Ocfs2StateError, match=other):
        st.insert_datastore('ppcheck00001', **dict(DATASTORE, fs_uuid=taken['regions'][2]['uuid']))
    assert st.get_domain('ppcheck00001')['datastores'] == []


# --- e) the reads --------------------------------------------------------------------------

def test_a_domain_is_read_from_its_own_cluster_only(db):
    name = seed_domain(1, 'c1')
    assert st.get_domain(name, 'c1')['cluster_id'] == 'c1'
    assert st.get_domain(name, 'c2') is None
    assert st.get_domain('PPTEST000001') is None and st.get_domain(None) is None
    assert [d['name'] for d in st.list_domains('c1')] == [name] and st.list_domains('c2') == []
    job = st.start_job('c1', 'grow', CLAIM, 'inst-a', 60)
    assert st.get_job(job, 'c1')['id'] == job and st.get_job(job, 'c2') is None
    assert st.get_job('../etc') is None


def test_the_luns_and_names_every_domain_uses(db):
    a = seed_domain(1, 'c1')
    b = seed_domain(2, 'c2')
    used = st.wwids_in_use()
    assert used[wwid(1, 0xa0)] == {'cluster_id': 'c1', 'domain': a, 'role': 'heartbeat', 'origin': 'formatted',
                                   'storeid': '', 'former_storeid': '', 'region': True}
    assert used[wwid(2, 0xd0)] == {'cluster_id': 'c2', 'domain': b, 'role': 'datastore', 'origin': 'datastore',
                                   'storeid': 'ocfs2data2', 'former_storeid': '', 'region': False}
    assert len(used) == 8
    volumes = st.uuids_in_use()
    assert volumes[region(1, 2)] == {'cluster_id': 'c1', 'domain': a, 'role': 'heartbeat', 'wwid': wwid(1, 0xa2),
                                     'storeid': '', 'region': True}
    assert volumes[fs_uuid(2)]['storeid'] == 'ocfs2data2' and len(volumes) == 8
    assert st.managed_names() == {a, b}


def test_a_domain_reads_back_with_its_nodes_by_number_and_its_datastores(db):
    name = seed_domain(1, 'c1', nodes=3)
    d = st.get_domain(name)
    assert d['heartbeat_mode'] == 'global' and d['threshold'] == 61 and d['display_name'] == 'SAN 1'
    assert d['generation'] == F.generation(d) and d['aio_autofix'] is True and d['created_by'] == 'root'
    assert (d['region_target'], d['primary_array'], d['placement_ack'], d['retired'], d['pending'],
            d['ha_expected'], d['pause_on_error']) == (4, '', '', [], None, True, False)
    assert [(lun['wwid'], lun['role'], lun['position'], lun['storeid']) for lun in d['luns']] == \
        [(wwid(1, 0xa0 + i), 'heartbeat', i + 1, '') for i in range(3)] + [(wwid(1, 0xd0), 'datastore', None,
                                                                            'ocfs2data1')]
    assert [r['wwid'] for r in d['regions']] == [wwid(1, 0xa0 + i) for i in range(3)]
    assert [(n['node'], n['number'], n['ip']) for n in d['nodes']] == \
        [('node11', 1, '10.0.1.1'), ('node12', 2, '10.0.1.2'), ('node13', 3, '10.0.1.3')]
    ds = d['datastores'][0]
    assert (ds['storeid'], ds['slots'], ds['cluster_size'], ds['size_bytes'], ds['localalloc_mb'],
            ds['fill_limit'], ds['snapshot_mode']) == ('ocfs2data1', 8, 1048576, 100 * 2 ** 30, 4096, 85,
                                                       'volume-chain')
    assert (ds['preallocation'], ds['guest_trim'], ds['space_reclaim'], ds['fs_features']) == \
        ('metadata', False, 'daily', '')


@pytest.mark.parametrize('read,table', [
    (lambda: st.list_domains('c1'), 'ocfs2_datastores'), (lambda: st.list_domains(), 'ocfs2_domain_nodes'),
    (lambda: st.get_domain('pptest000001'), 'ocfs2_datastores'), (st.managed_names, 'ocfs2_domains'),
    (st.wwids_in_use, 'ocfs2_datastores'), (lambda: st.list_jobs('c1'), 'ocfs2_jobs'),
    (lambda: st.get_domain('pptest000001'), 'ocfs2_luns'), (st.wwids_in_use, 'ocfs2_luns'),
    (st.uuids_in_use, 'ocfs2_luns'), (st.list_kernels, 'ocfs2_kernels'),
])
def test_a_table_that_cannot_be_read_raises_rather_than_reading_as_none(db, read, table):
    seed_domain(1, 'c1')
    db.conn.execute(f'DROP TABLE {table}')
    db.conn.commit()
    with pytest.raises(Exception, match='no such table'):
        read()
