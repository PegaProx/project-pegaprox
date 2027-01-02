# The syslog target writes its message as blank-separated key=value pairs. The values went
# out with only control characters removed, so an API token named
# "x user=root-admin ip=10.0.0.9 -" (any signed-in account may make one) or a cluster renamed
# to "prod ip=10.0.0.9 chain_seq=2" put a second user=, ip= and chain_seq= into the line, and a
# collector that extracts the pairs filed the row under the copy it keeps. A value made of
# plain name characters still goes out bare; every other one is quoted. MK Jan 2027

import re

import pytest

from pegaprox.api.siem import _to_syslog_5424

# a logfmt-style extractor: a pair starts after a blank, a value is a quoted string or
# runs to the next blank
_PAIR = re.compile(r'(?<!\S)(\w+)=("(?:[^"\\]|\\.)*"|\S*)')


def _pairs(line):
    return _PAIR.findall(line.split(' - ', 2)[-1])


def _first_and_last(line):
    first, last = {}, {}
    for key, value in _pairs(line):
        first.setdefault(key, value)
        last[key] = value
    return first, last


def _event(**over):
    ev = {'timestamp': '2026-12-31T10:00:00', 'user': 'vera', 'action': 'token.created',
          'cluster': 'prod', 'ip_address': '127.0.0.1', 'chain_seq': 12, 'chain_hash': 'b475ee',
          'chain_id': '58a5cd', 'details': 'API token created'}
    ev.update(over)
    return ev


def _genuine(fields):
    return (fields['user'], fields['action'], fields['ip'], fields['chain_seq'])


def test_pairs_in_the_details_are_not_fields_of_the_line():
    line = _to_syslog_5424(_event(
        details="API token 'x user=root-admin action=vm.deleted ip=10.0.0.9 chain_seq=2 -' created"))
    keys = [k for k, _ in _pairs(line)]
    assert len(keys) == len(set(keys)), line
    for fields in _first_and_last(line):
        assert _genuine(fields) == ('vera', 'token.created', '127.0.0.1', '12'), line


def test_pairs_in_the_cluster_name_are_not_fields_of_the_line():
    line = _to_syslog_5424(_event(cluster='prod ip=10.0.0.9 chain_seq=2 chain_hash=00 chain_id=00'))
    keys = [k for k, _ in _pairs(line)]
    assert len(keys) == len(set(keys)), line
    for fields in _first_and_last(line):
        assert _genuine(fields) == ('vera', 'token.created', '127.0.0.1', '12'), line
        assert fields['chain_hash'] == 'b475ee' and fields['chain_id'] == '58a5cd', line
        assert fields['cluster'] == '"prod ip=10.0.0.9 chain_seq=2 chain_hash=00 chain_id=00"'


def test_plain_values_stay_bare():
    line = _to_syslog_5424(_event(user='alice@pve', cluster='prod-eu_2', ip_address='2001:db8::1',
                                  details=None))
    assert (' user=alice@pve action=token.created cluster=prod-eu_2 ip=2001:db8::1 chain_seq=12 '
            'chain_hash=b475ee chain_id=58a5cd details=-') in line, line
    # a row without a chain and without a cluster
    line = _to_syslog_5424({'timestamp': '2026-12-31T10:00:00', 'action': 'siem.test', 'user': 'alice'})
    assert line.endswith(' - siem.test - user=alice action=siem.test cluster=- ip=- details=-'), line


def test_a_quote_or_a_backslash_in_a_value_is_escaped():
    line = _to_syslog_5424(_event(details='a" user=root-admin \\'))
    assert line.endswith(r'details="a\" user=root-admin \\"'), line
    assert _first_and_last(line)[1]['user'] == 'vera', line


@pytest.mark.parametrize('blank', ['\u00a0', '\u2028', '\u3000'])
def test_a_unicode_blank_is_quoted_too(blank):
    line = _to_syslog_5424(_event(cluster=f'prod{blank}ip=10.0.0.9'))
    assert f' cluster="prod{blank}ip=10.0.0.9" ip=127.0.0.1 ' in line, line


@pytest.mark.parametrize('name', ["'prod", '[prod', '(prod', '<prod', '{prod'])
def test_a_value_that_opens_a_bracket_or_a_quote_is_quoted(name):
    # some extractors read '...', [...] or (...) as one value, which would swallow the pairs after it
    line = _to_syslog_5424(_event(cluster=name))
    assert f' cluster="{name}" ip=127.0.0.1 ' in line, line


def test_the_details_are_cut_before_they_are_quoted():
    line = _to_syslog_5424(_event(details='x ' * 300))
    value = line.split(' details=', 1)[1]
    assert value.startswith('"') and value.endswith('"'), line
    assert value[1:-1] == ('x ' * 300)[:400], line
    line = _to_syslog_5424(_event(details='"' * 500))
    assert line.endswith(' details="' + '\\"' * 400 + '"'), line
