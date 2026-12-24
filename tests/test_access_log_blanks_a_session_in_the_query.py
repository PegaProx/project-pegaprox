"""The access log blanks a session id sent in the query string. The SSE route still takes
?session= from old clients and the console WebSocket carries enc_session=; the request
line is logged at INFO, and the session id in it was readable there."""
from pegaprox.utils.sanitization import redact_request_line


def test_a_session_in_the_query_is_blanked():
    line = 'GET /api/sse/updates?session=4f2c9a1b7e0d&clusters=a HTTP/1.1'
    assert redact_request_line(line) == 'GET /api/sse/updates?session=[REDACTED]&clusters=a HTTP/1.1'


def test_a_console_handle_and_a_session_id_are_blanked_too():
    out = redact_request_line('GET /api/clusters/c1/qemu/100/vncwebsocket?token=t1x&enc_session=abc123&'
                              'session_id=s9s9 HTTP/1.1')
    assert 't1x' not in out and 'abc123' not in out and 's9s9' not in out, out
    assert out.count('[REDACTED]') == 3


def test_other_parameters_stay():
    line = 'GET /api/clusters/c1/tasks?limit=50&node=pve1 HTTP/1.1'
    assert redact_request_line(line) == line
