"""What the Incus wiring tests share: an identity the protocol fake trusts, stored the way
the add route stores it, and a manager built from the stored row as a start builds it.

    ident = trusted_identity(fake)
    store(db, 'inc0a1b2', fake, ident)
    mgr = manager_from_db(db, 'inc0a1b2')     # build_manager, as app._start_managers does
"""
import time

import gevent

from pegaprox.core import incus_identity as idn
from pegaprox.core.managers import build_manager
from pegaprox.models.tasks import PegaProxConfig


def trusted_identity(fake, name='pegaprox', restricted=False, projects=()):
    """A fresh key and certificate the fake trusts, as db.incus_get_identity returns one."""
    ident = idn.generate_identity(name)
    fake.trust(ident.cert_pem, name=name, restricted=restricted, projects=projects)
    return {'cert_name': name, 'client_cert_pem': ident.cert_pem, 'client_key_pem': ident.key_pem,
            'server_cert_pem': fake.cert_pem, 'server_fingerprint': fake.fingerprint,
            'restricted': restricted, 'projects': list(projects)}


def store(db, cid, fake, ident, name='lab', **row):
    db.incus_save_identity(cid, ident['client_cert_pem'], ident['client_key_pem'], ident['server_cert_pem'],
                           ident['server_fingerprint'], cert_name=ident['cert_name'],
                           restricted=ident['restricted'], projects=ident['projects'])
    db.save_cluster(cid, dict({'name': name, 'host': fake.host, 'api_port': fake.port,
                               'user': ident['cert_name'], 'pass': '', 'cluster_type': 'incus',
                               'ssl_verification': True}, **row))


def manager_from_db(db, cid):
    row = db.get_cluster(cid)
    return build_manager(cid, PegaProxConfig(row), row['cluster_type'])


def wait_for(cond, timeout=10.0):
    end = time.monotonic() + timeout
    while not cond():
        if time.monotonic() > end:
            return False
        gevent.sleep(0.02)
    return True


def stop_incus_managers(registry):
    for mgr in list(registry.values()):
        if getattr(mgr, 'cluster_type', None) == 'incus' and hasattr(mgr, 'stop_event'):
            mgr.stop()
