"""
Hello World Plugin - Example plugin for PegaProx
Demonstrates how to build a plugin with routes, auth, and PegaProx API access.

All plugin routes are automatically protected by authentication (plugins.view permission).
Plugins can access PegaProx internals: cluster_managers, get_db(), request, etc.
Those are not narrowed to the caller: a handler that answers with cluster or VM data checks
itself what the caller may see (see _get_status).
"""
import logging
from flask import request
from pegaprox.api.plugins import register_plugin_route
from pegaprox.globals import cluster_managers
from pegaprox.core.db import get_db
from pegaprox.utils.auth import build_authz_user
from pegaprox.utils.rbac import filter_clusters_for_user, has_permission

PLUGIN_NAME = "Hello World"


def _get_status():
    """Example route: returns plugin status + connected cluster count"""
    # access cluster managers (same API as core PegaProx). NS Jan 2027 - they are every
    # tenant's clusters and the route asked plugins.view only: with cluster.view the caller
    # counts the clusters of its tenant, as the cluster list shows them. build_authz_user
    # carries the role an API token acts under
    caller = build_authz_user(request.session.get('user', ''), request.session)
    visible = filter_clusters_for_user(cluster_managers, caller) if has_permission(caller, 'cluster.view') else {}
    connected = sum(1 for m in visible.values() if m.is_connected)
    total = len(visible)

    # access request context (user info from auth)
    user = getattr(request, 'session', {}).get('user', 'unknown')

    return {
        'plugin': 'hello_world',
        'status': 'running',
        'message': 'Hello from the plugin system!',
        'authenticated_user': user,
        'clusters': {'connected': connected, 'total': total}
    }


def _get_info():
    """Example route: returns plugin metadata"""
    return {
        'name': PLUGIN_NAME,
        'version': '1.0.0',
        'author': 'PegaProx Team',
        'description': 'Example plugin demonstrating the PegaProx plugin API',
        'available_routes': ['status', 'info'],
        'api_docs': {
            'status': 'GET /api/plugins/hello_world/api/status — Plugin status + cluster info',
            'info': 'GET /api/plugins/hello_world/api/info — Plugin metadata'
        }
    }


def register(app):
    """Called by PegaProx when the plugin is enabled.
    Use register_plugin_route(plugin_id, path, handler, methods=[...]) to add API routes.
    All routes are auto-prefixed: /api/plugins/{plugin_id}/api/{path}
    Authentication is handled automatically (plugins.view permission required); what the
    caller may see beyond that (tenant, cluster, VM) the handler checks itself.
    Name the methods of each route, every other one is answered with a 405. A handler
    that changes or sets off something takes methods=['POST']: a browser sends a GET
    for any image or link, and a route without methods runs its handler for it.
    """
    register_plugin_route('hello_world', 'status', _get_status, methods=['GET'])
    register_plugin_route('hello_world', 'info', _get_info, methods=['GET'])

    logging.info("[PLUGINS] Hello World plugin registered")
