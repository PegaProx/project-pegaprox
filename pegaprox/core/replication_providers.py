"""Vendor-neutral registry for external replication.

A plugin registers its provider when it loads, the same way an alert handler
registers. Site recovery calls the provider only when a plan's
replication_provider is 'external'. A native plan never reaches this registry,
and nothing in here knows which vendor it is talking to.

On an external plan, core calls:

    get_status(vm_ref) -> {state, rpo_seconds, last_sync}
    readiness_check(plan_ctx, vms) -> [{severity, msg}, ...]
    prepare_failover(plan_ctx, vm_ref, mode)   # planned only
    promote(plan_ctx, vm_ref, mode)            # planned and emergency
    reprotect_or_failback(plan_ctx, vm_ref)    # failback, instead of those two
    ensure_target_vm(plan_ctx, vm_ref, mode) -> {vmid, vm_type} or {error}
    test_prepare(plan_ctx, vm_ref) -> {test_vmid, node, ...} or {error}
    test_cleanup(handle)

A step may raise, or return a dict whose 'error' is set. Either one stops
that guest and does not start it. ensure_target_vm has to name the guest
(vmid). Core does not substitute the source id.

test_cleanup receives the handle even when the test did not start, so a copy
made for the test can still be removed. The handle is stored on the test
event, which an operator can read, so it must not contain a credential.
On failback the vm_ref also carries recovery_vmid, the id core started at
the recovery site, which can differ from the plan's vmid.
"""


_providers = {}
_plugin_providers = {}
_plugin_stack = []


class ProviderError(Exception):
    """A provider refused a step. Site recovery records the message and stops that guest."""


def bind_plugin(plugin_id):
    """Providers registered until unbind_plugin belong to this plugin."""
    _plugin_stack.append(plugin_id)


def unbind_plugin(plugin_id):
    if _plugin_stack and _plugin_stack[-1] == plugin_id:
        _plugin_stack.pop()


def register_replication_provider(provider):
    """Register a provider. A second registration of the same id replaces the first."""
    provider_id = getattr(provider, 'provider_id', None)
    if not isinstance(provider_id, str) or not provider_id:
        raise ValueError('replication provider needs a provider_id')
    for owned in _plugin_providers.values():
        owned.discard(provider_id)
    if _plugin_stack:
        _plugin_providers.setdefault(_plugin_stack[-1], set()).add(provider_id)
    _providers[provider_id] = provider
    return provider


def unregister_replication_provider(provider_id):
    """Drop a provider. Used when its plugin is unloaded."""
    _providers.pop(provider_id, None)
    for owned in _plugin_providers.values():
        owned.discard(provider_id)


def drop_plugin_providers(plugin_id):
    """Drop every provider this plugin registered, even if its unregister hook failed."""
    for provider_id in _plugin_providers.pop(plugin_id, ()):
        _providers.pop(provider_id, None)


def get_replication_provider(provider_id):
    """The loaded provider, or None when that plugin is not running."""
    return _providers.get(provider_id or '')


def plan_is_external(plan):
    """True when failover for this plan is dispatched to a provider.

    Missing and blank values stay native, which is every plan that existed
    before the column.
    """
    return str((plan or {}).get('replication_provider') or 'native') == 'external'


def provider_for_plan(plan):
    """The provider a failover should call, or None for a native plan.

    A native plan does not look a provider up, even when provider_id is set.
    """
    if not plan_is_external(plan):
        return None
    return get_replication_provider((plan or {}).get('provider_id') or '')
