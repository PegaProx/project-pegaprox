# API description

`docs/openapi.json` is an OpenAPI 3.1 description of the PegaProx HTTP API. It
exists so that integrations (an Ansible collection, a community Terraform
provider, your own scripts) do not have to reverse engineer the API from the
web UI.

## What it is generated from

It is not written by hand. It is produced from the live Flask route table:

```
venv/bin/python -m pegaprox.cli.gen_openapi -o docs/openapi.json
```

Everything in it that describes *routing and access* is derived from the running
application, so it cannot quietly disagree with the code:

| In the spec | Comes from |
|---|---|
| paths, methods | `app.url_map` |
| path parameters and their types | the werkzeug converter on each rule |
| tags | the blueprint the route belongs to |
| summary, description | the handler docstring |
| `x-pegaprox-permissions`, `x-pegaprox-roles` | the `require_auth` decorator |
| `x-pegaprox-auth` | see below |

Every instance also serves it, built from its own route table, to anyone signed
in (a session or an API token):

```
GET /api/pegaprox/openapi.json
```

The web UI renders that document under user menu > API reference: every route by
area with its method, path, permission, parameters and description, with a search
that also takes a URL copied from the browser (`/api/clusters/c1/vms` finds
`/api/clusters/{cluster_id}/vms`). It only reads; nothing there sends a request to
the routes it lists.

`tests/test_openapi_matches_the_routes.py` regenerates the description and
compares it to the committed file, including the permissions. Add a route, remove
one, or change what a route demands, and that test goes red until the file is
regenerated.

## `x-pegaprox-auth`

Not every route uses the `@require_auth` decorator, and "no decorator" does not
mean "no authentication". Three values:

- `decorator` - guarded by `@require_auth`; any permissions are listed
- `inline` - authenticates itself (websocket handshakes, WebAuthn, the session
  list); it will still answer 401, the decorator is just not how it gets there
- `public` - genuinely reachable without credentials (login, health, the OIDC
  redirect legs, the SPA shell, the opt-in public status page)

## Hand-written parts

The route table does not say what a route reads from the query string or the
body, or which answers it can give. Where that is written down, it lives in
Python next to the routes, not in the JSON:

| Module | Routes |
|---|---|
| `pegaprox/api/ocfs2_openapi.py` | the OCFS2 datastores (`/api/clusters/{cluster_id}/ocfs2/...`), plus the answers an OCFS2 domain adds to storage delete and the firewall options |
| `pegaprox/api/create_openapi.py` | the VM and container create and their previews (`/api/clusters/{cluster_id}/nodes/{node}/qemu`, `.../lxc`, `.../qemu/preview`, `.../lxc/preview`): every body field with its range, and every answer; the `vmid` query of the node's `nextid` and the `members` query of the pool list |
| `pegaprox/api/cetrafs_openapi.py` | the experimental cetrafs datastores (`/api/clusters/{cluster_id}/storage/cetrafs/status`, `.../install`, `.../scripts`, `.../caw-probe`, `.../datastores`, `.../datastores/{storage_id}`): the bodies and every answer, plus the 400 the storage create of the datacenter gives for the plugin type cetrafs |

Each module has a `parts()` function that returns, per path and method, up to
four things: the query parameters, the request body, the answers (status and
text) and a description. The generator puts them on the operation it derives
from the route, so `docs/openapi.json` and the document an instance serves
under `GET /api/pegaprox/openapi.json` are the same. Who may call a route and
how it authenticates always comes from the route itself; the generator refuses
a part that tries to set it.

To change one, edit the module and run the generator again:

```
venv/bin/python -m pegaprox.cli.gen_openapi -o docs/openapi.json
```

Do not edit those paths in the JSON by hand. The next run would wipe the edit,
and `tests/test_openapi_regeneration_keeps_the_hand_written_parts.py` turns red
before that. `tests/test_openapi_ocfs2_routes_name_their_query_and_their_answers.py`
reads the handlers and fails when an OCFS2 route can answer a status that its
part leaves out.
`tests/test_openapi_create_parts_name_every_body_field.py` reads the functions
that build the Proxmox VE parameters of a create and fails when they take a body
field the part does not describe.

## What is NOT in it yet

**Request and response body schemas for most routes.** Flask does not carry
them, and a guessed schema is worse than an absent one, so bodies are described
as generic JSON objects outside the hand-written parts above, and what a
successful call answers is described in words at most. If you are building
against a specific endpoint and need its shape pinned down, open an issue and
say which one; that is a much better use of the effort than speculatively
documenting all 1100-odd operations.

## Authentication

Two schemes, both described in the spec:

- `Authorization: Bearer pgx_...` - an API token from Settings > API Tokens.
  This is what automation should use. A token is capped by its own role and by
  what its owner holds at the time of the call, and it reaches no cluster its
  owner cannot. A custom role on a token has to be global or belong to the
  tenant its owner works in; a token whose role no longer resolves there is
  refused.
- `X-Session-ID` - an interactive session from `POST /api/auth/login`. State
  changing calls also need an `Origin` header or `X-Requested-With:
  XMLHttpRequest`, otherwise the CSRF gate rejects them.
