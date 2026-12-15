# Guest lists: the column picker, Notes and Pool

Two lists show many guests at once: **All Guests** (every VM and container of every cluster
you can see) and the **Resources** list of a cluster in its list view. In Modern and in
Corporate Redesigned both have a **Columns** button that picks which columns they show.

## Picking the columns

ID, name and status always show (and the actions in the Resources list). Every other column
can be switched off:

| List | Columns that can be picked | Off until picked |
|---|---|---|
| All Guests | Cluster, Node, CPU, RAM, Disk, Uptime, IP address, Tags, Pool, Notes | Pool, Notes |
| Resources | Type, Node, IP address, CPU, RAM, Disk, Guest agent, Disk I/O, Pool, Notes | Guest agent, Disk I/O, Pool, Notes |

The choice belongs to your account and is kept on the server, so it follows you to every
browser you sign in from. Each list has its own, and within a list there are three: one for
all guests, one for virtual machines and one for containers. Which one applies goes by the
type filter of the list (*VM* or *LXC* in Resources, *Virtual machines* or *Containers* in
All Guests); the menu says which one you are changing. As long as you have not changed the
columns for VMs or for containers, they show what the list shows for all guests. **Same
columns as for all guests** drops the choice for VMs or containers again, **Back to the
default columns** the one for all guests.

The browser keeps a copy of the choice, so the list is drawn right away while the server is
asked. On a standby that does not forward changes to the active instance, the choice cannot
be saved there: it stays in that browser, and the menu says so.

A column that is switched off no longer sorts the list; it goes back to its default order.

## Notes

The Notes column shows the notes of a guest as Proxmox VE keeps them (the description of the
guest config). Notes are often long, so the list shows them on one line, cut with `...`: a
row never gets taller for them. The Notes column takes the room the other columns leave and
gives it back first when the list gets narrow, down to a width of 6rem; a list that has no
room left for that scrolls sideways, as it does when any column is added. The whole text shows when you hover over it, and a click opens it in a panel over the
list (Escape or a click elsewhere closes it).

PegaProx does not ask Proxmox VE for the notes of every guest each time the list is drawn.
They come from the guest search index, which reads the guest configs in the background (a
config opened in PegaProx and the drift scans feed it too) and reads them again about once an
hour. So:

- a guest whose config was not read yet shows *not read yet*, never an empty cell. Right after
  a start of PegaProx or a new cluster this can take a while on a large estate;
- a guest that has no notes shows `-`;
- notes changed outside PegaProx show here once the index read the guest again;
- only the first 2048 characters are kept; the panel says when the notes go on in Proxmox VE;
- guests of an XCP-ng pool have no notes here.

You only ever see the notes of guests you may see (`vm.view` on the guest, through your role,
a pool grant or a VM permission, within your tenant).

### Finding guests by their notes

Type `notes:` and a text in the search field to find guests whose notes contain it, case
ignored, for example `notes:customer x`. In All Guests this is part of the search language
of the global search (`notes:backup OR tag:db`). In the Resources list `notes:<text>` looks
through the notes of every guest of the cluster, and the line under the search field says how
many guests were not read yet and so could not be searched.

## Pool

The Pool column shows the Proxmox VE resource pool a guest is in, `-` for none. It sorts like
the other columns, and `pool:<name>` in the search field of All Guests filters by it.

## Over the API

```
GET /api/inventory/guests/page?notes=1        # each row of the page with notes, notes_state, notes_cut
GET /api/clusters/<id>/guest-notes?vmids=100,101   # at most 500 VMIDs
GET /api/clusters/<id>/guest-notes?q=customer      # VMIDs whose notes hold the text
GET /api/user/list-columns
PUT /api/user/list-columns  {"list": "all_guests", "view": "qemu", "columns": {"notes": true, "pool": false}}
PUT /api/user/list-columns  {"list": "all_guests", "view": "qemu", "reset": true}
```

`notes_state` (and `state` in `guest-notes`) is `ok` with the notes as last read (`''` for a
guest without notes), `pending` where the config was not read yet, or `unsupported` for a
guest of an XCP-ng pool. `guest-notes` answers 503 when the cluster is not connected or its
guest list cannot be read, and leaves out the guests the caller may not see. With `q` it
also answers `pending`: how many guests the caller sees whose notes are not read yet.

`list-columns` always reads and writes the columns of the account that calls it. `list` is
`all_guests` or `resources`, `view` is `all`, `qemu` or `lxc`, and `columns` may only name
the columns of that list (`GET` lists them). Every change is written to the audit log as
`user.list_columns_updated`.
