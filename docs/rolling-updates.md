# Rolling updates: where PegaProx runs, and a run that lost its instance

A rolling update puts one node after the other into maintenance, moves its guests away,
installs the updates and reboots the node if needed. Two things decide whether a run goes
through without anybody watching it.

## Where PegaProx runs

When PegaProx is a guest on the cluster it updates, the run evacuates the node PegaProx
runs on as well.

- A **VM** is moved live by Proxmox VE. PegaProx keeps running while the run moves it, and
  the run goes on.
- A **container** (LXC) has no live migration in Proxmox VE, with Proxmox HA or without.
  It is stopped on its node and started again on the other one, so PegaProx stops in the
  middle of its own run.

Run PegaProx in a VM on a cluster it updates, or outside of it. The migration dialogs and
the rolling update's option for guests with local disks say the same: containers move with
a restart.

## A run whose instance stopped

When the PegaProx instance that runs an update stops, through a restart or because another
member of a PegaProx HA group took over (see [ha-virtual-ip.md](ha-virtual-ip.md) and
[ha-witness.md](ha-witness.md)), the run is paused as **interrupted**. A node may be in
maintenance with its guests moved at that point, so nothing goes on by itself:

- **Continue** looks at the node again (online, updates still pending, reboot done, still in
  maintenance) and goes on from the phase it was in, without repeating what is done.
- **Cancel** takes the node out of maintenance and switches the Proxmox HA rules the run
  switched off back on.

A failover keeps PegaProx available: the new leader serves the UI and the API and runs the
schedules, alerts and other background jobs. It does not carry on a rolling update of the old
leader by itself. The state of a run is kept in the shared table `rolling_update_runs`, so the
instance that acts next finds it and shows it with its log.
