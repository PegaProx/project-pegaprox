# Compliance dashboard: compensating controls

<!-- NS Dec 2026 - what an admin and an auditor see of the compensating controls (#728) -->

The compliance dashboard scores a cluster by the hardening checks PegaProx runs on its
nodes over SSH. A check that fails is a finding. Sometimes the organisation covers what a
control asks for in another way: root logins are only possible through a bastion host, so
the SSH settings on the node itself matter less; core dumps go to an encrypted volume.
Such a control can be marked **compensated** on that cluster, with the reasons written
down, so the dashboard and the report show it as what it is instead of an open finding.

A compensated control is never counted as passed. The score stays the share of passed
results, and the compensated ones are listed apart from passed and failed, with who marked
them, when and why.

## What a mark holds

| Field | |
|---|---|
| Justification | Required, up to 2000 characters. How the organisation covers what the control asks for. |
| Evidence | Optional, up to 2000 characters. A reference to the document that shows it, or a link (an `http://` or `https://` address shows as a link, anything else as text). |
| Review by | Optional, a day. The mark holds through that day (UTC); from the next day on it has **expired** and the control counts as failed again until the mark is renewed with a new day or withdrawn. |
| Who and when | Set by PegaProx for every version: the account that stored it and the time (UTC). |

A mark belongs to one control on one cluster. It applies whichever profile the dashboard
runs (a built-in one or a custom hardening profile) and in every framework card that
contains the control. It counts only where the check of that control failed: a node where
the check passed stays passed, and a node that did not answer stays not checked.

## Every change is a version

Nothing about a mark is changed in place. Marking a control, changing the justification,
the evidence or the review date, and withdrawing the mark each store the next version. The
dialog of a control shows the newest 200 of them, newest first, with who and when; older
versions stay stored, and the dialog says when there are more. A withdrawal keeps the
reason that was given for it. Every version is also written to the audit log
(`compliance.compensation_marked`, `compliance.compensation_changed`,
`compliance.compensation_withdrawn`), with the cluster it belongs to, the control, the
version and the review date. The justification, the evidence and the reason are not in
the audit line: the cluster's audit log can be read with `cluster.view`, the marks only by
whoever may see them (below). The version in the line leads to the full text in the
history.

When two admins edit the same control at the same time, the second save is refused with
the version the first one stored, so nobody overwrites a change they have not seen. The
dialog then offers **Load the newer version**, which fills the form from the newest
version; it offers it as well when the page has read a newer version since the dialog was
opened.

## On the dashboard (Corporate Redesigned)

- **Compensated** is a figure of its own in the summary, beside Passed and Failed. Below
  it, the share of results that passed or are compensated ("88% counting these"). The
  overall score next to it does not change.
- Each framework card shows the compensated results in blue in its bar and in its counts,
  and that share under them ("88% with compensating controls").
- In the controls table a control under a mark that holds has the state Compensated, and
  the filter offers it while there is one. The column **Compensation** next to the state
  opens the mark and its history, and says Expired once its review day has passed. An
  admin who may set marks gets **Mark compensated** there on every control that failed.
- The nodes table gets a Compensated column while anything on the cluster is compensated.
- **Compensating controls** under the tables lists every mark of the cluster, the expired
  ones included, with justification, evidence, review date, who, when and version.

If the marks cannot be read, the page says so and every failed control is shown as failed;
nothing is marked compensated on a guess.

The Modern and Cloud layouts show the number of compensated results on each framework card,
and the same notice with Retry when the marks cannot be read.

## In the PDF report

The framework report (Report (PDF) on a card) counts compensated results apart in the
executive summary, the findings by severity and per node, and marks them `COMPENSATED` per
node in the family tables. Coverage and posture count passed results only. A compensated
control is not in the remediation plan.

The section **Compensating controls** lists each mark of a control of that framework with
its reference, the nodes it covers, justification, evidence, review date, who marked it,
when, and the version. Expired marks are listed in a table of their own as counted as
failed again. When the marks could not be read when the report was made, the report says
that none was applied.

The report is drawn with the built-in PDF font, which has the Latin characters (German,
French, Spanish and the like) but no Chinese, Korean or Cyrillic ones. A justification in
those scripts reads in the dashboard but not in the PDF; this holds for every text of the
PDF reports of PegaProx.

## Who may do what

- **See** the marks and their history: whoever may run the hardening check of that
  cluster, that is `node.maintenance` on a cluster the account reaches as a whole (not only
  through a VM or pool grant), as for the compliance dashboard itself.
- **Mark, change and withdraw**: whoever may manage the custom hardening profiles today,
  that is `node.maintenance` and `admin.settings`, on an account that no tenant or cluster
  list limits. An API token never gets more than its role allows.
- A cluster of another site of the federation (linked mode) shows its marks and their
  history here; they are marked, changed and withdrawn at that site.

## Standby instances, backups and deleted clusters

- The marks with all their versions are shared with the standbys of a PegaProx HA group;
  a change made on a standby is handed to the active instance like any other. The page
  that made it shows it at once, before the standby's own copy has caught up.
- A configuration backup carries every version. A restore brings back the versions this
  instance does not have, for the clusters it has. When the history of a control here went
  another way since the backup, it is kept as it is here and the restore names it. A
  history with a version that does not read, or with the same version twice, is left out
  whole and named, so a withdrawn mark never comes back without its withdrawal; an entry
  that names no cluster and control leaves out all marks of the backup. The restore writes
  one audit line per cluster (`compliance.compensation_restored`) with the restoring admin
  and the controls and versions it brought back.
- Deleting a cluster from PegaProx deletes its marks; the audit log keeps the entries.

## API

| Method | Path | |
|---|---|---|
| GET | `/api/clusters/{cluster_id}/compliance/compensations` | The marks of a cluster (the version that holds per control), whether each is active or expired, `today` and `can_manage`. |
| GET | `/api/clusters/{cluster_id}/compliance/compensations/{control_id}/history` | Every version of one control, newest first. |
| PUT | `/api/clusters/{cluster_id}/compliance/compensations/{control_id}` | Mark or change: `justification`, `evidence`, `review_by` (`YYYY-MM-DD` or empty), `version` (the version the change was made on, 0 for none; 409 when another one was stored meanwhile). |
| DELETE | `/api/clusters/{cluster_id}/compliance/compensations/{control_id}` | Withdraw, with an optional `reason` and `version`. No body withdraws without the version check; a body that is not a JSON object, blanks alone included, is refused (400), as for the PUT. |
