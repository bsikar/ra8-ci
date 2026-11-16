# Historical PR audit carried forward

The snapshot below comes from preserved 1063ak and predates draft PR 75. Current
storage work is https://github.com/bsikar/ra8ci/pull/75; PRs 1 and 2 are unchanged.

# Open PR disposition, 2026-11-16

GitHub lists exactly two open PRs in bsikar/ra8ci. Both target main. Neither has
reviews or status checks recorded. Empty check lists are not passing checks.
This investigation made no changes to either PR or branch.

## PR 1: reconstruct before validation

https://github.com/bsikar/ra8ci/pull/1

Head: d9e837826e524f7709fc631f13dd767abebaf276.

Title: RA8FW-787: prepare Windows template 9012. Current issue: RA8CI-47,
followed by RA8CI-44. GitHub reports CONFLICTING. A read-only `git merge-tree`
confirms the conflict in infra/terraform/lab-guest.sh against main
5b90d540a4bbbb8f1bb0bd42e4efdc681299e5a7.

The eight-file diff switches template references to 9012 and makes the just
recipe call the builder with argument 9012. It does not modify
scripts/dev/prepare_proxmox_lab_windows_template.sh. At this exact PR head that
builder still hardcodes TEMPLATE_ID=9011 and unattend-9011.iso, and lacks the
Cloudbase-Init/QEMU guest-agent/sysprep implementation described in the ticket.
The open PR therefore cannot deliver its advertised new template. Rebase alone
does not fix this. Its historical comments about a successful rebase/check are
not current acceptance of these missing behaviors.

Recommended disposition: recover/reimplement the reviewed builder work under
RA8CI-47, reconcile the vmbr19 changes, validate the protected 9012 build and a
clone/boot/SSH/destroy lifecycle, then switch the Windows profile. Preserve 9011.
Do not merge the present diff just to clear its active status.

## PR 2: retain for the Linux lifecycle proof

https://github.com/bsikar/ra8ci/pull/2

Head: b02e242391516c94c6c0fb7cd089d1308bffbb48.

Title: RA8CI-18: run the live runner lifecycle test from a Linux controller.
GitHub reports MERGEABLE. The two November 11 commits add vmbr19 preflight,
private token retrieval, bounded diagnostics and a Linux-capable live harness.
There are 16 changed files. These commits are not on current main.

The last PR comment still cites the separate CI bridge as the live-run blocker.
YouTrack now marks RA8CI-102 Completed, so that recorded blocker is stale. This
does not establish that the current controller has usable credentials, network
permissions or that a lifecycle succeeded. No lab run was made in this review.

Recommended disposition: perform an exact-head code review and current controller
preflight, then the bounded live clone/start/probe/stop/destroy/reconcile run.
Observe guest disappearance and failure cleanup. Resolve RA8CI-18 and the live
proof portion of RA8CI-49 from that evidence. PR 2 is unrelated to finishing the
105 database-storage correction and should remain separate.
