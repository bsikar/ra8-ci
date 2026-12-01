#!/bin/bash -p
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
# SHEBANG-SECURITY: -p blocks BASH_ENV and exported-function startup injection.
#
# proxmox_lab_archives.sh -- source, history, and benchci tarball builders for
# scripts/dev/proxmox_lab_ci.sh.
#
# Sourced only, by proxmox_lab_ci.sh. It uses that script's globals
# (REPO_ROOT, run_dir) and helpers (die).
# shellcheck disable=SC2154  # REPO_ROOT and run_dir come from proxmox_lab_ci.sh.

build_source_archive() {
  local source_tree="$run_dir/source-tree"
  local worktree_patch="$run_dir/worktree.patch"
  local source_index="$run_dir/source-tree.index"
  mkdir -p "$source_tree"
  (
    umask 022
    # `git archive` applies nested export-ignore attributes, silently omitting
    # tracked vendored headers and sources. Materialise the exact committed
    # tree through a private index instead; skip LFS smudging so the source
    # archive remains deterministic and does not require external LFS objects.
    GIT_INDEX_FILE="$source_index" git -C "$REPO_ROOT" read-tree HEAD
    GIT_LFS_SKIP_SMUDGE=1 GIT_INDEX_FILE="$source_index" \
      git -C "$REPO_ROOT" checkout-index --all --prefix="$source_tree/"
    local actual_tree expected_tree
    actual_tree="$(GIT_INDEX_FILE="$source_index" git -C "$REPO_ROOT" write-tree)"
    expected_tree="$(git -C "$REPO_ROOT" rev-parse 'HEAD^{tree}')"
    [[ "$actual_tree" == "$expected_tree" ]] || {
      echo "ERROR: source materialisation differs from HEAD." >&2
      exit 1
    }
    rm -f -- "$source_index"

    # Populate initialized submodules through the same exact-tree path. Git's
    # foreach shell supplies archive_stage/path; they must expand there.
    # shellcheck disable=SC2016
    archive_stage="$source_tree" run_dir="$run_dir" \
      git -C "$REPO_ROOT" submodule foreach --recursive '
        submodule_index="$(mktemp "$run_dir/submodule-index.XXXXXX")"
        GIT_INDEX_FILE="$submodule_index" git read-tree HEAD
        GIT_LFS_SKIP_SMUDGE=1 GIT_INDEX_FILE="$submodule_index" \
          git checkout-index --all --prefix="$archive_stage/$path/"
        actual_tree="$(GIT_INDEX_FILE="$submodule_index" git write-tree)"
        expected_tree="$(git rev-parse "HEAD^{tree}")"
        rm -f -- "$submodule_index"
        [[ "$actual_tree" == "$expected_tree" ]] || {
          echo "ERROR: submodule source materialisation differs from HEAD: $path" >&2
          exit 1
        }
      '
  )
  # CI must exercise the working tree that the caller asked us to test. Apply
  # tracked edits/deletions, then add untracked first-party files without
  # copying ignored caches or credentials.
  git -C "$REPO_ROOT" diff --no-ext-diff --binary HEAD >"$worktree_patch"
  if [[ -s "$worktree_patch" ]]; then
    git -C "$source_tree" apply --binary --whitespace=nowarn "$worktree_patch"
  fi
  while IFS= read -r -d '' path; do
    mkdir -p "$source_tree/$(dirname -- "$path")"
    cp -p -- "$REPO_ROOT/$path" "$source_tree/$path"
  done < <(git -C "$REPO_ROOT" ls-files --others --exclude-standard -z)
  chmod -R u=rwX,go=rX "$source_tree"
  COPYFILE_DISABLE=1 tar --exclude='._*' -cf "$run_dir/source.tar" -C "$source_tree" .
}

build_history_archive() {
  local history_tree="$run_dir/history-tree"
  # Commit-message gates need real history, while the source tar intentionally
  # contains only a working-tree snapshot. Carry a shallow, credential-free
  # Git repository separately so CI can inspect the actual latest commit.
  git clone --quiet --depth=2 --no-local "$REPO_ROOT" "$history_tree"
  git -C "$history_tree" remote remove origin
  [[ "$(git -C "$history_tree" rev-list --count HEAD)" -ge 2 ]] ||
    die "could not prepare two real commits for disposable CI history checks"
  # The guest runs rootless Podman with user-namespace remapping. Git creates
  # .git as 0700, which makes the bind-mounted history unreadable in that
  # container even though it is readable by the guest account. The archive is
  # credential-free and mounted read-only, so expose only normal read/traverse
  # permissions for Git metadata.
  chmod -R a+rX "$history_tree/.git"
  COPYFILE_DISABLE=1 tar -cf "$run_dir/history.tar" -C "$history_tree" .git
}

build_benchci_archive() {
  # The go adapter module binds the local-only bare module benchci to a
  # provisioned checkout through a generated -modfile replace (RA8CI-209).
  # A fresh guest has none, so ship the operator's checkout: the archive
  # carries the committed tree plus a shallow credential-free .git so the
  # gates can verify HEAD against the revision go.mod pins.
  local benchci_dir="${RA8CI_BENCHCI_DIR:-}"
  if [[ -z "$benchci_dir" ]]; then
    echo "NOTE: RA8CI_BENCHCI_DIR is unset; the guest will not provision /opt/benchci, so the benchci-adapter gates will report the missing checkout."
    return 0
  fi
  if [[ ! -d "$benchci_dir/.git" ]]; then
    echo "ERROR: RA8CI_BENCHCI_DIR points at '$benchci_dir', which is not a git checkout." >&2
    exit 1
  fi
  local pinned_rev benchci_head benchci_tree
  pinned_rev="$(sed -nE 's/^require[[:space:]]+benchci[[:space:]]+v0\.0\.0-[0-9]{14}-([0-9a-f]{8,12})([[:space:]]|$).*/\1/p' "$REPO_ROOT/tools/benchci-adapter/go.mod" | head -n 1)"
  if [[ -n "$pinned_rev" ]]; then
    benchci_head="$(git -C "$benchci_dir" rev-parse --verify "${pinned_rev}^{commit}")" || {
      echo "ERROR: $benchci_dir does not contain the go.mod-pinned benchci commit '$pinned_rev'." >&2
      exit 1
    }
  else
    benchci_head="$(git -C "$benchci_dir" rev-parse HEAD)" || {
      echo "ERROR: could not read the HEAD revision of $benchci_dir." >&2
      exit 1
    }
  fi
  benchci_tree="$run_dir/benchci-tree"
  rm -rf -- "$benchci_tree"
  git clone --quiet --no-local --no-checkout "$benchci_dir" "$benchci_tree"
  git -C "$benchci_tree" checkout --quiet --detach "$benchci_head"
  git -C "$benchci_tree" remote remove origin
  # The guest runs rootless Podman with user-namespace remapping. Git creates
  # .git as 0700, which the mapped container UID cannot traverse. The bind
  # mount is read-only and credential-free, so expose read/traverse bits.
  chmod -R a+rX "$benchci_tree"
  COPYFILE_DISABLE=1 tar -cf "$run_dir/benchci.tar" -C "$benchci_tree" .
}
