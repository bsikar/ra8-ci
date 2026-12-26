#!/bin/bash -p
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
# SHEBANG-SECURITY: -p blocks BASH_ENV and exported-function startup injection.
# shellcheck shell=bash
#
# The CI lab's own per-run network. vmbr9 and VM 9000 belong to the persistent
# dev VM and are never touched by CI runs.
# shellcheck disable=SC2034 # consumed by the scripts that source this file
RA8_LAB_CI_BRIDGE="${RA8_LAB_CI_BRIDGE:-vmbr19}"
RA8_LAB_CI_SUBNET="${RA8_LAB_CI_SUBNET:-198.51.100.0/24}"
RA8_LAB_CI_GATEWAY="${RA8_LAB_CI_GATEWAY:-198.51.100.1}"
RA8_LAB_CI_ADDRESS_PREFIX="${RA8_LAB_CI_ADDRESS_PREFIX:-198.51.100.}"
RA8_LAB_CI_WINDOWS_HOST="${RA8_LAB_CI_WINDOWS_HOST:-198.51.100.31}"
RA8_LAB_CI_DEFAULT_LINUX_VMID="9002"
RA8_LAB_CI_RESERVED_VMIDS="9000 9001 9011 9012 9021"
