# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
<#
.SYNOPSIS
    Idempotently configures Layer 1 Windows Defender Firewall host-port isolation
    on the Hyper-V Default Switch interface.
.DESCRIPTION
    Blocks inbound traffic arriving on `vEthernet (Default Switch)` to all
    Windows host TCP/UDP ports except DNS (53) and DHCP (67), plus blocks
    ICMPv4 echo requests to the host. Host-initiated outbound connections
    (such as host SSH / ssh -L tunnel to guest port 22) remain allowed via
    Windows stateful filtering.

    Pair with `apply-guest-sandbox.ps1` (Layer 2 per-VM Hyper-V Extended Port
    ACLs) to block guest-to-RFC1918 LAN forwarding before WinNAT.
#>
[CmdletBinding()]
param(
    [string]$SwitchName = 'Default Switch',
    [string]$FirewallGroup = 'RA8-CI-HyperV-Sandbox'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ifaceAlias = "vEthernet ($SwitchName)"
$gwIpObj = Get-NetIPAddress -InterfaceAlias $ifaceAlias -AddressFamily IPv4 -ErrorAction Stop | Select-Object -First 1

Get-NetFirewallRule -Group $FirewallGroup -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction Stop

New-NetFirewallRule `
    -Name 'RA8-CI-DefaultSwitch-Block-Host-TCP' `
    -DisplayName 'RA8-CI Default Switch Block Host TCP (except DNS 53)' `
    -Group $FirewallGroup `
    -Direction Inbound `
    -InterfaceAlias $ifaceAlias `
    -Protocol TCP `
    -LocalPort @('1-52', '54-65535') `
    -Action Block `
    -Profile Any `
    -Enabled True | Out-Null

New-NetFirewallRule `
    -Name 'RA8-CI-DefaultSwitch-Block-Host-UDP' `
    -DisplayName 'RA8-CI Default Switch Block Host UDP (except DNS 53 and DHCP 67)' `
    -Group $FirewallGroup `
    -Direction Inbound `
    -InterfaceAlias $ifaceAlias `
    -Protocol UDP `
    -LocalPort @('1-52', '54-66', '68-65535') `
    -Action Block `
    -Profile Any `
    -Enabled True | Out-Null

New-NetFirewallRule `
    -Name 'RA8-CI-DefaultSwitch-Block-Host-ICMP-Echo' `
    -DisplayName 'RA8-CI Default Switch Block Host ICMPv4 Echo' `
    -Group $FirewallGroup `
    -Direction Inbound `
    -InterfaceAlias $ifaceAlias `
    -Protocol ICMPv4 `
    -IcmpType 8 `
    -Action Block `
    -Profile Any `
    -Enabled True | Out-Null

$applied = @(Get-NetFirewallRule -Group $FirewallGroup)
if ($applied.Count -ne 3) {
    throw "Expected 3 Default Switch firewall rules in group '$FirewallGroup', got $($applied.Count)."
}
[ordered]@{
    ok                  = $true
    switch_name         = $SwitchName
    interface_alias     = $ifaceAlias
    gateway_ip          = $gwIpObj.IPAddress
    firewall_rule_count = $applied.Count
} | ConvertTo-Json -Compress
