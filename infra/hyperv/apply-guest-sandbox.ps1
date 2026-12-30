# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
<#
.SYNOPSIS
    Applies Layer 2 Hyper-V Extended Port ACLs to isolate a CI guest VM on
    Default Switch from private LAN subnets, CGNAT, other guests, and host ports.
.DESCRIPTION
    Must be invoked after `New-VM` (before `Start-VM`). Resolves the current
    Default Switch IPv4 gateway dynamically so subnet rotations across Windows
    reboots are handled automatically.

    Enforces inside vmswitch.sys (before WinNAT forwarding):
      - Inbound: allow ONLY host gateway -> guest TCP/22 (stateful, for SSH / ssh -L)
        and DHCP replies (UDP 67 -> 68); DENY all IPv6 (::/0) and all other inbound.
      - Outbound: allow DHCP (UDP 67) and DNS (UDP/TCP 53) to the Default Switch
        gateway; DENY all IPv6 (::/0, fe80::/10, fc00::/7, ::1/128, ff00::/8),
        RFC1918 (10.0.0.0/8, 192.168.0.0/16, 172.16.0.0/12),
        CGNAT (100.64.0.0/10), and link-local (169.254.0.0/16);
        allow outbound public IPv4 internet (TCP/UDP stateful); deny all other outbound.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$VMName,
    [string]$SwitchName = 'Default Switch'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ifaceAlias = "vEthernet ($SwitchName)"
$gwIpObj = Get-NetIPAddress -InterfaceAlias $ifaceAlias -AddressFamily IPv4 -ErrorAction Stop | Select-Object -First 1
if (-not $gwIpObj -or -not $gwIpObj.IPAddress) {
    throw "IPv4 gateway address not found on interface '$ifaceAlias'."
}
$gw = $gwIpObj.IPAddress

# Clear any existing Extended ACLs on this VM for idempotency.
$existing = Get-VMNetworkAdapterExtendedAcl -VMName $VMName -ErrorAction SilentlyContinue
if ($existing) {
    $existing | ForEach-Object { Remove-VMNetworkAdapterExtendedAcl -VMName $VMName -ExtendedAcl $_ -ErrorAction SilentlyContinue }
}

# Inbound to guest: host gateway SSH (stateful) + DHCP replies; deny all IPv6 and all else.
Add-VMNetworkAdapterExtendedAcl -VMName $VMName -Action Allow -Direction Inbound -Protocol UDP -RemoteIPAddress "$gw/32" -RemotePort 67 -LocalPort 68 -Stateful $false -Weight 510 | Out-Null
Add-VMNetworkAdapterExtendedAcl -VMName $VMName -Action Allow -Direction Inbound -Protocol TCP -RemoteIPAddress "$gw/32" -LocalPort 22 -Stateful $true -Weight 500 | Out-Null
Add-VMNetworkAdapterExtendedAcl -VMName $VMName -Action Deny -Direction Inbound -RemoteIPAddress '::/0' -Weight 400 | Out-Null
Add-VMNetworkAdapterExtendedAcl -VMName $VMName -Action Deny -Direction Inbound -RemoteIPAddress 'ANY' -Weight 1 | Out-Null

# Outbound from guest: DHCP + DNS to Default Switch gateway only.
Add-VMNetworkAdapterExtendedAcl -VMName $VMName -Action Allow -Direction Outbound -Protocol UDP -RemoteIPAddress '255.255.255.255/32' -RemotePort 67 -Stateful $false -Weight 510 | Out-Null
Add-VMNetworkAdapterExtendedAcl -VMName $VMName -Action Allow -Direction Outbound -Protocol UDP -RemoteIPAddress "$gw/32" -RemotePort 67 -Stateful $false -Weight 509 | Out-Null
Add-VMNetworkAdapterExtendedAcl -VMName $VMName -Action Allow -Direction Outbound -Protocol UDP -RemoteIPAddress "$gw/32" -RemotePort 53 -Stateful $true -Weight 505 | Out-Null
Add-VMNetworkAdapterExtendedAcl -VMName $VMName -Action Allow -Direction Outbound -Protocol TCP -RemoteIPAddress "$gw/32" -RemotePort 53 -Stateful $true -Weight 504 | Out-Null

# Outbound from guest: DENY all IPv6 (including link-local, ULA/Tailscale, loopback, multicast).
Add-VMNetworkAdapterExtendedAcl -VMName $VMName -Action Deny -Direction Outbound -RemoteIPAddress '::/0' -Weight 310 | Out-Null
Add-VMNetworkAdapterExtendedAcl -VMName $VMName -Action Deny -Direction Outbound -RemoteIPAddress 'fe80::/10' -Weight 309 | Out-Null
Add-VMNetworkAdapterExtendedAcl -VMName $VMName -Action Deny -Direction Outbound -RemoteIPAddress 'fc00::/7' -Weight 308 | Out-Null
Add-VMNetworkAdapterExtendedAcl -VMName $VMName -Action Deny -Direction Outbound -RemoteIPAddress '::1/128' -Weight 307 | Out-Null
Add-VMNetworkAdapterExtendedAcl -VMName $VMName -Action Deny -Direction Outbound -RemoteIPAddress 'ff00::/8' -Weight 306 | Out-Null

# Outbound from guest: DENY RFC1918 LAN, CGNAT, link-local, and host/peer subnets.
Add-VMNetworkAdapterExtendedAcl -VMName $VMName -Action Deny -Direction Outbound -RemoteIPAddress '10.0.0.0/8' -Weight 305 | Out-Null
Add-VMNetworkAdapterExtendedAcl -VMName $VMName -Action Deny -Direction Outbound -RemoteIPAddress '192.168.0.0/16' -Weight 304 | Out-Null
Add-VMNetworkAdapterExtendedAcl -VMName $VMName -Action Deny -Direction Outbound -RemoteIPAddress '172.16.0.0/12' -Weight 303 | Out-Null
Add-VMNetworkAdapterExtendedAcl -VMName $VMName -Action Deny -Direction Outbound -RemoteIPAddress '100.64.0.0/10' -Weight 302 | Out-Null
Add-VMNetworkAdapterExtendedAcl -VMName $VMName -Action Deny -Direction Outbound -RemoteIPAddress '169.254.0.0/16' -Weight 301 | Out-Null

# Outbound from guest: ALLOW public internet (TCP/UDP stateful); deny all other IPv4 protocols.
Add-VMNetworkAdapterExtendedAcl -VMName $VMName -Action Allow -Direction Outbound -Protocol TCP -RemoteIPAddress 'ANY' -Stateful $true -Weight 100 | Out-Null
Add-VMNetworkAdapterExtendedAcl -VMName $VMName -Action Allow -Direction Outbound -Protocol UDP -RemoteIPAddress 'ANY' -Stateful $true -Weight 99 | Out-Null
Add-VMNetworkAdapterExtendedAcl -VMName $VMName -Action Deny -Direction Outbound -RemoteIPAddress 'ANY' -Weight 1 | Out-Null

$count = @(Get-VMNetworkAdapterExtendedAcl -VMName $VMName).Count
if ($count -ne 21) {
    throw "Expected 21 Hyper-V Extended Port ACL rules on '$VMName', got $count."
}
[ordered]@{
    ok                 = $true
    vm_name            = $VMName
    switch_name        = $SwitchName
    gateway_ip         = $gw
    extended_acl_count = $count
} | ConvertTo-Json -Compress
