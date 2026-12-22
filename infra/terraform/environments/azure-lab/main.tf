resource "azurerm_resource_group" "images" {
  name     = var.image_rg_name
  location = var.image_location
  tags = merge(var.common_tags, {
    purpose = "images"
  })
}

resource "azurerm_shared_image_gallery" "runners" {
  count = var.enable_gallery ? 1 : 0

  name                = var.gallery_name
  resource_group_name = azurerm_resource_group.images.name
  location            = azurerm_resource_group.images.location
  description         = var.gallery_description
  tags = merge(var.common_tags, {
    purpose = "images"
  })
}

resource "azurerm_shared_image" "linux" {
  count = var.enable_gallery && var.create_linux_image_definition ? 1 : 0

  name                                = "ra8ci-linux-ubuntu2404"
  gallery_name                        = azurerm_shared_image_gallery.runners[0].name
  resource_group_name                 = azurerm_resource_group.images.name
  location                            = azurerm_resource_group.images.location
  os_type                             = "Linux"
  hyper_v_generation                  = "V2"
  architecture                        = "x64"
  specialized                         = false
  trusted_launch_supported            = true
  accelerated_network_support_enabled = true
  disk_controller_type_nvme_enabled   = true
  min_recommended_vcpu_count          = 2
  max_recommended_vcpu_count          = 16
  min_recommended_memory_in_gb        = 4
  max_recommended_memory_in_gb        = 64

  identifier {
    publisher = "RA8CI"
    offer     = "ra8ci-linux"
    sku       = "ubuntu-2404-gen2"
  }

  tags = merge(var.common_tags, {
    os = "linux"
  })
}

resource "azurerm_shared_image" "windows" {
  count = var.enable_gallery && var.create_windows_image_definition ? 1 : 0

  name                                = "ra8ci-win-2025"
  gallery_name                        = azurerm_shared_image_gallery.runners[0].name
  resource_group_name                 = azurerm_resource_group.images.name
  location                            = azurerm_resource_group.images.location
  os_type                             = "Windows"
  hyper_v_generation                  = "V2"
  architecture                        = "x64"
  specialized                         = false
  trusted_launch_supported            = true
  accelerated_network_support_enabled = true
  disk_controller_type_nvme_enabled   = true
  min_recommended_vcpu_count          = 2
  max_recommended_vcpu_count          = 16
  min_recommended_memory_in_gb        = 4
  max_recommended_memory_in_gb        = 64

  identifier {
    publisher = "RA8CI"
    offer     = "ra8ci-windows"
    sku       = "win2025-datacenter-g2"
  }

  tags = merge(var.common_tags, {
    os = "windows"
  })
}

resource "azurerm_resource_group" "runners" {
  for_each = var.regions

  name     = "${var.runner_rg_prefix}${each.key}"
  location = each.key
  tags = merge(var.common_tags, {
    purpose = "runners"
    region  = each.key
  })
}

resource "azurerm_network_security_group" "runners" {
  for_each = var.regions

  name                = "${var.nsg_prefix}${each.key}"
  location            = each.key
  resource_group_name = azurerm_resource_group.runners[each.key].name
  tags = merge(var.common_tags, {
    purpose = "runners"
    region  = each.key
  })

  # Rules are managed via standalone azurerm_network_security_rule resources so
  # AllowLabSSH can ignore runtime IP updates from RA8CI-279 independently.
  lifecycle {
    ignore_changes = [security_rule]
  }
}

resource "azurerm_network_security_rule" "allow_lab_ssh" {
  for_each = var.regions

  name                        = "AllowLabSSH"
  priority                    = 100
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = "Tcp"
  source_port_range           = "*"
  destination_port_range      = "22"
  source_address_prefix       = var.lab_ssh_source_cidr
  destination_address_prefix  = "*"
  resource_group_name         = azurerm_resource_group.runners[each.key].name
  network_security_group_name = azurerm_network_security_group.runners[each.key].name

  # RA8CI-279 auto-syncs the lab egress IP on live NSGs at runner Clone time;
  # ignore source_address_prefix so OpenTofu never reverts live IP updates.
  lifecycle {
    ignore_changes = [source_address_prefix]
  }
}

resource "azurerm_network_security_rule" "deny_internet_inbound" {
  for_each = var.regions

  name                        = "DenyInternetInbound"
  priority                    = 4000
  direction                   = "Inbound"
  access                      = "Deny"
  protocol                    = "*"
  source_port_range           = "*"
  destination_port_range      = "*"
  source_address_prefix       = "Internet"
  destination_address_prefix  = "*"
  resource_group_name         = azurerm_resource_group.runners[each.key].name
  network_security_group_name = azurerm_network_security_group.runners[each.key].name
}

resource "azurerm_virtual_network" "runners" {
  for_each = var.regions

  name                = "${var.vnet_prefix}${each.key}"
  location            = each.key
  resource_group_name = azurerm_resource_group.runners[each.key].name
  address_space       = [each.value.cidr]
  tags = merge(var.common_tags, {
    purpose = "runners"
    region  = each.key
  })

  lifecycle {
    ignore_changes = [subnet]
  }
}

resource "azurerm_subnet" "runners" {
  for_each = var.regions

  name                            = var.subnet_name
  resource_group_name             = azurerm_resource_group.runners[each.key].name
  virtual_network_name            = azurerm_virtual_network.runners[each.key].name
  address_prefixes                = [each.value.cidr]
  default_outbound_access_enabled = each.value.default_outbound_access_enabled
}

resource "azurerm_subnet_network_security_group_association" "runners" {
  for_each = var.regions

  subnet_id                 = azurerm_subnet.runners[each.key].id
  network_security_group_id = azurerm_network_security_group.runners[each.key].id
}

resource "azurerm_role_assignment" "runner_vm_contributor" {
  for_each = var.service_principal_object_id != "" ? var.regions : {}

  scope                = azurerm_resource_group.runners[each.key].id
  role_definition_name = "Virtual Machine Contributor"
  principal_id         = var.service_principal_object_id
}

resource "azurerm_role_assignment" "runner_network_contributor" {
  for_each = var.service_principal_object_id != "" ? var.regions : {}

  scope                = azurerm_resource_group.runners[each.key].id
  role_definition_name = "Network Contributor"
  principal_id         = var.service_principal_object_id
}

resource "azurerm_role_assignment" "images_reader" {
  count = var.service_principal_object_id != "" ? 1 : 0

  scope                = azurerm_resource_group.images.id
  role_definition_name = "Reader"
  principal_id         = var.service_principal_object_id
}

resource "azurerm_role_assignment" "cost_management_reader" {
  count = var.service_principal_object_id != "" && var.grant_cost_management_reader ? 1 : 0

  scope                = "/subscriptions/${var.subscription_id}"
  role_definition_name = "Cost Management Reader"
  principal_id         = var.service_principal_object_id
}

resource "azurerm_consumption_budget_subscription" "monthly" {
  count = var.enable_budget ? 1 : 0

  name            = var.budget_name
  subscription_id = "/subscriptions/${var.subscription_id}"
  amount          = var.budget_amount
  time_grain      = "Monthly"

  time_period {
    start_date = var.budget_start_date
    end_date   = var.budget_end_date
  }

  dynamic "notification" {
    for_each = toset([for t in var.budget_alert_thresholds : tostring(t)])
    content {
      enabled        = true
      threshold      = tonumber(notification.value)
      operator       = "GreaterThan"
      threshold_type = "Actual"
      contact_roles  = ["Owner"]
    }
  }
}
