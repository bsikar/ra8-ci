locals {
  dashboard_markdown = <<-EOT
    Ephemeral Linux & Windows CI runners (`${var.max_vcpus_per_region} vCPU/region`) + AI Foundry.

    - [Virtual Machines](#view/HubsExtension/BrowseResource/resourceType/Microsoft.Compute%2FVirtualMachines)
    - [AI Foundry Accounts](#view/HubsExtension/BrowseResource/resourceType/Microsoft.CognitiveServices%2Faccounts)
    - [Cost Analysis](#view/Microsoft_Azure_CostManagement/Menu/~/costanalysis)
    - [Budgets](#view/Microsoft_Azure_CostManagement/Menu/~/budgets)
    - [Compute Gallery](#view/HubsExtension/BrowseResource/resourceType/Microsoft.Compute%2Fgalleries)
  EOT

  dashboard_warning_amount     = var.budget_amount * (var.dashboard_warning_threshold_percent / 100)
  dashboard_reserved_ci_amount = var.budget_amount - local.dashboard_warning_amount
  dashboard_budget_kpi_id      = var.dashboard_budget_kpi_id != "" ? var.dashboard_budget_kpi_id : var.budget_name

  dashboard_credit_balance_markdown = <<-EOT
    Live breakdown across **AI Foundry** (`rg-ra8-ai`) and **CI Runners / Infra** (refreshed every 5 min).

    | Category | Amount (USD) | Notes |
    | :--- | :--- | :--- |
    | **AI Spent (`rg-ra8-ai`)** | `pending refresh` | Direct-from-Azure Foundry tokens |
    | **CI & Infra Spent** | `pending refresh` | Ephemeral VMs, gallery storage & bandwidth |
    | **Total Spent (All)** | `pending refresh` | Out of `${format("$%.2f", var.budget_amount)}` total credit |
    | **Remaining Balance (All)** | `pending refresh` | Unspent across all Azure services |
    | **AI Cutoff Headroom (${var.dashboard_warning_threshold_percent}%)** | `pending refresh` | `${format("$%.2f", local.dashboard_warning_amount)}` hard cap (`${format("$%.2f", local.dashboard_reserved_ci_amount)}` reserved for CI) |
  EOT

  dashboard_scope       = "/subscriptions/${var.subscription_id}"
  dashboard_ai_rg_scope = "/subscriptions/${var.subscription_id}/resourceGroups/rg-ra8-ai"
  dashboard_cost_link   = "#blade/Microsoft_Azure_CostManagement/Menu/costanalysis/scope/%2Fsubscriptions%2F${var.subscription_id}/open/costanalysisv3.resources"
  dashboard_ai_link     = "#blade/Microsoft_Azure_CostManagement/Menu/costanalysis/scope/%2Fsubscriptions%2F${var.subscription_id}%2FresourceGroups%2Frg-ra8-ai/open/costanalysisv3.resources"
  dashboard_query_scope = {
    scope  = 0
    values = []
  }

  dashboard_parts = [
    {
      position = { x = 0, y = 0, colSpan = 3, rowSpan = 2 }
      metadata = {
        type   = "Extension/HubsExtension/PartType/MarkdownPart"
        inputs = []
        settings = {
          content = {
            settings = {
              title          = "RA8-CI Azure Runner Fleet"
              subtitle       = var.dashboard_subtitle
              markdownSource = 1
              content        = trimspace(local.dashboard_markdown)
            }
          }
        }
      }
    },
    {
      position = { x = 3, y = 0, colSpan = 3, rowSpan = 2 }
      metadata = {
        type     = "Extension/HubsExtension/PartType/ArgQuerySingleValueTile"
        settings = {}
        partHeader = {
          title    = "Bootstrapped Regions"
          subtitle = "Dynamic (vnet-ra8ci-* count)"
        }
        inputs = [
          { name = "isShared", isOptional = true },
          { name = "queryId", isOptional = true },
          { name = "formatResults", isOptional = true },
          { name = "partTitle", isOptional = true, value = "Bootstrapped Regions" },
          { name = "queryScope", isOptional = true, value = local.dashboard_query_scope },
          {
            name       = "query"
            isOptional = true
            value      = "resources\n| where type =~ \"microsoft.network/virtualnetworks\"\n| where name startswith \"vnet-ra8ci-\"\n| summarize Regions = count()"
          },
          { name = "chartType", isOptional = true }
        ]
      }
    },
    {
      position = { x = 6, y = 0, colSpan = 3, rowSpan = 2 }
      metadata = {
        type     = "Extension/HubsExtension/PartType/ArgQuerySingleValueTile"
        settings = {}
        partHeader = {
          title    = "Active CI VMs"
          subtitle = "Running across all regions"
        }
        inputs = [
          { name = "chartType", isOptional = true },
          { name = "isShared", isOptional = true },
          { name = "queryId", isOptional = true },
          { name = "formatResults", isOptional = true },
          { name = "partTitle", isOptional = true, value = "Active CI VMs" },
          { name = "queryScope", isOptional = true, value = local.dashboard_query_scope },
          {
            name       = "query"
            isOptional = true
            value      = "resources\n| where type =~ \"microsoft.compute/virtualmachines\"\n| where tags[\"managed-by\"] == \"ra8-ci\"\n| summarize ActiveVMs = count()"
          }
        ]
      }
    },
    {
      position = { x = 9, y = 0, colSpan = 3, rowSpan = 2 }
      metadata = {
        type     = "Extension/HubsExtension/PartType/ArgQuerySingleValueTile"
        settings = {}
        partHeader = {
          title    = "Active vCPUs"
          subtitle = "${var.max_vcpus_per_region} vCPUs/region cap"
        }
        inputs = [
          { name = "chartType", isOptional = true },
          { name = "isShared", isOptional = true },
          { name = "queryId", isOptional = true },
          { name = "formatResults", isOptional = true },
          { name = "partTitle", isOptional = true, value = "Active vCPUs" },
          { name = "queryScope", isOptional = true, value = local.dashboard_query_scope },
          {
            name       = "query"
            isOptional = true
            value      = "resources\n| where type =~ \"microsoft.compute/virtualmachines\"\n| where tags[\"managed-by\"] == \"ra8-ci\"\n| extend vmSize = tostring(properties.hardwareProfile.vmSize)\n| extend vcpus = toint(extract(@\"_[^0-9]*([0-9]+)\", 1, vmSize))\n| summarize ActiveVCPUs = coalesce(sum(vcpus), 0)"
          }
        ]
      }
    },
    {
      position = { x = 12, y = 0, colSpan = 3, rowSpan = 2 }
      metadata = {
        type     = "Extension/HubsExtension/PartType/ArgQuerySingleValueTile"
        settings = {}
        partHeader = {
          title    = "Orphaned Resources"
          subtitle = "Unattached disks/NICs/PIPs (target: 0)"
        }
        inputs = [
          { name = "chartType", isOptional = true },
          { name = "isShared", isOptional = true },
          { name = "queryId", isOptional = true },
          { name = "formatResults", isOptional = true },
          { name = "partTitle", isOptional = true, value = "Orphaned Resources" },
          { name = "queryScope", isOptional = true, value = local.dashboard_query_scope },
          {
            name       = "query"
            isOptional = true
            value      = "resources\n| where tags[\"managed-by\"] == \"ra8-ci\"\n| where (type =~ \"microsoft.compute/disks\" and tostring(properties.diskState) =~ \"Unattached\")\n     or (type =~ \"microsoft.network/networkinterfaces\" and isempty(properties.virtualMachine.id))\n     or (type =~ \"microsoft.network/publicipaddresses\" and isempty(properties.ipConfiguration.id))\n| summarize Orphans = count()"
          }
        ]
      }
    },
    {
      position = { x = 15, y = 0, colSpan = 3, rowSpan = 2 }
      metadata = {
        type     = "Extension/HubsExtension/PartType/ArgQuerySingleValueTile"
        settings = {}
        partHeader = {
          title    = "Gallery Images"
          subtitle = "ra8ci_gallery versions"
        }
        inputs = [
          { name = "chartType", isOptional = true },
          { name = "isShared", isOptional = true },
          { name = "queryId", isOptional = true },
          { name = "formatResults", isOptional = true },
          { name = "partTitle", isOptional = true, value = "Gallery Images" },
          { name = "queryScope", isOptional = true, value = local.dashboard_query_scope },
          {
            name       = "query"
            isOptional = true
            value      = "resources\n| where type =~ \"microsoft.compute/galleries/images/versions\"\n| summarize Images = count()"
          }
        ]
      }
    },
    {
      position = { x = 0, y = 2, colSpan = 12, rowSpan = 4 }
      metadata = {
        type     = "Extension/HubsExtension/PartType/ArgQueryGridTile"
        settings = {}
        partHeader = {
          title    = "Active RA8-CI Runner VMs"
          subtitle = "Live ephemeral Linux & Windows runners"
        }
        inputs = [
          { name = "chartType", isOptional = true },
          { name = "isShared", isOptional = true },
          { name = "queryId", isOptional = true },
          { name = "formatResults", isOptional = true },
          { name = "partTitle", isOptional = true, value = "Active RA8-CI Runner VMs" },
          { name = "queryScope", isOptional = true, value = local.dashboard_query_scope },
          {
            name       = "query"
            isOptional = true
            value      = "resources\n| where type =~ \"microsoft.compute/virtualmachines\"\n| where tags[\"managed-by\"] == \"ra8-ci\"\n| extend PowerState = coalesce(tostring(properties.extended.instanceView.powerState.displayStatus), tostring(properties.provisioningState))\n| extend Size = tostring(properties.hardwareProfile.vmSize)\n| extend OS = tostring(properties.storageProfile.osDisk.osType)\n| extend ScaleSet = tostring(tags[\"scale-set\"])\n| extend CreatedAt = tostring(tags[\"created-at\"])\n| project Name = name, PowerState, ScaleSet, Region = location, Size, OS, CreatedAt\n| order by CreatedAt desc"
          }
        ]
      }
    },
    {
      position = { x = 12, y = 2, colSpan = 6, rowSpan = 4 }
      metadata = {
        type     = "Extension/HubsExtension/PartType/ArgQueryChartTile"
        settings = {}
        partHeader = {
          title    = "Active Runners by Region"
          subtitle = "Multi-region distribution"
        }
        inputs = [
          { name = "isShared", isOptional = true },
          { name = "queryId", isOptional = true },
          { name = "formatResults", isOptional = true },
          { name = "partTitle", isOptional = true, value = "Active Runners by Region" },
          { name = "chartType", isOptional = true, value = 2 },
          { name = "queryScope", isOptional = true, value = local.dashboard_query_scope },
          {
            name       = "query"
            isOptional = true
            value      = "resources\n| where type =~ \"microsoft.compute/virtualmachines\"\n| where tags[\"managed-by\"] == \"ra8-ci\"\n| summarize Runners = count() by Region = location"
          }
        ]
      }
    },
    {
      position = { x = 0, y = 6, colSpan = 6, rowSpan = 4 }
      metadata = {
        type   = "Extension/HubsExtension/PartType/MarkdownPart"
        inputs = []
        settings = {
          content = {
            settings = {
              title          = "Credit & AI Spend Balance"
              subtitle       = "Live subscription credit remaining (${var.dashboard_warning_threshold_percent}% AI cap)"
              markdownSource = 1
              content        = trimspace(local.dashboard_credit_balance_markdown)
            }
          }
        }
      }
    },
    {
      position = { x = 6, y = 6, colSpan = 6, rowSpan = 4 }
      metadata = {
        type     = "Extension/Microsoft_Azure_CostManagement/PartType/CostAnalysisPinPart"
        deepLink = local.dashboard_cost_link
        settings = {
          title = var.dashboard_spend_tile_title
        }
        inputs = [
          { name = "scope", value = local.dashboard_scope },
          { name = "scopeName", value = var.subscription_display_name },
          {
            name = "view"
            value = {
              accumulated = "true"
              chart       = "Area"
              currency    = "USD"
              dateRange   = "ThisMonth"
              kpis = [
                {
                  enabled = true
                  id      = local.dashboard_budget_kpi_id
                  type    = "Budget"
                }
              ]
              query = {
                type = "ActualCost"
                dataSet = {
                  granularity = "Daily"
                  aggregation = {
                    totalCost = {
                      name     = "PreTaxCost"
                      function = "Sum"
                    }
                  }
                }
              }
            }
          }
        ]
      }
    },
    {
      position = { x = 12, y = 6, colSpan = 6, rowSpan = 4 }
      metadata = {
        type     = "Extension/Microsoft_Azure_CostManagement/PartType/CostAnalysisPinPart"
        deepLink = local.dashboard_ai_link
        settings = {
          title = "AI Foundry Spend (rg-ra8-ai)"
        }
        inputs = [
          { name = "scope", value = local.dashboard_ai_rg_scope },
          { name = "scopeName", value = "rg-ra8-ai" },
          {
            name = "view"
            value = {
              accumulated = "true"
              chart       = "Area"
              currency    = "USD"
              dateRange   = "ThisMonth"
              query = {
                type = "ActualCost"
                dataSet = {
                  granularity = "Daily"
                  aggregation = {
                    totalCost = {
                      name     = "PreTaxCost"
                      function = "Sum"
                    }
                  }
                }
              }
            }
          }
        ]
      }
    },
    {
      position = { x = 0, y = 10, colSpan = 6, rowSpan = 4 }
      metadata = {
        type     = "Extension/Microsoft_Azure_CostManagement/PartType/CostAnalysisPinPart"
        deepLink = local.dashboard_cost_link
        settings = {
          title = "Spend by Service"
        }
        inputs = [
          { name = "scope", value = local.dashboard_scope },
          { name = "scopeName", value = var.subscription_display_name },
          {
            name = "view"
            value = {
              accumulated = "false"
              chart       = "GroupedColumn"
              currency    = "USD"
              dateRange   = "ThisMonth"
              query = {
                type = "ActualCost"
                dataSet = {
                  granularity = "None"
                  aggregation = {
                    totalCost = {
                      name     = "PreTaxCost"
                      function = "Sum"
                    }
                  }
                  grouping = [
                    {
                      type = "Dimension"
                      name = "ServiceName"
                    }
                  ]
                }
              }
            }
          }
        ]
      }
    },
    {
      position = { x = 6, y = 10, colSpan = 6, rowSpan = 4 }
      metadata = {
        type     = "Extension/HubsExtension/PartType/ArgQueryGridTile"
        settings = {}
        partHeader = {
          title    = "AI Foundry & Guardrail"
          subtitle = "Direct-from-Azure API auth state"
        }
        inputs = [
          { name = "chartType", isOptional = true },
          { name = "isShared", isOptional = true },
          { name = "queryId", isOptional = true },
          { name = "formatResults", isOptional = true },
          { name = "partTitle", isOptional = true, value = "AI Foundry & Guardrail" },
          { name = "queryScope", isOptional = true, value = local.dashboard_query_scope },
          {
            name       = "query"
            isOptional = true
            value      = "resources\n| where type =~ \"microsoft.cognitiveservices/accounts\"\n| extend GuardrailAuth = iff(coalesce(tobool(properties.disableLocalAuth), false), \"DISABLED (Cutoff)\", \"ACTIVE\")\n| project Name = name, Region = location, ResourceGroup = resourceGroup, SKU = tostring(sku.name), State = tostring(properties.provisioningState), GuardrailAuth\n| order by Name asc"
          }
        ]
      }
    },
    {
      position = { x = 12, y = 10, colSpan = 6, rowSpan = 4 }
      metadata = {
        type = "Extension/HubsExtension/PartType/BrowseAllResourcesPinnedPart"
        inputs = [
          {
            name  = "resourceType"
            value = "Microsoft.Compute/virtualMachines"
          }
        ]
        viewState = {
          content = {
            selectableData = {
              activatedItems = []
              selectedItems  = []
            }
          }
        }
      }
    },
    {
      position = { x = 0, y = 14, colSpan = 9, rowSpan = 4 }
      metadata = {
        type     = "Extension/HubsExtension/PartType/ArgQueryGridTile"
        settings = {}
        partHeader = {
          title    = "All Ephemeral Runner Resources"
          subtitle = "VMs, Disks, NICs & Public IPs (empty when idle)"
        }
        inputs = [
          { name = "chartType", isOptional = true },
          { name = "isShared", isOptional = true },
          { name = "queryId", isOptional = true },
          { name = "formatResults", isOptional = true },
          { name = "partTitle", isOptional = true, value = "All Ephemeral Runner Resources" },
          { name = "queryScope", isOptional = true, value = local.dashboard_query_scope },
          {
            name       = "query"
            isOptional = true
            value      = "resources\n| where tags[\"managed-by\"] == \"ra8-ci\"\n| where type in~ (\"microsoft.compute/virtualmachines\", \"microsoft.compute/disks\", \"microsoft.network/networkinterfaces\", \"microsoft.network/publicipaddresses\")\n| extend Kind = case(\n    type =~ \"microsoft.compute/virtualmachines\", \"VM\",\n    type =~ \"microsoft.compute/disks\", \"Disk\",\n    type =~ \"microsoft.network/networkinterfaces\", \"NIC\",\n    \"Public IP\")\n| extend State = case(\n    type =~ \"microsoft.compute/virtualmachines\", coalesce(tostring(properties.extended.instanceView.powerState.displayStatus), tostring(properties.provisioningState)),\n    type =~ \"microsoft.compute/disks\", tostring(properties.diskState),\n    type =~ \"microsoft.network/networkinterfaces\", iff(isempty(properties.virtualMachine.id), \"Unattached\", \"Attached\"),\n    iff(isempty(properties.ipConfiguration.id), \"Unattached\", \"Attached\"))\n| project Kind, Name = name, State, Region = location, ScaleSet = tostring(tags[\"scale-set\"]), CreatedAt = tostring(tags[\"created-at\"])\n| order by Kind asc, Name asc"
          }
        ]
      }
    },
    {
      position = { x = 9, y = 14, colSpan = 9, rowSpan = 4 }
      metadata = {
        type     = "Extension/HubsExtension/PartType/ArgQueryGridTile"
        settings = {}
        partHeader = {
          title    = "Compute Gallery Runner Images"
          subtitle = "ra8ci_gallery replicated regions"
        }
        inputs = [
          { name = "chartType", isOptional = true },
          { name = "isShared", isOptional = true },
          { name = "queryId", isOptional = true },
          { name = "formatResults", isOptional = true },
          { name = "partTitle", isOptional = true, value = "Compute Gallery Runner Images" },
          { name = "queryScope", isOptional = true, value = local.dashboard_query_scope },
          {
            name       = "query"
            isOptional = true
            value      = "resources\n| where type =~ \"microsoft.compute/galleries/images/versions\"\n| extend Image = tostring(split(id, \"/\")[10])\n| extend Version = name\n| extend State = tostring(properties.provisioningState)\n| mv-expand tr = properties.publishingProfile.targetRegions\n| summarize ReplicaCount = dcount(tostring(tr.name)), Regions = make_set(tostring(tr.name)) by Image, Version, State\n| project Image, Version, State, ReplicaCount, Regions"
          }
        ]
      }
    },
    {
      position = { x = 0, y = 18, colSpan = 9, rowSpan = 4 }
      metadata = {
        type     = "Extension/HubsExtension/PartType/ArgQueryGridTile"
        settings = {}
        partHeader = {
          title    = "Runner Regions & AllowLabSSH"
          subtitle = "Live NSG inbound SSH allowlist"
        }
        inputs = [
          { name = "isShared", isOptional = true },
          { name = "queryId", isOptional = true },
          { name = "formatResults", isOptional = true },
          { name = "partTitle", isOptional = true, value = "Runner Regions & AllowLabSSH" },
          { name = "queryScope", isOptional = true, value = local.dashboard_query_scope },
          {
            name       = "query"
            isOptional = true
            value      = "resources\n| where type =~ \"microsoft.network/networksecuritygroups\"\n| where name startswith \"nsg-ra8ci-runners-\"\n| mv-expand rule = properties.securityRules\n| where tostring(rule.name) == \"AllowLabSSH\"\n| project Region = location, NSG = name, AllowLabSSH = tostring(rule.properties.sourceAddressPrefix), State = tostring(properties.provisioningState)\n| order by Region asc"
          },
          { name = "chartType", isOptional = true }
        ]
      }
    },
    {
      position = { x = 9, y = 18, colSpan = 9, rowSpan = 4 }
      metadata = {
        type     = "Extension/HubsExtension/PartType/ArgQueryGridTile"
        settings = {}
        partHeader = {
          title    = "Runner VNets & Capacity"
          subtitle = "Zero-NAT subnets (${var.max_vcpus_per_region} vCPUs/region)"
        }
        inputs = [
          { name = "isShared", isOptional = true },
          { name = "queryId", isOptional = true },
          { name = "formatResults", isOptional = true },
          { name = "partTitle", isOptional = true, value = "Runner VNets & Capacity" },
          { name = "queryScope", isOptional = true, value = local.dashboard_query_scope },
          {
            name       = "query"
            isOptional = true
            value      = "resources\n| where type =~ \"microsoft.network/virtualnetworks\"\n| where name startswith \"vnet-ra8ci-\"\n| extend CIDR = tostring(properties.addressSpace.addressPrefixes[0])\n| project Region = location, VNet = name, CIDR, MaxVCPUs = ${var.max_vcpus_per_region}\n| order by Region asc"
          },
          { name = "chartType", isOptional = true }
        ]
      }
    }
  ]
}

resource "azurerm_portal_dashboard" "command_center" {
  count = var.enable_dashboard ? 1 : 0

  name                = var.dashboard_name
  resource_group_name = azurerm_resource_group.images.name
  location            = azurerm_resource_group.images.location

  tags = merge(var.common_tags, {
    "hidden-title" = var.dashboard_title
  })

  dashboard_properties = jsonencode({
    lenses = {
      "0" = {
        order = 0
        parts = { for idx, part in local.dashboard_parts : tostring(idx) => part }
      }
    }
    metadata = {
      model = {
        timeRange = {
          type = "MsPortalFx.Composition.Configuration.ValueTypes.TimeRange"
          value = {
            relative = {
              duration = 24
              timeUnit = 1
            }
          }
        }
      }
    }
  })
}
