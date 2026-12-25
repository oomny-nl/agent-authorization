# Reference setup for the broker and the work identities. Not applied against a real tenant;
# `terraform validate` and the condition test in tests/ do run in CI.
terraform {
  required_version = ">= 1.9"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "= 5.8.0"
    }
    azapi = {
      source  = "azure/azapi"
      version = "= 2.13.0"
    }
  }
}

provider "azurerm" {
  features {}
}
