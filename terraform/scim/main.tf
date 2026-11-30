terraform {
  required_providers {
    teleport = {
      source  = "terraform.releases.teleport.dev/gravitational/teleport"
      version = "~> 19.0"
    }
  }
}

# Credentials come from the environment variables that
# `tctl terraform env` sets.
provider "teleport" {
  addr = "teleport.localhost:3080"
}

resource "teleport_access_list" "sre" {
  header = {
    version = "v1"
    metadata = {
      name = "sre"
    }
  }
  spec = {
    type = "scim"
    # Must exactly match the IdP group displayName.
    title       = "sre"
    description = "SCIM group sre"
    owners = [
      {
        name = "andrew.admin@duo.example.com"
      }
    ]
    grants = {
      roles = ["root-access", "db-access"]
    }
    audit = {
      recurrence = {
        frequency = 12 # months
      }
    }
  }
}

resource "teleport_access_list" "support" {
  header = {
    version = "v1"
    metadata = {
      name = "support"
    }
  }
  spec = {
    type = "scim"
    # Must exactly match the IdP group displayName.
    title       = "support"
    description = "SCIM group support"
    owners = [
      {
        name = "andrew.admin@duo.example.com"
      }
    ]
    grants = {
      roles = ["readonly", "db-requester"]
    }
    audit = {
      recurrence = {
        frequency = 12 # months
      }
    }
  }
}
