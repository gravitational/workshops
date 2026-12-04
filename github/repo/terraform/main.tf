# Terraform template run by the Terraform workflow.
# It has no Teleport credential: the provider joins Teleport as the bot
# terraform-gha-demo by presenting the job's GitHub Actions ID token.

terraform {
  required_providers {
    teleport = {
      source = "terraform.releases.teleport.dev/gravitational/teleport"
      # Match the Teleport cluster's version (TELEPORT_VERSION); bump this if
      # you run the stack with a different version.
      version = "19.0.1"
    }
  }

  # Keep state in a local file. The workflow sets its path at init
  # (-backend-config="path=..."); on real GitHub use a remote backend.
  backend "local" {}
}

provider "teleport" {
  # The Teleport proxy, as reachable from the runner.
  addr = "teleport.localhost:3080"
  # Join with the GitHub join method instead of a stored identity file.
  join_method = "github"
  # The Teleport join token (not a secret): it names the bot and the allowed
  # repository, branch and workflow.
  join_token = "terraform-gha-demo"
}


resource "teleport_role" "terraform_demo" {
  version = "v7"
  metadata = {
    name        = "terraform-demo"
    description = "Managed by Terraform from a GitHub Actions workflow"
    # The bot may only create, update or delete roles with this label.
    labels = { "managed-by" = "terraform" }
  }
  spec = {
    allow = { logins = ["terraform-demo"] }
  }
}
