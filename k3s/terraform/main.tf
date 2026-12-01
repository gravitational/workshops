# Terraform template run by the k3s Job (CronJob terraform/teleport-terraform).
# It has no Teleport credential: the provider joins Teleport as the Machine
# ID bot terraform-k8s-demo by presenting the pod's Kubernetes service
# account token, which Teleport verifies against the cluster's public keys.

terraform {
  required_providers {
    teleport = {
      source = "terraform.releases.teleport.dev/gravitational/teleport"
      # Match the Teleport cluster's version (TELEPORT_VERSION); bump this if
      # you run the stack with a different version.
      version = "19.0.1"
    }
  }

  # Keep state in a Kubernetes Secret (tfstate-default-teleport-demo)
  # in the Job's namespace.
  backend "kubernetes" {
    secret_suffix     = "teleport-demo"
    namespace         = "terraform"
    in_cluster_config = true
  }
}

provider "teleport" {
  # The Teleport proxy. The pod resolves this name through hostAliases.
  addr = "teleport.localhost:3080"
  # Join with the Kubernetes join method instead of a stored identity file.
  join_method = "kubernetes"
  # The Teleport join token (not a secret): it names the bot and the allowed
  # service account (terraform:teleport-terraform).
  join_token = "terraform-k8s-demo"
  # A projected token with audience teleport.localhost
  # (the Teleport cluster name).
  kubernetes_token_path = "/var/run/secrets/tokens/teleport"
}

# A harmless role that is easy to spot in the audit log and `tctl get roles`.
resource "teleport_role" "terraform_demo" {
  version = "v7"
  metadata = {
    name        = "terraform-demo"
    description = "Managed by Terraform from a k3s Job"
    # The bot may only create, update or delete roles with this label.
    labels = { "managed-by" = "terraform" }
  }
  spec = {
    allow = { logins = ["terraform-demo"] }
  }
}
