# teleport-k8s-demo

This is a simulated GitHub repository for the GitHub Actions deploy
and Terraform demos.

Its workflow (`.github/workflows/deploy.yaml`) authenticates to Teleport with
Machine ID using the job's GitHub ID token, then deploys `manifests/deployment.yaml`
to the `k3s` cluster through Teleport, all without any standing secrets.

Its second workflow (`.github/workflows/terraform.yaml`) runs Terraform with the
Teleport provider, which joins as a Machine ID bot with the same kind of ID token
and creates the Teleport role defined in `terraform/main.tf`.
