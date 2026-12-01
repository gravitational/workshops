# Teleport Workshop Environments

## Prerequisite

### TLS Certificates

The Teleport Web UI requires valid TLS certificates. These environments use
[mkcert](https://github.com/FiloSottile/mkcert) to generate certificates your
browser trusts, so you won't see certificate warnings.

1. [Install mkcert](https://github.com/filosottile/mkcert#installation) if you
   don't already have it.
2. Run `make certs` to generate and install the certificates in `./certs`.

#### Windows

macOS and Linux always resolve `*.localhost` names to 127.0.0.1. On Windows,
browsers resolve `*.localhost` on their own, but `tsh` and other command-line
tools may not. As Administrator, add this line to
`C:\Windows\System32\drivers\etc\hosts`:

```
127.0.0.1 teleport.localhost duo.localhost okta.localhost entra.localhost github.localhost
```

### Teleport License

Place a valid `license.pem` file in the same directory as the Docker Compose
stack.

## Run

Run `make up` or `docker compose up` to start the workshop environments. The
environments store their state in `./data` (and the k3s cluster in the
`k3s-data` Docker volume). For a fresh cluster, run `make clean`; changes to
`teleport/bootstrap.yaml` (roles, the SAML connector) only apply to a fresh
cluster.

Open Teleport at https://teleport.localhost:3080.

## Simulated Services

This Docker Compose stack runs four simulated services: Duo, Okta, Entra ID,
and GitHub Enterprise Server.

| Service  | URL                             | Metadata URL                                  |
|----------|---------------------------------|-----------------------------------------------|
| Duo      | https://duo.localhost:8443      | https://duo.localhost:8443/sso/saml/metadata   |
| Okta     | https://okta.localhost:9443     | https://okta.localhost:9443/sso/saml/metadata  |
| Entra ID | https://entra.localhost:10443   | https://entra.localhost:10443/sso/saml/metadata |
| GitHub   | https://github.localhost:11443  | https://github.localhost:11443/_services/token/.well-known/openid-configuration |

## GitHub Actions → Kubernetes (simulated GHES)

A GitHub Actions workflow deploys a sample app (nginx) to a Kubernetes cluster
through Teleport without any stored secrets. The job presents its GitHub OIDC ID
token, `tbot` joins Teleport as the bot `github-actions-k8s-demo` with the
`github` join method, and `kubectl` reaches the `k3s` cluster through Teleport.

The pieces, all started by `docker compose up`:

- `simulator` serves a fake GitHub Enterprise Server, with the repo
  `example-org/teleport-k8s-demo` (contents from `github/repo/`) and the Actions
  OIDC issuer.
- `ci-runner` runs the sample GHA workflow
  (`github/repo/.github/workflows/deploy.yaml`) with real `tbot` and `kubectl`.
  Actions such as `teleport-actions/auth-k8s` are mocks that behave similarly
  to the real ones.
- `k3s` is the Kubernetes cluster (enrolled in Teleport as `k3s`) where the GHA
  workflow deploys to. It runs as a privileged container, and Teleport waits for
  it to be ready before starting.
- `teleport-setup` creates the bot, its role and its join token from
  `teleport/github-actions/*.yaml`. `ci-runner` waits for it to finish, so
  runs dispatched before then queue ("Waiting for a runner") until it has.
  To watch it, run `docker compose logs -f teleport-setup` until it exits.

Viewing the audit log and running `tsh kube login k3s` below needs a user in
the `admins` group, such as `andrew.admin` (it grants the `root-access`
role).

### Run the workflow

1. Open https://github.localhost:11443/example-org/teleport-k8s-demo/actions.
2. Select **Deploy**, click **Run workflow**, keep branch `main`, and click
   **Run workflow**.
3. Open the run. The `teleport-actions/auth-k8s` step logs the decoded ID
   token claims (`repository`, `ref`, ...) that Teleport checks, followed by
   tbot's output. The last step lists the two `nginx` pods.

### See the join in Teleport

In the Teleport Web UI, open the audit log and find the **Bot Joined** event
(`bot.join`, method `github`). Its attributes are the job's claims. From the
command line:

```
docker compose exec teleport tctl get bot_instance
```

The audit log is also on disk, one JSON event per line:

```
jq 'select(.event=="bot.join")' data/teleport/log/*/*.log
```

### See the pods

```
tsh login --proxy=teleport.localhost:3080
tsh kube login k3s
kubectl -n demo get pods
```

### A branch that isn't allowed

Run the workflow again on branch `dev`. The join token only allows
`refs/heads/main`, so Teleport rejects the join: the auth step fails with
tbot's `id token claims did not match any allow rules`, and the deploy steps
are skipped. The audit log shows a failed `bot.join`.

### Recreate on real GitHub

1. Copy the contents of `github/repo/` into your own GitHub repository,
   including the hidden `.github/` directory (`cp -R github/repo/. <your
   repo>`).
2. In `teleport/github-actions/token.yaml`, replace the `${GITHUB_REPOSITORY}`
   placeholder with your `owner/name` and delete `enterprise_server_host`
   (it's only for GitHub Enterprise Server). Then create the resources:

   ```
   tctl create -f teleport/gha-demo-resources.yaml
   ```
3. In `deploy.yaml`, set `proxy` to your Teleport proxy address and
   `kubernetes-cluster` to your cluster's name in Teleport.
4. Apply `k3s/manifests/github-ci-rbac.yaml` to your Kubernetes cluster
   (namespace `demo`, and RBAC for the `github-ci` group).
5. Make sure your Teleport proxy is reachable from GitHub-hosted runners.

## Terraform → Teleport (Kubernetes join)

A Kubernetes Job in the `k3s` cluster runs Terraform with the Teleport
provider, which creates the Teleport role `terraform-demo`.

The Job has no Teleport credential. The Terraform provider presents the pod's
service account token, and authenticates to Teleport with the `kubernetes` join
method. Teleport checks the token's signature against k3s's public keys, its
audience, and that it belongs to the service account `teleport-terraform` in
namespace `terraform`.

The pieces:

- `k3s/terraform/main.tf` is the Terraform template. It keeps its state in
  the Secret `tfstate-default-teleport-demo` in namespace `terraform`, so each
  run sees what earlier runs created.
- `k3s/manifests/terraform-demo.yaml` creates namespace `terraform`, the
  service account `teleport-terraform` (allowed only to read and write
  Terraform's state), and the CronJob `teleport-terraform`. The CronJob never
  runs on its own; it's the template you start Jobs from.
- `k3s-terraform-setup` exports k3s's service account public keys (JWKS) and
  loads `main.tf` and the mkcert CA into k3s as the ConfigMaps
  `teleport-terraform` and `mkcert-ca`.
- `teleport-setup` creates the bot, its role and its join token from
  `teleport/terraform-demo-resources.yaml`, with k3s's public keys pasted in.

The Job downloads the Teleport provider from `terraform.releases.teleport.dev`,
so it needs internet access. As in the GitHub Actions demo, log in as a user
in the `admins` group, such as `andrew.admin`.

### Run the Job

```
tsh login --proxy=teleport.localhost:3080
tsh kube login k3s
kubectl -n terraform create job apply-1 --from=cronjob/teleport-terraform
kubectl -n terraform logs -f job/apply-1
```

Finished Jobs and their logs are kept for an hour (up to 20 runs); list
them with `kubectl -n terraform get jobs`. Each run needs a new Job name.

### See the result in Teleport

In the Teleport Web UI, open the audit log. Each run has two **Bot Joined**
events (`bot.join`, method `kubernetes`; the provider joins more than once per
run). Their attributes show the service account (`terraform:teleport-terraform`)
and the pod.

Next is the **Role Created** event (`role.created`) for `terraform-demo`, by
user `bot-terraform-k8s-demo`. From the command line:

```
docker compose exec teleport tctl get role/terraform-demo
```

The role has the label `managed-by: terraform`, and `logins: [terraform-demo]`.

### Run it again

```
kubectl -n terraform create job apply-2 --from=cronjob/teleport-terraform
kubectl -n terraform logs -f job/apply-2
```

The state says the role already exists, so Terraform prints `No changes. Your
infrastructure matches the configuration.` The bot still joins, so you see two
more `bot.join` events, but no role event.

### Notes

- The provider version in `main.tf` is pinned to `19.0.1`, the default
  `TELEPORT_VERSION`. If you run the stack with a different
  `TELEPORT_VERSION`, change `version` in `main.tf` to match.
- k3s's service account keys only change with a fresh k3s volume. Run `make clean`
  followed by `make up` for Teleport's join token to pick up the new keys.

### Recreate on your own cluster

1. Get your cluster's service account public keys:

   ```
   kubectl get --raw /openid/v1/jwks
   ```

   In `teleport/terraform-demo-resources.yaml`, replace the `${K3S_JWKS}`
   placeholder with that JSON on one line. Update it if the cluster's signing
   key changes. If Teleport's Auth Service runs in the same cluster, you can
   use `type: in_cluster` instead.
2. Set `allow` in the join token to your service account
   (`namespace:name`), then create the resources:

   ```
   tctl create -f teleport/terraform-demo-resources.yaml
   ```
3. Give the Job a projected service account token whose `audience` is your
   Teleport cluster name and whose `expirationSeconds` is at most 1800, and
   point the provider's `kubernetes_token_path` at it. Copy the volume and
   mount from `k3s/manifests/terraform-demo.yaml`, and the Namespace,
   ServiceAccount, Role and RoleBinding the state backend needs.
4. In `main.tf`, set `addr` to your Teleport proxy address, set the
   `namespace` of the `backend "kubernetes"` block to the namespace your Job
   runs in (otherwise the service account's RBAC blocks access to the state),
   and set the provider `version` to your Teleport version. Drop the
   `hostAliases` and the mkcert CA (`SSL_CERT_DIR` and the `mkcert-ca`
   volume) if your proxy has a publicly trusted certificate.
5. To manage more than roles, consider giving the bot the preset
   `terraform-provider` role (it can manage the resources the provider
   supports, with no label scope) instead of `terraform-k8s-demo`.
