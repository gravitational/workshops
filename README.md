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
127.0.0.1 teleport.localhost duo.localhost okta.localhost entra.localhost github.localhost aws.localhost
```

### Teleport License

Place a valid `license.pem` file in the same directory as the Docker Compose
stack.

### Teleport Image

Teleport needs to be built from source with the `charles/cisco-discovery`
branch of `gravitational/core`, for Cisco ISE discovery and the bouncer that
connects users to Cisco devices. `TELEPORT_IMAGE` defaults to the Teleport
Enterprise release image, which runs everything except the `cisco-agent`
container: it doesn't start with `teleport/cisco-agent.yaml` (it has no
`bouncer_service`). Building it needs what any Teleport web UI
build needs (pnpm and the Rust wasm toolchain) plus Docker:

```
git -C ~/src/core fetch origin charles/cisco-discovery
git -C ~/src/core worktree add ../core-cisco-discovery origin/charles/cisco-discovery
make teleport-image TELEPORT_SRC=~/src/core-cisco-discovery
```

Then run it by setting `TELEPORT_IMAGE`:
`make up TELEPORT_IMAGE=teleport-ent:cisco-discovery`.

## Run

Run `make up` or `docker compose up` to start the workshop environments. The
environments store their state in `./data` (and the k3s cluster in the
`k3s-data` Docker volume). For a fresh cluster, run `make clean`; changes to
`teleport/bootstrap.yaml` (roles, the SAML connector) only apply to a fresh
cluster.

Open Teleport at https://teleport.localhost:3080.

## Simulated Services

This Docker Compose stack runs five simulated services: Duo, Okta, Entra ID,
GitHub Enterprise Server, and an AWS account.

| Service  | URL                             | Metadata URL                                  |
|----------|---------------------------------|-----------------------------------------------|
| Duo      | https://duo.localhost:8443      | https://duo.localhost:8443/sso/saml/metadata   |
| Okta     | https://okta.localhost:9443     | https://okta.localhost:9443/sso/saml/metadata  |
| Entra ID | https://entra.localhost:10443   | https://entra.localhost:10443/sso/saml/metadata |
| GitHub   | https://github.localhost:11443  | https://github.localhost:11443/_services/token/.well-known/openid-configuration |
| AWS      | https://aws.localhost:12443     | (API endpoint for IAM, STS, EC2, SSM, EKS and Account; the URL is also its console) |
| Cisco ISE | https://ise.localhost:13443    | (status page; the ERS and Device Admin APIs need a client certificate) |

If you generated certificates before `aws.localhost` or `ise.localhost` was
added, rerun `make certs` so your browser and Terraform trust
https://aws.localhost:12443 and https://ise.localhost:13443.

## Cisco ISE Discovery

The simulator also runs a Cisco ISE (ERS and Device Admin APIs) and the IOS XE
switch it lists as network device `Simulator`, with SSH on port 22 of the
simulator container. Nothing is set up in Teleport: create the integration
yourself, in the web UI (**Enroll New Integration** → **Cisco ISE**) or with
Terraform, using:

| Setting | Value |
|---|---|
| Cisco ISE API endpoint | `ise.localhost:13443` |
| Cisco ISE admin username | `teleport-discovery` (the simulated ISE's only ERS admin) |
| Discovery group | `cisco`, the default (the `cisco-agent` container's group) |
| Private CA | not needed: Teleport trusts the mkcert certificate ISE serves |

The simulated ISE's APIs, its device admin policies and its admin user are
already set up. What's left is ISE trusting the integration's CA: under
**Trusted Certificates** on https://ise.localhost:13443, upload or paste the CA
certificate that the Teleport web UI shows, or that you export with:

```
docker compose exec teleport tctl auth export --type=cisco-ise --integration=<name>
```

The simulated ISE keeps its trusted certificates in
`data/cisco-ise-ca/ca.pem` and reads it on every request, so you can also
write the export there.

The Discovery Service in `cisco-agent` (polling every minute) then reads the inventory, sets up
ISE's provisioning access, logs in to the switch with a temporary ISE user and
enrolls it. Watch it with `docker compose logs -f simulator` (ISE API calls
and TACACS+ decisions). Set `SWITCH_PASSWORD` to also allow a local login to
the switch (any user name).

To provision the switch yourself, as for a switch you enroll manually, run
`tctl cisco provision` (from the `charles/cisco-discovery` build, for your
computer) against its SSH port, published on `localhost:2222`. Give the port
with an `ssh://` destination: the command passes the destination to `ssh`.
The switch accepts any RSA key at privilege 15, or `SWITCH_PASSWORD`. `--host`
must be the name you enroll it under, since the bouncer checks the switch's
host certificate against it:

```
docker compose exec teleport tctl tokens add --type=node --ttl=15m
tctl cisco provision ssh://admin@localhost:2222 --host=<name> \
  --proxy=teleport.localhost:3080 --token=<token>
```

There's one simulated switch, with one host certificate, so provisioning it
under another name breaks the node Cisco ISE discovery enrolled (restarting
the simulator resets it).

Teleport reaches the switch only through a bouncer. The `cisco-agent`
container (`teleport/cisco-agent.yaml`) runs the agent that the web UI's
**Deploy an Access Agent** flow (`/web/cisco/deploy-agent`) installs with the
default scope, `teleport.dev/vendor: cisco`: the Bouncer, Discovery (group
`cisco`) and App services. `teleport-setup` creates what that flow creates
(`teleport/cisco-resources.yaml`):

- the agent's join token, whose bouncer labels are the scope labels;
- the bouncer matcher `cisco-devices`, which lets the bouncers labeled
  `teleport.dev/vendor: cisco` serve every server with that label.

So walking through the flow with the default scope reuses that matcher, and
there's no need to run the install script it generates (it installs release
Teleport, without bouncers, as a systemd service). The bouncer logs in to the
switch with an X.509 SSH certificate.

## GitHub Actions → Kubernetes (simulated GHES)

A GitHub Actions workflow deploys a sample app (nginx) to a Kubernetes cluster
through Teleport without any stored secrets. The job presents its GitHub OIDC ID
token, `tbot` joins Teleport as the bot `github-actions-k8s-demo` with the
`github` join method, and `kubectl` reaches the `k3s` cluster through Teleport.

The pieces, all started by `docker compose up`:

- `simulator` serves a fake GitHub Enterprise Server, with the repo
  `example-org/teleport-k8s-demo` (contents from `github/repo/`) and the Actions
  OIDC issuer.
- `ci-runner` runs the sample GHA workflows: `deploy.yaml` with real `tbot`
  and `kubectl`, and `terraform.yaml` (the Terraform demo below) with real
  Terraform (both in `github/repo/.github/workflows/`).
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
   repo>`). Skip `.github/workflows/terraform.yaml` and `terraform/` unless
   you also follow the Terraform demo's steps below.
2. In `teleport/gha-demo-resources.yaml`, replace the `${GITHUB_REPOSITORY}`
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

## Terraform → Teleport (simulated GHES)

A second GitHub Actions workflow, **Terraform**, runs Terraform with the
Teleport provider, which creates the Teleport role `terraform-demo`.

The job has no Teleport credential and the repository stores no secrets. The
Terraform provider presents the job's GitHub OIDC ID token and joins Teleport
as the bot `terraform-gha-demo` with the `github` join method, like `tbot` in
the Deploy workflow.

The pieces:

- `github/repo/.github/workflows/terraform.yaml` is the workflow. It runs
  `terraform init` and `terraform apply` on the `ci-runner`.
- `github/repo/terraform/main.tf` is the Terraform template: the provider
  block (`join_method = "github"`, `join_token = "terraform-gha-demo"`) and the
  role `terraform-demo`.
- `teleport-setup` creates the bot, its role and its join token from
  `teleport/terraform-demo-resources.yaml`.
- `ci-runner` keeps Terraform's state in `data/terraform-state`, so each run
  sees what earlier runs created.

The job downloads the Teleport provider from `terraform.releases.teleport.dev`,
so it needs internet access. As in the GitHub Actions demo, log in as a user
in the `admins` group, such as `andrew.admin`, to view the audit log.


### Run the workflow

1. Open https://github.localhost:11443/example-org/teleport-k8s-demo/actions.
2. Select **Terraform**, click **Run workflow**, keep branch `main`, and click
   **Run workflow**.
3. Open the run. The `terraform init` step installs the Teleport provider
   `v19.0.1`. The `terraform apply` step plans the role and ends with
   `Apply complete! Resources: 1 added, 0 changed, 0 destroyed.`

### See the result in Teleport

In the Teleport Web UI, open the audit log. Each run has two **Bot Joined**
events. Their attributes are the job's claims, including `workflow: Terraform`.

Next is the **Role Created** event (`role.created`) for `terraform-demo`, by
user `bot-terraform-gha-demo`.

The role has the label `managed-by: terraform`, and `logins: [terraform-demo]`.

### Run it again

Run the **Terraform** workflow again. The state says the role already exists,
so Terraform prints `No changes. Your infrastructure matches the
configuration.` The bot still joins, so you see two more `bot.join` events,
but no role event.

### Change the role

In `github/repo/terraform/main.tf`, add a login to the role:

```
    allow = { logins = ["terraform-demo", "terraform-extra"] }
```

Run the workflow again. The runner copies `github/repo/` from disk into each
job, so the run picks up the edit without a commit: Terraform updates the role
in place and prints `Apply complete! Resources: 0 added, 1 changed, 0
destroyed.` The audit log shows the update as another **Role Created** event
(`role.created`), and `tctl get role/terraform-demo` lists both logins.

To undo it, remove `"terraform-extra"` from the line again and run the
workflow once more.

### What the bot may do

The bot's role, `terraform-gha-demo`, can read all roles, but can only create,
update or delete roles with the label `managed-by: terraform`.

### Who can join as the bot

The join token only allows the workflow named `Terraform`, on
`refs/heads/main` of `example-org/teleport-k8s-demo`:

- Run the **Terraform** workflow on branch `dev`. The `terraform apply` step
  fails with `id token claims did not match any allow rules`, and the role and
  state are unchanged. The audit log shows a failed `bot.join`.
- A job in the **Deploy** workflow gets a valid ID token for the same
  repository and branch, but can't join as `terraform-gha-demo`: its token's
  `workflow` claim is `Deploy`.

### Notes

- The provider version in `main.tf` is pinned to `19.0.1`, the default
  `TELEPORT_VERSION`. If you run the stack with a different
  `TELEPORT_VERSION`, change `version` in `main.tf` to match.
- The state lives in `data/terraform-state` on your machine (the runner sets
  `TF_STATE_PATH`), so it survives restarts of `ci-runner`. `make clean`
  deletes it along with the rest of `./data`. On real GitHub, each job starts
  in a fresh workspace, so use a remote backend such as S3.

### Recreate on real GitHub

1. Copy `github/repo/.github/workflows/terraform.yaml` and the
   `github/repo/terraform/` directory into your own GitHub repository.
2. In `teleport/terraform-demo-resources.yaml`, replace the
   `${GITHUB_REPOSITORY}` placeholder with your `owner/name` and delete
   `enterprise_server_host` (it's only for GitHub Enterprise Server). Then
   create the resources:

   ```
   tctl create -f teleport/terraform-demo-resources.yaml
   ```
3. In `main.tf`, set `addr` to your Teleport proxy address and the provider
   `version` to your Teleport version.
4. Replace the empty `backend "local" {}` in `main.tf` with a remote backend
   (such as `backend "s3"`, with `use_lockfile = true` to lock the state;
   this needs Terraform 1.10 or later), and remove the `-backend-config`
   option from the workflow's `terraform init`. The job then needs access to
   the bucket without a stored secret: add an
   `aws-actions/configure-aws-credentials@v6` step before `terraform init`
   that assumes an IAM role trusted through GitHub's OIDC provider in AWS
   (the job already has `id-token: write`). The Teleport workshop docs page "Run
   Terraform from GitHub Actions" has a full example.
5. Make sure your Teleport proxy is reachable from GitHub-hosted runners.
6. To manage more than roles, consider giving the bot the preset
   `terraform-provider` role.

## EC2 and EKS auto-discovery (simulated AWS)

Teleport's Discovery Service (group `cloud-discovery-group`) discovers EC2 instances
in a simulated AWS account. You set it up the way you would for a real
account: with Teleport's `discovery/aws` Terraform module, which creates an
IAM OIDC provider, role and policy, plus the Teleport integration, discovery
config and join token.

- `simulator` serves the AWS account at https://aws.localhost:12443: just the
  IAM, STS, EC2, SSM and Account API calls this flow makes, over two
  instances. Teleport reaches it through `AWS_ENDPOINT_URL`, and Terraform
  through its provider's `endpoints` block.
- `ec2-web-1` is instance `web-1`: a plain Ubuntu container with systemd. The
  simulator is its SSM agent (it runs SSM commands with `docker exec`) and its
  instance metadata service.
- `eks-demo` is EKS cluster `workshop-eks`: a k3s cluster that authenticates
  EKS tokens with the simulator, so the access entries Teleport creates decide
  who gets in.
- `teleport-setup` writes `data/terraform/identity` for Terraform's Teleport
  provider.

```
cd terraform/aws-discovery
terraform init
terraform apply
```

Within a couple of minutes, Teleport discovers both instances. It installs
Teleport on `web-1` with its default install script through SSM, and the
instance joins as node `ip-10-0-1-11` with the IAM join method. `web-2`'s SSM
agent has lost its connection, so the integration page (**Zero Trust Access
→ Integrations**) shows it as a failed instance with a pending task. See
[terraform/aws-discovery/README.md](terraform/aws-discovery/README.md) for
what each instance shows, the full list of simulated APIs, and how the
simulation differs from AWS.

Teleport also discovers `workshop-eks`. It creates an access entry for the
integration's role, installs teleport-kube-agent into the cluster with Helm,
and the agent joins Teleport as Kubernetes cluster `workshop-eks`. Try it with
`tsh kube login workshop-eks` and `kubectl get nodes`.

## Self-hosted server and web app

Two containers for enrolling infrastructure outside a cloud account:

- `linux-host` is a self-hosted Ubuntu server with systemd and no Teleport.
  Enroll it with the Web UI's guided flow (**Enroll New Resource** →
  **Ubuntu 18.04+**): run the install command it shows in
  `docker compose exec linux-host bash`. The server joins as `linux-host`.
- `echo-app` is a web app at `http://echo-app` that responds with the request
  it received, headers included. The `teleport` container's Application
  Service serves app resources labeled `env: docker`, so registering the app
  is a `tctl create` of an `app` resource with `uri: http://echo-app` and that
  label. It's then at https://echo.teleport.localhost:3080.

Install scripts install the Teleport version of the cluster's agent rollout:
`teleport-setup` creates an `autoupdate_version` resource with
`AGENT_VERSION` (`TELEPORT_VERSION`, 19.0.1 by default), with updates
disabled. Without it, scripts install the cluster's own version, and a
`TELEPORT_IMAGE` built from source has a version that isn't published.
