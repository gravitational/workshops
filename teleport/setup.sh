#!/busybox/sh
# One-shot: create Access Lists, the GitHub Actions and Terraform bots (role,
# bot and `github` join token each, for GITHUB_REPOSITORY) and install the
# SCIM plugin (none of which --bootstrap can create), issue an identity for
# Terraform (terraform/aws-discovery), then write the SCIM bearer token to
# /scim/token for the simulator.
set -e
# Runs in Teleport's network namespace, so tctl reaches Auth on localhost.
tctl() { /usr/local/bin/tctl -c /etc/teleport/teleport.yaml "$@"; }

until tctl status >/dev/null 2>&1; do echo "waiting for Teleport..."; sleep 2; done

# Access Lists that SCIM groups map onto (by title). Retried: on first start
# Teleport may still be initializing its data dir.
until tctl create -f /access-lists.yaml; do echo "retrying..."; sleep 2; done

# Andrew can log in as an editor even before the SCIM groups are pushed.
tctl acl users add cluster-editors andrew.admin@duo.example.com

# GitHub Actions bot: role, bot and `github` join token.
# The resources are kept generic for copying to a real setup; fill in the repository here.
: "${GITHUB_REPOSITORY:?GITHUB_REPOSITORY must be set (owner/name)}"
mkdir -p /tmp/github-actions
sed "s|\${GITHUB_REPOSITORY}|$GITHUB_REPOSITORY|g" "/gha-demo-resources.yaml" > "/tmp/gha-demo-resources.yaml"
tctl create -f "/tmp/gha-demo-resources.yaml"
echo "GitHub Actions bot ready for $GITHUB_REPOSITORY"

# Terraform bot: role, bot and `github` join token, filled in the same way.
sed "s|\${GITHUB_REPOSITORY}|$GITHUB_REPOSITORY|g" "/terraform-demo-resources.yaml" > "/tmp/terraform-demo-resources.yaml"
tctl create -f "/tmp/terraform-demo-resources.yaml"
echo "Terraform bot ready for $GITHUB_REPOSITORY"

# The Teleport version that install scripts install on agents, such as the
# Web UI's server install script that the self-hosted enrollment guide runs on
# linux-host. Without it, scripts install the cluster's own version, which
# isn't published when TELEPORT_IMAGE is built from source. With this
# resource, Auth creates an agent rollout, and scripts install AGENT_VERSION
# with the teleport-update binary. Updates stay off (mode: disabled).
: "${AGENT_VERSION:?AGENT_VERSION must be set (a released Teleport version)}"
cat > /tmp/autoupdate-version.yaml <<EOF
kind: autoupdate_version
version: v1
metadata:
  name: autoupdate-version
spec:
  agents:
    start_version: $AGENT_VERSION
    target_version: $AGENT_VERSION
    schedule: immediate
    mode: disabled
EOF
tctl create --force -f /tmp/autoupdate-version.yaml
echo "Install scripts install Teleport $AGENT_VERSION on agents"

# Join token of the cisco-agent container and the bouncer matcher for Cisco
# network devices, which are reachable only through a bouncer. Teleport
# releases without bouncers reject both, so skip them.
if tctl create --force -f /cisco-resources.yaml; then
  echo "Cisco agent token and bouncer matcher ready"
else
  echo "Skipping the Cisco agent token and bouncer matcher: this Teleport doesn't support bouncers"
fi

# Postgres TLS cert signed by Teleport's DB CA (Teleport authenticates with
# client certs). Files must be readable by the postgres user (uid 999), and
# the key private to it.
if [ ! -s /pg-certs/server.key ]; then
  tctl auth sign --format=db --host=postgres --out=/pg-certs/server --ttl=2190h
fi
chown 999:999 /pg-certs/server.*
chmod 644 /pg-certs/server.crt /pg-certs/server.cas
chmod 600 /pg-certs/server.key

# Terraform (terraform/aws-discovery): a local user with the preset
# terraform-provider role, and an identity file for the Teleport provider.
# Reissued on every start; rerun `docker compose up teleport-setup` to renew.
cat > /tmp/terraform-user.yaml <<'EOF'
kind: user
version: v2
metadata:
  name: terraform
spec:
  roles: [terraform-provider]
EOF
tctl create -f /tmp/terraform-user.yaml
tctl auth sign --user=terraform --format=file --out=/terraform/identity --ttl=12h --overwrite
chmod 644 /terraform/identity   # read by terraform on the host
echo "Terraform identity written to data/terraform/identity (valid 12h)"

if [ -s /scim/token ] && tctl get plugins/scim >/dev/null 2>&1; then
  echo "SCIM plugin already installed"
  exit 0
fi

tctl plugins delete scim >/dev/null 2>&1 || true
tctl plugins install scim --connector=simulator --connector-type=saml --auth=bearer \
  | sed -n 's/.*API Bearer Token: *//p' > /scim/token
[ -s /scim/token ]
echo "SCIM plugin installed; token written to /scim/token"
