#!/busybox/sh
# One-shot: create Access Lists, the GitHub Actions and Terraform bots (role,
# bot and join token each) and install the SCIM plugin (none of which
# --bootstrap can create), then write the SCIM bearer token to /scim/token for
# the simulator.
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

# Terraform bot: role, bot and `kubernetes` join token. The token verifies
# pods' service account tokens against k3s's public keys, exported to
# /kube/jwks.json by k3s-terraform-setup. Pasted with awk, not sed: the JSON
# holds characters (/ & | + =) that a sed replacement would interpret.
if [ ! -s /kube/jwks.json ] || ! grep -q '"keys"' /kube/jwks.json; then
  echo "missing or invalid /kube/jwks.json (k3s's JWKS, written by k3s-terraform-setup)" >&2
  exit 1
fi
tr -d '\n' < /kube/jwks.json > /tmp/k3s-jwks.json
awk -v placeholder='${K3S_JWKS}' '
  NR == FNR { jwks = jwks $0; next }
  (i = index($0, placeholder)) { $0 = substr($0, 1, i - 1) jwks substr($0, i + length(placeholder)) }
  { print }
' /tmp/k3s-jwks.json /terraform-demo-resources.yaml > /tmp/terraform-demo-resources.yaml
tctl create -f /tmp/terraform-demo-resources.yaml
echo "Terraform bot ready"

# Postgres TLS cert signed by Teleport's DB CA (Teleport authenticates with
# client certs). Files must be readable by the postgres user (uid 999), and
# the key private to it.
if [ ! -s /pg-certs/server.key ]; then
  tctl auth sign --format=db --host=postgres --out=/pg-certs/server --ttl=2190h
fi
chown 999:999 /pg-certs/server.*
chmod 644 /pg-certs/server.crt /pg-certs/server.cas
chmod 600 /pg-certs/server.key

if [ -s /scim/token ] && tctl get plugins/scim >/dev/null 2>&1; then
  echo "SCIM plugin already installed"
  exit 0
fi

tctl plugins delete scim >/dev/null 2>&1 || true
tctl plugins install scim --connector=simulator --connector-type=saml --auth=bearer \
  | sed -n 's/.*API Bearer Token: *//p' > /scim/token
[ -s /scim/token ]
echo "SCIM plugin installed; token written to /scim/token"
