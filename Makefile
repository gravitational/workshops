CERTS := certs

# Teleport runs from TELEPORT_IMAGE. By default that's an image built from
# source by `make teleport-image` (the charles/cisco-discovery branch, for
# Cisco ISE discovery). For a release instead:
#   make up TELEPORT_IMAGE=public.ecr.aws/gravitational/teleport-ent-distroless-debug:19.0.1
TELEPORT_VERSION ?= 19.0.1
TELEPORT_BASE_IMAGE ?= public.ecr.aws/gravitational/teleport-ent-distroless-debug:$(TELEPORT_VERSION)
TELEPORT_SOURCE_IMAGE ?= teleport-ent:cisco-discovery
TELEPORT_IMAGE ?= $(TELEPORT_SOURCE_IMAGE)
export TELEPORT_IMAGE

# A checkout of gravitational/core (with e/) at the branch to build, e.g.
#   git -C ~/src/core worktree add ../core-cisco-discovery origin/charles/cisco-discovery
TELEPORT_SRC ?=

.PHONY: up
up:
	docker compose up

.PHONY: down
down:
	docker compose down

.PHONY: stop
stop:
	docker compose stop

.PHONY: clean
# Stop everything and delete all state: ./data and the k3s clusters' volumes.
clean:
	docker compose down
	docker volume rm -f teleport_k3s-data teleport_eks-data
	rm -fr ./data

.PHONY: teleport-image
# Build TELEPORT_SOURCE_IMAGE from TELEPORT_SRC: the web UI on this machine
# (needs pnpm and the Rust wasm toolchain, as for any Teleport UI build), then
# linux teleport and tctl in a Go container, layered on the release image.
teleport-image:
	@test -n "$(TELEPORT_SRC)" || { echo "Set TELEPORT_SRC to a gravitational/core checkout"; exit 1; }
	$(MAKE) -C "$(TELEPORT_SRC)" ensure-webassets ensure-webassets-e
	docker run --rm -v "$(abspath $(TELEPORT_SRC))":/src -w /src \
		-v teleport_go-cache:/root/go -v teleport-build-cache:/root/.cache/go-build \
		golang:1.27 sh -c '\
		go build -buildvcs=false -trimpath -ldflags "-w -s" -tags "grpcnotrace webassets_embed webassets_ent" -o build/teleport ./e/tool/teleport && \
		go build -buildvcs=false -trimpath -ldflags "-w -s" -tags grpcnotrace -o build/tctl ./tool/tctl'
	docker build -f teleport/Dockerfile --build-arg BASE_IMAGE=$(TELEPORT_BASE_IMAGE) \
		-t $(TELEPORT_SOURCE_IMAGE) "$(TELEPORT_SRC)/build"

.PHONY: certs
# Browser-trusted TLS for every *.localhost service. Installs mkcert's CA into
# your system (and Firefox, if nss is installed) trust stores, issues one cert
# for all names, and copies the CA cert (never its key) for containers to trust.
certs:
	mkcert -install
	mkdir -p $(CERTS)/ca
	mkcert -cert-file $(CERTS)/localhost.pem -key-file $(CERTS)/localhost-key.pem \
		teleport.localhost '*.teleport.localhost' \
		duo.localhost okta.localhost entra.localhost github.localhost aws.localhost \
		localhost 127.0.0.1 ::1
	cp "$$(mkcert -CAROOT)/rootCA.pem" $(CERTS)/ca/mkcert-ca.pem
