# Teleport Enterprise built from source (`make teleport-image`), layered on the
# release image for its BusyBox, tsh and tbot. The build context holds the
# linux `teleport` and `tctl` binaries.
ARG BASE_IMAGE=public.ecr.aws/gravitational/teleport-ent-distroless-debug:19.0.1
FROM ${BASE_IMAGE}
COPY teleport tctl /usr/local/bin/
