# A self-hosted Linux server for the "Enrolling Self-Hosted Infrastructure"
# guide: Ubuntu with systemd and nothing of Teleport. You enroll it by running
# the Web UI's install script in it. Unlike ec2-instance, it has no instance
# metadata service, so Teleport doesn't see a cloud instance.
FROM ubuntu:24.04

ENV container=docker DEBIAN_FRONTEND=noninteractive

# What Teleport's install script needs (bash, sudo, curl, systemd), plus socat
# to forward 127.0.0.1:3080 to Teleport (see teleport-proxy.service). Package
# lists are removed, as on a fresh server; the installer updates them.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      systemd systemd-sysv dbus ca-certificates curl sudo gnupg socat \
 && apt-get clean && rm -rf /var/lib/apt/lists/*

# Units that need hardware or a console, which a container doesn't have.
RUN systemctl mask \
      systemd-udevd.service systemd-udevd-kernel.socket systemd-udevd-control.socket \
      systemd-modules-load.service systemd-firstboot.service \
      sys-kernel-config.mount sys-kernel-debug.mount sys-kernel-tracing.mount \
      getty.target console-getty.service

COPY trust-mkcert.service teleport-proxy.service /etc/systemd/system/
RUN systemctl enable trust-mkcert.service teleport-proxy.service

STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
