#!/bin/sh
set -eu

if [ "$(uname -s)" != Linux ]; then
  echo "Linux is required" >&2
  exit 2
fi
case "$(uname -m)" in
  x86_64|aarch64) ;;
  *) echo "unsupported architecture" >&2; exit 2 ;;
esac
kernel_major=$(uname -r | cut -d. -f1)
kernel_minor=$(uname -r | cut -d. -f2)
if [ "$kernel_major" -lt 5 ] || { [ "$kernel_major" -eq 5 ] && [ "$kernel_minor" -lt 6 ]; }; then
  echo "Linux 5.6 or newer is required" >&2
  exit 2
fi
test -f /sys/fs/cgroup/cgroup.controllers || {
  echo "cgroup v2 is required" >&2
  exit 2
}
test "${1:-}" = --install || {
  echo "preflight passed; rerun as root with --install after review"
  exit 0
}
test "$(id -u)" -eq 0 || {
  echo "--install requires root" >&2
  exit 2
}

apt-get update
apt-get install -y apt-transport-https ca-certificates curl gnupg
curl -fsSL https://gvisor.dev/archive.key \
  | gpg --dearmor -o /usr/share/keyrings/gvisor-archive-keyring.gpg
architecture=$(dpkg --print-architecture)
printf '%s\n' \
  "deb [arch=${architecture} signed-by=/usr/share/keyrings/gvisor-archive-keyring.gpg] https://storage.googleapis.com/gvisor/releases release main" \
  > /etc/apt/sources.list.d/gvisor.list
apt-get update
test -n "${YARADEC_RUNSC_PACKAGE_VERSION:-}" || {
  echo "set YARADEC_RUNSC_PACKAGE_VERSION to a reviewed apt version" >&2
  apt-cache madison runsc >&2
  exit 2
}
apt-get install -y "runsc=${YARADEC_RUNSC_PACKAGE_VERSION}"
runsc install
systemctl restart docker
docker info --format '{{json .Runtimes}}'
docker run --rm --runtime=runsc --network=none hello-world
