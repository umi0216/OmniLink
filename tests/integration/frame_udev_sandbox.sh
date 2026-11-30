#!/usr/bin/env bash
# Explicit host test: pass a compiled internal/platform/network test binary.
# Uses only newly created, unaddressed ol-qa<PID> TAPs; never changes udev rules.
set -euo pipefail
if [[ $(id -u) != 0 || $# != 1 || ! -x $1 ]]; then
  echo 'Usage (root): frame_udev_sandbox.sh /absolute/path/network.test' >&2
  exit 2
fi
omnilink_test_binary=$(realpath "$1")
systemd-run --unit="omnilink-udev-qa-$$" --collect --wait --pipe \
  -p User=root -p NoNewPrivileges=true \
  -p 'CapabilityBoundingSet=CAP_NET_ADMIN CAP_CHOWN CAP_DAC_OVERRIDE' \
  -p PrivateTmp=true -p ProtectSystem=strict -p ProtectHome=true \
  -p ProtectKernelTunables=true -p ProtectKernelModules=true \
  -p ProtectControlGroups=true \
  -p 'RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6' \
  -p RestrictNamespaces=true -p LockPersonality=true \
  -p Environment=OMNILINK_FRAME_UDEV_TEST=1 \
  "$omnilink_test_binary" -test.run '^TestFrameInterfaceUdevRecreation$' \
  -test.v -test.timeout 180s
