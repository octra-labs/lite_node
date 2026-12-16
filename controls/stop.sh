# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

set -eu

if [ "$#" -eq 1 ] && [ "$1" = "--systemd" ]; then
  exec /usr/bin/systemctl --no-ask-password stop octra-node.service
fi

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
CONFIG=${OCTRA_OPERATOR_CONFIG:-"$ROOT/.keys/validator/node.env"}

if [ ! -f "$CONFIG" ]; then
  printf 'status = refused reason = configuration_missing path = %s\n' "$CONFIG" >&2
  exit 1
fi

set -a
. "$CONFIG"
set +a

pm2 stop "$OCTRA_OPERATOR_PM2_NAME"
pm2 save --force
printf 'status = stopped name = %s\n' "$OCTRA_OPERATOR_PM2_NAME"