# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

set -eu

if [ "$#" -eq 1 ] && [ "$1" = "--systemd" ]; then
  /usr/bin/systemctl --no-pager show --property=Result,ExecMainStatus,ExecMainExitTimestamp octra-progress.service
  exec /usr/bin/systemctl --no-pager status octra-node.service octra-progress.timer
fi

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
CONFIG=${OCTRA_OPERATOR_CONFIG:-"$ROOT/.keys/validator/node.env"}

if [ "${1:-}" = "--config" ]; then
  CONFIG=${2:-}
  shift 2
fi

if [ ! -f "$CONFIG" ]; then
  printf 'status = unavailable reason = configuration_missing path = %s\n' "$CONFIG" >&2
  exit 1
fi

exec python3 "$ROOT/controls/lib/validator_status.py" --config "$CONFIG" "$@"