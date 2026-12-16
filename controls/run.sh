# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

set -eu

if [ "$#" -eq 1 ] && [ "$1" = "--systemd" ]; then
  exec /usr/bin/systemctl --no-ask-password start octra-node.service
fi

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
CONFIG=${OCTRA_OPERATOR_CONFIG:-"$ROOT/.keys/validator/node.env"}

if [ ! -f "$CONFIG" ]; then
  printf 'status = refused reason = configuration_missing path = %s\n' "$CONFIG" >&2
  exit 1
fi

case "$#" in
  0)
    python3 "$ROOT/controls/lib/validator_config.py" \
      --check-runtime \
      --config "$CONFIG"
    ;;
  1)
    if [ "$1" != "--rebind-runtime" ]; then
      printf 'status = refused reason = unsupported_argument value = %s\n' "$1" >&2
      exit 1
    fi
    python3 "$ROOT/controls/lib/validator_config.py" \
      --rebind-runtime \
      --config "$CONFIG"
    ;;
  *)
    printf 'status = refused reason = unsupported_arguments\n' >&2
    exit 1
    ;;
esac

python3 "$ROOT/controls/lib/validator_recover.py" --config "$CONFIG"
python3 "$ROOT/controls/lib/validator_guard.py" --config "$CONFIG"

set -a
. "$CONFIG"
set +a

python3 "$ROOT/controls/lib/validator_process.py" --config "$CONFIG"

mkdir -p "$ROOT/data" "$OCTRA_OPERATOR_LOG_DIR"
chmod 700 "$ROOT/data"
chmod 700 "$OCTRA_OPERATOR_LOG_DIR"

pm2 start "$OCTRA_OPERATOR_BINARY" \
  --name "$OCTRA_OPERATOR_PM2_NAME" \
  --cwd "$ROOT" \
  --interpreter none \
  --stop-exit-codes 78 \
  --merge-logs \
  --output "$OCTRA_OPERATOR_LOG_DIR/node.log" \
  --error "$OCTRA_OPERATOR_LOG_DIR/node.log"

pm2 save --force
printf 'status = started name = %s role = %s\n' "$OCTRA_OPERATOR_PM2_NAME" "$OCTRA_CONSENSUS_MODE"