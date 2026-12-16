## Octra Lite Node

This repository provides a complete, lightweight Node implementation for the Octra Network, giving full backing for all runtime types, virtual machines, isolated execution environments, data storage, and distribution protocols. It also supports all core support and call-execution modules. You can combine nodes into your own private network - without participating in the main network - and subsequently configure synchronization with the main network to achieve maximum data isolation, should the need arise.

For the lite node, you might also consider using a Raspberry Pi, as shown in this post:
https://x.com/lambda0xE/status/2060325624426705227?s=20

Among the good providers for infra there are also Contabo and several others.

## Toolchain
- OCaml 4.14.2
- Dune 3.0 or newer (tested on 3.23.0)
- C++17 compiler
- Rust 1.80 or newer (tested on 1.80.1)
- GNU Make
- GMP, SQLite3 and libev development packages

`controls/install.sh --source-build` installs the system packages it needs.

## How to prepare the environment

```bash
sudo apt-get update
sudo apt-get install -y ca-certificates git
sudo install -d -m 0755 /opt/octra
sudo git clone --branch mainnet --single-branch \
  https://github.com/octra-labs/lite_node.git \
  /opt/octra/mainnet

cd /opt/octra/mainnet
sudo git rev-parse HEAD
cat SOURCE_COMMIT
sha256sum --check --quiet MANIFEST.sha256

sudo install -d -m 0755 /opt/octra/start /opt/octra/start/controls \
  /opt/octra/start/controls/lib /opt/octra/start/controls/systemd
for f in controls/check_start.py controls/start.sh controls/run.sh \
  controls/stop.sh controls/stat.sh controls/lib/mainnet_start.py \
  controls/lib/validator_common.py controls/lib/join_network.py \
  controls/lib/join_health.py controls/systemd/start.sha256; do
  sudo install -m 0644 -o root -g root "$f" "/opt/octra/start/$f"
done
sudo install -m 0644 -o root -g root \
  controls/systemd/octra-node.service \
  controls/systemd/octra-progress.service \
  controls/systemd/octra-progress.timer \
  /etc/systemd/system/

sudo env OCTRA_OPERATOR_USER=octra OCTRA_DATA_ROOT=/var/lib/octra \
  sh controls/install.sh --systemd --source-build

sudo -iu octra
```

## How to verify the package

```bash
cd /opt/octra/mainnet
umask 077
DUNE_CACHE=disabled sh controls/config_val.sh --build-only
sh controls/check.sh --systemd
python3 -IB controls/lib/join_release.py list
```

```bash
cd /opt/octra/mainnet
umask 077

(cd config && sha256sum -c network.env.sha256)
NETWORK_FILE="$PWD/config/network.env"
INVENTORY_SHA=$(python3 -IB controls/lib/join_release.py list | awk '$1 == "inventory_sha256" {print $3}')
NETWORK_SHA=$(awk '{print $1}' config/network.env.sha256)
CLIENT_SHA=$(python3 -IB controls/lib/join_release.py list | awk '$3 == "octra_state_sync_client.exe" {print $6}')
RELEASE=/var/lib/octra/release
STAGE=/var/lib/octra/stage
DATA=/var/lib/octra/data
df -h /var/lib/octra
df -i /var/lib/octra

python3 -IB controls/lib/join_release.py place \
  --inventory-sha "$INVENTORY_SHA" \
  --root "$RELEASE" \
  --network "$NETWORK_FILE" \
  --network-sha "$NETWORK_SHA"

python3 -IB controls/lib/join_prepare.py \
  --root "$RELEASE" \
  --network-sha "$NETWORK_SHA" \
  --client "$RELEASE/bin/octra_state_sync_client.exe" \
  --client-sha "$CLIENT_SHA" \
  --fetch \
  --stage "$STAGE" \
  --data "$DATA"
```

```bash
cd /opt/octra/mainnet
umask 077
NETWORK_SHA=$(awk '{print $1}' config/network.env.sha256)
CLIENT_SHA=$(python3 -IB controls/lib/join_release.py list | awk '$3 == "octra_state_sync_client.exe" {print $6}')
RELEASE=/var/lib/octra/release
STAGE=/var/lib/octra/stage
DATA=/var/lib/octra/data

python3 -IB controls/lib/join_prepare.py \
  --root "$RELEASE" \
  --network-sha "$NETWORK_SHA" \
  --client "$RELEASE/bin/octra_state_sync_client.exe" \
  --client-sha "$CLIENT_SHA" \
  --fetch \
  --stage "$STAGE" \
  --data "$DATA" \
  --resume
```

```bash
cd /opt/octra/mainnet
umask 077
printf 'Public IPv4 of this machine: '
read -r PUBLIC_IP
NETWORK_SHA=$(awk '{print $1}' config/network.env.sha256)
RELEASE=/var/lib/octra/release
DATA=/var/lib/octra/data

python3 -IB controls/lib/join_layout.py \
  --root "$RELEASE" \
  --network-sha "$NETWORK_SHA" \
  --data "$DATA" \
  --advertise "$PUBLIC_IP:19000" \
  --api-port 32010 \
  --p2p-port 9000 \
  --consensus-port 19000 \
  --write

python3 -IB controls/lib/join_layout.py \
  --root "$RELEASE" \
  --network-sha "$NETWORK_SHA" \
  --data "$DATA" \
  --advertise "$PUBLIC_IP:19000" \
  --api-port 32010 \
  --p2p-port 9000 \
  --consensus-port 19000 \
  --new-identity
```

```bash
cd /opt/octra/mainnet
umask 077
printf 'Public IPv4 of this machine: '
read -r PUBLIC_IP
NETWORK_SHA=$(awk '{print $1}' config/network.env.sha256)
RELEASE=/var/lib/octra/release
DATA=/var/lib/octra/data

python3 -IB controls/lib/join_layout.py \
  --root "$RELEASE" \
  --network-sha "$NETWORK_SHA" \
  --data "$DATA" \
  --advertise "$PUBLIC_IP:19000" \
  --api-port 32010 \
  --p2p-port 9000 \
  --consensus-port 19000 \
  --finish-identity
```

## How to start and check things

```bash
exit
```

```bash
sudo apt-get install -y ufw
sudo ufw allow OpenSSH
sudo ufw allow 19000/tcp
sudo ufw --force enable

cd /opt/octra/start
sha256sum --check --strict controls/systemd/start.sha256
sudo -u octra /usr/bin/python3 -ISB controls/check_start.py
sudo -u octra sh controls/start.sh --check /var/lib/octra/release

sudo systemd-analyze verify \
  /etc/systemd/system/octra-node.service \
  /etc/systemd/system/octra-progress.service \
  /etc/systemd/system/octra-progress.timer
sudo systemctl daemon-reload
systemctl --no-pager cat octra-node.service octra-progress.service octra-progress.timer
sudo sh controls/run.sh --systemd
sh controls/stat.sh --systemd
sudo journalctl -u octra-node.service -n 200 --no-pager

sudo systemctl enable octra-node.service
sudo systemctl enable --now octra-progress.timer
```

```bash
sudo journalctl -u octra-progress.service -n 20 --no-pager
```

## How to join the net

```bash
cd /opt/octra/mainnet
sudo -u octra env OCTRA_OPERATOR_CONFIG=/var/lib/octra/release/node.env \
  sh controls/enroll.sh status
ADDRESS=$(sudo -u octra env OCTRA_OPERATOR_CONFIG=/var/lib/octra/release/node.env \
  sh controls/enroll.sh status | awk '$3 == "identity" {print $6}')
curl -sS -w '\n' -H 'Content-Type: application/json' \
  -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"octra_balance\",\"params\":[\"$ADDRESS\"]}" \
  http://127.0.0.1:32010/rpc
```

```bash
cd /opt/octra/mainnet
sudo -u octra env OCTRA_OPERATOR_CONFIG=/var/lib/octra/release/node.env \
  sh controls/enroll.sh join --amount 10000000000
sudo -u octra env OCTRA_OPERATOR_CONFIG=/var/lib/octra/release/node.env \
  sh controls/enroll.sh status
sh /opt/octra/start/controls/stat.sh --systemd
```
## How to leave the active set

```bash
cd /opt/octra/mainnet
sudo -u octra env OCTRA_OPERATOR_CONFIG=/var/lib/octra/release/node.env \
  sh controls/enroll.sh exit
sudo -u octra env OCTRA_OPERATOR_CONFIG=/var/lib/octra/release/node.env \
  sh controls/enroll.sh status
```

```bash
cd /opt/octra/mainnet
sudo -u octra env OCTRA_OPERATOR_CONFIG=/var/lib/octra/release/node.env \
  sh controls/enroll.sh status
sudo -u octra env OCTRA_OPERATOR_CONFIG=/var/lib/octra/release/node.env \
  sh controls/enroll.sh withdraw
```

## How to stop the node

```bash
sudo sh /opt/octra/start/controls/stop.sh --systemd
```

## Storage check
```bash
cd /opt/octra/mainnet
sudo -u octra env OCTRA_OPERATOR_CONFIG=/var/lib/octra/release/node.env \
  sh controls/storage.sh
```
