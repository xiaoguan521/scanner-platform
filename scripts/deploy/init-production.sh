#!/usr/bin/env bash
# Prepare owner-only production Compose secrets and environment file without
# leaking secret material to logs or stdout. Never scans any target.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SECRETS_DIR="${ROOT_DIR}/deploy/secrets"
CA_DIR="${ROOT_DIR}/deploy/.ca"
MATERIALS_DIR="${ROOT_DIR}/deploy/.node-materials"
ENV_FILE="${ROOT_DIR}/production.env"
PROVISION_BIN="${ROOT_DIR}/dist/sec-node-provision"
PROVISION_IMAGE=""
SERVER_IP="172.30.1.10"
SERVER_PORT="8443"
WORKER_ID="worker-node-1"
UPDATER_ID="updater-primary"
RULE_PUBLIC_KEY=""
GENERATE_RULE_KEY=0
VALID_FOR="2160h"
CA_VALID_FOR="8760h"
FORCE=0

usage() {
  cat <<'USAGE'
用法：scripts/deploy/init-production.sh [选项]

  --secrets-dir <目录>        Secrets 输出目录（默认 deploy/secrets）
  --ca-dir <目录>             离线 CA 私钥目录（默认 deploy/.ca，不挂载进容器）
  --materials-dir <目录>      完整节点材料目录（默认 deploy/.node-materials）
  --env-file <文件>           生产环境变量文件（默认 production.env）
  --provision-bin <文件>      sec-node-provision 路径（默认 dist/sec-node-provision）
  --provision-image <镜像>    无本机二进制/Go 时使用该 server 镜像中的 sec-node-provision（默认读取 env 文件中的 SCANNER_SERVER_IMAGE）
  --server-ip <IP>            Server 节点监听器数字 IP（默认 172.30.1.10）
  --server-port <端口>        Server 节点监听器端口（默认 8443）
  --worker-id <ID>            Worker 节点 ID（默认 worker-node-1）
  --updater-id <ID>           Updater 节点 ID（默认 updater-primary）
  --rule-public-key <文件>    规则包 Ed25519 公钥 PEM（默认自动查找 bundle-public-key.pem）
  --generate-rule-key         若无现成规则签名公钥，则在 --ca-dir 生成一对 Ed25519 签名密钥
  --valid-for <时长>          节点证书有效期 Go duration（默认 2160h）
  --ca-valid-for <时长>       CA 有效期 Go duration（默认 8760h）
  --force                     覆盖已存在的 secrets 目录内容
  -h, --help                  显示帮助
USAGE
}

die() { printf '错误：%s\n' "$*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --secrets-dir) SECRETS_DIR="${2:-}"; shift 2 ;;
    --ca-dir) CA_DIR="${2:-}"; shift 2 ;;
    --materials-dir) MATERIALS_DIR="${2:-}"; shift 2 ;;
    --env-file) ENV_FILE="${2:-}"; shift 2 ;;
    --provision-bin) PROVISION_BIN="${2:-}"; shift 2 ;;
    --provision-image) PROVISION_IMAGE="${2:-}"; shift 2 ;;
    --server-ip) SERVER_IP="${2:-}"; shift 2 ;;
    --server-port) SERVER_PORT="${2:-}"; shift 2 ;;
    --worker-id) WORKER_ID="${2:-}"; shift 2 ;;
    --updater-id) UPDATER_ID="${2:-}"; shift 2 ;;
    --rule-public-key) RULE_PUBLIC_KEY="${2:-}"; shift 2 ;;
    --generate-rule-key) GENERATE_RULE_KEY=1; shift ;;
    --valid-for) VALID_FOR="${2:-}"; shift 2 ;;
    --ca-valid-for) CA_VALID_FOR="${2:-}"; shift 2 ;;
    --force) FORCE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage; die "未知参数：$1" ;;
  esac
done

for cmd in openssl python3; do
  command -v "$cmd" >/dev/null || die "缺少命令 $cmd"
done

USE_DOCKER_PROVISION=0
if [[ ! -x "$PROVISION_BIN" ]]; then
  if [[ -z "$PROVISION_IMAGE" && -f "$ENV_FILE" ]]; then
    env_server_image="$(grep -E '^SCANNER_SERVER_IMAGE=' "$ENV_FILE" | tail -n 1 | cut -d= -f2- | tr -d '"\r' || true)"
    if [[ -n "$env_server_image" ]] && ! printf '%s' "$env_server_image" | grep -qE '@sha256:(REPLACE_WITH_|0{64})'; then
      PROVISION_IMAGE="$env_server_image"
    fi
  fi
  if [[ -n "$PROVISION_IMAGE" ]] && command -v docker >/dev/null 2>&1; then
    USE_DOCKER_PROVISION=1
  elif command -v go >/dev/null 2>&1; then
    mkdir -p "$(dirname "$PROVISION_BIN")"
    (cd "$ROOT_DIR" && go build -o "$PROVISION_BIN" ./cmd/node-provision)
  else
    die "找不到 $PROVISION_BIN，且未检测到可用的 Docker 镜像（--provision-image / production.env）或 Go 工具链"
  fi
fi

if [[ -z "$RULE_PUBLIC_KEY" && -f "$ROOT_DIR/bundle-public-key.pem" ]]; then
  RULE_PUBLIC_KEY="$ROOT_DIR/bundle-public-key.pem"
fi

if [[ -d "$SECRETS_DIR" && -n "$(ls -A "$SECRETS_DIR" 2>/dev/null || true)" && $FORCE -eq 0 ]]; then
  die "目标 secrets 目录非空：$SECRETS_DIR（如需重新生成请传入 --force）"
fi

umask 077
mkdir -p "$SECRETS_DIR" "$(dirname "$CA_DIR")" "$(dirname "$MATERIALS_DIR")"
chmod 700 "$SECRETS_DIR"

if [[ -z "$RULE_PUBLIC_KEY" ]]; then
  if [[ $GENERATE_RULE_KEY -eq 1 ]]; then
    RULE_KEYS_DIR="${CA_DIR}-rule-keys"
    mkdir -p "$RULE_KEYS_DIR"
    chmod 700 "$RULE_KEYS_DIR"
    openssl genpkey -algorithm Ed25519 -out "$RULE_KEYS_DIR/bundle-signing-private-key.pem" >/dev/null 2>&1
    openssl pkey -in "$RULE_KEYS_DIR/bundle-signing-private-key.pem" -pubout -out "$RULE_KEYS_DIR/bundle-signing-public-key.pem" >/dev/null 2>&1
    chmod 600 "$RULE_KEYS_DIR/bundle-signing-private-key.pem" "$RULE_KEYS_DIR/bundle-signing-public-key.pem"
    RULE_PUBLIC_KEY="$RULE_KEYS_DIR/bundle-signing-public-key.pem"
    printf '已在 %s 生成 Ed25519 规则签名密钥对（私钥不放入 secrets）\n' "$RULE_KEYS_DIR"
  else
    die "请通过 --rule-public-key 指定规则包公钥 PEM，或传入 --generate-rule-key 生成离线签名密钥对"
  fi
fi

[[ -f "$RULE_PUBLIC_KEY" ]] || die "找不到规则公钥文件：$RULE_PUBLIC_KEY"
grep -q 'BEGIN PUBLIC KEY' "$RULE_PUBLIC_KEY" || die "规则公钥必须是 PEM PUBLIC KEY：$RULE_PUBLIC_KEY"

provision_args=(
  --output-dir "$MATERIALS_DIR"
  --ca-dir "$CA_DIR"
  --server-ip "$SERVER_IP"
  --server-port "$SERVER_PORT"
  --node "$WORKER_ID=worker"
  --node "$UPDATER_ID=updater"
  --valid-for "$VALID_FOR"
  --ca-valid-for "$CA_VALID_FOR"
)
if [[ ! -f "$CA_DIR/ca-key.pem" || $FORCE -eq 1 ]]; then
  if [[ -e "$CA_DIR" ]]; then
    if [[ $FORCE -eq 1 ]]; then
      rm -rf "${CA_DIR:?}"
    else
      die "CA 目录已存在：$CA_DIR（如需重建 CA 请传入 --force）"
    fi
  fi
  provision_args+=(--generate-ca)
fi

if [[ -e "$MATERIALS_DIR" ]]; then
  if [[ $FORCE -eq 1 ]]; then
    rm -rf "${MATERIALS_DIR:?}"
  else
    die "材料目录已存在：$MATERIALS_DIR（如需重新生成请传入 --force）"
  fi
fi

if [[ $USE_DOCKER_PROVISION -eq 1 ]]; then
  ca_parent="$(cd "$(dirname "$CA_DIR")" && pwd)"
  mat_parent="$(cd "$(dirname "$MATERIALS_DIR")" && pwd)"
  ca_abs="${ca_parent}/$(basename "$CA_DIR")"
  mat_abs="${mat_parent}/$(basename "$MATERIALS_DIR")"
  docker_provision_args=(
    --output-dir "$mat_abs"
    --ca-dir "$ca_abs"
    --server-ip "$SERVER_IP"
    --server-port "$SERVER_PORT"
    --node "$WORKER_ID=worker"
    --node "$UPDATER_ID=updater"
    --valid-for "$VALID_FOR"
    --ca-valid-for "$CA_VALID_FOR"
  )
  if [[ ! -f "$CA_DIR/ca-key.pem" || $FORCE -eq 1 ]]; then
    docker_provision_args+=(--generate-ca)
  fi
  docker_mounts=(-v "${mat_parent}:${mat_parent}")
  if [[ "$ca_parent" != "$mat_parent" ]]; then
    docker_mounts+=(-v "${ca_parent}:${ca_parent}")
  fi
  provision_json="$(docker run --rm --user "$(id -u):$(id -g)" "${docker_mounts[@]}" --entrypoint /opt/sec/bin/sec-node-provision "$PROVISION_IMAGE" "${docker_provision_args[@]}")"
else
  provision_json="$("$PROVISION_BIN" "${provision_args[@]}")"
fi

python3 - "$provision_json" "$SECRETS_DIR" "$WORKER_ID" "$UPDATER_ID" <<'PY'
import json
import os
import shutil
import sys

info = json.loads(sys.argv[1])
secrets_dir = sys.argv[2]
worker_id = sys.argv[3]
updater_id = sys.argv[4]

def install_secret(src, dst_name):
    dst = os.path.join(secrets_dir, dst_name)
    shutil.copyfile(src, dst)
    os.chmod(dst, 0o600)

install_secret(info["caCert"], "node_client_ca.pem")
install_secret(info["serverCert"], "server_cert.pem")
install_secret(info["serverKey"], "server_key.pem")
install_secret(info["nodeTokenRegistry"], "node_tokens")

nodes = {n["id"]: n for n in info.get("nodes", [])}
for nid, prefix in [(worker_id, "worker"), (updater_id, "updater")]:
    if nid not in nodes:
        raise SystemExit(f"missing node {nid} in provision output")
    n = nodes[nid]
    install_secret(n["tokenFile"], f"{prefix}.token")
    install_secret(n["clientCert"], f"{prefix}-client-cert.pem")
    install_secret(n["clientKey"], f"{prefix}-client-key.pem")
PY

install -m 600 "$RULE_PUBLIC_KEY" "$SECRETS_DIR/bundle-signing-public-key.pem"

db_pw="$(openssl rand -hex 24)"
printf '%s' "$db_pw" > "$SECRETS_DIR/db_password"
printf 'postgres://secadmin:%s@postgres:5432/sec_platform?sslmode=disable' "$db_pw" > "$SECRETS_DIR/postgres_dsn"
chmod 600 "$SECRETS_DIR/db_password" "$SECRETS_DIR/postgres_dsn"
unset db_pw

if [[ ! -f "$ENV_FILE" && -f "$ROOT_DIR/deploy/production.env.example" ]]; then
  cp "$ROOT_DIR/deploy/production.env.example" "$ENV_FILE"
  chmod 600 "$ENV_FILE"
  printf '已生成环境变量模板：%s（请填入已审批的镜像 @sha256 digest）\n' "$ENV_FILE"
fi

printf '已初始化 owner-only secrets 目录：%s（共 13 个文件，权限 0600）\n' "$SECRETS_DIR"
printf '下一步：确认 %s 中的镜像 @sha256 digest 后，运行 scripts/deploy/compose-up.sh 启动服务\n' "$ENV_FILE"
USAGE_HINT=0
exit $USAGE_HINT
