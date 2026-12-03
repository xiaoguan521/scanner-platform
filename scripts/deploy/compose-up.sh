#!/usr/bin/env bash
# Validate production Compose security contract, initialize PostgreSQL schema
# and optional admin user, and start the stack in order. Never scans targets.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
COMPOSE_FILE="${ROOT_DIR}/deploy/compose.production.yaml"
ENV_FILE="${ROOT_DIR}/production.env"
SECRETS_DIR="${ROOT_DIR}/deploy/secrets"
ADMIN_USER=""
ADMIN_PASSWORD_FILE=""
CHECK_ONLY=0

usage() {
  cat <<'USAGE'
用法：scripts/deploy/compose-up.sh [选项]

  --env-file <文件>             镜像 digest 环境文件（默认 production.env）
  --compose-file <文件>         Compose 文件（默认 deploy/compose.production.yaml）
  --secrets-dir <目录>          Secrets 目录（默认 deploy/secrets）
  --init-admin <用户名>         初始化首个管理员用户名（可选）
  --admin-password-file <文件>  管理员密码文件（权限 0600，仅与 --init-admin 同用）
  --check-only                  仅执行配置、secrets 和静态安全门禁检查，不启动容器
  -h, --help                    显示帮助
USAGE
}

die() { printf '错误：%s\n' "$*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --env-file) ENV_FILE="${2:-}"; shift 2 ;;
    --compose-file) COMPOSE_FILE="${2:-}"; shift 2 ;;
    --secrets-dir) SECRETS_DIR="${2:-}"; shift 2 ;;
    --init-admin) ADMIN_USER="${2:-}"; shift 2 ;;
    --admin-password-file) ADMIN_PASSWORD_FILE="${2:-}"; shift 2 ;;
    --check-only) CHECK_ONLY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage; die "未知参数：$1" ;;
  esac
done

[[ -f "$ENV_FILE" ]] || die "找不到环境文件 $ENV_FILE（先运行 scripts/deploy/init-production.sh）"
[[ -f "$COMPOSE_FILE" ]] || die "找不到 Compose 文件：$COMPOSE_FILE"
[[ -d "$SECRETS_DIR" ]] || die "找不到 secrets 目录：$SECRETS_DIR"

required_secrets=(
  db_password
  postgres_dsn
  server_cert.pem
  server_key.pem
  node_client_ca.pem
  node_tokens
  worker.token
  worker-client-cert.pem
  worker-client-key.pem
  updater.token
  updater-client-cert.pem
  updater-client-key.pem
  bundle-signing-public-key.pem
)
for secret in "${required_secrets[@]}"; do
  path="$SECRETS_DIR/$secret"
  [[ -f "$path" && ! -L "$path" ]] || die "缺少 secret 普通文件：$path"
done

if grep -qE '@sha256:(REPLACE_WITH_|0{64})' "$ENV_FILE"; then
  die "$ENV_FILE 中仍包含占位 @sha256 digest，请先替换为实际镜像 digest"
fi

if [[ -n "$ADMIN_PASSWORD_FILE" && -z "$ADMIN_USER" ]]; then
  die "--admin-password-file 需要同时指定 --init-admin"
fi
if [[ -n "$ADMIN_PASSWORD_FILE" ]]; then
  [[ -f "$ADMIN_PASSWORD_FILE" && ! -L "$ADMIN_PASSWORD_FILE" ]] || die "找不到管理员密码文件：$ADMIN_PASSWORD_FILE"
fi

command -v python3 >/dev/null || die "缺少命令 python3"
command -v docker >/dev/null || die "缺少命令 docker"

set -a
# shellcheck disable=SC1090
. "$ENV_FILE"
set +a

printf '==> 运行静态安全门禁 (%s)...\n' "$COMPOSE_FILE"
python3 "$ROOT_DIR/scripts/verify_compose_security.py" "$COMPOSE_FILE"
docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" config --quiet

if [[ $CHECK_ONLY -eq 1 ]]; then
  printf '检查通过：Compose 静态安全门禁、环境变量与 secrets 均有效。\n'
  exit 0
fi

compose() {
  docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" "$@"
}

printf '==> 启动 PostgreSQL 并等待健康检查...\n'
compose up -d postgres
for _ in $(seq 1 45); do
  status="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$(compose ps -q postgres)" 2>/dev/null || true)"
  if [[ "$status" == "healthy" ]]; then
    break
  fi
  sleep 2
done
status="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$(compose ps -q postgres)" 2>/dev/null || true)"
[[ "$status" == "healthy" ]] || die "PostgreSQL 未在预期时间内就绪（状态：$status）"

printf '==> 执行 PostgreSQL 数据库迁移...\n'
compose run --rm --no-deps sec-server --migrate-postgres --postgres-dsn-file /run/secrets/postgres_dsn

if [[ -n "$ADMIN_USER" ]]; then
  printf '==> 初始化管理员账号 (%s)...\n' "$ADMIN_USER"
  if [[ -n "$ADMIN_PASSWORD_FILE" ]]; then
    compose run --rm --no-deps -T sec-server --storage postgres --postgres-dsn-file /run/secrets/postgres_dsn --init-admin "$ADMIN_USER" --password-file /dev/stdin < "$ADMIN_PASSWORD_FILE"
  else
    compose run --rm --no-deps sec-server --storage postgres --postgres-dsn-file /run/secrets/postgres_dsn --init-admin "$ADMIN_USER"
  fi
fi

printf '==> 启动 sec-server、sec-updater、sec-worker-1...\n'
compose up -d

printf '==> 等待控制面就绪 (/readyz)...\n'
for _ in $(seq 1 30); do
  if curl --noproxy '*' --silent --fail --max-time 2 "http://127.0.0.1:8080/readyz" >/dev/null 2>&1; then
    printf '部署完成：控制面已就绪 (http://127.0.0.1:8080/)\n'
    compose ps
    exit 0
  fi
  sleep 2
done

die "sec-server 未在 60 秒内通过 /readyz 检查，请运行 docker compose logs 查看原因"
