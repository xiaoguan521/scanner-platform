#!/usr/bin/env bash
# One-command Docker Compose deployment entrypoint:
# 1. Verifies production.env contains real immutable @sha256 image digests.
# 2. Automatically generates owner-only CA, mTLS certificates, node tokens,
#    PostgreSQL credentials, and rule-signing keypair when deploy/secrets is empty
#    (using the server Docker image if local sec-node-provision/Go is absent).
# 3. Validates the Compose security gate, runs DB migrations, optionally
#    initializes the first admin account, and starts the full stack.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ENV_FILE="${ROOT_DIR}/production.env"
COMPOSE_FILE="${ROOT_DIR}/deploy/compose.production.yaml"
SECRETS_DIR="${ROOT_DIR}/deploy/secrets"
RULE_PUBLIC_KEY=""
ADMIN_USER=""
ADMIN_PASSWORD_FILE=""
CHECK_ONLY=0
REINIT_SECRETS=0

usage() {
  cat <<'USAGE'
用法：scripts/deploy/docker-quickstart.sh [选项]

  --env-file <文件>             含 @sha256 镜像 digest 的环境文件（默认 production.env）
  --compose-file <文件>         Compose 文件（默认 deploy/compose.production.yaml）
  --secrets-dir <目录>          Secrets 目录（默认 deploy/secrets）
  --rule-public-key <文件>      已有规则包 Ed25519 公钥 PEM（不传则自动生成离线密钥对）
  --init-admin <用户名>         初始化首个管理员用户名（可选）
  --admin-password-file <文件>  管理员密码文件（权限 0600，仅与 --init-admin 同用）
  --reinit-secrets              强制重新生成证书、令牌与数据库密码（谨慎使用）
  --check-only                  仅执行初始化（如缺失）和安全门禁检查，不启动容器
  -h, --help                    显示帮助

示例：
  ./scripts/deploy/docker-quickstart.sh --init-admin admin
USAGE
}

die() { printf '错误：%s\n' "$*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --env-file) ENV_FILE="${2:-}"; shift 2 ;;
    --compose-file) COMPOSE_FILE="${2:-}"; shift 2 ;;
    --secrets-dir) SECRETS_DIR="${2:-}"; shift 2 ;;
    --rule-public-key) RULE_PUBLIC_KEY="${2:-}"; shift 2 ;;
    --init-admin) ADMIN_USER="${2:-}"; shift 2 ;;
    --admin-password-file) ADMIN_PASSWORD_FILE="${2:-}"; shift 2 ;;
    --reinit-secrets) REINIT_SECRETS=1; shift ;;
    --check-only) CHECK_ONLY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage; die "未知参数：$1" ;;
  esac
done

[[ -f "$ENV_FILE" ]] || die "找不到环境文件 $ENV_FILE。请先从 GitHub Actions 的 Build & Push Docker Images 下载 docker-production-env 产物并保存为 production.env"
if grep -qE '@sha256:(REPLACE_WITH_|0{64})' "$ENV_FILE"; then
  die "$ENV_FILE 中仍包含占位 @sha256 digest，请替换为 GitHub Actions 输出的实际镜像 digest"
fi

if [[ $REINIT_SECRETS -eq 1 || ! -d "$SECRETS_DIR" || -z "$(ls -A "$SECRETS_DIR" 2>/dev/null || true)" ]]; then
  printf '==> 自动初始化 mTLS 证书、节点令牌与数据库凭据 (%s)...\n' "$SECRETS_DIR"
  init_args=(
    --env-file "$ENV_FILE"
    --secrets-dir "$SECRETS_DIR"
  )
  if [[ -n "$RULE_PUBLIC_KEY" ]]; then
    init_args+=(--rule-public-key "$RULE_PUBLIC_KEY")
  else
    init_args+=(--generate-rule-key)
  fi
  if [[ $REINIT_SECRETS -eq 1 ]]; then
    init_args+=(--force)
  fi
  bash "$ROOT_DIR/scripts/deploy/init-production.sh" "${init_args[@]}"
else
  printf '==> 检测到已有 secrets 目录 (%s)，跳过证书与令牌生成\n' "$SECRETS_DIR"
fi

up_args=(
  --env-file "$ENV_FILE"
  --compose-file "$COMPOSE_FILE"
  --secrets-dir "$SECRETS_DIR"
)
if [[ -n "$ADMIN_USER" ]]; then
  up_args+=(--init-admin "$ADMIN_USER")
fi
if [[ -n "$ADMIN_PASSWORD_FILE" ]]; then
  up_args+=(--admin-password-file "$ADMIN_PASSWORD_FILE")
fi
if [[ $CHECK_ONLY -eq 1 ]]; then
  up_args+=(--check-only)
fi

exec bash "$ROOT_DIR/scripts/deploy/compose-up.sh" "${up_args[@]}"
