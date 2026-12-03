# Docker Compose 运维部署手册（离线漏洞库手动挂载版）

本手册面向企业内网 Linux 运维人员，提供基于 GitHub Actions 构建的官方镜像与 [deploy/compose.production.yaml](../deploy/compose.production.yaml) 的**标准部署、离线漏洞库挂载、日常运维、升级更新与故障排查**完整流程。

> **安全边界说明**
> - 本平台不内置默认管理员密码、密钥、令牌、资产清单或扫描目标。
> - 所有敏感凭据均通过宿主机 `deploy/secrets/`（`0700`/`0600`）以 Docker Secrets 挂载进容器，禁止写入环境变量或 Git。
> - 规则库目录 `/vuln-data` 严格执行三权分立：`sec-updater` 读写、`sec-worker-1` 只读、`sec-server` 不挂载。

---

## 1. 环境与资源要求

### 1.1 宿主机要求

| 项目 | 最低要求 | 推荐配置 |
| --- | --- | --- |
| 操作系统 | Linux（x86_64 或 ARM64，内核支持 cgroup v2 与 nftables） | Debian 12 / Ubuntu 22.04+ / Rocky Linux 9 |
| 容器运行时 | Docker Engine 24+、Docker Compose v2 (`docker compose`) | Docker Engine 26+ |
| 辅助工具 | `bash`、`openssl`、`python3`、`curl`、`unzip`、`sha256sum` | **无需安装 Go 或 Node.js** |
| CPU / 内存 | 4 vCPU / 8 GiB | 8 vCPU / 16 GiB |
| 磁盘空间 | 40 GiB（含镜像、PostgreSQL 数据、离线漏洞库与报告） | 100 GiB+ SSD |

### 1.2 部署前宿主机检查

```bash
# 1. 确认 Docker 与 Compose v2 可用
docker --version
docker compose version

# 2. 确认宿主机启用了 cgroup v2（Worker 围栏需要）
test -f /sys/fs/cgroup/cgroup.controllers && echo "cgroup v2 OK" || echo "未启用 cgroup v2"

# 3. 确认常用运维命令存在
for cmd in bash openssl python3 curl unzip sha256sum; do
  command -v "$cmd" >/dev/null && echo "$cmd OK" || echo "缺少 $cmd"
done
```

---

## 2. 部署架构与目录规划

`deploy/compose.production.yaml` 编排 4 个容器与 2 个隔离网络：

```text
浏览器 / 运维反代 (HTTPS)
        │
        ▼ (127.0.0.1:8080)
┌───────────────────────────┐    control_net (internal, 172.30.0.0/24)    ┌──────────────┐
│  sec-server (UID 10001)   │ ◄─────────────────────────────────────────► │  PostgreSQL  │
│  Web + API + Node TLS     │                                             │  16.4-alpine │
└───────────────────────────┘                                             └──────────────┘
        ▲
        │ mTLS (172.30.1.10:8443, worker_net 172.30.1.0/24)
   ┌────┴──────────────────────┐
   │                           │
┌───────────────────┐   ┌───────────────────────┐
│ sec-updater       │   │ sec-worker-1          │
│ (UID 10001)       │   │ (supervisor→UID 10001)│
│ /vuln-data (RW)   │   │ /vuln-data (RO)       │
└───────────────────┘   └───────────────────────┘
        │                           ▲
        └────► 宿主机漏洞库目录 ─────┘
             (/opt/scanner/vuln-data)
```

建议在宿主机统一规划目录：

```text
/opt/scanner/
├── scanner-platform/              # 代码仓库（含 deploy/compose.production.yaml 与 scripts/deploy/）
│   ├── production.env             # 从 GitHub Actions 下载的 @sha256 镜像清单（权限 0600）
│   ├── deploy/
│   │   ├── compose.production.yaml
│   │   ├── secrets/               # 自动生成的 13 个凭据文件（权限 0700/0600，严禁外泄）
│   │   ├── .ca/                   # 离线 CA 私钥（不挂载进任何容器，务必妥善备份）
│   │   └── .node-materials/       # 节点原始材料备份
└── vuln-data/                     # 手动下载并挂载的离线漏洞库目录（属主 10001:10001）
    ├── CURRENT
    └── releases/
        └── <版本号>/
            ├── manifest.json
            ├── manifest.json.sig
            └── ...
```

---

## 3. 准备安装包、镜像清单与离线漏洞库

### 3.1 从 GitHub Actions 获取镜像清单（`production.env`）

1. 打开仓库 **Actions → Build & Push Docker Images**，点击 **Run workflow**（或推送 `v*` tag 自动触发）。
2. 工作流会自动构建并推送多架构（`linux/amd64` + `linux/arm64`）镜像至 `ghcr.io`：
   - `ghcr.io/<owner>/scanner-platform-server@sha256:...`
   - `ghcr.io/<owner>/scanner-platform-worker@sha256:...`
   - `ghcr.io/<owner>/scanner-platform-updater@sha256:...`
3. 构建完成后，下载产物 **`docker-production-env`** 中的 `production.env`（也可从 Job Summary 直接复制），传至服务器 `/opt/scanner/scanner-platform/production.env`：

```bash
chmod 600 /opt/scanner/scanner-platform/production.env
```

> 若 GHCR 镜像为私有，先在服务器登录 GHCR（PAT 需具备 `read:packages` 权限）：
> ```bash
> echo "$GHCR_PAT" | docker login ghcr.io -u <github-username> --password-stdin
> ```

### 3.2 手动下载并校验离线漏洞库

1. 打开仓库 **Actions → Build Offline Vulnerability Data**，下载最新构建产物 **`vulnerability-data`**（zip 压缩包）。
2. 同时准备好构建该漏洞库时对应的 **Ed25519 验签公钥**（`bundle-public-key.pem`，与仓库 Secret `BUNDLE_SIGNING_PUBLIC_KEY_PEM` 一致），上传至 `/opt/scanner/bundle-public-key.pem` 并设权限 `0600`。
3. 在服务器解压并校验哈希，放到宿主机挂载目录 `/opt/scanner/vuln-data`：

```bash
mkdir -p /opt/scanner/vuln-stage /opt/scanner/vuln-data
unzip -q vulnerability-data.zip -d /opt/scanner/vuln-stage

# 校验所有文件 SHA-256 完整性
(cd /opt/scanner/vuln-stage && sha256sum -c SHA256SUMS)

# 复制到正式漏洞库目录
rm -rf /opt/scanner/vuln-data/*
cp -a /opt/scanner/vuln-stage/vuln-data/. /opt/scanner/vuln-data/

# 设置容器运行用户 UID/GID 10001 属主（关键步骤）
sudo chown -R 10001:10001 /opt/scanner/vuln-data
sudo chmod -R u+rwX,go+rX,go-w /opt/scanner/vuln-data

# 核对目录结构（应看到 CURRENT 和 releases/<版本号>/）
ls -la /opt/scanner/vuln-data
cat /opt/scanner/vuln-data/CURRENT
```

---

## 4. 配置宿主机漏洞库挂载

[deploy/compose.production.yaml](../deploy/compose.production.yaml) 默认使用命名卷 `vuln_data`。为了直接挂载宿主机 `/opt/scanner/vuln-data`，请修改该文件中 `sec-updater` 与 `sec-worker-1` 的 `volumes` 段（**切勿移除 Worker 侧的 `:ro`**）：

```yaml
  sec-updater:
    # ... 保持其余配置不变 ...
    volumes:
      - /opt/scanner/vuln-data:/vuln-data

  sec-worker-1:
    # ... 保持其余配置不变 ...
    volumes:
      - /opt/scanner/vuln-data:/vuln-data:ro
      - worker_runtime:/runtime
      - /sys/fs/cgroup:/sys/fs/cgroup:rw
```

> 宿主机 bind 挂载方式完全符合 `scripts/verify_compose_security.py` 安全门禁规则：Updater 拥有读写权限，Worker 仅拥有只读权限。

---

## 5. 一键初始化与首次启动

进入 `/opt/scanner/scanner-platform`，执行单条命令完成全部初始化和启动：

```bash
cd /opt/scanner/scanner-platform

# 推荐：指定与离线漏洞库匹配的验签公钥，并交互式创建首个管理员 admin
./scripts/deploy/docker-quickstart.sh \
  --rule-public-key /opt/scanner/bundle-public-key.pem \
  --init-admin admin
```

> **非交互式创建管理员（自动化场景）**：
> ```bash
> umask 077
> printf '%s' '你的强密码' > /tmp/admin-init.pass
> ./scripts/deploy/docker-quickstart.sh \
>   --rule-public-key /opt/scanner/bundle-public-key.pem \
>   --init-admin admin \
>   --admin-password-file /tmp/admin-init.pass
> rm -f /tmp/admin-init.pass
> ```

`docker-quickstart.sh` 会自动按顺序完成以下步骤：
1. 校验 `production.env` 是否包含真实 `@sha256` 镜像 digest（拒绝占位符）。
2. 自动调用 `init-production.sh`（通过 `SCANNER_SERVER_IMAGE` 内置的 `sec-node-provision`，**无需宿主机安装 Go**）生成：
   - 离线 CA 与 Server / Worker / Updater mTLS 双向认证证书
   - 节点独立令牌注册表 `node_tokens` 与各节点单令牌文件
   - 随机 48 字符 PostgreSQL 密码与 `postgres_dsn`
   - 规则验签公钥 `bundle-signing-public-key.pem`
3. 执行 `scripts/verify_compose_security.py` 静态安全门禁与 `docker compose config --quiet`。
4. 启动 `postgres` 并等待健康检查通过，执行数据库迁移。
5. 初始化管理员账号，拉起 `sec-server`、`sec-updater`、`sec-worker-1` 并轮询 `/readyz`。

---

## 6. 部署验收

启动成功后，执行以下检查确认平台处于健康状态：

```bash
# 1. 查看 4 个容器均处于 Up / healthy 状态
docker compose --env-file production.env -f deploy/compose.production.yaml ps

# 2. 检查控制面存活与就绪探针
curl --fail http://127.0.0.1:8080/healthz
curl --fail http://127.0.0.1:8080/readyz

# 3. 检查 sec-updater 日志，确认已识别并同步 /vuln-data 下的规则版本
docker compose --env-file production.env -f deploy/compose.production.yaml logs --tail 50 sec-updater

# 4. 检查 sec-worker-1 日志，确认已连接控制面并上报在线心跳
docker compose --env-file production.env -f deploy/compose.production.yaml logs --tail 50 sec-worker-1
```

随后打开浏览器访问 `http://127.0.0.1:8080`（或通过反代域名访问），使用 `admin` 登录：
- 进入 **系统 → 节点与规则库**：确认 `worker-node-1` 与 `updater-primary` 状态在线，且规则版本列表中已显示刚才挂载的版本（`engineValidated` 与验签状态正常）。

---

## 7. 配置 HTTPS 反向代理（供内网浏览器访问）

出于安全设计，`sec-server` 默认仅监听宿主机回环地址 `127.0.0.1:8080`，不直接暴露明文 HTTP 到局域网。建议在宿主机前端部署 Nginx 或 Caddy 提供 HTTPS：

```nginx
server {
    listen 443 ssl http2;
    server_name scanner.example.invalid;

    ssl_certificate     /etc/nginx/certs/scanner.crt;
    ssl_certificate_key /etc/nginx/certs/scanner.key;
    ssl_protocols       TLSv1.2 TLSv1.3;

    client_max_body_size 16m;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 300s;
    }
}
```

---

## 8. 日常运维操作

为减少敲命令长度，可先定义别名：

```bash
alias dc='docker compose --env-file /opt/scanner/scanner-platform/production.env -f /opt/scanner/scanner-platform/deploy/compose.production.yaml'
```

### 8.1 启停与日志查看

```bash
dc ps                               # 查看服务状态
dc logs -f sec-server               # 实时查看 Server 日志
dc logs -f sec-worker-1             # 实时查看 Worker 与围栏日志
dc logs -f sec-updater              # 实时查看 Updater 规则同步日志
dc restart sec-server               # 重启单个服务
dc down                             # 停止并移除容器（保留数据库卷与漏洞库）
dc up -d                            # 重新启动全栈
```

### 8.2 后续离线更新漏洞库（零停机）

当 GitHub Actions 生成新一期 `vulnerability-data` 后：

```bash
# 1. 解压并校验新版本离线包
rm -rf /opt/scanner/vuln-stage/*
unzip -q vulnerability-data-new.zip -d /opt/scanner/vuln-stage
(cd /opt/scanner/vuln-stage && sha256sum -c SHA256SUMS)

# 2. 将新版本目录复制到 /opt/scanner/vuln-data/releases/（保留旧版本供运行中任务使用）
NEW_VER="$(cat /opt/scanner/vuln-stage/vuln-data/CURRENT)"
cp -a "/opt/scanner/vuln-stage/vuln-data/releases/${NEW_VER}" /opt/scanner/vuln-data/releases/
sudo chown -R 10001:10001 "/opt/scanner/vuln-data/releases/${NEW_VER}"

# 3. 原子切换 CURRENT 指针（写临时文件后 mv 覆盖，严禁使用符号链接）
printf '%s\n' "$NEW_VER" | sudo tee /opt/scanner/vuln-data/CURRENT.tmp >/dev/null
sudo chown 10001:10001 /opt/scanner/vuln-data/CURRENT.tmp
sudo mv -f /opt/scanner/vuln-data/CURRENT.tmp /opt/scanner/vuln-data/CURRENT

# 4. 重启 sec-updater 立即上报新版本目录（正在执行的 Worker 任务不受影响）
dc restart sec-updater
```

### 8.3 升级平台镜像版本

1. 在 GitHub Actions 运行 **Build & Push Docker Images**，下载新的 `production.env` 覆盖原文件（保持 `chmod 600`）。
2. 先做静态安全校验再滚动更新（自动执行新增的数据库迁移）：

```bash
cd /opt/scanner/scanner-platform
./scripts/deploy/compose-up.sh --check-only
./scripts/deploy/compose-up.sh
```

### 8.4 数据备份与恢复

需要定期备份三类数据（**均包含敏感数据，请加密离线保管**）：

```bash
BACKUP_DIR="/opt/scanner/backups/$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BACKUP_DIR" && chmod 700 "$BACKUP_DIR"

# 1. PostgreSQL 逻辑备份
dc exec -T postgres pg_dump -U secadmin -d sec_platform -Fc > "${BACKUP_DIR}/sec_platform.dump"

# 2. 证书、CA 与 secrets（恢复集群必需）
tar -C /opt/scanner/scanner-platform -czf "${BACKUP_DIR}/secrets-and-ca.tar.gz" \
  production.env deploy/secrets deploy/.ca
chmod 600 "${BACKUP_DIR}"/*
```

恢复数据库：
```bash
dc stop sec-server sec-updater sec-worker-1
dc exec -T postgres pg_restore -U secadmin -d sec_platform --clean --if-exists < /path/to/sec_platform.dump
dc up -d
```

### 8.5 证书与节点令牌轮换

证书默认有效期 90 天（`2160h`），CA 有效期 1 年（`8760h`）。到期前可执行轮换（**注意**：`--reinit-secrets` 会同时重新生成 `db_password`，如已运行数据库，请仅用 `sec-node-provision` 轮换证书/令牌而不覆盖 `db_password` 与 `postgres_dsn`，或者轮换后同步更新 PostgreSQL 中 `secadmin` 密码）：

```bash
# 查看当前 Server 证书到期时间
openssl x509 -in /opt/scanner/scanner-platform/deploy/secrets/server_cert.pem -noout -dates
```

---

## 9. 常见故障排查

| 现象 | 可能原因 | 处理方法 |
| --- | --- | --- |
| `docker-quickstart.sh` 提示含占位 digest | `production.env` 仍是模板或未替换 | 从 GitHub Actions `docker-production-env` 下载真实 `production.env` 覆盖 |
| `verify_compose_security.py` 报错拒绝启动 | 修改 Compose 时放开了非回环端口、取消了 Worker `:ro` 或添加了危险 capability | 按脚本输出的报错行逐项修正，严禁跳过安全门禁 |
| 页面提示“暂无可用规则版本”或 Updater 报验签失败 | ① `/opt/scanner/vuln-data` 属主不是 `10001:10001`；② `bundle-signing-public-key.pem` 与构建离线库时的私钥不匹配 | 执行 `sudo chown -R 10001:10001 /opt/scanner/vuln-data`；替换正确的公钥文件后 `dc restart sec-updater` |
| Worker 启动报错退出（cgroup / nftables） | 宿主机未启用 cgroup v2，或内核缺少 `nf_tables` 模块 | 检查 `/sys/fs/cgroup/cgroup.controllers`，加载内核模块 `sudo modprobe nf_tables` |
| `sec-worker-1` 或 `sec-updater` 报 `401`/`TLS handshake error` | 节点证书或 `node_tokens` 与各节点 `.token` 不一致 | 检查 `deploy/secrets/` 下 13 个文件权限均为 `0600`，且属于同一次 `init-production.sh` 生成 |
| 浏览器无法从局域网访问 `8080` | `sec-server` 故意只绑定 `127.0.0.1:8080` | 按第 7 节在宿主机配置 Nginx/Caddy HTTPS 反向代理 |
