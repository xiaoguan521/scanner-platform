import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent


class DeployScriptsTests(unittest.TestCase):
    def test_init_production_generates_all_owner_only_secrets(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            secrets_dir = tmp_path / "secrets"
            ca_dir = tmp_path / "ca"
            materials_dir = tmp_path / "materials"
            env_file = tmp_path / "production.env"
            provision_bin = tmp_path / "sec-node-provision"

            build = subprocess.run(
                ["go", "build", "-o", str(provision_bin), "./cmd/node-provision"],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(build.returncode, 0, build.stderr)

            proc = subprocess.run(
                [
                    "bash",
                    str(ROOT / "scripts" / "deploy" / "init-production.sh"),
                    "--secrets-dir",
                    str(secrets_dir),
                    "--ca-dir",
                    str(ca_dir),
                    "--materials-dir",
                    str(materials_dir),
                    "--env-file",
                    str(env_file),
                    "--provision-bin",
                    str(provision_bin),
                    "--generate-rule-key",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")

            self.assertEqual(stat.S_IMODE(secrets_dir.stat().st_mode), 0o700)
            self.assertTrue(env_file.is_file())
            self.assertEqual(stat.S_IMODE(env_file.stat().st_mode), 0o600)

            expected_files = [
                "db_password",
                "postgres_dsn",
                "server_cert.pem",
                "server_key.pem",
                "node_client_ca.pem",
                "node_tokens",
                "worker.token",
                "worker-client-cert.pem",
                "worker-client-key.pem",
                "updater.token",
                "updater-client-cert.pem",
                "updater-client-key.pem",
                "bundle-signing-public-key.pem",
            ]
            for name in expected_files:
                p = secrets_dir / name
                self.assertTrue(p.is_file(), f"missing secret {name}")
                self.assertFalse(p.is_symlink(), f"secret {name} must not be symlink")
                self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600, f"bad mode for {name}")

            db_pw = (secrets_dir / "db_password").read_text(encoding="utf-8").strip()
            dsn = (secrets_dir / "postgres_dsn").read_text(encoding="utf-8").strip()
            self.assertGreaterEqual(len(db_pw), 32)
            self.assertIn(db_pw, dsn)
            # Secrets must never be printed to stdout or stderr.
            self.assertNotIn(db_pw, proc.stdout + proc.stderr)

            # Re-running without --force must fail closed rather than overwriting secrets.
            rerun = subprocess.run(
                [
                    "bash",
                    str(ROOT / "scripts" / "deploy" / "init-production.sh"),
                    "--secrets-dir",
                    str(secrets_dir),
                    "--ca-dir",
                    str(ca_dir),
                    "--materials-dir",
                    str(materials_dir),
                    "--env-file",
                    str(env_file),
                    "--provision-bin",
                    str(provision_bin),
                    "--generate-rule-key",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(rerun.returncode, 0)

    def test_compose_up_rejects_placeholder_digests(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            secrets_dir = tmp_path / "secrets"
            secrets_dir.mkdir(mode=0o700)
            for name in [
                "db_password",
                "postgres_dsn",
                "server_cert.pem",
                "server_key.pem",
                "node_client_ca.pem",
                "node_tokens",
                "worker.token",
                "worker-client-cert.pem",
                "worker-client-key.pem",
                "updater.token",
                "updater-client-cert.pem",
                "updater-client-key.pem",
                "bundle-signing-public-key.pem",
            ]:
                p = secrets_dir / name
                p.write_text("fixture\n", encoding="utf-8")
                p.chmod(0o600)

            env_file = tmp_path / "production.env"
            env_file.write_text(
                (ROOT / "deploy" / "production.env.example").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            proc = subprocess.run(
                [
                    "bash",
                    str(ROOT / "scripts" / "deploy" / "compose-up.sh"),
                    "--env-file",
                    str(env_file),
                    "--secrets-dir",
                    str(secrets_dir),
                    "--check-only",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("占位", proc.stderr)

    def test_docker_quickstart_rejects_missing_or_placeholder_env(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            missing = subprocess.run(
                [
                    "bash",
                    str(ROOT / "scripts" / "deploy" / "docker-quickstart.sh"),
                    "--env-file",
                    str(tmp_path / "missing.env"),
                    "--check-only",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(missing.returncode, 0)
            self.assertIn("找不到环境文件", missing.stderr)

            env_file = tmp_path / "production.env"
            env_file.write_text(
                (ROOT / "deploy" / "production.env.example").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            placeholder = subprocess.run(
                [
                    "bash",
                    str(ROOT / "scripts" / "deploy" / "docker-quickstart.sh"),
                    "--env-file",
                    str(env_file),
                    "--check-only",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(placeholder.returncode, 0)
            self.assertIn("占位", placeholder.stderr)


if __name__ == "__main__":
    unittest.main()
