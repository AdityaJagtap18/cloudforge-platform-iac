"""
Controlled, shell-free Terraform CLI executor using JobService process-group isolation
and restrictive 0700/0600 plan storage outside the source repository.
"""

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import time
from typing import Dict, List, Optional, Tuple

from src.integrations.terraform.models import TerraformCLIResult, validate_workspace_name
from src.services.job_service import JobService
from src.services.persistence import CloudForgeStore
from src.utils.errors import ExternalIntegrationError, PreconditionError, ValidationError


class TerraformCLIExecutor:
    """Safely invokes `terraform` binary via explicit argument lists (shell=False)."""

    def __init__(self, store: CloudForgeStore, job_service: JobService, terraform_dir: str):
        self.store = store
        self.job_service = job_service
        self.terraform_dir = os.path.abspath(terraform_dir)
        self.workspaces_root = os.path.join(self.store.data_dir, "tf_workspaces")
        os.makedirs(self.workspaces_root, mode=0o700, exist_ok=True)
        try:
            os.chmod(self.workspaces_root, 0o700)
        except OSError:
            pass

    @staticmethod
    def find_binary() -> Optional[str]:
        return shutil.which("terraform")

    def detect_version(self, timeout_seconds: int = 3) -> Tuple[bool, Optional[str], str]:
        tf_bin = self.find_binary()
        if not tf_bin:
            return False, None, "terraform binary not installed on PATH"
        try:
            cp = subprocess.run(
                [tf_bin, "version", "-json"],
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                shell=False,
            )
            if cp.returncode == 0:
                try:
                    ver = json.loads(cp.stdout).get("terraform_version")
                except Exception:
                    ver = cp.stdout.splitlines()[0].strip() if cp.stdout else "unknown"
                return True, ver, f"Terraform {ver} ({tf_bin})"
            return False, None, f"terraform version failed (exit {cp.returncode}): {(cp.stderr or cp.stdout)[:120]}"
        except Exception as exc:
            return False, None, f"terraform version error: {type(exc).__name__}: {exc}"

    def workspace_data_dir(self, workspace: str) -> str:
        ws = validate_workspace_name(workspace)
        ws_dir = os.path.join(self.workspaces_root, ws)
        os.makedirs(ws_dir, mode=0o700, exist_ok=True)
        try:
            os.chmod(ws_dir, 0o700)
        except OSError:
            pass
        return ws_dir

    def _build_env(self, workspace: str) -> Dict[str, str]:
        ws_dir = self.workspace_data_dir(workspace)
        env = dict(os.environ)
        env["TF_IN_AUTOMATION"] = "1"
        env["TF_INPUT"] = "0"
        env["TF_DATA_DIR"] = os.path.join(ws_dir, ".terraform")
        env["TF_WORKSPACE"] = validate_workspace_name(workspace)
        return env

    def run_cli(
        self,
        args: List[str],
        workspace: str,
        job_id: Optional[str] = None,
        timeout_seconds: int = 300,
    ) -> TerraformCLIResult:
        tf_bin = self.find_binary()
        if not tf_bin:
            raise ExternalIntegrationError("terraform executable not found on PATH.")
        if not os.path.isdir(self.terraform_dir):
            raise ValidationError(f"Terraform configuration directory missing: {self.terraform_dir}")

        cmd = [tf_bin] + list(args)
        env = self._build_env(workspace)
        t0 = time.perf_counter()

        if job_id:
            try:
                cp = self.job_service.run_monitored_subprocess(
                    job_id=job_id,
                    cmd=cmd,
                    cwd=self.terraform_dir,
                    env=env,
                    timeout_seconds=timeout_seconds,
                )
            except TimeoutError as exc:
                return TerraformCLIResult(
                    command=cmd,
                    returncode=124,
                    stdout="",
                    stderr=str(exc),
                    duration_seconds=round(time.perf_counter() - t0, 3),
                    timed_out=True,
                )
            return TerraformCLIResult(
                command=cmd,
                returncode=cp.returncode,
                stdout=cp.stdout,
                stderr=cp.stderr,
                duration_seconds=round(time.perf_counter() - t0, 3),
            )

        with tempfile.TemporaryFile(mode="w+b") as out_f, tempfile.TemporaryFile(mode="w+b") as err_f:
            try:
                proc = subprocess.Popen(
                    cmd,
                    cwd=self.terraform_dir,
                    env=env,
                    stdout=out_f,
                    stderr=err_f,
                    shell=False,
                    start_new_session=True,
                )
                rc = proc.wait(timeout=timeout_seconds)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                out_f.seek(0)
                err_f.seek(0)
                return TerraformCLIResult(
                    command=cmd,
                    returncode=124,
                    stdout=out_f.read(262_144).decode("utf-8", errors="replace"),
                    stderr=f"Timed out after {timeout_seconds}s.",
                    duration_seconds=round(time.perf_counter() - t0, 3),
                    timed_out=True,
                )
            out_f.seek(0)
            err_f.seek(0)
            return TerraformCLIResult(
                command=cmd,
                returncode=rc,
                stdout=out_f.read(524_288).decode("utf-8", errors="replace"),
                stderr=err_f.read(262_144).decode("utf-8", errors="replace"),
                duration_seconds=round(time.perf_counter() - t0, 3),
            )

    def secure_plan_path(self, plan_id: str) -> str:
        clean_id = validate_workspace_name(plan_id)
        return os.path.join(self.store.plan_dir, f"{clean_id}.tfplan")

    def purge_expired_plans(self, ttl_seconds: int = 900) -> int:
        cutoff = time.time() - ttl_seconds
        removed = 0
        if os.path.isdir(self.store.plan_dir):
            for fname in os.listdir(self.store.plan_dir):
                if fname.endswith(".tfplan"):
                    fpath = os.path.join(self.store.plan_dir, fname)
                    try:
                        if os.path.getmtime(fpath) < cutoff:
                            os.remove(fpath)
                            removed += 1
                    except OSError:
                        pass
        return removed

    @staticmethod
    def sha256_file(path: str) -> str:
        if not os.path.exists(path):
            raise PreconditionError(f"Expected Terraform plan artifact missing: {os.path.basename(path)}")
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
