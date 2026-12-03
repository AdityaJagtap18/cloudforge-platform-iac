"""
Shell-free Helm CLI executor enforcing active kube-context binding,
explicit --namespace / --kubeconfig scoping, and JobService PGID execution.
"""

import os
import shutil
import subprocess
import tempfile
import time
from typing import List, Optional, Tuple

from src.integrations.helm.models import (
    HelmCLIResult,
    get_active_kube_context,
    validate_helm_namespace,
)
from src.services.job_service import JobService
from src.utils.errors import ExternalIntegrationError, PreconditionError


class HelmCLIExecutor:
    """Safely invokes `helm` CLI with explicit kubeconfig/context flags (never shell=True)."""

    def __init__(self, job_service: JobService, helm_dir: str, kubeconfig: Optional[str] = None):
        self.job_service = job_service
        self.helm_dir = os.path.abspath(helm_dir)
        self.kubeconfig = kubeconfig

    @staticmethod
    def find_binary() -> Optional[str]:
        return shutil.which("helm")

    def detect_version(self, timeout_seconds: int = 3) -> Tuple[bool, Optional[str], str]:
        helm_bin = self.find_binary()
        if not helm_bin:
            return False, None, "helm binary not installed on PATH"
        try:
            cp = subprocess.run(
                [helm_bin, "version", "--short"],
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                shell=False,
            )
            if cp.returncode == 0:
                ver = cp.stdout.strip()
                return True, ver, f"Helm {ver} ({helm_bin})"
            return False, None, f"helm version failed (exit {cp.returncode}): {(cp.stderr or cp.stdout)[:120]}"
        except Exception as exc:
            return False, None, f"helm version error: {type(exc).__name__}: {exc}"

    def _context_args(
        self,
        namespace: Optional[str] = None,
        expected_context: Optional[str] = None,
        require_cluster_context: bool = False,
    ) -> List[str]:
        args: List[str] = []
        kc_path = os.path.expanduser(self.kubeconfig or os.environ.get("KUBECONFIG", "~/.kube/config"))
        active_ctx = get_active_kube_context(kc_path)
        if require_cluster_context:
            if not active_ctx:
                raise PreconditionError("No active Kubernetes context found; refusing live Helm cluster mutation.")
            if expected_context and active_ctx != expected_context:
                raise PreconditionError(
                    f"Cluster context mismatch: active context is '{active_ctx}', expected '{expected_context}'."
                )
        if os.path.exists(kc_path):
            args.extend(["--kubeconfig", kc_path])
        if expected_context or active_ctx:
            args.extend(["--kube-context", expected_context or active_ctx])
        if namespace:
            args.extend(["--namespace", validate_helm_namespace(namespace)])
        return args

    def run_cli(
        self,
        args: List[str],
        namespace: Optional[str] = None,
        expected_context: Optional[str] = None,
        require_cluster_context: bool = False,
        job_id: Optional[str] = None,
        timeout_seconds: int = 300,
    ) -> HelmCLIResult:
        helm_bin = self.find_binary()
        if not helm_bin:
            raise ExternalIntegrationError("helm executable not found on PATH.")

        ctx_args = self._context_args(
            namespace=namespace,
            expected_context=expected_context,
            require_cluster_context=require_cluster_context,
        )
        cmd = [helm_bin] + list(args) + ctx_args
        t0 = time.perf_counter()

        if job_id:
            try:
                cp = self.job_service.run_monitored_subprocess(
                    job_id=job_id,
                    cmd=cmd,
                    cwd=self.helm_dir,
                    timeout_seconds=timeout_seconds,
                )
            except TimeoutError as exc:
                return HelmCLIResult(cmd, 124, "", str(exc), round(time.perf_counter() - t0, 3), timed_out=True)
            return HelmCLIResult(cmd, cp.returncode, cp.stdout, cp.stderr, round(time.perf_counter() - t0, 3))

        with tempfile.TemporaryFile(mode="w+b") as out_f, tempfile.TemporaryFile(mode="w+b") as err_f:
            try:
                proc = subprocess.Popen(
                    cmd,
                    cwd=self.helm_dir,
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
                return HelmCLIResult(cmd, 124, out_f.read(262_144).decode("utf-8", errors="replace"), f"Timed out after {timeout_seconds}s.", round(time.perf_counter() - t0, 3), timed_out=True)
            out_f.seek(0)
            err_f.seek(0)
            return HelmCLIResult(
                cmd,
                rc,
                out_f.read(524_288).decode("utf-8", errors="replace"),
                err_f.read(262_144).decode("utf-8", errors="replace"),
                round(time.perf_counter() - t0, 3),
            )
