"""
Standalone & guarded-singleton Prometheus /metrics HTTP exporter reading live
CloudForge SQLite WAL state using a threaded WSGI server.
Runnable independently via: python -m src.services.metrics_exporter
"""

from datetime import datetime
import json
import logging
import os
from socketserver import ThreadingMixIn
import threading
import time
from typing import Any, Dict, Optional, Set, Tuple
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

from prometheus_client import CollectorRegistry, make_wsgi_app
from prometheus_client.core import CounterMetricFamily, GaugeMetricFamily

from src.services.persistence import CloudForgeStore
from src.utils.errors import ExternalIntegrationError, ValidationError


logger = logging.getLogger("cloudforge.metrics")


def _iso_to_epoch(ts: Optional[str]) -> Optional[float]:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
    except Exception:
        return None


class _ThreadedWSGIServer(ThreadingMixIn, WSGIServer):
    """Multi-threaded WSGI HTTP server so slow or concurrent Prometheus scrapes do not block."""

    daemon_threads = True
    allow_reuse_address = True


class _QuietWSGIHandler(WSGIRequestHandler):
    """Route access logs cleanly via Python logger without printing noisy stdout/stderr stacks."""

    def log_message(self, format: str, *args: Any) -> None:
        logger.debug("metrics_http %s", format % args)


class CloudForgeSQLiteCollector:
    """Custom prometheus_client collector querying SQLite WAL live on every scrape without blocking UI."""

    def __init__(self, store: CloudForgeStore, reaper: Optional[Any] = None):
        self.store = store
        self.reaper = reaper

    def collect(self):
        now = time.time()
        app_healthy = 1.0
        lease_row = None
        sample = None
        clusters = []
        jobs = []
        integrations = []

        try:
            with self.store.connect() as conn:
                lease_row = conn.execute(
                    "SELECT COUNT(*) AS c, MIN(expires_at) AS min_exp FROM vault_leases WHERE status = 'ACTIVE' AND expires_at > ?",
                    (now,),
                ).fetchone()
                sample = conn.execute("SELECT * FROM metric_samples ORDER BY rowid DESC LIMIT 1").fetchone()
                clusters = conn.execute(
                    "SELECT environment, nodes_snapshot_json FROM kubernetes_clusters WHERE status != 'NOT_DEPLOYED'"
                ).fetchall()
                jobs = conn.execute(
                    "SELECT job_type, status, queued_at, started_at, created_at, finished_at, lease_expires_at, recovery_attempts "
                    "FROM background_jobs"
                ).fetchall()
                integrations = conn.execute(
                    "SELECT name, health_state FROM integration_health_cache"
                ).fetchall()
        except Exception as exc:
            app_healthy = 0.0
            logger.error("Metrics SQLite collection degraded: %s", type(exc).__name__)

        active_leases = int(lease_row["c"]) if lease_row else 0
        min_ttl = max(0, int(lease_row["min_exp"] - now)) if (lease_row and lease_row["min_exp"]) else 300
        http_total = int(sample["http_requests_total"]) if sample else 0
        p99_s = round(float(sample["p99_latency_ms"]) / 1000.0, 4) if sample else 0.0

        # Canonical ADR-010 platform metrics
        c_http = CounterMetricFamily(
            "http_requests_total",
            "Total number of HTTP requests serviced",
            labels=["job"],
        )
        c_http.add_metric(["cloudforge-microservices"], http_total)
        yield c_http

        g_lat = GaugeMetricFamily(
            "http_request_duration_seconds",
            "HTTP request latency quantiles in seconds",
            labels=["quantile"],
        )
        g_lat.add_metric(["0.99"], p99_s)
        yield g_lat

        g_mem = GaugeMetricFamily(
            "node_memory_utilization_ratio",
            "Ratio of used memory to total memory per worker node",
            labels=["environment", "node"],
        )
        for cl in clusters:
            for n in json.loads(cl["nodes_snapshot_json"] or "[]"):
                g_mem.add_metric([cl["environment"], n["node"]], round(float(n.get("mem_pct", 0.0)) / 100.0, 3))
        yield g_mem

        g_leases = GaugeMetricFamily("vault_secret_lease_count", "Active Vault dynamic secret leases")
        g_leases.add_metric([], active_leases)
        yield g_leases

        g_ttl = GaugeMetricFamily("vault_active_lease_min_ttl_seconds", "Minimum remaining TTL across active Vault leases")
        g_ttl.add_metric([], min_ttl)
        yield g_ttl

        # Phase 1E job, heartbeat, integration availability, reaper & application health metrics (low-cardinality)
        status_counts: Dict[str, int] = {
            "PENDING": 0,
            "RUNNING": 0,
            "SUCCEEDED": 0,
            "FAILED": 0,
            "CANCELLED": 0,
            "INTERRUPTED": 0,
        }
        exec_sum: Dict[str, float] = {}
        exec_cnt: Dict[str, int] = {}
        queue_sum: Dict[str, float] = {}
        queue_cnt: Dict[str, int] = {}
        recovery_total = 0
        healthy_workers = 0
        stale_workers = 0

        for j in jobs:
            st = j["status"]
            status_counts[st] = status_counts.get(st, 0) + 1
            recovery_total += int(j["recovery_attempts"] or 0)
            if st in {"RUNNING", "CANCEL_REQUESTED"}:
                if (j["lease_expires_at"] or 0.0) >= now:
                    healthy_workers += 1
                else:
                    stale_workers += 1

            jtype = j["job_type"]
            q_at = j["queued_at"] or _iso_to_epoch(j["created_at"])
            s_at = j["started_at"] or q_at
            f_at = _iso_to_epoch(j["finished_at"])
            if q_at is not None and s_at is not None and s_at >= q_at:
                queue_sum[jtype] = queue_sum.get(jtype, 0.0) + (s_at - q_at)
                queue_cnt[jtype] = queue_cnt.get(jtype, 0) + 1
            if s_at is not None and f_at is not None and f_at >= s_at:
                exec_sum[jtype] = exec_sum.get(jtype, 0.0) + (f_at - s_at)
                exec_cnt[jtype] = exec_cnt.get(jtype, 0) + 1

        g_jobs_all = GaugeMetricFamily("cloudforge_jobs_all_total", "Total number of background jobs")
        g_jobs_all.add_metric([], float(len(jobs)))
        yield g_jobs_all

        g_jobs_status = GaugeMetricFamily(
            "cloudforge_jobs_total",
            "Count of background jobs partitioned by status",
            labels=["status"],
        )
        for st_label, cnt in sorted(status_counts.items()):
            g_jobs_status.add_metric([st_label], float(cnt))
        yield g_jobs_status

        g_exec_dur = GaugeMetricFamily(
            "cloudforge_job_execution_duration_seconds",
            "Mean execution duration in seconds by job type",
            labels=["job_type"],
        )
        for jt, tot in sorted(exec_sum.items()):
            g_exec_dur.add_metric([jt], round(tot / max(1, exec_cnt[jt]), 4))
        yield g_exec_dur

        g_queue_dur = GaugeMetricFamily(
            "cloudforge_job_queue_duration_seconds",
            "Mean queue wait duration in seconds by job type",
            labels=["job_type"],
        )
        for jt, tot in sorted(queue_sum.items()):
            g_queue_dur.add_metric([jt], round(tot / max(1, queue_cnt[jt]), 4))
        yield g_queue_dur

        c_rec = CounterMetricFamily(
            "cloudforge_job_recovery_attempts_total",
            "Cumulative count of crash recovery attempts across background jobs",
        )
        c_rec.add_metric([], float(recovery_total))
        yield c_rec

        g_hb = GaugeMetricFamily(
            "cloudforge_worker_heartbeat_status",
            "Active running job count by heartbeat freshness",
            labels=["state"],
        )
        g_hb.add_metric(["healthy"], float(healthy_workers))
        g_hb.add_metric(["stale"], float(stale_workers))
        yield g_hb

        g_int = GaugeMetricFamily(
            "cloudforge_integration_available",
            "Cached availability of external integrations (1=AVAILABLE, 0 otherwise)",
            labels=["integration", "health_state"],
        )
        for row in integrations:
            is_avail = 1.0 if row["health_state"] == "AVAILABLE" else 0.0
            g_int.add_metric([row["name"], row["health_state"]], is_avail)
        yield g_int

        if self.reaper is not None:
            rh = self.reaper.get_health()
            g_rh = GaugeMetricFamily("cloudforge_reaper_healthy", "LeaseReaperWorker health (1=healthy, 0=failing)")
            g_rh.add_metric([], 1.0 if rh["healthy"] else 0.0)
            yield g_rh
            g_rf = GaugeMetricFamily(
                "cloudforge_reaper_consecutive_failures",
                "Consecutive failed sweeps recorded by LeaseReaperWorker",
            )
            g_rf.add_metric([], float(rh["consecutive_failures"]))
            yield g_rf

        g_health = GaugeMetricFamily("cloudforge_app_health", "CloudForge SQLite persistence health (1=healthy, 0=degraded)")
        g_health.add_metric([], app_healthy)
        yield g_health


class MetricsExporterServer:
    """Process-guarded threaded WSGI Prometheus exporter preventing duplicate start and reporting port conflicts."""

    _bind_lock = threading.Lock()
    _active_bindings: Set[Tuple[str, int]] = set()

    def __init__(
        self,
        store: CloudForgeStore,
        port: int = 9101,
        host: str = "127.0.0.1",
        reaper: Optional[Any] = None,
    ):
        self.store = store
        self.port = int(port)
        self.host = (host or "127.0.0.1").strip()
        self.reaper = reaper
        self.registry = CollectorRegistry()
        self.registry.register(CloudForgeSQLiteCollector(store, reaper=reaper))
        self._httpd: Optional[_ThreadedWSGIServer] = None
        self._thread: Optional[threading.Thread] = None
        self._bound_key: Optional[Tuple[str, int]] = None

    @property
    def is_running(self) -> bool:
        return self._httpd is not None

    def render_metrics_bytes(self) -> bytes:
        from prometheus_client import generate_latest

        return generate_latest(self.registry)

    def start(self) -> int:
        with self._bind_lock:
            if self._httpd is not None:
                raise ValidationError(
                    f"MetricsExporterServer is already running on {self.host}:{self.port}."
                )
            if self.port != 0 and (self.host, self.port) in self._active_bindings:
                raise ExternalIntegrationError(
                    f"Metrics exporter port conflict: {self.host}:{self.port} is already in use by an active exporter."
                )
            app = make_wsgi_app(self.registry)
            try:
                httpd = make_server(
                    self.host,
                    self.port,
                    app,
                    server_class=_ThreadedWSGIServer,
                    handler_class=_QuietWSGIHandler,
                )
            except OSError as exc:
                raise ExternalIntegrationError(
                    f"Unable to bind Prometheus exporter on {self.host}:{self.port}: {exc}"
                ) from exc

            bound_port = httpd.server_address[1]
            self._httpd = httpd
            self.port = bound_port
            self._bound_key = (self.host, bound_port)
            self._active_bindings.add(self._bound_key)
            self._thread = threading.Thread(
                target=httpd.serve_forever,
                daemon=True,
                name=f"cf-metrics-{bound_port}",
            )
            self._thread.start()
            logger.info("MetricsExporterServer listening on http://%s:%d/metrics", self.host, bound_port)
            return bound_port

    def stop(self) -> None:
        with self._bind_lock:
            if self._httpd is not None:
                try:
                    self._httpd.shutdown()
                    self._httpd.server_close()
                finally:
                    self._httpd = None
                    if self._bound_key is not None:
                        self._active_bindings.discard(self._bound_key)
                        self._bound_key = None
                    if self._thread is not None:
                        self._thread.join(timeout=2.0)
                        self._thread = None


if __name__ == "__main__":
    store = CloudForgeStore()
    port = int(os.environ.get("PROMETHEUS_EXPORTER_PORT", "9101"))
    host = os.environ.get("PROMETHEUS_EXPORTER_HOST", "127.0.0.1")
    srv = MetricsExporterServer(store, port=port, host=host)
    bound_port = srv.start()
    print(f"CloudForge Prometheus exporter listening on http://{host}:{bound_port}/metrics")
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        srv.stop()
