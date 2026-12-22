"""Independent schedules for the SQL and embedded workers."""
from contextvars import ContextVar
import json
import time


_outcome = ContextVar("worker_schedule_outcome", default="success")


def mark_schedule_partial():
    """A job handled a per-item error without aborting its remaining work."""
    _outcome.set("partial")


def mark_schedule_skipped():
    if _outcome.get() != "partial":
        _outcome.set("skipped")


class ProviderBackoff:
    """Worker-local pause after three consecutive failures at a destination."""
    def __init__(self):
        self.failures = {}

    def paused(self, key):
        count, until = self.failures.get(key, (0, 0))
        return count >= 3 and time.monotonic() < until

    def record(self, key, success):
        count, until = self.failures.pop(key, (0, 0))
        if not success:
            current = time.monotonic()
            if len(self.failures) >= 1024:
                self.failures.pop(next(iter(self.failures)))
            self.failures[key] = (count + 1 if current < until else 1, current + 30)


class WorkerCycle:
    def __init__(self):
        self.status = {}
        self.retry_at = {}
        self.providers = ProviderBackoff()
        self.published_at = 0

    def run(self, jobs, core, logger, running=lambda: True):
        processed = 0
        for job in jobs:
            if not running():
                break
            name = job.__name__
            if time.monotonic() < self.retry_at.get(name, 0):
                continue
            status = self.status.setdefault(name, {"failures": 0})
            token = _outcome.set("success")
            try:
                if job is core.process_outbox:
                    count = job(running=running, budget_seconds=15, worker=self)
                else:
                    count = job()
                # Schedules own their writes. Release any read transaction.
                core.db.session.commit()
                if isinstance(count, int) and name not in {
                    "process_performance_sample_schedule", "process_update_check_schedule",
                }:
                    processed += count
                if _outcome.get() == "partial":
                    status.update(failures=status["failures"] + 1, result="partial")
                elif _outcome.get() == "success":
                    status.update(failures=0, last_success=core.now().isoformat(), result="success")
                self.retry_at.pop(name, None)
            except Exception:
                core.db.session.rollback()
                logger.exception("Worker schedule failed: %s", name)
                status["result"] = "failed"
                status["failures"] += 1
                self.retry_at[name] = time.monotonic() + min(300, 5 * 2 ** min(status["failures"], 6))
            finally:
                _outcome.reset(token)
            self.checkpoint(core)
        return processed

    def checkpoint(self, core):
        """Called after a durable delivery checkpoint, between network calls."""
        core.touch_worker_heartbeat()
        if time.monotonic() - self.published_at >= 10:
            self.try_publish(core)

    def try_publish(self, core):
        # Isolate telemetry failures from the dispatcher's live ORM objects.
        try:
            with core.current_app.app_context():
                self.publish(core)
        except Exception:
            core.current_app.logger.exception("Worker health publication failed")
            self.published_at = time.monotonic()

    def publish(self, core):
        for key, value in (
            ("WORKER_JOB_STATUS", json.dumps(self.status, sort_keys=True)),
            ("WORKER_LAST_HEARTBEAT", core.now().isoformat()),
        ):
            row = core.db.session.get(core.PlatformSetting, key)
            if row is None:
                row = core.PlatformSetting(key=key, tenant_id=1, encrypted=False)
                core.db.session.add(row)
            row.value = value
        core.db.session.commit()
        self.published_at = time.monotonic()


def failed_jobs(core):
    row = core.db.session.get(core.PlatformSetting, "WORKER_JOB_STATUS")
    if not row:
        return []
    try:
        return sorted(name for name, status in json.loads(row.value).items() if status["failures"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return ["invalid_job_status"]
