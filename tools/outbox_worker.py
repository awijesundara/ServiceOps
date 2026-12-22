"""Durable integration outbox worker."""
import signal
import time
import app as core
from serviceops_core.worker_cycle import WorkerCycle

from app import (
    create_app, db, process_client_email_inbox, process_contract_alerts,
    process_client_escalation_policies, process_data_retention_purge,
    process_discovery_schedule, process_google_chat_pubsub_schedule,
    process_kpi_snapshot_schedule,
    process_integration_sync_jobs,
    process_ldap_sync_schedule, process_outbox,
    process_performance_sample_schedule, process_rt_import_jobs,
    process_sla_breaches, process_update_check_schedule,
    process_workflow_jobs, process_workflow_schedules, purge_expired_rows,
)

running = True
_listener = None


def wait_for_work(seconds):
    """Sleep until an outbox event is queued (PostgreSQL NOTIFY on
    serviceops_outbox, see serviceops_core/realtime.py) or `seconds` pass.
    Emails, Teams/Chat messages, webhooks and push notifications go out
    within moments of being queued instead of on the next timed pass. Any
    other database, or a lost listener, falls back to a plain sleep."""
    global _listener
    if db.engine.dialect.name != "postgresql":
        time.sleep(seconds)
        return
    try:
        if _listener is None or _listener.closed:
            import psycopg
            dsn = db.engine.url.set(drivername="postgresql").render_as_string(hide_password=False)
            _listener = psycopg.connect(dsn, autocommit=True)
            _listener.execute("LISTEN serviceops_outbox")
        for _ in _listener.notifies(timeout=seconds, stop_after=1):
            break
    except Exception:
        core.current_app.logger.warning("Outbox wake-up listener unavailable; using timed checks", exc_info=True)
        try:
            if _listener is not None:
                _listener.close()
        except Exception:
            pass
        _listener = None
        time.sleep(seconds)


def stop(_signum, _frame):
    global running
    running = False


def main():
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    app = create_app()
    cycle = WorkerCycle()
    jobs = (
        process_sla_breaches, process_workflow_schedules, process_workflow_jobs,
        process_outbox, process_ldap_sync_schedule, process_kpi_snapshot_schedule,
        process_rt_import_jobs, process_discovery_schedule, process_integration_sync_jobs,
        process_client_escalation_policies, process_client_email_inbox,
        process_data_retention_purge, process_google_chat_pubsub_schedule,
        process_contract_alerts, purge_expired_rows,
        process_performance_sample_schedule, process_update_check_schedule,
    )
    with app.app_context():
        while running:
            processed = 0
            try:
                processed = cycle.run(jobs, core, app.logger, lambda: running)
                cycle.try_publish(core)
            except Exception:
                db.session.rollback()
                app.logger.exception("Could not finish worker cycle")
            finally:
                db.session.remove()
            if running and not processed:
                wait_for_work(10)


if __name__ == "__main__":
    main()
