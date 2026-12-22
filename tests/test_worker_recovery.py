"""Delivery checkpoints, shutdown and SQL worker failure isolation."""
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Event
from unittest.mock import Mock

import pytest

import app as core
from app import db, IntegrationConnection, IntegrationDelivery, OutboxEvent, User, now
from serviceops_core.worker_cycle import WorkerCycle, failed_jobs
from tests.test_app import app
from tests.test_architecture_transactions import pg_review


def seed_targets(count=2):
    admin = User.query.filter_by(username="admin").one()
    for index in range(count):
        db.session.add(IntegrationConnection(
            name=f"receiver-{index}", kind="webhook", endpoint=f"https://receiver{index}.invalid/",
            created_by_id=admin.id,
        ))
    row = OutboxEvent(event_type="activity.created", payload_json='{"action":"review"}')
    db.session.add(row)
    db.session.commit()
    return row.id


def test_schedule_isolation_and_recovery(app):
    cycle = WorkerCycle()
    logger = Mock()
    calls = []

    def broken():
        db.session.add(OutboxEvent(event_type="bad", payload_json="{}"))
        db.session.flush()
        raise ValueError("bad input")

    def healthy():
        calls.append(1)
        return 1

    with app.app_context():
        for _ in range(2):
            assert cycle.run((broken, healthy), core, logger) == 1
            cycle.publish(core)
            assert failed_jobs(core) == ["broken"]
        assert calls == [1, 1]
        logger.exception.assert_called_once()
        assert not OutboxEvent.query.filter_by(event_type="bad").count()
        cycle.retry_at.clear()
        recovered = Mock(return_value=0)
        recovered.__name__ = "broken"
        cycle.run((recovered,), core, logger)
        cycle.publish(core)
        assert not failed_jobs(core)


def test_shutdown_checkpoints_destination_and_leaves_backlog_unclaimed(app, monkeypatch):
    running = True
    sent = []

    def send(event, connection):
        nonlocal running
        sent.append(connection.id)
        running = False
        return 204

    with app.app_context():
        first = seed_targets()
        other = OutboxEvent(event_type="audit.created", payload_json="{}")
        db.session.add(other)
        db.session.commit()
        monkeypatch.setattr(core, "deliver_webhook", send)
        assert core.process_outbox(budget_seconds=0) == 0
        assert core.process_outbox(running=lambda: running) == 1
        assert other.state == "Pending"
        assert db.session.get(OutboxEvent, first).state == "Retry"
        core.process_outbox()
        assert len(set(sent)) == len(sent) == 2
        assert db.session.get(OutboxEvent, first).state == "Completed"


def test_postgres_live_claim_and_stale_writer(pg_review, monkeypatch):
    started, resume = Event(), Event()
    calls = []

    def send(event, connection):
        calls.append((connection.id, db.session().in_transaction()))
        if len(calls) == 1:
            started.set()
            assert resume.wait(10)
        return 204

    def dispatch():
        with pg_review.app_context():
            return core.process_outbox()

    monkeypatch.setattr(core, "deliver_webhook", send)
    with pg_review.app_context(), ThreadPoolExecutor(max_workers=1) as pool:
        key = seed_targets(1)
        future = pool.submit(dispatch)
        try:
            assert started.wait(10)
            assert core.process_outbox() == 0
            OutboxEvent.query.filter_by(id=key).update({"available_at": now() - timedelta(seconds=1)})
            db.session.commit()
            assert core.process_outbox() == 1
        finally:
            resume.set()
        with pytest.raises(core.LostOutboxClaim):
            future.result(timeout=10)
        db.session.expire_all()
        assert db.session.get(OutboxEvent, key).state == "Completed"
        assert [x.state for x in IntegrationDelivery.query.filter_by(outbox_event_id=key).order_by(
            IntegrationDelivery.id)] == ["Unknown", "Delivered"]
        assert len(calls) == 2 and not any(active for _, active in calls)


def test_provider_pause_does_not_block_other_destinations(app, monkeypatch):
    cycle = WorkerCycle()
    calls = []

    def send(event, connection):
        calls.append(connection.name)
        if connection.name == "receiver-0":
            raise TimeoutError("offline")
        return 200

    with app.app_context():
        seed_targets()
        for _ in range(3):
            db.session.add(OutboxEvent(event_type="activity.created", payload_json="{}"))
        db.session.commit()
        monkeypatch.setattr(core, "deliver_webhook", send)
        assert cycle.run((core.process_outbox,), core, app.logger) == 4
        assert calls.count("receiver-0") == 3
        assert calls.count("receiver-1") == 4
        assert OutboxEvent.query.filter_by(state="Retry", attempts=0).count() == 1
        assert not db.session.info.get("outbox_claim")
