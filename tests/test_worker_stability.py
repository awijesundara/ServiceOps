"""Recovery guarantees for worker queues, recipients and skipped schedules."""
from tests.test_architecture_transactions import pg_review
from unittest.mock import Mock
from types import SimpleNamespace
import httpx
import app as c
from app import db, User, OutboxEvent, IntegrationDelivery, IntegrationConnection, Tenant
from tests.test_app import app, client, login
from tests.test_worker_recovery import seed_targets
from tests.test_webpush import _subscription_json, _FakeClient, _enable
from serviceops_core.worker_cycle import WorkerCycle, failed_jobs
from serviceops_core import ldap_sync
from serviceops_core.itam import alerts


def test_multi_browser(app, client, monkeypatch):
    _enable(app)
    login(client)
    for i in [1, 2]:
        _, body = _subscription_json()
        body["endpoint"] = body["endpoint"][:-1] + str(i)
        assert client.post("/push/subscriptions", json=body).status_code < 300
    responses = []
    endpoints = []

    class Mixed(_FakeClient):
        def post(self, *a, **k):
            endpoints.append(a[0])
            responses.append([201, 503, 201][len(responses)])
            return SimpleNamespace(status_code=responses[-1])

    monkeypatch.setattr(httpx, "Client", Mixed)
    with app.app_context():
        OutboxEvent.query.delete()
        c.create_notification(User.query.filter_by(username="admin").one().id, "Example", "body")
        db.session.commit()
        c.process_outbox()
        assert responses == [201, 503]
        assert OutboxEvent.query.one().state == "Retry"
        c.process_outbox()
        assert len(responses) == 2
        retry_now()
        c.process_outbox()
        assert endpoints[0] != endpoints[1] == endpoints[2]
        assert OutboxEvent.query.one().state == "Completed"


def retry_now():
    IntegrationDelivery.query.filter_by(state="Failed").update({"retry_at": c.now()})
    OutboxEvent.query.filter_by(state="Retry").update({"available_at": c.now()})
    db.session.commit()


def test_pause_and_failure(app, monkeypatch):
    with app.app_context():
        key = seed_targets()
        event = db.session.get(OutboxEvent, key)
        event.attempts = 4
        event.state = "Retry"
        db.session.commit()
        worker = WorkerCycle()
        a, b = IntegrationConnection.query.order_by(IntegrationConnection.id).all()
        for _ in range(4):
            db.session.add(IntegrationDelivery(outbox_event_id=key, connection_id=b.id, channel=b.kind,
                                               tenant_id=event.tenant_id, state="Failed"))
        db.session.commit()
        for i in range(3):
            worker.providers.record((event.tenant_id, a.kind, a.id), False)
        monkeypatch.setattr(c, "deliver_webhook", Mock(side_effect=TimeoutError("offline")))
        c.process_outbox(worker=worker)
        assert event.state == "Retry"
        assert IntegrationDelivery.query.filter_by(connection_id=b.id, state="Failed").count() == 5
        assert not IntegrationDelivery.query.filter_by(connection_id=a.id).count()
        worker.providers.failures.clear()
        retry_now()
        sent = []
        monkeypatch.setattr(c, "deliver_webhook", lambda event, target: sent.append(target.id) or 204)
        c.process_outbox(worker=worker)
        assert sent == [a.id]
        assert event.state == "Dead"  # only after all destinations are terminal


def test_contract_alert_failure(app, monkeypatch):
    with app.app_context():
        monkeypatch.setattr(c, "_contract_alerts_checked", [None])
        fail = Mock(side_effect=RuntimeError("temporary"))
        monkeypatch.setattr(alerts, "send_contract_alerts", fail)
        worker = WorkerCycle()
        for i in range(2):
            worker.run((c.process_contract_alerts,), c, app.logger)
            worker.publish(c)
        assert fail.call_count == 1
        assert failed_jobs(c) == ["process_contract_alerts"]
        assert "last_success" not in worker.status["process_contract_alerts"]
        worker.retry_at.clear()
        monkeypatch.setattr(alerts, "send_contract_alerts", lambda: 0)
        worker.run([c.process_contract_alerts], c, app.logger)
        worker.publish(c)
        assert not failed_jobs(c)
        last = worker.status["process_contract_alerts"]["last_success"]
        worker.run([c.process_contract_alerts], c, app.logger)
        assert worker.status["process_contract_alerts"]["last_success"] == last


def test_scheduling(app, monkeypatch):
    with app.app_context():
        for i in range(54):
            db.session.add(Tenant(slug=f"tenant-{i}", name=f"T{i}"))
        db.session.commit()
        monkeypatch.setattr(c, "setting_bool", lambda *a: True)
        monkeypatch.setattr(ldap_sync, "sync_directory", lambda *a, **k: {})
        monkeypatch.setattr(c, "capture_kpi_snapshots", lambda *a: None)
        for task in (c.process_ldap_sync_schedule, c.process_kpi_snapshot_schedule):
            results = [task() for i in range(3)]
            assert results == [50, 5, 0]


def test_budget(app, monkeypatch):
    with app.app_context():
        seed_targets(5)
        elapsed = [0]

        def send(*a):
            elapsed[0] += 9
            return 204

        monkeypatch.setattr(c, "time_module", SimpleNamespace(monotonic=lambda: elapsed[0]))
        monkeypatch.setattr(c, "deliver_webhook", send)
        c.process_outbox(budget_seconds=15)
        assert elapsed[0] == 18  # a send already in progress may finish
        assert OutboxEvent.query.one().state == "Retry"
        c.process_outbox(budget_seconds=15)
        c.process_outbox(budget_seconds=15)
        assert elapsed[0] == 45
        assert OutboxEvent.query.one().state == "Completed"
        assert len({row.connection_id for row in IntegrationDelivery.query.all()}) == 5


def test_apns(app, monkeypatch):
    from serviceops_models import MobilePushDevice

    with app.app_context():
        user = User.query.filter_by(username="admin").one()
        for token in ("one", "two"):
            db.session.add(
                MobilePushDevice(
                    device_id=token,
                    token_encrypted=c.settings_cipher().encrypt(token.encode()).decode(),
                    token_hash=token,
                    app_version="1",
                    app_build="1",
                    device_model="test",
                    user_id=user.id,
                )
            )
        c.create_notification(user.id, "Apple", "text")
        db.session.commit()
        monkeypatch.setattr(c, "setting_bool", lambda key, *a: key == "APNS_ENABLED")
        monkeypatch.setattr(c, "_apns_authorization_token", lambda: "test")
        monkeypatch.setattr(c, "setting_value", lambda k, *a: "test" if k == "APNS_BUNDLE_ID" else "")
        sent = []

        class FakeApple(_FakeClient):
            def post(self, url, **kwargs):
                sent.append(url.split("/")[-1])
                return SimpleNamespace(
                    status_code=503 if len(sent) == 2 else 200, json=lambda: {"reason": "Unavailable"}
                )

        monkeypatch.setattr(httpx, "Client", FakeApple)
        c.process_outbox()
        event = OutboxEvent.query.one()
        assert event.state == "Retry"
        retry_now()
        c.process_outbox()
        assert sent == ["one", "two", "two"]
        assert event.state == "Completed"


def test_discovery(app, monkeypatch):
    from serviceops_core import network_discovery

    with app.app_context():
        admin = User.query.filter_by(username="admin").one()
        for i in range(51):
            db.session.add(
                c.DiscoveryTarget(
                    name=f"example{i}",
                    address=f"example{i}.invalid",
                    created_by_id=admin.id,
                    schedule_enabled=True,
                    last_run_at=c.now() if i < 50 else None,
                )
            )
        db.session.commit()
        probe = Mock(return_value=None)
        monkeypatch.setattr(network_discovery, "probe_host", probe)
        assert [c.process_discovery_schedule() for _ in range(3)] == [1, 0, 0]
        assert probe.call_args.args[0] == "example50.invalid"


def test_mailbox(app, monkeypatch):
    from tests.test_app import _FakeIMAPConnection
    from email.message import EmailMessage

    with app.app_context():
        mailbox = c.ClientMailbox(
            name="Example", imap_host="imap.invalid", created_by_id=User.query.filter_by(username="admin").one().id
        )
        db.session.add(mailbox)
        db.session.commit()
        raws = []
        for i in range(51):
            mail = EmailMessage()
            mail["From"] = f"example{i}@{'gmail.com' if i < 50 else 'realcompany.test'}"
            mail["Subject"] = f"Case {i}"
            mail.set_content("Please help")
            raws.append(mail.as_bytes())
        fake = _FakeIMAPConnection(raws)
        factory = Mock(return_value=fake)
        monkeypatch.setattr(c.imaplib, "IMAP4_SSL", factory)
        assert c._poll_client_mailbox(mailbox) == 0
        assert mailbox.last_poll_status == "partial"
        assert not fake.stored_flags
        assert c._poll_client_mailbox(mailbox) == 1
        assert factory.call_args.kwargs["timeout"] == 15
        assert list(fake.stored_flags) == [b"51"]
        assert mailbox.last_poll_status == "partial"
        assert c.ClientTicket.query.count() == 1
        assert len(c.json.loads(mailbox.poll_progress_json)["deferred"]) == 50
        fake._raw_messages = {}
        fake.response = lambda code: (code, [b"2"])
        assert c._poll_client_mailbox(mailbox) == 0
        assert mailbox.last_poll_status == "ok"
        assert not c.json.loads(mailbox.poll_progress_json)["deferred"]


def test_worker_reporting(app, monkeypatch):
    with app.app_context():
        cycle = WorkerCycle()
        after = []

        def first():
            return 0

        def second():
            after.append(1)

        monkeypatch.setattr(cycle, "publish", Mock(side_effect=RuntimeError("status write failed")))
        cycle.run([first, second], c, app.logger)
        assert after == [1]
        assert db.session.get(c.PlatformSetting, "WORKER_LAST_HEARTBEAT") is None


def test_interleaved_workflow(app, monkeypatch):
    verify_wait(app, monkeypatch)


def test_interleaved_workflow_postgres(pg_review, monkeypatch):
    verify_wait(pg_review, monkeypatch)


def verify_wait(app, monkeypatch):
    with app.app_context():
        admin = User.query.filter_by(username="admin").one()
        c.deploy_workflow_package(
            admin.id,
            {
                "schema_version": 1,
                "workflows": [
                    {
                        "key": "manual-wait-test",
                        "name": "Manual wait test",
                        "event": "ticket.manual",
                        "rate_limit_per_minute": 10,
                        "conditions": [{"field": "kind", "operator": "equals", "value": "incident"}],
                        "actions": [
                            {"type": "wait", "minutes": 60},
                            {"type": "add_history", "event": "After durable wait", "details": "Second action."},
                        ],
                    }
                ],
            },
        )
        for index in range(2):
            ticket = c.Ticket(
                number=f"INC009900{index}",
                kind="incident",
                title="Wait test",
                description="Durable workflow wait.",
                requester_id=admin.id,
            )
            db.session.add(ticket)
            db.session.flush()
            c.queue_workflow_event(
                "ticket.manual",
                "ticket",
                ticket.id,
                {"number": ticket.number, "kind": "incident", "state": "New", "triggered_by": "admin"},
                1,
            )
        db.session.commit()
        real = db.session.commit
        observed = []

        def interleave():
            real()
            if not observed:
                observed.append("entered")
                with app.app_context():
                    c.process_workflow_jobs()
                    last = c.WorkflowJob.query.order_by(c.WorkflowJob.id.desc()).first()
                    observed.append(last.state)

        monkeypatch.setattr(db.session, "commit", interleave)
        c.process_workflow_jobs()
        last = c.WorkflowJob.query.order_by(c.WorkflowJob.id.desc()).first()
        assert observed == ["entered", "Waiting"]
        assert last.state == "Waiting"
        assert c.align_tz(last.available_at, c.now()) > c.now() + c.timedelta(minutes=59)
        last.available_at = c.now() - c.timedelta(seconds=1)
        db.session.commit()
        c.process_workflow_jobs()
        assert last.state == "Waiting"
        assert c.align_tz(last.available_at, c.now()) > c.now() + c.timedelta(minutes=59)


def test_broken_payload(app):
    with app.app_context():
        event = db.session.get(OutboxEvent, seed_targets(1))
        event.payload_json = "{"
        db.session.commit()
        valid = OutboxEvent(event_type="audit.created", payload_json="{}")
        db.session.add(valid)
        db.session.commit()
        assert c.process_outbox() == 2
        assert valid.state == "Completed"
        assert event.state == "Dead" and event.attempts == 1
        assert "{" not in event.last_error
        assert c.process_outbox() == 0


def test_wrong_recipient_type_is_quarantined(app):
    with app.app_context():
        event = OutboxEvent(event_type="notification.created", payload_json='{"user_id": ["broken"]}')
        db.session.add(event)
        db.session.commit()
        assert c.process_outbox() == 1
        assert event.state == "Dead"
        assert "broken" not in event.last_error


def test_legacy_successful_channel_is_not_replayed(app, monkeypatch):
    from serviceops_models import MobilePushDevice

    with app.app_context():
        user = User.query.filter_by(username="admin").one()
        db.session.add(MobilePushDevice(
            device_id="old", token_encrypted=c.settings_cipher().encrypt(b"old").decode(),
            token_hash="old", app_version="1", app_build="1", device_model="test", user_id=user.id,
        ))
        c.create_notification(user.id, "Test", "Message")
        event = OutboxEvent.query.filter_by(event_type="notification.created").one()
        db.session.add(IntegrationDelivery(
            outbox_event_id=event.id, channel="apns", state="Delivered", tenant_id=event.tenant_id,
        ))
        db.session.commit()
        monkeypatch.setattr(c, "setting_bool", lambda key, *a: key == "APNS_ENABLED")
        send = Mock()
        monkeypatch.setattr(c, "deliver_mobile_push", send)
        c.process_outbox()
        assert event.state == "Completed"
        send.assert_not_called()


def test_retry_with_unregistered_device(app, monkeypatch):
    from serviceops_models import MobilePushDevice

    with app.app_context():
        user = User.query.filter_by(username="admin").one()
        device = MobilePushDevice(
            device_id="removed", token_encrypted=c.settings_cipher().encrypt(b"removed").decode(),
            token_hash="removed", app_version="1", app_build="1", device_model="test", user_id=user.id,
        )
        db.session.add(device)
        c.create_notification(user.id, "Test", "Message")
        db.session.commit()
        monkeypatch.setattr(c, "setting_bool", lambda key, *a: key == "APNS_ENABLED")
        send = Mock(side_effect=TimeoutError())
        monkeypatch.setattr(c, "deliver_mobile_push", send)
        c.process_outbox()
        device.enabled = False
        db.session.commit()
        retry_now()
        c.process_outbox()
        assert OutboxEvent.query.one().state == "Completed"
        send.assert_called_once()
