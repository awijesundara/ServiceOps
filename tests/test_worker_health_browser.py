"""Show degraded job health independently of a fresh worker heartbeat."""
import app as core
from serviceops_core.worker_cycle import WorkerCycle
from tests.test_app import app
from tests.test_projects_browser import _axe, _sign_in, pytestmark, server


def test_degraded_worker_card(server):
    from playwright.sync_api import sync_playwright

    application, base = server
    cycle = WorkerCycle()
    with application.app_context():
        cycle.status["process_client_escalation_policies"] = {"failures": 1}
        cycle.publish(core)
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        page = browser.new_page()
        _sign_in(page, base)
        for width in (1440, 390):
            page.set_viewport_size({"width": width, "height": 960})
            assert page.goto(base + "/admin/system-health").ok
            card = page.locator('.stats a[href="#performance"]')
            assert "Degraded" in card.inner_text()
            assert "process_client_escalation_policies" in card.inner_text()
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
            assert not _axe(page)
        browser.close()
