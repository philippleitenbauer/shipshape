import pytest

from app.hub.notify import Notifier


@pytest.fixture(autouse=True, scope="session")
def _no_outbound_notifications():
    """Tests must never reach SMTP servers, Telegram or webhooks."""
    mp = pytest.MonkeyPatch()
    for name in ("send_email", "send_telegram", "send_webhook"):
        mp.setattr(Notifier, name, lambda self, *a, **k: None)
    yield
    mp.undo()
