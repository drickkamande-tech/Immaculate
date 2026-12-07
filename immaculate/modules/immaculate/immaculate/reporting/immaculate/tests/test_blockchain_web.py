
import pytest

from immaculate.modules.blockchain_web import (
    normalize_target,
    scan_blockchain_website
)


def test_normalize_target():
    assert normalize_target("example.com") == "https://example.com"


def test_reject_credentials():
    with pytest.raises(ValueError):
        normalize_target("https://user:password@example.com")


def test_reject_unsupported_scheme():
    with pytest.raises(ValueError):
        normalize_target("ftp://example.com")


def test_blockchain_indicators(monkeypatch):
    class FakeResponse:
        url = "https://example.com"
        encoding = "utf-8"
        status_code = 200

        headers = {
            "Content-Type": "text/html"
        }

        def close(self):
            pass

    html = """
    <html>
      <script src="ethers.js"></script>
      <script>
        const rpc = "http://rpc.example.com";
        const contract = "0x1234567890123456789012345678901234567890";
      </script>
      <script src="app.js"></script>
    </html>
    """

    monkeypatch.setattr(
        "immaculate.modules.blockchain_web.fetch_page",
        lambda target: (FakeResponse(), html)
    )

    findings = scan_blockchain_website("https://example.com")

    titles = [item["title"] for item in findings]

    assert "Blockchain wallet integration indicators detected" in titles
    assert "Insecure HTTP blockchain endpoint reference" in titles
    assert "Smart contract address references detected" in titles
