"""Tests for the Darkweb Threat Monitor."""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from src.monitor import DarkwebMonitor, CredentialLeak


def test_extract_iocs():
    m = DarkwebMonitor()
    text = "Suspicious IP: 185.234.72.18 and domain evil-c2.xyz with hash e3b0c44298fc1c149afbf4c8996fb924"
    iocs = m.extract_iocs(text)
    assert "185.234.72.18" in iocs["ips"]
    assert "evil-c2.xyz" in iocs["domains"]
    assert len(iocs["hashes"]) > 0


def test_scan_for_credentials():
    m = DarkwebMonitor()
    text = "user@example.com:password123"
    leaks = m.scan_for_credentials(text)
    assert len(leaks) >= 1
    assert leaks[0].email == "user@example.com"


def test_scan_for_credentials_multiple():
    m = DarkwebMonitor()
    text = "alice@gmail.com:P@ssw0rd\nbob@company.com:Secret123!"
    leaks = m.scan_for_credentials(text)
    assert len(leaks) >= 2


def test_scan_ignores_invalid():
    m = DarkwebMonitor()
    text = "notanemail:password123"
    leaks = m.scan_for_credentials(text)
    assert len(leaks) == 0


def test_scan_text_full():
    m = DarkwebMonitor(domains=["company.com"])
    text = "admin@company.com:Sup3rS3cret! Other text 185.234.72.18"
    result = m.scan_text(text)
    assert result["total_leaks"] >= 1
    assert len(result["iocs"]["ips"]) > 0


def test_watched_domain_filtering():
    m = DarkwebMonitor(domains=["company.com"])
    text = "alice@gmail.com:pass1\nbob@company.com:pass2"
    result = m.scan_text(text)
    # Only company.com should be in watched_domain_leaks
    assert result["total_leaks"] >= 2
    assert result["watched_domain_leaks"] >= 1


def test_high_risk_detection():
    m = DarkwebMonitor()
    text = "admin@company.com:password with context containing admin"
    result = m.scan_text(text)
    assert result["high_risk"] >= 1


def test_credential_post_init():
    leak = CredentialLeak(
        email="test@gmail.com", domain="gmail.com",
        password_hash="", plaintext_password="mypassword",
    )
    assert leak.risk_score == 0.7
    assert len(leak.password_hash) == 16


def test_add_domain():
    m = DarkwebMonitor()
    m.add_domain("mycompany.com")
    assert "mycompany.com" in m.domains


def test_get_stats():
    m = DarkwebMonitor(domains=["test.com"])
    m.scan_text("user@test.com:pass", "test")
    stats = m.get_stats()
    assert stats["total_leaks_detected"] >= 1
    assert "test.com" in stats["watched_domains"]


def test_empty_text():
    m = DarkwebMonitor()
    result = m.scan_text("")
    assert result["total_leaks"] == 0
    assert len(result["iocs"]["ips"]) == 0
