"""Policy & PresidioService tests: masking, blocking, thresholds, allowlist, email cleanup."""

from __future__ import annotations

import pytest

from server.config import GuardPolicy
from server.server import PresidioService


@pytest.fixture(scope="module")
def service() -> PresidioService:
    svc = PresidioService(languages=["en", "zh"])
    svc.warmup()
    return svc


def test_mask_taiwan_pii_and_email(service: PresidioService) -> None:
    text = "聯絡身分證 A123456789，手機 0912-345-678，信箱 alice@example.com，公司統編 04595257。"
    out = service.scan(text)
    assert out["action"] == "mask"
    assert "<TW_NATIONAL_ID>" in out["text"]
    assert "<PHONE_NUMBER>" in out["text"]
    assert "<EMAIL_ADDRESS>" in out["text"]
    assert "<TW_UBN>" in out["text"]
    assert "A123456789" not in out["text"]
    assert "0912-345-678" not in out["text"]
    assert "alice@example.com" not in out["text"]
    assert "04595257" not in out["text"]


def test_per_entity_block_mode(service: PresidioService) -> None:
    policy = GuardPolicy.from_dict(
        {
            "defaultMode": "mask",
            "entities": {
                "API_KEY": {"enabled": True, "mode": "block"},
                "TW_NATIONAL_ID": {"enabled": True, "mode": "mask"},
            },
        }
    )
    # Split synthetic token at runtime to avoid triggering GitHub secret scanning
    text = "ID A123456789 and key " + "sk-ant" + "-api03-FAKEFAKEFAKEFAKEFAKEFAKEFAKE0000"
    out = service.scan(text, policy=policy)
    assert out["action"] == "block"
    assert "API_KEY" in out["blockedEntities"]


def test_default_blocks_private_key(service: PresidioService) -> None:
    # Split PEM header at runtime to avoid triggering GitHub secret scanning
    pem = (
        "-----BEGIN OPENSSH " + "PRIVATE KEY-----\n"
        "b3BlbnNzaC1rZXktdjEAAAAAFakeKeyDataOnly000000\n"
        "-----END OPENSSH " + "PRIVATE KEY-----"
    )
    out = service.scan(pem)
    assert out["action"] == "block"
    assert out["blockedEntities"] == ["PRIVATE_KEY"]


def test_allowlist_values_and_regexes(service: PresidioService) -> None:
    policy = GuardPolicy.from_dict(
        {
            "allowlist": {
                "values": ["A123456789", "0912-345-678"],
                "regexes": [r"^127\.0\.0\.1$", r"@example\.test$"],
            }
        }
    )
    text = "測試資料：A123456789、0912-345-678、127.0.0.1、qa@example.test"
    out = service.scan(text, policy=policy)
    assert out["action"] == "allow"
    assert out["findings"] == []
    assert out["text"] == text


def test_env_email_does_not_absorb_key_prefix(service: PresidioService) -> None:
    text = "MAIL_FROM=noreply@example.org\nDB_PASSWORD=Fake-Pa55w0rd-9911\n"
    out = service.scan(text)
    assert out["action"] == "mask"
    assert "MAIL_FROM=<EMAIL_ADDRESS>" in out["text"]
    assert "DB_PASSWORD=<ENV_SECRET>" in out["text"]


def test_custom_placeholder_and_threshold(service: PresidioService) -> None:
    policy = GuardPolicy.from_dict(
        {
            "entities": {
                "TW_NATIONAL_ID": {
                    "enabled": True,
                    "mode": "mask",
                    "placeholder": "[REDACTED_TW_ID]",
                },
                "PHONE_NUMBER": {
                    "enabled": True,
                    "mode": "mask",
                    "threshold": 0.95,  # higher than 0.85 formatted mobile score -> skip
                },
            }
        }
    )
    text = "ID A123456789 and phone 0912-345-678"
    out = service.scan(text, policy=policy)
    assert out["action"] == "mask"
    assert "[REDACTED_TW_ID]" in out["text"]
    assert "0912-345-678" in out["text"]


def test_disabled_policy_passes_through(service: PresidioService) -> None:
    policy = GuardPolicy.from_dict({"enabled": False})
    text = "A123456789"
    out = service.scan(text, policy=policy)
    assert out["action"] == "allow"
    assert out["text"] == text
