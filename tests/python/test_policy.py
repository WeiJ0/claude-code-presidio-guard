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


# Mirrors hooks/config.ts buildDefaultConfig().policy: the hook always sends defaultMode.
HOOK_DEFAULT_PAYLOAD = {
    "enabled": True,
    "defaultMode": "mask",
    "scoreThreshold": 0.4,
    "languages": ["en", "zh"],
}

# Split PEM markers at runtime to avoid triggering secret scanners
PEM_BEGIN = "-----BEGIN OPENSSH " + "PRIVATE KEY-----"
PEM_END = "-----END OPENSSH " + "PRIVATE KEY-----"
PEM_BODY = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABlwAAAAdzc2gtcn"


def test_hook_payload_blocks_private_key(service: PresidioService) -> None:
    policy = GuardPolicy.from_dict(dict(HOOK_DEFAULT_PAYLOAD))
    assert policy.effective_mode("PRIVATE_KEY") == "block"
    assert policy.effective_mode("API_KEY") == "mask"
    out = service.scan(f"{PEM_BEGIN}\n{PEM_BODY}\n{PEM_END}", policy=policy)
    assert out["action"] == "block"
    assert out["blockedEntities"] == ["PRIVATE_KEY"]


def test_hook_payload_block_default_mode_still_blocks_everything() -> None:
    policy = GuardPolicy.from_dict({**HOOK_DEFAULT_PAYLOAD, "defaultMode": "block"})
    assert policy.effective_mode("PRIVATE_KEY") == "block"
    assert policy.effective_mode("TW_NATIONAL_ID") == "block"


def test_explicit_entity_override_can_relax_private_key() -> None:
    policy = GuardPolicy.from_dict(
        {**HOOK_DEFAULT_PAYLOAD, "entities": {"PRIVATE_KEY": {"mode": "mask"}}}
    )
    assert policy.effective_mode("PRIVATE_KEY") == "mask"


@pytest.mark.parametrize(
    "text",
    [
        pytest.param(f"{PEM_BEGIN}\n", id="header-only"),
        pytest.param(f"{PEM_BEGIN}\n{PEM_BODY}\nNhAAAAAwEAAQAAAYEAvz8x9r2Lq", id="head-n-3"),
        pytest.param(f"some log line\n{PEM_BEGIN}\n{PEM_BODY}", id="header-mid-text"),
        pytest.param(f"{PEM_BODY}\nNhAAAAAwEAAQAAAYEAvz8x9r2Lq", id="body-without-header"),
    ],
)
def test_hook_payload_blocks_truncated_private_key(service: PresidioService, text: str) -> None:
    out = service.scan(text, policy=GuardPolicy.from_dict(dict(HOOK_DEFAULT_PAYLOAD)))
    assert out["action"] == "block"
    assert out["blockedEntities"] == ["PRIVATE_KEY"]


def test_key_body_next_to_other_pii_still_blocks(service: PresidioService) -> None:
    # Regression: the body match used to run across lines into the email, lose the overlap
    # to EMAIL_ADDRESS (score 1.0) and let the key body through as plain text.
    text = "MIIEowIBAAKCAQEA0FAKEKEYDATAONLYDONOTUSE000000000000000000000000\nowner a@b.com\n"
    out = service.scan(text, policy=GuardPolicy.from_dict(dict(HOOK_DEFAULT_PAYLOAD)))
    assert out["action"] == "block"
    assert "PRIVATE_KEY" in out["blockedEntities"]


def test_block_entity_wins_even_when_overlapped_by_higher_score(service: PresidioService) -> None:
    text = f"{PEM_BEGIN}\n{PEM_BODY}\ntoken sk-ant-api03-" + "FAKEFAKEFAKEFAKEFAKEFAKE0000\n"
    out = service.scan(text, policy=GuardPolicy.from_dict(dict(HOOK_DEFAULT_PAYLOAD)))
    assert out["action"] == "block"
    assert "PRIVATE_KEY" in out["blockedEntities"]


def test_truncated_pem_is_not_released_by_allowlist_regex(service: PresidioService) -> None:
    policy = GuardPolicy.from_dict(
        {**HOOK_DEFAULT_PAYLOAD, "allowlist": {"regexes": [r"@example\.com$"]}}
    )
    text = f"{PEM_BEGIN}\n{PEM_BODY}\ncontact: test@example.com"
    out = service.scan(text, policy=policy)
    assert out["action"] == "block"
    assert out["blockedEntities"] == ["PRIVATE_KEY"]


RSA_BEGIN = "-----BEGIN RSA " + "PRIVATE KEY-----"
RSA_END = "-----END RSA " + "PRIVATE KEY-----"
RSA_BODY = "MIIEowIBAAKCAQEA0FAKEKEYDATAONLYDONOTUSE000000000000000000000000"


def test_allowlist_regex_on_text_inside_pem_block_does_not_release_key(service: PresidioService) -> None:
    # Regression: the BEGIN...END match used to span the interleaved note line, and the
    # allowlist regex matched that line, releasing the whole key.
    policy = GuardPolicy.from_dict(
        {**HOOK_DEFAULT_PAYLOAD, "allowlist": {"regexes": [r"test@example\.com"]}}
    )
    text = f"{RSA_BEGIN}\n{RSA_BODY}\nnote test@example.com\n{RSA_END}\n"
    out = service.scan(text, policy=policy)
    assert out["action"] == "block"
    assert out["blockedEntities"] == ["PRIVATE_KEY"]


def test_allowlist_regexes_never_apply_to_private_key(service: PresidioService) -> None:
    policy = GuardPolicy.from_dict(
        {**HOOK_DEFAULT_PAYLOAD, "allowlist": {"regexes": [r"FAKEKEY", r"^-----BEGIN"]}}
    )
    out = service.scan(f"{RSA_BEGIN}\n{RSA_BODY}\n{RSA_END}", policy=policy)
    assert out["action"] == "block"


def test_pem_tail_without_begin_is_blocked(service: PresidioService) -> None:
    text = "AAAAB3NzaC1yc2EAAAADAQABAAABAQC0FAKE\nZm9vYmFyYmF6cXV4\n" + RSA_END + "\n"
    out = service.scan(text, policy=GuardPolicy.from_dict(dict(HOOK_DEFAULT_PAYLOAD)))
    assert out["action"] == "block"


def test_key_body_glued_to_preceding_text_is_blocked(service: PresidioService) -> None:
    out = service.scan("owner a@b.com" + RSA_BODY, policy=GuardPolicy.from_dict(dict(HOOK_DEFAULT_PAYLOAD)))
    assert out["action"] == "block"


def test_plugin_own_recognizer_source_is_not_flagged_as_private_key(service: PresidioService) -> None:
    from pathlib import Path

    source = (Path(__file__).resolve().parents[2] / "server" / "recognizers.py").read_text(encoding="utf-8")
    out = service.scan(source, policy=GuardPolicy.from_dict(dict(HOOK_DEFAULT_PAYLOAD)))
    assert "PRIVATE_KEY" not in [f["entity"] for f in out["findings"]]
