"""Unit tests for Taiwan PII and developer secret recognizers."""

from __future__ import annotations

import pytest

from server.recognizers import (
    ApiKeyRecognizer,
    EnvSecretRecognizer,
    PrivateKeyRecognizer,
    TwArcRecognizer,
    TwNationalIdRecognizer,
    TwPhoneRecognizer,
    TwUbnRecognizer,
    validate_tw_arc,
    validate_tw_national_id,
    validate_tw_ubn,
)


class TestTwNationalId:
    @pytest.mark.parametrize(
        "value",
        [
            "A123456789",  # classic valid sample
            "F131104093",  # valid male
            "B200000013",  # valid female (B=11: 1+9+16+1+3=30)
            "a123456789",  # lowercase should validate without KeyError
        ],
    )
    def test_valid_checksums(self, value: str) -> None:
        assert validate_tw_national_id(value) is True

    @pytest.mark.parametrize(
        "value",
        [
            "A123456780",  # wrong check digit
            "B234567897",  # wrong check digit
            "A323456789",  # invalid gender digit (3)
            "A800000014",  # ARC, not National ID
            "A12345678",   # too short
            "1234567890",  # no leading letter
            "AB12345678",  # two letters
        ],
    )
    def test_invalid_checksums(self, value: str) -> None:
        assert validate_tw_national_id(value) is False

    def test_recognizer_detects_adjacent_to_cjk(self) -> None:
        rec = TwNationalIdRecognizer("zh")
        text = "我的身分證字號A123456789請協助查詢"
        res = rec.analyze(text, entities=["TW_NATIONAL_ID"])
        assert len(res) == 1
        assert text[res[0].start : res[0].end] == "A123456789"
        assert res[0].score >= 0.85

    def test_recognizer_rejects_bad_checksum_and_hex_hash(self) -> None:
        rec = TwNationalIdRecognizer("zh")
        text = "commit a1b2c3d4e5f6 fixed B234567897 and A123456780"
        res = rec.analyze(text, entities=["TW_NATIONAL_ID"])
        assert [r for r in res if r.score > 0] == []


class TestTwArc:
    @pytest.mark.parametrize(
        "value",
        [
            "A800000014",  # new-style ARC (male, official NIA example)
            "A900000016",  # new-style ARC (female)
            "AC01234567",  # old-style ARC
            "a800000014",  # lowercase new-style ARC
        ],
    )
    def test_valid_arc_checksums(self, value: str) -> None:
        assert validate_tw_arc(value) is True

    @pytest.mark.parametrize(
        "value",
        [
            "A800000015",  # bad check digit
            "AC01234568",  # bad check digit (old-style)
            "AE01234567",  # invalid 2nd letter E
            "A123456789",  # National ID, not ARC
        ],
    )
    def test_invalid_arc_checksums(self, value: str) -> None:
        assert validate_tw_arc(value) is False

    def test_recognizer_new_and_old_arc(self) -> None:
        rec = TwArcRecognizer("zh")
        text = "新式居留證 A800000014 與舊式居留證 AC01234567，無效 A800000015"
        res = [r for r in rec.analyze(text, entities=["TW_ARC"]) if r.score > 0]
        matched = [text[r.start : r.end] for r in sorted(res, key=lambda x: x.start)]
        assert matched == ["A800000014", "AC01234567"]

    def test_recognizer_ignores_lowercase_old_arc_collision(self) -> None:
        rec = TwArcRecognizer("en")
        text = "token ac01234567 should not trigger old-style ARC"
        res = [r for r in rec.analyze(text, entities=["TW_ARC"]) if r.score > 0]
        assert res == []


class TestTwUbn:
    @pytest.mark.parametrize(
        "value",
        [
            "04595257",  # valid UBN (common public example)
            "53212539",  # valid UBN
            "10458575",  # 7th digit == 7 special rule
        ],
    )
    def test_valid_ubn_checksums(self, value: str) -> None:
        assert validate_tw_ubn(value) is True

    @pytest.mark.parametrize(
        "value",
        [
            "04595258",  # invalid checksum
            "12345678",  # invalid checksum
            "1234567",   # 7 digits
            "123456789", # 9 digits
        ],
    )
    def test_invalid_ubn_checksums(self, value: str) -> None:
        assert validate_tw_ubn(value) is False

    def test_ubn_requires_context_for_high_score(self) -> None:
        rec = TwUbnRecognizer("zh")
        with_ctx = rec.analyze("公司統編 04595257 請開三聯式發票", entities=["TW_UBN"])
        assert len(with_ctx) == 1
        assert with_ctx[0].score >= 0.8

        without_ctx = rec.analyze("訂單編號 04595257 已出貨", entities=["TW_UBN"])
        assert len(without_ctx) == 1
        assert without_ctx[0].score < 0.4

    def test_ubn_csv_matches_only_ubn_column(self) -> None:
        rec = TwUbnRecognizer("zh")
        csv_text = "姓名,統編,訂單編號\n王小明,04595257,53212539\n"
        res = rec.analyze(csv_text, entities=["TW_UBN"])
        by_val = {csv_text[r.start : r.end]: r.score for r in res}
        assert by_val["04595257"] >= 0.8
        assert by_val["53212539"] < 0.4


class TestTwPhone:
    def test_mobile_formats(self) -> None:
        rec = TwPhoneRecognizer("zh")
        text = "聯絡方式：0912-345-678 或 +886 912 345 678 或手機 0987654321"
        res = [r for r in rec.analyze(text, entities=["PHONE_NUMBER"]) if r.score >= 0.4]
        matched = [text[r.start : r.end] for r in sorted(res, key=lambda x: x.start)]
        assert matched == ["0912-345-678", "+886 912 345 678", "0987654321"]

    def test_landline_formats(self) -> None:
        rec = TwPhoneRecognizer("zh")
        text = "公司市話 (02) 2345-6789、分部 04-2345-6789、海外撥打 +886-2-2345-6789、苗栗 037-123-456"
        res = [r for r in rec.analyze(text, entities=["PHONE_NUMBER"]) if r.score >= 0.4]
        matched = [text[r.start : r.end] for r in sorted(res, key=lambda x: x.start)]
        assert matched == ["(02) 2345-6789", "04-2345-6789", "+886-2-2345-6789", "037-123-456"]

    def test_suppresses_build_and_order_false_positives(self) -> None:
        rec = TwPhoneRecognizer("zh")
        text = "版本 v2.1.337，build 0912345678 已上線，單號 0987654321"
        res = [r for r in rec.analyze(text, entities=["PHONE_NUMBER"]) if r.score >= 0.4]
        assert res == []


class TestSecrets:
    # Synthetic test tokens are concatenated at runtime to avoid triggering GitHub secret scanning.
    @pytest.mark.parametrize(
        "sample",
        [
            "sk-ant" + "-api03-FAKEFAKEFAKEFAKEFAKEFAKEFAKE0000",
            "sk-proj" + "-FAKEopenaiKeyValue0123456789abcdef",
            "AKIA" + "IOSFODNN7EXAMPLE",
            "ghp" + "_FAKEfake0000FAKEfake0000FAKEfake00",
            "sk_test" + "_FAKEstripeKey0123456789",
            "xox" + "b-1234567890-FAKEslackToken",  # split to avoid GitHub secret scanning
            "AIza" + "SyFAKEGoogleApiKeyValue012345678901",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmYWtlIn0.FAKEsignatureValue12345",
        ],
    )
    def test_api_keys_detected(self, sample: str) -> None:
        rec = ApiKeyRecognizer("en")
        res = rec.analyze(f"token={sample}", entities=["API_KEY"])
        assert len(res) == 1
        assert res[0].score >= 0.8

    def test_private_key_block_detected(self) -> None:
        rec = PrivateKeyRecognizer("en")
        pem = (
            "-----BEGIN RSA " + "PRIVATE KEY-----\n"  # split to avoid GitHub secret scanning
            "MIIEowIBAAKCAQEA0FAKEKEYDATAONLY00000000000000\n"
            "-----END RSA " + "PRIVATE KEY-----"
        )
        res = rec.analyze(pem, entities=["PRIVATE_KEY"])
        assert len(res) == 1
        assert res[0].score == 1.0

    def test_env_secret_detects_real_looking_values_and_skips_placeholders(self) -> None:
        rec = EnvSecretRecognizer("en")
        env_text = (
            "DB_PASSWORD=Fake-Pa55w0rd-9911\n"
            "export APP_SECRET=\"x9K2mP7qR4vT8wZ1\"\n"
            "API_KEY=<API_KEY>\n"
            "AUTH_TOKEN=your_token_here\n"
            "PASSWORD_ENABLED=true\n"
            "PORT=8080\n"
        )
        res = rec.analyze(env_text, entities=["ENV_SECRET"])
        matched = [env_text[r.start : r.end] for r in sorted(res, key=lambda x: x.start)]
        assert matched == ["Fake-Pa55w0rd-9911", "x9K2mP7qR4vT8wZ1"]


class TestPrivateKeyTruncation:
    BEGIN_RSA = "-----BEGIN RSA " + "PRIVATE KEY-----"  # split to avoid GitHub secret scanning

    def test_header_without_end_covers_base64_lines_only(self) -> None:
        rec = PrivateKeyRecognizer("en")
        key = self.BEGIN_RSA + "\nMIIEowIBAAKCAQEA0FAKE\nAAAAB3NzaC1yc2EAAAADAQAB"
        text = "before\n" + key + "\ncontact: test@example.com"
        res = rec.analyze(text, entities=["PRIVATE_KEY"])
        assert len(res) == 1
        assert text[res[0].start : res[0].end] == key

    def test_encrypted_pem_headers_are_included(self) -> None:
        rec = PrivateKeyRecognizer("en")
        key = (
            self.BEGIN_RSA
            + "\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0011223344556677\n\nMIIEowIBAAKCAQEA0FAKE"
        )
        res = rec.analyze(key + "\nnext line", entities=["PRIVATE_KEY"])
        assert len(res) == 1
        assert key[res[0].start : res[0].end] == key

    def test_key_body_does_not_absorb_following_text(self) -> None:
        rec = PrivateKeyRecognizer("en")
        body = "MIIEowIBAAKCAQEA0FAKE\nAAAAB3NzaC1yc2EAAAADAQAB"
        text = body + "\nowner a@b.com"
        res = rec.analyze(text, entities=["PRIVATE_KEY"])
        assert len(res) == 1
        assert text[res[0].start : res[0].end] == body

    @pytest.mark.parametrize(
        "body",
        [
            "MIIEogIBAAKCAQEA8W9CV5y96x1GsMQlbFnJ",  # PKCS#1 RSA 2048
            "MIICXQIBAAKBgQDOE6VMM3LeFLhbFcpkBxp2",  # PKCS#1 RSA 1024
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw",  # PKCS#8 RSA
            "MHcCAQEEIKdW+lMr7EBITkAXqI5x0sStafiB",  # SEC1 EC P-256
            "MC4CAQAwBQYDK2VwBCIEILgVbDinfviSoUsM",  # PKCS#8 Ed25519
            "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAE",  # OpenSSH
        ],
    )
    def test_bare_key_body_detected(self, body: str) -> None:
        rec = PrivateKeyRecognizer("en")
        res = rec.analyze(body + "\nAAAA", entities=["PRIVATE_KEY"])
        assert len(res) == 1

    def test_certificate_body_not_detected(self) -> None:
        rec = PrivateKeyRecognizer("en")
        res = rec.analyze("MIIC2DCCAcCgAwIBAgIUaLGRl52vkuJncBl3", entities=["PRIVATE_KEY"])
        assert res == []
