"""Custom Presidio recognizers for Taiwan PII and common developer secrets.

Supported custom entities:
- TW_NATIONAL_ID: Taiwan National ID (國民身分證統一編號) with official checksum
- TW_ARC: Taiwan Alien Resident Certificate (新式 & 舊式居留證號) with official checksum
- TW_UBN: Taiwan Unified Business Number (統一編號) with MOF 2023 checksum & context check
- PHONE_NUMBER: Taiwan mobile & landline formats (with build/version false-positive suppression)
- API_KEY: Well-known API key / token prefixes & JWTs
- PRIVATE_KEY: PEM private keys with a BEGIN line (whole or truncated), key tails ending in an
  END line, and bare key bodies of RSA (PKCS#1/PKCS#8), EC SEC1 P-256, Ed25519 and OpenSSH keys
- ENV_SECRET: .env / config KEY=value assignments with secret-like names and sufficient entropy
"""

from __future__ import annotations

import math
import re
from typing import List, Optional

from presidio_analyzer import Pattern, PatternRecognizer, RecognizerResult

# Lookarounds instead of \b because Python regex treats CJK characters as \w,
# so "身分證A123456789" has no \b boundary before "A".
BOUNDARY_LEFT = r"(?<![A-Za-z0-9])"
BOUNDARY_RIGHT = r"(?![A-Za-z0-9])"

# Official Ministry of the Interior city/county letter codes
TW_ID_LETTERS: dict[str, int] = {
    "A": 10, "B": 11, "C": 12, "D": 13, "E": 14, "F": 15, "G": 16, "H": 17,
    "I": 34, "J": 18, "K": 19, "L": 20, "M": 21, "N": 22, "O": 35, "P": 23,
    "Q": 24, "R": 25, "S": 26, "T": 27, "U": 28, "V": 29, "W": 32, "X": 30,
    "Y": 31, "Z": 33,
}

TW_ID_WEIGHTS = (1, 9, 8, 7, 6, 5, 4, 3, 2, 1, 1)


def validate_tw_national_id(value: str) -> bool:
    """Validate Taiwan National ID ([A-Z][12]\\d{8}) checksum."""
    text = value.strip().upper()
    if len(text) != 10 or text[0] not in TW_ID_LETTERS:
        return False
    if text[1] not in ("1", "2") or not text[2:].isdigit():
        return False
    code = TW_ID_LETTERS[text[0]]
    digits = [code // 10, code % 10] + [int(c) for c in text[1:]]
    return sum(d * w for d, w in zip(digits, TW_ID_WEIGHTS)) % 10 == 0


def validate_tw_arc(value: str) -> bool:
    """Validate Taiwan ARC: new-style ([A-Z][89]\\d{8}) or old-style ([A-Z][A-D]\\d{8})."""
    text = value.strip().upper()
    if len(text) != 10 or text[0] not in TW_ID_LETTERS or not text[2:].isdigit():
        return False
    code1 = TW_ID_LETTERS[text[0]]
    second = text[1]
    if second in ("8", "9"):
        second_digit = int(second)
    elif second in ("A", "B", "C", "D"):
        second_digit = TW_ID_LETTERS[second] % 10
    else:
        return False
    digits = [code1 // 10, code1 % 10, second_digit] + [int(c) for c in text[2:]]
    return sum(d * w for d, w in zip(digits, TW_ID_WEIGHTS)) % 10 == 0


def validate_tw_ubn(value: str) -> bool:
    """Validate Taiwan Unified Business Number (統一編號, MOF 2023 mod-5 rule)."""
    digits = value.strip()
    if len(digits) != 8 or not digits.isdigit():
        return False
    weights = (1, 2, 1, 2, 1, 2, 4, 1)
    total = 0
    for ch, weight in zip(digits, weights):
        product = int(ch) * weight
        total += product // 10 + product % 10
    return total % 5 == 0 or (digits[6] == "7" and (total + 1) % 5 == 0)


def shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy in bits per character."""
    if not text:
        return 0.0
    length = len(text)
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


class TwNationalIdRecognizer(PatternRecognizer):
    """Taiwan National ID (國民身分證統一編號)."""

    def __init__(self, supported_language: str = "zh") -> None:
        super().__init__(
            supported_entity="TW_NATIONAL_ID",
            supported_language=supported_language,
            name="TwNationalIdRecognizer",
            patterns=[
                Pattern(
                    name="tw_national_id",
                    regex=BOUNDARY_LEFT + r"[A-Z][12]\d{8}" + BOUNDARY_RIGHT,
                    score=0.5,
                )
            ],
            context=["身分證", "身份證", "身分證字號", "證號", "national id"],
        )

    def validate_result(self, pattern_text: str) -> Optional[bool]:
        return validate_tw_national_id(pattern_text)


class TwArcRecognizer(PatternRecognizer):
    """Taiwan Alien Resident Certificate (新式 & 舊式居留證統一證號)."""

    def __init__(self, supported_language: str = "zh") -> None:
        super().__init__(
            supported_entity="TW_ARC",
            supported_language=supported_language,
            name="TwArcRecognizer",
            patterns=[
                Pattern(
                    name="tw_arc_new",
                    regex=BOUNDARY_LEFT + r"[A-Z][89]\d{8}" + BOUNDARY_RIGHT,
                    score=0.5,
                ),
                Pattern(
                    name="tw_arc_old",
                    regex=BOUNDARY_LEFT + r"[A-Z][A-D]\d{8}" + BOUNDARY_RIGHT,
                    score=0.5,
                ),
            ],
            context=["居留證", "統一證號", "外來人口", "arc", "resident"],
        )

    def validate_result(self, pattern_text: str) -> Optional[bool]:
        # Old-style ARC ([A-Z][A-D]\d{8}) can collide with lowercase words/ids like "ab12345678"
        # if Presidio's default IGNORECASE matches lowercase letters. Require uppercase for old-style
        # unless it's clearly a new-style numeric ARC.
        if len(pattern_text) == 10 and pattern_text[1].isalpha():
            if not (pattern_text[0].isupper() and pattern_text[1].isupper()):
                return False
        return validate_tw_arc(pattern_text)


class TwUbnRecognizer(PatternRecognizer):
    """Taiwan Unified Business Number (統一編號).

    8-digit numbers frequently collide with dates (20261207) and order numbers.
    Requires both a valid MOF 2023 checksum AND nearby UBN context (or matching
    CSV column header) to score above the default confidence threshold.
    """

    CONTEXT_RE = re.compile(
        r"(統編|統一編號|營利事業|發票統編|\bubn\b|\bvat\b|tax[_\s-]?id|gui[_\s-]?no)",
        re.IGNORECASE,
    )
    UBN_RE = re.compile(r"(?<!\d)\d{8}(?!\d)")

    def __init__(self, supported_language: str = "zh") -> None:
        super().__init__(
            supported_entity="TW_UBN",
            supported_language=supported_language,
            name="TwUbnRecognizer",
            patterns=[Pattern(name="tw_ubn", regex=self.UBN_RE.pattern, score=0.25)],
        )

    def _csv_column_has_context(self, text: str, match_start: int) -> bool:
        first_nl = text.find("\n")
        if first_nl == -1 or match_start <= first_nl:
            return False
        header_line = text[:first_nl]
        if "," not in header_line or not self.CONTEXT_RE.search(header_line):
            return False
        line_start = text.rfind("\n", 0, match_start) + 1
        prefix_on_line = text[line_start:match_start]
        if "," not in prefix_on_line and "," not in text[line_start : text.find("\n", match_start) if text.find("\n", match_start) != -1 else len(text)]:
            return False
        col_index = prefix_on_line.count(",")
        headers = [h.strip() for h in header_line.split(",")]
        if col_index < len(headers) and self.CONTEXT_RE.search(headers[col_index]):
            return True
        return False

    def analyze(self, text, entities, nlp_artifacts=None, regex_flags=None):
        results: List[RecognizerResult] = []
        for match in self.UBN_RE.finditer(text):
            value = match.group()
            if not validate_tw_ubn(value):
                continue
            window_start = max(0, match.start() - 24)
            before = text[window_start : match.start()]
            # Restrict immediate context check to same line so an unrelated line's keyword doesn't leak
            same_line_before = before.rsplit("\n", 1)[-1]
            has_context = bool(self.CONTEXT_RE.search(same_line_before)) or self._csv_column_has_context(
                text, match.start()
            )
            score = 0.85 if has_context else 0.25
            results.append(
                RecognizerResult(
                    entity_type="TW_UBN",
                    start=match.start(),
                    end=match.end(),
                    score=score,
                )
            )
        return results


class TwPhoneRecognizer(PatternRecognizer):
    """Taiwan mobile and landline phone recognizer with false-positive filtering.

    Handles:
    - Mobile: 0912-345-678, 0912 345 678, 0912345678, +886-912-345-678, +886 912 345 678
    - Landline: 02-2345-6789, (02) 2345-6789, 02-23456789, 04-2345-6789,
                037-123-456, (049) 234-5678, +886-2-2345-6789
    Suppresses plain 10-digit numbers preceded by technical prefixes like "build", "rev", "commit", "order".
    """

    MOBILE_FORMATTED_RE = re.compile(
        r"(?<!\d)(?:\+886[-\s]?9\d{2}[-\s]?\d{3}[-\s]?\d{3}|09\d{2}[-\s]\d{3}[-\s]\d{3})(?!\d)"
    )
    MOBILE_PLAIN_RE = re.compile(r"(?<!\d)09\d{8}(?!\d)")
    # Area codes: 2-digit (02-08) + 7-8 digits, or 3-digit (037, 049, 082, 089) + 6-7 digits
    LANDLINE_RE = re.compile(
        r"(?<![\d.\-])(?:"
        r"\+886[-\s]?[2-8][-\s]\d{3,4}[-\s]?\d{4}"
        r"|\(0[2-8]\)[-\s]?\d{3,4}[-\s]?\d{4}"
        r"|0[2-8][-\s]\d{3,4}[-\s]\d{4}"
        r"|0[2-8]-\d{7,8}"
        r"|\((?:037|049|082|089)\)[-\s]?\d{2,3}[-\s]?\d{3,4}"
        r"|(?:037|049|082|089)-\d{2,3}[-\s]?\d{3,4}"
        r"|(?:037|049|082|089)-\d{6,7}"
        r")(?!\d)"
    )
    NEGATIVE_PREFIX_RE = re.compile(
        r"(?:build|version|ver|rev|revision|commit|run|job|issue|pr|order|invoice|ticket|pid|port|hash|sha|serial|tracking|編號|單號|版本)\s*[:=#-]?\s*$",
        re.IGNORECASE,
    )
    POSITIVE_CONTEXT_RE = re.compile(
        r"(?:手機|電話|市話|分機|聯絡|專線|客服|傳真|\btel\b|\bphone\b|\bmobile\b|\bcell\b|\bfax\b)",
        re.IGNORECASE,
    )

    def __init__(self, supported_language: str = "zh") -> None:
        super().__init__(
            supported_entity="PHONE_NUMBER",
            supported_language=supported_language,
            name="TwPhoneRecognizer",
            patterns=[
                Pattern("tw_mobile_formatted", self.MOBILE_FORMATTED_RE.pattern, 0.85),
                Pattern("tw_mobile_plain", self.MOBILE_PLAIN_RE.pattern, 0.7),
                Pattern("tw_landline", self.LANDLINE_RE.pattern, 0.75),
            ],
        )

    def analyze(self, text, entities, nlp_artifacts=None, regex_flags=None):
        results: List[RecognizerResult] = []
        seen_spans: list[tuple[int, int]] = []

        def overlaps(start: int, end: int) -> bool:
            return any(not (end <= s or start >= e) for s, e in seen_spans)

        # 1. Formatted mobile (+886 or hyphen/space separated)
        for m in self.MOBILE_FORMATTED_RE.finditer(text):
            seen_spans.append((m.start(), m.end()))
            results.append(RecognizerResult("PHONE_NUMBER", m.start(), m.end(), 0.85))

        # 2. Plain 10-digit 09xxxxxxxx (check negative technical prefixes)
        for m in self.MOBILE_PLAIN_RE.finditer(text):
            if overlaps(m.start(), m.end()):
                continue
            before = text[max(0, m.start() - 24) : m.start()].rsplit("\n", 1)[-1]
            if self.NEGATIVE_PREFIX_RE.search(before):
                score = 0.2
            elif self.POSITIVE_CONTEXT_RE.search(before):
                score = 0.85
            else:
                score = 0.7
            seen_spans.append((m.start(), m.end()))
            results.append(RecognizerResult("PHONE_NUMBER", m.start(), m.end(), score))

        # 3. Taiwan landlines
        for m in self.LANDLINE_RE.finditer(text):
            if overlaps(m.start(), m.end()):
                continue
            before = text[max(0, m.start() - 24) : m.start()].rsplit("\n", 1)[-1]
            # Avoid matching version-like or date-like tokens preceded by digits/letters
            if m.start() > 0 and text[m.start() - 1].isalnum():
                continue
            score = 0.85 if self.POSITIVE_CONTEXT_RE.search(before) else 0.75
            seen_spans.append((m.start(), m.end()))
            results.append(RecognizerResult("PHONE_NUMBER", m.start(), m.end(), score))

        return results


class ApiKeyRecognizer(PatternRecognizer):
    """Well-known cloud, LLM, VCS, payment, and auth API keys & tokens."""

    PATTERNS = [
        Pattern("anthropic_key", BOUNDARY_LEFT + r"sk-ant-[A-Za-z0-9_\-]{20,}" + BOUNDARY_RIGHT, 0.95),
        Pattern("openai_key", BOUNDARY_LEFT + r"sk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,}" + BOUNDARY_RIGHT, 0.9),
        Pattern("aws_access_key", BOUNDARY_LEFT + r"(?:AKIA|ASIA)[0-9A-Z]{16}" + BOUNDARY_RIGHT, 0.95),
        Pattern("github_token", BOUNDARY_LEFT + r"(?:ghp|gho|ghs|ghu|github_pat)_[A-Za-z0-9_]{20,}" + BOUNDARY_RIGHT, 0.95),
        Pattern("gitlab_token", BOUNDARY_LEFT + r"glpat-[A-Za-z0-9_\-]{20,}" + BOUNDARY_RIGHT, 0.95),
        Pattern("stripe_key", BOUNDARY_LEFT + r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}" + BOUNDARY_RIGHT, 0.95),
        Pattern("slack_token", BOUNDARY_LEFT + r"xox[abprs]-[A-Za-z0-9\-]{10,}" + BOUNDARY_RIGHT, 0.95),
        Pattern("google_api_key", BOUNDARY_LEFT + r"AIza[0-9A-Za-z_\-]{35}" + BOUNDARY_RIGHT, 0.9),
        Pattern("huggingface_token", BOUNDARY_LEFT + r"hf_[A-Za-z0-9]{20,}" + BOUNDARY_RIGHT, 0.9),
        Pattern("npm_token", BOUNDARY_LEFT + r"npm_[A-Za-z0-9]{20,}" + BOUNDARY_RIGHT, 0.9),
        Pattern("pypi_token", BOUNDARY_LEFT + r"pypi-[A-Za-z0-9_\-]{20,}" + BOUNDARY_RIGHT, 0.9),
        Pattern("jwt_token", BOUNDARY_LEFT + r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}" + BOUNDARY_RIGHT, 0.8),
    ]

    def __init__(self, supported_language: str = "zh") -> None:
        super().__init__(
            supported_entity="API_KEY",
            supported_language=supported_language,
            name="ApiKeyRecognizer",
            patterns=self.PATTERNS,
        )


class PrivateKeyRecognizer(PatternRecognizer):
    """PEM-encoded private keys, including truncated blocks and bare key bodies."""

    # Whole lines of base64 only: a match must stop at the first line of ordinary text so it
    # never absorbs neighbouring content (an email that wins the overlap, or text that an
    # allowlist regex happens to match).
    _B64_LINES = r"(?:\r?\n[A-Za-z0-9+/=]+(?=\r?\n|\Z))*"
    _END_LINE = r"-----END [A-Z0-9 ]*PRIVATE KEY-----"
    # Header, optional encryption headers, base64 lines, optional END line. END is optional so
    # truncated output (head -n, partial Read, grep -A) still counts as a key, and nothing but
    # key material may sit between BEGIN and END.
    PEM_RE = (
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"
        r"(?:\r?\n(?:Proc-Type|DEK-Info|Comment):[^\r\n]*)*(?:\r?\n(?=\r?\n))?"
        + _B64_LINES
        + r"(?:\r?\n" + _END_LINE + r")?"
    )
    END_LINE_RE = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY-----", re.IGNORECASE)
    B64_LINE_RE = re.compile(r"[A-Za-z0-9+/=]+")
    # Leading base64 of private-key DER/OpenSSH structures, for output where the header line
    # was cut off (sed -n 2,5p). Taken from real openssl/ssh-keygen output; certificates
    # (MIIxxxCCA...) do not share these prefixes. Each literal is split into two adjacent
    # strings so this source file does not itself contain a contiguous key prefix.
    # No left boundary: the prefixes are long enough that a chance hit is negligible, and a
    # body glued to preceding text (a@b.comMII...) must still match.
    KEY_BODY_RE = (
        r"(?:"
        r"b3BlbnNz" r"aC1rZXktdjE"
        r"|MII[A-Za-z0-9+/]{3}IBAAK[BC]"
        r"|MII[A-Za-z0-9+/]{3}IBADANBgkqhkiG9w0BAQEFAASC"
        r"|MHcCAQ" r"EEI"
        r"|MC4CAQAw" r"BQYDK2VwBCIEI"
        r")[A-Za-z0-9+/=]*"
        + _B64_LINES
    )

    def __init__(self, supported_language: str = "zh") -> None:
        super().__init__(
            supported_entity="PRIVATE_KEY",
            supported_language=supported_language,
            name="PrivateKeyRecognizer",
            patterns=[
                Pattern("pem_private_key", self.PEM_RE, 1.0),
                Pattern("private_key_body", self.KEY_BODY_RE, 0.9),
            ],
        )

    def _tail_results(self, text: str) -> List[RecognizerResult]:
        """The tail of a key (tail -n, or the part after interleaved text): base64 lines, then END.

        Walked backwards from each END line instead of a regex, which would backtrack
        quadratically over long runs of base64 lines that never reach an END.
        """
        found: List[RecognizerResult] = []
        for m in self.END_LINE_RE.finditer(text):
            if m.start() > 0 and text[m.start() - 1] != "\n":
                continue
            start = m.start()
            while start > 0:
                prev_end = start - 1
                prev_start = text.rfind("\n", 0, prev_end) + 1
                line = text[prev_start:prev_end].rstrip("\r")
                if not line or not self.B64_LINE_RE.fullmatch(line):
                    break
                start = prev_start
            if start < m.start():
                found.append(RecognizerResult("PRIVATE_KEY", start, m.end(), 1.0))
        return found

    def analyze(self, text, entities, nlp_artifacts=None, regex_flags=None):
        results = super().analyze(text, entities, nlp_artifacts, regex_flags)
        results += self._tail_results(text)
        # Keep one result per key: drop any span that sits inside another, larger one.
        ordered = sorted(results, key=lambda r: (-(r.end - r.start), -r.score))
        kept: List[RecognizerResult] = []
        for r in ordered:
            if not any(k.start <= r.start and r.end <= k.end for k in kept):
                kept.append(r)
        return sorted(kept, key=lambda r: r.start)


class EnvSecretRecognizer(PatternRecognizer):
    """.env / config KEY=value or KEY: value assignments with secret-like names."""

    ASSIGN_RE = re.compile(
        r"(?im)^[ \t]*(?:export[ \t]+)?"
        r"([A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|PWD|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CREDENTIAL|AUTH_?KEY|DB_?PASS)[A-Z0-9_]*)"
        r"[ \t]*[=:][ \t]*[\"']?([^\s\"'#]{6,})[\"']?"
    )
    PLACEHOLDER_RE = re.compile(
        r"^(?:<[^>]+>|\$\{[^}]+\}|\$[A-Z0-9_]+|your[_-].*|changeme|example|placeholder|null|none|true|false|xxx+|todo)$",
        re.IGNORECASE,
    )

    def __init__(self, supported_language: str = "zh") -> None:
        super().__init__(
            supported_entity="ENV_SECRET",
            supported_language=supported_language,
            name="EnvSecretRecognizer",
            patterns=[Pattern("env_secret", self.ASSIGN_RE.pattern, 0.6)],
        )

    def analyze(self, text, entities, nlp_artifacts=None, regex_flags=None):
        results: List[RecognizerResult] = []
        for m in self.ASSIGN_RE.finditer(text):
            value = m.group(2)
            if self.PLACEHOLDER_RE.match(value):
                continue
            # Require either decent entropy or mixed digits/symbols to avoid plain English words
            ent = shannon_entropy(value)
            has_digit_or_symbol = bool(re.search(r"[\d!@#$%^&*_+\-=]", value))
            if ent < 2.5 and not has_digit_or_symbol:
                continue
            score = 0.8 if ent >= 3.2 else 0.7
            results.append(
                RecognizerResult(
                    entity_type="ENV_SECRET",
                    start=m.start(2),
                    end=m.end(2),
                    score=score,
                )
            )
        return results


def build_custom_recognizers(language: str) -> List[PatternRecognizer]:
    """Return all custom recognizers registered for a given language."""
    return [
        TwNationalIdRecognizer(supported_language=language),
        TwArcRecognizer(supported_language=language),
        TwUbnRecognizer(supported_language=language),
        TwPhoneRecognizer(supported_language=language),
        ApiKeyRecognizer(supported_language=language),
        PrivateKeyRecognizer(supported_language=language),
        EnvSecretRecognizer(supported_language=language),
    ]
