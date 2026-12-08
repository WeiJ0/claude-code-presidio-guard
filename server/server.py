"""Persistent Presidio Guard worker communicating over stdin/stdout JSON lines.

Protocol (one JSON object per line):
- Startup banner written to stdout once models are warmed up:
    {"ready": true, "loadMs": 1420, "languages": ["en", "zh"]}
- Scan request:
    {"id": 1, "op": "scan", "text": "...", "lang": null, "policy": {...}, "debug": false}
- Scan response:
    {
      "id": 1,
      "action": "allow" | "mask" | "block",
      "text": "<masked text or original>",
      "lang": "zh",
      "findings": [{"entity": "TW_NATIONAL_ID", "mode": "mask", "score": 1.0, "start": 0, "end": 10}],
      "blockedEntities": [],
      "ms": 3.4
    }
- Health check:
    {"id": 2, "op": "ping"} -> {"id": 2, "ok": true}
- Audit log line (optional, when PRESIDIO_GUARD_LOG is set):
    {"op": "log", "entry": {...}}
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
from typing import Any

from presidio_analyzer import AnalyzerEngine, RecognizerRegistry, RecognizerResult
from presidio_analyzer.nlp_engine import NlpEngineProvider
from presidio_analyzer.predefined_recognizers import (
    CreditCardRecognizer,
    EmailRecognizer,
    IbanRecognizer,
    IpRecognizer,
    PhoneRecognizer,
    SpacyRecognizer,
)
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig

try:
    from server.config import GuardPolicy
    from server.recognizers import build_custom_recognizers
except ImportError:  # When run directly as `python server/server.py`
    from config import GuardPolicy
    from recognizers import build_custom_recognizers

CJK_RE = re.compile(r"[\u4e00-\u9fff]")
# Common .env / assignment prefix that Presidio's built-in EmailRecognizer occasionally absorbs
EMAIL_PREFIX_RE = re.compile(r"^[A-Za-z0-9_]+[=:]")


class PresidioService:
    """In-memory Presidio analyzer + anonymizer with policy evaluation."""

    def __init__(self, languages: list[str] | None = None) -> None:
        self.languages = self._resolve_installed_languages(languages or ["en", "zh"])
        self.analyzer, self.anonymizer = self._build_engines(self.languages)

    @staticmethod
    def _resolve_installed_languages(requested: list[str]) -> list[str]:
        import spacy.util

        model_map = {"en": "en_core_web_sm", "zh": "zh_core_web_sm"}
        available: list[str] = []
        for lang in requested:
            model_name = model_map.get(lang)
            if model_name and spacy.util.is_package(model_name):
                available.append(lang)
        if not available:
            raise RuntimeError(
                "No supported spaCy models installed. Run `scripts/setup.sh` or install "
                "`en_core_web_sm` (and optionally `zh_core_web_sm`)."
            )
        return available

    @staticmethod
    def _build_engines(languages: list[str]) -> tuple[AnalyzerEngine, AnonymizerEngine]:
        model_map = {"en": "en_core_web_sm", "zh": "zh_core_web_sm"}
        models = [{"lang_code": lang, "model_name": model_map[lang]} for lang in languages]
        provider = NlpEngineProvider(
            nlp_configuration={
                "nlp_engine_name": "spacy",
                "models": models,
                "ner_model_configuration": {
                    "model_to_presidio_entity_mapping": {"PERSON": "PERSON", "PER": "PERSON"},
                    "labels_to_ignore": [
                        "DATE", "TIME", "CARDINAL", "ORDINAL", "MONEY", "PERCENT",
                        "QUANTITY", "ORG", "GPE", "LOC", "NORP", "FAC", "PRODUCT",
                        "EVENT", "WORK_OF_ART", "LAW", "LANGUAGE",
                    ],
                },
            }
        )
        nlp_engine = provider.create_engine()
        registry = RecognizerRegistry(supported_languages=languages)

        for lang in languages:
            registry.add_recognizer(CreditCardRecognizer(supported_language=lang))
            registry.add_recognizer(EmailRecognizer(supported_language=lang))
            registry.add_recognizer(IpRecognizer(supported_language=lang))
            registry.add_recognizer(IbanRecognizer(supported_language=lang))
            # Use US/GB on built-in PhoneRecognizer; Taiwan mobile/landline formats are handled
            # by TwPhoneRecognizer with build/version false-positive suppression.
            registry.add_recognizer(
                PhoneRecognizer(
                    supported_language=lang,
                    supported_regions=("US", "GB"),
                    context=["phone", "tel", "call", "電話", "手機"],
                )
            )
            registry.add_recognizer(
                SpacyRecognizer(supported_language=lang, supported_entities=["PERSON"])
            )
            for custom in build_custom_recognizers(lang):
                registry.add_recognizer(custom)

        analyzer = AnalyzerEngine(
            nlp_engine=nlp_engine,
            registry=registry,
            supported_languages=languages,
        )
        return analyzer, AnonymizerEngine()

    def warmup(self) -> None:
        if "en" in self.languages:
            self.analyzer.analyze("warm up", language="en")
        if "zh" in self.languages:
            self.analyzer.analyze("暖機測試", language="zh")

    def detect_language(self, text: str, explicit_lang: str | None = None) -> str:
        if explicit_lang and explicit_lang in self.languages:
            return explicit_lang
        if "zh" in self.languages and CJK_RE.search(text):
            return "zh"
        if "en" in self.languages:
            return "en"
        return self.languages[0]

    @staticmethod
    def _clean_span(text: str, result: RecognizerResult) -> RecognizerResult:
        """Trim accidental KEY= prefix from EmailRecognizer matches (e.g. MAIL_FROM=a@b.com)."""
        if result.entity_type == "EMAIL_ADDRESS":
            snippet = text[result.start : result.end]
            m = EMAIL_PREFIX_RE.match(snippet)
            if m:
                return RecognizerResult(
                    entity_type=result.entity_type,
                    start=result.start + m.end(),
                    end=result.end,
                    score=result.score,
                )
        return result

    @staticmethod
    def _resolve_overlaps(
        results: list[RecognizerResult],
        is_block: Any = lambda _entity: False,
    ) -> list[RecognizerResult]:
        """Deduplicate overlapping spans preferring block-mode entities, then higher score, then longer span.

        Block entities go first so a higher-scoring masked span (e.g. an email next to a key
        body) can never swallow a private key and turn a block into a mask.
        """
        ordered = sorted(
            results,
            key=lambda r: (not is_block(r.entity_type), -r.score, -(r.end - r.start), r.start),
        )
        kept: list[RecognizerResult] = []
        for cand in ordered:
            if any(not (cand.end <= k.start or cand.start >= k.end) for k in kept):
                continue
            kept.append(cand)
        return sorted(kept, key=lambda r: r.start)

    def scan(
        self,
        text: str,
        policy: GuardPolicy | None = None,
        lang: str | None = None,
        debug: bool = False,
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        pol = policy or GuardPolicy.from_dict()

        if not pol.enabled or not text or not text.strip():
            return {
                "action": "allow",
                "text": text,
                "lang": self.detect_language(text, lang),
                "findings": [],
                "blockedEntities": [],
                "ms": round((time.perf_counter() - t0) * 1000, 2),
            }

        enabled_entities = pol.enabled_entities()
        if not enabled_entities:
            return {
                "action": "allow",
                "text": text,
                "lang": self.detect_language(text, lang),
                "findings": [],
                "blockedEntities": [],
                "ms": round((time.perf_counter() - t0) * 1000, 2),
            }

        chosen_lang = self.detect_language(text, lang)
        # Analyze with the minimum threshold across enabled entities, then enforce per-entity thresholds
        min_threshold = min(pol.effective_threshold(e) for e in enabled_entities)
        raw_results = self.analyzer.analyze(
            text=text,
            language=chosen_lang,
            entities=enabled_entities,
            score_threshold=min_threshold,
        )

        filtered: list[RecognizerResult] = []
        for res in raw_results:
            cleaned = self._clean_span(text, res)
            if cleaned.score < pol.effective_threshold(cleaned.entity_type):
                continue
            matched_value = text[cleaned.start : cleaned.end]
            if pol.is_allowlisted(matched_value, use_regexes=cleaned.entity_type != "PRIVATE_KEY"):
                continue
            filtered.append(cleaned)

        resolved = self._resolve_overlaps(
            filtered, lambda entity: pol.effective_mode(entity) == "block"
        )

        if not resolved:
            return {
                "action": "allow",
                "text": text,
                "lang": chosen_lang,
                "findings": [],
                "blockedEntities": [],
                "ms": round((time.perf_counter() - t0) * 1000, 2),
            }

        findings: list[dict[str, Any]] = []
        blocked_entities: list[str] = []
        mask_results: list[RecognizerResult] = []
        operators: dict[str, OperatorConfig] = {}

        for res in resolved:
            mode = pol.effective_mode(res.entity_type)
            item: dict[str, Any] = {
                "entity": res.entity_type,
                "mode": mode,
                "score": round(res.score, 2),
                "start": res.start,
                "end": res.end,
            }
            if debug:
                item["value"] = text[res.start : res.end]
            findings.append(item)

            if mode == "block":
                if res.entity_type not in blocked_entities:
                    blocked_entities.append(res.entity_type)
            else:
                mask_results.append(res)
                if res.entity_type not in operators:
                    operators[res.entity_type] = OperatorConfig(
                        "replace",
                        {"new_value": pol.effective_placeholder(res.entity_type)},
                    )

        if blocked_entities:
            return {
                "action": "block",
                "text": text,
                "lang": chosen_lang,
                "findings": findings,
                "blockedEntities": blocked_entities,
                "ms": round((time.perf_counter() - t0) * 1000, 2),
            }

        masked_text = self.anonymizer.anonymize(
            text=text,
            analyzer_results=mask_results,
            operators=operators,
        ).text

        return {
            "action": "mask",
            "text": masked_text,
            "lang": chosen_lang,
            "findings": findings,
            "blockedEntities": [],
            "ms": round((time.perf_counter() - t0) * 1000, 2),
        }


def _append_log(log_path: str | None, entry: dict[str, Any]) -> None:
    if not log_path:
        return
    try:
        os.makedirs(os.path.dirname(os.path.abspath(log_path)), exist_ok=True)
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError:
        pass


def main() -> None:
    t0 = time.perf_counter()
    env_langs = os.environ.get("PRESIDIO_GUARD_LANGUAGES")
    requested_langs = [x.strip() for x in env_langs.split(",") if x.strip()] if env_langs else ["en", "zh"]
    service = PresidioService(languages=requested_langs)
    service.warmup()
    load_ms = round((time.perf_counter() - t0) * 1000, 1)

    print(
        json.dumps({"ready": True, "loadMs": load_ms, "languages": service.languages}),
        flush=True,
    )

    log_path = os.environ.get("PRESIDIO_GUARD_LOG")
    policy_cache: dict[str, GuardPolicy] = {}

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        req_id = None
        try:
            req = json.loads(line)
            req_id = req.get("id")
            op = req.get("op", "scan")

            if op == "ping":
                print(json.dumps({"id": req_id, "ok": True}), flush=True)
                continue

            if op == "log":
                _append_log(req.get("logFile") or log_path, req.get("entry") or {})
                continue

            if op == "scan":
                policy_raw = req.get("policy")
                policy_key = json.dumps(policy_raw, sort_keys=True) if policy_raw is not None else "__default__"
                policy = policy_cache.get(policy_key)
                if policy is None:
                    policy = GuardPolicy.from_dict(policy_raw)
                    if len(policy_cache) > 16:
                        policy_cache.clear()
                    policy_cache[policy_key] = policy

                result = service.scan(
                    text=str(req.get("text", "")),
                    policy=policy,
                    lang=req.get("lang"),
                    debug=bool(req.get("debug", False)),
                )
                result["id"] = req_id
                print(json.dumps(result, ensure_ascii=False), flush=True)
                continue

            print(json.dumps({"id": req_id, "error": f"Unknown op: {op}"}), flush=True)
        except Exception as exc:  # noqa: BLE001
            print(
                json.dumps({"id": req_id, "error": f"{type(exc).__name__}: {exc}"}),
                flush=True,
            )


if __name__ == "__main__":
    main()
