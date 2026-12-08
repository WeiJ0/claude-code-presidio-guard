"""Policy and configuration model for Presidio Guard."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Literal

Mode = Literal["mask", "block"]
ErrorBehavior = Literal["block", "allow"]

DEFAULT_ENTITIES: list[str] = [
    "TW_NATIONAL_ID",
    "TW_ARC",
    "TW_UBN",
    "PHONE_NUMBER",
    "EMAIL_ADDRESS",
    "CREDIT_CARD",
    "IP_ADDRESS",
    "IBAN_CODE",
    "API_KEY",
    "PRIVATE_KEY",
    "ENV_SECRET",
    "PERSON",
]

# PRIVATE_KEY blocks by default because a masked placeholder still tells the model a key was
# there and partial keys are easy to miss; defaultMode cannot relax it, only a per-entity "mode"
# override can (a scoreThreshold of 0.9 or more also drops body-only key matches).
DEFAULT_ENTITY_CONFIGS: dict[str, dict[str, Any]] = {
    "TW_NATIONAL_ID": {"enabled": True, "mode": "mask", "placeholder": "<TW_NATIONAL_ID>"},
    "TW_ARC": {"enabled": True, "mode": "mask", "placeholder": "<TW_ARC>"},
    "TW_UBN": {"enabled": True, "mode": "mask", "placeholder": "<TW_UBN>"},
    "PHONE_NUMBER": {"enabled": True, "mode": "mask", "placeholder": "<PHONE_NUMBER>"},
    "EMAIL_ADDRESS": {"enabled": True, "mode": "mask", "placeholder": "<EMAIL_ADDRESS>"},
    "CREDIT_CARD": {"enabled": True, "mode": "mask", "placeholder": "<CREDIT_CARD>"},
    "IP_ADDRESS": {"enabled": True, "mode": "mask", "placeholder": "<IP_ADDRESS>"},
    "IBAN_CODE": {"enabled": True, "mode": "mask", "placeholder": "<IBAN_CODE>"},
    "API_KEY": {"enabled": True, "mode": "mask", "placeholder": "<API_KEY>"},
    "PRIVATE_KEY": {"enabled": True, "mode": "block", "placeholder": "<PRIVATE_KEY>"},
    "ENV_SECRET": {"enabled": True, "mode": "mask", "placeholder": "<ENV_SECRET>"},
    "PERSON": {"enabled": False, "mode": "mask", "placeholder": "<PERSON>"},
}


@dataclass
class EntityRule:
    enabled: bool = True
    mode: Mode = "mask"
    threshold: float | None = None
    placeholder: str | None = None


@dataclass
class GuardPolicy:
    enabled: bool = True
    default_mode: Mode = "mask"
    score_threshold: float = 0.4
    languages: list[str] = field(default_factory=lambda: ["en", "zh"])
    entities: dict[str, EntityRule] = field(default_factory=dict)
    allowlist_values: set[str] = field(default_factory=set)
    allowlist_regexes: list[re.Pattern[str]] = field(default_factory=list)

    def enabled_entities(self) -> list[str]:
        return [name for name, rule in self.entities.items() if rule.enabled]

    def effective_threshold(self, entity_type: str) -> float:
        rule = self.entities.get(entity_type)
        if rule is not None and rule.threshold is not None:
            return rule.threshold
        return self.score_threshold

    def effective_mode(self, entity_type: str) -> Mode:
        rule = self.entities.get(entity_type)
        if rule is not None:
            return rule.mode
        return self.default_mode

    def effective_placeholder(self, entity_type: str) -> str:
        rule = self.entities.get(entity_type)
        if rule is not None and rule.placeholder:
            return rule.placeholder
        return f"<{entity_type}>"

    def is_allowlisted(self, matched_text: str, use_regexes: bool = True) -> bool:
        # Regexes are skipped for private keys: a search over a multi-line key span can hit by
        # chance, and allowlisting a real key should take an exact value, not a pattern.
        stripped = matched_text.strip()
        if matched_text in self.allowlist_values or stripped in self.allowlist_values:
            return True
        if not use_regexes:
            return False
        return any(rx.search(matched_text) for rx in self.allowlist_regexes)

    @classmethod
    def from_dict(cls, raw: dict[str, Any] | None = None) -> "GuardPolicy":
        data = raw or {}
        default_mode: Mode = "block" if data.get("defaultMode") == "block" else "mask"
        score_threshold = float(data.get("scoreThreshold", 0.4))
        enabled = bool(data.get("enabled", True))

        langs = data.get("languages")
        if isinstance(langs, list) and langs:
            languages = [str(x) for x in langs if str(x) in ("en", "zh")]
            if not languages:
                languages = ["en", "zh"]
        else:
            languages = ["en", "zh"]

        # Start from defaults, then apply overrides
        entities: dict[str, EntityRule] = {}
        for name, default_cfg in DEFAULT_ENTITY_CONFIGS.items():
            # defaultMode may only tighten a built-in default, never loosen it: the hook always
            # sends defaultMode, so letting it override would turn PRIVATE_KEY's block into mask.
            mode_val: Mode = default_cfg["mode"]
            if "defaultMode" in data and name not in (data.get("entities") or {}):
                mode_val = "block" if "block" in (mode_val, default_mode) else "mask"
            entities[name] = EntityRule(
                enabled=bool(default_cfg["enabled"]),
                mode=mode_val,
                threshold=None,
                placeholder=default_cfg.get("placeholder"),
            )

        raw_entities = data.get("entities")
        if isinstance(raw_entities, dict):
            for name, cfg in raw_entities.items():
                if isinstance(cfg, bool):
                    existing = entities.get(name, EntityRule(mode=default_mode))
                    existing.enabled = cfg
                    entities[name] = existing
                elif isinstance(cfg, dict):
                    existing = entities.get(name, EntityRule(mode=default_mode))
                    entities[name] = EntityRule(
                        enabled=bool(cfg.get("enabled", existing.enabled)),
                        mode="block" if cfg.get("mode", existing.mode) == "block" else "mask",
                        threshold=float(cfg["threshold"]) if cfg.get("threshold") is not None else existing.threshold,
                        placeholder=str(cfg["placeholder"]) if cfg.get("placeholder") else existing.placeholder,
                    )

        allow_values: set[str] = set()
        allow_regexes: list[re.Pattern[str]] = []
        raw_allow = data.get("allowlist")
        if isinstance(raw_allow, list):
            allow_values.update(str(x) for x in raw_allow)
        elif isinstance(raw_allow, dict):
            for val in raw_allow.get("values") or []:
                allow_values.add(str(val))
            for pat in raw_allow.get("regexes") or []:
                try:
                    allow_regexes.append(re.compile(str(pat)))
                except re.error:
                    # Ignore malformed regex in allowlist rather than crashing startup
                    pass

        return cls(
            enabled=enabled,
            default_mode=default_mode,
            score_threshold=score_threshold,
            languages=languages,
            entities=entities,
            allowlist_values=allow_values,
            allowlist_regexes=allow_regexes,
        )
