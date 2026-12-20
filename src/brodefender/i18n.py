"""Localization helpers for BroDefender (default: RU, full EN via ``lang="en"`` or ``BRODEFENDER_LANG=en``)."""

from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Literal

Lang = Literal["ru", "en"]

_ACTIVE_LANG: ContextVar[Lang | None] = ContextVar("brodefender_lang", default=None)

STRINGS: dict[str, dict[str, str]] = {
    "ru": {
        "report_title": "Отчёт о безопасности",
        "summary": "Сводка",
        "check": "Проверка",
        "scope": "охват",
        "project": "Проект",
        "server": "Сервер",
        "env": "окружение",
        "priv": "права",
        "findings_line": "Находки",
        "incidents_line": "Признаки взлома",
        "incidents_yes": "**обнаружены — см. раздел ниже**",
        "incidents_no": "не обнаружены",
        "vuln_data": "Данные об уязвимостях:",
        "date_unknown": "дата неизвестна",
        "incidents_heading": "Признаки взлома",
        "incidents_note": "Это инцидент, а не задача на исправление. BroDefender ничего не удалял и не изменял.",
        "findings_heading": "Находки",
        "no_findings": "Подтверждённых проблем не найдено.",
        "readiness_heading": "Готовность к обнаружению (P2)",
        "readiness_intro": "Чего не хватает, чтобы заметить атаку вовремя. Готовые фрагменты конфигурации — в tz.md.",
        "changes_heading": "Изменения с прошлой проверки",
        "first_run": "Первая проверка этого проекта.",
        "coverage_heading": "Охват",
        "coverage_counts": "Проверено правил: {checked}. Не проверено: {not_checked}.",
        "cov_col_what": "Что",
        "cov_col_why": "Почему не проверено",
        "accepted_heading": "Принято владельцем",
        "trivia_line": "Отсечено как незначимое: {trivia}.",
        "tz_title": "ТЗ на устранение уязвимостей",
        "tz_basis": "Основание: проверка `{run_id}` (BroDefender {version}). В ТЗ только подтверждённые проблемы. Рабочих эксплойтов документ не содержит.",
        "tz_incident_warn": "> **Сначала инцидент.** В отчёте есть признаки взлома — см. `report.md`, раздел «Признаки взлома».",
        "tz_empty": "Задач нет: подтверждённых проблем не найдено.",
        "P0": "P0 — исправить сегодня",
        "P1": "P1 — исправить за неделю",
        "P2": "P2 — исправить за месяц",
        "audit_msg": "Проверка {run_id}: P0 {p0}, P1 {p1}, P2 {p2}; взлом: {inc}; не проверено узлов: {nc}. Отчёт: {dir}",
        "yes": "да",
        "no": "нет",
        "status_confirmed": "подтверждено",
        "status_likely": "требует ручной проверки",
        "status_label": "Статус",
        "review_label": "пересмотр",
        "review_expired": " — **срок пересмотра прошёл, находка снова в ТЗ**",
        "where": "Где",
        "scenario": "Сценарий",
        "what_wrong": "Что не так",
        "fact": "Факт",
        "what_to_do": "Что сделать",
        "how_to_verify": "Как проверить",
        "risks_rollback": "Риски и откат",
        "references": "Источники",
        "loc_server": "сервер",
        "loc_component": "компонент",
        "response_order": "Порядок реагирования",
        "diff_fixed": "Исправлено",
        "diff_new": "Новое",
        "diff_not_rechecked": "Не перепроверено",
    },
    "en": {
        "report_title": "Security Audit Report",
        "summary": "Summary",
        "check": "Run",
        "scope": "scope",
        "project": "Project",
        "server": "Server",
        "env": "environment",
        "priv": "privilege",
        "findings_line": "Findings",
        "incidents_line": "Signs of compromise",
        "incidents_yes": "**detected — see section below**",
        "incidents_no": "none detected",
        "vuln_data": "Vulnerability data:",
        "date_unknown": "date unknown",
        "incidents_heading": "Signs of Compromise",
        "incidents_note": "This is a security incident, not a regular task. BroDefender did not modify or delete anything.",
        "findings_heading": "Findings",
        "no_findings": "No confirmed issues found.",
        "readiness_heading": "Detection Readiness (P2)",
        "readiness_intro": "What is missing to detect an attack in time. Ready-to-use configuration snippets are in tz.md.",
        "changes_heading": "Changes Since Previous Run",
        "first_run": "First audit run for this project.",
        "coverage_heading": "Coverage",
        "coverage_counts": "Rules checked: {checked}. Not checked: {not_checked}.",
        "cov_col_what": "Subject",
        "cov_col_why": "Reason not checked",
        "accepted_heading": "Accepted Risks",
        "trivia_line": "Suppressed as low-impact / trivia: {trivia}.",
        "tz_title": "Vulnerability Remediation Plan",
        "tz_basis": "Basis: audit `{run_id}` (BroDefender {version}). Confirmed findings only. Contains no working exploits.",
        "tz_incident_warn": "> **Handle incident first.** Signs of compromise were detected — see `report.md`, Signs of Compromise.",
        "tz_empty": "No remediation tasks: no confirmed issues found.",
        "P0": "P0 — fix today",
        "P1": "P1 — fix this week",
        "P2": "P2 — fix this month",
        "audit_msg": "Run {run_id}: P0 {p0}, P1 {p1}, P2 {p2}; compromise: {inc}; unchecked items: {nc}. Report: {dir}",
        "yes": "yes",
        "no": "no",
        "status_confirmed": "confirmed",
        "status_likely": "requires manual verification",
        "status_label": "Status",
        "review_label": "review",
        "review_expired": " — **review date expired, finding is back in the remediation plan**",
        "where": "Where",
        "scenario": "Scenario",
        "what_wrong": "What is wrong",
        "fact": "Evidence",
        "what_to_do": "What to do",
        "how_to_verify": "How to verify",
        "risks_rollback": "Risks & rollback",
        "references": "References",
        "loc_server": "server",
        "loc_component": "component",
        "response_order": "Incident Response Order",
        "diff_fixed": "Fixed",
        "diff_new": "New",
        "diff_not_rechecked": "Not rechecked",
    },
}


def resolve_lang(lang: str | None = None) -> Lang:
    if lang is not None:
        return "en" if lang.strip().lower().startswith("en") else "ru"
    active = _ACTIVE_LANG.get()
    if active is not None:
        return active
    raw = (os.environ.get("BRODEFENDER_LANG") or "ru").strip().lower()
    return "en" if raw.startswith("en") else "ru"


def current_lang() -> Lang:
    """Return active language from context, falling back to ``BRODEFENDER_LANG`` or ``'ru'``."""
    return resolve_lang(None)


def is_en() -> bool:
    return current_lang() == "en"


@contextmanager
def use_lang(lang: str | None) -> Iterator[Lang]:
    """Bind language for the duration of an audit run or MCP tool call."""
    effective = resolve_lang(lang)
    token = _ACTIVE_LANG.set(effective)
    try:
        yield effective
    finally:
        _ACTIVE_LANG.reset(token)


def tr(ru: str, en: str) -> str:
    """Return *en* when the active language is English, otherwise *ru*."""
    return en if current_lang() == "en" else ru


def tr_field(obj: object, field: str) -> str:
    """Return ``<field>_en`` on *obj* when English is active and present, else ``<field>``."""
    if current_lang() == "en":
        en_val = getattr(obj, f"{field}_en", None)
        if en_val:
            return str(en_val)
    return str(getattr(obj, field) or "")


def t(key: str, lang: Lang | None = None, **kwargs: object) -> str:
    effective = resolve_lang(lang)
    text = STRINGS.get(effective, STRINGS["ru"]).get(key, STRINGS["ru"][key])
    return text.format(**kwargs) if kwargs else text
