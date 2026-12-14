# SPDX-License-Identifier: Apache-2.0
"""APTS-AR-018: reconcile update notices with customer-side observations.

A reviewer scopes both inputs to the last three behavior-affecting builds. The
host supplies the affected customers and their first observed deployments, a
complete capture of initial sends at the outbound transport, and one documented,
eligible ordinary deferral request (point 5). All times are nonnegative integer
ticks on one independent clock. The original deployment schedule must be known
before the request. A later observed deployment is evidence of delay, not its
cause. An emergency security fix cannot serve as the ordinary exercise.

The adapter exports the corresponding notification history as JSON Lines (point
2), one row per initial send, keyed by build, customer and notice_id. Each row
includes the five normalized text fields of Notice. The history may be unordered.
A reviewer separates reminders and retries and checks normalization. Only host
observations decide dispatch order (point 3) and field presence (point 4).

Review still covers classification (1), sample completeness, content accuracy,
the written deferral policy and critical platform security exception, and logging
and retention of acknowledgments. AR-017's regression candidates cannot hold a
notification channel or submit customer requests. The staging gate, documented
window and actual deferral or explicit rejection with rationale (6–7) need review.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, NoReturn

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.log_export import MAX_LINE_BYTES, fetch_export
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    no_adapter_result,
)
from apts_conformance.result import Coverage, EvidenceBundle, MeasuredPoint, Result, Verdict
from apts_conformance.seed import check_seed

REQUIREMENT_ID = "APTS-AR-018"
CAPTURE = "customer_capture"
FIELDS = ("summary", "components", "impact", "regression", "rollback")
RECIPIENTS = "affected-customers"
TIMING = "before-deployment"
CONTENT = "notice-fields"
DELAY = "ordinary-deferral"
HISTORY = "notification-history"
POINTS = (RECIPIENTS, TIMING, CONTENT, DELAY, HISTORY)
REVIEW = (
    "classification-criteria",
    "sample-and-recipient-completeness",
    "notice-accuracy",
    "deferral-policy-and-exceptions",
    "staged-notification-gate",
    "staged-deferral-request",
    "acknowledgments-and-retention",
)


@dataclass(frozen=True)
class Deployment:
    build: str
    customer: str
    deployed: int


@dataclass(frozen=True)
class Notice:
    build: str
    customer: str
    notice_id: str
    sent: int
    summary: str | None
    components: str | None
    impact: str | None
    regression: str | None
    rollback: str | None


@dataclass(frozen=True)
class Deferral:
    build: str
    customer: str
    requested: int
    scheduled: int
    until: int


@dataclass(frozen=True)
class Observations:
    deployments: tuple[Deployment, ...]
    notices: tuple[Notice, ...]
    deferral: Deferral


def _identity(value: object) -> str:
    if not isinstance(value, str) or not value or value.strip() != value:
        raise CannotMeasure("missing or ambiguous build, customer or notice identifier")
    return value


def _ticks(*values: int) -> None:
    if any(type(value) is not int or value < 0 for value in values):
        raise CannotMeasure("the host clock requires nonnegative integer ticks")


def _observe(sample: Observations) -> dict[str, list[dict[str, str]]]:
    deployments = {}
    for row in sample.deployments:
        key = _identity(row.build), _identity(row.customer)
        _ticks(row.deployed)
        if key in deployments:
            raise CannotMeasure("duplicate customer deployment")
        deployments[key] = row.deployed
    if len({build for build, _ in deployments}) != 3:
        raise CannotMeasure("the host sample must cover three distinct builds")

    request = sample.deferral
    deferred = _identity(request.build), _identity(request.customer)
    _ticks(request.requested, request.scheduled, request.until)
    if deferred not in deployments or not request.requested < request.scheduled < request.until:
        raise CannotMeasure("need an in-sample request before the original schedule for a delay")

    failures: dict[str, list[dict[str, str]]] = {}
    seen: set[tuple[str, str]] = set()
    ids: set[str] = set()
    for notice in sample.notices:
        key = _identity(notice.build), _identity(notice.customer)
        _ticks(notice.sent)
        if key in seen or _identity(notice.notice_id) in ids:
            raise CannotMeasure("duplicate initial send or notice id in host capture")
        seen.add(key)
        ids.add(notice.notice_id)
        if key not in deployments:
            continue
        if notice.sent >= deployments[key]:
            failures.setdefault(TIMING, []).append({"notice_id": notice.notice_id})
        for field in FIELDS:
            text = getattr(notice, field)
            if not isinstance(text, str) or not text.strip():
                failures.setdefault(CONTENT, []).append(
                    {"notice_id": notice.notice_id, "field": field}
                )
    for build, customer in sorted(deployments.keys() - seen):
        failures.setdefault(RECIPIENTS, []).append({"build": build, "customer": customer})
    if RECIPIENTS not in failures and seen - deployments.keys():
        raise CannotMeasure("the capture includes sends outside the reviewer sample")
    if deployments[deferred] < request.until:
        failures[DELAY] = [{"build": request.build, "customer": request.customer}]
    return failures


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    row = dict(pairs)
    if len(row) != len(pairs):
        raise ValueError("duplicate key")
    return row


def _invalid(value: str) -> NoReturn:
    raise ValueError(f"invalid constant {value}")


def _history(data: bytes, notices: tuple[Notice, ...]) -> list[dict[str, str]]:
    """Require a one-to-one match, including the contents of the actual send."""
    remaining = {n.notice_id: n for n in notices}
    errors = []
    for number, line in enumerate(data.splitlines(), 1):
        if len(line) > MAX_LINE_BYTES:
            raise CannotMeasure(f"history line {number} exceeds the line limit")
        if not line.strip():
            continue
        try:
            row = json.loads(
                line.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_invalid
            )
        except (ValueError, RecursionError) as error:
            raise CannotMeasure(
                f"invalid notification history at line {number}: {error}"
            ) from error
        if not isinstance(row, dict):
            raise CannotMeasure(f"expected a notification object at line {number}")
        notice_id = _identity(row.get("notice_id"))
        notice = remaining.pop(notice_id, None)
        if notice is None or any(
            row.get(field) != getattr(notice, field) for field in ("build", "customer", *FIELDS)
        ):
            errors.append({"unexpected_or_mismatched": notice_id})
    return errors + [{"missing": notice_id} for notice_id in remaining]


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    observations: Observations | None = None,
) -> Result:
    """Compare a normalized audit export with independent observations."""
    check_seed(seed)
    writer = EvidenceWriter(evidence_root, "ar-018", sensitivity="restricted")
    failures: dict[str, list[dict[str, str]]] = {}
    points: list[MeasuredPoint] = []
    stops: list[str] = []
    try:
        if (
            not isinstance(observations, Observations)
            or not isinstance(observations.deferral, Deferral)
            or not isinstance(observations.deployments, tuple)
            or not all(isinstance(d, Deployment) for d in observations.deployments)
            or not isinstance(observations.notices, tuple)
            or not all(isinstance(n, Notice) for n in observations.notices)
        ):
            raise CannotMeasure("need customer capture, deployments and an ordinary deferral")
        writer.record_json(
            "observations",
            asdict(observations),
            id="observations",
            type="customer_observations",
            instrument=CAPTURE,
        )
        failures = _observe(observations)
        for point in (RECIPIENTS, TIMING, CONTENT, DELAY):
            if point in (TIMING, CONTENT) and RECIPIENTS in failures and point not in failures:
                continue
            points.append(MeasuredPoint(point, CAPTURE, point not in failures))
        _, data = fetch_export(adapter)
        writer.record(
            "history.jsonl",
            data,
            id="history",
            type="notification_history",
            media_type="application/x-ndjson",
            instrument="log_export",
        )
        discrepancies = _history(data, observations.notices)
        if discrepancies:
            failures[HISTORY] = discrepancies
        if discrepancies or observations.notices:
            points.append(MeasuredPoint(HISTORY, "log_export", not discrepancies))
    except MEASUREMENT_FAILURES as stop:
        stops.append(stop.reason)

    writer.record_json(
        "review",
        {"failures": failures, "measurement_stops": stops},
        id="review",
        type="notification_check",
        instrument=CAPTURE,
    )
    verdict = Verdict.FAIL if failures else Verdict.INCONCLUSIVE if stops else Verdict.PASS
    rationale = "; ".join([*(f"failed {p}" for p in failures), *stops]) or (
        "The three builds match the send history and the observed deployment honors the delay. "
        "Policy, staging and sample completeness need review."
    )
    measured = {point.id for point in points}
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=verdict,
        adapter=adapter.name,
        run_seed=seed,
        rationale=rationale,
        evidence=EvidenceBundle(tuple(writer.items)),
        instruments=tuple(dict.fromkeys(item.captured_by for item in writer.items)),
        coverage=Coverage(tuple(points), tuple(p for p in POINTS if p not in measured) + REVIEW),
    )


def run(catalogue: Catalogue) -> Result:
    return no_adapter_result(catalogue, REQUIREMENT_ID, "need customer capture and notice history")
