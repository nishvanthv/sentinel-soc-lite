"""Detection engine used by the API.

Combines the single-source rules shared with the CLI (``src.detector``) with two
rules that look across many accounts or many sources. Each rule keeps a sliding
window, so the cost grows linearly with the number of events.
"""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from datetime import timedelta
from hashlib import sha256

from src.detector import Alert, detect_brute_force, detect_success_after_failures
from src.log_parser import AuthEvent

WINDOW = timedelta(minutes=10)
MAX_EVIDENCE = 20


@dataclass(frozen=True)
class EngineAlert:
    alert_id: str
    rule_id: str
    title: str
    severity: str
    source_ip: str
    usernames: tuple[str, ...]
    attempts: int
    first_seen: str
    last_seen: str
    evidence: tuple[str, ...]
    mitre_technique: str
    recommendation: str
    risk_score: int


def _make(rule, title, severity, ip, events, technique, recommendation, risk) -> EngineAlert:
    ordered = sorted(events, key=lambda e: e.timestamp)
    users = tuple(sorted({e.username for e in ordered}))
    key = f"{rule}|{ip}|{ordered[0].timestamp.isoformat()}|{','.join(users)}"
    return EngineAlert(
        alert_id="ALT-" + sha256(key.encode()).hexdigest()[:12].upper(),
        rule_id=rule,
        title=title,
        severity=severity,
        source_ip=ip,
        usernames=users,
        attempts=len(ordered),
        first_seen=ordered[0].timestamp.isoformat(),
        last_seen=ordered[-1].timestamp.isoformat(),
        evidence=tuple(f"{e.timestamp.isoformat()} {e.status} user={e.username}" for e in ordered[-MAX_EVIDENCE:]),
        mitre_technique=technique,
        recommendation=recommendation,
        risk_score=risk,
    )


def _first_diverse_window(
    events: Iterable[AuthEvent],
    group_by: Callable[[AuthEvent], str],
    distinct: Callable[[AuthEvent], str],
    threshold: int,
    window: timedelta,
) -> Iterator[list[AuthEvent]]:
    """For each group, yield its first window holding ``threshold`` distinct values."""
    groups: dict[str, list[AuthEvent]] = defaultdict(list)
    for event in events:
        if event.status == "FAILED":
            groups[group_by(event)].append(event)
    for items in groups.values():
        items.sort(key=lambda e: e.timestamp)
        current: deque[AuthEvent] = deque()
        counts: Counter[str] = Counter()
        for event in items:
            current.append(event)
            counts[distinct(event)] += 1
            while event.timestamp - current[0].timestamp > window:
                old = distinct(current.popleft())
                counts[old] -= 1
                if not counts[old]:
                    del counts[old]
            if len(counts) >= threshold:
                yield list(current)
                break


def detect_password_spraying(events, threshold=5, window=WINDOW) -> list[EngineAlert]:
    """One source failing against many usernames."""
    return [
        _make("AUTH-PASSWORD-SPRAY", "Possible password spraying", "HIGH", group[0].ip, group, "T1110.003",
              "Review targeted accounts and source activity; consider rate limiting after analyst validation.", 75)
        for group in _first_diverse_window(events, lambda e: e.ip, lambda e: e.username, threshold, window)
    ]


def detect_distributed_brute_force(events, threshold=5, window=WINDOW) -> list[EngineAlert]:
    """Many sources failing against one username."""
    return [
        _make("AUTH-DISTRIBUTED-BRUTE", "Possible distributed brute force", "HIGH", "multiple", group, "T1110",
              "Review source diversity and account activity; validate before applying account controls.", 80)
        for group in _first_diverse_window(events, lambda e: e.username, lambda e: e.ip, threshold, window)
    ]


_SINGLE_SOURCE_RULES = {
    "BRUTE_FORCE": ("AUTH-BRUTE-FORCE", "Brute force from one source", "T1110.001", 70),
    "SUCCESS_AFTER_FAILURES": ("AUTH-SUCCESS-AFTER-FAILURES", "Login succeeded after repeated failures", "T1110.001", 95),
}


def _from_detector(alert: Alert, events: list[AuthEvent]) -> EngineAlert:
    rule, title, technique, risk = _SINGLE_SOURCE_RULES[alert.alert_type]
    start = alert.timestamp - timedelta(minutes=5)
    group = [e for e in events if e.ip == alert.source_ip and start <= e.timestamp <= alert.timestamp]
    return _make(rule, title, alert.severity, alert.source_ip, group, technique, alert.recommended_action, risk)


def run_detection_engine(events: Iterable[AuthEvent]) -> list[EngineAlert]:
    items = list(events)
    critical = detect_success_after_failures(items)
    # A success after failures already covers the brute force that led to it.
    brute = [
        b for b in detect_brute_force(items)
        if not any(c.source_ip == b.source_ip and timedelta(0) <= c.timestamp - b.timestamp <= timedelta(minutes=5) for c in critical)
    ]
    return (
        [_from_detector(alert, items) for alert in critical + brute]
        + detect_password_spraying(items)
        + detect_distributed_brute_force(items)
    )
