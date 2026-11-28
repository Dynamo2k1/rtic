"""Obligation dimensions and allowed transitions (spec §8). Pure data, no I/O.

Dimensions are independent. Execution says what was done, outcome says what was observed,
review says what a human concluded, and freshness says whether it still holds. ``completed`` is
reached only by recording an attempt, never by a bare status change.
"""

from __future__ import annotations

from enum import StrEnum


class Applicability(StrEnum):
    UNKNOWN = "unknown"
    APPLICABLE = "applicable"
    NOT_APPLICABLE = "not_applicable"


class Execution(StrEnum):
    NOT_ASSESSED = "not_assessed"
    PLANNED = "planned"
    IN_PROGRESS = "in_progress"
    BLOCKED = "blocked"
    COMPLETED = "completed"
    CANCELLED = "cancelled"


class Outcome(StrEnum):
    UNSET = "unset"
    NO_ISSUE_OBSERVED = "no_issue_observed"
    ISSUE_OBSERVED = "issue_observed"
    INCONCLUSIVE = "inconclusive"


class Review(StrEnum):
    UNREVIEWED = "unreviewed"
    IN_REVIEW = "in_review"
    ACCEPTED = "accepted"
    DISPUTED = "disputed"
    REJECTED = "rejected"


class Freshness(StrEnum):
    CURRENT = "current"
    STALE = "stale"
    NEEDS_RETEST = "needs_retest"
    RETESTED = "retested"


CONCLUSIVE = frozenset({Outcome.NO_ISSUE_OBSERVED, Outcome.ISSUE_OBSERVED})
CURRENT_FRESHNESS = frozenset({Freshness.CURRENT, Freshness.RETESTED})

# Manual execution transitions. COMPLETED is entered only through an attempt record.
EXECUTION_TRANSITIONS: dict[Execution, frozenset[Execution]] = {
    Execution.NOT_ASSESSED: frozenset(
        {Execution.PLANNED, Execution.IN_PROGRESS, Execution.BLOCKED, Execution.CANCELLED}
    ),
    Execution.PLANNED: frozenset(
        {Execution.NOT_ASSESSED, Execution.IN_PROGRESS, Execution.BLOCKED, Execution.CANCELLED}
    ),
    Execution.IN_PROGRESS: frozenset({Execution.PLANNED, Execution.BLOCKED, Execution.CANCELLED}),
    Execution.BLOCKED: frozenset({Execution.PLANNED, Execution.IN_PROGRESS, Execution.CANCELLED}),
    Execution.COMPLETED: frozenset({Execution.IN_PROGRESS}),  # reopen (reason required)
    Execution.CANCELLED: frozenset({Execution.PLANNED, Execution.NOT_ASSESSED}),  # reason required
}
REASON_REQUIRED_FROM = frozenset({Execution.COMPLETED, Execution.CANCELLED})

REVIEW_TRANSITIONS: dict[Review, frozenset[Review]] = {
    Review.UNREVIEWED: frozenset(
        {Review.IN_REVIEW, Review.ACCEPTED, Review.DISPUTED, Review.REJECTED}
    ),
    Review.IN_REVIEW: frozenset({Review.ACCEPTED, Review.DISPUTED, Review.REJECTED}),
    Review.ACCEPTED: frozenset({Review.DISPUTED, Review.IN_REVIEW}),
    Review.DISPUTED: frozenset({Review.IN_REVIEW, Review.ACCEPTED, Review.REJECTED}),
    Review.REJECTED: frozenset({Review.IN_REVIEW}),
}
