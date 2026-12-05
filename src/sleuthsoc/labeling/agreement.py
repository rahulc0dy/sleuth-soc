"""Inter-labeller agreement for alert dispositions (Cohen's kappa)."""
from __future__ import annotations

from collections import Counter
from collections.abc import Mapping

from pydantic import BaseModel


class AgreementReport(BaseModel):
    n_items: int
    observed_agreement: float
    expected_agreement: float
    cohen_kappa: float | None
    only_in_a: int
    only_in_b: int
    confusion: dict[str, int]


def cohen_kappa(labels_a: Mapping[str, str], labels_b: Mapping[str, str]) -> AgreementReport:
    """Kappa over items both labellers labelled. ``None`` when chance agreement is 1."""
    common = sorted(set(labels_a) & set(labels_b))
    n = len(common)
    if n == 0:
        return AgreementReport(
            n_items=0, observed_agreement=0.0, expected_agreement=0.0, cohen_kappa=None,
            only_in_a=len(labels_a), only_in_b=len(labels_b), confusion={},
        )
    pairs = [(labels_a[i], labels_b[i]) for i in common]
    observed = sum(a == b for a, b in pairs) / n
    count_a = Counter(a for a, _ in pairs)
    count_b = Counter(b for _, b in pairs)
    expected = sum((count_a[c] / n) * (count_b[c] / n) for c in set(count_a) | set(count_b))
    kappa = None if expected >= 1.0 else (observed - expected) / (1.0 - expected)
    confusion = Counter(f"{a}->{b}" for a, b in pairs)
    return AgreementReport(
        n_items=n,
        observed_agreement=round(observed, 4),
        expected_agreement=round(expected, 4),
        cohen_kappa=None if kappa is None else round(kappa, 4),
        only_in_a=len(set(labels_a) - set(labels_b)),
        only_in_b=len(set(labels_b) - set(labels_a)),
        confusion=dict(sorted(confusion.items())),
    )
