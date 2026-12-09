from __future__ import annotations

import unicodedata
from dataclasses import dataclass
from typing import Literal

from .url_parser import ParsedUrl


BrandTechnique = Literal[
    "typosquatting",
    "homograph",
    "wrong_suffix",
    "misleading_subdomain",
]


@dataclass(frozen=True)
class BrandDefinition:
    name: str
    canonical_domain: str
    aliases: tuple[str, ...] = ()


@dataclass(frozen=True)
class BrandMatch:
    brand: str
    canonical_domain: str
    observed_domain: str
    similarity: float
    technique: BrandTechnique
    evidence: str
    risk_contribution: float

    def to_dict(self) -> dict[str, str | float]:
        return {
            "brand": self.brand,
            "canonical_domain": self.canonical_domain,
            "observed_domain": self.observed_domain,
            "similarity": self.similarity,
            "technique": self.technique,
            "evidence": self.evidence,
            "risk_contribution": self.risk_contribution,
        }


DEFAULT_BRANDS = (
    BrandDefinition("PayPal", "paypal.com"),
    BrandDefinition("Google", "google.com"),
    BrandDefinition("Microsoft", "microsoft.com"),
    BrandDefinition("Apple", "apple.com"),
    BrandDefinition("Amazon", "amazon.com"),
    BrandDefinition("Facebook", "facebook.com", ("meta",)),
    BrandDefinition("Instagram", "instagram.com"),
    BrandDefinition("Netflix", "netflix.com"),
)


_CONFUSABLES = str.maketrans(
    {
        "\u0430": "a",  # Cyrillic small a
        "\u0435": "e",  # Cyrillic small ie
        "\u043e": "o",  # Cyrillic small o
        "\u0440": "p",  # Cyrillic small er
        "\u0441": "c",  # Cyrillic small es
        "\u0445": "x",  # Cyrillic small ha
        "\u0456": "i",  # Cyrillic small i
        "\u0458": "j",  # Cyrillic small je
        "\u043c": "m",  # Cyrillic small em
        "\u043d": "h",  # Cyrillic small en
        "\u0442": "t",  # Cyrillic small te
        "0": "o",
    }
)


def detect_brand_impersonation(
    parsed: ParsedUrl,
    brands: tuple[BrandDefinition, ...] = DEFAULT_BRANDS,
) -> list[BrandMatch]:
    """Return conservative, explainable matches for a parsed URL."""

    observed_domain = parsed.registered_domain
    observed_label = _comparison_label(_first_label(observed_domain))
    observed_skeleton = _skeleton(observed_label)
    matches: dict[str, BrandMatch] = {}

    for brand in brands:
        canonical_domain = brand.canonical_domain.lower().rstrip(".")
        if observed_domain.lower().rstrip(".") == canonical_domain:
            continue

        brand_labels = (canonical_domain.split(".", 1)[0], *brand.aliases)
        for brand_label in brand_labels:
            candidate = _registered_domain_match(
                brand,
                brand_label,
                observed_domain,
                observed_label,
                observed_skeleton,
            )
            if candidate is not None:
                _keep_stronger_match(matches, candidate)
                break

        if any(
            _skeleton(_comparison_label(label)) == _skeleton(brand_label)
            for label in parsed.subdomain.split(".")
            if label
            for brand_label in brand_labels
        ):
            candidate = BrandMatch(
                brand=brand.name,
                canonical_domain=canonical_domain,
                observed_domain=observed_domain,
                similarity=1.0,
                technique="misleading_subdomain",
                evidence=(
                    f"The subdomain uses the {brand.name} brand name while the "
                    f"registered domain is {observed_domain}."
                ),
                risk_contribution=0.10,
            )
            _keep_stronger_match(matches, candidate)

    return sorted(matches.values(), key=lambda item: (-item.risk_contribution, item.brand))


def _registered_domain_match(
    brand: BrandDefinition,
    brand_label: str,
    observed_domain: str,
    observed_label: str,
    observed_skeleton: str,
) -> BrandMatch | None:
    normalized_brand = _comparison_label(brand_label)
    brand_skeleton = _skeleton(normalized_brand)
    if observed_skeleton == brand_skeleton and observed_label != normalized_brand:
        return BrandMatch(
            brand=brand.name,
            canonical_domain=brand.canonical_domain,
            observed_domain=observed_domain,
            similarity=1.0,
            technique="homograph",
            evidence=(
                f"The registered label resembles {brand.name} after Unicode confusable "
                "normalization."
            ),
            risk_contribution=0.22,
        )

    distance = _levenshtein_distance(observed_label, normalized_brand)
    similarity = _similarity(distance, observed_label, normalized_brand)
    if observed_label == normalized_brand:
        return BrandMatch(
            brand=brand.name,
            canonical_domain=brand.canonical_domain,
            observed_domain=observed_domain,
            similarity=1.0,
            technique="wrong_suffix",
            evidence=(
                f"The registered label exactly matches {brand.name}, but the "
                f"registered domain is {observed_domain} rather than {brand.canonical_domain}."
            ),
            risk_contribution=0.18,
        )
    if distance <= 2 and similarity >= 0.80:
        return BrandMatch(
            brand=brand.name,
            canonical_domain=brand.canonical_domain,
            observed_domain=observed_domain,
            similarity=similarity,
            technique="typosquatting",
            evidence=(
                f"The registered label is {distance} edit(s) from the {brand.name} "
                f"brand label (similarity {similarity:.2f})."
            ),
            risk_contribution=0.18,
        )
    return None


def _keep_stronger_match(matches: dict[str, BrandMatch], candidate: BrandMatch) -> None:
    existing = matches.get(candidate.brand)
    if existing is None or candidate.risk_contribution > existing.risk_contribution:
        matches[candidate.brand] = candidate


def _first_label(domain: str) -> str:
    return domain.rstrip(".").split(".", 1)[0]


def _comparison_label(value: str) -> str:
    candidate = value.casefold()
    try:
        candidate = candidate.encode("ascii").decode("idna")
    except UnicodeError:
        pass
    return unicodedata.normalize("NFKC", candidate).casefold()


def _skeleton(value: str) -> str:
    return _comparison_label(value).translate(_CONFUSABLES)


def _similarity(distance: int, left: str, right: str) -> float:
    longest = max(len(left), len(right), 1)
    return round(1 - (distance / longest), 2)


def _levenshtein_distance(left: str, right: str) -> int:
    if len(left) < len(right):
        left, right = right, left
    if not right:
        return len(left)

    previous = list(range(len(right) + 1))
    for left_index, left_char in enumerate(left, start=1):
        current = [left_index]
        for right_index, right_char in enumerate(right, start=1):
            current.append(
                min(
                    current[-1] + 1,
                    previous[right_index] + 1,
                    previous[right_index - 1] + (left_char != right_char),
                )
            )
        previous = current
    return previous[-1]
