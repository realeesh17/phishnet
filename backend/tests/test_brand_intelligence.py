from app.brand_intelligence import detect_brand_impersonation
from app.url_parser import parse_url


def test_canonical_brand_domain_is_not_flagged() -> None:
    assert detect_brand_impersonation(parse_url("https://www.paypal.com/login")) == []


def test_one_character_brand_typo_returns_explainable_match() -> None:
    matches = detect_brand_impersonation(parse_url("https://paypa1.com/login"))

    assert len(matches) == 1
    assert matches[0].brand == "PayPal"
    assert matches[0].technique == "typosquatting"
    assert 0.8 <= matches[0].similarity < 1.0
    assert matches[0].risk_contribution <= 0.25


def test_unicode_confusable_brand_returns_homograph_match() -> None:
    matches = detect_brand_impersonation(
        parse_url("https://\u0440\u0430ypal.com/login")
    )

    assert len(matches) == 1
    assert matches[0].brand == "PayPal"
    assert matches[0].technique == "homograph"
    assert "confusable" in matches[0].evidence.lower()


def test_brand_in_unrelated_subdomain_is_reported_separately() -> None:
    matches = detect_brand_impersonation(
        parse_url("https://microsoft.example.com/login")
    )

    assert len(matches) == 1
    assert matches[0].brand == "Microsoft"
    assert matches[0].technique == "misleading_subdomain"
    assert matches[0].observed_domain == "example.com"


def test_unrelated_domain_is_not_flagged() -> None:
    assert detect_brand_impersonation(parse_url("https://news.example.com/")) == []
