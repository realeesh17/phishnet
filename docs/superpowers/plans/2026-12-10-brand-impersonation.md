# Brand Impersonation Detection Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add explainable brand-impersonation and typosquatting evidence to PhishNet without changing the public API contract.

**Architecture:** A focused `brand_intelligence.py` module analyzes the already-parsed `ParsedUrl` using a local typed dictionary and returns structured `BrandMatch` values. The existing FastAPI analysis flow adds the matches to phishing findings and applies a capped heuristic contribution; threat-feed matches remain authoritative.

**Tech Stack:** Python 3.10, dataclasses, standard-library Unicode/sequence utilities, pytest, FastAPI response dictionaries.

**Spec:** `docs/superpowers/specs/2026-12-10-brand-impersonation-design.md`

## Global Constraints

- Do not add external dependencies.
- Preserve existing endpoint paths and response fields.
- Similarity alone must not produce a confirmed-malicious verdict.
- Use tests before production code and run the complete backend suite before commit.
- Do not modify unrelated in-progress security or deployment work.

## Review Focus

- Canonical domains such as `paypal.com` must not self-match.
- One-character substitutions such as `paypa1.com` must produce bounded evidence.
- Unicode confusables must be compared safely without treating every internationalized domain as malicious.
- Brand names in unrelated subdomains must not be mistaken for owned domains.
- Punycode and multi-label registered domains must not crash or produce duplicate matches.

### Task 1: Brand intelligence module and API integration

**Files:**
- Create: `backend/app/brand_intelligence.py`
- Create: `backend/tests/test_brand_intelligence.py`
- Modify: `backend/app/main.py`
- Modify: `backend/app/phishing_analyzer.py`
- Modify: `backend/tests/test_intelligence.py`

**Interfaces:**
- Consumes: `ParsedUrl` from `backend/app/url_parser.py`.
- Produces: `BrandDefinition`, `BrandMatch`, and `detect_brand_impersonation(parsed: ParsedUrl, brands: tuple[BrandDefinition, ...] = DEFAULT_BRANDS) -> list[BrandMatch]`.
- Integration: `build_phishing_analysis(..., brand_matches: list[BrandMatch] | None = None)` returns a `brand_matches` list inside the existing `phishing` object.

- [ ] **Step 1: Write failing unit tests** for exact canonical domains, `paypa1.com`, a Unicode confusable form of PayPal, `microsoft.example.com`, and a non-brand domain.
- [ ] **Step 2: Run the focused tests** and confirm they fail because the module/function does not exist.
- [ ] **Step 3: Implement the typed dictionary, safe normalization, bounded edit-distance comparison, and match result serialization.** Keep the default dictionary small and local; use conservative thresholds and risk contributions.
- [ ] **Step 4: Add the failing API integration assertion** that an analyzed typo domain returns structured `phishing.brand_matches`, a heuristic finding, and a risk contribution while retaining a non-confirmed verdict.
- [ ] **Step 5: Integrate the module** in `main.py` and `phishing_analyzer.py` without changing existing endpoint fields or threat-feed semantics.
- [ ] **Step 6: Run focused and full backend tests** and verify all pass.
- [ ] **Step 7: Review the diff and commit** with `feat(detection): add explainable brand impersonation analysis`.
