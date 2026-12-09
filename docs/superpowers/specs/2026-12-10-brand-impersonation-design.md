# Brand Impersonation Detection Design

## Intent

Add a deterministic, explainable brand-impersonation signal to PhishNet so common typo, homograph, wrong-suffix, and misleading-subdomain patterns appear in reports without replacing the existing heuristic or threat-feed decisions.

## Goals

- Compare registered domains against a small, configurable brand dictionary.
- Detect edit-distance typos, obvious Unicode confusables, brand names on unrelated suffixes, and brand names hidden in subdomains.
- Return structured evidence and a conservative heuristic contribution.
- Preserve the existing API response shape and keep threat-feed matches authoritative.

## Non-goals

- Declaring a website malicious from brand similarity alone.
- Fetching external brand lists or adding a paid service.
- Replacing the existing URL parser, threat feeds, or ML integration.

## Approach

Create `backend/app/brand_intelligence.py` with typed brand definitions, a default dictionary, Unicode-confusable normalization, bounded Levenshtein similarity, and `BrandMatch` results. Integrate the results into the existing analysis flow and `phishing.findings`, adding only a capped heuristic contribution. Unit tests cover exact domains, typos, homographs, suffix changes, misleading subdomains, and false positives.

## Safety and behavior

Exact canonical domains do not produce a finding. Similarity produces an informational or medium heuristic finding, never a threat-intelligence match. The original hostname and normalized comparison form are retained as evidence; query parameters and fragments are not used for brand matching.
