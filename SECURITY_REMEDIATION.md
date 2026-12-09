# PhishNet Security Remediation

## V-01: Azure Functions rate-limiting identity collision

| Field | Details |
|---|---|
| Vulnerability ID | V-01 |
| Severity | High |
| Status | Fixed in code; production topology verification required |
| Root cause | Azure Functions' ASGI adapter sets `scope["client"]` to `None`. The previous implementation therefore used the shared `"unknown"` rate-limit and concurrency key for every request. |
| Files changed | `backend/app/security.py`, `backend/tests/test_api.py` |
| Fix implemented | Use Azure's adapter-marked `client-ip` header only when the Azure Functions ASGI scope extension is present. Validate IPv4/IPv6 values and optional ports. Ignore arbitrary `client-ip` headers outside the Azure adapter and never use X-Forwarded-For as a fallback when the proxy peer is unknown. |
| Tests added | Azure scope gating, IPv4 normalization, bracketed IPv6 normalization, invalid-header fallback, X-Forwarded-For non-override, and independent client rate-limit buckets. |
| Tests executed | `pytest -q` — 26 passed, 1 existing Starlette/httpx deprecation warning. `ruff check app/security.py tests/test_api.py` — passed. |
| Commit message | `Enhance client IP handling for Azure Functions and improve IP address normalization` |
| Commit hash | `7ffbf48989e3a3c6fae3409fd1b33433708c48b0` |
| Remaining risks | The repository has no Azure infrastructure or production app-settings file. Before production use, verify that the Function App is reached through the Azure front end that overwrites `client-ip`, restrict any alternate proxy path, and configure Redis-backed rate limiting for multi-instance deployments. Concurrency limiting remains process-local. |

### Manual Azure verification required

The production Function App must not receive traffic through an untrusted proxy that can inject `client-ip`. If Front Door, API Management, or another proxy is introduced, its ingress and trusted-header behavior must be documented and tested before enabling it. `PHISHNET_TRUSTED_PROXY_CIDRS` should remain empty unless exact proxy CIDRs are configured.

## Vulnerability register progress

V-02 through V-18 have not been started in this remediation pass.

### Concurrent repository activity

The V-01 commit also contains `security-backups/V02/http_analyzer.py.original` and `security-backups/V02/main.py.original`, which were not created or staged by this pass. The unrelated working-tree change in `backend/app/http_analyzer.py` was preserved and was not included in any V-01 staging action.
