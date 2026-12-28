# SentinelX Security Architecture & Controls

SentinelX applies defense-in-depth across authentication, session management, authorization, multi-tenancy, ingestion integrity, SSRF prevention, and operational safety.

---

## 1. Authentication & Session Lifecycle

Implemented in [`apps/api/src/sentinelx_api/core/security.py`](../apps/api/src/sentinelx_api/core/security.py) and `apps/api/src/sentinelx_api/api/v1/auth.py`.

- **Password Hashing:** `argon2-cffi` (`PasswordHasher`) for salted Argon2id hashes (`hash_password`, `verify_password`).
- **Short-Lived Access + Rotating Refresh Tokens:**
  - `ACCESS_TOKEN_EXPIRE_MINUTES` defaults to `20` minutes (`type="access"`).
  - `REFRESH_TOKEN_EXPIRE_DAYS` defaults to `7` days (`type="refresh"`).
  - Refresh tokens are tracked server-side in `user_sessions` (SHA-256 token hash + `jti` + expiry + `revoked_at`) so logout or admin revocation immediately invalidates active sessions.
- **HttpOnly Cookies + CSRF Double-Submit:**
  - `sx_access_token` (`HttpOnly`, `Path=/`)
  - `sx_refresh_token` (`HttpOnly`, `Path=/api/v1/auth`)
  - `sx_csrf_token` (`HttpOnly=False`, readable by frontend SPA to echo in `X-CSRF-Token` on unsafe methods `POST`, `PATCH`, `PUT`, `DELETE` verified with `hmac.compare_digest`).
  - `COOKIE_SECURE=true` is enforced at startup whenever `SENTINELX_ENV=production` (`Settings.validate_production_safety`).
- **Brute-Force Protection & Rate Limiting:**
  - `SlidingRateLimiter` limits per-client auth/login attempts (`429 Too Many Requests`).
  - Failed login counter triggers account lockout after `AUTH_MAX_FAILED_ATTEMPTS` (default `5`) for `AUTH_LOCKOUT_MINUTES` (default `15` minutes), recorded in `audit_logs`.
- **MFA-Ready Schema:** `users.mfa_enabled` and `users.mfa_secret_encrypted` exist in schema and initial Alembic migration (`0001`). Note: TOTP challenge/enrollment flow is schema-ready and requires configuring an OTP library if enforcing MFA interactively.

---

## 2. Role-Based Access Control (RBAC) & Tenant Isolation

Enforced on every backend route using `require_permissions(...)`, `effective_org_id(...)`, and `assert_tenant_record(...)` — never in the frontend UI alone.

| Role | Scope | Key Restrictions |
| --- | --- | --- |
| `super_admin` | Cross-tenant (`*`) | Full administrative and cross-organization access |
| `org_admin` | Single tenant (`organization_id`) | Manage org users, settings, integrations, ML promotion, playbook approvals |
| `soc_manager` | Single tenant (`organization_id`) | Manage rules, incidents, investigations, threat intel, assets, ML promotion, playbook approvals |
| `security_analyst` | Single tenant (`organization_id`) | Read/ingest events, triage incidents, run AI Copilot, execute dry-run playbooks; cannot approve destructive actions or promote ML models |
| `readonly_auditor` | Single tenant (`organization_id`) | Strictly read-only (`*:read`) across dashboard, events, incidents, reports, and `audit_logs` |

Cross-organization queries are blocked with `403 Forbidden` (requesting another tenant) or `404 Resource not found` (accessing another tenant's record ID directly) for all non-`super_admin` roles.

---

## 3. Production Startup Guardrails

`Settings.validate_production_safety()` refuses startup when `SENTINELX_ENV=production` unless:
1. `JWT_SECRET_KEY` is at least 48 characters and does not contain `CHANGE_ME` or `dev-only`.
2. `SENTINELX_API_DOCS_ENABLED=false` (Swagger/OpenAPI `/docs` and `/redoc` disabled).
3. `COOKIE_SECURE=true`.

---

## 4. Playbook, ML & Integration Safety

- **Approval-Gated Playbooks:** Sensitive response playbooks (`Recommend Endpoint Isolation`, `Recommend Account Disablement`) always require human approval (`requires_approval=True`) via `POST /api/v1/approvals/{id}/decide`. Executions default to `dry_run=True` and produce rollback guidance instead of touching live infrastructure without explicit integration hooks.
- **No Unvalidated Model Promotion:** Model versions trained on synthetic/real data start in `staging`/`candidate` status and require explicit validation metrics and authorized `ml:promote` approval.
- **SSRF Protection:** [`validate_external_ti_url`](../apps/api/src/sentinelx_api/services/intel_service.py) rejects non-HTTPS URLs, `localhost`, loopback (`127.0.0.1`, `::1`), RFC1918 private subnets, and cloud metadata IPs (`169.254.169.254`).
- **Log Redaction:** [`JsonRedactingFormatter`](../apps/api/src/sentinelx_api/core/logging.py) scrubs keys matching `password|secret|token|api_key|authorization|cookie|private_key|reset_token` and inline `Bearer <token>` strings from JSON structured logs.
- **Security Response Headers:** Both FastAPI middleware and [`reverse-proxy.conf`](../infrastructure/docker/nginx/reverse-proxy.conf) enforce `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy`.
