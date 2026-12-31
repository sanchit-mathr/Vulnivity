# PHASE-T2 — Canonical Attack Surface & Multi-Asset Pipeline Plan

> **Status:** Planning (Not Yet Implemented)  
> **Prerequisites:** `PHASE-T1` implemented (`200039d`) · Current HEAD `4d55d56` · Alembic head `c3e402ab172d`  
> **Aligned Docs:** [VULNIVITY_VISION.md](VULNIVITY_VISION.md) (§3.2, §3.3, §5.4–5.5) · [TO_BE_ARCHITECTURE.md](TO_BE_ARCHITECTURE.md) (§3.2, §3.4) · [TRANSITION_ARCHITECTURE.md](TRANSITION_ARCHITECTURE.md) (ADR-001, ADR-005, ADR-008) · [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md)

---

## 1. Executive Summary & Objectives

**PHASE-T2** transforms Vulnivity from a primary-target-only flat inventory collector into a **connected, scope-safe, prioritized attack surface mapping & multi-asset assessment pipeline**.

### Core Objectives
1. **Canonical Attack Surface Graph (`Asset → Endpoint ↔ Technology`):** Enforce real relational foreign keys, enable SQLite `PRAGMA foreign_keys=ON`, normalize URLs/assets, persist DNS resolution data (`A`/`AAAA`/`CNAME`), link parent/child assets (`primary → subdomain → http_service`, `host → network_service`), and associate every endpoint and technology with its owning asset (plus optional endpoint-level technology links).
2. **Explicit Candidate-to-Scope Promotion:** Introduce deterministic `scope_status` classification (`in_scope`, `candidate`, `promoted`, `out_of_scope`, `excluded`, `rejected`), prevent reconnaissance from ever auto-expanding authorized scope (`ADR-005`), and expose audited operator-confirmed promotion/rejection APIs without mutating historical `scope_snapshot` records.
3. **Proper Attack Surface Mapping & Endpoint Risk Prioritization:** Upgrade endpoint mapping (redirect-safe fetching, bounded OpenAPI/Swagger parsing, JS/form/API context, parameter risk tagging without storing values, cautious auth-boundary inference) and score every endpoint and host deterministically (`0–100`) with explainable factor breakdowns.
4. **Bounded Multi-Asset Scanning (Phases 2–6):** Feed authorized primary + bounded secondary in-scope `http_service` assets into Technology Detection, Endpoint Mapping, Configuration Checks, TLS Checks, ZAP, Nuclei, and CVE Intelligence — strictly gated by per-profile host/URL/depth/request/time caps and truthful coverage accounting.
5. **Attack Surface Explorer UI:** Upgrade `/assessments/:id/recon` into an engagement-centric **Attack Surface Explorer** with a hierarchical Surface Map/Tree view, candidate review & scope promotion workflow, risk-prioritized endpoints with score breakdowns, multi-asset technology stack views, and per-asset scan coverage visibility.

---

## 2. Verified AS-IS Gaps (Grounded in Current Codebase)

| Area | Current State & Source Evidence | Operational Impact |
| --- | --- | --- |
| **Unpopulated FKs & Missing SQLite FK Enforcement** | `endpoints.asset_id` and `technologies.asset_id` exist as nullable FKs without `ondelete` or indexes in [models.py](../backend/database/models.py#L259-L326) and [93e489a89520_initial_schema.py](../backend/database/migrations/versions/93e489a89520_initial_schema.py#L72-L115). [database.py](../backend/database/database.py#L13-L25) never executes `PRAGMA foreign_keys=ON`. [orchestrator.py](../backend/core/orchestrator.py) never passes `asset_id` to `persist_technology()` or `persist_endpoint()`, nor `parent_asset_id` to `persist_subdomain_candidate()` or `persist_network_service()`. | Orphaned flat lists — impossible to tell which host owns an endpoint or runs a technology. |
| **Dedup Discards IDs & Collapses Multi-Asset Tech** | In [result_normalizer.py](../backend/core/result_normalizer.py#L32-L198), `persist_*` returns `None` on duplicate hit. `persist_live_host` matches raw URL strings (`https://host` ≠ `https://host/`). `persist_technology` dedups by `(assessment_id, technology_name)` only — ignoring `asset_id` — and drops `TechnologyDetection.category`. `persist_endpoint` skips merging parameters, sources, or status codes across tools. | Lost parent IDs prevent FK linking; `nginx 1.24` on primary hides `nginx 1.18` on `api.target`. |
| **DNS Resolution Discarded** | [orchestrator.py](../backend/core/orchestrator.py#L571-L580) runs `resolve_hostnames()` via [dns_discovery.py](../backend/modules/reconnaissance/dns_discovery.py) and only logs `resolved_count`. | No subdomain → IP → Nmap `network_service` mapping. |
| **No Structured Scope Status or Promotion Flow** | `Asset` has no `scope_status`; [result_normalizer.py](../backend/core/result_normalizer.py#L86-L97) embeds `[IN SCOPE]` / `[OUT OF SCOPE — not scanned]` into `evidence`, which [reconnaissance.py](../backend/api/routes/reconnaissance.py#L31-L36) masks to `"Withheld"`. [scope.py](../backend/api/routes/scope.py#L28-L35) blocks all scope edits once `status != PENDING`. | UI cannot show scope state; operators cannot review or promote discovered candidates after recon. |
| **Primary-Target-Only Phases 3–6** | Phase 2 probes up to 5 in-scope subdomains and persists them, then Phases 3–6 only consume `assessment.target_url` and a single `self._cached_host_result` ([orchestrator.py](../backend/core/orchestrator.py#L581-L1335)). CVE matching takes `[:5]` tech rows and hardcodes `affected_url=target`. | Secondary in-scope services discovered in Phase 2 are never fingerprinted, crawled, or tested. |
| **Redirect Scope Check Ordering** | [endpoint_mapper.py](../backend/modules/mapping/endpoint_mapper.py#L97-L238) uses `follow_redirects=True` and checks `scope.is_in_scope(str(resp.url))` *after* the redirect completes; [cors_assessment.py](../backend/modules/vulnerability_assessment/cors_assessment.py#L45-L49) also uses `follow_redirects=True` without per-hop checks. | Risk of contacting out-of-scope or internal/metadata hosts via redirect hops during multi-asset scans. |
| **No API Spec Parsing or Endpoint Prioritization** | `endpoint_mapper.py` records `/openapi.json`, `/swagger.json`, `/graphql` only as bare `GET` rows without extracting paths/methods/params. `Endpoint` has no category, parameter risk tags, auth-inference source, or `priority_score`. | Every URL is treated equally; testers get noise (`.css`, `.png`) mixed with `/api/admin/users`. |
| **Single-Target Adapter Interfaces** | [zap_adapter.py](../backend/integrations/zap_adapter.py#L633-L763) configures a context regex and runs spider/active/alerts for a single `target_url`. [nuclei_adapter.py](../backend/integrations/nuclei_adapter.py#L131-L169) runs `["-u", target]`. | Multi-asset execution needs a bounded per-asset loop with shared time/request budget and per-asset error isolation. |
| **Flat Reconnaissance UI** | [Reconnaissance.tsx](../frontend/src/pages/Reconnaissance.tsx) displays three unlinked tables with no hierarchy, scope badges, promotion actions, priority sorting, or coverage breakdown. | Analysts cannot navigate the attack surface visually or understand scan gaps. |
| **Scope Port Validation Gap** | `ScopeType.PORT` exists in [models.py](../backend/database/models.py#L62-L70), but [scope_manager.py](../backend/core/scope_manager.py) ignores `scope_type == "port"`. | Noted for alignment with `PHASE-T3` `ExecutionPolicy` (documented in §11). |

---

## 3. Scope Boundaries (PHASE-T2 vs T3–T6)

To prevent scope creep and keep PRs reviewable, PHASE-T2 strictly owns the attack surface model, scope promotion, prioritization, bounded multi-asset pipeline, and explorer UI.

| Included in PHASE-T2 | Explicitly Deferred |
| --- | --- |
| `Asset`, `Endpoint`, `Technology` FK enforcement + `endpoint_technologies` M:N table + SQLite `PRAGMA foreign_keys=ON` | Centralized `ExecutionPolicy` & declarative stage registry / selective stage execution (**T3**) |
| Canonical URL/asset normalization, DNS metadata persistence, multi-source provenance merge | 4-state `ToolManager` readiness & `test_catalog.json` coverage states (**T3**) |
| `scope_status` classification, explicit candidate promotion/rejection APIs, immutable `scope_snapshot` preservation | `PAUSED`/`ARCHIVED` assessment lifecycle transitions (**T3**) |
| Endpoint categorization, parameter risk tagging (keys only), auth-boundary inference, explainable `priority_score` & host `exposure_score` | `observations` table (`1:N` under `Finding`), `Finding.asset_id`/`endpoint_id` FKs, `Finding.affected_asset` population, `_version_lte()` NVD CPE range matching (**T4**) |
| Bounded multi-asset execution across Phases 2–6 + per-asset `scan_status` coverage accounting | Manual HTTP Repeater, `http_exchanges`, `investigation_notes`, Burp XML/JSON interop (**T5**) |
| Redirect-safe hop-by-hop scope/SSRF helper for mapping & config checks | `AuthProfile`, authenticated session propagation, `POST /findings/{id}/retest`, JSON/SARIF exports (**T6**) |
| Upgraded Attack Surface Explorer UI (`/assessments/:id/recon`, alias `/attack-surface`) + follow-up assessment seeding from promoted assets | Optional AI analysis layer (explicitly deferred per `ADR-007`) |

---

## 4. Target Canonical Attack Surface Model & Mapping Architecture

### 4.1 Entity-Relationship Model (PHASE-T2 Target)

```mermaid
erDiagram
    ASSESSMENTS ||--o{ SCOPE_ENTRIES : authorizes
    ASSESSMENTS ||--o{ ASSETS : discovers
    ASSESSMENTS ||--o{ ENDPOINTS : maps
    ASSESSMENTS ||--o{ TECHNOLOGIES : detects
    ASSESSMENTS ||--o{ ENDPOINT_TECHNOLOGIES : links
    SCOPE_ENTRIES |o--o{ ASSETS : promotes
    ASSETS |o--o{ ASSETS : parent_child
    ASSETS |o--o{ ENDPOINTS : exposes
    ASSETS |o--o{ TECHNOLOGIES : runs
    ENDPOINTS ||--o{ ENDPOINT_TECHNOLOGIES : uses
    TECHNOLOGIES ||--o{ ENDPOINT_TECHNOLOGIES : observed_on
```

### 4.2 Attack Surface Hierarchy & Mapping Semantics

```mermaid
flowchart TD
    A["Assessment (target_url + immutable scope_snapshot)"] --> P["Primary Asset: http_service (is_primary=true, scope_status=in_scope)"]
    A --> S1["Subdomain Asset: api.target.com (scope_status=in_scope or candidate)"]
    A --> S2["Subdomain Asset: admin-dev.target.com (scope_status=candidate)"]
    S1 --> H1["HTTP Service: https://api.target.com (parent=S1, resolved_ips, cname, exposure_score)"]
    P --> N1["Network Service: 203.0.113.10:443/tcp (parent=P, nmap banner)"]
    S1 -. "resolved_ips match" .-> N1
    P --> T1["Asset Tech: nginx 1.24 (asset_id=P, category=Web Server)"]
    H1 --> T2["Asset Tech: Express 4.18 (asset_id=H1, category=Web Framework)"]
    H1 --> E1["Endpoint: POST /api/v1/users/login (asset_id=H1, category=auth, priority=88)"]
    H1 --> E2["Endpoint: GET /api/v1/users?id= (asset_id=H1, category=api, idor_candidate, priority=82)"]
    H1 --> E3["Endpoint: GET /graphql (asset_id=H1, category=api, priority=79)"]
    E3 --- M1["endpoint_technologies"] --- T3["Tech: GraphQL (detection_source=api_spec)"]
```

**Design Decision — No Separate `asset_relations` Graph Table (`ADR-001`):**
- Tree containment (`primary → subdomain → http_service`, `host → network_service`) uses `assets.parent_asset_id`.
- DNS resolution relationships (`hostname → IPs`, `CNAME`) live in `assets.resolved_ips` and `assets.canonical_name` (avoids spurious synthetic IP `Asset` rows unless an IP is explicitly scoped or scanned).
- Asset-to-Endpoint (`1:N`) uses `endpoints.asset_id`.
- Asset-to-Technology (`1:N`) uses `technologies.asset_id`.
- Endpoint-specific Technology observations (`M:N`, e.g., `/graphql` → `GraphQL`, `/wp-login.php` → `WordPress`, `/assets/jquery.min.js` → `jQuery`) use the lightweight `endpoint_technologies` junction table instead of duplicating `Technology` rows across hundreds of endpoints.
- **Asset-wide technologies** (e.g., `nginx`, `Cloudflare`, `PHP`) attach only to `technologies.asset_id` — they are *not* fanned out into `endpoint_technologies` for every route.

### 4.3 Canonical Normalization Rules (New Helper: `backend/core/attack_surface.py`)

| Entity | Canonical Key Format | Normalization Rules |
| --- | --- | --- |
| **`http_service` Asset** | `http_service:{scheme}://{host}[:{non_default_port}]` | Lowercase scheme & IDNA host; strip trailing `.`, strip `:80` for `http` and `:443` for `https`, keep non-default ports (`:8080`, `:8443`); wrap IPv6 in `[...]`; strip path/query/fragment for asset identity. |
| **`subdomain` Asset** | `subdomain:{host}` | Lowercase IDNA hostname, strip trailing `.`, no scheme/port. |
| **`network_service` Asset** | `network_service:{ip}:{port}/{proto}` | Normalized IP (`ipaddress.ip_address`), integer port `1–65535`, lowercase protocol (`tcp`/`udp`). |
| **`Endpoint`** | `{METHOD} {scheme}://{host}[:{non_default_port}]{norm_path}[?{sorted_param_keys}]` | Uppercase HTTP method; `posixpath.normpath` keeping trailing `/` distinction for non-root paths if meaningful (collapse duplicate `//`, decode unreserved chars carefully without introducing traversal); strip `#fragment`; sort query **parameter names** (keep deduplication stable regardless of value changes, e.g., `?id=1` and `?id=2` merge into one canonical endpoint!). |
| **`Technology`** | `(assessment_id, asset_id, normalized_name)` | Lowercase trimmed name with alias map (e.g., `node.js` / `nodejs` → `node.js`, `microsoft-iis` → `iis`). Version updated only when evidence supports a more specific version (never guessed). |

### 4.4 Multi-Source Provenance & Upsert Merge Rules

Instead of returning `None` on duplicate hit, `result_normalizer.py` **always returns the canonical ORM row** (`(record, created: bool)` or record directly with backward-compatible wrappers) and performs non-destructive enrichment:

- **Asset upsert:**
  - Append new source to `discovery_sources` (deduplicated list, preserve order).
  - Upgrade `confidence` only upward (`low < medium < high`).
  - Fill previously `NULL` fields (`parent_asset_id`, `status_code`, `title`, `webserver`, `resolved_ips`, `canonical_name`, `reachable`).
  - **Never** downgrade `scope_status` from `promoted`/`excluded`/`rejected` during automated re-discovery!
  - Recompute `exposure_score`.
- **Endpoint upsert:**
  - Append new source to `discovery_sources` (e.g., `["robots.txt", "html_form", "katana"]`).
  - Merge `parameters` keys and `parameter_metadata` (union of locations `query`/`form`/`path`/`body`/`openapi` and risk tags; **never** store secret values).
  - Fill `status_code`, `content_type`, `discovered_from_url`, `authentication_required` + `auth_inference_source` if previously `NULL` (prefer direct observed HTTP response over static link inference).
  - Recompute `endpoint_category`, `is_api`, `is_form`, `has_params`, `priority_score`, `priority_tier`, `priority_reasons`.
- **Technology upsert (scoped per `(assessment_id, asset_id, normalized_name)`):**
  - Append new source to `detection_sources`.
  - Upgrade `confidence` upward; fill `version` if missing (prefer higher-confidence/more-specific version, preserving raw evidence snippet truncated & sanitized).
  - Fill `category` from `TechnologyDetection.category` if missing.
  - Append sanitized evidence with separator (` | `, capped at 2,000 chars to avoid unbounded growth).

---

## 5. Database Schema & Migration Plan

- **New Alembic revision:** `down_revision = "c3e402ab172d"` (e.g. `d4f8a1b2c3e4_canonical_attack_surface.py`)
- **Compatibility:** Strictly additive nullable or defaulted columns + one new junction table. Use `op.batch_alter_table(...)` for SQLite compatibility and verify `render_as_batch=True` in [migrations/env.py](../backend/database/migrations/env.py).

### 5.1 SQLite Foreign Key Enforcement
In [database.py](../backend/database/database.py), register a SQLAlchemy connect event listener (only for `sqlite` dialect):
- Execute `PRAGMA foreign_keys=ON` on every new connection.
- Also execute `PRAGMA busy_timeout=5000` so concurrent API reads during background multi-asset commits don't hit transient lock errors.

### 5.2 Column & Index Additions

#### Table: `assets`
| Column | Type | Null / Default | Purpose |
| --- | --- | --- | --- |
| `canonical_key` | `String(1024)` | nullable (backfilled) | Normalized identity key (§4.3) |
| `host` | `String(255)` | nullable | Normalized hostname or IP |
| `port` | `Integer` | nullable | Service port (e.g., `443`, `8443`, `22`) |
| `scheme` | `String(10)` | nullable | `http` / `https` / `tcp` / `udp` |
| `scope_status` | `String(32)` | NOT NULL, default `'candidate'` | `in_scope` \| `candidate` \| `promoted` \| `out_of_scope` \| `excluded` \| `rejected` |
| `scope_entry_id` | `String(36)` | nullable, FK `scope_entries.id ON DELETE SET NULL` | Linked scope rule created by explicit promotion (or matching rule) |
| `is_primary` | `Boolean` | NOT NULL, default `false` | True for the normalized `assessment.target_url` asset |
| `reachable` | `Boolean` | nullable | Last observed HTTP reachability |
| `status_code` | `Integer` | nullable | Observed HTTP status on base URL |
| `title` | `String(512)` | nullable | Sanitized HTML `<title>` |
| `webserver` | `String(255)` | nullable | Observed `Server` / `httpx` webserver string |
| `resolved_ips` | `JSON` | nullable | List of DNS A/AAAA IP strings from `dns_discovery.py` |
| `canonical_name` | `String(255)` | nullable | DNS CNAME / canonical hostname |
| `discovery_sources` | `JSON` | nullable | Deduplicated list of discovery sources |
| `exposure_score` | `Integer` | NOT NULL, default `0` | Host-level exposure score (`0–100`) |
| `scan_status` | `String(32)` | NOT NULL, default `'not_scanned'` | `not_scanned` \| `scanned` \| `partial` \| `skipped_cap` \| `skipped_scope` \| `failed` |
| `last_scanned_at` | `DateTime(tz)` | nullable | Timestamp of last Phase 3–6 execution on this asset |
| `promoted_at` | `DateTime(tz)` | nullable | UTC timestamp when explicitly promoted |
| `promoted_by` | `String(255)` | nullable | Operator username from authenticated session |
| `promotion_notes` | `Text` | nullable | Operator authorization rationale (sanitized) |

**Indexes & FK adjustments:**
- `ix_assets_assessment_scope` on `(assessment_id, scope_status)`
- `ix_assets_assessment_canonical` (unique) on `(assessment_id, canonical_key)` *after backfill deduplication*
- `ix_assets_parent_asset_id` on `(parent_asset_id)`
- Recreate `parent_asset_id` FK with `ON DELETE SET NULL`.

#### Table: `endpoints`
| Column | Type | Null / Default | Purpose |
| --- | --- | --- | --- |
| `canonical_url` | `String(2048)` | nullable (backfilled) | Normalized URL for dedup & origin matching |
| `endpoint_category` | `String(50)` | nullable | `auth` \| `admin` \| `api` \| `file_ops` \| `payment_pii` \| `dynamic_form` \| `redirect_ssrf` \| `injection_sink` \| `source_map` \| `static_asset` \| `general` |
| `parameter_metadata` | `JSON` | nullable | List of `{"name": str, "locations": [str], "risk_tags": [str]}` (**no values!**) |
| `discovery_sources` | `JSON` | nullable | Deduplicated source list (`katana`, `html_form`, `openapi`, etc.) |
| `discovered_from_url` | `String(2048)` | nullable | Referrer page, JS file, or API spec that exposed this route |
| `auth_inference_source` | `String(64)` | nullable | `status_401` \| `status_403` \| `login_redirect` \| `openapi_security` \| `unverified` |
| `priority_score` | `Integer` | NOT NULL, default `0` | Deterministic exposure/risk score (`0–100`) |
| `priority_tier` | `String(16)` | NOT NULL, default `'low'` | `critical` \| `high` \| `medium` \| `low` |
| `priority_reasons` | `JSON` | nullable | List of `{"factor": str, "weight": int, "reason": str}` |
| `is_api` | `Boolean` | NOT NULL, default `false` | True for API/OpenAPI/GraphQL/REST routes |
| `is_form` | `Boolean` | NOT NULL, default `false` | True for HTML forms or state-changing form endpoints |
| `has_params` | `Boolean` | NOT NULL, default `false` | True when query/form/path/body parameters exist |
| `last_seen_at` | `DateTime(tz)` | nullable | Most recent discovery timestamp |

**Indexes & FK adjustments:**
- `ix_endpoints_asset_id` on `(asset_id)`
- `ix_endpoints_assessment_priority` on `(assessment_id, priority_score)`
- `ix_endpoints_assessment_category` on `(assessment_id, endpoint_category)`
- `ix_endpoints_assessment_method_canonical` on `(assessment_id, http_method, canonical_url)`
- Recreate `asset_id` FK with `ON DELETE SET NULL`.

#### Table: `technologies`
| Column | Type | Null / Default | Purpose |
| --- | --- | --- | --- |
| `normalized_name` | `String(255)` | nullable (backfilled) | Lowercased canonical tech name |
| `category` | `String(100)` | nullable | Preserves `TechnologyDetection.category` (Web Server, Framework, CMS, DB, etc.) |
| `detection_sources` | `JSON` | nullable | Deduplicated source list |
| `last_seen_at` | `DateTime(tz)` | nullable | Most recent detection timestamp |

**Indexes & FK adjustments:**
- `ix_technologies_asset_id` on `(asset_id)`
- `ix_technologies_assessment_asset_name` on `(assessment_id, asset_id, normalized_name)`
- Recreate `asset_id` FK with `ON DELETE SET NULL`.

#### New Table: `endpoint_technologies`
| Column | Type | Constraints |
| --- | --- | --- |
| `endpoint_id` | `String(36)` | PK, FK `endpoints.id ON DELETE CASCADE`, indexed |
| `technology_id` | `String(36)` | PK, FK `technologies.id ON DELETE CASCADE`, indexed |
| `assessment_id` | `String(36)` | NOT NULL, FK `assessments.id ON DELETE CASCADE`, indexed |
| `detection_source` | `String(100)` | nullable (`api_spec`, `js_bundle`, `path_signature`, `endpoint_header`) |
| `confidence` | `String(20)` | nullable (`high`, `medium`, `low`) |
| `created_at` | `DateTime(tz)` | NOT NULL |

### 5.3 Safe Migration Backfill & Orphan Cleanup
When upgrading an existing `vulnivity.db`:
1. **Orphan cleanup first:** Set `endpoints.asset_id = NULL`, `technologies.asset_id = NULL`, and `assets.parent_asset_id = NULL` where referenced `assets.id` does not exist (before enabling `PRAGMA foreign_keys=ON`).
2. **Asset backfill:** Compute `canonical_key`, `host`, `port`, `scheme`, `discovery_sources`, `is_primary` (matching normalized `assessment.target_url`). Disambiguate/merge duplicate `(assessment_id, canonical_key)` rows by re-pointing any referencing `asset_id` / `parent_asset_id` to the oldest surviving row before creating the unique index.
3. **Scope status backfill:** Evaluate each existing asset against the assessment's `scope_entries` via `ScopeManager`:
   - Explicitly excluded → `excluded`
   - Matches an allowed scope entry → `in_scope`
   - Otherwise → `candidate` (never auto-promoted!)
4. **Endpoint backfill:** Match endpoint origin `(scheme, host, port)` to the assessment's `http_service` asset (setting `endpoints.asset_id`); compute `canonical_url`, `endpoint_category`, `parameter_metadata` (keys + risk tags only), `priority_score`, `priority_tier`, `priority_reasons`, `is_api`, `is_form`, `has_params`.
5. **Technology backfill:** Only set `technologies.asset_id` to the primary `http_service` asset when the assessment has **exactly 1** `http_service` asset (avoid false attribution on multi-asset historical assessments).
6. **Downgrade path:** Drop `endpoint_technologies`, drop added indexes/columns via `batch_alter_table`, preserving all pre-T2 data.

---

## 6. Candidate-to-Scope Promotion Workflow (`ADR-005`)

### 6.1 State Machine

```mermaid
stateDiagram-v2
    [*] --> in_scope: Primary target or exact match to operator ScopeEntry
    [*] --> candidate: Discovered host outside explicit ScopeEntry (not excluded)
    [*] --> excluded: Matches explicit ScopeEntry exclusion

    candidate --> promoted: POST /assets/{id}/promote (confirm_authorization=true)
    candidate --> rejected: POST /assets/{id}/reject
    candidate --> excluded: POST /assets/{id}/reject (create_exclusion=true)
    rejected --> promoted: POST /assets/{id}/promote (explicit re-review)
    in_scope --> excluded: Explicit ScopeEntry exclusion added
    promoted --> excluded: Explicit exclusion added (pending only)
```

### 6.2 Rules & Safety Invariants
1. **Reconnaissance NEVER mutates `scope_entries`:** `Subfinder`, `Katana`, `httpx`, OpenAPI parsing, and DNS resolution never add entries to `scope_entries`.
2. **Explicit distinction for `domain` rules vs new hosts:**
   - If the operator explicitly configured `scope_type="domain", scope_value="example.com"`, then `api.example.com` (not excluded) matches that pre-authorized rule and is classified `in_scope`.
   - If the operator configured `scope_type="hostname", scope_value="app.example.com"` (the default created by [assessments.py](../backend/api/routes/assessments.py#L67-L74)), then `api.example.com` and `admin.example.com` are classified **`candidate`** and are **not probed or scanned** until explicitly promoted.
3. **Explicit Promotion Requirements (`POST /api/v1/assessments/{id}/assets/{asset_id}/promote`):**
   - Request body: `confirm_authorization: Literal[True]`, `scope_type: "hostname" | "domain" | "ip_address" | "url_path"` (defaults to `hostname` for subdomains/http services, `ip_address` for network service IPs), optional `scope_value` (must match the asset's normalized host/IP — prevents promoting an arbitrary unrelated target through an asset ID), optional `notes` / rationale.
   - Blocked with `HTTP 409` if `assessment.status == RUNNING` (prevents mid-scan scope mutation).
   - Blocked with `HTTP 409` if the asset matches an explicit `exclusion` entry (operator must deliberately adjust exclusions on a `PENDING` or follow-up assessment).
   - Rejects cloud metadata hosts / invalid IPs via `TargetValidator` (`HTTP 422`).
   - Inserts a `ScopeEntry` with provenance description (`"Promoted from candidate asset <id> by <user>"`), sets `asset.scope_status = "promoted"`, `scope_entry_id`, `promoted_at`, `promoted_by`, `promotion_notes`, and re-evaluates sibling/child assets matching the new rule (`candidate → in_scope` classification only, no extra `ScopeEntry` rows).
   - Writes an `ActivityLog` entry (`event_type="asset_scope_promoted"`).
4. **Immutable Historical Snapshots:**
   - Promoting on a `COMPLETED`, `FAILED`, or `CANCELED` assessment **never** alters `assessment.scope_snapshot` from the prior run, and **never** auto-launches a scan.
   - To scan newly promoted assets while preserving full auditability and existing workflow invariants in [test_assessment_workflow.py](../backend/tests/integration/test_assessment_workflow.py):
     - **Option A (Selected for T2):** Provide `POST /api/v1/assessments/{id}/follow-up` (creates a new `PENDING` assessment pre-seeded with the parent's `scope_entries` + promoted entries, target URL, profile, and `authorization_confirmed=False` so the operator explicitly reviews and launches it).
     - **Option B (Deferred to T3):** Targeted single-asset / selective-stage execution inside the same assessment via `ExecutionPolicy` and the declarative stage registry.
   - Existing `POST/PATCH/DELETE /assessments/{id}/scope` routes keep their exact `status == PENDING` lock (`409`) so zero existing API tests break.

---

## 7. Endpoint Mapping, Risk Classification & Prioritization Engine

### 7.1 Enhanced Attack Surface Mapping (`endpoint_mapper.py`)
1. **Redirect-Safe Fetching (New Shared Helper `backend/core/safe_http.py`):**
   - Performs HTTP fetches with `follow_redirects=False` and manually follows up to `max_redirects=5` hops.
   - Every hop runs `ScopeManager.validate_url(next_url)` AND `TargetValidator().validate(next_url)` (blocks metadata IPs `169.254.169.254`, `metadata.google.internal`, `169.254.170.2`, non-HTTP(S) schemes, embedded credentials, and out-of-scope redirects).
   - Reused by `endpoint_mapper.py`, `cors_assessment.py`, `information_disclosure.py`, and `live_host_detection.py` (Python fallback).
2. **Bounded OpenAPI / Swagger Parsing (Active Profiles Only, `probe_api_docs=True`):**
   - When `/openapi.json`, `/swagger.json`, `/api/openapi.json`, or `/v2/api-docs` returns HTTP 200 with JSON content-type:
     - Cap response size at `512 KB`, cap parsed operations at `200`, never resolve external `$ref` URLs.
     - Extract concrete `(method, path)` entries, parameter names + locations (`query`, `path`, `header`, `body`), `security` requirement presence (`authentication_required=True`, `auth_inference_source="openapi_security"` when non-empty), `is_api=True`, `discovery_source="openapi"`, `discovered_from_url=doc_url`.
     - If `servers`/`paths` yield GraphQL or OpenAPI markers, attach `endpoint_technologies` (`OpenAPI` / `Swagger` / `GraphQL`).
3. **Bounded JS & Form Extraction:**
   - Raise JS bundle inspection cap per primary asset from `5` to profile-aware (`passive: 3`, `standard: 8`, `comprehensive: 12`; secondary assets capped at `3`).
   - Record `discovered_from_url` on every extracted link, form action, and JS API route so testers can trace *where* an endpoint was found.
   - Preserve HTML form `method`, `enctype`, and input `name` attributes with location `"form"` (never capture `value="..."`, especially CSRF/hidden tokens or passwords!).
4. **Cautious Authentication Boundary Inference:**
   - Never guess `authentication_required=False` from a bare `200` on a landing link.
   - Record:
     - `True` (`status_401` / `status_403`) on HTTP 401/403 responses.
     - `True` (`login_redirect`) on 301/302/303/307/308 redirect whose `Location` path matches `/login`, `/signin`, `/auth`, `/sso`, `/oauth`.
     - `True` (`openapi_security`) when OpenAPI operation specifies non-empty `security`.
     - `None` (`unverified`) otherwise.
5. **Endpoint-Level Technology Link Extraction:**
   - Map unmistakable endpoint-specific tech signals into `endpoint_technologies` (e.g., `/graphql` → `GraphQL`, `/openapi.json`/`/swagger.json` → `OpenAPI`, `/wp-login.php` or `/wp-json/` → `WordPress`, `/actuator/*` → `Spring Boot Actuator`, `/assets/jquery*.js` → `jQuery`).

### 7.2 Deterministic Endpoint Prioritization Model (`backend/core/endpoint_prioritizer.py`)

Every endpoint receives an explainable `priority_score` clamped to `[0, 100]` — **no black-box ML or AI**. Every weight is returned in `priority_reasons` so analysts can verify why a route ranks high.

#### Parameter Risk Tags (Key-Name Matching Only — Values Never Read/Stored)
| Risk Tag | Example Parameter Names | Potential Vulnerability Classes |
| --- | --- | --- |
| `auth_param` | `password`, `passwd`, `token`, `otp`, `code`, `mfa`, `reset`, `jwt`, `session`, `api_key`, `role`, `is_admin` | Auth bypass, privilege escalation, credential leaks |
| `redirect_candidate` | `redirect`, `redirect_uri`, `next`, `return`, `return_to`, `goto`, `continue`, `dest` | Open redirect, OAuth redirect abuse |
| `ssrf_candidate` | `url`, `uri`, `callback`, `webhook`, `fetch`, `proxy`, `host`, `endpoint`, `src`, `target` | SSRF |
| `idor_candidate` | `id`, `user_id`, `account_id`, `order_id`, `doc_id`, `invoice_id`, `uuid`, `profile_id`, `{id}` | BOLA / IDOR |
| `file_param` | `file`, `filename`, `path`, `filepath`, `dir`, `download`, `upload`, `template`, `include` | Path traversal, LFI, unrestricted upload |
| `injection_candidate` | `q`, `query`, `search`, `filter`, `sort`, `order`, `sql`, `cmd`, `exec`, `eval`, `expr`, `xml`, `xsl` | SQLi, CMDi, SSTI, XXE, XSS |

#### Scoring Factors (Additive, Clamped `0–100`)
| Factor | Condition | Weight | Rationale |
| --- | --- | --- | --- |
| **HTTP Method** | `POST`, `PUT`, `PATCH`, `DELETE` | `+15` | State-changing operations / CSRF / authz surface |
| **Sensitive Path Category** | `admin` / `debug` / `actuator` / `env` / `.git` | `+30` | Privileged or config-exposure surface |
| | `auth` (`/login`, `/oauth`, `/token`, `/reset`, `/mfa`, `/signup`) | `+25` | Authentication & session lifecycle |
| | `file_ops` (`/upload`, `/download`, `/import`, `/export`) | `+22` | File handling, LFI/SSRF/upload abuse |
| | `payment_pii` (`/billing`, `/checkout`, `/account`, `/users`, `/invoice`) | `+20` | High business-impact data & logic |
| | `source_map` (`.js.map`, `.css.map`) | `+15` | Client source code & internal route exposure |
| | `api` (`/api/`, `/v\d+/`, `/graphql`, `/rest/`, `/openapi.json`) | `+15` | Structured API attack surface |
| **Parameter Risk** | High-risk tags (`auth_param`, `ssrf_candidate`, `file_param`, `injection_candidate`) | `+15` (cap `+25` total across all param tags) | High-value fuzz/manual test sinks |
| | Medium-risk tags (`idor_candidate`, `redirect_candidate`) | `+10` | BOLA / open-redirect candidates |
| | Any parameter present (fallback if no risk tag matched) | `+5` | Input-accepting route |
| **Source & Context** | `html_form` (`is_form=True`) | `+8` | Interactive user input form |
| | `openapi` / `api_discovery` | `+10` | Formal API schema or GraphQL endpoint |
| | `js_api_pattern` (hidden route uncovered in JS) | `+8` | Often less hardened / undocumented |
| | `robots.txt` disallowed path | `+8` | Explicitly hidden/sensitive hint |
| **Response & Auth Signal** | `status_code` in `200, 201, 204, 302, 405, 500` | `+5` (`500` gets `+10`) | Live/interactive or error-leaking route |
| | `status_code` in `401, 403` | `+12` | Protected boundary worth authz testing |
| | `status_code` in `404, 410` | `-15` (unless `robots.txt`/`source_map`/`admin`) | Likely dead route |
| **Asset Exposure Bonus** | Linked asset `exposure_score >= 60` or `is_primary=False` newly exposed service | `+5` | Secondary/non-default services carry shadow-IT risk |
| **Static Asset Clamp** | `endpoint_category == "static_asset"` (`.css`, `.png`, `.svg`, `.woff2`, `.ico`, non-map assets) | Cap at `15` | Prevents static noise from burying real endpoints |

#### Priority Tiers
- `critical`: `80–100`
- `high`: `60–79`
- `medium`: `35–59`
- `low`: `0–34`

**Worked Example:** `POST https://api.target.com/api/v1/users/export?user_id=` (from `openapi`, HTTP `403`):
`+15 (POST) + 22 (file_ops) + 15 (api) + 10 (idor_candidate) + 10 (openapi) + 12 (status 403) = 84` → **`critical`**.

### 7.3 Host/Asset Exposure Score (`0–100`, Used for Secondary Asset Ordering)
- Reachable HTTP service: `+25`
- Non-standard HTTP port (not `80`/`443`): `+15`
- Plaintext HTTP (no HTTPS): `+15`
- Subdomain name matches high-value keywords (`admin`, `api`, `staging`, `dev`, `internal`, `test`, `beta`, `portal`, `auth`, `sso`, `vpn`, `jenkins`, `grafana`): `+20`
- Promoted from candidate (`scope_status == "promoted"`): `+10`
- Additional open non-web network services mapped to same host/IP via `resolved_ips`: `+5` per port (cap `+15`)
- Status `200`/`401`/`403` (active app vs bare redirect/404): `+10`
- Clamped to `[0, 100]`; ties broken deterministically by `canonical_key ASC`.

---

## 8. Bounded Multi-Asset Pipeline (Phases 2–6)

### 8.1 Profile Budgets (`config/scan_profiles.yaml` + `scan_profile_loader.py`)

| Setting | `passive` | `standard` | `comprehensive` | Purpose |
| --- | --- | --- | --- | --- |
| `max_secondary_assets` | `3` | `5` | `10` | Max secondary in-scope `http_service` assets scanned in Phases 3–6 |
| `max_crawl_depth_secondary` | `1` | `2` | `3` | Bounded Katana/crawler depth per secondary asset |
| `max_urls_per_secondary_asset` | `25` | `75` | `150` | Endpoint cap per secondary asset |
| `max_total_urls` (`max_urls`) | `100` | `300` | `500` | Aggregate endpoint cap across all assets |
| `max_js_files_primary` / `secondary` | `3` / `1` | `8` / `3` | `12` / `3` | Bounded JS bundle parsing |
| `max_requests` (existing YAML) | `500` | `2000` | `5000` | Shared request budget tracker across Phases 2–6 |
| `max_secondary_asset_seconds` | `60` | `120` | `240` | Per-secondary-asset timeout ceiling so one slow host cannot starve others |
| `max_cve_technologies` | `0` (disabled) | `10` | `20` | Unique `(normalized_name, version)` pairs checked against NVD/KEV |

### 8.2 Phase-by-Phase Execution Flow

```mermaid
flowchart TD
    P1["Phase 1: Scope Validation (primary target + ScopeManager)"] --> P2["Phase 2: Recon (Subfinder -> DNS persisted -> httpx primary + bounded in-scope subdomains -> Nmap linked by IP)"]
    P2 --> PLAN["Asset Planner: Select Primary FIRST + top-N in_scope http_services by exposure_score"]
    PLAN --> P3["Phase 3: Technology Detection (per live asset -> Technology.asset_id + category)"]
    P3 --> P4["Phase 4: Endpoint Mapping (per planned asset -> Endpoint.asset_id + priority_score + endpoint_technologies)"]
    P4 --> P5["Phase 5: Config Checks (headers/cookies/info_disc + active CORS/redirects per planned asset)"]
    P5 --> P6["Phase 6: Vuln Assessment (per planned asset: ZAP + Nuclei + TLS per unique host:port + deduped CVE per asset)"]
    P6 --> P7["Phase 7: Surface Normalization & Summary (counts, orphans=0, priority distribution, skipped_cap list)"]
    P7 --> P8["Phase 8: Validation Review + OWASP Coverage"]
```

**Concrete Per-Phase Changes:**
- **Phase 2 (Reconnaissance):**
  - Create/upsert `primary_asset` (`is_primary=True`, `scope_status="in_scope"`) immediately on reachable probe (store `self._primary_asset_id` — also fetch/create stub if probe fails so child relationships remain anchored).
  - Persist `SubdomainCandidate` with `parent_asset_id=self._primary_asset_id` and deterministic `scope_status` (`in_scope` if matched by explicit `ScopeEntry` and not excluded; `excluded` if excluded; otherwise `candidate`).
  - Persist `dns_discovery.py` results (`resolved_ips`, `canonical_name`) directly onto matching `subdomain` and `primary` `Asset` rows!
  - Probe bounded `in_scope` subdomains (`max_secondary_assets` or `max_secondary_assets * 2` probe ceiling for reachability triage — **never** probe `candidate` or `excluded` assets!). Persist live `http_service` assets with `parent_asset_id=<subdomain_asset.id>` and inherit `resolved_ips`/`canonical_name`.
  - Persist Nmap `NetworkService` rows with `parent_asset_id` matched by `service.ip` against `Asset.resolved_ips` (fallback: `self._primary_asset_id`). Store `host`, `port`, `scheme=protocol`, `canonical_key`.
  - Store `self._cached_host_results: list[tuple[Asset, LiveHostResult]]` (primary + live secondary `in_scope` hosts) and build deterministic `planned_assets` (primary first, then reachable `in_scope`/`promoted` `http_service` assets ordered by `exposure_score DESC, canonical_key ASC`, capped at `max_secondary_assets`; remaining marked `scan_status="skipped_cap"`!).
- **Phase 3 (Technology Detection):**
  - Loop over `planned_assets` (primary first, then secondary).
  - Run `detect_from_headers`, `detect_from_httpx_output`, and bounded redirect-safe body detection per asset; persist every `Technology` with `asset_id=asset.id` and `category=detection.category`.
  - Link Nmap banner detections to the `network_service` asset's `parent_asset_id` (or matching `http_service` on the same host & port!).
- **Phase 4 (Endpoint Mapping):**
  - Run `map_endpoints()` for each asset in `planned_assets` respecting `max_crawl_depth_secondary`, `max_urls_per_secondary_asset`, and aggregate `max_total_urls` (primary gets first slice so secondary hosts never exhaust the cap!).
  - Persist every `Endpoint` with `asset_id=asset.id`, normalized `canonical_url`, `endpoint_category`, `parameter_metadata`, `priority_score`, `priority_tier`, `priority_reasons`, and `endpoint_technologies` links.
  - Record per-asset `endpoints_discovered`, `endpoints_persisted`, and `high_priority_count` in `job.configuration_snapshot["asset_coverage"]`.
- **Phase 5 (Configuration Assessment):**
  - Iterate `planned_assets` with per-asset `ScopeManager` + `TargetValidator` verification before every request and shared `request_budget`.
  - Run `security_headers`, `cookies`, `info_disclosure` (and active `cors`, `redirects` when `active_scanning=True`) per asset; reuse redirect-safe HTTP client; fetch body once per asset rather than redundantly.
  - Each secondary asset failure is isolated (marks `asset.scan_status="partial"` or `"failed"`, records gap warning, continues remaining assets).
  - Note: Findings keep existing `affected_url=<asset_url>` and `Finding` schema unchanged (FK linkage to `Asset`/`Endpoint` stays in **T4**).
- **Phase 6 (Vulnerability Assessment):**
  - **ZAP:** Reuse single daemon startup per assessment run (amortize Java startup!). Iterate `planned_assets` within the shared remaining runtime budget: call `configure_context(asset_url, excluded_patterns=...)` + `run_passive_scan(asset_url)` (+ `run_active_scan` if `zap_active=True` and budget remains). Stop cleanly if runtime budget expires or canceled, marking remaining assets `scan_status="partial"` / `"skipped_cap"`.
  - **Nuclei:** Call `scan_with_result(asset_url, ...)` per planned asset within shared remaining budget and per-asset timeout ceiling, preserving all `T1` `disabled_checks` and `extra_excluded_tags` guards! *(Note: `-l` batch mode can be evaluated as a follow-up optimization once per-asset attribution and error isolation are verified.)*
  - **TLS (`testssl.sh` / native `tls_assessment.py`):** Run once per unique HTTPS `(host, port)` across `planned_assets` (avoids redundant handshakes on duplicate aliases).
  - **CVE Intelligence:** Group `Technology` rows by `(normalized_name, version)` (only those with non-null `version`), cap at `max_cve_technologies`, query NVD/KEV once per unique pair, and emit findings referencing the affected asset URL (if multiple assets share the same tech/version, emit per unique affected asset URL with existing finding dedup). *(NVD CPE `_version_lte()` range activation remains strictly in **T4**.)*
  - Update `asset.scan_status` (`scanned` / `partial` / `failed`) and `asset.last_scanned_at`.
- **Phase 7 (Result Normalization & Summary):**
  - Compute and log canonical graph integrity counts: total assets by `scope_status`, endpoints linked vs orphaned (`asset_id IS NULL`), technologies linked vs orphaned, endpoint counts by `priority_tier`, `skipped_cap` count.
  - Commit summary into `job.configuration_snapshot`.

---

## 9. API Contract Changes

All existing routes remain backward compatible (additive fields only). Privacy defaults in [display.py](../backend/api/display.py) and `InventoryRecord` remain strictly enforced.

### 9.1 Enhanced Existing Endpoints
| Endpoint | New Query Params | Notable Response Additions |
| --- | --- | --- |
| `GET /api/v1/assessments/{id}/assets` | `asset_type`, `scope_status`, `scan_status`, `parent_asset_id`, `is_primary`, `search`, `sort` (`exposure_desc` \| `discovered_at`) | `canonical_key`, `parent_asset_id`, `host`, `port`, `scheme`, `scope_status`, `scope_entry_id`, `is_primary`, `reachable`, `status_code`, `title`, `webserver`, `resolved_ips`, `canonical_name`, `discovery_sources`, `exposure_score`, `scan_status`, `last_scanned_at`, `promoted_at`, `promoted_by`, `endpoint_count`, `technology_count`, `high_priority_endpoint_count` |
| `GET /api/v1/assessments/{id}/endpoints` | `asset_id`, `method`, `priority_tier`, `min_priority`, `endpoint_category`, `has_params`, `is_api`, `is_form`, `auth_required`, `discovery_source`, `search`, `sort` (`priority_desc` default \| `discovered_at` \| `path`) | `asset_id`, `asset_value`, `canonical_url`, `endpoint_category`, `parameter_metadata` (keys/locations/risk tags only — values never returned!), `discovery_sources`, `discovered_from_url`, `auth_inference_source`, `priority_score`, `priority_tier`, `priority_reasons`, `is_api`, `is_form`, `has_params`, `technologies` (`[{id, name, version, detection_source}]`) |
| `GET /api/v1/assessments/{id}/technologies` | `asset_id`, `category`, `confidence`, `detection_source`, `search` | `asset_id`, `asset_value`, `normalized_name`, `category`, `detection_sources`, `endpoint_count` |
| `GET /api/v1/assessments/{id}/recon-summary` | *(unchanged)* | Preserves all existing fields + adds `scope_status_counts`, `endpoint_priority_counts`, `endpoint_category_counts`, `asset_scan_status_counts`, `candidates_pending_review`, `orphaned_endpoints`, `orphaned_technologies`, `truncated_by_cap` |

### 9.2 New Endpoints
| Method & Path | Purpose & Guards |
| --- | --- |
| `GET /api/v1/assessments/{id}/attack-surface` | Hierarchical Attack Surface Explorer payload (`nodes`, `edges`, asset tree with grouped endpoint clusters & tech chips, `summary`, `truncated: bool`, capped at `max_nodes` default `500`). Supports filters: `scope_status`, `min_priority`, `asset_id`. |
| `GET /api/v1/assessments/{id}/assets/{asset_id}` | Detailed asset record: parent, children, DNS resolution, promotion audit info, linked technologies, top prioritized endpoints, scan status. |
| `POST /api/v1/assessments/{id}/assets/{asset_id}/promote` | Explicit candidate → scope promotion. Requires `confirm_authorization: true`, `scope_type`, optional `scope_value` (validated to match asset), optional `notes`. Rejects `RUNNING` (`409`), explicit exclusions (`409`), metadata/invalid hosts (`422`). Inserts `ScopeEntry`, updates `scope_status="promoted"`, logs `asset_scope_promoted`. |
| `POST /api/v1/assessments/{id}/assets/{asset_id}/reject` | Marks `candidate` as `rejected` (or `excluded` when `create_exclusion=true` on `PENDING` / follow-up-eligible states). Blocks `is_primary` (`422`) and `RUNNING` (`409`). |
| `POST /api/v1/assessments/{id}/assets/promote-bulk` | Bounded batch promotion (max `25` IDs, single transaction, identical guards per asset). |
| `POST /api/v1/assessments/{id}/endpoints/reprioritize` | Pure-DB deterministic recalculation of `endpoint_category`, `parameter_metadata`, `priority_score`, `priority_tier`, `priority_reasons`, and asset `exposure_score`. No network traffic. |
| `POST /api/v1/assessments/{id}/follow-up` | Creates a new `PENDING` assessment copying target, profile, `scope_entries` (including promoted entries), with `authorization_confirmed=False` so promoted candidates can be assessed cleanly without mutating historical `scope_snapshot`. |

---

## 10. Frontend Plan: Attack Surface Explorer UI

Keep route `/assessments/:id/recon` backward compatible and add alias `/assessments/:id/attack-surface`.

### 10.1 Views & Components
1. **Header & Summary Strip**
   - KPI cards: **Total Assets**, **In-Scope / Promoted**, **Candidates Awaiting Review** (highlighted CTA when `> 0`), **Critical/High Endpoints**, **Technologies**, **Scan Coverage** (`scanned / skipped_cap / failed`).
   - Quick action: **"Create Follow-Up Assessment"** button when promoted assets exist on a finished assessment.
2. **View Switcher (5 Modes)**
   - **Surface Map (Default when data exists):** Interactive hierarchical tree + clean SVG/CSS node-link Attack Surface Map (`Primary` → `Subdomains` → `HTTP Services` & `Network Services` → `Tech Stack chips` + `Endpoint Clusters` grouped by category with risk & scope badges). Clicking any node opens a right-hand **Detail Inspector** (parent/children, DNS IPs/CNAME, linked tech, top endpoints, promote/reject controls).
   - **Assets Table:** Filters for `scope_status`, `asset_type`, `scan_status`, search. Shows scope pill (`in_scope`, `promoted`, `candidate`, `excluded`, `rejected`), exposure score, resolved IPs, endpoint/tech counts, scan status badge, and **Promote** / **Reject** actions (plus bulk selection for candidates).
   - **Endpoints Table (Risk-Prioritized):** Default sorted by `priority_score DESC`. Filters for `asset_id`, `priority_tier`, `endpoint_category`, `http_method`, `has_params`, `is_api`, `auth_required`, `discovery_source`, search. Expandable row shows: **Priority Score Breakdown** (every factor + weight + reason), parameter names with location & risk badges (values always hidden), `discovered_from_url`, `auth_inference_source`, and linked endpoint technologies.
   - **Technologies View:** Toggle **Group by Technology** (showing asset spread count, e.g., `"on 3 assets"`) vs **Group by Asset** (showing each service's full stack + category + version + source).
   - **Coverage & Cap Report:** Explicitly lists which `in_scope` `http_service` assets ran through Phases 3–6, which hit `skipped_cap` (with profile cap shown), which failed/partial-timed-out, and which `candidate` assets were intentionally excluded from scanning.
3. **Candidate Promotion Modal**
   - Shows asset value, discovery source, parent host, resolved IPs.
   - Allows selecting `scope_type` (`hostname` default, optional `domain`/`ip_address`), rationale notes, and **mandatory unchecked authorization confirmation checkbox**.
   - Clearly explains that historical `scope_snapshot` records are immutable and offers to launch a follow-up assessment after promotion.
4. **`AssessmentDetails.tsx` Integration**
   - Enhance the existing recon link button with a candidate-review badge (`N candidates`) and quick jump to `/assessments/:id/recon`.

### 10.2 Planned Frontend Files
- `frontend/src/services/reconService.ts` — extend types + add `attackSurface`, `assetDetail`, `promoteAsset`, `rejectAsset`, `promoteBulk`, `reprioritize`, `createFollowUp`.
- `frontend/src/pages/Reconnaissance.tsx` — refactor into **Attack Surface Explorer** container.
- `frontend/src/components/attack-surface/SurfaceMap.tsx` — interactive hierarchy tree + node-link SVG map with cluster collapse and node inspector.
- `frontend/src/components/attack-surface/PromoteAssetModal.tsx` — operator-confirmed scope promotion modal.
- `frontend/src/components/attack-surface/PriorityBreakdown.tsx` — explainable score bar + factor list.
- `frontend/src/components/attack-surface/CoverageTab.tsx` — per-asset scan status & cap disclosure panel.
- `frontend/src/pages/AssessmentDetails.tsx` — add candidate count badge on Explorer link.
- `frontend/src/App.tsx` — add `/assessments/:id/attack-surface` route alias.

---

## 11. Security, Privacy & Reliability Safeguards

1. **Zero Auto-Expansion of Scope:** Discovery modules never modify `scope_entries`; `candidate` and `excluded` assets are never probed, resolved beyond passive discovery, crawled, or scanned.
2. **Hop-by-Hop Redirect & SSRF Defense (`safe_http.py`):** Every redirect hop checks `ScopeManager` and `TargetValidator` (metadata IPs, non-HTTP(S) schemes, embedded credentials, ambiguous path encodings).
3. **Profile Caps & Resource Starvation Guard:** Primary target executes first; secondary assets obey `max_secondary_assets`, `max_urls_per_secondary_asset`, `max_total_urls`, `max_requests`, and `max_secondary_asset_seconds`. Exceeded hosts are truthfully recorded as `skipped_cap`.
4. **OpenAPI / XML Safety:** Reject OpenAPI bodies `> 512 KB`, cap parsed paths at `200`, never follow external `$ref`, validate methods against allowlist, keep DOCTYPE/ENTITY rejection for `sitemap.xml`.
5. **Privacy & Secret Redaction:** `parameter_metadata` stores **only** parameter names, locations, and risk tags — never values. `display_location()` and `InventoryRecord` masking remain active on all inventory APIs; `promotion_notes` and `title` pass through `_sanitize_text()`.
6. **Promotion Integrity:** `confirm_authorization=true` required, `scope_value` constrained to match asset, `RUNNING` assessments blocked (`409`), explicit exclusions blocked (`409`), historical `scope_snapshot` immutable, every action audited in `ActivityLog`.
7. **Known Adjacent Gap Noted for T3:** `ScopeType.PORT` is accepted by the model enum but not yet enforced inside `ScopeManager.validate_url()` — handle consistently when centralizing `ExecutionPolicy` in `PHASE-T3`.

---

## 12. Ordered Workstreams & File Change Matrix

| WS | Workstream | Key Files (New / Modified) | Dependency |
| --- | --- | --- | --- |
| **WS1** | **DB Schema, SQLite FK Pragma & Backfill Migration** | `backend/database/database.py` (M), `backend/database/models.py` (M), `backend/database/migrations/versions/<rev>_canonical_attack_surface.py` (N), `backend/database/migrations/env.py` (verify batch mode) | None |
| **WS2** | **Canonical Normalization, Scope Classification & Safe HTTP** | `backend/core/attack_surface.py` (N), `backend/core/safe_http.py` (N), `backend/core/result_normalizer.py` (M) | WS1 |
| **WS3** | **Endpoint Prioritizer & Enhanced Mapping** | `backend/core/endpoint_prioritizer.py` (N), `backend/modules/mapping/endpoint_mapper.py` (M), `backend/modules/reconnaissance/technology_detection.py` (M — minor alias/category hygiene), `backend/modules/vulnerability_assessment/cors_assessment.py` (M — redirect-safe) | WS2 |
| **WS4** | **Profile Caps & Bounded Multi-Asset Orchestrator** | `config/scan_profiles.yaml` (M), `backend/core/scan_profile_loader.py` (M), `backend/core/orchestrator.py` (M), `backend/modules/vulnerability_assessment/information_disclosure.py` (M — redirect-safe) | WS2, WS3 |
| **WS5** | **Attack Surface, Promotion & Follow-Up APIs** | `backend/api/routes/reconnaissance.py` (M), `backend/api/routes/assessments.py` (M — `/follow-up`), `backend/api/schemas/attack_surface_schemas.py` (N), `backend/reporting/report_data.py` (M — include `scope_status` / `priority_tier` safely) | WS1–WS4 |
| **WS6** | **Attack Surface Explorer UI** | `frontend/src/services/reconService.ts` (M), `frontend/src/pages/Reconnaissance.tsx` (M), `frontend/src/components/attack-surface/*` (N), `frontend/src/pages/AssessmentDetails.tsx` (M), `frontend/src/App.tsx` (M) | WS5 |
| **WS7** | **Tests, Migration Rehearsal & Verification** | New unit, integration, security & frontend tests (§13) | WS1–WS6 |

*(M = Modify, N = New)*

---

## 13. Verification, Test Matrix & Acceptance Criteria

### 13.1 Test Matrix
- **Unit (`backend/tests/unit/test_attack_surface.py`, `test_endpoint_prioritizer.py`, `test_safe_http.py`):**
  - Canonical key normalization (default ports, trailing slashes, IPv6, uppercase hosts, sorted query params, fragments).
  - Multi-source upsert merges (`discovery_sources`, `parameter_metadata`, `confidence` upgrade-only, never overwriting `promoted`/`excluded`).
  - Per-asset technology dedup (`nginx 1.24` on primary + `nginx 1.18` on `api.` both preserved!).
  - Endpoint priority scoring for every factor, static-asset cap (`<= 15`), 404 penalty, parameter risk tagging (keys only, zero secret value leakage), work-example assertions.
  - Host `exposure_score` ranking and deterministic tie-breaking.
  - OpenAPI parser bounds (`> 512 KB`, `> 200` ops, external `$ref` ignored, security flags → `auth_inference_source`).
  - `safe_http` blocking cross-scope redirect, `169.254.169.254` redirect, and `file://` redirect hop.
- **Migration & FK Integrity (`backend/tests/unit/test_migration_t2.py`):**
  - Apply `c3e402ab172d` → populate legacy rows (including orphaned `asset_id`, duplicate `https://host` + `https://host/`, multi-asset tech rows) → upgrade to T2 head → verify orphan cleanup, canonical dedup, `scope_status` backfill, endpoint linking, single-asset tech linking, zero false multi-asset tech attribution → verify downgrade & re-upgrade.
  - Verify SQLite `PRAGMA foreign_keys=ON` rejects invalid FK inserts.
- **Integration (`backend/tests/integration/test_attack_surface_api.py`, `test_multi_asset_pipeline.py`):**
  - Full candidate → promote → `ScopeEntry` created → `ActivityLog` written → sibling re-classified → historical `scope_snapshot` untouched → `follow-up` assessment created with `authorization_confirmed=False`.
  - Guards: `confirm_authorization=false` (`422`), `RUNNING` (`409`), excluded host (`409`), mismatched `scope_value` (`422`), reject primary (`422`).
  - Bounded multi-asset orchestrator run (mocked adapters): verifies primary runs first, secondary assets up to `max_secondary_assets` run Phases 3–6 with linked `asset_id`, excess assets marked `skipped_cap`, `candidate` assets **never** probed/scanned, ZAP daemon starts once across assets, Nuclei preserves T1 `disabled_checks`, TLS deduplicates `(host, port)`, CVE checks deduped `(name, version)` pairs and sets affected asset URLs, failure on secondary #1 does not fail primary or secondary #2.
  - Privacy check: `GET /endpoints`, `GET /assets`, `GET /attack-surface` never leak query/form values or raw evidence.
  - Existing regression suite (`test_phase3_api.py`, `test_assessment_workflow.py`, `test_phase_t1.py`, `test_phase5_api.py`, `test_ssrf_protection.py`) passes without modification.
- **Frontend (`vitest` / component tests + `tsc` + `vite build`):**
  - Surface Map renders hierarchy, scope pills, priority clusters, and truncated banner when `truncated=true`.
  - Promote modal keeps Submit disabled until authorization checkbox is checked and calls exact payload.
  - Endpoints tab sorts by `priority_desc` and renders factor breakdown without displaying parameter values.

### 13.2 Mandatory Verification Commands (`ADR-008`)
Run inside `vulnivity/` (with `.venv` activated for backend):
- `ruff check backend`
- `mypy backend`
- `pytest`
- `npm --prefix frontend run lint`
- `npm --prefix frontend test` *(if configured)*
- `npm --prefix frontend run build`

### 13.3 Exit Criteria (Definition of Done)
1. Fresh run on a multi-host lab target produces `orphaned_endpoints == 0` and `orphaned_technologies == 0` for all scanned HTTP services, with accurate `parent_asset_id` links and persisted DNS `resolved_ips`.
2. Discovered hosts outside explicit `scope_entries` remain `candidate` and generate **zero** outbound requests in Phases 2–6 until explicitly promoted.
3. Explicit promotion creates an audited `ScopeEntry`, flips `scope_status="promoted"`, leaves historical `scope_snapshot` intact, and enables clean follow-up assessment creation.
4. Endpoints are categorized, tagged (keys only), deterministically scored (`0–100`) with inspectable factor breakdowns, and ranked high-risk first in the Explorer UI.
5. Secondary in-scope `http_service` assets are scanned within profile caps; excess hosts are visibly reported as `skipped_cap`.
6. All `ruff`, `mypy`, `pytest`, `eslint`, and `vite build` checks pass, and a copy of an existing pre-T2 SQLite database migrates cleanly with zero data loss.

---

## 14. Risks, Mitigations & Open Decisions

### Key Risks
| Risk | Mitigation |
| --- | --- |
| **Multi-asset fan-out & long scan times** | Strict per-profile `max_secondary_assets`, `max_urls_per_secondary_asset`, `max_requests`, and `max_secondary_asset_seconds` ceilings; primary target always runs first; ZAP daemon reused once. |
| **SQLite locking during concurrent API polling + multi-asset writes** | Enable `PRAGMA busy_timeout=5000`, commit per asset/phase batch cleanly, keep transactions short. |
| **Duplicate/orphan rows breaking migration unique index** | Run explicit orphan cleanup and canonical-key merge pass inside migration before applying unique index and enabling `PRAGMA foreign_keys=ON`. |
| **Redirect-based SSRF / out-of-scope leakage** | Funnel all mapping & config probes through `safe_http.py` with `follow_redirects=False` and per-hop `ScopeManager` + `TargetValidator` checks. |
| **Noisy or inflated endpoint priority scores** | Transparent additive weights clamped `[0, 100]`, static-asset cap (`15`), 404 penalty, and pure-DB `/endpoints/reprioritize` endpoint for future tuning. |
| **UI performance on large crawls (500+ endpoints)** | Default server-side pagination on tables, cluster collapsing and `max_nodes=500` cap (`truncated` flag) on `/attack-surface`. |

### Open Decisions to Confirm Before Starting Implementation
1. **Default `scope_type` when promoting a `subdomain` candidate:** Confirm `hostname` (exact host, least privilege — recommended) rather than `domain` wildcard.
2. **Post-run scanning of promoted assets:** Confirm Option A for T2 (create a pre-seeded `PENDING` follow-up assessment via `/follow-up` with `authorization_confirmed=False`) and defer in-place targeted re-runs to `PHASE-T3`.
3. **Default endpoint sort order:** Confirm `priority_desc` as default on `GET /api/v1/assessments/{id}/endpoints` (with `sort=discovered_at` still available).
4. **Surface Map visualization library:** Confirm zero-new-dependency custom interactive SVG/CSS tree + node-link map (recommended to keep bundle lean and offline-safe) vs adding a graph layout library.
