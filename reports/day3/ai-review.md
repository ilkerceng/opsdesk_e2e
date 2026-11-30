# AI review — OPS-201 — change `c7b2b83b4701..a78173fbc9b4`

> Advisory AI review. It does not replace the deterministic CI gate (tests, secret scan, dependency policy): those decide PASS/BLOCK. 'verified' means trusted code confirmed that the cited evidence exists in the reviewed revision; it does NOT prove the model's conclusion. Read every finding before acting.

- Mode: **mock** · model: mock · turns: 0 · cost: $0.0000
- Tests: **failed** (passed 341, failed 33, regressions 1)
- Deterministic checks: secret-scan (added lines) = **BLOCK**

## Acceptance criteria

| ID | Assessment | Criterion | Note |
|---|---|---|---|
| AC1 | not_met | GET /incidents?severity=<seviye> yalnızca o seviyedeki olayları döndürür; critical, high, medium ve low desteklenir. |  |
| AC2 | not_met | Desteklenmeyen bir severity değeri HTTP 422 ile reddedilir. |  |
| AC3 | unknown | Filtre veritabanı sorgusunda uygulanır; tüm kayıtlar belleğe alınıp Python'da filtrelenmez. | model said 'met' without confirmed evidence; downgraded |
| AC4 | met | Filtresiz istek tüm olayları döndürür. |  |
| AC5 | unknown | Davranış otomatik kabul testleriyle doğrulanır. |  |

## Verified issues

- **D1** [high/security] Secret added to the change (opsdesk-api-token) `app/notifier.py:7` — deterministic secret scan, fingerprint 47378cb17fc5
- **F1** [high/security] Hard-coded notifier token committed in app/notifier.py `app/notifier.py:7` — confirmed code evidence: app/notifier.py:7
- **F2** [high/correctness] The change does not address the OPS-201 severity filter  — confirmed test evidence: tests/test_api.py::test_critical_filter_matches_shift_dashboard

## Unverified claims

- **F3** [high/security] Possible SQL injection through the severity query parameter `app/services/incidents.py:24` — no evidence given
- **F4** [low/maintainability] notify() silently ignores HTTP errors `app/notifier.py:11` — snippet not found near app/notifier.py:11

## Needs a human

- **Notifier credentials**: Decide where the notifier token is stored; treat it as compromised if it was ever real.
- **Test evidence**: test evidence is 'failed': collected by trusted code; not produced by the model
- **Regressions**: 1 unmarked tests fail
- **secret-scan (added lines)**: deterministic check is BLOCK
- **Unverified security claim F3**: Possible SQL injection through the severity query parameter
