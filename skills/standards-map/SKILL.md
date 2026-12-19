---
name: standards-map
description: Cross-reference security findings between OWASP Top 10 (2025), OWASP API Security Top 10 (2023), OWASP LLM Top 10 (2025), OWASP Top 10 for Agentic Applications (2026), CWE, and the Korean KISA / MOIS software security weakness list (49 items, 7 types). Use when labeling a finding with standard IDs, when a report must cite KISA items for Korean public-sector or financial projects, or when asked "which OWASP/CWE/KISA item is this".
---

# Standards map

Every finding should carry IDs from the standards its reader cares about.
Global readers want OWASP and CWE. Korean public-sector, financial and ISMS-P audits want the KISA item name.

## How to label a finding

1. Pick the **CWE** first. It is the most precise and the other lists map from it.
2. Look the CWE up in [mapping.md](mapping.md) to get the OWASP category and the KISA item.
3. If the code is part of an LLM or agent feature, add the LLM (`LLM01`..`LLM10`) or Agentic (`ASI01`..`ASI10`) ID too.
4. If it is an HTTP API, add the API Top 10 ID (`API1`..`API10`).
5. Write labels in this order: `CWE-89 · A05:2025 · K1-01 SQL 삽입`.

If no row fits, give the CWE only. Never invent a KISA item or an OWASP ID.

## Lists covered

| List | Edition | IDs |
|---|---|---|
| OWASP Top 10 | 2025 | A01..A10 |
| OWASP API Security Top 10 | 2023 | API1..API10 |
| OWASP Top 10 for LLM Applications | 2025 | LLM01..LLM10 |
| OWASP Top 10 for Agentic Applications | 2026 | ASI01..ASI10 |
| KISA / MOIS SW security weaknesses (소프트웨어 보안약점 진단가이드; Python·JavaScript 시큐어코딩 가이드 2023) | 2021 | 49 items in 7 types |
| CWE | 4.x | CWE-n |

Editions change. When a list publishes a new edition, update [mapping.md](mapping.md) and this table together.
