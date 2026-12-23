-- SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-TrustStackers-Commercial
-- Copyright (C) 2026 Trust Stackers

-- 0022_identities_superseded_by.sql
-- PostgreSQL copy of @p2p-trust-stack/core migrations/0022_identities_superseded_by.sql.
-- See the SQLite original for the full rationale.

ALTER TABLE identities ADD COLUMN superseded_by TEXT;
