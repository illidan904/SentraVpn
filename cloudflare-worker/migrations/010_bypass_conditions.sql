-- Migration 010: Unconditional Node Import (`bypass_conditions`)
-- Allows admins to import anti-censorship nodes and subscription links
-- without strict TLS/Reality/SNI/transport rejections while preserving
-- full outbound parameters in the Quality Engine.

ALTER TABLE donated_outbounds ADD COLUMN bypass_conditions INTEGER NOT NULL DEFAULT 0;
ALTER TABLE subscription_sources ADD COLUMN bypass_conditions INTEGER NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS idx_donated_bypass_conditions ON donated_outbounds(bypass_conditions);
CREATE INDEX IF NOT EXISTS idx_sub_sources_bypass_conditions ON subscription_sources(bypass_conditions);
