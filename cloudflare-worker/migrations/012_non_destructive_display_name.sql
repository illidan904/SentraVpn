-- Migration 012: Store clean branded display_name separately from unmodified raw configs/URIs
-- Non-destructive renaming is applied only at export/subscription generation time.

ALTER TABLE donated_outbounds ADD COLUMN display_name TEXT;
