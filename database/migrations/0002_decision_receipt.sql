-- Decision receipt of each incident: which pipeline stage added which finding type, which rule and which
-- policy version decided (types and rule names only; never prompt text or values).
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS decision JSONB;
