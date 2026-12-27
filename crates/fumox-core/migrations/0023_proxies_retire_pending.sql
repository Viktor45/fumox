-- A proxy dropped from its feed under the strict (drop_gate) policy is
-- retired only after at least one T1/T2 attempt: until then the row keeps
-- a pending marker and a reachable queue entry instead of disappearing
-- from check coverage as an unchecked `removed` row.
ALTER TABLE proxies ADD COLUMN retire_pending INTEGER NOT NULL DEFAULT 0;

CREATE INDEX idx_proxies_retire_pending
    ON proxies(retire_pending)
    WHERE retire_pending = 1;
