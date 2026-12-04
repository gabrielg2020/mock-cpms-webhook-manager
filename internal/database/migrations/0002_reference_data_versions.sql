-- A change to an environment or an event type is made against the version its form was
-- drawn from, as a change to a webhook is. Rows that are already there start at 1.
ALTER TABLE environments ADD COLUMN version INTEGER NOT NULL DEFAULT 1;
ALTER TABLE event_types ADD COLUMN version INTEGER NOT NULL DEFAULT 1;
