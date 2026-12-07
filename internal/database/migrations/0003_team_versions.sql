-- A change to a team is made against the version its form was drawn from, as a change to
-- a webhook is. Teams that are already there start at 1.
ALTER TABLE teams ADD COLUMN version INTEGER NOT NULL DEFAULT 1;

-- Two teams may not have names that differ only in their capitals, as MOT and Mot would.
CREATE UNIQUE INDEX teams_name_any_capitals_idx ON teams (name COLLATE NOCASE);
