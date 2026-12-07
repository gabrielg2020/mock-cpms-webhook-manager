-- name: GetTeamByName :one
-- Capitals are ignored, as they are when the database decides whether a name is taken.
SELECT
  *
FROM
  teams
WHERE
  name = ? COLLATE NOCASE;
-- name: ListTeams :many
SELECT
  *
FROM
  teams
ORDER BY
  name COLLATE NOCASE;
-- name: ListTeamUse :many
-- Every team, how many members it has and how many webhooks.
SELECT
  teams.id,
  teams.name,
  teams.version,
  CAST(
    (
      SELECT
        COUNT(*)
      FROM
        users
      WHERE
        users.team_id = teams.id
    ) AS INTEGER
  ) AS members,
  CAST(
    (
      SELECT
        COUNT(*)
      FROM
        webhooks
      WHERE
        webhooks.team_id = teams.id
    ) AS INTEGER
  ) AS webhooks
FROM
  teams
ORDER BY
  teams.name COLLATE NOCASE;
-- name: GetTeamUse :one
SELECT
  teams.id,
  teams.name,
  teams.version,
  CAST(
    (
      SELECT
        COUNT(*)
      FROM
        users
      WHERE
        users.team_id = teams.id
    ) AS INTEGER
  ) AS members,
  CAST(
    (
      SELECT
        COUNT(*)
      FROM
        webhooks
      WHERE
        webhooks.team_id = teams.id
    ) AS INTEGER
  ) AS webhooks
FROM
  teams
WHERE
  teams.id = ?;
-- name: CreateTeam :one
-- Returns no row when a team already has the name, whatever its capitals.
INSERT INTO teams (name)
VALUES (?)
ON CONFLICT DO NOTHING
RETURNING id;
-- name: UpdateTeam :execrows
-- Changes nothing unless the team is still at the version the form was drawn from.
UPDATE teams
SET
  name = ?,
  version = version + 1
WHERE
  id = ?
  AND version = ?;
-- name: DeleteTeam :execrows
-- Deletes nothing unless the team is still the one that was checked, and nothing while it
-- has a member or a webhook.
DELETE FROM teams
WHERE
  teams.id = ?
  AND teams.name = ?
  AND teams.version = ?
  AND NOT EXISTS (
    SELECT
      1
    FROM
      users
    WHERE
      users.team_id = teams.id
  )
  AND NOT EXISTS (
    SELECT
      1
    FROM
      webhooks
    WHERE
      webhooks.team_id = teams.id
  );
