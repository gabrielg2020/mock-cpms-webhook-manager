-- name: GetEnvironmentByName :one
SELECT
  *
FROM
  environments
WHERE
  name = ?;
-- name: ListEnvironmentNames :many
-- What the filter on the webhook list offers.
SELECT
  name
FROM
  environments
ORDER BY
  sort_order,
  name;
-- name: ListEnvironmentsForTeam :many
-- Every environment, and whether the team already has a webhook in it.
-- Team 0 has no webhooks, so for it nothing is taken.
SELECT
  environments.id,
  environments.name,
  environments.is_production,
  CAST(
    EXISTS (
      SELECT
        1
      FROM
        webhooks
      WHERE
        webhooks.environment_id = environments.id
        AND webhooks.team_id = ?
    ) AS INTEGER
  ) AS taken
FROM
  environments
ORDER BY
  environments.sort_order,
  environments.name;
-- name: ListEnvironmentUse :many
-- Every environment, and how many webhooks are in it.
SELECT
  environments.id,
  environments.name,
  environments.is_production,
  environments.sort_order,
  environments.version,
  CAST(
    (
      SELECT
        COUNT(*)
      FROM
        webhooks
      WHERE
        webhooks.environment_id = environments.id
    ) AS INTEGER
  ) AS webhooks
FROM
  environments
ORDER BY
  environments.sort_order,
  environments.name;
-- name: GetEnvironmentUse :one
SELECT
  environments.id,
  environments.name,
  environments.is_production,
  environments.sort_order,
  environments.version,
  CAST(
    (
      SELECT
        COUNT(*)
      FROM
        webhooks
      WHERE
        webhooks.environment_id = environments.id
    ) AS INTEGER
  ) AS webhooks
FROM
  environments
WHERE
  environments.id = ?;
-- name: NextEnvironmentPosition :one
-- One after the last, so a new environment is offered the end of the list.
SELECT
  CAST(COALESCE(MAX(sort_order), 0) + 1 AS INTEGER)
FROM
  environments;
-- name: CreateEnvironment :one
-- Returns no row when an environment already has the name.
INSERT INTO environments (name, is_production, sort_order)
VALUES (?, ?, ?)
ON CONFLICT (name) DO NOTHING
RETURNING id;
-- name: UpdateEnvironment :execrows
-- Changes nothing unless the environment is still at the version the form was drawn from.
UPDATE environments
SET
  name = ?,
  is_production = ?,
  sort_order = ?,
  version = version + 1
WHERE
  id = ?
  AND version = ?;
-- name: DeleteEnvironment :execrows
-- Deletes nothing unless the environment is still the one that was checked, and nothing
-- while a webhook is in it.
DELETE FROM environments
WHERE
  environments.id = ?
  AND environments.name = ?
  AND environments.version = ?
  AND NOT EXISTS (
    SELECT
      1
    FROM
      webhooks
    WHERE
      webhooks.environment_id = environments.id
  );
