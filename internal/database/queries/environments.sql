-- name: GetEnvironmentByName :one
SELECT
  *
FROM
  environments
WHERE
  name = ?;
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
  environments.sort_order;
