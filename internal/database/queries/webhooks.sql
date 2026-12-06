-- name: ListWebhooks :many
-- An empty environment means every environment.
SELECT
  webhooks.id,
  webhooks.team_id,
  teams.name AS team_name,
  environments.name AS environment_name,
  environments.is_production,
  webhooks.url,
  webhooks.active
FROM
  webhooks
JOIN teams
  ON teams.id = webhooks.team_id
JOIN environments
  ON environments.id = webhooks.environment_id
WHERE
  CAST(sqlc.arg(environment) AS TEXT) = ''
  OR environments.name = CAST(sqlc.arg(environment) AS TEXT)
ORDER BY
  teams.name COLLATE NOCASE,
  environments.sort_order,
  environments.name;
-- name: ListWebhooksForTeam :many
-- An empty environment means every environment. The team is never optional: the
-- brackets keep the environment from widening the list to other teams.
SELECT
  webhooks.id,
  webhooks.team_id,
  teams.name AS team_name,
  environments.name AS environment_name,
  environments.is_production,
  webhooks.url,
  webhooks.active
FROM
  webhooks
JOIN teams
  ON teams.id = webhooks.team_id
JOIN environments
  ON environments.id = webhooks.environment_id
WHERE
  webhooks.team_id = sqlc.arg(team_id)
  AND (
    CAST(sqlc.arg(environment) AS TEXT) = ''
    OR environments.name = CAST(sqlc.arg(environment) AS TEXT)
  )
ORDER BY
  teams.name COLLATE NOCASE,
  environments.sort_order,
  environments.name;
-- name: GetWebhook :one
SELECT
  webhooks.id,
  webhooks.team_id,
  teams.name AS team_name,
  webhooks.environment_id,
  environments.name AS environment_name,
  environments.is_production,
  webhooks.url,
  webhooks.active,
  webhooks.secret_last4,
  webhooks.version,
  webhooks.updated_at
FROM
  webhooks
JOIN teams
  ON teams.id = webhooks.team_id
JOIN environments
  ON environments.id = webhooks.environment_id
WHERE
  webhooks.id = ?;
-- name: GetWebhookForTeam :one
SELECT
  webhooks.id,
  webhooks.team_id,
  teams.name AS team_name,
  webhooks.environment_id,
  environments.name AS environment_name,
  environments.is_production,
  webhooks.url,
  webhooks.active,
  webhooks.secret_last4,
  webhooks.version,
  webhooks.updated_at
FROM
  webhooks
JOIN teams
  ON teams.id = webhooks.team_id
JOIN environments
  ON environments.id = webhooks.environment_id
WHERE
  webhooks.id = ?
  AND webhooks.team_id = ?;
-- name: ListWebhookEventTypes :many
SELECT
  event_types.id,
  event_types.code,
  event_types.description,
  event_types.version
FROM
  webhook_events
JOIN event_types
  ON event_types.id = webhook_events.event_type_id
WHERE
  webhook_events.webhook_id = ?
ORDER BY
  event_types.code;
-- name: GetWebhookSecret :one
-- The team is part of the question, so the secret of one team's webhook is never
-- the answer to a request about another's.
SELECT
  secret_ciphertext
FROM
  webhooks
WHERE
  id = ?
  AND team_id = ?;
-- name: CreateWebhook :one
-- Returns no row when the team already has a webhook for the environment.
INSERT INTO webhooks (team_id, environment_id, url, secret_ciphertext, secret_last4, active, updated_by)
VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (team_id, environment_id) DO NOTHING
RETURNING id;
-- name: AddWebhookEvent :exec
INSERT INTO webhook_events (webhook_id, event_type_id)
VALUES (?, ?);
-- name: UpdateWebhook :execrows
-- Changes nothing unless the webhook is still the one that was checked: the same team
-- and environment, at the version the form was drawn from.
UPDATE webhooks
SET
  url = ?,
  active = ?,
  version = version + 1,
  updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now'),
  updated_by = ?
WHERE
  id = ?
  AND team_id = ?
  AND environment_id = ?
  AND version = ?;
-- name: RotateWebhookSecret :execrows
-- Replaces nothing unless the webhook is still the one that was checked: the same team
-- and environment, at the version the confirmation page was drawn from.
UPDATE webhooks
SET
  secret_ciphertext = ?,
  secret_last4 = ?,
  version = version + 1,
  updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now'),
  updated_by = ?
WHERE
  id = ?
  AND team_id = ?
  AND environment_id = ?
  AND version = ?;
-- name: DeleteWebhookEvents :exec
DELETE FROM webhook_events
WHERE
  webhook_id = ?;
-- name: DeleteWebhook :execrows
-- Deletes nothing unless the webhook is still the one that was checked.
DELETE FROM webhooks
WHERE
  id = ?
  AND team_id = ?
  AND environment_id = ?;
