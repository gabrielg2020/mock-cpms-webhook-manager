-- name: ListEventTypes :many
SELECT
  *
FROM
  event_types
ORDER BY
  code;
-- name: ListEventTypeUse :many
-- Every event type, and how many webhooks are subscribed to it.
SELECT
  event_types.id,
  event_types.code,
  event_types.description,
  event_types.version,
  CAST(
    (
      SELECT
        COUNT(*)
      FROM
        webhook_events
      WHERE
        webhook_events.event_type_id = event_types.id
    ) AS INTEGER
  ) AS webhooks
FROM
  event_types
ORDER BY
  event_types.code;
-- name: GetEventTypeUse :one
SELECT
  event_types.id,
  event_types.code,
  event_types.description,
  event_types.version,
  CAST(
    (
      SELECT
        COUNT(*)
      FROM
        webhook_events
      WHERE
        webhook_events.event_type_id = event_types.id
    ) AS INTEGER
  ) AS webhooks
FROM
  event_types
WHERE
  event_types.id = ?;
-- name: CreateEventType :one
-- Returns no row when an event type already has the code.
INSERT INTO event_types (code, description)
VALUES (?, ?)
ON CONFLICT (code) DO NOTHING
RETURNING id;
-- name: UpdateEventTypeDescription :execrows
-- Changes nothing unless the event type is still at the version the form was drawn from.
-- The code is not changed: services that receive the event know it by that name.
UPDATE event_types
SET
  description = ?,
  version = version + 1
WHERE
  id = ?
  AND version = ?;
-- name: DeleteEventType :execrows
-- Deletes nothing unless the event type is still the one that was checked, and nothing
-- while a webhook is subscribed to it.
DELETE FROM event_types
WHERE
  event_types.id = ?
  AND event_types.code = ?
  AND NOT EXISTS (
    SELECT
      1
    FROM
      webhook_events
    WHERE
      webhook_events.event_type_id = event_types.id
  );
