-- name: ListEventTypes :many
SELECT
  *
FROM
  event_types
ORDER BY
  code;
