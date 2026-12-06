-- name: AddAuditEntry :exec
INSERT INTO audit_log (user_id, user_email, action, entity, entity_id, detail, ip_address, request_id)
VALUES (?, ?, ?, ?, ?, ?, ?, ?);
-- name: ListAuditEntries :many
-- Newest first. An empty action means every action. Who made an entry is the email address
-- stored with it, which outlives the account. An entry written by the version of the app
-- before that address was stored has none, and is given its user's while that user exists.
SELECT
  audit_log.id,
  audit_log.created_at,
  audit_log.action,
  audit_log.entity,
  audit_log.detail,
  audit_log.ip_address,
  audit_log.request_id,
  CAST(COALESCE(audit_log.user_email, users.email, '') AS TEXT) AS user_email
FROM
  audit_log
LEFT JOIN users
  ON users.id = audit_log.user_id
WHERE
  CAST(sqlc.arg(action) AS TEXT) = ''
  OR audit_log.action = CAST(sqlc.arg(action) AS TEXT)
ORDER BY
  audit_log.id DESC
LIMIT sqlc.arg(page_size) OFFSET sqlc.arg(skip);
-- name: CountAuditEntries :one
SELECT
  COUNT(*)
FROM
  audit_log
WHERE
  CAST(sqlc.arg(action) AS TEXT) = ''
  OR action = CAST(sqlc.arg(action) AS TEXT);
