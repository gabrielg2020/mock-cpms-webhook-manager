-- name: AddAuditEntry :exec
INSERT INTO audit_log (user_id, action, entity, entity_id, detail, ip_address, request_id)
VALUES (?, ?, ?, ?, ?, ?, ?);
