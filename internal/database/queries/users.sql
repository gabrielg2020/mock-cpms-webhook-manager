-- name: GetUserByEmail :one
SELECT
  *
FROM
  users
WHERE
  email = ?;
-- name: GetSignedInUser :one
SELECT
  users.id,
  users.email,
  users.display_name,
  users.role,
  users.team_id,
  users.session_key,
  users.must_change_password,
  teams.name AS team_name
FROM
  users
  LEFT JOIN teams ON teams.id = users.team_id
WHERE
  users.id = ?;
-- name: GetUserPasswordHash :one
SELECT
  password_hash
FROM
  users
WHERE
  id = ?;
-- name: ChangeOwnPassword :execrows
-- Replaces nothing unless the password is still the one that was checked. The user has
-- chosen this password themselves, so they no longer have to change it. The new key ends
-- every session they have, apart from the one that is given it.
UPDATE users
SET
  password_hash = sqlc.arg(new_hash),
  session_key = sqlc.arg(session_key),
  must_change_password = 0
WHERE
  users.id = sqlc.arg(id)
  AND users.password_hash = sqlc.arg(current_hash);
-- name: CountFailedSignIn :one
UPDATE users
SET
  failed_logins = failed_logins + 1
WHERE
  id = ?
RETURNING
  failed_logins;
-- name: LockUser :exec
UPDATE users
SET
  locked_until = ?,
  failed_logins = 0
WHERE
  id = ?;
-- name: ClearFailedSignIns :exec
UPDATE users
SET
  failed_logins = 0,
  locked_until = NULL
WHERE
  id = ?;
-- name: ListUsers :many
-- The email column ignores capitals, so the order does too.
SELECT
  users.id,
  users.email,
  users.display_name,
  users.role,
  users.team_id,
  teams.name AS team_name,
  users.locked_until,
  users.must_change_password,
  users.version
FROM
  users
  LEFT JOIN teams ON teams.id = users.team_id
ORDER BY
  users.email;
-- name: GetUserAccount :one
SELECT
  users.id,
  users.email,
  users.display_name,
  users.role,
  users.team_id,
  teams.name AS team_name,
  users.locked_until,
  users.must_change_password,
  users.version
FROM
  users
  LEFT JOIN teams ON teams.id = users.team_id
WHERE
  users.id = ?;
-- name: CreateUser :one
-- Returns no row when a user already has the email address, whatever its capitals. An
-- administrator is given no team, whatever is asked for. The password is one that
-- somebody else chose, so the user must change it.
INSERT INTO users (email, display_name, password_hash, role, team_id, must_change_password, session_key)
VALUES (
  sqlc.arg(email),
  sqlc.arg(display_name),
  sqlc.arg(password_hash),
  sqlc.arg(role),
  CASE WHEN sqlc.arg(role) = 'member' THEN CAST(sqlc.narg(team_id) AS INTEGER) END,
  1,
  sqlc.arg(session_key)
)
ON CONFLICT DO NOTHING
RETURNING id;
-- name: UpdateUser :execrows
-- Changes nothing unless the user is still the one the form was drawn for, at the version
-- it was drawn from. The email address is part of that, because a user who is given a
-- deleted user's ID starts at version 1 as well. Nobody changes the role of the account
-- they are acting as, and an administrator is not made a member unless another
-- administrator is left. An administrator is given no team, whatever is asked for.
UPDATE users
SET
  display_name = sqlc.arg(display_name),
  role = sqlc.arg(role),
  team_id = CASE WHEN sqlc.arg(role) = 'member' THEN sqlc.narg(team_id) END,
  version = version + 1
WHERE
  users.id = sqlc.arg(id)
  AND users.email = sqlc.arg(email)
  AND users.version = sqlc.arg(version)
  AND (
    users.role = sqlc.arg(role)
    OR users.id != sqlc.arg(acting_user_id)
  )
  AND (
    users.role != 'admin'
    OR sqlc.arg(role) = 'admin'
    OR EXISTS (
      SELECT
        1
      FROM
        users AS admins
      WHERE
        admins.role = 'admin'
        AND admins.id != users.id
    )
  );
-- name: ResetUserPassword :execrows
-- Replaces nothing unless the user is still the one that was checked, and never the
-- password of the account doing it. The new key ends every session the user has. A lock
-- left by wrong passwords is lifted, because the password they were guesses at has gone.
UPDATE users
SET
  password_hash = sqlc.arg(password_hash),
  session_key = sqlc.arg(session_key),
  must_change_password = 1,
  failed_logins = 0,
  locked_until = NULL
WHERE
  users.id = sqlc.arg(id)
  AND users.email = sqlc.arg(email)
  AND users.id != sqlc.arg(acting_user_id);
-- name: DeleteUser :execrows
-- Deletes nothing unless the user is still the one that was checked. Nobody deletes the
-- account they are acting as, and an administrator is not deleted unless another is left.
DELETE FROM users
WHERE
  users.id = sqlc.arg(id)
  AND users.email = sqlc.arg(email)
  AND users.version = sqlc.arg(version)
  AND users.id != sqlc.arg(acting_user_id)
  AND (
    users.role != 'admin'
    OR EXISTS (
      SELECT
        1
      FROM
        users AS admins
      WHERE
        admins.role = 'admin'
        AND admins.id != users.id
    )
  );
