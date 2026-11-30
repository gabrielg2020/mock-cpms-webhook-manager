-- name: GetTeamByName :one
SELECT
  *
FROM
  teams
WHERE
  name = ?;
-- name: ListTeams :many
SELECT
  *
FROM
  teams
ORDER BY
  name;
