-- name: CreateRefreshToken :exec
INSERT INTO refresh_tokens (token, created_at, updated_at, user_id, expires_at, revoked_at)
VALUES ($1, $2, $3, $4, $5, $6);

-- name: GetUserFromRefreshToken :one
SELECT refresh_tokens.token AS token, refresh_tokens.expires_at, refresh_tokens.revoked_at, users.id AS userID
FROM refresh_tokens
INNER JOIN users
ON refresh_tokens.user_id = users.id
WHERE refresh_tokens.token = $1;

-- name: RevokeRefreshToken :one
UPDATE refresh_tokens
SET revoked_at = $1, updated_at = $1
WHERE token = $2
RETURNING *;
