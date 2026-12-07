-- A change to a user is made against the version its form was drawn from, as a change to
-- a webhook is. Users that are already there start at 1. Counting a wrong password or
-- locking an account does not change the version.
ALTER TABLE users ADD COLUMN version INTEGER NOT NULL DEFAULT 1;

-- Set when an administrator chooses a password for someone, who must then choose their own.
ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0 CHECK (must_change_password IN (0, 1));

-- A session holds the key its user had at sign-in, and stops working when the user's key is
-- no longer that one. The key is replaced whenever the password changes, which signs the
-- user out everywhere. Users that are already there keep an empty key, which is what a
-- session made before this migration holds, so nobody is signed out by it.
ALTER TABLE users ADD COLUMN session_key TEXT NOT NULL DEFAULT '';

-- SQLite gives a deleted user's ID to the next user added, and a session only holds an ID
-- and a key. A column added to a table cannot have a random default, so this gives a key to
-- a user added without one, as the previous version of the app adds them. A user added
-- from now on therefore never has the empty key, and a session left over from a deleted
-- user never matches whoever is given its ID.
CREATE TRIGGER users_session_key_when_added
AFTER INSERT ON users
WHEN NEW.session_key = ''
BEGIN
  UPDATE users SET session_key = lower(hex(randomblob(16))) WHERE id = NEW.id;
END;

-- An audit entry keeps the email address of whoever made it, so that it still says who
-- after that user is deleted. Entries that are already there are given theirs.
ALTER TABLE audit_log ADD COLUMN user_email TEXT;

UPDATE audit_log
SET user_email = (SELECT users.email FROM users WHERE users.id = audit_log.user_id);
