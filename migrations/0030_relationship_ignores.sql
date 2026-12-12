-- Ignoring a user is separate from the relationship type; a row of type 0
-- (NONE) holds an ignore with no other relationship.
ALTER TABLE relationships ADD COLUMN ignored BOOLEAN NOT NULL DEFAULT false;
-- The note sent with a friend request.
ALTER TABLE relationships ADD COLUMN note TEXT;
