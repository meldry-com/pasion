CREATE TABLE registration_policy (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    mode TEXT CHECK (mode IN ('open', 'invite_only', 'closed')),
    revision BIGINT NOT NULL DEFAULT 0
);
INSERT INTO registration_policy DEFAULT VALUES;
