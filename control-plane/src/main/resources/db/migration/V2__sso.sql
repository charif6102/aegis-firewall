-- Single sign-on: how each account authenticates, and its stable id at the identity provider.
ALTER TABLE user_accounts ADD COLUMN auth_source VARCHAR(16) NOT NULL DEFAULT 'local';
ALTER TABLE user_accounts ADD COLUMN external_id VARCHAR(255);
CREATE UNIQUE INDEX user_accounts_external_id ON user_accounts (external_id);
