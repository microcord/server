-- OpenID Connect: the nonce an app sent to /oauth2/authorize, echoed in the ID token.
ALTER TABLE oauth2_codes ADD COLUMN nonce TEXT;
