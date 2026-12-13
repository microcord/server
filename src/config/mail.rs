//! Outgoing mail: verification links, password resets and emailed codes.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MailConfig {
    /// SMTP server as a URL, e.g. `smtps://user:pass@smtp.example.com` (implicit TLS, port 465)
    /// or `smtp://user:pass@smtp.example.com:587?tls=required` (STARTTLS).
    /// Empty means no mail is sent: each message is written to the server log instead.
    pub smtp_url: String,
    /// The From header, e.g. `dcb <noreply@example.com>`.
    pub from: String,
    /// Base URL of the web client that opens links in mail (`{web_url}/verify#token=...`).
    /// Empty uses `api.public_url`.
    pub web_url: String,
    /// How long a verification link stays valid, in seconds.
    pub verify_ttl_secs: i64,
    /// How long a password reset or one-time login link stays valid, in seconds.
    pub reset_ttl_secs: i64,
    /// How long an emailed code stays valid, in seconds.
    pub code_ttl_secs: i64,
    /// Wrong guesses allowed for one emailed code.
    pub code_attempts: i32,
    /// Offer one-time login links in password reset mail to accounts without two-factor.
    pub one_time_login: bool,
    /// Send a verification link when an account registers with an email address.
    pub verify_on_register: bool,
    /// With no `smtp_url`, still make new accounts verify by the link written to the log
    /// (an administrator passes it on). Off: they start verified, since no mail can reach them.
    pub verify_without_smtp: bool,
}

impl Default for MailConfig {
    fn default() -> Self {
        Self {
            smtp_url: String::new(),
            from: "dcb <noreply@localhost>".into(),
            web_url: String::new(),
            verify_ttl_secs: 86_400,
            reset_ttl_secs: 3_600,
            code_ttl_secs: 900,
            code_attempts: 5,
            one_time_login: true,
            verify_on_register: true,
            verify_without_smtp: false,
        }
    }
}

impl MailConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        if !self.smtp_url.is_empty() && !(self.smtp_url.starts_with("smtp://") || self.smtp_url.starts_with("smtps://")) {
            anyhow::bail!("mail.smtp_url must start with smtp:// or smtps://");
        }
        if self.from.parse::<lettre::message::Mailbox>().is_err() {
            anyhow::bail!("mail.from is not a valid address: {}", self.from);
        }
        for (k, v) in [("verify_ttl_secs", self.verify_ttl_secs), ("reset_ttl_secs", self.reset_ttl_secs), ("code_ttl_secs", self.code_ttl_secs)] {
            if v <= 0 {
                anyhow::bail!("mail.{k} must be positive");
            }
        }
        if self.code_attempts < 1 {
            anyhow::bail!("mail.code_attempts must be at least 1");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_smtp_url_and_from() {
        assert!(MailConfig::default().validate().is_ok());
        let bad_url = MailConfig { smtp_url: "http://mail.example.com".into(), ..Default::default() };
        assert!(bad_url.validate().is_err());
        let bad_from = MailConfig { from: "not an address".into(), ..Default::default() };
        assert!(bad_from.validate().is_err());
        let ok = MailConfig { smtp_url: "smtps://u:p@smtp.example.com".into(), ..Default::default() };
        assert!(ok.validate().is_ok());
        assert!(crate::mail::Mailer::from_config(&ok).unwrap().delivers());
    }
}
