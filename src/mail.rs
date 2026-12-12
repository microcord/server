//! Outgoing mail. With `mail.smtp_url` set, messages go out over SMTP in the
//! background; without it, each message is written to the server log (and kept
//! in a short in-memory list) so an administrator can pass links on by hand.

use std::collections::VecDeque;
use std::sync::Mutex;

use lettre::message::{header::ContentType, Mailbox};
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

use crate::config::MailConfig;

/// A message the log-only mailer handled.
#[derive(Debug, Clone)]
pub struct Sent {
    pub to: String,
    pub subject: String,
    pub body: String,
}

pub struct Mailer {
    from: Mailbox,
    smtp: Option<AsyncSmtpTransport<Tokio1Executor>>,
    log: Mutex<VecDeque<Sent>>,
}

const LOG_KEEP: usize = 100;

impl Mailer {
    pub fn from_config(cfg: &MailConfig) -> anyhow::Result<Self> {
        let from: Mailbox = cfg.from.parse().map_err(|e| anyhow::anyhow!("mail.from: {e}"))?;
        let smtp = if cfg.smtp_url.is_empty() {
            None
        } else {
            Some(AsyncSmtpTransport::<Tokio1Executor>::from_url(&cfg.smtp_url).map_err(|e| anyhow::anyhow!("mail.smtp_url: {e}"))?.build())
        };
        Ok(Self { from, smtp, log: Mutex::new(VecDeque::new()) })
    }

    /// Whether mail really leaves the server.
    pub fn delivers(&self) -> bool {
        self.smtp.is_some()
    }

    /// Queues a plain-text message. Delivery runs in the background, so the
    /// caller's response time doesn't show whether an address exists.
    pub fn send(&self, to: &str, subject: &str, body: String) {
        let Some(smtp) = self.smtp.clone() else {
            tracing::info!(%to, %subject, %body, "mail not configured; message written to the log instead");
            let mut log = self.log.lock().unwrap();
            if log.len() == LOG_KEEP {
                log.pop_front();
            }
            log.push_back(Sent { to: to.into(), subject: subject.into(), body });
            return;
        };
        let to_box: Mailbox = match to.parse() {
            Ok(m) => m,
            Err(e) => {
                tracing::warn!(%to, error = %e, "not sending mail to an invalid address");
                return;
            }
        };
        let msg = match Message::builder().from(self.from.clone()).to(to_box).subject(subject).header(ContentType::TEXT_PLAIN).body(body) {
            Ok(m) => m,
            Err(e) => {
                tracing::warn!(error = %e, "could not build mail");
                return;
            }
        };
        let to = to.to_string();
        tokio::spawn(async move {
            if let Err(e) = smtp.send(msg).await {
                tracing::warn!(%to, error = %e, "mail delivery failed");
            }
        });
    }

    /// Messages the log-only mailer handled, oldest first (empty when SMTP is set).
    pub fn logged(&self) -> Vec<Sent> {
        self.log.lock().unwrap().iter().cloned().collect()
    }
}
