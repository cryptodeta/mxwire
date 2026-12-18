use chrono::Utc;

/// Builder for RFC 3464 `multipart/report; report-type=delivery-status` bounce messages.
#[derive(Debug, Clone)]
pub struct DsnReport {
    pub reporting_mta: String,
    pub original_sender: String,
    pub failed_recipient: String,
    pub status_code: String,
    pub diagnostic_code: String,
}

impl DsnReport {
    /// Render a complete RFC 5322 + RFC 3464 bounce email payload.
    pub fn to_rfc5322(&self) -> Vec<u8> {
        let boundary = "mxwire-dsn-boundary-01";
        let now = Utc::now().to_rfc2822();

        format!(
            "From: Mail Delivery Subsystem <MAILER-DAEMON@{mta}>\r\n             To: <{sender}>\r\n             Date: {now}\r\n             Subject: Undelivered Mail Returned to Sender\r\n             Auto-Submitted: auto-replied\r\n             MIME-Version: 1.0\r\n             Content-Type: multipart/report; report-type=delivery-status; boundary=\"{boundary}\"\r\n             \r\n             --{boundary}\r\n             Content-Type: text/plain; charset=utf-8\r\n             \r\n             Your message to <{rcpt}> could not be delivered.\r\n             Diagnostic: {diag}\r\n             \r\n             --{boundary}\r\n             Content-Type: message/delivery-status\r\n             \r\n             Reporting-MTA: dns; {mta}\r\n             \r\n             Final-Recipient: rfc822; {rcpt}\r\n             Action: failed\r\n             Status: {status}\r\n             Diagnostic-Code: smtp; {diag}\r\n             \r\n             --{boundary}--\r\n",
            mta = self.reporting_mta,
            sender = self.original_sender,
            rcpt = self.failed_recipient,
            status = self.status_code,
            diag = self.diagnostic_code,
        )
        .into_bytes()
    }
}
