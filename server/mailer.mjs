// Sends the sign-in code email through Gmail (needs a Google "app password", never the normal password).
import nodemailer from 'nodemailer';

export function createGmailMailer({ user, pass }) {
  const transport = nodemailer.createTransport({ service: 'gmail', auth: { user, pass } });
  return {
    async sendCode(to, code) {
      await transport.sendMail({
        from: `PopAuth <${user}>`,
        to,
        subject: `Your PopAuth code is ${code}`,
        text: `Your PopAuth sign-in code is ${code}\n\nIt works for 10 minutes. If you did not ask for it, you can ignore this email.\n\nPopAuth will never ask you for this code, your password or your recovery code by email or phone.`,
        html: `<div style="font-family:system-ui,sans-serif;max-width:420px;margin:auto;padding:24px;color:#1a0f33">
<h2 style="margin:0 0 8px">PopAuth</h2>
<p>Your sign-in code is</p>
<p style="font-size:34px;font-weight:700;letter-spacing:6px;margin:8px 0;color:#7c3aed">${code}</p>
<p>It works for 10 minutes. If you did not ask for it, you can ignore this email.</p>
<p style="color:#6b6480;font-size:13px">PopAuth will never ask you for this code, your password or your recovery code by email or phone.</p></div>`,
      });
    },
  };
}
