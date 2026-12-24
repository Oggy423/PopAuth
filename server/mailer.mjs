// PopAuth mailer: sends a 6-digit login code by email.
// Respects GMAIL_USER / GMAIL_APP_PASSWORD env vars. Falls back to a log-only
// sender when no credentials are configured (dev / local testing).
const USER = process.env.GMAIL_USER || 'popsolutionsX@gmail.com';

let transporter;
function getTransporter() {
  if (transporter) return transporter;
  const { createTransport } = await import('nodemailer');
  if (!process.env.GMAIL_APP_PASSWORD) return null;
  transporter = createTransport({
    host: 'smtp.gmail.com',
    port: 465,
    secure: true,
    auth: { user: USER, pass: process.env.GMAIL_APP_PASSWORD },
  });
  return transporter;
}

export async function sendCode(email, code) {
  const tp = getTransporter();
  if (!tp) {
    console.log(`[mailer] login code for ${email}: ${code} (no GMAIL_APP_PASSWORD configured)`);
    return { ok: true, logged: true };
  }
  await tp.sendMail({
    from: `PopAuth <${USER}>`,
    to: email,
    subject: 'Your PopAuth login code',
    text: `Your PopAuth login code is ${code}. It expires in 10 minutes.`,
    html: `<p>Your PopAuth login code is <b>${code}</b>.</p><p>It expires in 10 minutes.</p>`,
  });
  return { ok: true };
}
