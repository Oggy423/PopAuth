import { getStore } from '@netlify/blobs';
import { createApi } from '../../server/core.mjs';
import { createGmailMailer } from '../../server/mailer.mjs';

const blobs = () => getStore({ name: 'popauth', consistency: 'strong' });
const store = {
  get: (k) => blobs().get(k, { type: 'json' }),
  set: (k, v) => blobs().setJSON(k, v),
  delete: (k) => blobs().delete(k),
};

// Checks a Google ID token with Google and makes sure it was issued for this app
const clientId = process.env.GOOGLE_CLIENT_ID;
const googleVerifier = clientId
  ? async (idToken) => {
      const r = await fetch('https://oauth2.googleapis.com/tokeninfo?id_token=' + encodeURIComponent(idToken));
      if (!r.ok) throw new Error('bad token');
      const t = await r.json();
      if (t.aud !== clientId) throw new Error('wrong app');
      return { email: t.email, emailVerified: t.email_verified === 'true' || t.email_verified === true };
    }
  : null;

const mailer = {
  sendCode: (to, code) => {
    const user = process.env.GMAIL_USER || 'popsolutionsX@gmail.com';
    const pass = process.env.GMAIL_APP_PASSWORD;
    if (!pass) throw new Error('GMAIL_APP_PASSWORD is not set');
    return createGmailMailer({ user, pass }).sendCode(to, code);
  },
};

const api = createApi({
  store,
  mailer,
  googleVerifier,
  allowedOrigins: (process.env.ALLOWED_ORIGINS || 'https://localhost,http://localhost,capacitor://localhost').split(','),
});

export default (request) => api(request);
export const config = { path: '/api/*' };
