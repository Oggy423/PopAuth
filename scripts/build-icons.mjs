// Copies brand icons from the simple-icons package (CC0) into www/icons and builds a lookup index.
// Run with: npm run icons
import * as si from 'simple-icons';
import fs from 'node:fs';
import path from 'node:path';

const out = path.resolve('www/icons');
fs.rmSync(out, { recursive: true, force: true });
fs.mkdirSync(out, { recursive: true });

const norm = (s) => String(s).toLowerCase().normalize('NFKD').replace(/[^a-z0-9]/g, '');
const luminance = (hex) => {
  const [r, g, b] = [0, 2, 4].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255);
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
};

const map = {};   // normalized name -> slug
const color = {}; // slug -> display colour
let count = 0;

for (const icon of Object.values(si)) {
  if (!icon || !icon.slug || !icon.path) continue;
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path d="${icon.path}"/></svg>`;
  fs.writeFileSync(path.join(out, icon.slug + '.svg'), svg);
  for (const key of [icon.slug, icon.title, ...(icon.aliases?.aka || [])]) {
    const k = norm(key);
    if (k && !map[k]) map[k] = icon.slug;
  }
  // dark brand colours (e.g. GitHub black) would vanish on a dark theme, so lighten them
  color[icon.slug] = luminance(icon.hex) < 0.3 ? 'e9e6f5' : icon.hex.toLowerCase();
  count++;
}

// Common names people use that differ from the official icon title
const extra = {
  twitter: 'x', fb: 'facebook', meta: 'meta', aws: 'amazonaws', amazonwebservices: 'amazonaws',
  googlecloud: 'googlecloud', gmail: 'gmail', outlook: 'microsoftoutlook', office365: 'microsoftoffice',
  microsoft365: 'microsoftoffice', azure: 'microsoftazure', stackoverflow: 'stackoverflow',
  epic: 'epicgames', battlenet: 'battledotnet', blizzard: 'battledotnet', ea: 'ea', playstationnetwork: 'playstation',
  psn: 'playstation', onepassword: '1password', proton: 'proton', protonmail: 'protonmail', yahoo: 'yahoo',
  icloud: 'icloud', appleid: 'apple', chatgpt: 'openai', openai: 'openai', claude: 'claude', anthropic: 'anthropic',
};
for (const [k, slug] of Object.entries(extra)) if (fs.existsSync(path.join(out, slug + '.svg'))) map[k] = slug;

fs.writeFileSync(path.join(out, 'index.json'), JSON.stringify({ map, color }));
console.log(`${count} icons, ${Object.keys(map).length} names`);
for (const k of ['github', 'google', 'discord', 'microsoft', 'amazon', 'x', 'reddit', 'steam', 'cloudflare', 'proton', 'binance', 'dropbox', 'paypal', 'twitch'])
  console.log(k.padEnd(11), map[k] || '— not available');
