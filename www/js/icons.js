// Brand icon lookup (icons come from the simple-icons set, bundled in www/icons)
let index = null;
let loading = null;

export function loadIcons() {
  if (!loading) {
    loading = fetch('icons/index.json')
      .then((r) => r.json())
      .then((j) => { index = j; })
      .catch(() => { index = { map: {}, color: {} }; });
  }
  return loading;
}

const norm = (s) => String(s).toLowerCase().normalize('NFKD').replace(/[^a-z0-9]/g, '');

// Returns { slug, color } or null when there is no matching brand icon
export function iconFor(name) {
  if (!index || !name) return null;
  const n = norm(name);
  if (!n) return null;
  let slug = index.map[n];
  if (!slug) {
    // "Google Cloud", "GitHub Enterprise": longest brand name the text starts with
    let best = '';
    for (const key of Object.keys(index.map)) {
      if (key.length >= 5 && key.length > best.length && n.startsWith(key)) best = key;
    }
    if (best) slug = index.map[best];
  }
  return slug ? { slug, color: '#' + index.color[slug] } : null;
}
