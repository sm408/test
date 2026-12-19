// Shared logic for the "add photos" tool. Runs in the browser and in Node 20+.
// The page is locked the same way as tools/build.mjs: PBKDF2-SHA256 (600,000 rounds) then AES-GCM-256.
const C = globalThis.crypto;
const enc = new TextEncoder(), dec = new TextDecoder();
const ITER = 600000;
const P_RE = /const P = (\{.*?\});/;
const DAYS_RE = /(<script type="application\/json" id="days">)([\s\S]*?)(<\/script>)/;

export const b64e = u => {
  let s = "";
  for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000));
  return btoa(s);
};
export const b64d = s => {
  const bin = atob(s), u = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
  return u;
};
const keyFor = async (pass, salt, iter, use) => {
  const base = await C.subtle.importKey("raw", enc.encode(pass.trim().normalize("NFC")), "PBKDF2", false, ["deriveKey"]);
  return C.subtle.deriveKey({ name: "PBKDF2", salt, iterations: iter, hash: "SHA-256" }, base, { name: "AES-GCM", length: 256 }, false, [use]);
};

// Returns the page's inner HTML, or throws "wrong" for a wrong passphrase.
export async function unlock(lockedHtml, pass) {
  const m = lockedHtml.match(P_RE);
  if (!m) throw new Error("notpage");
  const P = JSON.parse(m[1]);
  const key = await keyFor(pass, b64d(P.salt), P.iter, "decrypt");
  try { return dec.decode(await C.subtle.decrypt({ name: "AES-GCM", iv: b64d(P.iv) }, key, b64d(P.data))); }
  catch { throw new Error("wrong"); }
}

// Locks inner HTML into the same lock page, with a fresh salt and IV.
export async function lock(lockedHtml, innerHtml, pass) {
  if (!P_RE.test(lockedHtml)) throw new Error("notpage");
  const salt = C.getRandomValues(new Uint8Array(16)), iv = C.getRandomValues(new Uint8Array(12));
  const key = await keyFor(pass, salt, ITER, "encrypt");
  const ct = new Uint8Array(await C.subtle.encrypt({ name: "AES-GCM", iv }, key, enc.encode(innerHtml)));
  const payload = JSON.stringify({ iter: ITER, salt: b64e(salt), iv: b64e(iv), data: b64e(ct) });
  return lockedHtml.replace(P_RE, () => `const P = ${payload};`);
}

export function readDays(innerHtml) {
  const m = innerHtml.match(DAYS_RE);
  if (!m) throw new Error("nodays");
  const d = JSON.parse(m[2]);
  return { v: 1, updated: d.updated || "", days: Array.isArray(d.days) ? d.days : [] };
}

export function writeDays(innerHtml, data) {
  const clean = data.days
    .filter(d => /^\d{4}-\d{2}-\d{2}$/.test(d.date))
    .map(d => ({ date: d.date, title: String(d.title || "").slice(0, 80), photos: (d.photos || []).filter(u => typeof u === "string" && u.startsWith("data:image/")) }))
    .sort((a, b) => (a.date < b.date ? -1 : 1));
  const json = JSON.stringify({ v: 1, updated: data.updated, days: clean }).replace(/</g, "\\u003c");
  return innerHtml.replace(DAYS_RE, (_, a, __, c) => a + json + c);
}
