// Builds the password-protected Plan for Mastery pages.
//
// Usage:  node tools/build-mastery.mjs <source-folder> <password>
//
// Every .html file in <source-folder> is encrypted (AES-GCM, key from PBKDF2-SHA256)
// and written to /mastery/ with the same file name, wrapped in a password screen.
// Keep the source folder OUT of this public repo: only the encrypted output is committed.
// To add a course: put its .html in the source folder, add it to the COURSES list
// in the hub source (index.html), and run this script again.

import { readFileSync, writeFileSync, readdirSync, mkdirSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { webcrypto as crypto } from "node:crypto";

const [src, password] = process.argv.slice(2);
if (!src || !password) { console.error("Usage: node tools/build-mastery.mjs <source-folder> <password>"); process.exit(1); }
const out = join(dirname(fileURLToPath(import.meta.url)), "..", "mastery");
mkdirSync(out, { recursive: true });

const ITER = 250000;
const b64 = (u8) => Buffer.from(u8).toString("base64");

async function encrypt(text) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(password.trim().toLowerCase()), "PBKDF2", false, ["deriveKey"]);
  const key = await crypto.subtle.deriveKey({ name: "PBKDF2", salt, iterations: ITER, hash: "SHA-256" }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  const data = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(text)));
  return { s: b64(salt), i: b64(iv), d: b64(data), n: ITER };
}

const shell = (payload) => `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="robots" content="noindex, nofollow">
<title>Plan for Mastery | North Paulding FFA</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Fraunces:opsz,wght@9..144,600&family=Public+Sans:wght@400;600;700&display=swap" rel="stylesheet">
<style>
  *{box-sizing:border-box}
  body{margin:0;min-height:100vh;display:grid;place-items:center;background:#16264A;color:#F4EFE1;font:17px/1.6 'Public Sans',system-ui,sans-serif;padding:24px}
  .box{width:100%;max-width:420px;background:#FBF8F0;color:#201C15;border-radius:14px;padding:32px 28px;box-shadow:0 20px 50px rgba(0,0,0,.3)}
  .brand{font:600 1rem Fraunces,Georgia,serif;color:#16264A}.brand span{color:#C9962C}
  h1{font:600 2rem/1.1 Fraunces,Georgia,serif;color:#16264A;margin:10px 0 8px}
  p{margin:0 0 16px;color:#4A4438}
  label{display:block;font-weight:700;margin-bottom:6px}
  input{width:100%;font:inherit;font-size:17px;padding:12px 14px;border:2px solid rgba(22,38,74,.25);border-radius:10px}
  .rem{display:flex;gap:8px;align-items:center;font-weight:400;margin:12px 0 18px;font-size:15px}.rem input{width:auto}
  button{width:100%;min-height:48px;font:700 17px 'Public Sans',sans-serif;background:#16264A;color:#F4EFE1;border:0;border-radius:10px;cursor:pointer}
  input:focus-visible,button:focus-visible{outline:3px solid #C9962C;outline-offset:2px}
  #msg{min-height:1.4em;color:#A15C38;font-weight:600;margin:12px 0 0}
  a{color:#16264A}
</style>
</head>
<body>
<form class="box" id="f">
  <div class="brand">north paulding <span>ffa</span></div>
  <h1>Plan for Mastery</h1>
  <p>This area is for North Paulding Agricultural Education students. Enter the password your teacher gave you. Capital letters do not matter.</p>
  <label for="pw">Password</label>
  <input id="pw" type="password" autocomplete="current-password" autocapitalize="none" autocorrect="off" spellcheck="false" required>
  <label class="rem"><input id="rm" type="checkbox" checked> Remember on this device</label>
  <button type="submit" id="go">Open</button>
  <p id="msg" role="status"></p>
  <p style="margin:8px 0 0;font-size:14px"><a href="/">Back to the North Paulding FFA home page</a></p>
</form>
<script id="payload" type="application/json">${JSON.stringify(payload)}</script>
<script>
{
  if (location.protocol === "http:" && !/^(localhost|127\.0\.0\.1)$/.test(location.hostname)) { location.replace("https:" + location.href.slice(5)); }
  const P = JSON.parse(document.getElementById("payload").textContent);
  const norm = (pw) => String(pw).trim().toLowerCase();
  const canUnlock = !!(window.crypto && crypto.subtle);
  const KEY = "npffa-mastery-pass";
  const u8 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  async function open(pw) {
    const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(norm(pw)), "PBKDF2", false, ["deriveKey"]);
    const key = await crypto.subtle.deriveKey({ name: "PBKDF2", salt: u8(P.s), iterations: P.n, hash: "SHA-256" }, base, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
    return new TextDecoder().decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: u8(P.i) }, key, u8(P.d)));
  }
  const show = (html) => { document.open(); document.write(html); document.close(); };
  const f = document.getElementById("f"), msg = document.getElementById("msg");
  let saved = null; try { saved = localStorage.getItem(KEY) || sessionStorage.getItem(KEY); } catch (e) {}
  if (!canUnlock) { msg.textContent = "This browser cannot open the page. Make sure the address starts with https://, or try Chrome, Edge, or Safari."; }
  if (saved && canUnlock) { msg.textContent = "Opening..."; open(saved).then(show).catch(() => { msg.textContent = ""; try { localStorage.removeItem(KEY); sessionStorage.removeItem(KEY); } catch (e) {} }); }
  f.addEventListener("submit", async (e) => {
    e.preventDefault();
    const pw = document.getElementById("pw").value, remember = document.getElementById("rm").checked;
    if (!canUnlock) { msg.textContent = "This browser cannot open the page. Make sure the address starts with https://, or try Chrome, Edge, or Safari."; return; }
    msg.textContent = "Checking...";
    try {
      const html = await open(pw);
      try { (remember ? localStorage : sessionStorage).setItem(KEY, pw); } catch (e2) {}
      show(html);
    } catch (err) { msg.textContent = (err && err.name === "OperationError") ? "That password is not right. Check the spelling and try again." : "Something went wrong opening the page. Reload and try again, or try a different browser."; }
  });
}
</script>
</body>
</html>
`;

for (const file of readdirSync(src).filter((f) => f.endsWith(".html"))) {
  const payload = await encrypt(readFileSync(join(src, file), "utf8"));
  writeFileSync(join(out, file), shell(payload));
  console.log("Encrypted", file, "->", join("mastery", file));
}
