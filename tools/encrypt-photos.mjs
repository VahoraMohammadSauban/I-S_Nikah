// Encrypts the private photos so they can live in a public repo.
//
//   node tools/encrypt-photos.mjs
//
// Reads every .jpg in private/photos/ (git-ignored) and writes photos/<name>.bin plus
// photos/meta.json. The AES-GCM key is derived from the family code in private/CODE.txt
// (created on first run; edit it to choose your own) with PBKDF2, so a short code stays
// slow to guess. Each .bin is a 12-byte IV followed by the ciphertext. Guests type the
// code on the page to unlock the photos.
import { webcrypto as crypto, randomBytes, randomInt } from "node:crypto";
import { readFileSync, writeFileSync, readdirSync, existsSync, mkdirSync } from "node:fs";
import { join, basename, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const ITERATIONS = 600000;   // a 4-digit code has few combinations, so each guess is made deliberately slow
const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const codeFile = join(root, "private", "CODE.txt");
if (!existsSync(codeFile)) {
  const words = ["rose", "moon", "pearl", "lantern", "velvet", "garden", "amber", "silk", "jasmine", "noor"];
  const pick = () => words[randomInt(words.length)];
  writeFileSync(codeFile, `${pick()}-${pick()}-${randomInt(1000, 10000)}\n`);
}
// the page normalises the same way, so capitals and stray spaces don't matter
const code = readFileSync(codeFile, "utf8").trim().toLowerCase().replace(/\s+/g, "");

const salt = randomBytes(16);
const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(code), "PBKDF2", false, ["deriveKey"]);
const key = await crypto.subtle.deriveKey({ name: "PBKDF2", salt, iterations: ITERATIONS, hash: "SHA-256" },
  base, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);

const src = join(root, "private", "photos"), out = join(root, "photos");
mkdirSync(out, { recursive: true });
for (const f of readdirSync(src).filter(f => /\.jpe?g$/i.test(f))) {
  const iv = randomBytes(12);
  const enc = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, readFileSync(join(src, f)));
  writeFileSync(join(out, basename(f).replace(/\.jpe?g$/i, ".bin")), Buffer.concat([iv, Buffer.from(enc)]));
  console.log("encrypted", f);
}
writeFileSync(join(out, "meta.json"), JSON.stringify({ salt: salt.toString("base64"), iter: ITERATIONS }) + "\n");
console.log("\nFamily code:", code);
