// Password-locked workshop downloads. Each file is stored locked (AES-256-GCM, with a key made from the password by
// PBKDF2-SHA-256), so the file on the site is unreadable without the password, even if someone finds its address.
// Locking happens on Siva's computer (lock.html); unlocking happens in the visitor's browser. Nothing is sent anywhere.
const LOCK_MAGIC = "LOCK1";
const LOCK_ROUNDS = 310000;

async function lockKey(password, salt, rounds) {
  const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "PBKDF2", salt, iterations: rounds, hash: "SHA-256" }, base,
    { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

// The locked file: "LOCK1", the rounds (4 bytes), the salt (16), the IV (12), then the encrypted bytes
async function lockBytes(data, password) {
  const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await lockKey(password, salt, LOCK_ROUNDS);
  const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, data));
  const head = new Uint8Array(5 + 4 + 16 + 12);
  head.set(new TextEncoder().encode(LOCK_MAGIC), 0);
  new DataView(head.buffer).setUint32(5, LOCK_ROUNDS);
  head.set(salt, 9);
  head.set(iv, 25);
  const out = new Uint8Array(head.length + sealed.length);
  out.set(head, 0);
  out.set(sealed, head.length);
  return out;
}

async function unlockBytes(locked, password) {
  const bytes = new Uint8Array(locked);
  if (new TextDecoder().decode(bytes.slice(0, 5)) !== LOCK_MAGIC) throw new Error("not a locked file");
  const rounds = new DataView(bytes.buffer, bytes.byteOffset).getUint32(5);
  const key = await lockKey(password, bytes.slice(9, 25), rounds);
  return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: bytes.slice(25, 37) }, key, bytes.slice(37)));
}

function saveFile(bytes, name) {
  const url = URL.createObjectURL(new Blob([bytes], { type: "application/octet-stream" }));
  const a = Object.assign(document.createElement("a"), { href: url, download: name });
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}

// The download box on the Workshops page: a button with data-locked (the locked file) and data-file (its real name)
function setUpDownloads() {
  const box = document.getElementById("unlockDialog");
  if (!box) return;
  const form = box.querySelector("form"), input = box.querySelector("#unlockPassword");
  const note = box.querySelector("#unlockNote"), title = box.querySelector("#unlockTitle"), go = box.querySelector("#unlockGo");
  const cache = {};
  let current = null, remembered = "";
  document.querySelectorAll("[data-locked]").forEach((button) => button.addEventListener("click", () => {
    current = button;
    title.textContent = `Download ${button.dataset.file}`;
    note.textContent = "";
    input.value = remembered;
    box.showModal();
    input.focus();
  }));
  box.querySelector("#unlockCancel").addEventListener("click", () => box.close());
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!current) return;
    if (!input.value) { note.textContent = "Please enter the password."; input.focus(); return; }
    go.disabled = true;
    note.textContent = "Unlocking…";
    try {
      const file = current.dataset.locked;
      if (!cache[file]) {
        const r = await fetch(file);
        if (!r.ok) throw new Error("missing");
        cache[file] = await r.arrayBuffer();
      }
      let data;
      try { data = await unlockBytes(cache[file], input.value); }
      catch (err) {
        note.textContent = "That password didn't work. Please check it and try again.";
        input.select();
        return;
      }
      remembered = input.value;   // for this visit only, so another download does not ask again
      saveFile(data, current.dataset.file);
      box.close();
    } catch (err) {
      note.textContent = "The file could not be loaded. Please try again in a moment.";
    } finally {
      go.disabled = false;
    }
  });
}

document.addEventListener("DOMContentLoaded", setUpDownloads);
