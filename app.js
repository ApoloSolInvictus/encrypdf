"use strict";

const MAGIC_TEXT = "INFIA-V1\n";
const ITERATIONS = 600000;
const encoder = new TextEncoder();
const decoder = new TextDecoder();
const magic = encoder.encode(MAGIC_TEXT);

const elements = {
  encryptForm: document.querySelector("#encrypt-form"),
  decryptForm: document.querySelector("#decrypt-form"),
  encryptFile: document.querySelector("#encrypt-file"),
  decryptFile: document.querySelector("#decrypt-file"),
  encryptPassword: document.querySelector("#encrypt-password"),
  decryptPassword: document.querySelector("#decrypt-password"),
  encryptStatus: document.querySelector("#encrypt-status"),
  decryptStatus: document.querySelector("#decrypt-status"),
  passwordMeter: document.querySelector("#password-meter"),
};

function assertCrypto() {
  if (!globalThis.crypto?.subtle) {
    throw new Error("Este navegador necesita HTTPS o localhost para usar Web Crypto.");
  }
}

function randomBytes(length) {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}

function toBase64(bytes) {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

function fromBase64(value) {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }
  return bytes;
}

function concatBytes(...parts) {
  const length = parts.reduce((total, part) => total + part.length, 0);
  const output = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    output.set(part, offset);
    offset += part.length;
  }
  return output;
}

function writeUint32(value) {
  const bytes = new Uint8Array(4);
  new DataView(bytes.buffer).setUint32(0, value, false);
  return bytes;
}

function readUint32(bytes, offset) {
  return new DataView(bytes.buffer, bytes.byteOffset + offset, 4).getUint32(0, false);
}

async function deriveKey(password, salt, iterations) {
  const material = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveKey"],
  );

  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      hash: "SHA-256",
      salt,
      iterations,
    },
    material,
    {
      name: "AES-GCM",
      length: 256,
    },
    false,
    ["encrypt", "decrypt"],
  );
}

function makePrefix(header) {
  const headerBytes = encoder.encode(JSON.stringify(header));
  return concatBytes(magic, writeUint32(headerBytes.length), headerBytes);
}

function parsePrefix(fileBytes) {
  if (fileBytes.length < magic.length + 4) {
    throw new Error("Archivo cifrado invalido.");
  }

  for (let index = 0; index < magic.length; index += 1) {
    if (fileBytes[index] !== magic[index]) {
      throw new Error("Archivo cifrado invalido o de otro formato.");
    }
  }

  const headerLength = readUint32(fileBytes, magic.length);
  const headerStart = magic.length + 4;
  const headerEnd = headerStart + headerLength;

  if (headerLength < 1 || headerEnd >= fileBytes.length) {
    throw new Error("Cabecera cifrada incompleta.");
  }

  const header = JSON.parse(decoder.decode(fileBytes.slice(headerStart, headerEnd)));
  const prefix = fileBytes.slice(0, headerEnd);
  const ciphertext = fileBytes.slice(headerEnd);

  if (header.v !== 1 || header.alg !== "AES-GCM-256" || header.kdf !== "PBKDF2-SHA-256") {
    throw new Error("Version de cifrado no compatible.");
  }

  return { header, prefix, ciphertext };
}

async function buildPlainContainer(file) {
  const metadata = {
    name: file.name || "documento",
    type: file.type || "application/octet-stream",
    size: file.size,
    lastModified: file.lastModified || null,
  };
  const metadataBytes = encoder.encode(JSON.stringify(metadata));
  const fileBytes = new Uint8Array(await file.arrayBuffer());
  return concatBytes(writeUint32(metadataBytes.length), metadataBytes, fileBytes);
}

function unpackPlainContainer(bytes) {
  if (bytes.length < 4) {
    throw new Error("Contenido descifrado incompleto.");
  }

  const metadataLength = readUint32(bytes, 0);
  const dataStart = 4 + metadataLength;

  if (metadataLength < 1 || dataStart > bytes.length) {
    throw new Error("Metadatos descifrados incompletos.");
  }

  const metadata = JSON.parse(decoder.decode(bytes.slice(4, dataStart)));
  const payload = bytes.slice(dataStart);
  return { metadata, payload };
}

async function encryptFile(file, password) {
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const header = {
    v: 1,
    alg: "AES-GCM-256",
    kdf: "PBKDF2-SHA-256",
    iterations: ITERATIONS,
    salt: toBase64(salt),
    iv: toBase64(iv),
  };
  const prefix = makePrefix(header);
  const key = await deriveKey(password, salt, ITERATIONS);
  const plaintext = await buildPlainContainer(file);
  const encrypted = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: prefix,
      tagLength: 128,
    },
    key,
    plaintext,
  );

  return new Blob([prefix, encrypted], { type: "application/octet-stream" });
}

async function decryptFile(file, password) {
  const fileBytes = new Uint8Array(await file.arrayBuffer());
  const { header, prefix, ciphertext } = parsePrefix(fileBytes);
  const key = await deriveKey(password, fromBase64(header.salt), header.iterations);
  const decrypted = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: fromBase64(header.iv),
      additionalData: prefix,
      tagLength: 128,
    },
    key,
    ciphertext,
  );

  return unpackPlainContainer(new Uint8Array(decrypted));
}

function downloadBlob(blob, filename) {
  const link = document.createElement("a");
  const url = URL.createObjectURL(blob);
  link.href = url;
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function sanitizeFilename(filename, fallback = "documento") {
  const trimmed = String(filename || "").trim();
  const safe = trimmed.replace(/[\\/:*?"<>|]+/g, "_").replace(/\s+/g, " ");
  return safe || fallback;
}

function encryptedName(filename) {
  return `${sanitizeFilename(filename)}.infiniti`;
}

function humanSize(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let size = bytes / 1024;
  let unitIndex = 0;
  while (size >= 1024 && unitIndex < units.length - 1) {
    size /= 1024;
    unitIndex += 1;
  }
  return `${size.toFixed(size >= 10 ? 1 : 2)} ${units[unitIndex]}`;
}

function setStatus(output, message, state = "") {
  output.textContent = message;
  if (state) {
    output.dataset.state = state;
  } else {
    delete output.dataset.state;
  }
}

function scorePassword(password) {
  let score = 0;
  if (password.length >= 12) score += 1;
  if (password.length >= 16) score += 1;
  if (/[a-z]/.test(password) && /[A-Z]/.test(password)) score += 1;
  if (/\d/.test(password)) score += 1;
  if (/[^A-Za-z0-9]/.test(password)) score += 1;
  return Math.min(score, 5);
}

function updatePasswordMeter() {
  const score = scorePassword(elements.encryptPassword.value);
  const width = [0, 22, 42, 64, 82, 100][score];
  const color = score < 3 ? "#ff7b72" : score < 5 ? "#f2c14e" : "#7ee787";
  elements.passwordMeter.style.width = `${width}%`;
  elements.passwordMeter.style.background = color;
}

function fileSummary(file) {
  return `${file.name} · ${humanSize(file.size)}`;
}

function updateDropzone(input) {
  const zone = input.closest(".dropzone");
  const title = zone.querySelector(".dropzone-title");
  const file = input.files?.[0];
  title.textContent = file ? fileSummary(file) : title.dataset.empty;
}

function wireDropzone(input) {
  const zone = input.closest(".dropzone");

  input.addEventListener("change", () => updateDropzone(input));

  for (const eventName of ["dragenter", "dragover"]) {
    zone.addEventListener(eventName, (event) => {
      event.preventDefault();
      zone.classList.add("is-dragging");
    });
  }

  for (const eventName of ["dragleave", "drop"]) {
    zone.addEventListener(eventName, () => {
      zone.classList.remove("is-dragging");
    });
  }

  zone.addEventListener("drop", (event) => {
    event.preventDefault();
    if (event.dataTransfer?.files?.length) {
      input.files = event.dataTransfer.files;
      updateDropzone(input);
    }
  });
}

function setWorking(form, working) {
  for (const control of form.querySelectorAll("button, input")) {
    control.disabled = working;
  }
}

function explainError(error) {
  if (error?.name === "OperationError") {
    return "No se pudo descifrar: password incorrecto o archivo modificado.";
  }
  return error?.message || "Ocurrio un error inesperado.";
}

elements.encryptForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const file = elements.encryptFile.files?.[0];
  const password = elements.encryptPassword.value;

  try {
    assertCrypto();
    if (!file) throw new Error("Selecciona un documento.");
    if (password.length < 12) throw new Error("Usa un password de 12 caracteres o mas.");

    setWorking(elements.encryptForm, true);
    setStatus(elements.encryptStatus, "Cifrando en este navegador...");
    const blob = await encryptFile(file, password);
    downloadBlob(blob, encryptedName(file.name));
    setStatus(elements.encryptStatus, `Listo: ${encryptedName(file.name)} generado.`, "ok");
  } catch (error) {
    setStatus(elements.encryptStatus, explainError(error), "error");
  } finally {
    setWorking(elements.encryptForm, false);
  }
});

elements.decryptForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const file = elements.decryptFile.files?.[0];
  const password = elements.decryptPassword.value;

  try {
    assertCrypto();
    if (!file) throw new Error("Selecciona un archivo cifrado.");
    if (!password) throw new Error("Escribe el password original.");

    setWorking(elements.decryptForm, true);
    setStatus(elements.decryptStatus, "Descifrando en este navegador...");
    const { metadata, payload } = await decryptFile(file, password);
    const type = metadata.type || "application/octet-stream";
    const name = sanitizeFilename(metadata.name, "documento-descifrado");
    downloadBlob(new Blob([payload], { type }), name);
    setStatus(elements.decryptStatus, `Listo: ${name} restaurado.`, "ok");
  } catch (error) {
    setStatus(elements.decryptStatus, explainError(error), "error");
  } finally {
    setWorking(elements.decryptForm, false);
  }
});

for (const button of document.querySelectorAll("[data-toggle-password]")) {
  button.addEventListener("click", () => {
    const input = document.querySelector(`#${button.dataset.togglePassword}`);
    input.type = input.type === "password" ? "text" : "password";
    input.focus();
  });
}

wireDropzone(elements.encryptFile);
wireDropzone(elements.decryptFile);
elements.encryptPassword.addEventListener("input", updatePasswordMeter);
updatePasswordMeter();
