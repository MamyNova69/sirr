// Primitives : AES-256-GCM (WebCrypto), base64, remplissage.
// Contient aussi l'ancien format [sirr1:…], texte brut sans preuve d'auteur, réservé
// aux contacts établis avant la version 0.5. Le format actuel est dans message.js.
// Le base64 standard est voulu : « _ » du base64url serait interprété comme de
// l'italique par certaines messageries.

import { t } from './i18n.js';

const KEY_BYTES = 32;
const IV_BYTES = 12;
const TAG_BYTES = 16;
const PAD_BLOCK = 16;
const PATTERN = /sirr1:([A-Za-z0-9+/=\s]+)/;

export class SirrError extends Error {}

export const utf8 = (text) => new TextEncoder().encode(text);

export function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

export function toBase64(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

export function fromBase64(text) {
  return Uint8Array.from(atob(text.replace(/\s+/g, '')), (c) => c.charCodeAt(0));
}

/** Vrai si value est le base64 d'exactement length octets. */
export function isBase64(value, length) {
  try {
    return typeof value === 'string' && fromBase64(value).length === length;
  } catch {
    return false;
  }
}

const randomBase64 = (n) => toBase64(crypto.getRandomValues(new Uint8Array(n)));

export const generateKey = () => randomBase64(KEY_BYTES);
export const generateIv = () => randomBase64(IV_BYTES);

/** Complète à un multiple de 16 octets : la longueur visible est arrondie. */
export function pad(bytes) {
  const out = new Uint8Array(Math.ceil((bytes.length + 1) / PAD_BLOCK) * PAD_BLOCK);
  out.set(bytes);
  out[bytes.length] = 0x80;
  return out;
}

export function unpad(bytes) {
  const end = bytes.findLastIndex((b) => b !== 0);
  if (end < 0 || bytes[end] !== 0x80) throw new SirrError(t('Message abîmé.'));
  return bytes.slice(0, end);
}

const importKey = (key, usage) =>
  crypto.subtle.importKey('raw', fromBase64(key), 'AES-GCM', false, [usage]);

const parameters = (iv, additionalData) => ({ name: 'AES-GCM', iv, ...(additionalData ? { additionalData } : {}) });

export async function encryptBytes(key, iv, clear, aad) {
  return new Uint8Array(await crypto.subtle.encrypt(parameters(iv, aad), await importKey(key, 'encrypt'), clear));
}

/** Renvoie null si la clé ne convient pas ou si le message a été modifié. */
export async function decryptBytes(key, iv, data, aad) {
  try {
    return new Uint8Array(await crypto.subtle.decrypt(parameters(iv, aad), await importKey(key, 'decrypt'), data));
  } catch {
    return null;
  }
}

export const looksEncrypted = (text) => PATTERN.test(text);

/**
 * L'IV doit être neuf pour chaque message. Ne repasser un IV déjà utilisé que
 * pour reproduire exactement le même message (« Recopier », format sirr1).
 */
export async function encrypt(key, text, iv = generateIv()) {
  const ivBytes = fromBase64(iv);
  return { iv, payload: `[sirr1:${toBase64(concat(ivBytes, await encryptBytes(key, ivBytes, utf8(text))))}]` };
}

/** IV d'un message chiffré, sans le déchiffrer, ou null s'il est illisible. */
export function messageIv(input) {
  try {
    const packed = fromBase64(PATTERN.exec(input)[1]);
    return packed.length >= IV_BYTES ? toBase64(packed.slice(0, IV_BYTES)) : null;
  } catch {
    return null;
  }
}

/** Tolère du texte autour du message et des retours à la ligne ajoutés en route. */
export async function decrypt(key, input) {
  const match = PATTERN.exec(input);
  if (!match) throw new SirrError(t('Aucun message chiffré Sirr trouvé dans ce texte.'));
  let packed;
  try {
    packed = fromBase64(match[1]);
  } catch {
    packed = new Uint8Array();
  }
  if (packed.length < IV_BYTES + TAG_BYTES) {
    throw new SirrError(t('Message chiffré incomplet ou abîmé.'));
  }
  const iv = packed.slice(0, IV_BYTES);
  const clear = await decryptBytes(key, iv, packed.slice(IV_BYTES));
  if (!clear) {
    throw new SirrError(
      t('Déchiffrement impossible : ce message ne correspond pas à la clé de ce contact, ou il a été modifié.'),
    );
  }
  return { iv: toBase64(iv), text: new TextDecoder().decode(clear) };
}
