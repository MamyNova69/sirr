// Format compact des messages : [S:<base64 sans « = » (iv 12 | chiffré | tag 16)>]
// Le clair, complété à un multiple de 16 octets, contient :
//   en-tête (1 octet) : type (bits 0-2), compressé (bit 3), signé (bit 4)
//   preuve d'auteur   : sceau de 8 octets, ou signature Ed25519 de 64 octets
//   corps             : texte UTF-8, ou champs binaires (voir encode)
//
// À deux, la clé AES de la conversation (contact.key) ne chiffre rien elle-même.
// On en dérive une clé de lecture et une clé d'auteur. Le sceau (HMAC tronqué)
// prouve l'auteur bien plus brièvement qu'une signature. Partager la clé de lecture
// avec un nouveau participant ne lui permet pas de fabriquer de sceau.
// À plusieurs, contact.key est la clé de lecture et chaque message est signé.
import {
  SirrError, concat, decryptBytes, encryptBytes, fromBase64, generateIv, pad, toBase64, unpad, utf8,
} from './crypto.js';
import { t } from './i18n.js';

const PATTERN = /\[S:([A-Za-z0-9+/\s]{58,})/;
const TYPES = ['text', 'share', 'added', 'rotated'];
const DEFLATED = 8;
const SIGNED = 16;
const SEAL_BYTES = 8;
const SIGNATURE_BYTES = 64;
const IV_BYTES = 12;
const MAX_INFLATED = 4 * 1024 * 1024;
const AAD = utf8('sirr4');
const ED25519 = { name: 'Ed25519' };

export const isCompact = (text) => PATTERN.test(text);

function unpack(input) {
  const match = PATTERN.exec(input);
  try {
    return fromBase64(match[1]);
  } catch {
    throw new SirrError(t('Message chiffré incomplet ou abîmé.'));
  }
}

/** Identifiant (IV) d'un message, sans le déchiffrer. */
export const compactId = (input) => toBase64(unpack(input).slice(0, IV_BYTES));

// ---------- Clés ----------

export async function newSigner() {
  const pair = await crypto.subtle.generateKey(ED25519, true, ['sign', 'verify']);
  return {
    publicKey: toBase64(new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey))),
    privateKey: toBase64(new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey))),
  };
}

async function derive(root, info) {
  const material = await crypto.subtle.importKey('raw', fromBase64(root), 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(), info: utf8(info) }, material, 256,
  ));
}

/** Clé AES qui chiffre les nouveaux messages de cette conversation. */
export async function readingKey(contact) {
  return contact.session.group ? contact.key : toBase64(await derive(contact.key, 'sirr lecture v1'));
}

/** Clés à essayer pour lire un message, l'actuelle d'abord. */
export async function candidateKeys(contact) {
  return [await readingKey(contact), ...(contact.session.group?.oldKeys ?? [])];
}

// ---------- Preuve d'auteur ----------

// Lier la clé et l'IV interdit de réutiliser la preuve dans un autre message.
async function provenBytes(key, iv, header, body) {
  const keyHash = new Uint8Array(await crypto.subtle.digest('SHA-256', fromBase64(key)));
  return concat(utf8('sirr auteur v4'), keyHash, iv, Uint8Array.of(header), body);
}

async function makeSeal(root, author, bytes) {
  const secret = await derive(root, 'sirr auteur v1');
  const key = await crypto.subtle.importKey('raw', secret, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const mac = await crypto.subtle.sign('HMAC', key, concat(fromBase64(author), bytes));
  return new Uint8Array(mac).slice(0, SEAL_BYTES);
}

function same(a, b) {
  let diff = a.length ^ b.length;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

async function verifySignature(author, proof, bytes) {
  try {
    const key = await crypto.subtle.importKey('raw', fromBase64(author), ED25519, false, ['verify']);
    return await crypto.subtle.verify(ED25519, key, proof, bytes);
  } catch {
    return false;
  }
}

/** Prouve que l'on est l'auteur de bytes : sceau à deux, signature à plusieurs. */
export async function prove(contact, bytes) {
  const { group, sign } = contact.session;
  if (!group) return { signed: false, proof: await makeSeal(contact.key, sign.publicKey, bytes) };
  const key = await crypto.subtle.importKey('pkcs8', fromBase64(group.sign.privateKey), ED25519, false, ['sign']);
  return { signed: true, proof: new Uint8Array(await crypto.subtle.sign(ED25519, key, bytes)) };
}

/** Clé publique de l'auteur, ou null si l'on n'a pas de quoi vérifier un sceau. */
export async function findAuthor(contact, signed, proof, bytes) {
  const { group, sign, peerSign } = contact.session;
  const own = (group?.sign ?? sign).publicKey;
  if (signed) {
    // L'auteur n'est pas écrit dans le message : on essaie chaque participant.
    for (const author of group ? group.members.map((m) => m.sign) : [peerSign, own]) {
      if (await verifySignature(author, proof, bytes)) return author;
    }
    throw new SirrError(
      t('Auteur inconnu ou signature invalide : message refusé. Si quelqu’un vient d’être ajouté, déchiffrez d’abord l’annonce de son arrivée.'),
    );
  }
  const pair = group ? group.pair : { root: contact.key, peer: peerSign };
  if (!pair) return null;
  for (const author of [pair.peer, own]) {
    if (same(proof, await makeSeal(pair.root, author, bytes))) return author;
  }
  throw new SirrError(t('Sceau invalide : l’auteur de ce message ne peut pas être garanti. Message refusé.'));
}

// ---------- Corps ----------

async function through(stream, bytes, limit) {
  const writer = stream.writable.getWriter();
  // Les erreurs d'écriture se retrouvent à la lecture.
  writer.write(bytes).catch(() => {});
  writer.close().catch(() => {});
  const reader = stream.readable.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return concat(...chunks);
    total += value.length;
    if (total > limit) {
      reader.cancel().catch(() => {});
      throw new Error('trop grand');
    }
    chunks.push(value);
  }
}

function encode(data) {
  if (data.type === 'text') return utf8(data.text);
  const text = (value) => {
    const bytes = utf8(value);
    return concat(Uint8Array.of(bytes.length >> 8, bytes.length & 255), bytes);
  };
  const subject = data.type === 'share' ? data.adder : data.added;
  return concat(
    data.key ? fromBase64(data.key) : new Uint8Array(),
    Uint8Array.of(data.members.findIndex((m) => m.sign === subject), data.members.length),
    text(data.name),
    ...data.members.flatMap((m) => [fromBase64(m.sign), text(m.name)]),
  );
}

function decode(type, bytes) {
  const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
  if (type === 'text') return { type, text: decoder.decode(bytes) };
  let at = 0;
  const take = (n) => {
    if (at + n > bytes.length) throw new Error('tronqué');
    at += n;
    return bytes.slice(at - n, at);
  };
  const text = () => {
    const [high, low] = take(2);
    return decoder.decode(take(high * 256 + low));
  };
  const key = type === 'added' ? {} : { key: toBase64(take(32)) };
  const [subject, count] = take(2);
  const name = text();
  const members = Array.from({ length: count }, () => ({ sign: toBase64(take(32)), name: text() }));
  if (at !== bytes.length) throw new Error('trop long');
  return { type, ...key, name, members, [type === 'share' ? 'adder' : 'added']: members[subject].sign };
}

// ---------- Message complet ----------

/** Chiffre data avec preuve d'auteur. Renvoie { id, payload }. */
export async function sealMessage(contact, data) {
  const key = await readingKey(contact);
  const id = generateIv();
  const iv = fromBase64(id);
  let header = TYPES.indexOf(data.type) | (contact.session.group ? SIGNED : 0);
  let body = encode(data);
  const deflated = await through(new CompressionStream('deflate-raw'), body, Infinity);
  if (deflated.length < body.length) {
    header |= DEFLATED;
    body = deflated;
  }
  const { proof } = await prove(contact, await provenBytes(key, iv, header, body));
  const clear = pad(concat(Uint8Array.of(header), proof, body));
  const packed = concat(iv, await encryptBytes(key, iv, clear, AAD));
  return { id, payload: `[S:${toBase64(packed).replace(/=+$/, '')}]` };
}

/**
 * Déchiffre et vérifie. Renvoie { id, by, data, usedKey } ; by vaut null si
 * l'auteur ne peut pas être vérifié (ancien message d'avant notre arrivée).
 */
export async function openMessage(contact, input) {
  const { group } = contact.session;
  const packed = unpack(input);
  const iv = packed.slice(0, IV_BYTES);
  let clear;
  let usedKey;
  for (const key of await candidateKeys(contact)) {
    clear = await decryptBytes(key, iv, packed.slice(IV_BYTES), AAD);
    usedKey = key;
    if (clear) break;
  }
  if (!clear) {
    throw new SirrError(
      group
        ? t('Déchiffrement impossible : la clé a peut-être changé. Déchiffrez d’abord la dernière annonce d’ajout ; si c’est déjà fait, l’auteur du message doit le faire puis renvoyer son message.')
        : t('Déchiffrement impossible : ce message ne correspond pas à la clé de ce contact, ou il a été modifié.'),
    );
  }
  clear = unpad(clear);
  const header = clear[0];
  const signed = Boolean(header & SIGNED);
  const start = 1 + (signed ? SIGNATURE_BYTES : SEAL_BYTES);
  const type = TYPES[header & 7];
  const unknown = t('Message non reconnu : il vient peut-être d’une version plus récente de Sirr.');
  if (!type || header > 31 || clear.length < start) throw new SirrError(unknown);
  const body = clear.slice(start);
  // L'auteur est vérifié avant toute interprétation du contenu.
  const by = await findAuthor(contact, signed, clear.slice(1, start), await provenBytes(usedKey, iv, header, body));
  try {
    const content = header & DEFLATED
      ? await through(new DecompressionStream('deflate-raw'), body, MAX_INFLATED)
      : body;
    return { id: toBase64(iv), by, data: decode(type, content), usedKey };
  } catch {
    throw new SirrError(unknown);
  }
}
