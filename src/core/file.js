// Pièces jointes chiffrées (.sirr), sans aucune modification de l'original.
//
//   en-tête, 37 octets : « SIRR » | version (1) | sel aléatoire (32)
//   puis des blocs AES-256-GCM (chacun suivi de son tag de 16 octets) :
//     description, 512 octets : taille (8) | longueur du nom (2) | nom | zéros
//     contenu, par blocs de 1 Mio (le dernier peut être plus court)
//     preuve d'auteur, 80 octets : signé (1) | sceau ou signature | zéros
//
// Clé du fichier = HKDF(clé AES de la conversation, sel) : elle est unique, donc les
// blocs peuvent être numérotés dans l'IV. Ni un bloc déplacé, ni un fichier coupé
// ne passent. La preuve d'auteur couvre tout le contenu : un participant ne peut
// pas modifier le fichier d'un autre.
import {
  SirrError, concat, decryptBytes, encryptBytes, fromBase64, toBase64, utf8,
} from './crypto.js';
import { candidateKeys, findAuthor, prove } from './message.js';
import { t } from './i18n.js';

const MAGIC = Uint8Array.of(0x53, 0x49, 0x52, 0x52, 1);
const SALT_BYTES = 32;
const HEADER_BYTES = MAGIC.length + SALT_BYTES;
const META_BYTES = 512;
const PROOF_BYTES = 80;
const TAG = 16;
export const CHUNK = 1024 * 1024;
const CONTENT_START = HEADER_BYTES + META_BYTES + TAG;

const chunkCount = (size) => Math.ceil(size / CHUNK);
const encryptedSize = (size) => CONTENT_START + size + chunkCount(size) * TAG + PROOF_BYTES + TAG;
const headerOf = (id) => concat(MAGIC, fromBase64(id));
const sha256 = async (bytes) => new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));

function blockIv(number, last = false) {
  const iv = new Uint8Array(12);
  new DataView(iv.buffer).setUint32(7, number);
  iv[11] = last ? 1 : 0;
  return iv;
}

async function fileKey(key, salt) {
  const material = await crypto.subtle.importKey('raw', fromBase64(key), 'HKDF', false, ['deriveBits']);
  return toBase64(new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt, info: utf8('sirr fichier v1') }, material, 256,
  )));
}

const provenBytes = async (key, salt, digest) =>
  concat(utf8('sirr fichier v1'), await sha256(fromBase64(key)), salt, digest);

/** Nom sans chemin ni caractère trompeur, utilisable tel quel sur le disque. */
export function safeName(name) {
  const clean = name
    .replace(/[\p{Cc}\p{Zl}\p{Zp}\u061c\u200b\u200e\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]/gu, '')
    .replace(/[/\\:*?"<>|]/g, '_')
    .replace(/^[.\s]+|[.\s]+$/g, '');
  return clean || 'fichier';
}

/** Nom du fichier .sirr : il ne révèle rien de l'original. */
export const storedName = (id) =>
  `${[...fromBase64(id).slice(0, 16)].map((b) => b.toString(16).padStart(2, '0')).join('')}.sirr`;

/**
 * Chiffre source { name, size, read(position, longueur) }. write reçoit les octets
 * dans l'ordre, begin l'identifiant avant le premier. Renvoie { id, file }.
 */
export async function encryptFile(contact, source, { begin, write, progress }) {
  const name = utf8(safeName(source.name));
  if (name.length > META_BYTES - 10) throw new SirrError(t('Le nom de ce fichier est trop long.'));
  const [conversationKey] = await candidateKeys(contact);
  const salt = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
  const id = toBase64(salt);
  const key = await fileKey(conversationKey, salt);
  const header = headerOf(id);
  await begin(id);
  await write(header);

  const meta = new Uint8Array(META_BYTES);
  const view = new DataView(meta.buffer);
  view.setBigUint64(0, BigInt(source.size));
  view.setUint16(8, name.length);
  meta.set(name, 10);
  await write(await encryptBytes(key, blockIv(0), meta, header));

  let digest = await sha256(meta);
  const count = chunkCount(source.size);
  for (let i = 0; i < count; i++) {
    const length = Math.min(CHUNK, source.size - i * CHUNK);
    const chunk = await source.read(i * CHUNK, length);
    if (chunk.length !== length) throw new SirrError(t('Le fichier a changé pendant le chiffrement.'));
    digest = await sha256(concat(digest, await sha256(chunk)));
    await write(await encryptBytes(key, blockIv(i + 1), chunk, header));
    progress?.((i + 1) / count);
  }

  const { signed, proof } = await prove(contact, await provenBytes(conversationKey, salt, digest));
  const end = new Uint8Array(PROOF_BYTES);
  end[0] = signed ? 1 : 0;
  end.set(proof, 1);
  await write(await encryptBytes(key, blockIv(count + 1, true), end, header));
  return { id, file: { name: new TextDecoder().decode(name), size: source.size, key } };
}

/** Lit l'identifiant d'un fichier .sirr sans le déchiffrer. */
export async function readFileId(source) {
  const header = source.size > HEADER_BYTES ? await source.read(0, HEADER_BYTES) : new Uint8Array();
  if (!MAGIC.slice(0, 4).every((b, i) => header[i] === b)) throw new SirrError(t('Ce n’est pas un fichier .sirr.'));
  if (header[4] !== MAGIC[4]) throw new SirrError(t('Ce fichier vient d’une version plus récente de Sirr.'));
  return toBase64(header.slice(MAGIC.length));
}

/**
 * Vérifie entièrement un fichier .sirr reçu, en le recopiant tel quel dans write.
 * Rien ne doit être utilisé avant le retour : { id, by, file } (by : voir message.js).
 */
export async function verifyFile(contact, source, { write, progress }) {
  const damaged = new SirrError(t('Fichier incomplet ou modifié : il a été refusé.'));
  const id = await readFileId(source);
  const salt = fromBase64(id);
  const header = headerOf(id);
  const sealedMeta = await source.read(HEADER_BYTES, META_BYTES + TAG);
  let conversationKey;
  let key;
  let meta = null;
  for (conversationKey of await candidateKeys(contact)) {
    key = await fileKey(conversationKey, salt);
    meta = await decryptBytes(key, blockIv(0), sealedMeta, header);
    if (meta) break;
  }
  if (!meta) {
    throw new SirrError(t('Déchiffrement impossible : ce fichier ne correspond pas à la clé de cette conversation.'));
  }
  const view = new DataView(meta.buffer);
  const size = Number(view.getBigUint64(0));
  const nameLength = view.getUint16(8);
  if (nameLength > META_BYTES - 10 || !Number.isSafeInteger(size) || source.size !== encryptedSize(size)) throw damaged;
  await write(header);
  await write(sealedMeta);

  let digest = await sha256(meta);
  const count = chunkCount(size);
  for (let i = 0; i < count; i++) {
    const sealed = await source.read(CONTENT_START + i * (CHUNK + TAG), Math.min(CHUNK, size - i * CHUNK) + TAG);
    const chunk = await decryptBytes(key, blockIv(i + 1), sealed, header);
    if (!chunk) throw damaged;
    digest = await sha256(concat(digest, await sha256(chunk)));
    await write(sealed);
    progress?.((i + 1) / count);
  }
  const sealedEnd = await source.read(source.size - PROOF_BYTES - TAG, PROOF_BYTES + TAG);
  const end = await decryptBytes(key, blockIv(count + 1, true), sealedEnd, header);
  if (!end || end[0] > 1) throw damaged;
  const proof = end.slice(1, end[0] ? 65 : 9);
  const by = await findAuthor(contact, end[0] === 1, proof, await provenBytes(conversationKey, salt, digest));
  await write(sealedEnd);
  const name = safeName(new TextDecoder().decode(meta.slice(10, 10 + nameLength)));
  return { id, by, file: { name, size, key } };
}

/** Déchiffre le bloc de contenu numéro index d'un fichier déjà vérifié. */
export async function readContent(read, id, { size, key }, index) {
  const length = Math.min(CHUNK, size - index * CHUNK) + TAG;
  const sealed = await read(CONTENT_START + index * (CHUNK + TAG), length);
  const chunk = await decryptBytes(key, blockIv(index + 1), sealed, headerOf(id));
  if (!chunk) throw new SirrError(t('Le fichier .sirr enregistré est abîmé.'));
  return chunk;
}

const TYPES = {
  image: { jpg: 'jpeg', jpeg: 'jpeg', png: 'png', gif: 'gif', webp: 'webp', avif: 'avif', bmp: 'bmp' },
  video: { mp4: 'mp4', m4v: 'mp4', mov: 'mp4', webm: 'webm', ogv: 'ogg', mkv: 'x-matroska' },
  audio: { mp3: 'mpeg', m4a: 'mp4', aac: 'aac', ogg: 'ogg', oga: 'ogg', opus: 'ogg', wav: 'wav', flac: 'flac', weba: 'webm' },
};

/** Type MIME affichable dans Sirr, d'après l'extension, ou null. */
export function mediaType(name) {
  const extension = /\.([^.]+)$/.exec(name)?.[1].toLowerCase();
  for (const [family, known] of Object.entries(TYPES)) {
    if (Object.hasOwn(known, extension ?? '')) return `${family}/${known[extension]}`;
  }
  return null;
}
