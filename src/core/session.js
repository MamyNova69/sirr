// Établissement de la clé AES d'une conversation, en deux messages :
//   1. Invitation, NON chiffrée : clés publiques de l'initiateur (X25519 pour
//      l'échange, Ed25519 pour ses signatures) + texte en clair.
//        [sirr-cle2:<base64(X25519 32 | Ed25519 32)>] texte [/sirr-cle2]
//   2. Réponse, chiffrée pour l'initiateur : clé AES de la conversation, clé
//      publique de signature du répondant et texte, complétés à un multiple de 16.
//        [sirr-rep2:<base64(clé publique éphémère 32 | iv 12 | chiffré | tag 16)>]
//        Clé d'enveloppe = HKDF-SHA256(X25519(éphémère, initiateur)).
// Les messages suivants utilisent le format compact (voir message.js).
//
// contact.session vaut, selon l'étape :
//   null                                 rien n'a été échangé
//   { publicKey, privateKey, sign }      invitation envoyée, réponse attendue
//   { peerKey, peerSign }                invitation reçue, réponse à envoyer
//   { code, verified, sign, peerSign }   clé établie (contact.key est remplie)
//   { group }                            conversation à plusieurs (voir group.js)
// Un contact établi avant la version 0.5 n'a pas de peerSign : il garde l'ancien
// format sirr1, sans preuve d'auteur, jusqu'à un nouvel échange.
import {
  SirrError, concat, decrypt, encrypt, fromBase64, generateKey, looksEncrypted, messageIv, pad, toBase64, unpad, utf8,
} from './crypto.js';
import { canSign, interpret, isGroup, isOldGroup } from './group.js';
import { compactId, isCompact, newSigner, openMessage, sealMessage } from './message.js';
import { t } from './i18n.js';

const INVITE_OPEN = '[sirr-cle2:';
const INVITE_CLOSE = '[/sirr-cle2]';
const REPLY = /sirr-rep2:([A-Za-z0-9+/=\s]+)/;
const OUTDATED = /sirr[23]:|sirr-(cle|rep):/;
const PUBLIC_BYTES = 32;
const IV_BYTES = 12;
const KEY_BYTES = 32;
const TAG_BYTES = 16;
const X25519 = { name: 'X25519' };

/** 'new' | 'waiting' (réponse attendue) | 'invited' (réponse à envoyer) | 'ready' */
export function phase({ key, session }) {
  if (key) return 'ready';
  // Sans clé de signature, l'échange a commencé avec une ancienne version : à refaire.
  if (session?.privateKey && session.sign) return 'waiting';
  if (session?.peerKey && session.peerSign) return 'invited';
  return 'new';
}

/** Vrai si le texte vient de Sirr, quel que soit le type de message. */
export const isSirrMessage = (text) => looksEncrypted(text) || isCompact(text) || /sirr-(cle|rep)2?:|sirr[23]:/.test(text);

async function newKeyPair() {
  const pair = await crypto.subtle.generateKey(X25519, true, ['deriveBits']);
  return {
    publicKey: toBase64(new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey))),
    privateKey: toBase64(new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey))),
  };
}

/** initiator : les 64 octets de clés publiques de l'invitation. */
async function wrappingKey(privateKey, peer, initiator, ephemeral, usage) {
  const own = await crypto.subtle.importKey('pkcs8', fromBase64(privateKey), X25519, false, ['deriveBits']);
  const other = await crypto.subtle.importKey('raw', peer, X25519, false, []);
  const shared = await crypto.subtle.deriveBits({ name: 'X25519', public: other }, own, 256);
  const material = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: concat(initiator, ephemeral), info: utf8('sirr reponse v2') },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    [usage],
  );
}

/**
 * Code de 30 chiffres identique chez les deux contacts, sauf si une clé
 * publique a été remplacée en route.
 */
async function securityCode(initiator, ephemeral, responderSign, key) {
  const hash = await crypto.subtle.digest(
    'SHA-256', concat(utf8('sirr code v2'), initiator, ephemeral, fromBase64(responderSign), fromBase64(key)),
  );
  const number = new Uint8Array(hash).slice(0, 16).reduce((n, b) => n * 256n + BigInt(b), 0n);
  return String(number % 10n ** 30n).padStart(30, '0').match(/.{5}/g).join(' ');
}

/**
 * Prépare l'envoi d'un message. Renvoie { changes, message, payload } :
 * changes s'applique au contact, payload est le texte à transmettre.
 */
export async function send(contact, text) {
  switch (phase(contact)) {
    case 'ready': {
      if (isOldGroup(contact)) {
        throw new SirrError(t('Ce groupe date d’une ancienne version, sans signatures : recréez-le.'));
      }
      if (isGroup(contact) || canSign(contact)) {
        const sealed = await sealMessage(contact, { type: 'text', text });
        return { changes: {}, message: { ...sealed, dir: 'out', text }, payload: sealed.payload };
      }
      const { iv, payload } = await encrypt(contact.key, text);
      return { changes: {}, message: { id: iv, dir: 'out', text }, payload };
    }
    case 'new': {
      const session = { ...(await newKeyPair()), sign: await newSigner() };
      const keys = toBase64(concat(fromBase64(session.publicKey), fromBase64(session.sign.publicKey)));
      const payload = `${INVITE_OPEN}${keys}]\n${text}\n${INVITE_CLOSE}`;
      const message = { id: session.publicKey, dir: 'out', kind: 'invite', text, payload };
      return { changes: { session }, message, payload };
    }
    case 'invited': {
      const { peerKey, peerSign } = contact.session;
      const initiator = concat(fromBase64(peerKey), fromBase64(peerSign));
      const sign = await newSigner();
      const pair = await newKeyPair();
      const ephemeral = fromBase64(pair.publicKey);
      const key = generateKey();
      const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
      const wrap = await wrappingKey(pair.privateKey, fromBase64(peerKey), initiator, ephemeral, 'encrypt');
      const data = await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv }, wrap, pad(concat(fromBase64(key), fromBase64(sign.publicKey), utf8(text))),
      );
      const payload = `[sirr-rep2:${toBase64(concat(ephemeral, iv, new Uint8Array(data)))}]`;
      const code = await securityCode(initiator, ephemeral, sign.publicKey, key);
      const session = { code, verified: false, sign, peerSign };
      // La clé éphémère n'est pas conservée : payload permet de recopier la réponse.
      const message = { id: pair.publicKey, dir: 'out', kind: 'reply', text, payload };
      return { changes: { key, session }, message, payload };
    }
    default:
      throw new SirrError(
        t('La conversation n’est pas encore chiffrée : attendez la réponse de votre contact et déchiffrez-la.'),
      );
  }
}

/** Redonne exactement le texte à transmettre pour un message déjà envoyé. */
export async function resend(contact, message) {
  return message.payload ?? (await encrypt(contact.key, message.text, message.id)).payload;
}

function unpack(base64, minimum) {
  let bytes;
  try {
    bytes = fromBase64(base64);
  } catch {
    bytes = new Uint8Array();
  }
  if (bytes.length < minimum) throw new SirrError(t('Message incomplet ou abîmé.'));
  return bytes;
}

export function checkUnknown(contact, id) {
  const known = contact.messages.find((m) => m.id === id);
  if (!known) return;
  throw new SirrError(
    known.dir === 'out'
      ? t('C’est un message que vous avez vous-même envoyé.')
      : t('Ce message est déjà dans la conversation.'),
  );
}

/**
 * Lit un message reçu. Renvoie { changes, message, restart, joined } ; restart
 * signale une invitation qui remplacerait une clé déjà établie : à faire
 * confirmer. joined est une nouvelle conversation à plusieurs à enregistrer.
 */
export async function receive(contact, input) {
  const state = phase(contact);
  if (input.includes(INVITE_OPEN)) return receiveInvite(contact, state, input);
  const reply = REPLY.exec(input);
  if (reply) return receiveReply(contact, state, reply[1]);
  if (OUTDATED.test(input)) {
    throw new SirrError(t('Ce message vient d’une ancienne version de Sirr : votre contact doit la mettre à jour.'));
  }
  if (isOldGroup(contact)) {
    throw new SirrError(t('Ce groupe date d’une ancienne version, sans signatures : recréez-le.'));
  }

  const compact = isCompact(input);
  if (state !== 'ready' && (compact || looksEncrypted(input))) {
    throw new SirrError(
      state === 'waiting'
        ? t('Déchiffrez d’abord la réponse à votre invitation : elle contient la clé de la conversation.')
        : t('Aucune clé avec ce contact : échangez d’abord une invitation.'),
    );
  }
  if (isGroup(contact) || canSign(contact)) {
    if (compact) {
      checkUnknown(contact, compactId(input));
      return interpret(contact, await openMessage(contact, input));
    }
    if (looksEncrypted(input)) {
      throw new SirrError(t('Message sans preuve d’auteur : il ne peut pas être garanti. Message refusé.'));
    }
  } else if (compact) {
    throw new SirrError(t('Recommencez l’échange de clés avec ce contact pour lire ce message.'));
  }
  const known = messageIv(input);
  if (known) checkUnknown(contact, known);
  const { iv, text } = await decrypt(contact.key, input);
  return { changes: {}, message: { id: iv, dir: 'in', text } };
}

function receiveInvite(contact, state, input) {
  if (isGroup(contact)) {
    throw new SirrError(t('Cette invitation est individuelle : créez un nouveau contact pour l’utiliser.'));
  }
  const start = input.indexOf(INVITE_OPEN) + INVITE_OPEN.length;
  const middle = input.indexOf(']', start);
  const end = input.lastIndexOf(INVITE_CLOSE);
  if (middle < 0 || end < middle) {
    throw new SirrError(t('Invitation incomplète : copiez-la jusqu’à {0}.', INVITE_CLOSE));
  }
  const bytes = unpack(input.slice(start, middle), 2 * PUBLIC_BYTES);
  if (bytes.length !== 2 * PUBLIC_BYTES) throw new SirrError(t('Message incomplet ou abîmé.'));
  const peerKey = toBase64(bytes.slice(0, PUBLIC_BYTES));
  const peerSign = toBase64(bytes.slice(PUBLIC_BYTES));
  checkUnknown(contact, peerKey);
  const message = { id: peerKey, dir: 'in', kind: 'invite', text: input.slice(middle + 1, end).trim() };
  // Invitations croisées : des deux côtés, la plus petite clé publique l'emporte.
  if (state === 'waiting' && contact.session.publicKey < peerKey) {
    return { changes: {}, message, restart: false };
  }
  return { changes: { key: '', session: { peerKey, peerSign } }, message, restart: state === 'ready' };
}

async function receiveReply(contact, state, base64) {
  const bytes = unpack(base64, PUBLIC_BYTES + IV_BYTES + KEY_BYTES + PUBLIC_BYTES + TAG_BYTES);
  const ephemeral = bytes.slice(0, PUBLIC_BYTES);
  const id = toBase64(ephemeral);
  checkUnknown(contact, id);
  if (state !== 'waiting') {
    throw new SirrError(t('Cette réponse ne correspond à aucune invitation en attente avec ce contact.'));
  }
  const { privateKey, publicKey, sign } = contact.session;
  const initiator = concat(fromBase64(publicKey), fromBase64(sign.publicKey));
  let clear;
  try {
    const wrap = await wrappingKey(privateKey, ephemeral, initiator, ephemeral, 'decrypt');
    const iv = bytes.slice(PUBLIC_BYTES, PUBLIC_BYTES + IV_BYTES);
    clear = unpad(new Uint8Array(
      await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, wrap, bytes.slice(PUBLIC_BYTES + IV_BYTES)),
    ));
  } catch {
    throw new SirrError(t('Déchiffrement impossible : cette réponse ne correspond pas à votre invitation, ou elle a été modifiée.'));
  }
  const key = toBase64(clear.slice(0, KEY_BYTES));
  const text = new TextDecoder().decode(clear.slice(KEY_BYTES + PUBLIC_BYTES));
  // La clé privée a fini de servir : elle disparaît du coffre ici.
  const peerSign = toBase64(clear.slice(KEY_BYTES, KEY_BYTES + PUBLIC_BYTES));
  const code = await securityCode(initiator, ephemeral, peerSign, key);
  const session = { code, verified: false, sign, peerSign };
  return { changes: { key, session }, message: { id, dir: 'in', kind: 'reply', text }, restart: false };
}
