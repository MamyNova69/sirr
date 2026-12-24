// Conversations à plusieurs. Tous les participants partagent la clé AES de la
// conversation et signent leurs messages (voir message.js). La clé est transmise à un nouveau
// participant dans la conversation individuelle, vérifiée, qu'il a avec celui
// qui l'ajoute.
//
// Contenu des messages :
//   text    { text }
//   share   { key, name, members, adder }   clé de la conversation, pour le nouveau
//   added   { added, name, members }        annonce aux participants déjà présents
//   rotated { ...added, key }               annonce avec une nouvelle clé
// L'annonce est chiffrée avec la clé d'avant l'ajout : le nouveau participant ne
// peut ni la lire, ni remonter à l'ancienne clé.
//
// Session : { group: { sign, members: [{ sign, name, label? }], oldKeys, pair? } }
//   sign   : clé de signature (la paire pour soi, la clé publique pour les autres) ;
//   name   : nom visible par tous ; label : nom local, jamais transmis ;
//   oldKeys: pour lire les messages écrits avant un changement de clé ;
//   pair   : { root, peer } de la conversation à deux d'origine, pour vérifier les
//            sceaux des messages encore en route. Jamais transmis.
import { SirrError, generateKey, isBase64 } from './crypto.js';
import { readingKey, sealMessage } from './message.js';
import { t } from './i18n.js';

const MAX_NAME = 100;
const MAX_MEMBERS = 200;
// Caractères de contrôle et marques bidirectionnelles : ils servent à maquiller un nom.
const HIDDEN = /[\u0000-\u001f\u007f-\u009f\u061c\u200b\u200e\u200f\u2028-\u202e\u2060\u2066-\u2069\ufeff]/;

export const isGroup = (contact) => Boolean(contact.session?.group);
/** Groupe créé avant les signatures : consultable, mais plus utilisable. */
export const isOldGroup = (contact) => isGroup(contact) && !contact.session.group.sign;
export const canSign = (contact) => Boolean(contact.key && contact.session?.peerSign);
export const isVerified = (contact) => canSign(contact) && Boolean(contact.session.verified);
export const displayName = (member) => member.label ?? member.name ?? String(member);

const isName = (value) =>
  typeof value === 'string' && value.trim().length > 0 && value.length <= MAX_NAME && !HIDDEN.test(value);
const fold = (name) => name.normalize('NFKC').trim().toLocaleLowerCase('fr');
const shared = (members) => members.map(({ name, sign }) => ({ name, sign }));

/** Ajoute les membres encore inconnus ; un nom déjà pris est numéroté. */
function merge(known, incoming) {
  const members = [...known];
  for (const { name, sign } of incoming) {
    if (members.some((m) => m.sign === sign)) continue;
    const taken = new Set(members.flatMap((m) => [fold(m.name), fold(displayName(m))]));
    let unique = name;
    for (let n = 2; taken.has(fold(unique)); n++) unique = `${name} (${n})`;
    members.push({ name: unique, sign });
  }
  return members;
}

/** Le contact que l'on connaît garde le nom qu'on lui a donné. */
function labelled(members, sign, label) {
  const own = { ...members.find((m) => m.sign === sign), label };
  return merge([own], members);
}

/** Commence par le nom du contact connu : un groupe ne peut pas se faire passer pour quelqu'un. */
const localName = (contact, name) => t('Groupe de {0} : {1}', contact.name, name);

/**
 * Ajoute newcomer (contact individuel vérifié) à conversation.
 * names : { conversation, newcomer } et, au premier ajout, { me, peer }.
 * newKey : true pour changer de clé (les anciens messages restent illisibles
 * pour le nouveau), false pour partager la clé actuelle.
 * Renvoie les deux contacts modifiés et les deux textes à transmettre.
 */
export async function addParticipant(conversation, newcomer, names, newKey) {
  if (typeof newKey !== 'boolean') {
    throw new SirrError(t('Choisissez si le nouveau participant pourra déchiffrer les anciens messages.'));
  }
  if (isOldGroup(conversation)) throw new SirrError(t('Recréez cette conversation : elle date d’une ancienne version.'));
  if (!isGroup(conversation) && !isVerified(conversation)) {
    throw new SirrError(t('Comparez d’abord le code de sécurité de cette conversation.'));
  }
  if (isGroup(newcomer) || !isVerified(newcomer) || newcomer.id === conversation.id) {
    throw new SirrError(t('Le nouveau participant doit être un contact dont le code de sécurité est vérifié.'));
  }
  const { group } = conversation.session;
  const sign = group?.sign ?? conversation.session.sign;
  const present = group?.members ?? [
    { name: names.me, sign: sign.publicKey },
    { name: names.peer, sign: conversation.session.peerSign },
  ];
  const added = newcomer.session.peerSign;
  if (present.some((m) => m.sign === added)) throw new SirrError(t('Ce contact participe déjà à la conversation.'));
  const members = [...present, { name: names.newcomer, sign: added }];
  if (!members.every((m) => isName(m.name)) || !isName(names.conversation)) {
    throw new SirrError(t('Remplissez tous les noms, sans caractères spéciaux invisibles.'));
  }
  if (new Set(members.map((m) => fold(m.name))).size !== members.length) {
    throw new SirrError(t('Chaque participant doit avoir un nom différent.'));
  }
  if (members.length > MAX_MEMBERS) throw new SirrError(t('Trop de participants.'));

  const current = await readingKey(conversation);
  const key = newKey ? generateKey() : current;
  const oldKeys = [...(newKey ? [current] : []), ...(group?.oldKeys ?? [])];
  const pair = group ? group.pair : { root: conversation.key, peer: conversation.session.peerSign };
  const common = { name: names.conversation, members: shared(members) };
  const share = await sealMessage(newcomer, {
    type: 'share', key, adder: sign.publicKey, ...common,
  });
  const notice = await sealMessage(conversation, {
    type: newKey ? 'rotated' : 'added', added, ...common, ...(newKey ? { key } : {}),
  });
  return {
    conversation: {
      ...conversation,
      name: names.conversation,
      key,
      session: { group: { sign, members, oldKeys, pair } },
      messages: [
        ...conversation.messages,
        { ...notice, dir: 'out', kind: 'added', text: newKey ? t('Vous avez ajouté {0}, avec une nouvelle clé.', names.newcomer) : t('Vous avez ajouté {0}.', names.newcomer) },
      ],
    },
    newcomer: {
      ...newcomer,
      messages: [
        ...newcomer.messages,
        { ...share, dir: 'out', kind: 'share', text: t('Invitation à rejoindre « {0} ».', names.conversation) },
      ],
    },
    share: share.payload,
    notice: notice.payload,
  };
}

const isMember = (m) => isName(m?.name) && isBase64(m.sign, 32);
const isRoster = (data) =>
  isName(data.name) && Array.isArray(data.members) && data.members.length <= MAX_MEMBERS &&
  data.members.every(isMember) &&
  new Set(data.members.map((m) => m.sign)).size === data.members.length;
const includes = (data, sign) => data.members.some((m) => m.sign === sign);

const CHECKS = {
  text: (d) => typeof d.text === 'string',
  share: (d) => isRoster(d) && isBase64(d.key, 32) && includes(d, d.adder),
  added: (d) => isRoster(d) && includes(d, d.added),
  rotated: (d) => isRoster(d) && includes(d, d.added) && isBase64(d.key, 32),
};

/** Auteur (clé publique, ou null) d'un message reçu, tel qu'affiché dans la conversation. */
export function authorship(contact, by) {
  const { group, peerSign, sign } = contact.session;
  if (by === null) return { from: t('Auteur non garanti'), unverified: true };
  if (by === (group?.sign ?? sign).publicKey) {
    throw new SirrError(t('C’est un message que vous avez vous-même envoyé.'));
  }
  if (!group && by === peerSign) return {};
  const author = group?.members.find((m) => m.sign === by);
  if (!author) throw new SirrError(t('Auteur inconnu : message refusé.'));
  return { from: displayName(author) };
}

/**
 * Interprète le résultat de openMessage. joined : conversation à créer.
 */
export function interpret(contact, { id, by, data, usedKey }) {
  const { group, peerSign, sign } = contact.session;
  const author = authorship(contact, by);
  if (author.unverified && data.type !== 'text') throw new SirrError(t('Auteur non vérifiable : message refusé.'));
  if (!CHECKS[data.type](data)) {
    throw new SirrError(t('Message non reconnu : il vient peut-être d’une version plus récente de Sirr.'));
  }
  const message = { id, dir: 'in', ...author };
  const authorName = author.from ?? contact.name;

  if (data.type === 'text') return { changes: {}, message: { ...message, text: data.text } };

  if (data.type === 'share') {
    if (group) throw new SirrError(t('Une clé de conversation ne peut être reçue que d’un contact individuel.'));
    if (!includes(data, sign.publicKey)) throw new SirrError(t('Cette invitation ne vous est pas destinée.'));
    return {
      changes: {},
      message: { ...message, kind: 'share', text: t('Vous êtes invité à rejoindre « {0} ».', data.name) },
      joined: {
        name: localName(contact, data.name),
        key: data.key,
        session: { group: { sign, members: labelled(data.members, data.adder, contact.name), oldKeys: [] } },
        messages: [],
      },
    };
  }

  if (!group && !(includes(data, sign.publicKey) && includes(data, peerSign))) {
    throw new SirrError(t('Annonce incohérente : elle ne mentionne pas les deux participants actuels.'));
  }
  const alreadyKnown = group?.members.some((m) => m.sign === data.added);
  const members = group ? merge(group.members, data.members) : labelled(data.members, peerSign, contact.name);
  // Citer tous les nouveaux venus, même si l'annonce prétend n'en ajouter qu'un.
  const before = new Set(group ? group.members.map((m) => m.sign) : [sign.publicKey, peerSign]);
  const added =
    members.filter((m) => !before.has(m.sign)).map(displayName).join(', ') ||
    displayName(members.find((m) => m.sign === data.added));
  const rotated = data.type === 'rotated';
  const notice = {
    ...message, from: authorName, kind: 'added',
    text: rotated ? t('{0} a ajouté {1}, avec une nouvelle clé.', authorName, added) : t('{0} a ajouté {1}.', authorName, added),
  };
  if (group && usedKey !== contact.key) {
    // Annonce lue en retard : sans effet si l'ajout est déjà connu.
    if (alreadyKnown) return { changes: {}, message: notice };
    throw new SirrError(
      t('{0} a ajouté {1} avec une clé qui n’est plus utilisée, en même temps qu’un autre ajout. Ces deux ajouts sont incompatibles : recréez une conversation avec tous les participants.', authorName, added),
    );
  }
  return {
    changes: {
      key: rotated ? data.key : usedKey,
      ...(group ? {} : { name: localName(contact, data.name) }),
      session: {
        group: {
          sign: group?.sign ?? sign,
          members,
          oldKeys: [...(rotated ? [usedKey] : []), ...(group?.oldKeys ?? [])],
          pair: group ? group.pair : { root: contact.key, peer: peerSign },
        },
      },
    },
    message: notice,
  };
}
