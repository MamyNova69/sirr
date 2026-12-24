import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import kdbxweb from 'kdbxweb';
import { decrypt, encrypt, generateKey, looksEncrypted } from '../src/core/crypto.js';
import { CHUNK, encryptFile, mediaType, readContent, safeName, storedName, verifyFile } from '../src/core/file.js';
import { addParticipant, authorship } from '../src/core/group.js';
import { newSigner, sealMessage } from '../src/core/message.js';
import { en } from '../src/core/en.js';
import { languageFor, setLanguage, t } from '../src/core/i18n.js';
import { phase, receive, resend, send } from '../src/core/session.js';
import { Vault } from '../src/core/vault.js';

test('chiffrer puis déchiffrer, avec IV différent à chaque fois', async () => {
  const key = generateKey();
  const text = 'Salut 👋\nça va ? مرحبا';
  const a = await encrypt(key, text);
  const b = await encrypt(key, text);
  assert.notEqual(a.payload, b.payload);
  assert.ok(looksEncrypted(a.payload));
  assert.deepEqual(await decrypt(key, a.payload), { iv: a.iv, text });
});

test('recopier avec le même IV redonne le même message', async () => {
  const key = generateKey();
  const a = await encrypt(key, 'x');
  assert.equal((await encrypt(key, 'x', a.iv)).payload, a.payload);
});

test('tolère le texte autour et les retours à la ligne', async () => {
  const key = generateKey();
  const { payload } = await encrypt(key, 'bonjour '.repeat(40));
  const wrapped = `Le 22/12, Bob a écrit :\n${payload.replace(/(.{60})/g, '$1\r\n')}\nSigné Bob`;
  assert.equal((await decrypt(key, wrapped)).text, 'bonjour '.repeat(40));
});

test('refuse mauvaise clé, message altéré, tronqué ou absent', async () => {
  const key = generateKey();
  const { payload } = await encrypt(key, 'secret');
  const altered = payload.replace(/(.{20})(.)/, (_, p, c) => p + (c === 'A' ? 'B' : 'A'));
  await assert.rejects(decrypt(generateKey(), payload), /Déchiffrement impossible/);
  await assert.rejects(decrypt(key, altered), /Déchiffrement impossible/);
  await assert.rejects(decrypt(key, '[sirr1:AAAA]'), /incomplet/);
  await assert.rejects(decrypt(key, 'bonjour'), /Aucun message/);
});

const person = () => ({ name: 'x', key: '', session: null, messages: [] });
const apply = (c, { changes, message }) => Object.assign(c, changes, { messages: [...c.messages, message] });
async function say(from, to, text) {
  const out = await send(from, text);
  apply(from, out);
  const got = await receive(to, `Reçu :\n${out.payload}\n--`);
  apply(to, got);
  assert.equal(got.message.text, text);
  return out.payload;
}

test('échange : invitation en clair, réponse chiffrée, puis AES', async () => {
  const [a, b] = [person(), person()];
  const invite = await say(a, b, 'Salut, on passe sur Sirr ?');
  assert.match(invite, /Salut, on passe sur Sirr/);
  assert.ok(!invite.includes(a.session.privateKey));
  assert.deepEqual([phase(a), phase(b)], ['waiting', 'invited']);
  await assert.rejects(send(a, 'trop tôt'), /attendez la réponse/);

  const reply = await say(b, a, 'Oui 👍');
  assert.match(reply, /^\[sirr-rep2:/);
  assert.ok(!reply.includes(b.key));
  assert.deepEqual([phase(a), phase(b)], ['ready', 'ready']);
  assert.equal(a.key, b.key);
  assert.match(a.session.code, /^(\d{5} ){5}\d{5}$/);
  assert.equal(a.session.code, b.session.code);
  assert.equal(a.session.privateKey, undefined);
  assert.equal(await resend(b, b.messages[1]), reply);

  assert.match(await say(a, b, 'secret'), /^\[S:/);
  await say(b, a, 'reçu');
  await assert.rejects(receive(a, reply), /déjà dans la conversation/);
  await assert.rejects(receive(b, reply), /vous-même/);
});

test('échange : textes vides, réponse altérée ou destinée à un autre', async () => {
  const [a, b, c] = [person(), person(), person()];
  await say(a, b, '');
  apply(c, await send(c, ''));
  const out = await send(b, 'pour a');
  await assert.rejects(receive(c, out.payload), /Déchiffrement impossible/);
  const altered = out.payload.replace(/(.{90})(.)/, (_, p, x) => p + (x === 'A' ? 'B' : 'A'));
  await assert.rejects(receive(a, altered), /Déchiffrement impossible/);
  await assert.rejects(receive(person(), out.payload), /aucune invitation/);
  await assert.rejects(receive(person(), '[sirr-cle2:AAAA] x'), /incomplète/);
  await assert.rejects(receive(person(), '[sirr-cle2:AAAA] x [/sirr-cle2]'), /abîmé/);
  await assert.rejects(receive(a, (await encrypt(generateKey(), 'x')).payload), /d’abord la réponse/);
  await assert.rejects(receive(person(), 'bonjour'), /Aucun message/);
});

test('échange : invitations croisées, une seule est retenue', async () => {
  const [a, b] = [person(), person()];
  const [ia, ib] = [await send(a, 'a'), await send(b, 'b')];
  apply(a, ia);
  apply(b, ib);
  apply(a, await receive(a, ib.payload));
  apply(b, await receive(b, ia.payload));
  assert.deepEqual([phase(a), phase(b)].sort(), ['invited', 'waiting']);
  await (phase(a) === 'invited' ? say(a, b, 'ok') : say(b, a, 'ok'));
  assert.equal(a.key, b.key);
});

test('échange : une interception donne des codes différents', async () => {
  const [a, b, m1, m2] = [person(), person(), person(), person()];
  await say(a, m1, '');
  await say(m2, b, '');
  await say(b, m2, '');
  await say(m1, a, '');
  assert.notEqual(a.session.code, b.session.code);
});

test('échange : une nouvelle invitation sur une clé établie est signalée', async () => {
  const [a, b] = [person(), person()];
  await say(a, b, '');
  await say(b, a, '');
  const got = await receive(b, (await send(person(), '')).payload);
  assert.equal(got.restart, true);
});

async function pair(ids) {
  const [a, b] = [person(), person()];
  await say(a, b, '');
  await say(b, a, '');
  [a, b].forEach((c, i) => {
    c.id = ids[i];
    c.name = `contact ${ids[i]}`;
    c.session.verified = true;
  });
  return [a, b];
}
const NAMES = { me: 'Alice', peer: 'Bob', newcomer: 'Carole', conversation: 'Projet' };
const take = async (c, payload) => {
  const got = await receive(c, payload);
  apply(c, got);
  return got.joined ?? got.message;
};
const text = async (c, value) => (await send(c, value)).payload;
const namesOf = (c) => c.session.group.members.map((m) => m.name).sort();

/** Alice (a), Bob (b) et Carole (c) dans un même groupe. */
async function trio(newKey) {
  const [a1, b] = await pair(['ab', 'ba']);
  const [ac, ca] = await pair(['ac', 'ca']);
  const old = await say(a1, b, 'ancien');
  const added = await addParticipant(a1, ac, NAMES, newKey);
  return { a: added.conversation, b, c: await take(ca, added.share), ca, old, oldKey: a1.key, ...added };
}

test('groupe : ajout, annonce et messages signés entre tous', async () => {
  const { a, b, c, ca, share, notice } = await trio(false);
  assert.equal(c.key, a.key);
  await assert.rejects(receive(b, share), /Déchiffrement impossible/);
  await assert.rejects(receive(ca, share), /déjà/);
  // Carole a la clé, mais Bob ne prend pas ses messages pour ceux d'Alice.
  await assert.rejects(receive(b, await text(c, 'coucou')), /Auteur inconnu/);
  await take(b, notice);
  assert.deepEqual(namesOf(b), ['Alice', 'Bob', 'Carole']);
  const fromBob = await text(b, 'salut');
  assert.equal((await take(c, fromBob)).from, 'Bob');
  // Alice garde le nom que Carole lui a donné.
  assert.equal((await take(c, await text(a, 'hé'))).from, 'contact ca');
  await assert.rejects(receive(a, (await send(person(), '')).payload), /individuelle/);

  // Annonce manquée puis lue après un changement de clé.
  const [bd] = await pair(['bd', 'db']);
  const [ae] = await pair(['ae', 'ea']);
  const david = await addParticipant(b, bd, { newcomer: 'David', conversation: 'P' }, false);
  await take(a, david.notice);
  const eve = await addParticipant(a, ae, { newcomer: 'Eve', conversation: 'P' }, true);
  await take(c, eve.notice);
  assert.deepEqual(namesOf(c), ['Alice', 'Bob', 'Carole', 'David', 'Eve']);
  assert.match((await take(c, david.notice)).text, /a ajouté David/);
});

test('groupe : clé actuelle, les anciens messages sont lisibles', async () => {
  const { a, c, old } = await trio(false);
  // Lisible, mais Carole n'a pas de quoi en vérifier l'auteur.
  const { message } = await receive(c, old);
  assert.deepEqual([message.text, message.unverified], ['ancien', true]);
  const [ax] = await pair(['ax', 'xa']);
  await assert.rejects(addParticipant(a, ax, { newcomer: 'X', conversation: 'P' }), /Choisissez si/);
});

test('groupe : nouvelle clé, les anciens messages restent protégés', async () => {
  const [a1, b] = await pair(['ab', 'ba']);
  const [ac, ca] = await pair(['ac', 'ca']);
  const old = await say(a1, b, 'ancien');
  const inFlight = await send(b, 'en route');
  apply(b, inFlight);
  const added = await addParticipant(a1, ac, NAMES, true);
  const a = added.conversation;
  const c = await take(ca, added.share);
  assert.notEqual(a.key, a1.key);
  assert.ok(!JSON.stringify(c).includes(a1.key));
  assert.equal(await resend(a, a.messages.find((m) => m.text === 'ancien')), old);
  for (const t of [old, added.notice, inFlight.payload]) {
    await assert.rejects(receive(c, t), /Déchiffrement impossible/);
  }
  assert.equal((await take(a, inFlight.payload)).text, 'en route');
  const next = await text(a, 'suite');
  await assert.rejects(receive(b, next), /Déchiffrement impossible/);
  await take(b, added.notice);
  assert.equal(b.key, a.key);
  assert.equal((await take(b, next)).text, 'suite');
  assert.equal((await take(c, await text(b, 'reçu'))).from, 'Bob');
});

test('auteur : usurpation, réutilisation et sceaux forgés refusés', async () => {
  const { a, b, c, notice } = await trio(false);
  const as = (contact, sign, members = contact.session.group.members) =>
    ({ ...contact, session: { group: { ...contact.session.group, sign, members } } });

  // Carole connaît la clé de lecture de Bob et Alice, mais pas leur secret d'auteur.
  const guess = { key: c.key, session: { sign: b.session.sign, peerSign: a.session.group.sign.publicKey } };
  assert.ok(!JSON.stringify(c).includes(b.key));
  await assert.rejects(receive(b, (await sealMessage(guess, { type: 'text', text: 'faux' })).payload), /impossible/);
  assert.equal(b.session.group, undefined);

  await take(b, notice);
  // Elle signe avec sa clé : reconnue comme Carole, jamais comme Bob.
  assert.equal((await receive(b, await text(c, 'x'))).message.from, 'Carole');
  await assert.rejects(receive(a, await text(as(c, await newSigner()), 'x')), /Auteur inconnu/);
  await assert.rejects(receive(b, await text({ ...b, messages: [] }, 'moi')), /vous-même/);

  // Elle rechiffre un vrai message signé par Bob avec un nouvel IV.
  const { decryptBytes, encryptBytes, fromBase64, toBase64, generateIv, utf8 } = await import('../src/core/crypto.js');
  const raw = fromBase64((await text(b, 'oui')).slice(3, -1));
  const clear = await decryptBytes(c.key, raw.slice(0, 12), raw.slice(12), utf8('sirr4'));
  const wrap = async (bytes, key = c.key) => {
    const iv = fromBase64(generateIv());
    return `[S:${toBase64(new Uint8Array([...iv, ...(await encryptBytes(key, iv, bytes, utf8('sirr4')))]))}]`;
  };
  await assert.rejects(receive(a, await wrap(clear)), /signature invalide/);
  // Message « scellé » fabriqué avec la clé de lecture : Alice et Bob le refusent.
  const fake = new Uint8Array(32);
  fake.set([0, 1, 2, 3, 4, 5, 6, 7, 8, 104, 105, 0x80]);
  await assert.rejects(receive(a, await wrap(fake)), /Sceau invalide/);
  await assert.rejects(receive(b, await wrap(fake)), /Sceau invalide/);
  assert.equal((await receive(c, await wrap(fake))).message.unverified, true);
  fake[0] = 2;
  await assert.rejects(receive(c, await wrap(fake)), /non reconnu|refusé/);
  await assert.rejects(receive(a, (await encrypt(c.key, 'x')).payload), /sans preuve/);
});

test('auteur : un message à deux encore en route reste attribué après l’ajout', async () => {
  for (const newKey of [true, false]) {
    const [a1, b] = await pair(['ab', 'ba']);
    const [ac] = await pair(['ac', 'ca']);
    const late = await text(b, 'en route');
    const a = (await addParticipant(a1, ac, NAMES, newKey)).conversation;
    const got = await receive(a, late);
    assert.deepEqual([got.message.from, got.message.text], ['Bob', 'en route']);
  }
});

test('contenus malveillants d’un contact', async () => {
  const evil = async (data) => {
    const [me, mallory] = await pair(['m', 'n']);
    return receive(me, (await sealMessage(mallory, data(me, mallory))).payload);
  };
  const roster = (me, m, name) => [
    { name, sign: m.session.sign.publicKey },
    { name: 'moi', sign: me.session.sign.publicKey },
  ];
  const added = (me, m, extra) => ({
    type: 'added', name: 'Alice', added: m.session.sign.publicKey, members: roster(me, m, 'Alice'), ...extra,
  });
  // Le nom choisi par le contact ne remplace jamais le nom local.
  const got = await evil((me, m) => added(me, m));
  assert.equal(got.changes.name, 'Groupe de contact m : Alice');
  assert.equal(got.message.from, 'contact m');
  await assert.rejects(evil((me, m) => added(me, m, { name: 'a\u202eb' })), /non reconnu/);
  await assert.rejects(evil((me, m) => added(me, m, { name: '' })), /non reconnu/);
  await assert.rejects(evil((me, m) => added(me, m, { added: 'absent' })), /non reconnu/);
  await assert.rejects(evil((me, m) => added(me, m, { members: roster(me, m, 'b').slice(0, 1) })), /incohérente/);
  // Bombe de décompression : 20 Mo de zéros.
  await assert.rejects(evil(() => ({ type: 'text', text: '\0'.repeat(20e6) })), /non reconnu/);
  const start = performance.now();
  await receive((await pair(['m', 'n']))[0], '[sirr-cle2:A]'.repeat(20000)).catch(() => {});
  assert.ok(performance.now() - start < 500);
});

test('annonce : un participant glissé en douce est cité', async () => {
  const { a, b } = await trio(false);
  const [x, y] = [Buffer.alloc(32, 1).toString('base64'), Buffer.alloc(32, 2).toString('base64')];
  const members = [...a.session.group.members, { name: 'X', sign: x }, { name: 'Y', sign: y }];
  const { payload } = await sealMessage(a, { type: 'added', added: x, name: 'P', members });
  await take(b, (await sealMessage({ ...a, key: a.session.group.pair.root, session: { sign: a.session.group.sign, peerSign: a.session.group.pair.peer } },
    { type: 'added', added: members[2].sign, name: 'P', members: members.slice(0, 3) })).payload);
  assert.match((await take(b, payload)).text, /X, Y/);
});

test('taille : compacte, arrondie, et réduite par compression', async () => {
  const [a, b] = await pair(['a', 'b']);
  assert.equal((await text(a, 'oui')).length, 63);
  assert.equal((await text(a, 'oui')).length, (await text(a, 'non')).length);
  const { a: g } = await trio(true);
  assert.ok((await text(g, 'oui')).length <= 150);
  const long = 'Bonjour, voici le compte rendu de la réunion de ce matin 👋. '.repeat(20);
  const payload = await text(a, long);
  assert.ok(payload.length < long.length / 2);
  assert.equal((await take(b, payload)).text, long);
  for (const t of ['é', '\ufeffx', ' a\n', '👋'.repeat(300)]) assert.equal((await take(b, await text(a, t))).text, t);
});

test('contact d’avant les signatures : ancien format conservé, groupe refusé', async () => {
  const key = generateKey();
  const [a, b] = [person(), person()].map((c) => ({ ...c, id: 'o', key, session: { code: '1', verified: true } }));
  assert.match(await say(a, b, 'ok'), /^\[sirr1:/);
  const [ac] = await pair(['ac', 'ca']);
  await assert.rejects(addParticipant(a, ac, NAMES, true), /Comparez d’abord/);
  await assert.rejects(addParticipant(ac, a, NAMES, true), /doit être un contact/);
  await assert.rejects(receive(a, '[sirr3:AAAA]'), /ancienne version/);
  assert.equal(phase({ key: '', session: { publicKey: 'x', privateKey: 'y' } }), 'new');
});

test('groupe : ajouts simultanés incompatibles signalés', async () => {
  const [ab, ba] = await pair(['ab', 'ba']);
  const [ac] = await pair(['ac', 'ca']);
  const [bd] = await pair(['bd', 'db']);
  const one = await addParticipant(ab, ac, NAMES, true);
  const two = await addParticipant(ba, bd, { me: 'Bob', peer: 'Alice', newcomer: 'David', conversation: 'P' }, true);
  await assert.rejects(receive(one.conversation, two.notice), /incompatibles/);
  await assert.rejects(receive(two.conversation, one.notice), /incompatibles/);
});

test('groupe : contacts non vérifiés et noms en double refusés', async () => {
  const [ab] = await pair(['ab', 'ba']);
  const [ac] = await pair(['ac', 'ca']);
  await assert.rejects(addParticipant(ab, ac, { ...NAMES, newcomer: ' bob' }, false), /nom différent/);
  await assert.rejects(addParticipant(ab, ac, { ...NAMES, me: '' }, false), /tous les noms/);
  await assert.rejects(addParticipant(ab, ab, NAMES, false), /doit être un contact/);
  ac.session.verified = false;
  await assert.rejects(addParticipant(ab, ac, NAMES, false), /code de sécurité est vérifié/);
  ab.session.verified = false;
  await assert.rejects(addParticipant(ab, ac, NAMES, false), /Comparez d’abord/);
});

const memory = (bytes, name = 'photo.jpg') => ({
  name, size: bytes.length, read: async (at, n) => new Uint8Array(bytes.subarray(at, at + n)),
});
async function pack(contact, bytes, name) {
  const parts = [];
  const done = await encryptFile(contact, memory(bytes, name), { begin: async () => {}, write: async (b) => parts.push(b) });
  return { ...done, data: Buffer.concat(parts) };
}
async function unpackFile(contact, data) {
  const parts = [];
  const got = await verifyFile(contact, memory(data), { write: async (b) => parts.push(b) });
  assert.deepEqual(Buffer.concat(parts), data);
  const out = [];
  for (let i = 0; i < Math.ceil(got.file.size / CHUNK); i++) out.push(await readContent(memory(data).read, got.id, got.file, i));
  return { ...got, bytes: Buffer.concat(out) };
}

test('fichier : original restitué à l’octet près, toutes tailles', async () => {
  const [a, b] = await pair(['a', 'b']);
  for (const size of [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 7]) {
    const original = randomBytes(size);
    const { data, id } = await pack(a, original, 'été 👋.jpg');
    assert.ok(!data.includes('été 👋'));
    if (size > 99) assert.ok(!data.includes(original.subarray(0, 32)));
    const got = await unpackFile(b, data);
    assert.ok(got.bytes.equals(original));
    assert.deepEqual([got.file.name, got.by, got.id], ['été 👋.jpg', a.session.sign.publicKey, id]);
    assert.match(storedName(id), /^[0-9a-f]{32}\.sirr$/);
  }
});

test('fichier : altération, coupure, blocs échangés et mauvaise clé refusés', async () => {
  const [a, b] = await pair(['a', 'b']);
  const { data } = await pack(a, randomBytes(3 * CHUNK));
  const bad = async (change, expected = /refusé|impossible|\.sirr|récente/) => {
    const copy = Buffer.from(data);
    await assert.rejects(unpackFile(b, change(copy) ?? copy), expected);
  };
  for (const at of [0, 4, 5, 40, 100, 600, CHUNK, 2 * CHUNK, data.length - 90, data.length - 1]) await bad((c) => void (c[at] ^= 1));
  await bad((c) => c.subarray(0, c.length - 1));
  await bad((c) => c.subarray(0, 565 + CHUNK + 16));
  await bad((c) => c.subarray(0, 20));
  await bad((c) => Buffer.concat([c, Buffer.from('x')]));
  await bad((c) => {
    const block = CHUNK + 16;
    const first = Buffer.from(c.subarray(565, 565 + block));
    c.copy(c, 565, 565 + block, 565 + 2 * block);
    first.copy(c, 565 + block);
  });
  const [x] = await pair(['x', 'y']);
  await assert.rejects(unpackFile(x, data), /impossible/);
});

test('fichier : auteur garanti dans un groupe, y compris après un changement de clé', async () => {
  const { a, b, c, notice } = await trio(true);
  const before = await pack(b, Buffer.from('avant'));
  await take(b, notice);
  assert.equal(authorship(a, (await unpackFile(a, before.data)).by).from, 'Bob');
  await assert.rejects(unpackFile(c, before.data), /impossible/);
  const fromBob = await pack(b, Buffer.from('de Bob'));
  assert.equal(authorship(c, (await unpackFile(c, fromBob.data)).by).from, 'Bob');
  const rogue = { ...c, session: { group: { ...c.session.group, sign: await newSigner() } } };
  await assert.rejects(unpackFile(a, (await pack(rogue, Buffer.from('x'))).data), /Auteur inconnu/);
  assert.throws(() => authorship(b, b.session.group.sign.publicKey), /vous-même/);

  // Ancien fichier à deux lu par un nouveau venu : lisible mais non garanti.
  const open = await trio(false);
  const old = await pack(open.b, Buffer.from('vieux'));
  assert.equal(authorship(open.c, (await unpackFile(open.c, old.data)).by).unverified, true);
});

test('fichier : noms dangereux neutralisés', () => {
  assert.equal(safeName('../../.bashrc'), '_.._.bashrc');
  assert.equal(safeName('photo\u202egpj.exe'), 'photogpj.exe');
  assert.equal(safeName('..'), 'fichier');
  assert.ok(!/[/\\]/.test(safeName('a/b\\c')));
  assert.equal(mediaType('A.JPG'), 'image/jpeg');
  for (const n of ['x.svg', 'x.html', 'x', 'x.constructor']) assert.equal(mediaType(n), null);
});

test('coffre : aller-retour, modification, suppression', async () => {
  const v = await Vault.create('mot de passe');
  const alice = { name: 'Alice <&>', key: generateKey(), session: { code: '1', verified: true }, messages: [{ id: '1', dir: 'out', text: 'a\u0000\u0007é👋\n"', at: 1 }] };
  const id = v.put(alice);
  const bob = v.put({ name: 'Bob', key: generateKey(), session: null, messages: [] });
  const bytes = await v.toBytes();
  const w = await Vault.open(bytes, 'mot de passe');
  assert.deepEqual(w.contacts()[0], { id, ...alice });
  w.put({ id, ...alice, name: 'Alicia' });
  w.remove(bob);
  const x = await Vault.open(await w.toBytes(), 'mot de passe');
  assert.deepEqual(x.contacts().map((c) => c.name), ['Alicia']);
  await assert.rejects(Vault.open(bytes, 'faux'), /Mot de passe incorrect/);
  await assert.rejects(Vault.open(new Uint8Array(100), 'faux'), /pas une base KeePass/);
});

test('coffre : le reste d’une base KeePass existante est préservé', async () => {
  const cred = () => new kdbxweb.Credentials(kdbxweb.ProtectedValue.fromString('p'));
  const db = kdbxweb.Kdbx.create(cred(), 'Perso');
  db.createEntry(db.getDefaultGroup()).fields.set('Title', 'Banque');
  const v = await Vault.open(new Uint8Array(await db.save()), 'p');
  assert.deepEqual(v.contacts(), []);
  v.put({ name: 'Bob', key: generateKey(), session: null, messages: [] });
  const back = await kdbxweb.Kdbx.load((await v.toBytes()).buffer, cred());
  assert.equal(back.getDefaultGroup().entries[0].fields.get('Title'), 'Banque');
});

test('coffre : Argon2id 64 Mio et champs sensibles protégés', async () => {
  const v = await Vault.create('p');
  v.put({ name: 'Bob', key: generateKey(), session: null, messages: [{ id: '1', dir: 'in', text: 'x', at: 1 }] });
  const db = await kdbxweb.Kdbx.load(
    (await v.toBytes()).buffer,
    new kdbxweb.Credentials(kdbxweb.ProtectedValue.fromString('p')),
  );
  assert.equal(db.header.kdfParameters.get('M').valueOf(), 64 * 1024 * 1024);
  const entry = db.getDefaultGroup().groups.find((g) => g.name === 'Sirr').entries[0];
  assert.ok(entry.fields.get('Password') instanceof kdbxweb.ProtectedValue);
  assert.ok(entry.fields.get('Sirr.Messages') instanceof kdbxweb.ProtectedValue);
});

test('traductions : chaque texte a son équivalent, avec les mêmes paramètres', () => {
  const root = new URL('../', import.meta.url);
  const used = new Set();
  for (const folder of ['src/core/', 'src/ui/', 'electron/']) {
    for (const name of fs.readdirSync(new URL(folder, root))) {
      if (!/\.js$/.test(name) || name === 'i18n.js') continue;
      const code = fs.readFileSync(new URL(folder + name, root), 'utf8');
      for (const [, text] of code.matchAll(/\bt\('((?:[^'\\]|\\.)*)'/g)) used.add(text.replace(/\\(.)/g, '$1'));
      // Une erreur affichée doit passer par t().
      assert.doesNotMatch(code, /SirrError\(\s*['"`]/, name);
    }
  }
  const html = fs.readFileSync(new URL('src/ui/index.html', root), 'utf8').split('<body>')[1];
  for (const [, text] of html.matchAll(/>([^<]+)</g)) if (text.trim()) used.add(text.replace(/\s+/g, ' ').trim());
  for (const [, text] of html.matchAll(/(?:title|placeholder)="([^"]+)"/g)) used.add(text);
  assert.ok(used.size > 150);
  assert.deepEqual([...used].filter((text) => !Object.hasOwn(en, text)), []);
  assert.deepEqual(Object.keys(en).filter((text) => !used.has(text)), []);
  const slots = (text) => (text.match(/\{\d\}/g) ?? []).sort().join();
  for (const [fr, english] of Object.entries(en)) assert.equal(slots(english), slots(fr), fr);
});

test('langue : choix initial et valeurs insérées telles quelles', () => {
  assert.deepEqual(['fr', 'fr-CA', 'en-US', 'de', ''].map(languageFor), ['fr', 'fr', 'en', 'en', 'en']);
  setLanguage('en');
  assert.equal(t('Groupe de {0} : {1}', '{1}$&', 'x'), '{1}$&’s group: x');
  setLanguage('constructor');
  assert.equal(t('Ouvrir'), 'Open');
  setLanguage('fr');
  assert.equal(t('Ouvrir'), 'Ouvrir');
});
