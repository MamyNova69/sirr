// Pilote la vraie application, sans affichage. Prérequis : npm run build.
import test, { after, afterEach, before } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { _electron } from 'playwright-core';
import electronPath from 'electron';

const windows = process.platform === 'win32';
// Sans affichage sous Linux ; une vraie fenêtre s'ouvre sous Windows.
const display = windows ? [] : ['--no-sandbox', '--ozone-platform=headless'];
const root = path.join(import.meta.dirname, '..');
const shots = process.env.SIRR_SHOTS;
let dir, app, page;

async function launch(profile, lang = 'fr') {
  app = await _electron.launch({
    executablePath: electronPath,
    timeout: 15_000,
    env: { ...process.env, LANGUAGE: lang },
    args: [...display, `--lang=${lang}`, `--user-data-dir=${path.join(dir, profile)}`, root],
  });
  page = await app.firstWindow();
  page.setDefaultTimeout(8000);
  page.on('pageerror', (e) => console.error('pageerror', e));
}
const shot = async (name) => shots && page.screenshot({ path: path.join(shots, `${name}.png`) });
const clipboard = () => app.evaluate(({ clipboard }) => clipboard.readText());
const statusIs = (re) => page.locator('#status', { hasText: re }).waitFor();
const count = () => page.locator('#messages li').count();

async function createVault(file) {
  await app.evaluate(({ dialog }, filePath) => {
    dialog.showSaveDialog = async () => ({ filePath });
  }, file);
  await page.click('#pick-new');
  await page.fill('#password', 'motdepasse-long');
  await page.fill('#password2', 'motdepasse-long');
  await page.click('#unlock-submit');
  await page.locator('#app').waitFor();
}

async function reopen(profile, contact) {
  await launch(profile);
  await page.fill('#password', 'motdepasse-long');
  await page.click('#unlock-submit');
  await page.locator('#contacts button', { hasText: contact }).click();
}
async function act(button, text, expected) {
  await page.fill('#input', text);
  await page.click(button);
  await statusIs(expected);
}

async function addContact(name) {
  await page.click('#new-contact');
  await page.fill('#contact-name', name);
  await page.click('#contact-save');
  await page.locator('#chat-name', { hasText: name }).waitFor();
}

before(async () => (dir = await fs.mkdtemp(path.join(os.tmpdir(), 'sirr-test-'))));
// Une application restée ouverte empêcherait la suite de se terminer.
afterEach(() => app?.close().catch(() => {}));
after(async () => {
  await fs.rm(dir, { recursive: true, force: true });
});

test('parcours complet entre deux personnes', { timeout: 60_000 }, async () => {
  const fileA = path.join(dir, 'alice.kdbx');
  await launch('a');
  await shot('1-ouverture');
  await createVault(fileA);
  await addContact('Bob');

  // 1. Invitation non chiffrée, avec confirmation puisqu'elle contient du texte.
  await page.fill('#input', 'Salut, voici ma clé');
  await shot('2-invitation');
  await page.click('#encrypt');
  await page.click('#ask-no');
  assert.equal(await count(), 0);
  await page.click('#encrypt');
  await page.click('#ask-yes');
  await statusIs(/Invitation copiée/);
  const invite = await clipboard();
  assert.match(invite, /^\[sirr-cle2:[^\]]+\]\nSalut, voici ma clé\n\[\/sirr-cle2\]$/);
  assert.ok(await page.locator('#encrypt').isDisabled());
  await app.close();

  // 2. Bob répond : chiffré, avec la clé AES.
  await launch('b');
  await createVault(path.join(dir, 'bob.kdbx'));
  await addContact('Alice');
  await act('#decrypt', invite, /Vous pouvez répondre/);
  await page.locator('#messages .tag', { hasText: 'Non chiffré' }).waitFor();
  await act('#encrypt', 'Bien reçu', /copié/);
  const reply = await clipboard();
  assert.match(reply, /^\[sirr-rep2:/);
  await page.click('#edit-contact');
  const code = await page.locator('#security-code').textContent();
  await page.click('#contact-cancel');
  await app.close();

  // 3. Alice obtient la clé, et le même code de sécurité.
  await reopen('a', 'Bob');
  await act('#decrypt', reply, /déchiffré/);
  assert.equal(await page.locator('#messages li.in p').textContent(), 'Bien reçu');
  await shot('3-etablie');
  await page.click('#edit-contact');
  assert.equal(await page.locator('#security-code').textContent(), code);
  await shot('4-securite');
  await page.check('#contact-verified');
  await page.click('#contact-save');
  await page.locator('#banner').waitFor({ state: 'hidden' });

  // Chiffrer : clair dans la conversation, chiffré dans le presse-papier.
  await page.fill('#input', 'Rendez-vous à 18h 👋\n<b>chez moi</b>');
  await page.click('#encrypt');
  await statusIs(/copié/);
  const payload = await clipboard();
  assert.match(payload, /^\[S:[A-Za-z0-9+/]+\]$/);
  assert.equal(await page.locator('#messages li.out p').last().textContent(), 'Rendez-vous à 18h 👋\n<b>chez moi</b>');
  assert.equal(await page.inputValue('#input'), '');

  // Recopier redonne le même message ; se déchiffrer soi-même est signalé.
  await app.evaluate(({ clipboard }) => clipboard.clear());
  await page.locator('#messages footer button').last().click();
  await statusIs(/copié/);
  assert.equal(await clipboard(), payload);
  await page.fill('#input', payload);
  await page.click('#decrypt');
  await statusIs(/vous-même/);
  await page.click('#encrypt');
  await statusIs(/déjà de Sirr/);
  assert.equal(await count(), 3);

  // Verrouiller puis rouvrir : le dernier coffre est proposé.
  await page.click('#lock');
  await page.locator('#unlock-path', { hasText: 'alice.kdbx' }).waitFor();
  await page.fill('#password', 'mauvais');
  await page.click('#unlock-submit');
  await page.locator('#unlock-error', { hasText: 'incorrect' }).waitFor();
  await page.fill('#password', 'motdepasse-long');
  await page.click('#unlock-submit');
  await page.locator('#contacts button', { hasText: 'Bob' }).click();
  assert.equal(await count(), 3);

  // Fichier modifié par un autre programme : question, puis copie .bak.
  await fs.appendFile(fileA, 'x');
  await page.fill('#input', 'après conflit');
  await page.click('#encrypt');
  await page.locator('#ask-dialog[open]').waitFor();
  await page.click('#ask-no');
  await statusIs(/Non enregistré/);
  assert.equal(await count(), 3);
  assert.equal(await page.inputValue('#input'), 'après conflit');
  await page.click('#encrypt');
  await page.click('#ask-yes');
  await statusIs(/copié/);
  assert.equal(await count(), 4);
  await fs.access(`${fileA}.bak`);
  if (!windows) assert.equal((await fs.stat(fileA)).mode & 0o777, 0o600);
  await app.close();

  // Bob, dont la conversation est maintenant établie.
  await reopen('b', 'Alice');
  await addContact('Mauvaise clé');
  await act('#decrypt', payload, /échangez d’abord/);
  await page.locator('#contacts button', { hasText: 'Alice' }).click();
  await act('#decrypt', `Alice a écrit :\n${payload}\n`, /ajouté/);
  assert.equal(await page.locator('#messages li.in p').last().textContent(), 'Rendez-vous à 18h 👋\n<b>chez moi</b>');
  await act('#decrypt', payload, /déjà dans la conversation/);
  await page.fill('#input', 'Parfait, à tout à l’heure !');
  await page.press('#input', 'Control+Enter');
  await statusIs(/copié/);

  // Suppression, puis fermeture en plein enregistrement.
  await page.locator('#contacts button', { hasText: 'Mauvaise clé' }).click();
  await page.click('#edit-contact');
  await page.click('#contact-delete');
  await page.click('#ask-yes');
  await page.locator('#empty').waitFor();
  assert.equal(await page.locator('#contacts li').count(), 1);
  await page.locator('#contacts button', { hasText: 'Alice' }).click();
  await page.fill('#input', 'dernier message');
  const closed = app.waitForEvent('close');
  await page.evaluate(() => {
    document.getElementById('encrypt').click();
    setTimeout(() => window.close(), 20);
  });
  await closed;

  await reopen('b', 'Alice');
  assert.equal(await count(), 5);

  // Aucun accès réseau depuis l'interface.
  const online = await page.evaluate(() => fetch('https://example.com').then(() => true, () => false));
  assert.equal(online, false);
  await app.close();
});

test('ajouter un participant', { timeout: 60_000 }, async () => {
  // Les correspondants sont simulés avec le cœur ; Alice utilise l'application.
  const { receive, send } = await import('../src/core/session.js');
  const apply = (c, { changes, message }) => Object.assign(c, changes, { messages: [...c.messages, message] });
  const peer = async (name) => {
    const contact = { name: 'Alice', key: '', session: null, messages: [] };
    await addContact(name);
    await page.click('#encrypt');
    await statusIs(/Invitation copiée/);
    apply(contact, await receive(contact, await clipboard()));
    const reply = await send(contact, 'ok');
    apply(contact, reply);
    await act('#decrypt', reply.payload, /déchiffré/);
    return contact;
  };
  const verify = async () => {
    await page.click('#edit-contact');
    await page.check('#contact-verified');
    await page.click('#contact-save');
    await page.locator('#banner').waitFor({ state: 'hidden' });
  };
  const open = (name) => page.locator('#contacts button > span:first-child', { hasText: name }).click();

  await launch('groupe');
  await createVault(path.join(dir, 'groupe.kdbx'));
  const bob = await peer('Bob');
  await page.click('#add-participant');
  await statusIs(/Comparez d’abord/);
  await verify();
  const carole = await peer('Carole');
  await open('Bob');
  await page.click('#add-participant');
  await page.locator('#participant-none').waitFor();
  await page.click('#participant-cancel');
  await open('Carole');
  await verify();

  await open('Bob');
  await page.click('#add-participant');
  await page.fill('#name-me', 'Alice');
  await page.fill('#name-conversation', 'Projet');
  await page.click('#participant-save');
  await page.locator('#participant-error', { hasText: 'Choisissez si' }).waitFor();
  await page.check('[name="key-choice"][value="new"]');
  await page.locator('fieldset').scrollIntoViewIfNeeded();
  await shot('5-participant');
  const oldKey = bob.key;
  await page.click('#participant-save');
  await page.locator('#ask-dialog[open]').waitFor();
  await shot('6-transmettre');
  const { joined } = await receive(carole, await clipboard());
  await page.click('#ask-yes');
  await statusIs(/Annonce copiée/);
  apply(bob, await receive(bob, await clipboard()));
  assert.notEqual(bob.key, oldKey);
  assert.equal(bob.key, joined.key);
  assert.equal(await page.locator('#chat-members').textContent(), 'Alice, Bob, Carole');

  await act('#decrypt', (await send(joined, 'Bonjour à tous')).payload, /déchiffré/);
  assert.equal(await page.locator('#messages li').last().locator('.tag').textContent(), 'Carole');
  await act('#encrypt', 'Bienvenue !', /copié/);
  const text = await clipboard();
  for (const c of [bob, joined]) assert.equal((await receive(c, text)).message.text, 'Bienvenue !');
  await shot('7-groupe');

  // Côté invité : recevoir une clé crée la conversation.
  const { addParticipant } = await import('../src/core/group.js');
  const zoe = { id: 'z', name: 'Zoé', key: '', session: null, messages: [] };
  const other = { ...zoe };
  for (const [from, to] of [[zoe, other], [other, zoe]]) {
    const out = await send(from, '');
    apply(from, out);
    apply(to, await receive(to, out.payload));
  }
  zoe.session.verified = carole.session.verified = true;
  const { share } = await addParticipant(zoe, carole, {
    me: 'Carole', peer: 'Zoé', newcomer: 'Alice', conversation: 'Vacances',
  }, false);
  await open('Carole');
  await act('#decrypt', share, /rejoint « Groupe de Carole : Vacances »/);
  assert.equal(await page.locator('#chat-name').textContent(), 'Groupe de Carole : Vacances');
  await page.click('#lock');
  await page.fill('#password', 'motdepasse-long');
  await page.click('#unlock-submit');
  await open('Vacances');
  assert.equal(await page.locator('#contacts li').count(), 3);
  assert.equal(await page.locator('#chat-members').textContent(), 'Carole, Zoé, Alice');

  // Verrouillage automatique : actif à 4 min 50, verrouillé après 5 min.
  await page.evaluate(() => {
    const now = Date.now;
    window.skip = (ms) => (Date.now = () => now() + ms);
    window.skip(290_000);
  });
  await page.waitForTimeout(1300);
  assert.ok(await page.locator('#app').isVisible());
  await page.evaluate(() => window.skip(301_000));
  await page.locator('#unlock-path', { hasText: 'groupe.kdbx' }).waitFor();
  assert.equal(await page.locator('#contacts li').count(), 0);
});

test('pièces jointes', { timeout: 60_000 }, async () => {
  const { receive, send } = await import('../src/core/session.js');
  const { encryptFile, storedName, verifyFile } = await import('../src/core/file.js');
  const apply = (c, { changes, message }) => Object.assign(c, changes, { messages: [...c.messages, message] });
  const choose = (file) => app.evaluate(({ dialog, shell }, f) => {
    dialog.showOpenDialog = async () => ({ filePaths: [f] });
    dialog.showSaveDialog = async () => ({ filePath: f });
    shell.showItemInFolder = (p) => (globalThis.revealed = p);
  }, file);
  const source = (bytes, name) => ({ name, size: bytes.length, read: async (at, n) => new Uint8Array(bytes.subarray(at, at + n)) });

  await launch('pieces');
  const vaultFile = path.join(dir, 'pieces.kdbx');
  const folder = path.join(dir, 'pieces-fichiers');
  await createVault(vaultFile);
  await addContact('Bob');
  assert.ok(await page.locator('#attach').isHidden());
  await page.click('#encrypt');
  await statusIs(/Invitation copiée/);
  const bob = { name: 'Alice', key: '', session: null, messages: [] };
  apply(bob, await receive(bob, await clipboard()));
  const reply = await send(bob, '');
  apply(bob, reply);
  await act('#decrypt', reply.payload, /déchiffré/);

  // Image et vidéo produites par le navigateur, son WAV fabriqué ici.
  const made = await page.evaluate(async () => {
    const canvas = document.createElement('canvas');
    canvas.width = 320; canvas.height = 200;
    const g = canvas.getContext('2d');
    g.fillStyle = '#0b6b5d'; g.fillRect(0, 0, 320, 200);
    g.fillStyle = '#ffd600'; g.fillRect(100, 50, 120, 100);
    const recorder = new MediaRecorder(canvas.captureStream(20), { mimeType: 'video/webm' });
    const parts = [];
    recorder.ondataavailable = (e) => parts.push(e.data);
    recorder.start();
    for (let i = 0; i < 12; i++) { g.fillRect(i * 20, 0, 10, 10); await new Promise((r) => setTimeout(r, 50)); }
    await new Promise((r) => { recorder.onstop = r; recorder.stop(); });
    return { png: canvas.toDataURL().split(',')[1], webm: [...new Uint8Array(await new Blob(parts).arrayBuffer())] };
  });
  const png = Buffer.from(made.png, 'base64');
  const webm = Buffer.from(made.webm);
  // 3 Mo de son : plusieurs blocs, donc lecture partielle.
  const wav = Buffer.alloc(44 + 3_000_000);
  wav.write('RIFF', 0); wav.writeUInt32LE(wav.length - 8, 4); wav.write('WAVEfmt ', 8); wav.writeUInt32LE(16, 16);
  wav.writeUInt16LE(1, 20); wav.writeUInt16LE(1, 22); wav.writeUInt32LE(48000, 24); wav.writeUInt32LE(96000, 28);
  wav.writeUInt16LE(2, 32); wav.writeUInt16LE(16, 34); wav.write('data', 36); wav.writeUInt32LE(3_000_000, 40);
  for (let i = 0; i < 1_500_000; i++) wav.writeInt16LE(Math.round(3000 * Math.sin(i / 20)), 44 + i * 2);

  // Envoi : le brouillon reste, le .sirr est montré, Bob retrouve l'original exact.
  await fs.writeFile(path.join(dir, 'vacances.png'), png);
  await choose(path.join(dir, 'vacances.png'));
  await page.fill('#input', 'brouillon');
  await page.click('#attach');
  await statusIs(/Fichier chiffré/);
  assert.equal(await page.inputValue('#input'), 'brouillon');
  const sent = await app.evaluate(() => globalThis.revealed);
  assert.equal(path.dirname(sent), folder);
  const cipher = await fs.readFile(sent);
  assert.ok(!cipher.includes('PNG') && !cipher.includes('vacances'));
  if (!windows) assert.equal((await fs.stat(sent)).mode & 0o777, 0o600);
  assert.equal((await verifyFile(bob, source(cipher), { write: async () => {} })).file.name, 'vacances.png');
  await page.locator('.file button', { hasText: 'Afficher' }).click();
  await page.waitForFunction(() => document.querySelector('.file img')?.naturalWidth === 320);

  // Réception d'une vidéo et d'un son envoyés par Bob.
  for (const [bytes, name, tag] of [[webm, 'film.webm', 'video'], [wav, 'son.wav', 'audio']]) {
    const parts = [];
    const { id } = await encryptFile(bob, source(bytes, name), { begin: async () => {}, write: async (b) => parts.push(b) });
    const received = path.join(dir, `recu-${name}.sirr`);
    await fs.writeFile(received, Buffer.concat(parts));
    await choose(received);
    await page.click('#open-file');
    await statusIs(/vérifiée et ajoutée/);
    await fs.access(path.join(folder, storedName(id)));
    const item = page.locator('#messages li').last();
    await item.locator('button', { hasText: 'Lire' }).click();
    await page.waitForFunction((t) => document.querySelector(`.file ${t}`)?.readyState >= 2, tag);
    if (tag === 'audio') {
      // Aller à la fin sans tout lire.
      const end = await page.evaluate(async () => {
        const audio = document.querySelector('.file audio');
        audio.currentTime = 15;
        await new Promise((r) => (audio.onseeked = r));
        return [audio.currentTime, Math.round(audio.duration)];
      });
      assert.deepEqual(end, [15, 31]);
    } else await shot('8-video');
    await page.click('#open-file');
    await statusIs(/déjà dans la conversation/);
    // Fichier altéré : refusé, sans rien laisser.
    const broken = Buffer.concat(parts);
    broken[7] ^= 1;
    broken[broken.length - 1] ^= 1;
    await fs.writeFile(received, broken);
    await page.click('#open-file');
    await statusIs(/impossible|refusé/);
    // L'original enregistré est identique.
    const out = path.join(dir, `sortie-${name}`);
    await choose(out);
    await item.locator('button', { hasText: 'Enregistrer' }).click();
    await statusIs(/Original enregistré/);
    assert.ok((await fs.readFile(out)).equals(bytes));
  }
  assert.equal((await fs.readdir(folder)).length, 3);
  assert.deepEqual((await fs.readdir(folder)).filter((f) => !/^[0-9a-f]{32}\.sirr$/.test(f)), []);

  // Toujours là après verrouillage ; supprimés avec le contact.
  await page.click('#lock');
  await page.fill('#password', 'motdepasse-long');
  await page.click('#unlock-submit');
  await page.locator('#contacts button').click();
  await page.locator('.file button', { hasText: 'Afficher' }).click();
  await page.waitForFunction(() => document.querySelector('.file img')?.naturalWidth === 320);
  await page.locator('.file img').scrollIntoViewIfNeeded();
  await shot('9-image');
  await page.click('#edit-contact');
  await page.click('#contact-delete');
  await page.click('#ask-yes');
  await page.locator('#empty').waitFor();
  assert.deepEqual(await fs.readdir(folder), []);
});

test('choix de la langue', { timeout: 60_000 }, async () => {
  const { en } = await import('../src/core/en.js');
  // Textes français encore présents dans la page, cachés ou non.
  const french = () => page.evaluate((keys) => {
    const known = new Set(keys);
    const found = [];
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    while (walker.nextNode()) found.push(walker.currentNode.data.trim());
    for (const e of document.querySelectorAll('[title], [placeholder]')) found.push(e.title, e.placeholder ?? '');
    return found.filter((text) => known.has(text));
  }, Object.keys(en).filter((key) => en[key] !== key));

  // Premier lancement : langue du système.
  await launch('langue', 'en');
  await page.locator('#pick-new', { hasText: 'Create a file' }).waitFor();
  assert.equal(await page.inputValue('#language'), 'en');
  assert.deepEqual(await french(), []);
  await shot('10-anglais');

  // Le changement est immédiat, y compris pour le mot de passe déjà demandé.
  await app.evaluate(({ dialog }, filePath) => {
    dialog.showSaveDialog = async (_w, options) => ((globalThis.title = options.title), { filePath });
  }, path.join(dir, 'langue.kdbx'));
  await page.selectOption('#language', 'fr');
  await page.locator('#pick-new', { hasText: 'Créer un fichier' }).click();
  await page.locator('#unlock-submit', { hasText: 'Créer' }).waitFor();
  assert.equal(await app.evaluate(() => globalThis.title), 'Créer un coffre KeePass');
  await page.selectOption('#language', 'en');
  await page.locator('#unlock-submit', { hasText: 'Create' }).waitFor();
  assert.equal(await page.locator('html').getAttribute('lang'), 'en');
  await page.fill('#password', 'short');
  await page.click('#unlock-submit');
  await page.locator('#unlock-error', { hasText: 'at least 12 characters' }).waitFor();
  await page.fill('#password', 'motdepasse-long');
  await page.fill('#password2', 'motdepasse-long');
  await page.click('#unlock-submit');
  await addContact('Bob');
  await page.click('#encrypt');
  await statusIs(/Invitation copied/);
  await act('#decrypt', 'hello', /No Sirr encrypted message/);
  assert.deepEqual(await french(), []);
  await page.click('#edit-contact');
  await page.locator('#contact-title', { hasText: 'Edit contact' }).waitFor();
  assert.deepEqual(await french(), []);
  await page.click('#contact-cancel');
  await shot('11-anglais');

  // Le choix est retenu, avec le dernier coffre, même si le système est en français.
  await app.close();
  await launch('langue', 'fr');
  await page.locator('#unlock-path', { hasText: 'langue.kdbx' }).waitFor();
  assert.equal(await page.inputValue('#language'), 'en');
  await page.locator('#unlock-submit', { hasText: 'Open' }).waitFor();
});
