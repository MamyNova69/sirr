import { SirrError } from '../core/crypto.js';
import {
  CHUNK, encryptFile, mediaType, readContent, readFileId, storedName, verifyFile,
} from '../core/file.js';
import { addParticipant, authorship, canSign, displayName, isGroup, isOldGroup, isVerified } from '../core/group.js';
import { LANGUAGES, language, locale, setLanguage, t } from '../core/i18n.js';
import { checkUnknown, isSirrMessage, phase, receive, resend, send } from '../core/session.js';
import { Vault } from '../core/vault.js';

const { platform } = window;
const $ = (id) => document.getElementById(id);

const MIN_PASSWORD = 12;
const LOCK_AFTER_MS = 5 * 60_000;

let vault = null;
let contacts = [];
let selected = null; // id du contact affiché
let creating = false; // écran d'ouverture : création ou ouverture
let editing = null; // boîte de dialogue : contact modifié, ou null si nouveau
let busy = false;
let saving = false;
let closeAfterSave = false;

// ---------- Utilitaires ----------

const clean = (error) =>
  error instanceof SirrError
    ? error.message
    : String(error.message || error).replace(/^Error invoking remote method '[^']*': (\w*Error: )?/, '');

/**
 * Exécute une action à la fois : les clics pendant un enregistrement sont
 * ignorés, ce qui évite les écritures concurrentes du coffre.
 */
async function run(showError, action) {
  if (busy) return;
  busy = true;
  document.body.classList.add('busy');
  showError('');
  try {
    await action();
  } catch (error) {
    showError(clean(error));
  } finally {
    busy = false;
    document.body.classList.remove('busy');
  }
}

const unlockError = (text) => ($('unlock-error').textContent = text);
const contactError = (text) => ($('contact-error').textContent = text);
function status(text, isError = false) {
  $('status').textContent = text;
  $('status').classList.toggle('error', isError);
}
const statusError = (text) => status(text, true);

function ask(text, yes) {
  $('ask-text').textContent = text;
  $('ask-yes').textContent = yes;
  const dialog = $('ask-dialog');
  dialog.returnValue = '';
  dialog.showModal();
  return new Promise((resolve) => {
    dialog.addEventListener('close', () => resolve(dialog.returnValue === 'yes'), { once: true });
  });
}
$('ask-yes').onclick = () => $('ask-dialog').close('yes');
$('ask-no').onclick = () => $('ask-dialog').close('no');

async function save() {
  saving = true;
  try {
    await writeVault();
  } finally {
    saving = false;
    if (closeAfterSave) window.close();
  }
}

async function writeVault() {
  const bytes = await vault.toBytes();
  if ((await platform.writeVault(bytes, false)) === 'ok') return;
  const overwrite = await ask(
    t('Le fichier KeePass a été modifié par un autre programme. Le remplacer par la version de Sirr ? L’autre version sera conservée à côté, avec l’extension .bak.'),
    t('Remplacer'),
  );
  if (!overwrite) throw new SirrError(t('Non enregistré : le fichier a été modifié par un autre programme.'));
  await platform.writeVault(bytes, true);
}

/**
 * Enregistre un ou plusieurs contacts en une seule écriture et renvoie leurs
 * id ; en cas d'échec le coffre en mémoire est rétabli.
 */
async function commit(...changed) {
  const ids = changed.map((contact) => vault.put(contact));
  try {
    await save();
  } catch (error) {
    for (const id of ids) {
      const previous = contacts.find((c) => c.id === id);
      if (previous) vault.put(previous);
      else vault.remove(id);
    }
    throw error;
  }
  contacts = vault.contacts();
  return ids;
}

// ---------- Langue ----------

// Textes fixes de la page, relevés avant toute modification : [élément, attribut ou null, français].
const fixedTexts = [];
{
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (walker.nextNode()) {
    const text = walker.currentNode.data.replace(/\s+/g, ' ').trim();
    if (text && walker.currentNode.parentElement.tagName !== 'SCRIPT') fixedTexts.push([walker.currentNode, null, text]);
  }
  for (const attribute of ['title', 'placeholder']) {
    for (const element of document.querySelectorAll(`[${attribute}]`)) {
      fixedTexts.push([element, attribute, element.getAttribute(attribute)]);
    }
  }
}

function showLanguage(code) {
  setLanguage(code);
  document.documentElement.lang = language();
  $('language').value = language();
  for (const [node, attribute, text] of fixedTexts) {
    // L'espace sépare le libellé de la case ou du champ qui le précède.
    if (attribute) node.setAttribute(attribute, t(text));
    else node.data = ` ${t(text)} `;
  }
  labelSubmit();
}

$('language').replaceChildren(
  ...Object.entries(LANGUAGES).map(([code, { label }]) => new Option(label, code)),
);
$('language').onchange = () =>
  run(unlockError, async () => {
    showLanguage($('language').value);
    await platform.setLanguage(language());
  });

// ---------- Écran d'ouverture ----------

const labelSubmit = () => ($('unlock-submit').textContent = creating ? t('Créer') : t('Ouvrir'));

function showUnlock(path, isNew) {
  creating = isNew;
  $('unlock-path').textContent = path;
  $('unlock-path').hidden = $('unlock-fields').hidden = false;
  $('confirm-row').hidden = $('unlock-warning').hidden = !isNew;
  labelSubmit();
  $('password').value = $('password2').value = '';
  $('password').focus();
}

$('pick-existing').onclick = () =>
  run(unlockError, async () => {
    const path = await platform.pickExisting();
    if (path) showUnlock(path, false);
  });

$('pick-new').onclick = () =>
  run(unlockError, async () => {
    const path = await platform.pickNew();
    if (path) showUnlock(path, true);
  });

$('unlock-form').onsubmit = (event) => {
  event.preventDefault();
  if ($('unlock-fields').hidden) return;
  run(unlockError, async () => {
    const password = $('password').value;
    if (creating) {
      if (password.length < MIN_PASSWORD) {
        throw new SirrError(t('Choisissez au moins {0} caractères, par exemple plusieurs mots sans rapport.', MIN_PASSWORD));
      }
      if (password !== $('password2').value) throw new SirrError(t('Les deux mots de passe sont différents.'));
      const created = await Vault.create(password);
      // Le remplacement d'un fichier existant a été confirmé dans la boîte de dialogue.
      await platform.writeVault(await created.toBytes(), true);
      vault = created;
    } else {
      vault = await Vault.open(await platform.readVault(), password);
    }
    $('password').value = $('password2').value = '';
    lastUse = Date.now();
    contacts = vault.contacts();
    $('unlock').hidden = true;
    $('app').hidden = false;
    render();
  });
};

// Recharger la page efface la clé et les conversations de la mémoire de l'interface.
$('lock').onclick = () => run(statusError, async () => location.reload());

// Verrouillage automatique. La comparaison d'heures couvre aussi la mise en veille.
let lastUse = Date.now();
for (const type of ['pointerdown', 'pointermove', 'keydown', 'wheel']) {
  window.addEventListener(type, () => {
    // Au retour de veille, ce premier geste ne doit pas prolonger la session.
    if (!lockIfIdle()) lastUse = Date.now();
  }, { capture: true, passive: true });
}
function lockIfIdle() {
  // Regarder une vidéo compte comme une activité.
  if ([...document.querySelectorAll('video, audio')].some((media) => !media.paused && !media.ended)) {
    lastUse = Date.now();
  }
  if (!vault || Date.now() - lastUse < LOCK_AFTER_MS) return false;
  // Une question laissée ouverte vaut « Annuler » ; un enregistrement se termine d'abord.
  if ($('ask-dialog').open) $('ask-dialog').close('no');
  else if (!busy) location.reload();
  return true;
}
setInterval(lockIfIdle, 1000);

// Ne pas fermer la fenêtre au milieu d'un enregistrement :
// elle se fermera d'elle-même juste après.
window.addEventListener('beforeunload', (event) => {
  if (!saving) return;
  event.preventDefault();
  closeAfterSave = true;
});

// ---------- Contacts et conversation ----------

const current = () => contacts.find((c) => c.id === selected);
const lastActivity = (c) => c.messages.at(-1)?.at ?? 0;
const formatDate = (at) => new Intl.DateTimeFormat(locale(), { dateStyle: 'medium', timeStyle: 'short' }).format(at);

function render() {
  const sorted = [...contacts].sort(
    (a, b) => lastActivity(b) - lastActivity(a) || a.name.localeCompare(b.name, locale()),
  );
  $('contacts').replaceChildren(
    ...sorted.map((contact) => {
      const button = document.createElement('button');
      button.type = 'button';
      button.setAttribute('aria-current', String(contact.id === selected));
      const name = document.createElement('span');
      name.textContent = contact.name;
      const preview = document.createElement('span');
      preview.className = 'muted';
      preview.textContent = contact.messages.length ? contact.messages.at(-1).text || t('Échange de clés') : t('Aucun message');
      button.append(name, preview);
      button.onclick = () => select(contact.id);
      const item = document.createElement('li');
      item.append(button);
      return item;
    }),
  );

  const contact = current();
  $('empty').hidden = Boolean(contact);
  $('chat').hidden = !contact;
  if (!contact) return;
  $('chat-name').textContent = contact.name;
  const members = contact.session?.group?.members;
  $('chat-members').textContent = members ? members.map(displayName).join(', ') : '';
  $('chat-members').title = $('chat-members').textContent;
  $('add-participant').hidden = phase(contact) !== 'ready' || isOldGroup(contact);
  renderPhase(contact);
  $('messages').replaceChildren(...contact.messages.map((message) => renderMessage(contact, message)));
  $('messages').scrollTop = $('messages').scrollHeight;
}

function renderPhase(contact) {
  const state = phase(contact);
  const [text, warning] = {
    new: [
      t('Premier message : NON CHIFFRÉ. Il contient votre clé publique et le texte éventuel sera lisible par tous : n’écrivez rien de confidentiel. Si vous avez reçu une invitation, collez-la et déchiffrez-la.'),
      true,
    ],
    waiting: [
      t('Invitation prête, en attente de la réponse de votre contact. Collez sa réponse ici et déchiffrez-la.'),
      false,
    ],
    invited: [
      t('Clé publique reçue. Votre réponse sera chiffrée et transmettra la clé AES de la conversation.'),
      false,
    ],
    ready: isOldGroup(contact)
      ? [t('Groupe d’une ancienne version, sans signatures : consultable, mais à recréer pour continuer.'), true]
      : !isGroup(contact) && !canSign(contact)
        ? [t('Contact d’une ancienne version : auteur des messages non garanti. Recommencez l’échange de clés dans « Sécurité et contact ».'), true]
      : contact.session.code && !contact.session.verified
        ? [
            t('Conversation chiffrée, mais contact non vérifié : comparez votre code dans « Sécurité et contact ».'),
            true,
          ]
        : ['', false],
  }[state];
  $('banner').textContent = text;
  $('banner').hidden = !text;
  $('banner').classList.toggle('warning', warning);
  $('encrypt').textContent = { new: t('Copier l’invitation (non chiffrée)'), invited: t('Chiffrer la réponse') }[state] ?? t('Chiffrer');
  $('encrypt').disabled = state === 'waiting' || isOldGroup(contact);
  $('attach').hidden = $('open-file').hidden = state !== 'ready';
}

const kindLabel = (kind) => ({
  invite: t('Non chiffré · clé publique'),
  reply: t('Chiffré · clé de la conversation transmise'),
  share: t('Chiffré · clé d’une conversation à plusieurs'),
  added: t('Nouveau participant'),
})[kind];

function renderMessage(contact, message) {
  const item = document.createElement('li');
  item.className = message.dir;
  if (message.kind) {
    const tag = document.createElement('div');
    tag.className = message.kind === 'invite' ? 'tag warning' : 'tag';
    tag.textContent = kindLabel(message.kind);
    item.append(tag);
  }
  if (message.from && !message.kind) {
    const from = document.createElement('div');
    from.className = message.unverified ? 'tag warning' : 'tag';
    from.textContent = message.unverified ? t('Auteur non garanti') : message.from;
    item.append(from);
  }
  const text = document.createElement('p');
  text.textContent = message.text;
  const footer = document.createElement('footer');
  const time = document.createElement('time');
  time.textContent = formatDate(message.at);
  footer.append(time);
  if (message.dir === 'out' && !message.file && canResend(contact, message)) {
    const copy = document.createElement('button');
    copy.type = 'button';
    copy.textContent = message.kind === 'invite' ? t('Recopier l’invitation') : t('Recopier le chiffré');
    copy.onclick = () =>
      run(statusError, async () => {
        await platform.copy(await resend(contact, message));
        status(message.kind === 'invite' ? t('Invitation (non chiffrée) copiée.') : t('Message chiffré copié dans le presse-papier.'));
      });
    footer.append(copy);
  }
  item.append(message.file ? renderFile(message) : text, footer);
  return item;
}

// ---------- Pièces jointes ----------

function formatSize(size) {
  const units = [t('octets'), t('Ko'), t('Mo'), t('Go')];
  const power = Math.min(Math.floor(Math.log2(size || 1) / 10), 3);
  return `${(size / 1024 ** power).toLocaleString(locale(), { maximumFractionDigits: power ? 1 : 0 })} ${units[power]}`;
}

function renderFile(message) {
  const { file, id } = message;
  const box = document.createElement('div');
  box.className = 'file';
  const title = document.createElement('p');
  title.textContent = `📎 ${file.name} · ${formatSize(file.size)}`;
  const row = document.createElement('div');
  row.className = 'row';
  const add = (label, action) => {
    const button = document.createElement('button');
    button.type = 'button';
    button.textContent = label;
    button.onclick = () => run(statusError, () => action(button));
    row.append(button);
  };
  const type = mediaType(file.name);
  if (type) {
    add(type.startsWith('image/') ? t('Afficher') : t('Lire'), async (button) => {
      const media = document.createElement({ image: 'img', video: 'video', audio: 'audio' }[type.split('/')[0]]);
      if (media instanceof HTMLImageElement) media.alt = file.name;
      else media.controls = true;
      media.onerror = () => {
        media.remove();
        button.hidden = false;
        statusError(t('Sirr ne sait pas lire ce format, ou le fichier .sirr est introuvable. Essayez « Enregistrer l’original ».'));
      };
      media.src = await platform.mediaUrl(storedName(id), id, file);
      button.hidden = true;
      box.append(media);
    });
  }
  add(t('Enregistrer l’original…'), () => exportFile(message));
  if (message.dir === 'out') {
    add(t('Montrer le .sirr'), () => platform.revealStored(storedName(id)));
  }
  box.append(title, row);
  return box;
}

const reader = ({ id }) => (position, length) => platform.readFile(id, position, length);
const progress = (label) => (ratio) => status(`${label} ${Math.floor(ratio * 100)} %`);

/** Écrit un fichier par étapes ; il n'existe que si work se termine sans erreur. */
async function writing(sink, work) {
  let keep = false;
  try {
    const result = await work((bytes) => platform.writeFile(sink.id, bytes));
    keep = true;
    return result;
  } finally {
    if (sink.id) await platform.finishFile(sink.id, keep);
  }
}

async function addFile(contact, { id, file, dir, ...author }) {
  try {
    await addMessage(contact, {}, { id, dir, text: file.name, file, ...author }, undefined, true);
  } catch (error) {
    await platform.removeStored([storedName(id)]);
    throw error;
  }
}

function requireFileSupport(contact) {
  if (phase(contact) !== 'ready' || isOldGroup(contact) || !(isGroup(contact) || canSign(contact))) {
    throw new SirrError(t('Les pièces jointes demandent une conversation chiffrée à jour : terminez ou recommencez l’échange de clés.'));
  }
}

$('attach').onclick = () =>
  run(statusError, async () => {
    const contact = current();
    requireFileSupport(contact);
    const source = await platform.pickFile(false);
    if (!source) return;
    let done;
    try {
      const sink = {};
      done = await writing(sink, (write) =>
        encryptFile(contact, { ...source, read: reader(source) }, {
          begin: async (id) => (sink.id = await platform.createStored(storedName(id))),
          write,
          progress: progress(t('Chiffrement…')),
        }));
    } finally {
      await platform.closeFile(source.id);
    }
    await addFile(contact, { ...done, dir: 'out' });
    await platform.revealStored(storedName(done.id));
    status(t('Fichier chiffré : envoyez {0} avec votre messagerie, en tant que fichier.', storedName(done.id)));
  });

$('open-file').onclick = () =>
  run(statusError, async () => {
    const contact = current();
    requireFileSupport(contact);
    const source = await platform.pickFile(true);
    if (!source) return;
    let done;
    try {
      const input = { ...source, read: reader(source) };
      const id = await readFileId(input);
      checkUnknown(contact, id);
      const sink = { id: await platform.createStored(storedName(id)) };
      done = await writing(sink, async (write) => {
        const { by, file } = await verifyFile(contact, input, { write, progress: progress(t('Vérification…')) });
        return { id, file, ...authorship(contact, by) };
      });
    } finally {
      await platform.closeFile(source.id);
    }
    await addFile(contact, { ...done, dir: 'in' });
    status(t('Pièce jointe vérifiée et ajoutée. Vous pouvez supprimer le fichier .sirr reçu.'));
  });

async function exportFile({ id, file }) {
  const source = await platform.openStored(storedName(id));
  try {
    const sink = { id: await platform.createExport(file.name) };
    if (!sink.id) return;
    await writing(sink, async (write) => {
      const count = Math.ceil(file.size / CHUNK);
      for (let i = 0; i < count; i++) {
        await write(await readContent(reader(source), id, file, i));
        progress(t('Déchiffrement…'))((i + 1) / count);
      }
    });
    status(t('Original enregistré. Attention : cette copie n’est pas chiffrée.'));
  } finally {
    await platform.closeFile(source.id);
  }
}

/**
 * Seuls les messages de l'échange de clés en cours se recopient : après un
 * nouvel échange, les anciens ne correspondent plus à la clé du contact.
 */
function canResend(contact, message) {
  if (message.kind === 'invite') {
    return phase(contact) === 'waiting' && message.id === contact.session.publicKey;
  }
  // Les formats des versions 0.3 à 0.5 ne sont plus lus par personne.
  if (phase(contact) !== 'ready' || /^\[sirr[23]:/.test(message.payload)) return false;
  const start = contact.messages.findLastIndex((m) => m.kind === 'reply');
  return contact.messages.indexOf(message) >= start;
}

function select(id) {
  if (busy) return;
  // Un brouillon ne doit pas suivre vers un autre contact.
  if (id !== selected) $('input').value = '';
  selected = id;
  status('');
  render();
  $('input').focus();
}

async function addMessage(contact, changes, message, joined, keepDraft = false) {
  await commit({ ...contact, ...changes, messages: [...contact.messages, { ...message, at: Date.now() }] }, ...(joined ? [joined] : []));
  if (!keepDraft) $('input').value = '';
  render();
  $('input').focus();
}

$('encrypt').onclick = () =>
  run(statusError, async () => {
    const contact = current();
    const state = phase(contact);
    const text = $('input').value;
    // L'invitation et la réponse peuvent partir sans texte : elles portent les clés.
    if (state === 'ready' && !text.trim()) throw new SirrError(t('Écrivez d’abord un message.'));
    if (isSirrMessage(text)) throw new SirrError(t('Ce texte vient déjà de Sirr : utilisez « Déchiffrer ».'));
    if (state === 'new' && text.trim()) {
      const confirmed = await ask(
        t('Ce premier message ne sera PAS chiffré : toute personne qui le voit passer pourra lire votre texte. Continuer ?'),
        t('Copier sans chiffrer'),
      );
      if (!confirmed) return;
    }
    const { changes, message, payload } = await send(contact, text.trim() ? text : '');
    await addMessage(contact, changes, message);
    await platform.copy(payload);
    status(
      state === 'new'
        ? t('Invitation copiée (non chiffrée) : envoyez-la à votre contact.')
        : t('Message chiffré copié : collez-le dans votre messagerie.'),
    );
  });

$('decrypt').onclick = () =>
  run(statusError, async () => {
    const contact = current();
    if (!$('input').value.trim()) throw new SirrError(t('Collez d’abord un message reçu.'));
    const { changes, message, restart, joined } = await receive(contact, $('input').value);
    if (restart) {
      const accepted = await ask(
        t('Cette invitation remplacerait la clé déjà établie avec {0}. Acceptez uniquement si votre contact vous confirme avoir recommencé l’échange.', contact.name),
        t('Remplacer la clé'),
      );
      if (!accepted) return;
    }
    if (joined && contacts.some((c) => c.key === joined.key)) {
      throw new SirrError(t('Vous participez déjà à cette conversation.'));
    }
    await addMessage(contact, changes, message, joined);
    if (joined) {
      selected = contacts.find((c) => c.key === joined.key).id;
      render();
      status(t('Vous avez rejoint « {0} ».', joined.name));
    } else if (message.kind !== 'invite') status(t('Message déchiffré et ajouté à la conversation.'));
    else if (phase(current()) === 'invited') status(t('Invitation ajoutée (elle n’était pas chiffrée). Vous pouvez répondre.'));
    else status(t('Vous vous êtes invités mutuellement : la vôtre est retenue, attendez la réponse.'));
  });

$('input').onkeydown = (event) => {
  if (event.key === 'Enter' && event.ctrlKey) {
    event.preventDefault();
    $('encrypt').click();
  }
};

// ---------- Création et modification d'un contact ----------

function openContact(contact) {
  if (busy) return;
  editing = contact;
  $('contact-title').textContent = contact ? t('Modifier le contact') : t('Nouveau contact');
  $('contact-name').value = contact?.name ?? '';
  const state = contact && phase(contact);
  const code = contact?.session?.code;
  $('contact-security').hidden = !contact || state === 'new';
  const group = contact && isGroup(contact);
  $('contact-restart').hidden = group;
  $('security-text').textContent = group
    ? t('Conversation à plusieurs. Participants : {0}. Chaque message est signé par son auteur.', contact.session.group.members.map(displayName).join(', '))
    : state !== 'ready'
      ? t('Échange de clés en cours.')
      : code
        ? t('Code de sécurité : comparez-le de vive voix ou en personne. S’il est différent chez votre contact, quelqu’un intercepte la conversation.')
        : t('Clé définie avant l’échange automatique : pas de code de sécurité.');
  if (contact && state === 'ready' && !group && !canSign(contact)) {
    $('security-text').textContent += ` ${t('Ce contact date d’une version sans signatures : recommencez l’échange de clés.')}`;
  }
  $('security-code').textContent = code ?? '';
  $('security-code').hidden = $('verified-row').hidden = !code;
  $('contact-verified').checked = Boolean(contact?.session?.verified);
  $('contact-delete').hidden = !contact;
  $('contact-save').textContent = contact ? t('Enregistrer') : t('Créer');
  contactError('');
  $('contact-dialog').showModal();
  $('contact-name').focus();
}

$('new-contact').onclick = () => openContact(null);
$('edit-contact').onclick = () => openContact(current());
$('contact-cancel').onclick = () => $('contact-dialog').close();
$('contact-dialog').addEventListener('cancel', (event) => busy && event.preventDefault());

$('contact-restart').onclick = () =>
  run(contactError, async () => {
    const confirmed = await ask(
      t('Abandonner la clé actuelle et repartir d’une nouvelle invitation ? Les messages reçus mais pas encore déchiffrés deviendront illisibles. La conversation affichée est conservée.'),
      t('Recommencer'),
    );
    if (!confirmed) return;
    await commit({ ...editing, key: '', session: null });
    $('contact-dialog').close();
    status('');
    render();
  });

$('contact-form').onsubmit = (event) => {
  event.preventDefault();
  run(contactError, async () => {
    const name = $('contact-name').value.trim();
    if (!name) throw new SirrError(t('Indiquez un nom.'));
    const contact = { key: '', session: null, messages: [], ...editing, name };
    if (contact.session?.code) {
      contact.session = { ...contact.session, verified: $('contact-verified').checked };
    }
    const [id] = await commit(contact);
    if (id !== selected) $('input').value = '';
    selected = id;
    status('');
    $('contact-dialog').close();
    render();
  });
};

$('contact-delete').onclick = () =>
  run(contactError, async () => {
    const contact = editing;
    if (!(await ask(t('Supprimer définitivement {0}, sa clé, toute la conversation et ses pièces jointes ?', contact.name), t('Supprimer')))) return;
    vault.remove(contact.id);
    try {
      await save();
    } catch (error) {
      const id = vault.put({ ...contact, id: undefined });
      contacts = vault.contacts();
      selected = id;
      editing = contacts.find((c) => c.id === id);
      throw error;
    }
    contacts = vault.contacts();
    await platform.removeStored(contact.messages.filter((m) => m.file).map((m) => storedName(m.id)));
    selected = null;
    $('input').value = '';
    $('contact-dialog').close();
    render();
  });

// ---------- Ajout d'un participant ----------

const participantError = (text) => ($('participant-error').textContent = text);
const newcomer = () => contacts.find((c) => c.id === $('participant-contact').value);

function suggestNames() {
  $('name-newcomer').value = newcomer()?.name ?? '';
}

$('add-participant').onclick = () => {
  if (busy) return;
  const conversation = current();
  if (!isGroup(conversation) && !canSign(conversation)) {
    statusError(t('Recommencez d’abord l’échange de clés avec ce contact, dans « Sécurité et contact ».'));
    return;
  }
  if (!isGroup(conversation) && !isVerified(conversation)) {
    statusError(t('Comparez d’abord le code de sécurité de cette conversation, dans « Sécurité et contact ».'));
    return;
  }
  const candidates = contacts.filter((c) => c.id !== conversation.id && !isGroup(c) && phase(c) === 'ready');
  $('participant-contact').replaceChildren(
    ...candidates.map((c) => {
      const option = new Option(isVerified(c) ? c.name : canSign(c) ? t('{0} (code de sécurité à vérifier)', c.name) : t('{0} (échange de clés à refaire)', c.name), c.id);
      option.disabled = !isVerified(c);
      return option;
    }),
  );
  const first = candidates.find(isVerified);
  $('participant-contact').value = first?.id ?? '';
  $('participant-none').hidden = Boolean(first);
  $('participant-save').hidden = !first;
  $('first-names').hidden = isGroup(conversation);
  const mine = contacts.find((c) => isGroup(c) && !isOldGroup(c))?.session.group;
  $('name-me').value = mine?.members.find((m) => m.sign === mine.sign.publicKey)?.name ?? '';
  $('name-peer').value = conversation.name;
  $('name-conversation').value = isGroup(conversation) ? conversation.name : t('Groupe avec {0}', conversation.name);
  for (const choice of document.getElementsByName('key-choice')) choice.checked = false;
  suggestNames();
  participantError('');
  $('participant-dialog').showModal();
};

$('participant-contact').onchange = suggestNames;
$('participant-cancel').onclick = () => $('participant-dialog').close();
$('participant-dialog').addEventListener('cancel', (event) => busy && event.preventDefault());

$('participant-form').onsubmit = (event) => {
  event.preventDefault();
  run(participantError, async () => {
    const added = newcomer();
    if (!added) throw new SirrError(t('Choisissez un contact vérifié.'));
    const value = (id) => $(id).value.trim();
    const choice = document.querySelector('[name="key-choice"]:checked')?.value;
    const newKey = choice && choice === 'new';
    const result = await addParticipant(current(), added, {
      newcomer: value('name-newcomer'),
      me: value('name-me'),
      peer: value('name-peer'),
      conversation: value('name-conversation'),
    }, newKey);
    const at = Date.now();
    for (const contact of [result.conversation, result.newcomer]) contact.messages.at(-1).at = at;
    await commit(result.conversation, result.newcomer);
    $('participant-dialog').close();
    render();
    await platform.copy(result.share);
    // Deux textes à transmettre, un seul presse-papier : le second attend un clic.
    const next = await ask(
      [
        t('1. La clé chiffrée pour {0} est copiée : envoyez-la uniquement à ce contact.', added.name),
        t('2. Ensuite, copiez l’annonce et envoyez-la aux autres participants.'),
        newKey ? t('Elle contient la nouvelle clé : sans elle, ils ne pourront plus lire vos messages.') : '',
        t('(Les deux restent disponibles avec « Recopier le chiffré ».)'),
      ].filter(Boolean).join('\n'),
      t('Copier l’annonce'),
    );
    if (!next) return;
    await platform.copy(result.notice);
    status(t('Annonce copiée : envoyez-la aux autres participants.'));
  });
};

// ---------- Démarrage ----------

run(unlockError, async () => {
  showLanguage(await platform.language());
  $('unlock').hidden = false;
  const path = await platform.lastVault();
  if (path) showUnlock(path, false);
});
