// Coffre KeePass (KDBX 4). Chaque contact est une entrée du groupe « Sirr » :
//   Titre = nom, Mot de passe = clé AES (base64),
//   champ protégé « Sirr.Messages » = conversation en JSON,
//   champ protégé « Sirr.Session » = état de l'échange de clés (voir session.js).
// Le reste du fichier (autres groupes et entrées) n'est jamais modifié.
import kdbxweb from 'kdbxweb';
import { argon2d, argon2id } from 'hash-wasm';
import { SirrError } from './crypto.js';
import { t } from './i18n.js';

const GROUP = 'Sirr';
const MESSAGES = 'Sirr.Messages';
const SESSION = 'Sirr.Session';
const { ProtectedValue, Credentials, Kdbx, Consts, Int64 } = kdbxweb;
const { ValueType } = kdbxweb.VarDictionary;

kdbxweb.CryptoEngine.setArgon2Impl(
  async (password, salt, memorySize, iterations, hashLength, parallelism, type) => {
    const derive = type === kdbxweb.CryptoEngine.Argon2TypeArgon2id ? argon2id : argon2d;
    const hash = await derive({
      password: new Uint8Array(password),
      salt: new Uint8Array(salt),
      memorySize,
      iterations,
      hashLength,
      parallelism,
      outputType: 'binary',
    });
    return new Uint8Array(hash).buffer;
  },
);

const secret = (text) => ProtectedValue.fromString(text);
const read = (value) => (value instanceof ProtectedValue ? value.getText() : value || '');

export class Vault {
  #db;
  #group;

  constructor(db) {
    this.#db = db;
    const root = db.getDefaultGroup();
    this.#group = root.groups.find((g) => g.name === GROUP) || db.createGroup(root, GROUP);
  }

  static async create(password) {
    const db = Kdbx.create(new Credentials(secret(password)), 'Sirr');
    db.setKdf(Consts.KdfId.Argon2id);
    // Les valeurs par défaut de kdbxweb (1 Mio, 2 passes) sont trop faibles.
    const { kdfParameters } = db.header;
    kdfParameters.set('M', ValueType.UInt64, Int64.from(64 * 1024 * 1024));
    kdfParameters.set('I', ValueType.UInt64, Int64.from(3));
    return new Vault(db);
  }

  static async open(bytes, password) {
    try {
      const data = new Uint8Array(bytes).buffer;
      return new Vault(await Kdbx.load(data, new Credentials(secret(password))));
    } catch (e) {
      if (e.code === Consts.ErrorCodes.InvalidKey) throw new SirrError(t('Mot de passe incorrect.'));
      if (e.code === Consts.ErrorCodes.BadSignature) {
        throw new SirrError(t('Ce fichier n\'est pas une base KeePass (.kdbx).'));
      }
      throw new SirrError(t('Impossible d\'ouvrir ce fichier KeePass : {0}', e.message));
    }
  }

  async toBytes() {
    return new Uint8Array(await this.#db.save());
  }

  contacts() {
    return this.#group.entries.map((entry) => ({
      id: entry.uuid.id,
      name: read(entry.fields.get('Title')),
      key: read(entry.fields.get('Password')),
      session: JSON.parse(read(entry.fields.get(SESSION)) || 'null'),
      messages: JSON.parse(read(entry.fields.get(MESSAGES)) || '[]'),
    }));
  }

  /** Crée le contact, ou remplace ses données s'il existe. Renvoie son id. */
  put({ id, name, key, session, messages }) {
    const entry = id ? this.#find(id) : this.#db.createEntry(this.#group);
    entry.fields.set('Title', name);
    entry.fields.set('Password', secret(key));
    entry.fields.set(SESSION, secret(JSON.stringify(session)));
    entry.fields.set(MESSAGES, secret(JSON.stringify(messages)));
    entry.times.update();
    return entry.uuid.id;
  }

  /** Suppression définitive, sans passer par la corbeille KeePass. */
  remove(id) {
    this.#db.move(this.#find(id), null);
  }

  #find(id) {
    const entry = this.#group.entries.find((e) => e.uuid.id === id);
    if (!entry) throw new SirrError(t('Contact introuvable dans le coffre.'));
    return entry;
  }
}
