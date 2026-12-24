import { app, BrowserWindow, clipboard, dialog, ipcMain, Menu, session, shell } from 'electron';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { LANGUAGES, languageFor, setLanguage, t } from '../dist/core.mjs';
import * as files from './files.js';
import { forgetMedia, openMedia, registerScheme, SCHEME, startMedia } from './media.js';
import { VaultFile } from './storage.js';
import { windowsName } from './windows.js';

registerScheme();

const PAGE = path.join(import.meta.dirname, '../dist/index.html');
const filters = () => [{ name: t('Base KeePass'), extensions: ['kdbx'] }];

let window = null;
let vault = null;

const configFile = () => path.join(app.getPath('userData'), 'config.json');

function readConfig() {
  try {
    return JSON.parse(fs.readFileSync(configFile(), 'utf8')) ?? {};
  } catch {
    return {};
  }
}

function saveConfig(changes) {
  fs.writeFileSync(configFile(), JSON.stringify({ ...readConfig(), ...changes }));
}

function lastVault() {
  const { lastVault: file } = readConfig();
  return typeof file === 'string' && fs.existsSync(file) ? file : null;
}

function currentVault() {
  if (!vault) throw new Error(t('Aucun coffre sélectionné.'));
  return vault;
}

const remember = () => saveConfig({ lastVault: vault.path });

ipcMain.handle('language:get', () => {
  const { language } = readConfig();
  const code = Object.hasOwn(LANGUAGES, language ?? '') ? language : languageFor(app.getLocale());
  setLanguage(code);
  return code;
});

ipcMain.handle('language:set', (_event, code) => {
  if (!Object.hasOwn(LANGUAGES, code)) return;
  setLanguage(code);
  saveConfig({ language: code });
});

// L'interface ne transmet jamais de chemin : seuls les fichiers choisis par
// l'utilisateur dans une boîte de dialogue peuvent être lus ou écrits.
ipcMain.handle('vault:last', () => {
  const file = lastVault();
  vault = file && new VaultFile(file);
  return file;
});

ipcMain.handle('vault:pickExisting', async () => {
  const { filePaths } = await dialog.showOpenDialog(window, {
    title: t('Ouvrir un coffre KeePass'),
    filters: filters(),
    properties: ['openFile'],
  });
  if (!filePaths?.length) return null;
  vault = new VaultFile(filePaths[0]);
  return vault.path;
});

ipcMain.handle('vault:pickNew', async () => {
  const { filePath } = await dialog.showSaveDialog(window, {
    title: t('Créer un coffre KeePass'),
    defaultPath: path.join(app.getPath('documents'), 'sirr.kdbx'),
    filters: filters(),
    properties: ['showOverwriteConfirmation'],
  });
  if (!filePath) return null;
  // Certaines boîtes de dialogue n'ajoutent pas l'extension.
  const file = filePath.toLowerCase().endsWith('.kdbx') ? filePath : `${filePath}.kdbx`;
  if (file !== filePath && fs.existsSync(file)) {
    throw new Error(t('Le fichier {0} existe déjà : choisissez un autre nom.', file));
  }
  vault = new VaultFile(file);
  return vault.path;
});

ipcMain.handle('vault:read', async () => {
  const bytes = await currentVault().read();
  remember();
  return bytes;
});

ipcMain.handle('vault:write', async (_event, bytes, force) => {
  const result = await currentVault().write(bytes, force === true);
  if (result === 'ok') remember();
  return result;
});

ipcMain.handle('clipboard:copy', (_event, text) => {
  clipboard.writeText(text);
});

const stored = (name) => files.storedPath(currentVault().path, name);

ipcMain.handle('file:pick', async (_event, encrypted) => {
  const { filePaths } = await dialog.showOpenDialog(window, {
    title: encrypted ? t('Ouvrir un fichier .sirr reçu') : t('Choisir le fichier à chiffrer'),
    filters: encrypted ? [{ name: t('Fichier Sirr'), extensions: ['sirr'] }] : [],
    properties: ['openFile'],
  });
  return filePaths?.length ? files.openSource(filePaths[0]) : null;
});
ipcMain.handle('file:openStored', (_event, name) => files.openSource(stored(name)));
ipcMain.handle('file:read', (_event, id, position, length) => files.readSource(id, position, length));
ipcMain.handle('file:close', (_event, id) => files.closeSource(id));
ipcMain.handle('file:createStored', (_event, name) => files.openSink(stored(name), 0o600));
ipcMain.handle('file:createExport', async (_event, name) => {
  const { filePath } = await dialog.showSaveDialog(window, {
    title: t('Enregistrer l’original déchiffré'),
    defaultPath: path.join(app.getPath('downloads'), windowsName(path.basename(name))),
    properties: ['showOverwriteConfirmation'],
  });
  return filePath ? files.openSink(filePath, 0o666) : null;
});
ipcMain.handle('file:write', (_event, id, bytes) => files.writeSink(id, bytes));
ipcMain.handle('file:finish', (_event, id, keep) => files.closeSink(id, keep === true));
ipcMain.handle('file:removeStored', (_event, names) => {
  for (const name of names) fs.rmSync(stored(name), { force: true });
});
ipcMain.handle('file:reveal', (_event, name) => {
  if (!fs.existsSync(stored(name))) throw new Error(t('Fichier introuvable : {0}', stored(name)));
  shell.showItemInFolder(stored(name));
});
ipcMain.handle('file:media', (_event, name, id, file) => openMedia(stored(name), id, file));

function release() {
  files.releaseAll();
  forgetMedia();
}

function createWindow() {
  window = new BrowserWindow({
    width: 1000,
    height: 700,
    minWidth: 720,
    minHeight: 540,
    title: 'Sirr',
    webPreferences: {
      preload: path.join(import.meta.dirname, 'preload.cjs'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      // Le correcteur de Chromium télécharge ses dictionnaires sur Internet.
      spellcheck: false,
    },
  });
  window.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  window.webContents.on('will-navigate', (event, url) => {
    if (url !== pathToFileURL(PAGE).href) event.preventDefault();
  });
  // Verrouiller recharge la page : fichiers ouverts et clés de lecture sont oubliés.
  window.webContents.on('did-navigate', release);
  window.on('closed', () => {
    release();
    window = null;
  });
  // Même adresse que dans will-navigate, y compris avec des espaces ou des accents.
  window.loadURL(pathToFileURL(PAGE).href);
}

function start() {
  // L'application n'a aucune raison d'accéder au réseau.
  session.defaultSession.webRequest.onBeforeRequest((details, callback) => {
    callback({ cancel: !new RegExp(`^(file|devtools|${SCHEME}):`).test(details.url) });
  });
  session.defaultSession.setPermissionRequestHandler((_wc, _permission, callback) => callback(false));
  // Pas de barre de menus ; copier/coller restent gérés par Chromium.
  Menu.setApplicationMenu(null);
  startMedia();
  createWindow();
}

// Icône et regroupement dans la barre des tâches ; identique à build.appId.
app.setAppUserModelId('app.sirr.desktop');

if (!app.requestSingleInstanceLock()) {
  app.quit();
} else {
  app.on('second-instance', () => {
    if (!window) return;
    if (window.isMinimized()) window.restore();
    window.focus();
  });
  app.on('window-all-closed', () => app.quit());
  // Pas de « await » ici : Electron n'est prêt qu'une fois ce module évalué.
  app.whenReady().then(start);
}
