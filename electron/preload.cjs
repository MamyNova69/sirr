// Seul point de contact entre l'interface et le système. Pour une autre
// plateforme (Android...), il suffit de fournir le même objet window.platform.
const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('platform', {
  /** Langue de l'interface (code), choisie par l'utilisateur ou déduite du système. */
  language: () => ipcRenderer.invoke('language:get'),
  setLanguage: (code) => ipcRenderer.invoke('language:set', code),
  /** Chemin du dernier coffre utilisé, ou null. */
  lastVault: () => ipcRenderer.invoke('vault:last'),
  /** Demandent un emplacement ; renvoient le chemin, ou null si annulé. */
  pickExisting: () => ipcRenderer.invoke('vault:pickExisting'),
  pickNew: () => ipcRenderer.invoke('vault:pickNew'),
  readVault: () => ipcRenderer.invoke('vault:read'),
  /** Renvoie 'ok', ou 'conflict' si le fichier a changé depuis la dernière lecture. */
  writeVault: (bytes, force) => ipcRenderer.invoke('vault:write', bytes, force),
  // --- Pièces jointes ---
  /** Choisir un fichier à lire (encrypted : un .sirr). Renvoie { id, name, size } ou null. */
  pickFile: (encrypted) => ipcRenderer.invoke('file:pick', encrypted),
  openStored: (name) => ipcRenderer.invoke('file:openStored', name),
  readFile: (id, position, length) => ipcRenderer.invoke('file:read', id, position, length),
  closeFile: (id) => ipcRenderer.invoke('file:close', id),
  /** Créent un fichier (dossier des pièces jointes, ou emplacement choisi). Renvoient un numéro. */
  createStored: (name) => ipcRenderer.invoke('file:createStored', name),
  createExport: (name) => ipcRenderer.invoke('file:createExport', name),
  writeFile: (id, bytes) => ipcRenderer.invoke('file:write', id, bytes),
  /** keep faux : abandonner et effacer le fichier partiel. */
  finishFile: (id, keep) => ipcRenderer.invoke('file:finish', id, keep),
  removeStored: (names) => ipcRenderer.invoke('file:removeStored', names),
  revealStored: (name) => ipcRenderer.invoke('file:reveal', name),
  /** Adresse utilisable dans <img>, <video> ou <audio>. */
  mediaUrl: (name, id, file) => ipcRenderer.invoke('file:media', name, id, file),
  copy: (text) => ipcRenderer.invoke('clipboard:copy', text),
});
