// Traduction de l'interface. Le texte français sert de clé : t('Bonjour {0}', nom).
// Ajouter une langue : créer son dictionnaire sur le modèle de en.js, puis l'inscrire
// dans LANGUAGES. Le test « traductions » signale les textes manquants.
import { en } from './en.js';

/** Nom affiché, paramètres régionaux et dictionnaire (aucun pour le français). */
export const LANGUAGES = {
  fr: { label: 'Français', locale: 'fr-FR' },
  en: { label: 'English', locale: 'en-GB', texts: en },
};

let current = 'fr';

export const language = () => current;
export const locale = () => LANGUAGES[current].locale;

export function setLanguage(code) {
  if (Object.hasOwn(LANGUAGES, code)) current = code;
}

/** Langue à utiliser au premier lancement, selon celle du système. */
export const languageFor = (systemLocale) => (/^fr\b/i.test(systemLocale) ? 'fr' : 'en');

export function t(text, ...values) {
  const translated = LANGUAGES[current].texts?.[text] ?? text;
  return translated.replace(/\{(\d)\}/g, (_, i) => String(values[i]));
}
