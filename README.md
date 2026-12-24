# Sirr

Organise vos conversations et chiffre vos messages. Sirr **n'envoie rien** : vous copiez
le message chiffré dans la messagerie de votre choix.

## À propos de ce projet

**Sirr a été réalisé par une IA.** Claude (Anthropic) a écrit tout le code ; je n'ai fait que lui donner les
instructions. C'est mon premier projet avec une IA, et il suffit largement à mes besoins.

> **Usage professionnel ou sensible :** Sirr n'a pas été audité. Tournez-vous plutôt vers une solution
> qui a fait l'objet d'un véritable audit de sécurité.

## Installer

### Ubuntu 26.04 (64 bits)

```sh
sudo add-apt-repository -y ppa:remicurie/sirr && sudo apt install sirr
```

Le dépôt n'est à ajouter qu'une fois : les nouvelles versions arrivent ensuite avec les mises à jour du système.
Pour désinstaller : `sudo apt remove sirr`. Vos coffres ne sont pas supprimés.

### Windows 10 ou 11 (64 bits)

Pas encore de téléchargement : la version Windows se fabrique depuis le code (voir « Développer ») et n'a pas
encore été essayée sur un vrai Windows. On obtient dans `release/` :

- `Sirr-Installation-0.8.1.exe` : installation classique, sans droits d'administrateur.
- `Sirr-Portable-0.8.1.exe` : à lancer directement, sans installation.

Ces programmes ne sont pas signés par un certificat : Windows SmartScreen affiche un avertissement
(« Informations complémentaires », puis « Exécuter quand même »).

Le coffre `.kdbx`, le dossier `-fichiers` et les messages sont prévus pour passer d'un système à l'autre.

## Utilisation

1. Au démarrage, ouvrez ou créez un fichier KeePass (`.kdbx`).
2. Créez un contact, puis échangez les clés (une seule fois) :
   - **1er message, non chiffré** : l'un copie l'invitation et l'envoie. Elle contient sa clé
     publique et un texte facultatif, **lisible par tous**.
   - **2e message, chiffré** : l'autre la colle, la déchiffre et répond. Sa réponse contient la
     clé AES de la conversation, lisible uniquement par l'auteur de l'invitation.
   - Comparez ensuite le code de sécurité (« Sécurité et contact ») de vive voix.
3. **Chiffrer** (Ctrl+Entrée) ajoute le texte à la conversation et copie sa version chiffrée.
4. **Déchiffrer** : collez un message reçu, il est ajouté en clair à la conversation.

## Ajouter un participant

1. La personne doit d'abord être un de vos contacts, avec clés échangées et **code de sécurité vérifié**.
2. « + Participant » demande si le nouveau pourra déchiffrer les anciens messages :
   - **Non, nouvelle clé** : les anciens messages lui restent illisibles, mais chaque participant actuel
     doit déchiffrer l'annonce avant de continuer.
   - **Oui, clé actuelle** : plus simple, mais il peut lire tout message chiffré avec cette clé
     (donc depuis le dernier changement de clé) s'il se le procure.

   Sirr produit ensuite deux textes chiffrés : la clé de la conversation,
   à envoyer au nouveau participant seulement, et une annonce à envoyer aux autres.
3. Le nouveau participant déchiffre le sien **dans sa conversation avec vous** : la conversation à
   plusieurs apparaît chez lui.

La conversation à deux devient la conversation à plusieurs. Pour continuer à parler en privé,
créez un nouveau contact et refaites un échange de clés.

## Pièces jointes

- **📎 Joindre…** chiffre une photo, une vidéo, un son ou tout autre fichier, sans le modifier
  ni le compresser, dans un fichier `.sirr` à envoyer avec votre messagerie **en tant que fichier**.
- **Ouvrir .sirr…** vérifie un fichier reçu en entier, puis l'ajoute à la conversation.
- L'affichage dans Sirr n'écrit rien en clair sur le disque. « Enregistrer l'original… » si.
- Les `.sirr` sont gardés dans le dossier `<nom du coffre>-fichiers`, à côté du coffre. Leurs clés sont
  dans le coffre. **Sauvegardez et déplacez les deux ensemble.**

## Langue

L'interface existe en français et en anglais. Le choix se fait sur l'écran d'ouverture et il est retenu ;
au premier lancement, Sirr suit la langue du système. Pour changer en cours d'utilisation, verrouillez.
Ajouter une langue : voir `src/core/i18n.js`.

## Verrouillage

Sirr se verrouille après 5 minutes sans activité (délai : `LOCK_AFTER_MS` dans `src/ui/app.js`).
Un texte en cours de saisie, non chiffré, est alors perdu.

## Format

- Invitation : `[sirr-cle2:base64(clés publiques X25519 et Ed25519)] texte [/sirr-cle2]`.
- Réponse : `[sirr-rep2:base64(clé éphémère | IV | chiffré | tag)]`, X25519 + HKDF-SHA256 + AES-256-GCM.
- Message : `[S:base64(IV 12 octets | chiffré | tag 16 octets)]`, AES-256-GCM. Contenu binaire,
  compressé s'il y gagne, complété à un multiple de 16 octets (détails dans `src/core/message.js`).
  - À deux : sceau de 8 octets (HMAC-SHA256 tronqué), avec un secret que seuls les deux contacts ont.
  - À plusieurs : signature Ed25519 (64 octets).
- `[sirr1:…]` : ancien format sans preuve d'auteur, gardé pour les contacts établis avant la 0.5 jusqu'à un
  nouvel échange de clés. Les groupes d'avant la 0.5 sont en lecture seule.
- Pièce jointe : blocs AES-256-GCM de 1 Mio, avec une clé propre à chaque fichier dérivée de la clé de
  la conversation. Nom, contenu et auteur sont protégés (détails dans `src/core/file.js`).
- Coffre : KDBX 4, Argon2id (64 Mio, 3 passes). Une entrée par contact dans le groupe « Sirr » :
  mot de passe = clé, champ protégé `Sirr.Messages` = conversation (JSON),
  `Sirr.Session` = état de l'échange de clés.

## Limites

- Sirr n'a pas fait l'objet d'un audit de sécurité indépendant.
- La taille d'une pièce jointe reste visible. Les métadonnées de l'original (lieu et date d'une photo)
  sont conservées : votre contact les reçoit.
- Sans comparaison du code de sécurité, quelqu'un capable de modifier vos messages en route peut
  remplacer la clé publique et tout lire. Le code révèle cette interception.
- L'échange de clés ne résiste pas à un futur ordinateur quantique.
- La même clé sert à toute la conversation : si elle fuite, tous ses messages sont lisibles.
- L'auteur de chaque message est vérifié : un participant ne peut pas écrire au nom d'un autre. En revanche, c'est
  la personne qui ajoute un participant qui garantit à chacun l'identité des autres.
- À plusieurs, une signature est aussi une preuve : un membre peut démontrer à un tiers que vous avez
  écrit un message. Ce n'est pas le cas à deux.
- Un nouveau participant autorisé à lire d'anciens messages à deux les voit « Auteur non garanti ».
- Un participant ne peut pas être retiré : recréez une conversation sans lui.
- Si deux participants font chacun un ajout en même temps et qu'au moins un change la clé, les ajouts
  sont incompatibles : Sirr le signale, il faut recréer la conversation.
- La messagerie utilisée voit toujours qui écrit à qui, quand, et la taille des messages à environ 16 caractères près.
- N'éditez pas le coffre dans KeePassXC pendant que Sirr est ouvert (Sirr le détecte et demande).

## Développer

Installer Node.js 22 ou plus récent, puis dans ce dossier :

```sh
npm install
npm start               # lancer
npm test                # tests du cœur et de la couche Windows
npm run test:ui         # tests de l'application réelle (sous Windows, des fenêtres s'ouvrent)
npm run dist:linux      # fabriquer le paquet .deb
npm run dist:ubuntu     # préparer le paquet source pour Launchpad (voir debian/)
npm run dist:windows    # fabriquer les .exe, depuis Windows ou Linux
```

Sous Linux, `npm start` désactive le bac à sable de Chromium, qu'Ubuntu bloque pour les programmes non
installés. Le paquet `.deb` installe le profil AppArmor nécessaire : préférez-le au quotidien.

- `src/core/` : chiffrement et coffre, sans dépendance au système.
- `src/ui/` : interface web.
- `electron/` : fichiers, boîtes de dialogue, presse-papier (`window.platform`). Les particularités de
  Windows sont dans `electron/windows.js`.

Android : réutiliser `src/` dans Capacitor en fournissant un autre `window.platform`.

## Licence

Copyright (C) 2026 MamyNova69. Sirr est un logiciel libre, distribué selon les termes de la licence
publique générale GNU, version 3 (GPL-3.0), **sans aucune garantie**. Texte complet : `LICENSE`.
