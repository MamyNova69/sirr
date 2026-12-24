// Affichage des pièces jointes : sirr-piece://media/<jeton> déchiffre à la volée les
// parties demandées par le lecteur. Rien n'est écrit en clair sur le disque.
import { randomUUID } from 'node:crypto';
import { protocol } from 'electron';
import { CHUNK, mediaType, readContent, t } from '../dist/core.mjs';
import { openStored, readAt } from './files.js';

export const SCHEME = 'sirr-piece';
const media = new Map();

export const registerScheme = () =>
  protocol.registerSchemesAsPrivileged([{ scheme: SCHEME, privileges: { standard: true, secure: true, stream: true } }]);

export function openMedia(path, id, file) {
  const type = mediaType(file.name);
  if (!type) throw new Error(t('Ce type de fichier ne peut pas être affiché.'));
  const token = randomUUID();
  media.set(token, { path, id, file, type });
  return `${SCHEME}://media/${token}`;
}

export const forgetMedia = () => media.clear();

async function serve(request) {
  const item = media.get(new URL(request.url).pathname.slice(1));
  if (!item) return new Response(null, { status: 404 });
  const { path, id, file, type } = item;
  const headers = {
    'Content-Type': type,
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
    'Accept-Ranges': 'bytes',
  };
  const range = /^bytes=(\d+)-(\d*)$/.exec(request.headers.get('range') ?? '');
  let position = range ? Number(range[1]) : 0;
  const end = Math.min(range?.[2] ? Number(range[2]) + 1 : file.size, file.size);
  if (position >= end && file.size) {
    return new Response(null, { status: 416, headers: { 'Content-Range': `bytes */${file.size}` } });
  }
  headers['Content-Length'] = String(end - position);
  if (range) headers['Content-Range'] = `bytes ${position}-${end - 1}/${file.size}`;

  const handle = await openStored(path);
  const body = new ReadableStream({
    async pull(controller) {
      try {
        if (position < end) {
          const index = Math.floor(position / CHUNK);
          const chunk = await readContent((at, length) => readAt(handle, at, length), id, file, index);
          const from = position - index * CHUNK;
          const part = chunk.subarray(from, Math.min(chunk.length, from + end - position));
          position += part.length;
          controller.enqueue(part);
        }
        if (position >= end) {
          controller.close();
          await handle.close();
        }
      } catch (error) {
        controller.error(error);
        await handle.close().catch(() => {});
      }
    },
    cancel: () => handle.close().catch(() => {}),
  }, { highWaterMark: 1 });
  return new Response(body, { status: range ? 206 : 200, headers });
}

export const startMedia = () => protocol.handle(SCHEME, serve);
