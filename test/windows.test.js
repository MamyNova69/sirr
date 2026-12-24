import test from 'node:test';
import assert from 'node:assert/strict';
import { replaceFile, windowsName } from '../electron/windows.js';

test('fichier bloqué un instant : nouvelle tentative', async () => {
  let calls = 0;
  await replaceFile('a', 'b', async () => {
    if (++calls < 3) throw Object.assign(new Error('bloqué'), { code: 'EPERM' });
  });
  assert.equal(calls, 3);
});

test('fichier bloqué durablement ou autre erreur : signalé', async () => {
  let calls = 0;
  const failing = (code) => async () => {
    calls++;
    throw Object.assign(new Error(code), { code });
  };
  await assert.rejects(replaceFile('a', 'b', failing('ENOSPC')), /ENOSPC/);
  assert.equal(calls, 1);
  await assert.rejects(replaceFile('a', 'b', failing('EBUSY')), /EBUSY/);
  assert.equal(calls, 8);
});

test('noms réservés de Windows', () => {
  for (const name of ['CON', 'nul.txt', 'Com1.jpg', 'LPT9', 'aux .png']) assert.equal(windowsName(name), `_${name}`);
  for (const name of ['photo.jpg', 'console.txt', 'com10.jpg', 'nulle.png']) assert.equal(windowsName(name), name);
});
