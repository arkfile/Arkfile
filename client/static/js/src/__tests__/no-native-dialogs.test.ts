/**
 * Guard: the web client must not call native alert/confirm/prompt.
 */

import { describe, test, expect } from 'bun:test';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';

const SRC_ROOT = join(import.meta.dir, '..');
const NATIVE_DIALOG = /(?<![\w.])(alert|confirm|prompt)\s*\(/;

function walk(dir: string, files: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) {
      if (name !== '__tests__') {
        walk(path, files);
      }
      continue;
    }
    if (name.endsWith('.ts')) {
      files.push(path);
    }
  }
  return files;
}

describe('no native javascript dialogs', () => {
  test('client sources do not call alert, confirm, or prompt', () => {
    const hits: string[] = [];
    for (const path of walk(SRC_ROOT)) {
      const lines = readFileSync(path, 'utf8').split('\n');
      lines.forEach((line, index) => {
        const trimmed = line.trim();
        if (trimmed.startsWith('//') || trimmed.startsWith('*') || trimmed.startsWith('/*')) {
          return;
        }
        if (NATIVE_DIALOG.test(line)) {
          hits.push(`${path}:${index + 1}:${trimmed}`);
        }
      });
    }
    expect(hits).toEqual([]);
  });
});
