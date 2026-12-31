/**
 * Unit Tests -- folder upload file collection
 */

import { describe, test, expect } from 'bun:test';
import { collectDirectoryFiles } from '../files/folder-pick';

function fileHandle(name: string, size: number): FileSystemFileHandle {
  return {
    kind: 'file',
    name,
    getFile: async () => new File([new Uint8Array(size)], name),
  } as unknown as FileSystemFileHandle;
}

function dirHandle(name: string, entries: Array<[string, FileSystemHandle]>): FileSystemDirectoryHandle {
  return {
    kind: 'directory',
    name,
    entries: async function* () {
      for (const entry of entries) {
        yield entry;
      }
    },
  } as unknown as FileSystemDirectoryHandle;
}

describe('collectDirectoryFiles', () => {
  test('walks nested folders and skips empty files', async () => {
    const tree = dirHandle('root', [
      ['keep.txt', fileHandle('keep.txt', 4)],
      ['empty.txt', fileHandle('empty.txt', 0)],
      ['nested', dirHandle('nested', [['inner.txt', fileHandle('inner.txt', 3)]])],
    ]);
    const files = await collectDirectoryFiles(tree);
    expect(files.map((f) => f.name).sort()).toEqual(['inner.txt', 'keep.txt']);
  });
});
