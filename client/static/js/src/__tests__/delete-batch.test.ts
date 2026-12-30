/**
 * Unit Tests -- Delete all selected (delete-batch.ts)
 */

import { describe, test, expect } from 'bun:test';
import {
  deleteSelectedConfirmMessage,
  runDeleteBatch,
  type DeleteBatchEnvironment,
  type DeleteBatchTarget,
} from '../files/delete-batch';

function env(overrides: Partial<DeleteBatchEnvironment> = {}): DeleteBatchEnvironment & { deleted: string[] } {
  const deleted: string[] = [];
  return {
    deleted,
    confirm: async () => true,
    ensureAuth: async () => {},
    deleteFile: async (fileId: string) => {
      deleted.push(fileId);
    },
    ...overrides,
  };
}

const twoFiles: DeleteBatchTarget[] = [
  { file_id: 'file-a', filename: 'a.txt' },
  { file_id: 'file-b', filename: 'b.txt' },
];

describe('runDeleteBatch', () => {
  test('confirm message states the exact file count and names', () => {
    expect(deleteSelectedConfirmMessage(twoFiles)).toContain('permanently delete 2 files');
    expect(deleteSelectedConfirmMessage(twoFiles)).toContain('a.txt');
    expect(deleteSelectedConfirmMessage(twoFiles)).toContain('b.txt');
    expect(deleteSelectedConfirmMessage([twoFiles[0]])).toContain('permanently delete 1 file');
  });

  test('cancel leaves every file untouched', async () => {
    const fake = env({ confirm: async () => false });
    const result = await runDeleteBatch(twoFiles, fake);
    expect(result.cancelled).toBe(true);
    expect(result.succeeded).toEqual([]);
    expect(fake.deleted).toEqual([]);
  });

  test('deletes selected files in order', async () => {
    const fake = env();
    const result = await runDeleteBatch(twoFiles, fake);
    expect(result.cancelled).toBe(false);
    expect(result.succeeded).toEqual(['file-a', 'file-b']);
    expect(result.failed).toEqual([]);
    expect(fake.deleted).toEqual(['file-a', 'file-b']);
  });

  test('records a failure and continues with the rest', async () => {
    const fake = env({
      deleteFile: async (fileId: string) => {
        fake.deleted.push(fileId);
        if (fileId === 'file-a') {
          throw new Error('Failed to delete file (HTTP 500)');
        }
      },
    });
    const result = await runDeleteBatch(twoFiles, fake);
    expect(result.succeeded).toEqual(['file-b']);
    expect(result.failed).toEqual([
      { fileId: 'file-a', filename: 'a.txt', reason: 'Failed to delete file (HTTP 500)' },
    ]);
    expect(fake.deleted).toEqual(['file-a', 'file-b']);
  });
});
