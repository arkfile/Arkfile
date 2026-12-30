/**
 * Sequential owner-file delete for the vault selection set.
 * Each file uses the existing DELETE /api/files/:fileId route.
 */

import { authenticatedFetch } from '../utils/auth.js';
import { showError, showSuccess, showWarning } from '../ui/messages.js';
import { askConfirm } from '../ui/modals.js';
import { showProgress, updateProgress, hideProgress } from '../ui/progress.js';
import { ensureFreshBatchAuth } from './download-batch.js';

export interface DeleteBatchTarget {
  file_id: string;
  filename: string;
}

export interface DeleteBatchFailure {
  fileId: string;
  filename: string;
  reason: string;
}

export interface DeleteBatchResult {
  cancelled: boolean;
  succeeded: string[];
  failed: DeleteBatchFailure[];
}

export interface DeleteBatchEnvironment {
  confirm: (message: string) => Promise<boolean>;
  deleteFile: (fileId: string) => Promise<void>;
  ensureAuth: () => Promise<void>;
  onProgress?: (message: string) => void;
}

function displayName(target: DeleteBatchTarget): string {
  return target.filename && target.filename !== '[Encrypted]' ? target.filename : target.file_id;
}

export function deleteSelectedConfirmMessage(entries: readonly DeleteBatchTarget[]): string {
  const count = entries.length;
  const names = entries.map(displayName);
  const shown = names.slice(0, 8);
  const extra = names.length > 8 ? `\n...and ${names.length - 8} more` : '';
  const list = shown.join('\n') + extra;
  if (count === 1) {
    return `You are about to permanently delete 1 file:\n${list}\n\nThis cannot be undone. Export Backup first if you want an offline copy (.arkbackup).`;
  }
  return `You are about to permanently delete ${count} files:\n${list}\n\nThis cannot be undone. Export Backup first if you want offline copies (.arkbackup).`;
}

export async function deleteOwnerFile(fileId: string): Promise<void> {
  const response = await authenticatedFetch(`/api/files/${fileId}`, {
    method: 'DELETE',
  });
  if (response.ok) {
    return;
  }
  const data = await response.json().catch(() => ({} as { message?: string }));
  throw new Error(data.message || `Failed to delete file (HTTP ${response.status})`);
}

export async function runDeleteBatch(
  entries: readonly DeleteBatchTarget[],
  env: DeleteBatchEnvironment,
): Promise<DeleteBatchResult> {
  if (entries.length === 0) {
    return { cancelled: false, succeeded: [], failed: [] };
  }

  const confirmed = await env.confirm(deleteSelectedConfirmMessage(entries));
  if (!confirmed) {
    return { cancelled: true, succeeded: [], failed: [] };
  }

  const succeeded: string[] = [];
  const failed: DeleteBatchFailure[] = [];

  for (let i = 0; i < entries.length; i += 1) {
    const target = entries[i];
    env.onProgress?.(`Deleting file ${i + 1} of ${entries.length}...`);
    try {
      await env.ensureAuth();
      await env.deleteFile(target.file_id);
      succeeded.push(target.file_id);
    } catch (error) {
      const reason = error instanceof Error ? error.message : 'Delete failed';
      failed.push({
        fileId: target.file_id,
        filename: displayName(target),
        reason,
      });
      if (reason === 'auth_expired') {
        break;
      }
    }
  }

  return { cancelled: false, succeeded, failed };
}

export async function deleteSelectedFiles(
  entries: readonly DeleteBatchTarget[],
): Promise<DeleteBatchResult> {
  if (entries.length === 0) {
    showError('No files selected for delete.');
    return { cancelled: false, succeeded: [], failed: [] };
  }

  let progressShown = false;
  const result = await runDeleteBatch(entries, {
    confirm: (message) =>
      askConfirm({
        title: entries.length === 1 ? 'Delete 1 selected file' : `Delete ${entries.length} selected files`,
        message,
        confirmText: entries.length === 1 ? 'Delete 1 file' : `Delete ${entries.length} files`,
        danger: true,
      }),
    deleteFile: deleteOwnerFile,
    ensureAuth: ensureFreshBatchAuth,
    onProgress: (message) => {
      if (!progressShown) {
        progressShown = true;
        showProgress({
          title: 'Deleting selected files',
          message,
          indeterminate: true,
        });
        return;
      }
      updateProgress({ message });
    },
  });

  if (progressShown) {
    hideProgress();
  }
  if (result.cancelled) {
    return result;
  }
  if (result.failed.length === 0) {
    showSuccess(
      result.succeeded.length === 1
        ? 'File deleted.'
        : `Deleted ${result.succeeded.length} files.`,
    );
  } else if (result.succeeded.length === 0) {
    showError(result.failed[0]?.reason || 'Could not delete the selected files.');
  } else {
    showWarning(
      `Deleted ${result.succeeded.length} file(s). ${result.failed.length} could not be deleted.`,
    );
  }
  return result;
}
