/**
 * Folder upload picker. Uses showDirectoryPicker when the browser provides it
 * so Chromium does not open the native webkitdirectory "trust this site"
 * confirmation. Callers then confirm with the themed askConfirm modal.
 */

type DirectoryPickerWindow = Window & {
  showDirectoryPicker?: (opts?: { mode?: 'read' | 'readwrite' }) => Promise<FileSystemDirectoryHandle>;
};

type DirectoryHandleWithEntries = FileSystemDirectoryHandle & {
  entries?: () => AsyncIterableIterator<[string, FileSystemHandle]>;
  values?: () => AsyncIterableIterator<FileSystemHandle>;
};

export function directoryPickerAvailable(): boolean {
  return typeof window !== 'undefined' && typeof (window as DirectoryPickerWindow).showDirectoryPicker === 'function';
}

export async function pickUploadDirectory(): Promise<FileSystemDirectoryHandle | 'cancelled' | 'unavailable'> {
  if (!directoryPickerAvailable()) {
    return 'unavailable';
  }
  try {
    return await (window as DirectoryPickerWindow).showDirectoryPicker!({ mode: 'read' });
  } catch (err) {
    if (err instanceof Error && err.name === 'AbortError') {
      return 'cancelled';
    }
    throw err;
  }
}

async function collectFromDirectory(
  directory: FileSystemDirectoryHandle,
  files: File[],
): Promise<void> {
  const handle = directory as DirectoryHandleWithEntries;
  if (typeof handle.entries === 'function') {
    for await (const [, entry] of handle.entries()) {
      await collectEntry(entry, files);
    }
    return;
  }
  if (typeof handle.values === 'function') {
    for await (const entry of handle.values()) {
      await collectEntry(entry, files);
    }
  }
}

async function collectEntry(entry: FileSystemHandle, files: File[]): Promise<void> {
  if (entry.kind === 'file') {
    const file = await (entry as FileSystemFileHandle).getFile();
    if (file.size > 0) {
      files.push(file);
    }
    return;
  }
  if (entry.kind === 'directory') {
    await collectFromDirectory(entry as FileSystemDirectoryHandle, files);
  }
}

/** Recursively collect non-empty files from a directory handle. */
export async function collectDirectoryFiles(directory: FileSystemDirectoryHandle): Promise<File[]> {
  const files: File[] = [];
  await collectFromDirectory(directory, files);
  return files;
}
