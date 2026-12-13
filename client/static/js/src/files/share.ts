/**
 * File sharing functionality -- inline share creation from the file list
 *
 * This module handles the complete share creation flow:
 * 1. Fetch file metadata (encrypted FEK, filename, size, hash)
 * 2. Get the Account Key (from cache or prompt)
 * 3. Decrypt the FEK client-side
 * 4. Prompt the user for a share password
 * 5. Use ShareCreator to encrypt the FEK for the share and POST to the server
 * 6. Display the resulting share URL
 *
 * SECURITY: The FEK is decrypted in the browser and re-encrypted with the
 * share password. The server never sees the plaintext FEK.
 */

import { authenticatedFetch, isAuthenticated, getUsernameFromToken, getCurrentUser } from '../utils/auth';
import { showError, showSuccess } from '../ui/messages';
import { showProgress, hideProgress } from '../ui/progress';
import { showPasswordPrompt, ensurePasswordModalStyles } from '../ui/password-modal';
import { deriveFileEncryptionKey } from '../crypto/file-encryption';
import {
  getAccountKey,
  decryptFEK,
  decryptMetadataField,
  parseEncryptedFEKHeader,
} from '../crypto/metadata-helpers';
import { AAD_FIELD_FILENAME, AAD_FIELD_SHA256, AAD_FIELD_PASSWORD_HINT } from '../crypto/aad';
import { ShareCreator, type FileInfo } from '../shares/share-creation';
import { validateSharePassword } from '../crypto/password-validation';
import { addPasswordToggle } from '../utils/password-toggle';

// Types

/** Mirrors the /api/files/:id/meta response (snake_case). */
interface FileMetaResponse {
  /** Canonical file_id (required for FEK / metadata AAD). */
  file_id: string;
  /** Canonical owner_username (required for metadata-field AAD). */
  owner_username: string;
  encrypted_filename: string;
  filename_nonce: string;
  encrypted_sha256sum: string;
  sha256sum_nonce: string;
  encrypted_fek: string;
  encrypted_password_hint?: string;
  password_hint_nonce?: string;
  password_type: string;
  size_bytes: number;
  chunk_size: number;
  total_chunks: number;
}

// Share Password Prompt (modal)

interface SharePasswordInput {
  password: string;
  expiresMinutes: number;
  maxAccesses?: number;
}

interface ShareCreateOutcome {
  success: boolean;
  shareUrl?: string;
  error?: string;
}

/**
 * Show a modal that asks for a share password and optional expiry.
 * The dialog stays open while onCreate runs. Returns the share URL, or null
 * if the user cancels before creation starts.
 */
function promptForSharePassword(
  onCreate: (input: SharePasswordInput) => Promise<ShareCreateOutcome>,
): Promise<string | null> {
  return new Promise((resolve) => {
    const OVERLAY_ID = 'arkfile-share-modal-overlay';

    // Remove any existing modal
    document.getElementById(OVERLAY_ID)?.remove();
    ensurePasswordModalStyles();

    const overlay = document.createElement('div');
    overlay.id = OVERLAY_ID;
    overlay.className = 'password-modal-overlay';
    overlay.innerHTML = `
      <div class="password-modal" role="dialog" aria-modal="true" aria-labelledby="share-modal-title">
        <div class="password-modal-header">
          <h2 id="share-modal-title">Create Share</h2>
          <button type="button" class="password-modal-close" id="share-modal-close" aria-label="Close">x</button>
        </div>
        <div class="password-modal-body">
          <p class="password-modal-message">
            Set a password for this share. The recipient will need this password to download the file.
          </p>
          <div id="share-modal-form" class="password-modal-form" data-form-type="other">
            <div class="password-modal-field">
              <label for="share-password-input">Share Password</label>
              <input type="password" id="share-password-input" class="password-modal-input"
                     autocomplete="off" data-1p-ignore data-lpignore="true" data-bwignore="true" data-form-type="other"
                     placeholder="20+ characters" required />
              <ul id="share-pw-feedback" style="list-style: none; padding: 0; margin: 6px 0 0 0; font-size: 0.85em; color: var(--foam-2);"></ul>
            </div>
            <div class="password-modal-field">
              <label for="share-password-confirm">Confirm Password</label>
              <input type="password" id="share-password-confirm" class="password-modal-input"
                     autocomplete="off" data-1p-ignore data-lpignore="true" data-bwignore="true" data-form-type="other"
                     placeholder="Confirm password" required />
            </div>
            <div class="password-modal-duration">
              <label for="share-expiry-value">Expires after</label>
              <div style="display: flex; gap: 8px; align-items: center; flex-wrap: wrap;">
                <input type="number" id="share-expiry-value" class="password-modal-input"
                       min="0" max="99999" value="24"
                       style="width: 80px; margin-bottom: 0; padding-top: 8px; padding-bottom: 8px;" />
                <select id="share-expiry-unit" class="password-modal-select"
                        style="width: auto; padding-top: 8px; padding-bottom: 8px;">
                  <option value="minutes">minutes</option>
                  <option value="hours" selected>hours</option>
                  <option value="days">days</option>
                </select>
                <span style="font-size: 0.85em; color: var(--foam-2); white-space: nowrap;">(0 = never)</span>
              </div>
            </div>
            <div class="password-modal-field">
              <label for="share-max-downloads">Max downloads (0 = unlimited)</label>
              <input type="number" id="share-max-downloads" class="password-modal-input"
                     min="0" max="10000" value="0" />
            </div>
          </div>
          <p id="share-modal-error" style="color: var(--coral); margin-top: 8px; display: none;"></p>
        </div>
        <div class="password-modal-footer">
          <button type="button" class="password-modal-btn password-modal-btn-cancel" id="share-modal-cancel">Cancel</button>
          <button type="button" class="password-modal-btn password-modal-btn-submit" id="share-modal-submit">Create Share</button>
        </div>
      </div>
    `;

    document.body.appendChild(overlay);

    const form = document.getElementById('share-modal-form') as HTMLElement;
    const pwInput = document.getElementById('share-password-input') as HTMLInputElement;
    const confirmInput = document.getElementById('share-password-confirm') as HTMLInputElement;
    addPasswordToggle(pwInput);
    addPasswordToggle(confirmInput);
    const maxDownloadsInput = document.getElementById('share-max-downloads') as HTMLInputElement;
    const feedbackEl = document.getElementById('share-pw-feedback') as HTMLUListElement;
    const errorEl = document.getElementById('share-modal-error') as HTMLElement;
    const submitBtn = document.getElementById('share-modal-submit') as HTMLButtonElement;
    const cancelBtn = document.getElementById('share-modal-cancel') as HTMLButtonElement;
    const closeBtn = document.getElementById('share-modal-close') as HTMLButtonElement;
    const expiryValueEl = document.getElementById('share-expiry-value') as HTMLInputElement;
    const expiryUnitEl = document.getElementById('share-expiry-unit') as HTMLSelectElement;
    const dialogEl = overlay.querySelector('.password-modal') as HTMLElement;

    let passwordValid = false;
    let busy = false;

    const setFormLocked = (locked: boolean) => {
      busy = locked;
      dialogEl.setAttribute('aria-busy', locked ? 'true' : 'false');
      submitBtn.disabled = locked;
      cancelBtn.disabled = locked;
      closeBtn.disabled = locked;
      pwInput.disabled = locked;
      confirmInput.disabled = locked;
      maxDownloadsInput.disabled = locked;
      expiryValueEl.disabled = locked;
      expiryUnitEl.disabled = locked;
      overlay.querySelectorAll<HTMLButtonElement>('.password-toggle-btn').forEach((btn) => {
        btn.disabled = locked;
      });
    };

    const showFormError = (message: string) => {
      setFormLocked(false);
      submitBtn.textContent = 'Create Share';
      errorEl.textContent = message;
      errorEl.style.display = 'block';
    };

    const cleanup = () => {
      document.removeEventListener('keydown', onKey);
      pwInput.value = '';
      confirmInput.value = '';
      overlay.remove();
    };

    const cancel = () => {
      if (busy) return;
      cleanup();
      resolve(null);
    };

    // Real-time password validation feedback (debounced)
    let validationTimer: ReturnType<typeof setTimeout> | null = null;
    pwInput.addEventListener('input', () => {
      if (validationTimer) clearTimeout(validationTimer);
      validationTimer = setTimeout(async () => {
        const pw = pwInput.value;
        if (!pw) {
          feedbackEl.innerHTML = '';
          passwordValid = false;
          return;
        }
        const result = await validateSharePassword(pw);
        passwordValid = result.meets_requirements;
        const items: string[] = [];
        const req = result.requirements;
        const line = (met: boolean, msg: string) => {
          const icon = met ? '[OK]' : '[X]';
          const c = met ? 'var(--biolum)' : 'var(--foam-2)';
          return `<li style="color:${c}">${icon} ${msg}</li>`;
        };
        const pushClass = (check: { met: boolean; message: string }) => {
          if (result.meets_requirements && !check.met) return;
          items.push(line(check.met, check.message));
        };
        items.push(line(req.length.met, req.length.message));
        pushClass(req.uppercase);
        pushClass(req.lowercase);
        pushClass(req.number);
        pushClass(req.special);
        const color = result.meets_requirements ? 'var(--biolum)' : 'var(--coral)';
        const statusLabel = result.meets_requirements ? 'Requirements met' : 'Requirements not met';
        items.push(`<li style="color:${color}; margin-top:4px;">${statusLabel}</li>`);
        feedbackEl.innerHTML = items.join('');
      }, 300);
    });

    const submit = async (e: Event) => {
      e.preventDefault();
      const pw = pwInput.value;
      const confirmVal = confirmInput.value;

      if (pw !== confirmVal) {
        errorEl.textContent = 'Passwords do not match.';
        errorEl.style.display = 'block';
        return;
      }
      if (busy) return;

      setFormLocked(true);
      submitBtn.textContent = 'Validating...';
      errorEl.style.display = 'none';
      const validation = await validateSharePassword(pw);
      if (!validation.meets_requirements) {
        showFormError(validation.reasons.join('. ') || 'Password does not meet requirements.');
        return;
      }

      const maxDl = parseInt(maxDownloadsInput.value, 10);

      const expiryValue = parseInt(expiryValueEl.value, 10) || 0;
      const expiryUnit = expiryUnitEl.value;
      let expiresMinutes = 0;
      if (expiryValue > 0) {
        switch (expiryUnit) {
          case 'minutes': expiresMinutes = expiryValue; break;
          case 'hours':   expiresMinutes = expiryValue * 60; break;
          case 'days':    expiresMinutes = expiryValue * 60 * 24; break;
        }
      }

      const input: SharePasswordInput = {
        password: pw,
        expiresMinutes,
      };
      if (maxDl > 0) input.maxAccesses = maxDl;

      submitBtn.textContent = 'Creating share...';
      errorEl.style.display = 'none';
      try {
        const created = await onCreate(input);
        if (!created.success || !created.shareUrl) {
          showFormError(created.error || 'Failed to create share.');
          return;
        }
        cleanup();
        resolve(created.shareUrl);
      } catch {
        showFormError('An error occurred while creating the share.');
      }
    };

    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') cancel(); };
    const onFormKeydown = (e: KeyboardEvent) => {
      if (e.key === 'Enter' && !submitBtn.disabled) {
        e.preventDefault();
        void submit(e);
      }
    };

    submitBtn.addEventListener('click', (e) => { void submit(e); });
    form.addEventListener('keydown', onFormKeydown);
    document.getElementById('share-modal-cancel')!.addEventListener('click', cancel);
    document.getElementById('share-modal-close')!.addEventListener('click', cancel);
    // Do not close this modal on backdrop click: users may lose a long,
    // carefully-entered share password while tabbing through fields.
    document.addEventListener('keydown', onKey);

    pwInput.focus(); // synchronous focus -- no deferred timer to race with form filling
  });
}

// Share URL Result Modal

function showShareUrlModal(shareUrl: string): void {
  const OVERLAY_ID = 'arkfile-share-result-overlay';
  document.getElementById(OVERLAY_ID)?.remove();
  ensurePasswordModalStyles();

  const overlay = document.createElement('div');
  overlay.id = OVERLAY_ID;
  overlay.className = 'password-modal-overlay';
  overlay.innerHTML = `
    <div class="password-modal" role="dialog" aria-modal="true">
      <div class="password-modal-header">
        <h2>Share Created</h2>
        <button type="button" class="password-modal-close" id="share-result-close" aria-label="Close">x</button>
      </div>
      <div class="password-modal-body">
        <p class="password-modal-message">
          Your share link is ready. Send this URL along with the share password to the recipient.
        </p>
        <div class="password-modal-field">
          <label for="share-result-url">Share URL</label>
          <input type="text" id="share-result-url" class="password-modal-input"
                 value="${escapeAttr(shareUrl)}" readonly />
        </div>
      </div>
      <div class="password-modal-footer">
        <button type="button" class="password-modal-btn password-modal-btn-submit" id="share-result-copy">
          Copy URL
        </button>
        <button type="button" class="password-modal-btn password-modal-btn-cancel" id="share-result-done">
          Done
        </button>
      </div>
    </div>
  `;

  document.body.appendChild(overlay);

  const close = () => {
    document.removeEventListener('keydown', onKey);
    overlay.remove();
  };
  const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') close(); };
  document.addEventListener('keydown', onKey);

  document.getElementById('share-result-close')!.addEventListener('click', close);
  document.getElementById('share-result-done')!.addEventListener('click', close);
  overlay.addEventListener('click', (e) => { if (e.target === overlay) close(); });

  const urlInput = document.getElementById('share-result-url') as HTMLInputElement | null;
  urlInput?.addEventListener('click', () => urlInput.select());

  document.getElementById('share-result-copy')!.addEventListener('click', async () => {
    const input = document.getElementById('share-result-url') as HTMLInputElement;
    try {
      await navigator.clipboard.writeText(input.value);
      showSuccess('Share URL copied to clipboard!');
    } catch {
      input.select();
    }
  });
}

function escapeAttr(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

// Main Entry Point

/**
 * Initiate the share creation flow for a file.
 *
 * Called by the Share button in the file list.
 *
 * @param fileId       - The file's UUID
 * @param passwordType - 'account' or 'custom'
 */
export async function shareFile(fileId: string, passwordType: string): Promise<void> {
  try {
    if (!isAuthenticated()) { showError('Not authenticated. Please log in again.'); return; }

    let username = getUsernameFromToken();
    if (!username) {
      const userInfo = await getCurrentUser(true);
      username = userInfo?.username ?? null;
    }
    if (!username) { showError('Username not found. Please log in again.'); return; }

    // 1. Fetch file metadata
    const metaResp = await authenticatedFetch(`/api/files/${fileId}/meta`);
    if (!metaResp.ok) {
      const err = await metaResp.json().catch(() => ({}));
      showError(err.message || 'Failed to retrieve file metadata.');
      return;
    }
    const meta: FileMetaResponse = await metaResp.json();
    const envelopeHeader = parseEncryptedFEKHeader(meta.encrypted_fek);
    if (envelopeHeader.keyType !== meta.password_type) {
      throw new Error('Owner envelope key type does not match file metadata');
    }

    // 2. Get Account Key
    const accountKey = await getAccountKey(username);
    if (!accountKey) return;

    // 3. Decrypt FEK
    let fek: Uint8Array;
    if (passwordType === 'account' || meta.password_type === 'account') {
      try {
        fek = await decryptFEK(meta.encrypted_fek, accountKey, meta.file_id);
      } catch (err) {
        console.error('Failed to decrypt FEK:', err);
        showError('Failed to decrypt file key. Your password may be incorrect.');
        return;
      }
    } else {
      let hintText = '';
      if (meta.encrypted_password_hint && meta.password_hint_nonce) {
        try {
          hintText = await decryptMetadataField(
            meta.encrypted_password_hint,
            meta.password_hint_nonce,
            accountKey,
            meta.file_id,
            AAD_FIELD_PASSWORD_HINT,
            meta.owner_username,
          );
        } catch (err) {
          console.warn('Failed to decrypt password hint:', err);
        }
      }
      const promptResult = await showPasswordPrompt({
        title: 'File Password Required',
        message: 'This file is encrypted with a custom password.',
        ...(hintText ? { hint: hintText } : {}),
        showCacheDuration: false,
        submitLabel: 'Continue',
        cancelLabel: 'Cancel',
      });
      if (!promptResult || promptResult === 'timeout') return;
      const customPw = promptResult.password;
      try {
        showProgress({
          title: 'Deriving Custom Key',
          message: 'Running Argon2id key derivation -- this may take a few seconds...',
          indeterminate: true,
        });
        const customKey = await deriveFileEncryptionKey(customPw, envelopeHeader.salt, 'custom');
        hideProgress();
        fek = await decryptFEK(meta.encrypted_fek, customKey, meta.file_id);
      } catch (err) {
        hideProgress();
        console.error('Failed to decrypt FEK with custom password:', err);
        showError('Failed to decrypt file key. Check your password.');
        return;
      }
    }

    // 4. Decrypt filename for the share envelope metadata
    let filename = 'unknown';
    try {
      filename = await decryptMetadataField(
        meta.encrypted_filename,
        meta.filename_nonce,
        accountKey,
        meta.file_id,
        AAD_FIELD_FILENAME,
        meta.owner_username,
      );
    } catch {
      console.warn('Could not decrypt filename for share metadata');
    }

    // 5. Decrypt sha256 for the share envelope metadata
    let sha256 = '';
    try {
      sha256 = await decryptMetadataField(
        meta.encrypted_sha256sum,
        meta.sha256sum_nonce,
        accountKey,
        meta.file_id,
        AAD_FIELD_SHA256,
        meta.owner_username,
      );
    } catch {
      console.warn('Could not decrypt sha256 for share metadata');
    }

    // 6. Prompt for share password. The dialog stays up while the share key
    // is derived and the share is sent.
    const fileInfo: FileInfo = {
      filename,
      fek,
      sizeBytes: meta.size_bytes,
      sha256,
    };
    const creator = new ShareCreator(fileInfo);
    const shareUrl = await promptForSharePassword(async (input) => {
      showProgress({
        title: 'Creating Share',
        message: 'Deriving the share key. This may take a few seconds.',
        indeterminate: true,
        coverDialogs: true,
      });
      try {
        const shareRequest: Parameters<typeof creator.createShare>[0] = {
          fileId,
          sharePassword: input.password,
          expiresAfterMinutes: input.expiresMinutes,
        };
        if (input.maxAccesses !== undefined) {
          shareRequest.maxAccesses = input.maxAccesses;
        }
        return await creator.createShare(shareRequest);
      } finally {
        hideProgress();
      }
    });
    if (!shareUrl) return;

    // 7. Show the share URL
    showShareUrlModal(shareUrl);

  } catch (err) {
    console.error('Share creation error:', err);
    showError('An error occurred while creating the share.');
  }
}
