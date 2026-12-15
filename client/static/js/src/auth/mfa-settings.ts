/**
 * Logged-in MFA settings: list factors, add second factor, remove, regenerate backup codes.
 */

import { showError, showSuccess } from '../ui/messages.js';
import { askConfirm, ModalManager } from '../ui/modals.js';
import { authenticatedFetch, clearAllSessionData, csrfHeader } from '../utils/auth.js';
import { showMFAMethodPicker } from './mfa-method.js';
import { handleTOTPSetupFlow } from './totp-setup.js';
import { handleWebAuthnSetupFlow } from './webauthn.js';
import { escapeHtml } from '../utils/html.js';

interface MFACredentialSummary {
  credential_id: string;
  method_type: 'totp' | 'webauthn';
  created_at?: string;
  label?: string;
}

function methodDisplayName(cred: MFACredentialSummary): string {
  if (cred.method_type === 'totp') {
    return 'Authenticator app (TOTP)';
  }
  return cred.label ? `Security key: ${escapeHtml(cred.label)}` : 'Security key';
}

async function fetchCredentials(): Promise<MFACredentialSummary[]> {
  const response = await authenticatedFetch('/api/mfa/credentials', { method: 'GET' });
  if (!response.ok) {
    throw new Error('Failed to load MFA credentials');
  }
  const envelope = await response.json();
  const data = envelope.data || envelope;
  return (data.credentials || []) as MFACredentialSummary[];
}

function renderCredentialList(container: HTMLElement, credentials: MFACredentialSummary[]): void {
  if (credentials.length === 0) {
    container.innerHTML = '<p style="color: var(--foam-2);">No enrolled second factors found.</p>';
    return;
  }

  container.innerHTML = credentials.map((cred) => `
    <div class="mfa-credential-row" style="padding: 0.75rem 0; border-bottom: 1px solid var(--depth-4);">
      <div style="display:flex; justify-content:space-between; align-items:center; gap: 1rem;">
        <div>
          <strong>${methodDisplayName(cred)}</strong>
          ${cred.created_at ? `<div style="font-size: 0.85rem; color: var(--foam-2);">Enrolled ${new Date(cred.created_at).toLocaleString()}</div>` : ''}
        </div>
        <div style="display:flex; gap: 0.5rem; flex-wrap: wrap;">
          ${cred.method_type === 'webauthn' ? `<button type="button" class="secondary-button mfa-rename-btn" data-id="${escapeHtml(cred.credential_id)}" data-label="${escapeHtml(cred.label || '')}">Rename</button>` : ''}
          <button type="button" class="secondary-button mfa-remove-btn" data-id="${escapeHtml(cred.credential_id)}">Remove</button>
        </div>
      </div>
    </div>
  `).join('');

  container.querySelectorAll('.mfa-rename-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const id = (btn as HTMLElement).dataset.id;
      const current = (btn as HTMLElement).dataset.label || '';
      if (!id) return;
      beginRename(container, id, current);
    });
  });

  container.querySelectorAll('.mfa-remove-btn').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const id = (btn as HTMLElement).dataset.id;
      if (!id || !(await askConfirm({
        title: 'Remove second factor',
        danger: true,
        confirmText: 'Remove',
        message: 'Remove this second factor? You will be signed out on all devices.',
      }))) {
        return;
      }
      const response = await authenticatedFetch(`/api/mfa/credentials/${encodeURIComponent(id)}`, {
        method: 'DELETE',
      });
      if (!response.ok) {
        showError('Failed to remove MFA credential.');
        return;
      }
      const body = await response.json();
      const data = body.data || body;
      if (data.requires_mfa_setup) {
        clearAllSessionData();
        showError('Your last second factor was removed. Please sign in and set up MFA again.');
        window.location.reload();
        return;
      }
      clearAllSessionData();
      showSuccess('Second factor removed. Please sign in again.');
      window.location.reload();
    });
  });
}

function beginRename(container: HTMLElement, credentialID: string, current: string): void {
  const button = container.querySelector(`.mfa-rename-btn[data-id="${CSS.escape(credentialID)}"]`);
  const actions = button?.parentElement;
  if (!actions) return;
  actions.replaceChildren();

  const input = document.createElement('input');
  input.type = 'text';
  input.maxLength = 64;
  input.value = current;
  input.setAttribute('aria-label', 'Security key label');
  input.style.maxWidth = '16rem';

  const save = document.createElement('button');
  save.type = 'button';
  save.className = 'secondary-button';
  save.textContent = 'Save';

  const cancel = document.createElement('button');
  cancel.type = 'button';
  cancel.className = 'secondary-button';
  cancel.textContent = 'Cancel';

  actions.append(input, save, cancel);
  input.focus();

  cancel.addEventListener('click', () => {
    void loadMFASettingsPanel();
  });
  save.addEventListener('click', async () => {
    const response = await authenticatedFetch(`/api/mfa/credentials/${encodeURIComponent(credentialID)}/label`, {
      method: 'PATCH',
      body: JSON.stringify({ label: input.value.trim() }),
    });
    if (!response.ok) {
      showError('Failed to rename security key. Use at most 64 printable ASCII characters, or leave the label empty to clear it.');
      return;
    }
    showSuccess('Security key label updated.');
    await loadMFASettingsPanel();
  });
}

export async function loadMFASettingsPanel(): Promise<void> {
  const list = document.getElementById('mfa-settings-list');
  if (!list) return;

  try {
    const credentials = await fetchCredentials();
    renderCredentialList(list, credentials);

    const hasTOTP = credentials.some((c) => c.method_type === 'totp');
    const hasWebAuthn = credentials.some((c) => c.method_type === 'webauthn');
    const addBtn = document.getElementById('mfa-add-second-btn') as HTMLButtonElement | null;
    if (addBtn) {
      addBtn.disabled = hasTOTP && hasWebAuthn;
      addBtn.textContent = hasTOTP && hasWebAuthn
        ? 'Both factor types enrolled'
        : 'Add second factor';
    }
  } catch {
    list.innerHTML = '<p style="color: var(--phosphor);">Failed to load MFA settings.</p>';
  }
}

async function startAddSecondFactor(method: 'totp' | 'webauthn'): Promise<void> {
  if (method === 'totp') {
    handleTOTPSetupFlow({ tempToken: '', username: '', addSecondFactor: true });
    return;
  }
  handleWebAuthnSetupFlow({ tempToken: '', username: '', addSecondFactor: true });
}

export function wireMFASettingsPanel(): void {
  document.getElementById('mfa-add-second-btn')?.addEventListener('click', () => {
    void fetchCredentials().then((credentials) => {
      const hasTOTP = credentials.some((c) => c.method_type === 'totp');
      const hasWebAuthn = credentials.some((c) => c.method_type === 'webauthn');
      showMFAMethodPicker((method) => {
        if (method === 'totp' && hasTOTP) return;
        if (method === 'webauthn' && hasWebAuthn) return;
        void startAddSecondFactor(method);
      }, { addSecondFactor: true });
    });
  });

  document.getElementById('mfa-regenerate-backup-btn')?.addEventListener('click', async () => {
    if (!(await askConfirm({
      title: 'Regenerate backup codes',
      confirmText: 'Generate',
      message: 'Generate a new set of backup codes? Old unused codes will stop working immediately.',
    }))) {
      return;
    }
    const response = await authenticatedFetch('/api/mfa/backup-codes/regenerate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...csrfHeader() },
      body: JSON.stringify({}),
    });
    if (!response.ok) {
      showError('Failed to regenerate backup codes.');
      return;
    }
    const envelope = await response.json();
    const data = envelope.data || envelope;
    const codes = (data.backup_codes || []) as string[];
    showRegeneratedBackupCodesModal(codes);
  });
}

function downloadRegeneratedBackupCodes(codes: string[]): void {
  const content = [
    'ARKFILE BACKUP CODES',
    '--------------------',
    '',
    'Store these codes in a secure location.',
    'Each code can only be used once.',
    '',
    'Generated: ' + new Date().toISOString(),
    '',
    ...codes.map((code, i) => `${i + 1}. ${code}`),
    '',
    '[!] WARNING: Keep these codes secret!',
  ].join('\n');

  const blob = new Blob([content], { type: 'text/plain' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'arkfile-backup-codes.txt';
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
  showSuccess('Backup codes downloaded.');
}

function showRegeneratedBackupCodesModal(codes: string[]): void {
  const modal = ModalManager.createModal({
    title: 'New Backup Codes',
    message: 'Save these codes in a secure location. Your previous unused backup codes are no longer valid, and these codes will not be shown again.',
    allowClose: false,
    buttons: [
      {
        text: 'Download Backup Codes',
        variant: 'secondary',
        loading: false,
        action: () => downloadRegeneratedBackupCodes(codes),
      },
      {
        text: 'I Have Saved These Codes',
        variant: 'primary',
        loading: false,
        action: () => {},
      },
    ],
  });
  modal.style.zIndex = '11000';

  const content = modal.querySelector('.modal-content');
  const buttons = content?.lastElementChild;
  if (content && buttons && codes.length > 0) {
    const grid = document.createElement('div');
    grid.className = 'backup-codes-grid';
    grid.style.marginBottom = '20px';
    for (const code of codes) {
      const item = document.createElement('div');
      item.className = 'backup-code';
      item.textContent = code;
      grid.appendChild(item);
    }
    content.insertBefore(grid, buttons);
  }
}
