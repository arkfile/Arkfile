/**
 * Unit Tests -- per-row exportBackup
 *
 * The protected export GET authenticates with the session cookie, so the
 * per-row button refreshes the session and starts a native download through
 * a hidden same-origin anchor: no export token, no URL credential, and no
 * top-level navigation.
 */

import './setup';
import { describe, test, expect, beforeEach, beforeAll, afterAll } from 'bun:test';

interface FakeElement {
  tagName: string;
  id: string;
  className: string;
  textContent: string;
  href: string;
  download: string;
  rel: string;
  type: string;
  disabled: boolean;
  style: Record<string, string>;
  attributes: Record<string, string>;
  children: FakeElement[];
  classList: { add(c: string): void; remove(c: string): void; contains(c: string): boolean };
  clicked: number;
  removed: boolean;
  onclick: ((e: unknown) => void) | null;
  appendChild(child: FakeElement): FakeElement;
  setAttribute(name: string, value: string): void;
  getAttribute(name: string): string | null;
  querySelector(selector: string): FakeElement | null;
  querySelectorAll(selector: string): FakeElement[];
  addEventListener(event: string, fn: (e: unknown) => void): void;
  click(): void;
  remove(): void;
}

const createdAnchors: FakeElement[] = [];
const appendedNodes: FakeElement[] = [];
let cookieValue = '__Host-arkfile-csrf=csrf-test';
let navigatedTo = '';

function makeFakeElement(tag: string): FakeElement {
  const classes = new Set<string>();
  const el: FakeElement = {
    tagName: tag.toUpperCase(),
    id: '',
    className: '',
    textContent: '',
    href: '',
    download: '',
    rel: '',
    type: '',
    disabled: false,
    style: { display: '', setProperty() {} } as unknown as Record<string, string>,
    attributes: {},
    children: [],
    classList: {
      add(c: string) { classes.add(c); },
      remove(c: string) { classes.delete(c); },
      contains(c: string) { return classes.has(c); },
    },
    clicked: 0,
    removed: false,
    onclick: null,
    appendChild(child: FakeElement) {
      this.children.push(child);
      return child;
    },
    setAttribute(name: string, value: string) {
      this.attributes[name] = value;
    },
    getAttribute(name: string) {
      return this.attributes[name] ?? null;
    },
    querySelector() { return null; },
    querySelectorAll() { return []; },
    addEventListener() {},
    click() {
      this.clicked += 1;
    },
    remove() {
      this.removed = true;
    },
  };
  return el;
}

function collectText(node: FakeElement): string {
  return [node.textContent, ...node.children.map(collectText)].filter(Boolean).join(' ');
}

const fakeDocument = {
  get cookie() {
    return cookieValue;
  },
  createElement(tag: string): FakeElement {
    const el = makeFakeElement(tag);
    if (tag === 'a') createdAnchors.push(el);
    return el;
  },
  getElementById() { return null; },
  querySelector() { return null; },
  addEventListener() {},
  removeEventListener() {},
  head: {
    appendChild(node: FakeElement) { return node; },
  },
  body: {
    appendChild(node: FakeElement) {
      appendedNodes.push(node);
      return node;
    },
  },
};

let alertCalls = 0;
let fetchCalls: { url: string; options: any }[] = [];
let refreshOk = true;

const g = globalThis as any;
const saved = {
  document: g.document,
  alert: g.alert,
  fetch: g.fetch,
  requestAnimationFrame: g.requestAnimationFrame,
  location: Object.getOwnPropertyDescriptor(g.window, 'location'),
};

import { exportBackup, exportUrl, EXPORT_DOWNLOAD_PACING_MS } from '../files/export';

describe('exportBackup', () => {
  beforeAll(() => {
    g.document = fakeDocument;
    g.alert = () => {
      alertCalls += 1;
    };
    g.requestAnimationFrame = (cb: () => void) => {
      cb();
      return 0;
    };
    g.fetch = async (url: string, options?: any) => {
      fetchCalls.push({ url, options });
      return { ok: refreshOk, status: refreshOk ? 200 : 401, json: async () => ({}) };
    };
    Object.defineProperty(g.window, 'location', {
      value: {
        get href() {
          return navigatedTo;
        },
        set href(v: string) {
          navigatedTo = v;
        },
      },
      configurable: true,
    });
  });

  afterAll(() => {
    if (saved.document === undefined) delete g.document;
    else g.document = saved.document;
    g.alert = saved.alert;
    g.fetch = saved.fetch;
    if (saved.requestAnimationFrame === undefined) delete g.requestAnimationFrame;
    else g.requestAnimationFrame = saved.requestAnimationFrame;
    if (saved.location) Object.defineProperty(g.window, 'location', saved.location);
    else delete g.window.location;
  });

  beforeEach(() => {
    createdAnchors.length = 0;
    appendedNodes.length = 0;
    fetchCalls = [];
    alertCalls = 0;
    navigatedTo = '';
    refreshOk = true;
    cookieValue = '__Host-arkfile-csrf=csrf-test';
  });

  test('starts a native download through a hidden anchor with no token', async () => {
    await exportBackup('file-id-123');

    expect(createdAnchors.length).toBe(1);
    const anchor = createdAnchors[0]!;
    expect(anchor.href).toBe('/api/files/file-id-123/export');
    expect(anchor.href).not.toContain('token');
    expect(anchor.download).toBe('file-id-123.arkbackup');
    expect(anchor.style.display).toBe('none');
    expect(anchor.clicked).toBe(1);
    expect(anchor.removed).toBe(true);
    expect(navigatedTo).toBe('');
    expect(alertCalls).toBe(0);
    expect(appendedNodes.find((n) => n.attributes['data-testid'] === 'dismiss-modal')).toBeUndefined();
    for (const call of fetchCalls) {
      expect(call.url).not.toContain('export-token');
    }
  });

  test('refreshes the session before starting the download', async () => {
    await exportBackup('file-456');
    expect(fetchCalls.map((c) => c.url)).toEqual(['/api/refresh']);
  });

  test('does not start a download without a session', async () => {
    cookieValue = '';
    await exportBackup('file-no-session');
    expect(createdAnchors.length).toBe(0);
    expect(alertCalls).toBe(0);
    const dismissModal = appendedNodes.find((n) => n.attributes['data-testid'] === 'dismiss-modal');
    expect(dismissModal).toBeDefined();
    expect(collectText(dismissModal!)).toContain('session has expired');
  });

  test('encodes the file id in the export URL', () => {
    expect(exportUrl('a/b?c')).toBe('/api/files/a%2Fb%3Fc/export');
  });

  test('pacing constant is a short fixed delay', () => {
    expect(EXPORT_DOWNLOAD_PACING_MS).toBeGreaterThan(0);
    expect(EXPORT_DOWNLOAD_PACING_MS).toBeLessThanOrEqual(1000);
  });
});
