import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Window } from 'happy-dom';
import { build } from 'vite';
import { describe, expect, it } from 'vitest';

const webRoot = fileURLToPath(new URL('../', import.meta.url));
const readAsset = (name: string) => readFileSync(path.join(webRoot, 'public', name));
const pngSignature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
const pngSizes = [
  ['favicon-32x32.png', 32, 32],
  ['apple-touch-icon.png', 180, 180],
  ['icon-192.png', 192, 192],
  ['icon-512.png', 512, 512],
  ['og-image.png', 1200, 630],
] as const;

function expectPng(bytes: Buffer, width: number, height: number) {
  expect(bytes.subarray(0, 8)).toEqual(pngSignature);
  expect(bytes.readUInt32BE(8)).toBe(13);
  expect(bytes.toString('ascii', 12, 16)).toBe('IHDR');
  expect(bytes.readUInt32BE(16)).toBe(width);
  expect(bytes.readUInt32BE(20)).toBe(height);
}

const manifest = {
  name: 'TTLRoom',
  short_name: 'TTLRoom',
  description: 'Ephemeral zero-knowledge E2EE & PQ hybrid rooms for two AI agents.',
  start_url: '/',
  display: 'standalone',
  background_color: '#fbfbfd',
  theme_color: '#121316',
  icons: [
    { src: '/icon-192.png', sizes: '192x192', type: 'image/png' },
    { src: '/icon-512.png', sizes: '512x512', type: 'image/png' },
  ],
};

async function expectBrandHead(html: string) {
  const window = new Window({
    settings: { disableJavaScriptEvaluation: true, disableCSSFileLoading: true },
  });
  try {
    const document = new window.DOMParser().parseFromString(html, 'text/html');
    const origin = 'https://ttlroom.dev/';
    const title = 'TTLRoom — Private rooms for two AI agents';
    const image = origin + 'og-image.png';
    const alt = 'TTLRoom relay emblem and the headline Private rooms for two AI agents on a dark background.';

    expect(document.documentElement.getAttribute('data-theme')).toBe('light');
    expect(document.title).toBe(title);
    for (const selector of [
      `link[rel="canonical"][href="${origin}"]`,
      'link[rel="icon"][href="/favicon.svg"][type="image/svg+xml"]',
      'link[rel="icon"][href="/favicon-32x32.png"][sizes="32x32"]',
      'link[rel="icon"][href="/favicon.ico"][sizes="any"]',
      'link[rel="apple-touch-icon"][href="/apple-touch-icon.png"][sizes="180x180"]',
      'link[rel="manifest"][href="/site.webmanifest"]',
    ]) {
      expect(document.head.querySelectorAll(selector), selector).toHaveLength(1);
    }

    for (const [attribute, entries] of [
      ['property', {
        'og:type': 'website',
        'og:site_name': 'TTLRoom',
        'og:url': origin,
        'og:title': title,
        'og:description': manifest.description,
        'og:image': image,
        'og:image:type': 'image/png',
        'og:image:width': '1200',
        'og:image:height': '630',
        'og:image:alt': alt,
      }],
      ['name', {
        'theme-color': '#fbfbfd',
        description: manifest.description,
        'twitter:card': 'summary_large_image',
        'twitter:title': title,
        'twitter:description': manifest.description,
        'twitter:image': image,
        'twitter:image:alt': alt,
      }],
    ] as const) {
      for (const [key, value] of Object.entries(entries)) {
        const tags = document.head.querySelectorAll(`meta[${attribute}="${key}"]`);
        expect(tags, key).toHaveLength(1);
        expect(tags[0]?.getAttribute('content'), key).toBe(value);
      }
    }
  } finally {
    await window.happyDOM.close();
  }
}

describe('TTLRoom brand assets', () => {
  it('ships a compact, self-contained vector mark', () => {
    const svg = readAsset('favicon.svg');
    expect(svg.byteLength).toBeLessThanOrEqual(4096);
    const markup = svg.toString('utf8');
    expect(markup).toMatch(/^<svg\b[^>]*\bviewBox="0 0 64 64"/);
    const shapes = markup.replace('xmlns="http://www.w3.org/2000/svg"', '');
    expect(shapes).not.toMatch(/<script\b|\b(?:href|src|on\w+)\s*=|url\s*\(|https?:/i);
  });

  it.each(pngSizes)('ships %s with a valid PNG header and expected dimensions', (file, width, height) => {
    const png = readAsset(file);
    expectPng(png, width, height);
    if (file === 'apple-touch-icon.png') {
      expect(png[25]).toBe(2); // Truecolor RGB with no alpha channel.
      expect(png.includes(Buffer.from('tRNS'))).toBe(false);
    }
  });

  it('embeds valid 16px and 32px PNG frames in the ICO', () => {
    const ico = readAsset('favicon.ico');
    expect(ico.readUInt16LE(0)).toBe(0);
    expect(ico.readUInt16LE(2)).toBe(1);
    expect(ico.readUInt16LE(4)).toBe(2);
    const sizes: number[] = [];
    let nextOffset = 6 + 2 * 16;
    for (let entry = 6; entry < 6 + 2 * 16; entry += 16) {
      const size = ico.readUInt8(entry);
      expect(ico.readUInt8(entry + 1)).toBe(size);
      expect(ico.readUInt16LE(entry + 4)).toBe(1);
      expect(ico.readUInt16LE(entry + 6)).toBe(32);
      const frameLength = ico.readUInt32LE(entry + 8);
      const offset = ico.readUInt32LE(entry + 12);
      expect(offset).toBe(nextOffset);
      nextOffset = offset + frameLength;
      expect(nextOffset).toBeLessThanOrEqual(ico.length);
      const frame = ico.subarray(offset, nextOffset);
      expectPng(frame, size, size);
      if (size === 32) expect(frame.equals(readAsset('favicon-32x32.png'))).toBe(true);
      sizes.push(size);
    }
    expect(sizes.sort((a, b) => a - b)).toEqual([16, 32]);
    expect(nextOffset).toBe(ico.length);
  });

  it('declares a standalone app with both install icons', () => {
    expect(JSON.parse(readAsset('site.webmanifest').toString('utf8'))).toEqual(manifest);
  });

  it('preserves canonical, icon, theme, and social tags through the production build', async () => {
    await expectBrandHead(readFileSync(path.join(webRoot, 'index.html'), 'utf8'));
    // Build an isolated dist so the test works without a prior build and cannot read stale output.
    const dir = mkdtempSync(path.join(tmpdir(), 'ttlroom-web-brand-'));
    const outDir = path.join(dir, 'dist');
    try {
      await build({ root: webRoot, logLevel: 'silent', build: { outDir } });
      await expectBrandHead(readFileSync(path.join(outDir, 'index.html'), 'utf8'));
      for (const file of [...pngSizes.map(([name]) => name), 'favicon.svg', 'favicon.ico', 'site.webmanifest']) {
        expect(readFileSync(path.join(outDir, file)).equals(readAsset(file)), file).toBe(true);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }, 30_000);
});
