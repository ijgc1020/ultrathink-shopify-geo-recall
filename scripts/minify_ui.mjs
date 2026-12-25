#!/usr/bin/env node
/**
 * Build-time minifier for inline browser UI strings (appClient, merchantCsvClient, appStyle).
 * Readable sources live in scripts/ui_src/; outputs are written to src/app_client.js,
 * src/merchant_csv.js, and src/app_style.js with zero runtime startup trimming.
 *
 * Usage:
 *   node scripts/minify_ui.mjs          # regenerate src/*.js
 *   node scripts/minify_ui.mjs --check  # verify src/*.js matches scripts/ui_src/*
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SRC_DIR = path.join(ROOT, 'scripts', 'ui_src');
const CHECK_MODE = process.argv.includes('--check');

const TARGETS = [
  {
    src: path.join(SRC_DIR, 'app_client.js'),
    out: path.join(ROOT, 'src', 'app_client.js'),
    exportName: 'appClient',
    loader: 'js',
    requiredGlobals: [
      'esc', 'ico', 'showToast', 'syncPricingLinks', 'openInstallDialog',
      'continueToPlans', 'openManagedPricing', 'applySessionShop', 'refreshBillingStatus',
      'renderCoverage', 'showReport', 'showSample', 'handleScanSubmit', 'runScan',
      'copyLlms', 'downloadLlms', 'saveReport',
    ],
  },
  {
    src: path.join(SRC_DIR, 'merchant_csv.js'),
    out: path.join(ROOT, 'src', 'merchant_csv.js'),
    exportName: 'merchantCsvClient',
    loader: 'js',
    requiredGlobals: ['parseMerchantProducts', 'csvReview', 'clearLocalReport', 'openLocalCsv', 'checkLocalCsv'],
  },
  {
    src: path.join(SRC_DIR, 'app_style.css'),
    out: path.join(ROOT, 'src', 'app_style.js'),
    exportName: 'appStyle',
    loader: 'css',
  },
];

async function loadEsbuildApi() {
  try {
    return await import('esbuild');
  } catch { /* fall through to cached esbuild discovery */ }

  const candidates = [];
  if (process.env.ESBUILD_PATH) candidates.push(process.env.ESBUILD_PATH);
  const npxDirs = [
    path.join(process.env.LOCALAPPDATA || '', 'npm-cache', '_npx'),
    path.join(os.homedir(), '.npm', '_npx'),
  ];
  for (const dir of npxDirs) {
    if (!dir || !fs.existsSync(dir)) continue;
    for (const entry of fs.readdirSync(dir)) {
      const mod = path.join(dir, entry, 'node_modules', 'esbuild', 'lib', 'main.js');
      if (fs.existsSync(mod)) candidates.push(mod);
    }
  }
  for (const modPath of candidates) {
    try {
      return await import(pathToFileURL(modPath).href);
    } catch { /* try next candidate */ }
  }
  return null;
}

function runEsbuildCli(code, loader) {
  const args = ['--yes', 'esbuild', `--loader=${loader}`, '--minify', '--charset=utf8'];
  if (loader === 'js') args.push('--target=es2022');
  const res = spawnSync('npx', args, { input: code, encoding: 'utf8', shell: process.platform === 'win32' });
  if (res.status !== 0) {
    throw new Error(`esbuild CLI failed (${loader}): ${res.stderr || res.error?.message || res.status}`);
  }
  return res.stdout;
}

async function minifyAsset(esbuildApi, code, loader) {
  if (esbuildApi) {
    const opts = { loader, minify: true, charset: 'utf8' };
    if (loader === 'js') opts.target = 'es2022';
    const result = await esbuildApi.transform(code, opts);
    return result.code.trim();
  }
  return runEsbuildCli(code, loader).trim();
}

function verifyOutput(target, minified) {
  if (target.loader === 'js') {
    if (/<\/script/i.test(minified)) {
      throw new Error(`${target.exportName}: minified JS must not contain </script`);
    }
    // Verify JS parses as a classic browser script
    new Function(minified);
    for (const fn of target.requiredGlobals || []) {
      const re = new RegExp(`(?:^|[^\\w$])function\\s+${fn}\\s*\\(`);
      if (!re.test(minified)) {
        throw new Error(`${target.exportName}: missing preserved global function "${fn}"`);
      }
    }
  } else if (target.loader === 'css') {
    if (/<\/style/i.test(minified)) {
      throw new Error(`${target.exportName}: minified CSS must not contain </style`);
    }
    const desktopMatch = /\.pages a\s*\{display:inline-flex;align-items:center;min-height:36px\}/.exec(minified);
    const mobileMediaMatch = /@media\s*\(max-width:\s*560px\)/.exec(minified);
    const mobileMatch = /\.header a,\.foot a,\.alert a,\.pages a\s*\{display:inline-flex;align-items:center;min-height:44px\}/.exec(minified);
    if (!desktopMatch || !mobileMediaMatch || !mobileMatch) {
      throw new Error('appStyle: missing desktop/mobile .pages a rules');
    }
    if (!(mobileMediaMatch.index > desktopMatch.index && mobileMatch.index > mobileMediaMatch.index)) {
      throw new Error('appStyle: mobile .pages a 44px cascade order broken');
    }
    if (/\.pages a\s*\{/.test(minified.slice(mobileMatch.index + mobileMatch[0].length))) {
      throw new Error('appStyle: unexpected .pages a rule after mobile 44px rule');
    }
  }
}

async function main() {
  const esbuildApi = await loadEsbuildApi();
  let stale = false;
  let totalSrc = 0;
  let totalOut = 0;

  for (const target of TARGETS) {
    const raw = fs.readFileSync(target.src, 'utf8');
    const minified = await minifyAsset(esbuildApi, raw, target.loader);
    verifyOutput(target, minified);
    const relSrc = path.relative(ROOT, target.src).replace(/\\/g, '/');
    const rendered = `// Generated by scripts/minify_ui.mjs from ${relSrc} — do not edit directly.\nexport const ${target.exportName} = ${JSON.stringify(minified)};\n`;
    totalSrc += Buffer.byteLength(raw);
    totalOut += Buffer.byteLength(minified);

    if (CHECK_MODE) {
      const current = fs.existsSync(target.out) ? fs.readFileSync(target.out, 'utf8') : '';
      if (current !== rendered) {
        stale = true;
        console.error(`STALE: ${path.relative(ROOT, target.out)} differs from ${relSrc}. Run: npm run minify:ui`);
      }
    } else {
      fs.writeFileSync(target.out, rendered, 'utf8');
      console.log(`MINIFIED ${relSrc} -> ${path.relative(ROOT, target.out)} (${Buffer.byteLength(raw)} -> ${Buffer.byteLength(minified)} B)`);
    }
  }

  if (CHECK_MODE) {
    if (stale) process.exit(1);
    console.log(`OK: UI bundles up to date (${totalSrc} -> ${totalOut} B, ${totalOut - totalSrc} B)`);
  } else {
    console.log(`DONE: UI minify total ${totalSrc} -> ${totalOut} B (${totalOut - totalSrc} B)`);
  }
}

main().catch((err) => {
  console.error(err?.stack || err);
  process.exit(1);
});
