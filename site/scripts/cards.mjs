// Draws the picture each site shows when one of its pages is shared: the
// card Facebook, LinkedIn, Slack, a messaging app and the rest put beside
// a link. One for each site, 1200 by 630, written to its `public/og.jpg`.
//
// The pictures are kept in the repository, so building the sites does not
// need this script. Run it again only when the look or the words change:
//
//     cd site
//     npm install            (the fonts come from the sites' own packages)
//     npx playwright install chromium
//     node scripts/cards.mjs
//
// Playwright is not one of the sites' dependencies: it is only wanted here.
// The card is drawn as a page, with the sites' own fonts, logo and colours,
// and photographed.
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const site = join(dirname(fileURLToPath(import.meta.url)), '..');
const b64 = (path) => readFileSync(join(site, path)).toString('base64');
const font = (name) => `url(data:font/woff2;base64,${b64(`node_modules/@fontsource-variable/${name}/files/${name}-latin-wght-normal.woff2`)}) format("woff2-variations")`;
const logo = `data:image/svg+xml;base64,${b64('www/public/logo_white.svg')}`;

// What each card says. No counts and no version: a card is kept by whoever
// shared it long after either has changed.
const CARDS = [
  {
    out: 'www/public/og.jpg',
    kicker: 'Forensic artifact harvester',
    headline: 'The evidence a machine keeps, <em>collected and explained.</em>',
    lead: '',
    address: 'forensickle.com',
  },
  {
    out: 'docs/public/og.jpg',
    kicker: 'Artifact reference',
    headline: 'Every forensic artifact, <em>documented.</em>',
    lead: 'Where each one is kept, why it matters, and what every column of its table holds.',
    address: 'docs.forensickle.com',
  },
];

// The head band of the main site, at the card's size, and the three
// systems in the colours the sites give them.
const page = (card) => `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<style>
@font-face { font-family: Inter; font-weight: 100 900; src: ${font('inter')}; }
@font-face { font-family: "JetBrains Mono"; font-weight: 100 800; src: ${font('jetbrains-mono')}; }
* { box-sizing: border-box; margin: 0; }
html, body { width: 1200px; height: 630px; }
body { font-family: Inter, sans-serif; color: #e8f5ee; padding: 64px 72px 60px; display: flex; flex-direction: column;
  background:
    radial-gradient(900px 420px at 88% -10%, rgba(61,220,132,.28), transparent 65%),
    radial-gradient(700px 380px at -5% 110%, rgba(47,111,173,.30), transparent 60%),
    linear-gradient(160deg, #06281a 0%, #0a1f2b 58%, #0b1622 100%); }
.logo { height: 54px; width: auto; align-self: flex-start; }
.middle { flex: 1; display: flex; flex-direction: column; justify-content: center; gap: 22px; padding-top: 6px; }
.kicker { font-family: "JetBrains Mono", monospace; font-size: 21px; font-weight: 500; letter-spacing: .07em; text-transform: uppercase; color: #7cf0b0; }
h1 { font-size: ${card.lead ? 76 : 80}px; line-height: 1.05; letter-spacing: -0.03em; font-weight: 700; color: #ffffff; max-width: 15em; }
h1 em { font-style: normal; color: #3ddc84; }
.lead { font-size: 29px; line-height: 1.35; color: #c5dccf; max-width: 31em; }
.foot { display: flex; justify-content: space-between; align-items: center; border-top: 1px solid rgba(255,255,255,.16); padding-top: 22px; }
.systems { display: flex; gap: 34px; font-size: 23px; font-weight: 600; color: #ffffff; }
.systems span { display: flex; align-items: center; gap: 11px; }
.systems i { width: 13px; height: 13px; border-radius: 3px; }
.address { font-family: "JetBrains Mono", monospace; font-size: 23px; font-weight: 500; color: #7cf0b0; }
</style></head><body>
<img class="logo" src="${logo}" alt="">
<div class="middle">
<p class="kicker">${card.kicker}</p>
<h1>${card.headline}</h1>
${card.lead ? `<p class="lead">${card.lead}</p>` : ''}
</div>
<div class="foot">
<div class="systems"><span><i style="background:#6cb4f5"></i>Windows</span><span><i style="background:#b39bff"></i>macOS</span><span><i style="background:#f0c040"></i>Linux</span></div>
<span class="address">${card.address}</span>
</div>
</body></html>`;

const { chromium } = await import('playwright');
const browser = await chromium.launch();
for (const card of CARDS) {
  const tab = await browser.newPage({ viewport: { width: 1200, height: 630 }, deviceScaleFactor: 1 });
  await tab.setContent(page(card), { waitUntil: 'load' });
  await tab.evaluate(() => document.fonts.ready);
  // A JPEG, not a PNG: the soft background makes a PNG of half a megabyte,
  // and some messaging apps show no picture for a file that large.
  const picture = await tab.screenshot({ type: 'jpeg', quality: 92, clip: { x: 0, y: 0, width: 1200, height: 630 } });
  writeFileSync(join(site, card.out), picture);
  console.log(`${card.out}: ${picture.length} bytes`);
  await tab.close();
}
await browser.close();
