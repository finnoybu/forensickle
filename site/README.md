# The Forensickle sites

Two static sites, built from this folder:

| Folder | Site | What it is |
| --- | --- | --- |
| `www/` | forensickle.com | What Forensickle is, how it works and how to get it |
| `docs/` | docs.forensickle.com | The reference: a page for every artifact, by category, by system, and every column |
| `shared/` | both | The look they share: colours, type, the header and footer |
| `scripts/` | | `build_data.py`, which gathers what the pages say |

## The reference is generated

No page under `docs/` is written by hand. `scripts/build_data.py` asks the
agent itself what it has (its artifacts, the columns each reports, what
each profile collects), joins that with the artifact definitions and the
comparison mappings, and writes `data/artifacts.json`. The site is built
from that file, so it cannot say something the agent does not do, and the
script stops with an error when the agent and the definitions disagree.

## Building

Needs Node 20 or later and Python 3, and the agent built
(`cargo build --release -p forensickle-agent` in `agent/`).

```
cd site
npm install
npm run build        # the data, then both sites, into www/dist and docs/dist
npm run dev:docs     # the reference, served locally as it is edited
```

Search is Pagefind: its index is made when the site is built and it runs
in the visitor's browser. No page asks any other company's server for
anything: the fonts are served from the site itself.

## Deploying

Each site is a folder of static files (`www/dist`, `docs/dist`) and is
put on Cloudflare Pages as it stands, from a machine that has built it:
the reference needs the agent built, so it is not built by the host.
The two projects are `forensickle-www` and `forensickle-docs`.

```
npx wrangler login     # once, in a browser
npm run preview        # build and upload to the preview addresses
npm run publish        # build and upload to the public addresses
```

`npm run preview` goes to `preview.forensickle-www.pages.dev` and
`preview.forensickle-docs.pages.dev`. Both projects restrict their
previews with Cloudflare Access, so a visitor has to sign in and be on
the policy to see them, and the pages ask search engines to stay away.
The two are built to link to each other there.

`npm run publish` is what makes the sites public, at each project's
own address and any domain attached to it.

All three run the same on Windows, macOS and Linux: `scripts/build.mjs`
finds Python by whichever name the machine has for it, and the agent's
release build with or without `.exe`. They need Python 3, Node and the
agent built (`cargo build --release` in `agent`), of the same version
as the workspace.

`PUBLIC_WWW_URL` and `PUBLIC_DOCS_URL` say where the two sites are, for
the links between them, and `PUBLIC_NOINDEX` adds the request to search
engines. `public/_headers` in each site sets the security headers:
nothing is loaded from anywhere but the site itself.

## The card shown when a link is shared

Every page says what to show beside a link to it on Facebook, LinkedIn,
Slack, a messaging app and the like: its own title and description, its
address, and the site's picture. That is in `shared/Base.astro`. The
picture is `public/og.jpg` in each site, 1200 by 630, one for the main
site and one for the reference.

The two pictures are kept in the repository, so a build does not draw
them. `scripts/cards.mjs` draws them, from the sites' own fonts, logo and
colours, and is run again only when the look or the words change. It
needs Playwright, which is not otherwise a dependency:

```
npx playwright install chromium
node scripts/cards.mjs
```

A card carries no count and no version, since whoever shared the link
keeps the picture long after either has changed. Most of these services
keep their own copy of a card: after a change, ask each to read the page
again (Facebook's Sharing Debugger, LinkedIn's Post Inspector) before
expecting to see it.

## What is not here yet

- A packaged download. The sites say the program is built from its source.
