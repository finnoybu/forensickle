# The Forensickle sites

Two static sites, built from this folder:

| Folder | Site | What it is |
| --- | --- | --- |
| `www/` | www.forensickle.com | What Forensickle is, how it works and how to get it. Not yet written |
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

## What is not here yet

- The main site's pages.
- What each column means. A page lists its columns; the meanings are to
  be written as data beside each artifact's definition, with a test that
  fails when a column has none.
