// The whole reference as one file, for tools and for anyone who would
// rather read data than pages. It is what the pages are made from.
import { version, artifacts } from '../lib/data.js';

export function GET() {
  const catalog = {
    forensickle_version: version,
    about: 'Every artifact Forensickle reads: where it is kept on each system, the columns of its table and what each holds. Examples are made up.',
    artifacts: artifacts.map((a) => ({
      id: a.id,
      name: a.name,
      category: a.category,
      page: `${import.meta.env.PUBLIC_DOCS_URL || 'https://docs.forensickle.com'}/artifacts/${a.id}/`,
      summary: a.article?.summary ?? a.description,
      row: a.row ?? null,
      tags: a.tags,
      systems: Object.fromEntries(Object.entries(a.systems).map(([system, s]) => [system, {
        paths: s.paths,
        source_type: s.source_type,
        parsed: s.parsed,
        profile: s.profile ?? null,
        compared_with: s.compared_with,
        ...(s.versions ? { versions_seen: s.versions } : {}),
        columns: s.columns.map((c) => ({ name: c.name, description: c.description ?? null, ...(c.example !== undefined ? { example: c.example } : {}) })),
      }])),
    })),
  };
  return new Response(JSON.stringify(catalog), { headers: { 'Content-Type': 'application/json' } });
}
