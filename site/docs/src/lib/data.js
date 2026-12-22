// What the pages are built from: site/data/artifacts.json, which
// site/scripts/build_data.py writes from the agent and the repository.
import data from '../../../data/artifacts.json';

export const version = data.version;
export const counts = data.counts;
export const categories = data.categories;
export const artifacts = data.artifacts;

export const SYSTEMS = [
  { id: 'windows', name: 'Windows' },
  { id: 'macos', name: 'macOS' },
  { id: 'linux', name: 'Linux' },
];
export const systemName = (id) => SYSTEMS.find((s) => s.id === id)?.name ?? id;
export const PROFILE = { triage: 'Triage, Standard and Full', standard: 'Standard and Full', full: 'Full only' };
export const SOURCE = {
  file: 'Files', sqlite_database: 'A database', registry_hive: 'The registry', live_data: 'The running system',
  ese_database: 'A database of the system\'s own kind (ESE)', ntfs_artifact: 'The file system itself',
};
export const words = (tag) => tag.replace(/_/g, ' ');

// The first sentence of a description, for a card.
export function firstLine(text) {
  const cut = text.match(/^.*?[.:](?=\s|$)/);
  const line = (cut ? cut[0] : text).replace(/:$/, '.');
  return line.length > 150 ? line.slice(0, 147).replace(/\s+\S*$/, '') + '…' : line;
}
export const systemsOf = (a) => SYSTEMS.filter((s) => a.systems[s.id]);
export const byName = (list) => [...list].sort((a, b) => a.name.localeCompare(b.name));

// Text from the definitions, with `code` set as code. Everything else is escaped.
export function rich(text) {
  const safe = String(text ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  return safe.replace(/`([^`]+)`/g, '<code>$1</code>');
}
// How many of a table's columns are explained.
export const explained = (columns) => columns.filter((c) => c.description).length;
