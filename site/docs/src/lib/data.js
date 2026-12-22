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

// The questions an investigation asks, each answered by the artifacts
// whose definitions carry one of its tags.
export const QUESTIONS = [
  { slug: 'what-ran', ask: 'What ran on this machine?', tags: ['execution'] },
  { slug: 'who-used-it', ask: 'Who used the machine, and when?', tags: ['account_activity', 'accounts'] },
  { slug: 'what-was-opened', ask: 'Which files were opened or known about?', tags: ['file_access', 'file_knowledge'] },
  { slug: 'what-came-in', ask: 'What was downloaded or brought in?', tags: ['file_download'] },
  { slug: 'what-was-removed', ask: 'What was deleted or hidden?', tags: ['deleted_items', 'anti_forensics'] },
  { slug: 'what-starts-itself', ask: 'What is set to start by itself?', tags: ['persistence'] },
  { slug: 'where-it-connected', ask: 'Where did the machine connect?', tags: ['network_activity', 'network', 'lateral_movement', 'remote_access'] },
  { slug: 'what-was-plugged-in', ask: 'What was plugged in?', tags: ['device_usage', 'external_devices'] },
  { slug: 'what-happened-in-a-browser', ask: 'What was done in a browser?', tags: ['browser_activity', 'web_activity'] },
  { slug: 'what-may-have-left', ask: 'What may have left the machine?', tags: ['data_exfiltration', 'exfiltration'] },
  { slug: 'who-could-do-what', ask: 'Who could do what, and with which keys?', tags: ['privilege_escalation', 'credential_access'] },
  { slug: 'how-it-is-set-up', ask: 'How is the machine set up?', tags: ['configuration', 'system_state'] },
].map((q) => ({ ...q, list: data.artifacts.filter((a) => a.tags.some((t) => q.tags.includes(t))) }));
