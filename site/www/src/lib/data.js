// The figures the pages quote, from the same generated file the docs use.
import data from '../../../data/artifacts.json';

export const version = data.version;
export const counts = data.counts;
export const categories = data.categories;
export const DOCS = import.meta.env.PUBLIC_DOCS_URL || 'https://docs.forensickle.com';
export const SOURCE = 'https://github.com/finnoybu/forensickle';

const tables = data.artifacts.flatMap((a) => Object.values(a.systems).filter((s) => s.columns.length));
export const tableCount = tables.length;
export const columnCount = tables.reduce((sum, s) => sum + s.columns.length, 0);
export const number = (n) => n.toLocaleString('en-US');
