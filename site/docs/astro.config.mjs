import { defineConfig } from 'astro/config';

// The shared look and the generated data live beside this project.
export default defineConfig({
  site: 'https://docs.forensickle.com',
  trailingSlash: 'always',
  build: { format: 'directory' },
  vite: { server: { fs: { allow: ['..'] } } },
});
