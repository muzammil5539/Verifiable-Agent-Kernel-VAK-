// The documentation site. Pages come from ../docs (see scripts/sync-docs.mjs);
// the sidebar below decides what is published and in which group.
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import mermaid from 'astro-mermaid';

const adrs = (await import('node:fs'))
  .readdirSync(new URL('../docs/adr/', import.meta.url))
  .filter((f) => /^\d{4}-.*\.md$/.test(f))
  .sort()
  .map((f) => `adr/${f.replace(/\.md$/, '')}`);

export default defineConfig({
  site: 'https://vak-docs-muzammil-ff21.vercel.app',
  integrations: [
    // Before Starlight, so ```mermaid blocks become diagrams, not code.
    mermaid({ theme: 'neutral', autoTheme: true }),
    starlight({
      title: 'VAK',
      description:
        'A Rust kernel that checks every AI agent tool call against policy, records it in a tamper-evident log, and returns a receipt anyone can verify.',
      logo: { src: './src/assets/logo.svg', alt: 'VAK' },
      favicon: '/favicon.svg',
      social: [
        { icon: 'github', label: 'GitHub', href: 'https://github.com/muzammil5539/Verifiable-Agent-Kernel-VAK-' },
      ],
      customCss: ['./src/styles/custom.css'],
      lastUpdated: false,
      credits: false,
      expressiveCode: {
        themes: ['github-dark-default', 'github-light-default'],
        styleOverrides: { borderRadius: '0.6rem' },
        // Cedar has no grammar in the bundle; Rust's highlights its keywords and strings well enough.
        shiki: { langAlias: { cedar: 'rust' } },
      },
      sidebar: [
        {
          label: 'Start here',
          items: [
            { label: 'Introduction', slug: 'introduction' },
            { label: 'Installation', slug: 'installation' },
            { label: 'Quick start', slug: 'quickstart' },
            { label: 'How VAK works', slug: 'concepts' },
          ],
        },
        {
          label: 'Build with VAK',
          items: [
            { label: 'Writing policies', slug: 'policies' },
            { label: 'Writing skills', slug: 'skills' },
            { label: 'Python SDK', slug: 'python-sdk' },
            { label: 'Agent frameworks', slug: 'integrations', badge: { text: 'next', variant: 'caution' } },
            { label: 'The vak command', slug: 'cli' },
          ],
        },
        {
          label: 'Run in production',
          items: [
            { label: 'Configuration', slug: 'configuration' },
            { label: 'Deploying', slug: 'production-deployment' },
            { label: 'Security hardening', slug: 'security-hardening' },
            { label: 'Performance', slug: 'performance-tuning' },
            { label: 'Troubleshooting', slug: 'troubleshooting' },
            { label: 'Upgrading', slug: 'migration-guide' },
          ],
        },
        {
          label: 'Reference',
          items: [
            { label: 'Rust API (docs.rs)', link: 'https://docs.rs/vak', attrs: { target: '_blank' } },
            { label: 'Changelog', slug: 'changelog' },
            { label: 'Status and roadmap', slug: 'status' },
          ],
        },
        {
          label: 'Design',
          items: [
            { label: 'Design rationale', slug: 'architecture-v2' },
            {
              label: 'Decision records',
              collapsed: true,
              items: [{ label: 'Overview', slug: 'adr' }, ...adrs],
            },
          ],
        },
        {
          label: 'Project',
          items: [
            { label: 'Contributing', slug: 'contributing' },
            { label: 'Security policy', slug: 'security-policy' },
            { label: 'Releasing', slug: 'releasing' },
          ],
        },
      ],
    }),
  ],
});
