# Documentation site

The site renders the repository's `docs/` with [Starlight](https://starlight.astro.build) and
serves the crates' rustdoc below `/api/`. The pages stay in `docs/`, readable on GitHub as well;
this directory only holds how they are shown.

```sh
cd site
npm ci                 # the packages package-lock.json pins
npm run dev            # http://localhost:4321, reloads on changes to docs/
npm run build          # dist/, then checks every internal link and heading
npm run api            # rustdoc of the workspace into public/api/ (cargo doc)
```

The API reference wears the guides' look: `rustdoc/` holds the stylesheet and script that
`scripts/api.sh` adds to every rustdoc page (kind badges, signatures on cards, keywords in colour,
tabs back to the guides).

Set `SITE_URL` (e.g. `https://docs.example.com`) for the sitemap, `SITE_BASE` when the site is
served below a path (e.g. `/kikkuroku/`), and `SITE_REPOSITORY` (the repository's web address)
for links to source files and edit pages; without it file paths are plain text.
`SITE_PUBLIC=true` leaves out the internal pages (`internalPages` in `src/site.mjs`: the threat
model, the security checklist, supply chain and testing notes); links to them become plain text.

## Publishing

`scripts/publish.sh` builds the public site with the API reference and commits it to the
`gh-pages` branch, which GitHub Pages serves (Settings, Pages: deploy from the branch `gh-pages`):

```sh
SITE_URL=https://<owner>.github.io SITE_BASE=/<repository>/ ./scripts/publish.sh
```

The published site is public. GitHub's free plan serves Pages from public repositories only: making
the repository private takes the site down, and it comes back with the next publication after the
repository is public again.

## Writing pages

- A page is a Markdown file in `docs/` with a `title` in its frontmatter. Pages that use
  components are `.mdx` and import them from `@components`.
- Link to other pages and files by their path (`../sessions.md`, `../../crates/kc-oidc/src/lib.rs`):
  the links work on GitHub, the site turns them into its own URLs and into the repository's
  (`SITE_REPOSITORY`), and the build fails when a target does not exist.
- ` ```mermaid ` blocks become diagrams in the site's colours. Keep them narrow (short labels,
  at most four participants); details belong in the text or the steps below.
- `<Flow>` with `<FlowStep>` describes a flow step by step: what happens, the files that do it,
  and what each step reads, writes, caches, sets in cookies and records as events. A file a
  step names that does not exist fails the build.
- New pages go into the sidebar in `astro.config.mjs`.
