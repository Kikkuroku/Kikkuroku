#!/bin/sh
# Publishes the public site to the gh-pages branch, which GitHub Pages serves: the guides without
# the internal pages, and the API reference. It builds the site for the Pages address, commits it
# on top of the branch from a worktree of its own, and pushes; publish from the commit whose
# documentation it is.
#
#   SITE_URL=https://<owner>.github.io SITE_BASE=/<repository>/ ./scripts/publish.sh
set -eu
site="$(cd "$(dirname "$0")/.." && pwd)"
repo="$(cd "$site/.." && pwd)"
: "${SITE_URL:?the Pages host, e.g. https://owner.github.io}"
: "${SITE_BASE:?the repository path below it, e.g. /kikkuroku/}"
pages="${PAGES_WORKTREE:-$HOME/.cache/kikkuroku/gh-pages}"
export SITE_PUBLIC=true

cd "$site"
npm ci --no-audit --no-fund
sh scripts/api.sh
npm run build
# GitHub Pages runs Jekyll unless told not to, and Jekyll leaves out `_astro/`.
touch dist/.nojekyll

commit="$(git -C "$repo" rev-parse --short HEAD)"
git -C "$repo" fetch --quiet origin
if git -C "$repo" ls-remote --exit-code --heads origin gh-pages >/dev/null; then
	git -C "$repo" worktree add --quiet -B gh-pages "$pages" origin/gh-pages
else
	git -C "$repo" worktree add --quiet --orphan -b gh-pages "$pages"
fi
trap 'git -C "$repo" worktree remove --force "$pages"' EXIT

find "$pages" -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf {} +
cp -R dist/. "$pages/"
git -C "$pages" add --all
if git -C "$pages" diff --cached --quiet; then
	echo "nothing changed since the last publication"
	exit 0
fi
git -C "$pages" commit --quiet -m "Publish the documentation of $commit"
git -C "$pages" push --quiet origin gh-pages
echo "published $commit"
