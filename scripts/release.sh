#!/bin/sh
# Builds a release of Kikkuroku from the checked-out commit and publishes it: the checks, the
# gate, static binaries, the image and the Helm chart (to ghcr.io/kikkuroku, or
# RELEASE_REGISTRY), the OpenAPI documents and JSON Schemas, checksums, the tag and the GitHub
# release. The steps around it: docs/releasing.md.
#
#   scripts/release.sh --dry-run 0.1.0     # builds into dist/release/, publishes nothing
#   scripts/release.sh 0.1.0
set -eu
repo="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo"

fail() {
	echo "release: $*" >&2
	exit 1
}

dry_run=false
if [ "${1:-}" = --dry-run ]; then
	dry_run=true
	shift
fi
version="${1:-}"
echo "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' ||
	fail "usage: scripts/release.sh [--dry-run] MAJOR.MINOR.PATCH"
tag="v$version"
published="ghcr.io/kikkuroku"
registry="${RELEASE_REGISTRY:-$published}"
chart="deploy/helm/kikkuroku"
out="$repo/dist/release"
work="$out/work"

# What only a published release needs is reported in a dry run instead of enforced.
expect() {
	if $dry_run; then
		echo "release: (dry run) $*" >&2
	else
		fail "$*"
	fi
}

# Codes and tokens expire in tests the machine sleeps through (docs/testing.md, "Long runs").
awake() {
	if command -v systemd-inhibit >/dev/null; then
		systemd-inhibit --what=sleep:idle --who=kikkuroku-release --why="release tests" "$@"
	else
		"$@"
	fi
}

echo "== checks"
for tool in cargo docker helm jq sha256sum; do
	command -v "$tool" >/dev/null || fail "$tool is missing"
done
cargo deny --version >/dev/null 2>&1 || fail "cargo-deny is missing"
$dry_run || command -v gh >/dev/null || fail "gh is missing"
if [ "$(docker buildx inspect | sed -n 's/^Driver: *//p')" = docker ]; then
	fail "the buildx builder cannot build both architectures; docs/releasing.md"
fi
escaped="$(echo "$version" | sed 's/\./\\./g')"
[ "$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)" = "$version" ] ||
	fail "the workspace version in Cargo.toml is not $version"
[ "$(sed -n 's/^appVersion: "\(.*\)"$/\1/p' "$chart/Chart.yaml")" = "$version" ] ||
	fail "the appVersion in $chart/Chart.yaml is not $version"
grep -Eq "^## $escaped - [0-9]{4}-[0-9]{2}-[0-9]{2}$" CHANGELOG.md ||
	fail "CHANGELOG.md has no section '## $version - YYYY-MM-DD'"
git fetch --quiet --tags origin
[ "$(git rev-parse --abbrev-ref HEAD)" = main ] || expect "not on main"
[ -z "$(git status --porcelain --untracked-files=no)" ] ||
	expect "the working tree has changes, which the release leaves out"
[ "$(git rev-parse HEAD)" = "$(git rev-parse origin/main)" ] || expect "main is not origin/main"
if git rev-parse --quiet --verify "refs/tags/$tag" >/dev/null; then
	expect "$tag exists already"
fi
case "$(uname -m)" in
x86_64) host=amd64 ;;
aarch64 | arm64) host=arm64 ;;
*) fail "no release binary runs on $(uname -m)" ;;
esac
commit="$(git rev-parse HEAD)"
chart_version="$(sed -n 's/^version: //p' "$chart/Chart.yaml")"
epoch="$(git log -1 --format=%ct "$commit")"

echo "== gate"
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --package kc-server --all-targets --no-default-features -- -D warnings
cargo deny check
awake cargo test --workspace --all-features

rm -rf "$out"
mkdir -p "$work"

# Everything is built from the commit itself, never from the working tree.
build() {
	git archive --format=tar "$commit" | docker buildx build --file deploy/docker/Dockerfile \
		--build-arg VERSION="$version" --build-arg REVISION="$commit" \
		--build-arg JOBS="${CARGO_BUILD_JOBS:-}" "$@" -
}

for arch in amd64 arm64; do
	echo "== kc-server for linux/$arch"
	name="kc-server-$version-linux-$arch"
	build --target binary --platform "linux/$arch" --output "type=local,dest=$work/$name"
	git archive --format=tar "$commit" LICENSE NOTICE README.md CHANGELOG.md | tar -x -C "$work/$name"
	tar -C "$work" --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$epoch" \
		--mode=u+rwX,go+rX,go-w -cf - "$name" | gzip -n >"$out/$name.tar.gz"
done

echo "== documents"
server="$work/kc-server-$version-linux-$host/kc-server"
document() {
	(cd "$work" && env -i "$server" "$@")
}
document openapi admin >"$out/openapi-admin-v1.json"
document openapi account >"$out/openapi-account-v1.json"
document config-schema >"$out/config-schema.json"
document schema >"$out/realm-document-schema.json"

echo "== chart"
git archive --format=tar "$commit" "$chart" | tar -x -C "$work"
if [ "$registry" != "$published" ]; then
	values="$work/$chart/values.yaml"
	sed -i "s|^  repository: $published/kikkuroku\$|  repository: $registry/kikkuroku|" "$values"
	grep -q "^  repository: $registry/kikkuroku\$" "$values" ||
		fail "$chart/values.yaml has no image repository $published/kikkuroku to replace"
fi
helm lint --quiet "$work/$chart"
helm package --destination "$out" "$work/$chart"

(cd "$out" && sha256sum -- *.tar.gz *.tgz *.json >SHA256SUMS)

# The version's changelog section; GitHub keeps the line breaks of release notes, so wrapped
# lines are joined.
git show "$commit:CHANGELOG.md" |
	awk -v heading="## $version - " 'index($0, heading) == 1 { found = 1; next }
		found && /^## / { exit }
		found' |
	awk 'function flush() { if (pending != "") print pending; pending = "" }
		/^ *```/ { flush(); print; fenced = !fenced; next }
		fenced || /^$/ { flush(); print; next }
		/^ *(#+|[-*|]|[0-9]+\.) / { flush(); pending = $0; next }
		{ sub(/^ +/, ""); pending = pending == "" ? $0 : pending " " $0 }
		END { flush() }' >"$out/notes.md"

image="$registry/kikkuroku:$version"
echo "== image $image"
if $dry_run; then output=type=cacheonly; else output=type=image,push=true; fi
build --platform linux/amd64,linux/arm64 --sbom=true --provenance=mode=max \
	--tag "$image" --metadata-file "$work/image.json" --output "$output"

if $dry_run; then
	rm -rf "$work"
	echo "== dry run done: $commit built into dist/release/, nothing tagged or published"
	exit 0
fi

echo "== chart oci://$registry/charts/kikkuroku"
helm push "$out/kikkuroku-$chart_version.tgz" "oci://$registry/charts"
digest="$(jq -r '."containerimage.digest"' "$work/image.json")"
printf '\n### Image and chart\n\n- `%s@%s`\n- `helm install kikkuroku oci://%s/charts/kikkuroku --version %s`\n' \
	"$image" "$digest" "$registry" "$chart_version" >>"$out/notes.md"

echo "== $tag"
# Links into the repository point at the tag's files, as the notes live outside it.
url="$(gh repo view --json url --jq .url)"
sed -i "s|](\([^):#][^):]*\))|]($url/blob/$tag/\1)|g" "$out/notes.md"
git tag --annotate --message "Kikkuroku $version" "$tag" "$commit"
git push --quiet origin "$tag"
gh release create "$tag" --verify-tag --title "Kikkuroku $version" --notes-file "$out/notes.md" \
	"$out"/*.tar.gz "$out"/*.tgz "$out"/*.json "$out/SHA256SUMS"
rm -rf "$work"
echo "== released $tag"
