#!/usr/bin/env bash
set -euo pipefail

tag=${GITHUB_REF_NAME:?}
repo=${GITHUB_REPOSITORY:?}
[[ "$tag" =~ ^v0\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]
sha=$(git rev-parse HEAD)
test "$sha" = "$(git rev-parse "refs/tags/$tag^{commit}")"
test "$sha" = "$(git rev-parse "$GITHUB_SHA^{commit}")"
git merge-base --is-ancestor "$sha" refs/remotes/origin/main
checked=$(gh run list -R "$repo" --workflow ci.yml --branch main --event push \
  --commit "$sha" --status success --limit 1 --json headSha --jq '.[0].headSha')
test "$checked" = "$sha"

tag_object=$(git rev-parse "refs/tags/$tag")
verify_tag() {
  test "$tag_object" = "$(gh api "repos/$repo/git/ref/tags/$tag" --jq .object.sha)"
}

out=$(mktemp -d)
archive="msibuild-$tag.tar.gz"
git archive --format=tar --prefix="msibuild-$tag/" "$sha" | gzip -n > "$out/$archive"
tar -tzf "$out/$archive" > "$out/files"
grep -Fx "msibuild-$tag/go.mod" "$out/files"
grep -Fx "msibuild-$tag/msibuild.go" "$out/files"
cd "$out"
printf '%s\n' "$sha" > commit.txt
sha256sum "$archive" commit.txt > checksums.txt
sha256sum --strict -c checksums.txt

verify_tag
if ! gh release view "$tag" -R "$repo" >/dev/null 2>&1; then
  gh release create "$tag" -R "$repo" --verify-tag --draft --generate-notes \
    --title "msibuild $tag" \
    --notes "Go-библиотека для сборки и проверки MSI x64 на Windows. Установка через go get github.com/endless-net/msibuild@$tag. Исходный commit $sha." \
    "$archive" commit.txt checksums.txt
fi
gh release view "$tag" -R "$repo" --json assets,isDraft > release.json
test "$(jq '.assets | length' release.json)" -eq 3
for file in "$archive" commit.txt checksums.txt; do
  expected="sha256:$(sha256sum "$file" | cut -d' ' -f1)"
  actual=$(jq -r --arg file "$file" '.assets[] | select(.name==$file) | .digest' release.json)
  test "$actual" = "$expected"
done
verify_tag
if jq -e .isDraft release.json >/dev/null; then
  gh release edit "$tag" -R "$repo" --draft=false --latest
fi
