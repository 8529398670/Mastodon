#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
Remote="git@github-8529398670:8529398670/Mastodon.git"
export GIT_SSH_COMMAND="ssh -o IdentitiesOnly=yes"
[ -d .git ] || git init -b master
git config user.name "8529398670"
git config user.email "banjo.kazooie.2955@gmail.com"
git remote add origin "$Remote" 2>/dev/null || git remote set-url origin "$Remote"
git add .
if git diff --cached --quiet; then
	echo "Nothing new to commit, pushing what is already here"
else
	Last=$( { git log --pretty=%s 2>/dev/null || true; git tag -l 'v1.0.*' | sed 's/^v1\.0\.//'; } \
		| { grep -E '^[0-9]+$' || true; } | sort -n | tail -1 )
	Next=$((10#${Last:-0} + 1))
	git commit -m "${1:-$Next}"
	git tag "v1.0.$Next"
fi

# Build the image here and send it to the deployment computer before the push,
# so its autodeploy finds it ready. A failure stops the push.
if ! docker/ship.sh; then
	echo "Not pushed. Fix the problem above and run this again." >&2
	exit 1
fi

git push --atomic --tags origin master