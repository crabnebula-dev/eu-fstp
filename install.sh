#!/bin/sh
# Install the most recent FSTP release on this host, from an account
# with sudo:
#
#   curl -fsSL -o install.sh https://raw.githubusercontent.com/crabnebula-dev/eu-fstp/refs/heads/main/install.sh && sudo sh install.sh
#
# or a named release:
#
#   curl -fsSL -o install.sh .../install.sh && sudo sh install.sh v0.2.0-pilot.3
#
# Save it to a file first: piped into sh, a failed download still exits 0.
#
# It downloads the tarball and SHA256SUMS, checks the tarball, and runs
# the release's own `fstp-admin upgrade` on it (docs/guide/upgrades.md).
#
# Releases come from the repository with the id 1432522352, since a
# renamed or deleted repository's name can pass to someone else. For a
# fork, set FSTP_REPOSITORY_ID=<id>, or FSTP_REPOSITORY=<owner>/<name>,
# after sudo, since sudo drops the caller's environment.
# FSTP_GITHUB_API and FSTP_GITHUB replace https://api.github.com and
# https://github.com, and are trusted as given.
#
# The shell parses the final braced call before it starts installation.

set -eu

REPOSITORY_ID="${FSTP_REPOSITORY_ID:-}"
REPOSITORY="${FSTP_REPOSITORY:-}"
GITHUB_API="${FSTP_GITHUB_API:-https://api.github.com}"
GITHUB="${FSTP_GITHUB:-https://github.com}"

main() {
	if [ "$(id -u)" != 0 ]; then
		echo "Run this as root, for example with: sudo sh install.sh" >&2
		exit 1
	fi
	if [ "$(uname -s)-$(uname -m)" != Linux-x86_64 ]; then
		echo "FSTP releases are built for Linux on x86_64 only." >&2
		exit 1
	fi
	for tool in curl sha256sum tar awk grep; do
		command -v "$tool" > /dev/null || {
			echo "This needs $tool." >&2
			exit 1
		}
	done
	if [ -n "$REPOSITORY" ] && [ -n "$REPOSITORY_ID" ]; then
		echo "Set FSTP_REPOSITORY or FSTP_REPOSITORY_ID, not both." >&2
		exit 1
	fi
	if [ -n "$REPOSITORY" ]; then
		# A name the admin sets is used as written.
		if ! is_name "$REPOSITORY"; then
			echo "Not a repository name: $REPOSITORY" >&2
			exit 1
		fi
		API="$GITHUB_API/repos/$REPOSITORY"
		repository="$REPOSITORY"
	else
		# An id, the default one included, gives the current name.
		REPOSITORY_ID="${REPOSITORY_ID:-1432522352}"
		if ! printf '%s\n' "$REPOSITORY_ID" | grep -Eqx '[1-9][0-9]{0,15}'; then
			echo "Not a repository id: $REPOSITORY_ID" >&2
			exit 1
		fi
		API="$GITHUB_API/repositories/$REPOSITORY_ID"
		repository="$(repository_name)"
		if ! is_name "$repository"; then
			echo "Could not find repository $REPOSITORY_ID on GitHub." >&2
			exit 1
		fi
	fi

	version="${1:-}"
	if [ -z "$version" ]; then
		version="$(newest)"
		if [ -z "$version" ]; then
			echo "Could not find a published release of $repository on GitHub." >&2
			exit 1
		fi
	fi
	# The grammar of fstp_admin::upgrade::Version.
	if ! printf '%s\n' "$version" |
		grep -Eqx 'v[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?' ||
		[ "${#version}" -gt 64 ]; then
		echo "Not a release version: $version" >&2
		exit 1
	fi

	name="fstp-$version-x86_64-linux.tar.gz"
	base="$GITHUB/$repository/releases/download/$version"

	dir="$(mktemp -d)"
	trap 'rm -rf "$dir"' EXIT INT TERM
	cd "$dir"

	echo "Downloading FSTP $version from $GITHUB/$repository"
	fetch "$base/SHA256SUMS" SHA256SUMS
	fetch "$base/$name" "$name"

	# Exactly one line must name the tarball, as fstp-admin requires.
	sum="$(awk -v n="$name" '$2 == n || $2 == "*" n { c++; s = $1 } END { if (c == 1) print s }' SHA256SUMS)"
	if ! printf '%s\n' "$sum" | grep -Eqx '[0-9a-f]{64}'; then
		echo "SHA256SUMS has no line for $name." >&2
		exit 1
	fi
	echo "$sum  $name" | sha256sum -c --quiet - || {
		echo "The tarball does not match SHA256SUMS. Nothing was installed." >&2
		exit 1
	}

	# `upgrade` checks and unpacks the whole tarball again as root.
	tar -xzf "$name" "fstp-$version/bin/fstp-admin"
	"./fstp-$version/bin/fstp-admin" upgrade "$dir/$name" --sha256 "$sum"
}

# The current owner/name of the repository, taken only from GitHub's
# answer about that id: the first "id" must be the id, and the first
# "full_name" is the repository's own (an owner has no full_name).
repository_name() {
	answer="$(fetch "$API" -)" || return 0
	got="$(printf '%s\n' "$answer" | first_id_of)" || return 0
	[ "$got" = "$REPOSITORY_ID" ] || return 0
	printf '%s\n' "$answer" | grep -Eo '"full_name": *"[^"]*"' | head -n 1 | awk -F'"' '{ print $4 }'
}

# The first "id" in a REST API answer about a repository: the
# repository's own, as the answer starts with it. Empty when none.
first_id_of() {
	grep -Eo '"id": *[0-9]+' | head -n 1 | grep -Eo '[1-9][0-9]*$'
}

# Whether $1 is owner/name, safe in a URL path: no part empty or starting
# with a dot.
is_name() {
	printf '%s\n' "$1" |
		grep -Eqx '[A-Za-z0-9_-][A-Za-z0-9._-]{0,99}/[A-Za-z0-9_-][A-Za-z0-9._-]{0,99}'
}

# The first visible release in the API response, including pre-releases.
newest() {
	fetch "$API/releases?per_page=1" - |
		grep -Eo '"tag_name": *"[^"]*"' | head -n 1 | awk -F'"' '{ print $4 }'
}

# HTTPS only, unless a URL set above says http.
fetch() {
	case "$GITHUB_API $GITHUB" in
	*http://*) proto='=http,https' ;;
	*) proto='=https' ;;
	esac
	curl -fsSL --proto "$proto" --proto-redir "$proto" --tlsv1.2 \
		--connect-timeout 30 --max-time 900 -o "$2" "$1"
}

{ main "$@"; }
