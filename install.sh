#!/bin/sh
# Installs the latest hostroute release, or upgrades an installed one to it:
#
#   curl -fsSL https://raw.githubusercontent.com/hurelhuyag/hostroute/master/install.sh | sudo sh
#
# Picks the .deb (apt) or .rpm (dnf, yum) for this machine, checks it against the release's SHA256SUMS, and installs
# it with the package manager, which pulls in its dependencies. The service is not started on a first install (it
# takes ports 80 and 443); an upgrade restarts a running one. HOSTROUTE_VERSION=X.Y.Z installs that release instead.
set -eu
repo=https://github.com/hurelhuyag/hostroute

fail() {
    echo "hostroute install: $*" >&2
    exit 1
}

[ "$(id -u)" = 0 ] || fail "run as root: curl -fsSL ... | sudo sh"
command -v curl > /dev/null || fail "curl is needed"
case $(uname -m) in
x86_64) deb=amd64 rpm=x86_64 ;;
aarch64 | arm64) deb=arm64 rpm=aarch64 ;;
*) fail "no package for $(uname -m) (x86_64 and aarch64 only)" ;;
esac

# The latest release, from where GitHub redirects /releases/latest (no API call, so no API rate limit).
version=${HOSTROUTE_VERSION:-$(curl -fsSI "$repo/releases/latest" | sed -n 's|^[Ll]ocation: .*/tag/v\([^[:space:]]*\).*|\1|p')}
[ -n "$version" ] || fail "cannot find the latest release at $repo/releases"

if command -v apt-get > /dev/null; then
    file=hostroute_${version}_$deb.deb
elif command -v dnf > /dev/null || command -v yum > /dev/null; then
    file=hostroute-$version-1.$rpm.rpm
else
    fail "needs apt (Debian, Ubuntu) or dnf/yum (RHEL, Rocky, Alma, Fedora); for others see $repo#installing"
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
echo "hostroute install: downloading $file"
curl -fsSLO "$repo/releases/download/v$version/$file" || fail "cannot download $file"
curl -fsSLO "$repo/releases/download/v$version/SHA256SUMS" || fail "cannot download SHA256SUMS"
grep "  $file\$" SHA256SUMS | sha256sum -c - > /dev/null 2>&1 || fail "$file does not match the release's SHA256SUMS"

if command -v apt-get > /dev/null; then
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "./$file"
elif command -v dnf > /dev/null; then
    dnf install -y -q "./$file"
else
    yum install -y -q "./$file"
fi
echo "hostroute install: hostroute $version is installed"
