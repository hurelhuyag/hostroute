#!/bin/sh
# install_test.sh: runs install.sh the way the README tells users to, on clean Debian-family (apt) and RHEL-family
# (dnf) systems, against the published releases. Each case in a fresh container:
#   fresh     nothing installed: the latest release gets installed
#   upgrade   the release before it installed: upgraded to the latest
#   tampered  the release's SHA256SUMS does not match the download: refused, nothing installed
# Needs Docker and network access. DEB_IMAGE and RPM_IMAGE pick the systems (default: the oldest supported).
set -eu
cd "$(dirname "$0")/.."
deb_image=${DEB_IMAGE:-ubuntu:20.04}
rpm_image=${RPM_IMAGE:-rockylinux:8}
latest=$(curl -fsSI https://github.com/hurelhuyag/hostroute/releases/latest | sed -n 's|^[Ll]ocation: .*/tag/v\([^[:space:]]*\).*|\1|p')
older=$(curl -fsS 'https://api.github.com/repos/hurelhuyag/hostroute/releases?per_page=20' | python3 -c '
import json, sys
tags = [r["tag_name"][1:] for r in json.load(sys.stdin) if not r["draft"] and not r["prerelease"]]
print(tags[1])')
echo "latest release $latest; the upgrade starts from $older"

# Runs inside the container. $installed prints the installed version (empty if none).
inner='
case $case in
upgrade)
    HOSTROUTE_VERSION=$older sh /work/install.sh > /dev/null 2>&1
    [ "$(eval "$installed")" = "$older" ] || { echo "setup failed: $older not installed"; exit 0; }
    ;;
tampered)
    # Every download goes through this curl: it replaces the checksums with those of other contents.
    printf "%s\n" "#!/bin/sh" "/usr/bin/curl \"\$@\" || exit" \
        "[ ! -e SHA256SUMS ] || sed -i \"s/^[0-9a-f]\\{64\\}/$(printf x | sha256sum | cut -c1-64)/\" SHA256SUMS" \
        > /usr/local/bin/curl
    chmod 755 /usr/local/bin/curl
    ;;
esac
if sh /work/install.sh > /tmp/out 2>&1; then status=ok; else status=refused; fi
echo "$status $(eval "$installed")"
tail -1 /tmp/out >&2
'
FAILED=0
check() { # IMAGE PREPARE INSTALLED CASE EXPECTED
    got=$(docker run --rm -e case="$4" -e older="$older" -e installed="$3" -v "$PWD:/work:ro" "$1" \
        sh -euc "$2 > /dev/null 2>&1; $inner" 2> /tmp/install_test.err | tail -1)
    if [ "$got" = "$5" ]; then
        echo "PASS  $1, $4: $got"
    else
        echo "FAIL  $1, $4: expected [$5] got [$got]"
        sed 's/^/        /' /tmp/install_test.err
        FAILED=1
    fi
}
deb_prepare='apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl ca-certificates'
deb_installed='dpkg-query -W -f="\${Version}" hostroute 2> /dev/null || true'
rpm_installed='rpm -q --qf "%{VERSION}" hostroute 2> /dev/null | grep -v "not installed" || true'
for c in "fresh ok $latest" "upgrade ok $latest" "tampered refused "; do
    set -- $c
    check "$deb_image" "$deb_prepare" "$deb_installed" "$1" "$2 ${3:-}"
    check "$rpm_image" "true" "$rpm_installed" "$1" "$2 ${3:-}"
done
exit $FAILED
