#!/bin/sh
# Build from a minimal, private context. No workspace files or credentials.
set -eu
umask 077
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
test "$(podman info --format '{{.Host.Security.Rootless}}')" = true || { echo "Rootless Podman required" >&2; exit 1; }
case "$(podman info --format '{{.Host.Arch}}')" in
    arm64) arch=aarch64;;
    amd64) arch=x86_64;;
    *) echo "Unsupported platform" >&2; exit 1;;
esac
ctx=$(mktemp -d)
trap 'rm -rf -- "$ctx"' EXIT
cp "$here/Containerfile" "$here/MayakDriver.java" "$here/desktop.py" "$ctx/"
cd "$ctx"
fetch() {
    curl -fsSL --proto '=https' --proto-redir '=https' --retry 3 -o "${1##*/}" "$1"
}
fetch "https://dbeaver.io/files/26.3.0/dbeaver-ce-26.3.0-linux-$arch.tar.gz"
fetch "https://repo.maven.apache.org/maven2/org/postgresql/postgresql/42.7.7/postgresql-42.7.7.jar"
fetch "https://repo.maven.apache.org/maven2/com/mysql/mysql-connector-j/8.4.0/mysql-connector-j-8.4.0.jar"
podman build --layers --iidfile "$ctx/id" -t localhost/mayak-dbeaver:26.3.0 .
cat "$ctx/id"
echo
