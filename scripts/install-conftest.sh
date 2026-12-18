#!/usr/bin/env bash
# Download a Conftest release, verify its SHA-256 and install it into $1.
#
# The checksums for the default version are pinned below, so a tampered
# release asset or checksums file is caught. For any other version the
# script falls back to the checksums.txt published with that release, which
# only protects against corrupted downloads; pin your own hashes if that
# matters to you.
set -euo pipefail

install_dir="${1:?usage: install-conftest.sh <install-dir>}"
version="${CONFTEST_VERSION:-0.71.1}"
default_version="0.71.1"

case "$(uname -s)" in
  Linux) os="Linux" ;;
  Darwin) os="Darwin" ;;
  *) echo "unsupported OS: $(uname -s)" >&2; exit 1 ;;
esac
case "$(uname -m)" in
  x86_64 | amd64) arch="x86_64" ;;
  aarch64 | arm64) arch="arm64" ;;
  *) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac

asset="conftest_${version}_${os}_${arch}.tar.gz"
base_url="https://github.com/open-policy-agent/conftest/releases/download/v${version}"

pinned_sha() {
  case "$1" in
    conftest_0.71.1_Linux_x86_64.tar.gz) echo "c3f6b2a753bd56e377a1e51a95ae3e057f926f2e9139f7d5b5dfbbaf810f7985" ;;
    conftest_0.71.1_Linux_arm64.tar.gz) echo "218c682e110ae7e826dc14a746a6f9b43eb782643dbe730b771fd305634e3f47" ;;
    conftest_0.71.1_Darwin_x86_64.tar.gz) echo "a309853b5763c18486768157442d440248ee683b20a2aa1f6b28214e818bd780" ;;
    conftest_0.71.1_Darwin_arm64.tar.gz) echo "e1cc50d2590b6c5e3da6912666a71264bae82d60bdd62d7ae2b99971ccc8eedd" ;;
    *) echo "" ;;
  esac
}

if [[ -x "${install_dir}/conftest" ]] && "${install_dir}/conftest" --version 2>/dev/null | grep -q "${version}"; then
  echo "conftest ${version} already installed in ${install_dir}"
  exit 0
fi

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

curl --fail --silent --show-error --location --retry 3 --output "${work}/${asset}" "${base_url}/${asset}"

expected="$(pinned_sha "${asset}")"
if [[ -z "${expected}" ]]; then
  if [[ "${version}" == "${default_version}" ]]; then
    echo "no pinned checksum for ${asset}" >&2
    exit 1
  fi
  echo "warning: no pinned checksum for ${asset}; using the release's checksums.txt" >&2
  curl --fail --silent --show-error --location --retry 3 --output "${work}/checksums.txt" "${base_url}/checksums.txt"
  expected="$(awk -v name="${asset}" '$2 == name { print $1 }' "${work}/checksums.txt")"
fi

if command -v sha256sum >/dev/null 2>&1; then
  actual="$(sha256sum "${work}/${asset}" | awk '{ print $1 }')"
else
  actual="$(shasum -a 256 "${work}/${asset}" | awk '{ print $1 }')"
fi

if [[ -z "${expected}" || "${actual}" != "${expected}" ]]; then
  echo "checksum mismatch for ${asset}: expected '${expected}', got '${actual}'" >&2
  exit 1
fi

mkdir -p "${install_dir}"
tar -xzf "${work}/${asset}" -C "${work}" conftest
install -m 0755 "${work}/conftest" "${install_dir}/conftest"
"${install_dir}/conftest" --version
