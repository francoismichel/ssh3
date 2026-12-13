#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 3 ]]; then
    printf 'usage: %s <version> <source-commit> <output-dir>\n' "$0" >&2
    exit 2
fi

version="$1"
source_commit="$2"
output_dir="$3"

if [[ ! "$version" =~ ^[0-9A-Za-z][0-9A-Za-z._+-]*$ ]]; then
    printf 'invalid release version: %s\n' "$version" >&2
    exit 2
fi
if [[ ! "$source_commit" =~ ^[0-9a-f]{40}$ ]]; then
    printf 'source commit must be a full lowercase Git SHA-1\n' >&2
    exit 2
fi

for tool in go git jq sha256sum tar gzip; do
    command -v "$tool" >/dev/null 2>&1 || {
        printf 'required tool not found: %s\n' "$tool" >&2
        exit 2
    }
done

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
actual_commit="$(git -C "$repo_root" rev-parse HEAD)"
if [[ "$actual_commit" != "$source_commit" ]]; then
    printf 'source commit %s does not match checked-out commit %s\n' "$source_commit" "$actual_commit" >&2
    exit 2
fi

mkdir -p "$output_dir"
output_dir="$(cd "$output_dir" && pwd)"
work_dir="$(mktemp -d -t ssh3-cmxsafe-release.XXXXXXXX)"
trap 'rm -rf -- "$work_dir"' EXIT
stage_dir="$work_dir/stage"
publish_dir="$work_dir/publish"
mkdir -p "$stage_dir" "$publish_dir"

source_date_epoch="$(git -C "$repo_root" show -s --format=%ct "$source_commit")"
export SOURCE_DATE_EPOCH="$source_date_epoch"

for arch in amd64 arm64; do
    stage="$stage_dir/ssh3-cmxsafe_${version}_linux_${arch}"
    mkdir -p "$stage"

    (
        cd "$repo_root"
        CGO_ENABLED=0 GOOS=linux GOARCH="$arch" \
            go build -trimpath -buildvcs=true -tags disable_password_auth \
            -ldflags='-buildid= -s -w' -o "$stage/ssh3" ./cmd/ssh3
        CGO_ENABLED=0 GOOS=linux GOARCH="$arch" \
            go build -trimpath -buildvcs=true -tags disable_password_auth \
            -ldflags='-buildid= -s -w' -o "$stage/ssh3-server" ./cmd/ssh3-server
        CGO_ENABLED=0 GOOS=linux GOARCH="$arch" \
            go build -trimpath -buildvcs=true -tags disable_password_auth \
            -ldflags='-buildid= -s -w' -o "$stage/ssh3-cmxsafe-cert" ./cmd/ssh3-cmxsafe-cert
    )

    install -m 0644 "$repo_root/README.md" "$stage/README.md"
    install -m 0644 "$repo_root/LICENSE" "$stage/LICENSE"
    install -m 0644 "$repo_root/NOTICE.cmxsafe" "$stage/NOTICE.cmxsafe"
done

artifacts_json='[]'
for arch in amd64 arm64; do
    stage="$stage_dir/ssh3-cmxsafe_${version}_linux_${arch}"
    artifact_name="ssh3-cmxsafe_${version}_linux_${arch}.tar.gz"
    tar --sort=name --mtime="@$source_date_epoch" --owner=0 --group=0 --numeric-owner \
        -C "$stage_dir" -cf - "$(basename "$stage")" | gzip -n > "$publish_dir/$artifact_name"
    artifact_sha256="$(sha256sum "$publish_dir/$artifact_name" | awk '{print $1}')"
    artifacts_json="$(jq -c \
        --arg name "$artifact_name" \
        --arg arch "$arch" \
        --arg sha256 "$artifact_sha256" \
        '. + [{name:$name, os:"linux", arch:$arch, sha256:$sha256}]' \
        <<<"$artifacts_json")"
done

go_version="$(go env GOVERSION)"
jq -n \
    --arg version "$version" \
    --arg commit "$source_commit" \
    --arg go_version "$go_version" \
    --argjson artifacts "$artifacts_json" \
    '{
      schema_version: 1,
      component: "ssh3-cmxsafe",
      release_version: $version,
      source: {
        repository: "https://github.com/lrdlvtz-dev/ssh3-cmxsafe",
        commit: $commit
      },
      build: {
        go_version: $go_version,
        source_date_epoch: env.SOURCE_DATE_EPOCH,
        password_authentication: false
      },
      protocol: {
        name: "SSH3",
        version: "3.0_alpha-00",
        status: "experimental"
      },
      capabilities: [
        "cmxsafe-direct-gateway-trust-v1",
        "cmxsafe-active-next-certificate-rotation",
        "cmxsafe-long-lived-gateway-certificate-v1",
        "cmxsafe-authorized-identity-restrictions-v1",
        "cmxsafe-session-bound-pubkey-auth-v1",
        "cmxsafe-uid-helper-protocol-v2",
        "ipv6-multicast-kernel-fanout-v1",
        "ipv6-multicast-pinned-endpoint-interface-v1",
        "tcp-forwarding",
        "udp-forwarding"
      ],
      runtime_dependencies: [{
        component: "ssh3-uid-helper",
        protocol_version: 2,
        required_capabilities: [
          "ipv6-multicast-connect-join-v1",
          "ipv6-multicast-pinned-interface-v1"
        ],
        required_for: [
          "identity-scoped-tcp-udp-forwarding",
          "authorized-ipv6-multicast-kernel-fanout"
        ]
      }],
      artifacts: $artifacts
    }' > "$publish_dir/cmxsafe-component.json"

(
    cd "$publish_dir"
    sha256sum ./*.tar.gz cmxsafe-component.json > SHA256SUMS
)

# Keep the repository untouched until every architecture and release metadata
# has been built. In particular, an in-repository output directory must not
# make later binaries report vcs.modified=true.
for artifact in "$publish_dir"/*; do
    install -m 0644 "$artifact" "$output_dir/$(basename "$artifact")"
done
