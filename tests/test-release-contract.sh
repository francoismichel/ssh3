#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
    echo "usage: $0 <release-directory>" >&2
    exit 2
fi

release_dir=$1
manifest="$release_dir/cmxsafe-component.json"

jq -e '
  .schema_version == 1 and
  .component == "ssh3-cmxsafe" and
  (.capabilities | index("cmxsafe-uid-helper-protocol-v2")) != null and
  (.capabilities | index("udp-forwarding")) != null and
  (.capabilities | index("ipv6-multicast-kernel-fanout-v1")) != null and
  (.capabilities | index("ipv6-multicast-pinned-endpoint-interface-v1")) != null and
  (.runtime_dependencies | length) == 1 and
  (.runtime_dependencies[0].component == "ssh3-uid-helper") and
  (.runtime_dependencies[0].protocol_version == 2) and
  (.runtime_dependencies[0].required_capabilities |
    index("ipv6-multicast-connect-join-v1")) != null and
  (.runtime_dependencies[0].required_capabilities |
    index("ipv6-multicast-pinned-interface-v1")) != null and
  (.runtime_dependencies[0].required_for |
    index("authorized-ipv6-multicast-kernel-fanout")) != null and
  (.artifacts | length) == 2 and
  (.artifacts | map(.arch) | sort) == ["amd64", "arm64"]
' "$manifest" >/dev/null

for archive in "$release_dir"/ssh3-cmxsafe_*_linux_*.tar.gz; do
    members=$(tar -tzf "$archive")
    printf '%s\n' "$members" | grep -Eq '/ssh3$'
    printf '%s\n' "$members" | grep -Eq '/ssh3-server$'
    printf '%s\n' "$members" | grep -Eq '/ssh3-cmxsafe-cert$'
done

(cd "$release_dir" && sha256sum --check SHA256SUMS)
echo 'release contract checks passed'
