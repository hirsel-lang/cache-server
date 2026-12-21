#!/bin/sh
set -eu
hirsel build . --locked ${PACKAGE_STORE:+--package-store "$PACKAGE_STORE"} --set build.root_limit=1073741824 -o "${1:-cache-server}" \
  --dir ./config --grant Clock --grant Random --grant Tasks \
  --grant Stderr --grant Process \
  --grant 'Net=Listen 127.0.0.1/32 8448-8448;Resolve s3.example.org;Connect 0.0.0.0/0 443-443 public;Tls s3.example.org 443-443 System' \
  --grant 'Secret:tls_key=file:secrets/tls.key tls_serve' \
  --grant 'Secret:object_key=file:secrets/object.key kdf' \
  --grant 'Secret:read_token=file:secrets/read.token mac' \
  --grant 'Secret:write_token=file:secrets/write.token mac'
