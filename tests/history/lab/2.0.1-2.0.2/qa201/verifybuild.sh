#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
source ./env
mkdir checks/old-key
cp old/proxy-guard-local.pem checks/old-key/
for a in x86_64 aarch64_generic aarch64_cortex-a53 aarch64_cortex-a72 aarch64_cortex-a76;do
 for i in $(seq 1 300);do if test -s build/out/25-$a/result.json && test -s build/out/24-$a/result.json; then break;fi; sleep 8; done
 (
 set -ex
 cmp build/out/24-$a/*.ipk candidate/*_${a}.ipk
 python3 -B src/tools/test_sdk_staging.py --packages candidate --arch "$a" --native build/out/24-$a/native
 python3 -B src/tools/test_apk_artifacts.py --arch "$a" --apk-tool "$PWD/build/sdk-25-x86_64/staging_dir/host/bin/apk" --apks "$PWD/candidate" --native "$PWD/build/out/25-$a/native" --keys-dir "$PWD/checks/old-key" --ipks "$PWD/candidate"
 ) > logs/sdk-$a 2>&1
 echo "$a $?" >>logs/sdk.tsv
done
