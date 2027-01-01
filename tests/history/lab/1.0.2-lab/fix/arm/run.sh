[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
. ./bin/env
name=$1
python3 -B conf/generate.py "$@"
python3 -B source.py "$name"
d=$vms/$name
e=$art/$name
truncate -s 32M "$d/media.raw"; truncate -s 96M "$d/evidence.raw"
mkfs.ext4 -Fq -L ARMCASE -d "$d/media" "$d/media.raw"
mkfs.ext4 -Fq -L ARMRECORD "$d/evidence.raw"
bash bin/boot-case "$name" 1100 "$5"
mkdir "$e/guest"
debugfs -R "rdump / $e/guest" "$d/evidence.raw" >"$e/export.log" 2>&1
grep 'ARM_CASE EXIT' "$e/console.log"
tail -n 5 "$e/guest/progress.log"
