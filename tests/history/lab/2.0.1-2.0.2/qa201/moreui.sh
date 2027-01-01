#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
source ./env
while read -r d id fw mode;do
 export GROUP7=$id
 python3 -Bu scripts/$d/runner.py "$fw" none $mode > logs/$id.log 2>&1
 echo "$(date -u) $id $?" 
done <<'LIST'
dialog dialog-is24 is24 ui-guide6
current latest-grid-ow24 ow24 ui-grid zh-CN fa-IR ru-RU ja-JP en-US
current latest-grid-im24 im24 ui-grid zh-CN fa-IR ru-RU ja-JP en-US
current latest-grid-im25 im25 ui-grid zh-CN fa-IR ru-RU ja-JP en-US
LIST
