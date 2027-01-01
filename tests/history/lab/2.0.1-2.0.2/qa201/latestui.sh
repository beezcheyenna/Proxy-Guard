#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
source ./env
while read -r d id fw mode; do
 export GROUP7=$id
 python3 -Bu scripts/$d/runner.py "$fw" $mode > logs/$id.log 2>&1
 echo "$(date -u) $id $?" 
done <<'LIST'
newwizard real-keep ow25 pwxr ui-live keep zh-CN 1240
newwizard real-cancel ow25 pwxr ui-live cancel zh-CN 390
newwizard real-close ow25 pwxr ui-live close zh-CN 390
current latest-grid-ow25 ow25 none ui-grid zh-CN fa-IR ru-RU ja-JP en-US
current latest-grid-is25 is25 none ui-grid zh-CN fa-IR ru-RU ja-JP en-US
LIST
