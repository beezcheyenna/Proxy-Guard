[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -e
python3 inject.py "$1"
sed -i "s/function openPage(lang='en-US',width=1440)/function openPage(lang='en-US',width=1440,ready=null)/;s/ctx=await browser.newContext/ctx=ready||await browser.newContext/" scripts/"$1"/ui/check.cjs
node --check scripts/"$1"/ui/check.cjs
