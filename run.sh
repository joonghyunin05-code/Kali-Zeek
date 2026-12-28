#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
case "${1:-sample}" in
 sample) file=sample.pcap; opt=();;
 live) file=live.pcap; opt=(-C);;
 *) echo 'bash run.sh [sample|live]'; exit 2;;
esac
test -s "$file" || { echo "Missing $file"; exit 1; }
out=$(mktemp -d "$PWD/result.XXXXXX")
echo "$out"
if command -v zeek >/dev/null && [[ ${ENGINE:-auto} != docker ]]; then
 (cd "$out" && zeek "${opt[@]}" -r "../$file" ../marker.zeek LogAscii::use_json=T)
else
 sudo docker run --rm --network none --cap-drop ALL --user "$(id -u):$(id -g)" -e HOME=/out -v "$PWD:/lab:ro" -v "$out:/out" -w /out --entrypoint zeek zeek/zeek:latest "${opt[@]}" -r "/lab/$file" /lab/marker.zeek LogAscii::use_json=T
fi
cd "$out"
for log in conn http dns notice; do
 if [[ -s $log.log ]]; then echo "$log $(wc -l < "$log.log")"; else echo "$log 0"; fi
done
if [[ -s http.log ]]; then jq -r '[.uid,.method,.uri,.status_code]|@tsv' http.log; fi
if [[ $file == sample.pcap ]]; then
 jq -es 'length==4' conn.log >/dev/null &&
 jq -es 'length==1 and .[0].query=="web.lab.test" and .[0].answers[0]=="10.10.10.40"' dns.log >/dev/null &&
 jq -es 'map(.status_code)==[200,404,200] and map(.uri)==["/","/missing","/lab-check"]' http.log >/dev/null &&
 jq -es --slurpfile h http.log 'map(select(.note=="Lab::Marker" and .uid==$h[2].uid))|length==1' notice.log >/dev/null &&
 jq -es --slurpfile h http.log '([ $h[].uid ] - map(.uid))==[]' conn.log >/dev/null || { echo 'CHECK LOGS'; exit 1; }
 echo 'PASS'
fi
