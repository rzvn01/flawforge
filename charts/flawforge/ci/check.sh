#!/bin/sh
# What the chart renders for settings that change where the copies run. Run from the root of the repository.
set -eu
spread() { helm template flawforge charts/flawforge --set image.tag=x "$@" | grep -A2 'topologyKey: kubernetes.io/hostname' | grep -c "whenUnsatisfiable: $want"; }
want=ScheduleAnyway; [ "$(spread)" = 1 ] || { echo "Without requireSeparateNodes, two copies may share a node only as a last resort: ScheduleAnyway expected"; exit 1; }
want=DoNotSchedule; [ "$(spread --set requireSeparateNodes=true)" = 1 ] || { echo "With requireSeparateNodes, two copies never share a node: DoNotSchedule expected"; exit 1; }
if helm template flawforge charts/flawforge --set image.tag=x --set requireSeparateNodes=yes > /dev/null 2>&1; then echo "requireSeparateNodes takes true or false only"; exit 1; fi
optional() { helm template flawforge charts/flawforge --set image.tag=x "$@" | grep -A5 'name: INDEXER_URL' | grep -c 'optional: true' || true; }
[ "$(optional)" = 1 ] || { echo "FlawForge starts without a Wazuh server: INDEXER_URL has to be optional"; exit 1; }
[ "$(optional --set wazuh.enabled=true)" = 0 ] || { echo "With wazuh.enabled=true, INDEXER_URL is required"; exit 1; }
if helm template flawforge charts/flawforge --set image.tag=x --set wazuh.enabled=false | grep -q INDEXER_URL; then echo "With wazuh.enabled=false, INDEXER_URL is not used"; exit 1; fi
second=$(helm template flawforge charts/flawforge --set image.tag=x --set 'connections.list[0].kind=wazuh,connections.list[0].name=w,connections.list[0].passwordKey=A,connections.list[0].apiPasswordKey=B')
echo "$second" | grep -A5 'name: CONNECTION_0_API_PASSWORD' | grep -q 'key: B' && echo "$second" | grep -q 'apiPasswordEnv.*CONNECTION_0_API_PASSWORD' || { echo "apiPasswordKey gives the password of the Wazuh API"; exit 1; }
echo "chart: where the copies run is as set"
