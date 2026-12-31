#!/bin/sh
# What the chart renders for settings that change where the copies run. Run from the root of the repository.
set -eu
spread() { helm template flawforge charts/flawforge --set image.tag=x "$@" | grep -A2 'topologyKey: kubernetes.io/hostname' | grep -c "whenUnsatisfiable: $want"; }
want=ScheduleAnyway; [ "$(spread)" = 1 ] || { echo "Without requireSeparateNodes, two copies may share a node only as a last resort: ScheduleAnyway expected"; exit 1; }
want=DoNotSchedule; [ "$(spread --set requireSeparateNodes=true)" = 1 ] || { echo "With requireSeparateNodes, two copies never share a node: DoNotSchedule expected"; exit 1; }
if helm template flawforge charts/flawforge --set image.tag=x --set requireSeparateNodes=yes > /dev/null 2>&1; then echo "requireSeparateNodes takes true or false only"; exit 1; fi
echo "chart: where the copies run is as set"
