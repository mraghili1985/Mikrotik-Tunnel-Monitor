# TunnelMonitor - remove everything the installer added (v1 and v2)
#   /import tunnelmonitor-uninstall.rsc

/system scheduler remove [find where name~"^TunnelMonitor"]
/system script remove [find where name~"^TunnelMonitor"]
/ip firewall mangle remove [find where comment="TunnelMonitor"]
/ip firewall nat remove [find where comment="TunnelMonitor"]
/ip route remove [find where comment="TunnelMonitor"]
/ip firewall address-list remove [find where list="tm-telegram"]
/ip dns static remove [find where comment="TunnelMonitor"]
# other scripts (e.g. a kill-switch) may have added routes to tm-tg too
/ip route remove [find where routing-table="tm-tg"]
:do {/ipv6 route remove [find where routing-table="tm-tg"]} on-error={}
:do {/routing table remove [find where name="tm-tg"]} on-error={}
:foreach n in={"tmToken";"tmChat";"tmName";"tmPubIp";"tmPub";"tmSkip";"tmPeer";"tmNetIp";"tmTgVia";"tmFailN";"tmUpN";"tmRestart";"tmMaxRs";"tmReportAt";"tmKuma";"tmDry";"tmDebug";"tmBusy";"tmBoot";"tmSt";"tmPend";"tmCnt";"tmPendT";"tmSince";"tmWhy";"tmRs";"tmRsT";"tmCapP";"tmCapN";"tmCapT";"tmSkipT";"tmTables";"tmQ";"tmRepN";"tmRepT";"tmRepAt";"tmFails";"kumaPush"} do={
  /system script environment remove [find where name=$n]
}
:put "[TunnelMonitor] removed."
