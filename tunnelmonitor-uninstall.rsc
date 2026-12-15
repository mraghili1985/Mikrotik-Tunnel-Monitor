# TunnelMonitor - remove everything the installer added (v1 and v2)
#   /import tunnelmonitor-uninstall.rsc

/system scheduler remove [find where name~"^TunnelMonitor"]
/system script remove [find where name~"^TunnelMonitor"]
/ip firewall mangle remove [find where comment="TunnelMonitor"]
/ip firewall nat remove [find where comment="TunnelMonitor"]
/ip route remove [find where comment="TunnelMonitor"]
/ip firewall address-list remove [find where list="tm-telegram"]
/ip dns static remove [find where comment="TunnelMonitor"]
:do {/routing table remove [find where name="tm-tg"]} on-error={}
:foreach n in={"tmToken";"tmChat";"tmName";"tmSkip";"tmPeer";"tmNetIp";"tmTgVia";"tmFailN";"tmUpN";"tmRestart";"tmMaxRs";"tmReportAt";"tmKuma";"tmDry";"tmDebug";"tmBusy";"tmBoot";"tmSt";"tmPend";"tmCnt";"tmPendT";"tmSince";"tmWhy";"tmRs";"tmRsT";"tmCapP";"tmCapN";"tmQ";"tmRepN";"tmRepT";"tmRepAt";"tmFails";"kumaPush"} do={
  /system script environment remove [find where name=$n]
}
:put "[TunnelMonitor] removed."
