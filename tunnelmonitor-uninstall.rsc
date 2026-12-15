# TunnelMonitor - remove everything the installer added (v1 and v2)
#   /import tunnelmonitor-uninstall.rsc

/system scheduler remove [find where name~"^TunnelMonitor"]
:global tmOff
# turn back on every server a previous version took out of service
:foreach k in=[:toarray $tmOff] do={
  :if ([:len $k] > 0) do={
    :do {
      :if ([:pick $k 0 5] = "ovpn:") do={/interface ovpn-server server enable [find where name=[:pick $k 5 [:len $k]]]} else={
        :if ($k = "l2tp") do={/interface l2tp-server server set enabled=yes} else={
          :if ($k = "sstp") do={/interface sstp-server server set enabled=yes} else={
            :if ($k = "pptp") do={/interface pptp-server server set enabled=yes} else={
              :if ([:pick $k 0 6] = "ikev2:") do={/ip ipsec identity enable [find where peer=[:pick $k 6 [:len $k]] !dynamic]} else={
                /interface ovpn-server server enable [find where name=$k]
              }
            }
          }
        }
      }
      :put ("[TunnelMonitor] re-enabled server " . $k)
    } on-error={}
  }
}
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
:foreach n in={"tmToken";"tmChat";"tmName";"tmPubIp";"tmPub";"tmSkip";"tmPeer";"tmNetIp";"tmTgVia";"tmFailN";"tmUpN";"tmRestart";"tmMaxRs";"tmReportAt";"tmKuma";"tmDry";"tmDebug";"tmBusy";"tmBoot";"tmSt";"tmPend";"tmCnt";"tmPendT";"tmSince";"tmWhy";"tmRs";"tmRsT";"tmCapP";"tmCapN";"tmCapT";"tmSkipT";"tmTables";"tmMode";"tmSrv";"tmExtra";"tmBakUrl";"tmBakUser";"tmBakPass";"tmBakUrl2";"tmBakUser2";"tmBakPass2";"tmBakKey";"tmBakExp";"tmBakAt";"tmCpuMax";"tmTempMax";"tmUsrDrop";"tmLoginN";"tmCfgIgnore";"tmX";"tmTraf";"tmSrvMap";"tmOvpn";"tmOff";"tmTgRelay";"tmTgKey";"tmKick";"tmKicked";"tmQ";"tmSending";"tmRepN";"tmRepT";"tmRepAt";"tmFails";"kumaPush"} do={
  /system script environment remove [find where name=$n]
}
:put "[TunnelMonitor] removed."
