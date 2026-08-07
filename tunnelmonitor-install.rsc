# =====================================================================
# TunnelMonitor Installer (RouterOS v7) - parametric edition
# ---------------------------------------------------------------------
# What it does:
#   1. Reads the Kuma push URL from the global variable $kumaPush
#      (accepts the full link copied from Uptime Kuma - the ?status=...
#      part is stripped automatically)
#   2. Removes any existing TunnelMonitor script/scheduler/config
#   3. Installs TunnelMonitorConfig (stores your Kuma push URL and
#      re-loads it after every reboot)
#   4. Installs the TunnelMonitor script (2-layer tunnel watchdog:
#      running-check + in-tunnel ping, auto restart, fail counter,
#      Kuma push with router identity in the message)
#      Covered types: gre-tunnel, eoip, ipip, l2tp-out, l2tp-ether,
#      wireguard (wireguard: ping layer only - running is always yes)
#   5. Installs the 1-minute scheduler + boot scheduler
#   6. Runs the script once as a test
#
# HOW TO INSTALL (2 commands in terminal):
#   :global kumaPush "http://1.2.3.4:3001/api/push/XXXXXXXX"
#   /import tunnelmonitor-install.rsc
#
# (You can paste the full link Kuma gives you, including ?status=up&...)
# Make sure /system identity is unique and has no & # ? characters.
# =====================================================================

:global kumaPush
:if ([:typeof $kumaPush]!="str" || [:len $kumaPush]=0) do={
  :put ""
  :put "ERROR: Kuma push URL not set!"
  :put "Run this first (paste your own monitor link), then import again:"
  :put ":global kumaPush \"http://1.2.3.4:3001/api/push/XXXXXXXX\""
  :put ""
  :error "kumaPush not set - aborting install"
}

# Strip ?status=... query part if the full Kuma link was pasted
:if ([:typeof [:find $kumaPush "?"]]!="nil") do={
  :set kumaPush [:pick $kumaPush 0 [:find $kumaPush "?"]]
}
:put ("[TunnelMonitor] Using Kuma push URL: " . $kumaPush)

:put "[TunnelMonitor] Removing old installation (if any)..."
/system scheduler remove [find name="TunnelMonitorSched"]
/system scheduler remove [find name="TunnelMonitorBoot"]
/system script remove [find name="TunnelMonitor"]
/system script remove [find name="TunnelMonitorConfig"]

:put "[TunnelMonitor] Installing config script (survives reboot)..."
/system script add name=TunnelMonitorConfig policy=read,write,policy,test source=(":global kumaPush \"" . $kumaPush . "\"")
/system scheduler add name=TunnelMonitorBoot start-time=startup interval=0 on-event="/system script run TunnelMonitorConfig" policy=read,write,policy,test comment="Reload Kuma URL after reboot"

:put "[TunnelMonitor] Installing main script..."
/system script add name=TunnelMonitor policy=read,write,policy,test,sensitive source={:global tmFails; :global kumaPush; :if ([:typeof $tmFails]!="array") do={:set tmFails [:toarray ""]}; :local bad [:toarray ""]; :foreach id in=[/interface find where !disabled && (type="gre-tunnel" || type="eoip" || type="ipip" || type="l2tp-out" || type="l2tp-ether" || type="wireguard")] do={:if ([/interface get $id running]=false) do={:set bad ($bad, [/interface get $id name])}}; :local checked ","; :foreach r in=[/ip route find where active=yes] do={:local igw ""; :do {:set igw [/ip route get $r immediate-gw]} on-error={:set igw ""}; :if ([:len $igw]>0 && [:typeof [:find $igw "%"]]!="nil") do={:local pos [:find $igw "%"]; :local gw [:pick $igw 0 $pos]; :local iface [:pick $igw ($pos+1) [:len $igw]]; :if (($iface~"^gre")||($iface~"^eoip")||($iface~"^l2tp")||($iface~"^ipip")||($iface~"^wg")) do={:if ([:typeof [:find $checked ("," . $iface . ",")]]="nil") do={:set checked ($checked . $iface . ","); :if ([:typeof [:find $bad $iface]]="nil") do={:if ([/ping $gw count=3 interface=$iface]=0) do={:delay 1s; :if ([/ping $gw count=3 interface=$iface]=0) do={:set bad ($bad, $iface)}}}}}}}; :foreach nm in=$bad do={:local ids [/interface find where name=$nm]; :if ([:len $ids]>0) do={:local id [:pick $ids 0]; :local fc 0; :if ([:typeof ($tmFails->$nm)]="num") do={:set fc ($tmFails->$nm)}; :set fc ($fc+1); :set ($tmFails->$nm) $fc; :log warning ("[TunnelMonitor] " . $nm . " DOWN (fail #" . $fc . ") -> Restart"); /interface disable $id; :delay 2s; /interface enable $id; :if ($fc>=5) do={:log error ("[TunnelMonitor] " . $nm . " restarted " . $fc . " times - CHECK MANUALLY")}}}; :foreach k,v in=$tmFails do={:if ([:typeof [:find $bad $k]]="nil" && $v>0) do={:log info ("[TunnelMonitor] " . $k . " Recovered"); :set ($tmFails->$k) 0}}; :if ([:typeof $kumaPush]!="str" || [:len $kumaPush]=0) do={/system script run TunnelMonitorConfig}; :if ([:typeof $kumaPush]="str" && [:len $kumaPush]>0) do={:local rid ""; :local idn [/system identity get name]; :for i from=0 to=([:len $idn]-1) do={:local c [:pick $idn $i ($i+1)]; :if ($c=" ") do={:set rid ($rid . "%20")} else={:set rid ($rid . $c)}}; :do {:if ([:len $bad]=0) do={/tool fetch url=($kumaPush . "?status=up&msg=" . $rid . ":%20OK") keep-result=no} else={:local m ""; :foreach n in=$bad do={:set m ($m . $n . "%20")}; /tool fetch url=($kumaPush . "?status=down&msg=" . $rid . ":%20" . $m . "DOWN") keep-result=no}} on-error={:log warning "[TunnelMonitor] Kuma push failed"}} else={:log warning "[TunnelMonitor] kumaPush not set - skipping push"}}

:put "[TunnelMonitor] Installing 1-minute scheduler..."
/system scheduler add name=TunnelMonitorSched interval=1m on-event="/system script run TunnelMonitor" policy=read,write,policy,test,sensitive start-time=startup

:put "[TunnelMonitor] Running initial test..."
/system script run TunnelMonitor

:put "[TunnelMonitor] Done. Check: /log print where message~\"TunnelMonitor\""
