# =====================================================================
# TunnelMonitor v2 - tunnel watchdog with Telegram alerts (RouterOS v7)
# ---------------------------------------------------------------------
# - Finds every tunnel by itself: GRE, EoIP, IPIP, L2TP, SSTP, OVPN,
#   PPTP and WireGuard (WireGuard user servers are skipped).
# - Pings the far end of each tunnel (taken from its /30 address), and
#   for point-to-point tunnels also checks that internet passes through.
# - Learns which tunnels answer ping, so a tunnel that blocks ICMP never
#   raises a false alarm (it is watched by its running state only).
# - Alerts only after N failed checks in a row; one message per tunnel
#   when it goes down and one when it comes back, with the outage time.
# - Restarts L2TP/SSTP/OVPN/PPTP/WireGuard tunnels a limited number of
#   times, then asks for a manual check.
# - Sends Telegram through a healthy tunnel (Telegram is filtered in
#   Iran) and queues messages while Telegram is unreachable.
# - Watches every routing table: when a table has no working default
#   route any more (its kill-switch blackhole is active), its users are
#   offline - one alert per table. Tables that never had a working route
#   are ignored.
# - Two modes (tmMode):
#   monitor  (default) alerts only; users are never touched.
#   advanced also disables the VPN servers whose users go to a table
#            with no route (OVPN, L2TP, SSTP, PPTP, IKEv2), so users move
#            to other routers, and enables them again when it is back.
#            Server -> table: default profile (or IKEv2 mode-config) ->
#            its address / pool -> mangle mark-routing rule.
# - Reboot notice, daily report, optional Uptime Kuma heartbeat.
#
# INSTALL (in the router terminal):
#   :global tmToken "123456:ABC..."     (bot token from @BotFather)
#   :global tmChat  "-1001234567890"    (chat / group / channel id)
#   /import tunnelmonitor-install.rsc
#
# Optional, set before /import:
#   :global tmName     "Tehran-1"      name in messages (default: identity)
#   :global tmPubIp    "auto"          IP shown next to the name: auto | no | "1.2.3.4"
#   :global tmSkip     "wg-x,gre-y"    tunnels to ignore
#   :global tmTables   "yes"           watch routing tables (blackhole) - "no" = off
#   :global tmSkipT    "to-x,to-y"     routing tables to ignore
#   :global tmMode     "monitor"       monitor | advanced
#   :global tmSrv      "ovpn,l2tp,sstp,pptp,ikev2"  advanced only: servers
#                                      to take out of service ("no" = none)
#   :global tmPeer     "l2tp-a=10.1.1.1,gre-b=10.2.2.1"  ping targets
#   :global tmNetIp    "1.1.1.1,8.8.8.8,9.9.9.9"  internet check targets; alert only
#                                      when none answers ("" = off)
#   :global tmTgVia    "auto"          auto | no | "gre-a,gre-b"
#   :global tmTgRelay  "https://tg.example.com"  Cloudflare Worker relay, used
#                                      when Telegram fails through tunnels
#   :global tmTgKey    "long-random-text"  the relay's RELAY_KEY secret
#   :global tmFailN    3               failed checks (minutes) before alert
#   :global tmUpN      2               good checks before "back up"
#   :global tmRestart  "down"          down | all | no
#   :global tmMaxRs    3               restarts before "check manually"
#   :global tmReportAt "09:00:00"      daily report time ("no" = off)
#   :global tmKuma     "http://kuma:3001/api/push/XXXX"  heartbeat (optional)
# =====================================================================

:global tmToken
:global tmChat
:global tmName
:global tmPubIp
:global tmSkip
:global tmSkipT
:global tmTables
:global tmMode
:global tmSrv
:global tmSrvMap
:global tmOff
:global tmTgRelay
:global tmTgKey
:global tmPeer
:global tmNetIp
:global tmTgVia
:global tmFailN
:global tmUpN
:global tmRestart
:global tmMaxRs
:global tmReportAt
:global tmKuma
:global tmDry

:if ($tmDry != true && ([:len $tmToken] = 0 || [:len $tmChat] = 0)) do={
  :put ""
  :put "ERROR: set the Telegram bot token and chat id first, then import again:"
  :put "  :global tmToken \"123456:ABC...\""
  :put "  :global tmChat \"-1001234567890\""
  :put ""
  :error "tmToken / tmChat not set - nothing installed"
}

:local failN 3
:if ([:typeof [:tonum $tmFailN]] = "num") do={:set failN [:tonum $tmFailN]}
:local upN 2
:if ([:typeof [:tonum $tmUpN]] = "num") do={:set upN [:tonum $tmUpN]}
:local maxRs 3
:if ([:typeof [:tonum $tmMaxRs]] = "num") do={:set maxRs [:tonum $tmMaxRs]}
:local pol "down"
:if ([:len $tmRestart] > 0) do={:set pol $tmRestart}
:local netIp "1.1.1.1,8.8.8.8,9.9.9.9"
:if ([:typeof $tmNetIp] = "str" && $tmNetIp != "1.1.1.1") do={:set netIp $tmNetIp}
:local via "auto"
:if ([:len $tmTgVia] > 0) do={:set via $tmTgVia}
:local mode "monitor"
:if ($tmMode = "advanced") do={:set mode "advanced"}
:local srv "no"
:if ($mode = "advanced") do={:set srv "ovpn,l2tp,sstp,pptp,ikev2"; :if ([:len $tmSrv] > 0) do={:set srv $tmSrv}}
:if ([:len $tmTgRelay] > 0 && [:pick $tmTgRelay ([:len $tmTgRelay] - 1)] = "/") do={:set tmTgRelay [:pick $tmTgRelay 0 ([:len $tmTgRelay] - 1)]}
:local tables "yes"
:if ([:len $tmTables] > 0) do={:set tables $tmTables}
:local repAt "09:00:00"
:if ([:len $tmReportAt] > 0) do={:set repAt $tmReportAt}

:put "[TunnelMonitor] removing previous installation (v1 or v2)..."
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
:set tmOff ","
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

# ---------------------------------------------------------------------
# Telegram path: api.telegram.org is filtered in Iran, so the router's
# own Telegram traffic is sent through up to 3 healthy tunnels (with
# failover). Only traffic created by the router itself is affected.
# ---------------------------------------------------------------------
:local peerOf do={
  :local t ""
  :local aids [/ip address find where interface=$1 !disabled]
  :if ([:len $aids] > 0) do={
    :local a [/ip address get ($aids->0) address]
    :local sl [:find $a "/"]
    :local ip [:toip [:pick $a 0 $sl]]
    :local pl [:tonum [:pick $a ($sl + 1) [:len $a]]]
    :local net [:toip [/ip address get ($aids->0) network]]
    :if ($pl = 30) do={:if ($ip = ($net + 1)) do={:set t [:tostr ($net + 2)]} else={:set t [:tostr ($net + 1)]}}
    :if ($pl = 31) do={:if ($ip = $net) do={:set t [:tostr ($net + 1)]} else={:set t [:tostr $net]}}
    :if ($pl = 32 && $net != $ip) do={:set t [:tostr $net]}
  }
  :return $t
}

:local tgIp 149.154.167.220
:local tgInfo "direct"
:if ($via != "no") do={
  :foreach n in={"149.154.160.0/20";"91.108.4.0/22";"91.108.8.0/22";"91.108.12.0/22";"91.108.16.0/22";"91.108.56.0/22";"95.161.64.0/20";"185.76.151.0/24"} do={
    /ip firewall address-list add list=tm-telegram address=$n comment=TunnelMonitor
  }
  :local dnsOk false
  :do {:if ([:toip [:resolve api.telegram.org]] in 149.154.160.0/20) do={:set dnsOk true}} on-error={}
  :if (!$dnsOk) do={
    /ip dns static add name=api.telegram.org type=A address=$tgIp comment=TunnelMonitor
    /ip dns cache flush
    :put "[TunnelMonitor] api.telegram.org DNS was wrong here - static entry added"
  }
  :local skip [:toarray $tmSkip]
  :local cands [:toarray ""]
  :local names ""
  :if ($via = "auto") do={
    :foreach id in=[/interface find where !disabled running=yes !dynamic] do={
      :local nm [/interface get $id name]
      :local ty [/interface get $id type]
      :if ([:len $cands] < 3 && [:typeof [:find $skip $nm]] != "num" && [:typeof [:find {"gre-tunnel";"ipip";"l2tp-out";"wg";"sstp-out";"pptp-out"} $ty]] = "num") do={
        :local p [$peerOf $nm]
        :if ([:len $p] > 0) do={
          :local r 0
          :do {:set r [/ping $tgIp interface=$nm count=2 interval=300ms]} on-error={}
          :if ($r > 0) do={:set cands ($cands, ($p . "%" . $nm)); :set names ($names . $nm . " ")}
        }
      }
    }
  } else={
    :foreach nm in=[:toarray $via] do={
      :local p [$peerOf $nm]
      :if ([:len $p] > 0) do={:set cands ($cands, ($p . "%" . $nm)); :set names ($names . $nm . " ")} else={:put ("[TunnelMonitor] WARNING: no /30 peer address on " . $nm . " - skipped for Telegram")}
    }
  }
  :if ([:len $cands] > 0) do={
    :if ([:len [/routing table find where name="tm-tg"]] = 0) do={/routing table add name=tm-tg fib comment=TunnelMonitor}
    :local d 1
    :foreach g in=$cands do={
      /ip route add dst-address=0.0.0.0/0 routing-table=tm-tg gateway=$g check-gateway=ping distance=$d comment=TunnelMonitor
      :set d ($d + 1)
    }
    :local m [/ip firewall mangle find]
    :if ([:len $m] > 0) do={
      /ip firewall mangle add chain=output dst-address-list=tm-telegram action=mark-routing new-routing-mark=tm-tg passthrough=no comment=TunnelMonitor place-before=($m->0)
    } else={
      /ip firewall mangle add chain=output dst-address-list=tm-telegram action=mark-routing new-routing-mark=tm-tg passthrough=no comment=TunnelMonitor
    }
    :local n [/ip firewall nat find]
    :if ([:len $n] > 0) do={
      /ip firewall nat add chain=srcnat routing-mark=tm-tg action=masquerade comment=TunnelMonitor place-before=($n->0)
    } else={
      /ip firewall nat add chain=srcnat routing-mark=tm-tg action=masquerade comment=TunnelMonitor
    }
    :set tgInfo $names
    :put ("[TunnelMonitor] Telegram goes through: " . $names)
  } else={
    :put "[TunnelMonitor] WARNING: no tunnel reaches Telegram - trying direct"
  }
}

# ---------------------------------------------------------------------
# Settings (reloaded after every reboot)
# ---------------------------------------------------------------------
:put "[TunnelMonitor] installing scripts..."
/system script add name=TunnelMonitorConfig policy=read,write,policy,test,sensitive comment="TunnelMonitor settings" source=(":global tmToken \"" . $tmToken . "\"; :global tmChat \"" . $tmChat . "\"; :global tmName \"" . $tmName . "\"; :global tmPubIp \"" . $tmPubIp . "\"; :global tmSkip \"" . $tmSkip . "\"; :global tmSkipT \"" . $tmSkipT . "\"; :global tmTables \"" . $tables . "\"; :global tmMode \"" . $mode . "\"; :global tmSrv \"" . $srv . "\"; :global tmTgRelay \"" . $tmTgRelay . "\"; :global tmTgKey \"" . $tmTgKey . "\"; :global tmPeer \"" . $tmPeer . "\"; :global tmNetIp \"" . $netIp . "\"; :global tmFailN " . $failN . "; :global tmUpN " . $upN . "; :global tmRestart \"" . $pol . "\"; :global tmMaxRs " . $maxRs . "; :global tmKuma \"" . $tmKuma . "\"")
/system script add name=TunnelMonitorLearn policy=read,write,policy,test comment="TunnelMonitor: tunnels that answer ping" source=":global tmCapP \",\"; :global tmCapN \",\"; :global tmCapT \",\"; :global tmOff \",\""

# ---------------------------------------------------------------------
# Telegram sender: sends the queue, keeps what fails (max 30) for later
# ---------------------------------------------------------------------
/system script add name=TunnelMonitorSend policy=read,write,policy,test,sensitive source={
  :global tmQ
  :global tmToken
  :global tmChat
  :global tmDry
  :global tmTgRelay
  :global tmTgKey
  :if ([:typeof $tmQ] = "array" && [:len $tmQ] > 0) do={
    :local keep [:toarray ""]
    :local bad false
    :local dirOk true
    :local relayUsed false
    :foreach m in=$tmQ do={
      :if ($tmDry = true || [:len $tmToken] = 0) do={
        :put ("[TG] " . $m)
      } else={
        :if ($bad) do={
          :set keep ($keep, $m)
        } else={
          :local j ("{\"chat_id\":\"" . $tmChat . "\",\"text\":\"" . $m . "\",\"disable_web_page_preview\":true}")
          :local sent false
          :if ($dirOk) do={
            :do {
              /tool fetch url=("https://api.telegram.org/bot" . $tmToken . "/sendMessage") http-method=post http-header-field="Content-Type: application/json" http-data=$j output=none
              :set sent true
            } on-error={:set dirOk false}
          }
          :if (!$sent && [:len $tmTgRelay] > 0) do={
            :do {
              /tool fetch url=($tmTgRelay . "/bot" . $tmToken . "/sendMessage") http-method=post http-header-field=("Content-Type: application/json,X-Relay-Key: " . $tmTgKey) http-data=$j output=none
              :set sent true
              :set relayUsed true
            } on-error={}
          }
          :if (!$sent) do={
            :set bad true
            :set keep ($keep, $m)
          }
        }
      }
    }
    :while ([:len $keep] > 30) do={:set keep [:pick $keep 1 [:len $keep]]}
    :set tmQ $keep
    :if ($relayUsed) do={:log info "[TunnelMonitor] Telegram sent via Cloudflare relay"}
    :if ($bad) do={:log warning ("[TunnelMonitor] Telegram unreachable, " . [:len $keep] . " message(s) queued")}
  }
}

# ---------------------------------------------------------------------
# Main check, every minute
# ---------------------------------------------------------------------
/system script add name=TunnelMonitor policy=read,write,policy,test,sensitive source={
  :global tmBusy
  :local now [:tonum [/system resource get uptime]]
  :if ([:typeof $tmBusy] = "num" && $tmBusy > 0 && ($now - $tmBusy) < 300) do={:error "TunnelMonitor: previous run still busy"}
  :set tmBusy $now
  :global tmToken
  :if ([:typeof $tmToken] != "str") do={
    :if ([:len [/system script find where name="TunnelMonitorConfig"]] > 0) do={/system script run TunnelMonitorConfig}
    :if ([:len [/system script find where name="TunnelMonitorLearn"]] > 0) do={/system script run TunnelMonitorLearn}
  }
  :global tmName
  :global tmSkip
  :global tmPeer
  :global tmNetIp
  :global tmFailN
  :global tmUpN
  :global tmRestart
  :global tmMaxRs
  :global tmKuma
  :global tmDry
  :global tmDebug
  :global tmSt
  :global tmPend
  :global tmCnt
  :global tmPendT
  :global tmSince
  :global tmWhy
  :global tmRs
  :global tmRsT
  :global tmCapP
  :global tmCapN
  :global tmCapT
  :global tmSkipT
  :global tmTables
  :global tmQ
  :global tmBoot
  :global tmRepN
  :global tmRepT
  :global tmRepAt

  :local failN 3
  :if ([:typeof [:tonum $tmFailN]] = "num") do={:set failN [:tonum $tmFailN]}
  :local upN 2
  :if ([:typeof [:tonum $tmUpN]] = "num") do={:set upN [:tonum $tmUpN]}
  :local maxRs 3
  :if ([:typeof [:tonum $tmMaxRs]] = "num") do={:set maxRs [:tonum $tmMaxRs]}
  :local pol "down"
  :if ([:len $tmRestart] > 0) do={:set pol $tmRestart}
  :local netIp "1.1.1.1,8.8.8.8,9.9.9.9"
  :if ([:typeof $tmNetIp] = "str") do={:set netIp $tmNetIp}
  :local netList [:toarray $netIp]
  :local net1 ""
  :if ([:len $netList] > 0) do={:set net1 [:tostr ($netList->0)]}

  :if ([:typeof $tmSt] != "array") do={:set tmSt [:toarray ""]}
  :if ([:typeof $tmPend] != "array") do={:set tmPend [:toarray ""]}
  :if ([:typeof $tmCnt] != "array") do={:set tmCnt [:toarray ""]}
  :if ([:typeof $tmPendT] != "array") do={:set tmPendT [:toarray ""]}
  :if ([:typeof $tmSince] != "array") do={:set tmSince [:toarray ""]}
  :if ([:typeof $tmWhy] != "array") do={:set tmWhy [:toarray ""]}
  :if ([:typeof $tmRs] != "array") do={:set tmRs [:toarray ""]}
  :if ([:typeof $tmRsT] != "array") do={:set tmRsT [:toarray ""]}
  :if ([:typeof $tmQ] != "array") do={:set tmQ [:toarray ""]}
  :if ([:typeof $tmRepN] != "array") do={:set tmRepN [:toarray ""]}
  :if ([:typeof $tmRepT] != "array") do={:set tmRepT [:toarray ""]}
  :if ([:typeof $tmCapP] != "str") do={:set tmCapP ","}
  :if ([:typeof $tmCapN] != "str") do={:set tmCapN ","}
  :if ([:typeof $tmCapT] != "str") do={:set tmCapT ","}
  :if ([:typeof $tmRepAt] != "num") do={:set tmRepAt 0}

  :local fmt do={
    :local s [:tonum $1]
    :local h ($s / 3600)
    :local m (($s % 3600) / 60)
    :if ($h > 0) do={:return ($h . " ساعت و " . $m . " دقیقه")}
    :if ($m > 0) do={:return ($m . " دقیقه")}
    :return ($s . " ثانیه")
  }

  :global tmPubIp
  :global tmPub
  :local pub ""
  :if ($tmPubIp != "no") do={
    :if ([:len $tmPubIp] > 0 && $tmPubIp != "auto") do={
      :set pub $tmPubIp
    } else={
      :do {
        :foreach r in=[/ip route find where active=yes dst-address=0.0.0.0/0 routing-table=main] do={
          :if ([:len $pub] = 0) do={
            :local g [:tostr [/ip route get $r immediate-gw]]
            :local p [:find $g "%"]
            :local ifn $g
            :if ([:typeof $p] = "num") do={:set ifn [:pick $g ($p + 1) [:len $g]]}
            :local a [/ip address find where interface=$ifn !disabled]
            :if ([:len $a] > 0) do={
              :local ad [/ip address get ($a->0) address]
              :set pub [:pick $ad 0 [:find $ad "/"]]
            }
          }
        }
        :if ([:len $pub] > 0) do={
          :local ipx [:toip $pub]
          :if (($ipx in 10.0.0.0/8) || ($ipx in 172.16.0.0/12) || ($ipx in 192.168.0.0/16) || ($ipx in 100.64.0.0/10)) do={
            :set pub [:tostr [/ip cloud get public-address]]
          }
        }
      } on-error={}
    }
  }
  :set tmPub $pub
  :local who $tmName
  :if ([:len $who] = 0) do={:set who [/system identity get name]}
  :if ([:len $pub] > 0) do={:set who ($who . " | " . $pub)}
  :local pre ("[" . $who . "] ")
  :local stamp ([/system clock get date] . " " . [:pick [:tostr [/system clock get time]] 0 5])

  :if ($tmBoot = true) do={
    :set tmBoot false
    :set tmQ ($tmQ, ($pre . "🔄 روتر روشن شد (ریبوت)\\nزمان: " . $stamp))
  }

  :local types {"gre-tunnel";"eoip";"ipip";"l2tp-out";"l2tp-ether";"wg";"sstp-out";"ovpn-out";"pptp-out";"gre6-tunnel";"eoipv6";"ipipv6"}
  :local netTypes {"gre-tunnel";"ipip";"wg";"l2tp-out";"sstp-out";"pptp-out";"gre6-tunnel";"ipipv6"}
  :local rsTypes {"l2tp-out";"l2tp-ether";"sstp-out";"ovpn-out";"pptp-out";"wg"}
  :local skip [:toarray $tmSkip]
  :local dirty false

  :local rc [:toarray ""]
  :local rw [:toarray ""]
  :local rk [:toarray ""]
  :local rid [:toarray ""]
  :local rty [:toarray ""]
  :local rdn [:toarray ""]

  :foreach id in=[/interface find where !disabled !dynamic] do={
    :local nm [/interface get $id name]
    :local ty [/interface get $id type]
    :local use ([:typeof [:find $types $ty]] = "num" && [:typeof [:find $skip $nm]] != "num")
    :if ($use && $ty = "wg") do={
      :local pids [/interface wireguard peers find where interface=$nm !disabled]
      :local gw false
      :if ([:len $pids] <= 4) do={
        :foreach p in=$pids do={
          :if ([:typeof [:find [:tostr [/interface wireguard peers get $p allowed-address]] "0.0.0.0/0"]] = "num") do={:set gw true}
        }
      }
      :if (!$gw) do={:set use false}
    }
    :if ($use) do={
      :local tgt ""
      :foreach kv in=[:toarray $tmPeer] do={
        :local p [:find $kv "="]
        :if ([:typeof $p] = "num") do={:if ([:pick $kv 0 $p] = $nm) do={:set tgt [:pick $kv ($p + 1) [:len $kv]]}}
      }
      :if ([:len $tgt] = 0) do={
        :local aids [/ip address find where interface=$nm !disabled]
        :if ([:len $aids] > 0) do={
          :local a [/ip address get ($aids->0) address]
          :local sl [:find $a "/"]
          :local ip [:toip [:pick $a 0 $sl]]
          :local pl [:tonum [:pick $a ($sl + 1) [:len $a]]]
          :local net [:toip [/ip address get ($aids->0) network]]
          :if ($pl = 30) do={:if ($ip = ($net + 1)) do={:set tgt [:tostr ($net + 2)]} else={:set tgt [:tostr ($net + 1)]}}
          :if ($pl = 31) do={:if ($ip = $net) do={:set tgt [:tostr ($net + 1)]} else={:set tgt [:tostr $net]}}
          :if ($pl = 32 && $net != $ip) do={:set tgt [:tostr $net]}
        }
      }
      :if ([:len $tgt] = 0) do={
        :foreach r in=[/ip route find where active=yes dst-address=0.0.0.0/0] do={
          :local g [:tostr [/ip route get $r immediate-gw]]
          :local p [:find $g "%"]
          :if ([:len $tgt] = 0 && [:typeof $p] = "num") do={:if ([:pick $g ($p + 1) [:len $g]] = $nm) do={:set tgt [:pick $g 0 $p]}}
        }
      }
      :if ([:len $tgt] = 0) do={
        :foreach e in=[/ip arp find where interface=$nm] do={
          :if ([:len $tgt] = 0 && [:len [:tostr [/ip arp get $e mac-address]]] > 0) do={:set tgt [:tostr [/ip arp get $e address]]}
        }
      }
      :if ([:len $tgt] = 0 && $ty = "wg" && [:len $net1] > 0) do={:set tgt $net1}

      :local c "ok"
      :local why ""
      :local isDown false
      :local pr "-"
      :local nr "-"
      :local key ("," . $nm . ",")
      :if ([/interface get $id running] = false) do={
        :set c "link"
        :set isDown true
        :set why "اینترفیس پایین است (running=no)"
      } else={
        :if ([:len $tgt] > 0) do={
          :local r 0
          :do {:set r [/ping $tgt interface=$nm count=3 interval=250ms]} on-error={}
          :set pr $r
          :if ($r > 0) do={
            :if ([:typeof [:find $tmCapP $key]] != "num") do={:set tmCapP ($tmCapP . $nm . ","); :set dirty true}
          } else={
            :if ([:typeof [:find $tmCapP $key]] = "num") do={
              :set c "link"
              :set why ("پینگ " . $tgt . " بی‌پاسخ است")
            }
          }
          :if ($c = "ok" && $r > 0 && [:len $netList] > 0 && $tgt != $net1 && [:typeof [:find $netTypes $ty]] = "num") do={
            :local n 0
            :foreach ni in=$netList do={
              :if ($n = 0) do={:do {:set n [/ping $ni interface=$nm count=3 interval=250ms]} on-error={}}
            }
            :set nr $n
            :if ($n > 0) do={
              :if ([:typeof [:find $tmCapN $key]] != "num") do={:set tmCapN ($tmCapN . $nm . ","); :set dirty true}
            } else={
              :if ([:typeof [:find $tmCapN $key]] = "num") do={
                :set c "net"
                :set why ("هیچ‌کدام از " . $netIp . " از داخل تانل جواب نمی‌دهند")
              }
            }
          }
        }
      }

      :set ($rc->$nm) $c
      :set ($rw->$nm) $why
      :set ($rk->$nm) "tun"
      :set ($rid->$nm) $id
      :set ($rty->$nm) $ty
      :set ($rdn->$nm) $isDown
      :if ($tmDebug = true) do={:put ($nm . " [" . $ty . "] target=" . $tgt . " ping=" . $pr . " net=" . $nr . " now=" . $c . " " . $why)}
    }
  }

  :if ($tmTables != "no") do={
    :local skipT [:toarray $tmSkipT]
    :foreach t in=[/routing table find where !dynamic] do={
      :local tn [/routing table get $t name]
      :if ($tn != "tm-tg" && [:typeof [:find $skipT $tn]] != "num") do={
        :local k ("table:" . $tn)
        :local key ("," . $tn . ",")
        :local c "ok"
        :local why ""
        :if ([:len [/ip route find where routing-table=$tn dst-address=0.0.0.0/0 active=yes !blackhole]] > 0) do={
          :if ([:typeof [:find $tmCapT $key]] != "num") do={:set tmCapT ($tmCapT . $tn . ","); :set dirty true}
        } else={
          :if ([:typeof [:find $tmCapT $key]] = "num") do={
            :set c "link"
            :local gws ""
            :foreach r in=[/ip route find where routing-table=$tn dst-address=0.0.0.0/0 !blackhole] do={:set gws ($gws . [:tostr [/ip route get $r gateway]] . " ")}
            :if ([:len [/ip route find where routing-table=$tn dst-address=0.0.0.0/0 active=yes blackhole]] > 0) do={
              :set why ("blackhole فعال است؛ gateway در دسترس نیست: " . $gws)
            } else={
              :set why ("هیچ route فعالی ندارد: " . $gws)
            }
          }
        }
        :set ($rc->$k) $c
        :set ($rw->$k) $why
        :set ($rk->$k) "tbl"
        :if ($tmDebug = true) do={:put ("table " . $tn . " now=" . $c . " " . $why)}
      }
    }
  }

  :foreach nm,c in=$rc do={
    :local why ($rw->$nm)
    :local kind ($rk->$nm)
    :local label $nm
    :if ($kind = "tbl") do={:set label ("جدول " . [:pick $nm 6 [:len $nm]])}
    :local st ($tmSt->$nm)
    :if ([:len $st] = 0) do={:set st "ok"; :set ($tmSt->$nm) "ok"}
    :if ($c = $st) do={
      :set ($tmPend->$nm) ""
      :set ($tmCnt->$nm) 0
    } else={
      :local cnt 1
      :if (($tmPend->$nm) = $c) do={
        :set cnt (($tmCnt->$nm) + 1)
      } else={
        :set ($tmPend->$nm) $c
        :set ($tmPendT->$nm) $now
      }
      :set ($tmCnt->$nm) $cnt
      :local need $failN
      :if ($c = "ok") do={:set need $upN}
      :if ($cnt >= $need) do={
        :local t0 ($tmPendT->$nm)
        :if ($c = "ok") do={
          :local s0 ($tmSince->$nm)
          :if ([:typeof $s0] != "num") do={:set s0 $t0}
          :local m ($pre . "🟢 " . $label . " وصل شد\\nمدت قطعی: " . [$fmt ($t0 - $s0)])
          :if ($kind = "tbl") do={:set m ($pre . "✅ " . $label . " دوباره مسیر اینترنت دارد\\nمدت قطعی: " . [$fmt ($t0 - $s0)])}
          :local rs ($tmRs->$nm)
          :if ([:typeof $rs] = "num" && $rs > 0) do={
            :if ($rs > $maxRs) do={:set rs $maxRs}
            :set m ($m . "\\n(بعد از " . $rs . " بار ری‌استارت)")
          }
          :set tmQ ($tmQ, $m)
          :local from $s0
          :if ($from < $tmRepAt) do={:set from $tmRepAt}
          :local acc ($tmRepT->$nm)
          :if ([:typeof $acc] != "num") do={:set acc 0}
          :if ($t0 > $from) do={:set ($tmRepT->$nm) ($acc + ($t0 - $from))}
          :set ($tmRs->$nm) 0
          :log info ("[TunnelMonitor] " . $nm . " is back up")
        } else={
          :if ($kind = "tbl") do={
            :set tmQ ($tmQ, ($pre . "⛔ " . $label . " مسیر اینترنت ندارد؛ کاربرانش قطع هستند\\nعلت: " . $why . "\\nزمان: " . $stamp))
          } else={
            :if ($c = "link") do={
              :set tmQ ($tmQ, ($pre . "🔴 " . $label . " قطع شد\\nعلت: " . $why . "\\nزمان: " . $stamp))
            } else={
              :set tmQ ($tmQ, ($pre . "🟠 " . $label . ": تانل وصل است ولی اینترنت از آن رد نمی‌شود\\nعلت: " . $why . "\\nزمان: " . $stamp))
            }
          }
          :if ($st = "ok") do={
            :set ($tmSince->$nm) $t0
            :local k ($tmRepN->$nm)
            :if ([:typeof $k] != "num") do={:set k 0}
            :set ($tmRepN->$nm) ($k + 1)
          }
          :log warning ("[TunnelMonitor] " . $nm . " " . $c . " problem: " . $why)
        }
        :set ($tmSt->$nm) $c
        :set ($tmWhy->$nm) $why
        :set ($tmPend->$nm) ""
        :set ($tmCnt->$nm) 0
      }
    }

    :local ty ($rty->$nm)
    :if ($kind = "tun" && ($tmSt->$nm) = "link" && $pol != "no" && [:typeof [:find $rsTypes $ty]] = "num" && ($pol = "all" || ($rdn->$nm) = true)) do={
      :local rs ($tmRs->$nm)
      :if ([:typeof $rs] != "num") do={:set rs 0}
      :local rst ($tmRsT->$nm)
      :if ([:typeof $rst] != "num") do={:set rst 0}
      :local gap 0
      :if ($rs = 1) do={:set gap 300}
      :if ($rs >= 2) do={:set gap 900}
      :if (($now - $rst) >= $gap) do={
        :if ($rs < $maxRs) do={
          :if ($tmDry = true) do={
            :put ("[dry] would restart " . $nm)
          } else={
            :log warning ("[TunnelMonitor] restarting " . $nm)
            /interface disable ($rid->$nm)
            :delay 2s
            /interface enable ($rid->$nm)
          }
          :set ($tmRs->$nm) ($rs + 1)
          :set ($tmRsT->$nm) $now
        } else={
          :if ($rs = $maxRs) do={
            :set tmQ ($tmQ, ($pre . "⚠️ " . $nm . " بعد از " . $maxRs . " بار ری‌استارت هنوز قطع است\\nبررسی دستی لازم است"))
            :set ($tmRs->$nm) ($rs + 1)
          }
        }
      }
    }
  }

  :global tmSrv
  :global tmOff
  :global tmSrvMap
  :if ([:typeof $tmOff] != "str") do={:set tmOff ","}
  :set tmSrvMap ""
  :if (([:len $tmSrv] > 0) && ($tmSrv != "no")) do={ :onerror srvErr in={
    # first address of an IP pool
    :local poolIp do={
      :local r ""
      :local ps [/ip pool find where name=$1]
      :if ([:len $ps] > 0) do={
        :local rg [:tostr [/ip pool get ($ps->0) ranges]]
        :local cut [:len $rg]
        :foreach c in={"-";",";";"} do={:local q [:find $rg $c]; :if (([:typeof $q] = "num") && ($q < $cut)) do={:set cut $q}}
        :set r [:pick $rg 0 $cut]
        :local sl [:find $r "/"]
        :if ([:typeof $sl] = "num") do={:set r [:pick $r 0 $sl]}
      }
      :return $r
    }
    # an address that users of a PPP profile get (local-address, else remote-address / its pool)
    :local pfIp do={
      :local r ""
      :local pids [/ppp profile find where name=$1]
      :if ([:len $pids] > 0) do={
        :foreach f in={"local-address";"remote-address"} do={
          :if ([:len $r] = 0) do={
            :local v [:tostr [/ppp profile get ($pids->0) $f]]
            :if ([:len $v] > 0) do={
              :if ([:typeof [:toip $v]] = "ip") do={:set r $v} else={:set r [$poolIp $v]}
            }
          }
        }
      }
      :return $r
    }
    # routing table that mangle sends this address to
    :local ipTbl do={
      :local t ""
      :if ([:typeof [:toip $1]] = "ip") do={
        :foreach r in=[/ip firewall mangle find where chain=prerouting action=mark-routing !disabled src-address~"/"] do={
          :if ([:len $t] = 0) do={:do {:if ([:toip $1] in [/ip firewall mangle get $r src-address]) do={:set t [/ip firewall mangle get $r new-routing-mark]}} on-error={}}
        }
      }
      :return $t
    }
    :local cand [:toarray ""]
    :local isOn [:toarray ""]
    :local svA [:toarray $tmSrv]
    :if ([:typeof [:find $svA "ovpn"]] = "num") do={
      :foreach s in=[/interface ovpn-server server find] do={
        :local k ("ovpn:" . [/interface ovpn-server server get $s name])
        :set ($cand->$k) [$ipTbl [$pfIp [/interface ovpn-server server get $s default-profile] poolIp=$poolIp]]
        :set ($isOn->$k) (![/interface ovpn-server server get $s disabled])
      }
    }
    :if ([:typeof [:find $svA "l2tp"]] = "num") do={
      :set ($cand->"l2tp") [$ipTbl [$pfIp [/interface l2tp-server server get default-profile] poolIp=$poolIp]]
      :set ($isOn->"l2tp") [/interface l2tp-server server get enabled]
    }
    :if ([:typeof [:find $svA "sstp"]] = "num") do={
      :set ($cand->"sstp") [$ipTbl [$pfIp [/interface sstp-server server get default-profile] poolIp=$poolIp]]
      :set ($isOn->"sstp") [/interface sstp-server server get enabled]
    }
    :if ([:typeof [:find $svA "pptp"]] = "num") do={
      :set ($cand->"pptp") [$ipTbl [$pfIp [/interface pptp-server server get default-profile] poolIp=$poolIp]]
      :set ($isOn->"pptp") [/interface pptp-server server get enabled]
    }
    :if ([:typeof [:find $svA "ikev2"]] = "num") do={
      :foreach i in=[/ip ipsec identity find where !dynamic] do={
        :do {
          :local mc [:tostr [/ip ipsec identity get $i mode-config]]
          :local mids [/ip ipsec mode-config find where name=$mc responder=yes]
          :if ([:len $mids] > 0) do={
            :local k ("ikev2:" . [/ip ipsec identity get $i peer])
            :local ap [:tostr [/ip ipsec mode-config get ($mids->0) address-pool]]
            :local ip ""
            :if ([:len $ap] > 0) do={:set ip [$poolIp $ap]} else={:set ip [:tostr [/ip ipsec mode-config get ($mids->0) address]]}
            :set ($cand->$k) [$ipTbl $ip]
            :if (![/ip ipsec identity get $i disabled]) do={:set ($isOn->$k) true} else={:if ([:typeof ($isOn->$k)] != "bool") do={:set ($isOn->$k) false}}
          }
        } on-error={}
      }
    }
    # turn a server off / on: key ovpn:<name> | l2tp | sstp | pptp | ikev2:<peer>
    :local srvSet do={
      :if ([:pick $1 0 5] = "ovpn:") do={
        :local n [:pick $1 5 [:len $1]]
        :if ($2 = "on") do={/interface ovpn-server server enable [find where name=$n]} else={/interface ovpn-server server disable [find where name=$n]}
      }
      :if ($1 = "l2tp") do={:if ($2 = "on") do={/interface l2tp-server server set enabled=yes} else={/interface l2tp-server server set enabled=no}}
      :if ($1 = "sstp") do={:if ($2 = "on") do={/interface sstp-server server set enabled=yes} else={/interface sstp-server server set enabled=no}}
      :if ($1 = "pptp") do={:if ($2 = "on") do={/interface pptp-server server set enabled=yes} else={/interface pptp-server server set enabled=no}}
      :if ([:pick $1 0 6] = "ikev2:") do={
        :local p [:pick $1 6 [:len $1]]
        :if ($2 = "on") do={/ip ipsec identity enable [find where peer=$p !dynamic]} else={/ip ipsec identity disable [find where peer=$p !dynamic]}
      }
    }
    :local srvName do={
      :if ([:pick $1 0 5] = "ovpn:") do={:return ("OVPN " . [:pick $1 5 [:len $1]])}
      :if ([:pick $1 0 6] = "ikev2:") do={:return ("IKEv2 " . [:pick $1 6 [:len $1]])}
      :if ($1 = "l2tp") do={:return "L2TP"}
      :if ($1 = "sstp") do={:return "SSTP"}
      :return "PPTP"
    }
    :foreach k,tb in=$cand do={
      :if ([:len $tb] > 0) do={
        :local nm [$srvName $k]
        :local mk ("," . $k . ",")
        :local tst ($tmSt->("table:" . $tb))
        :if ((($isOn->$k) = true) || ([:typeof [:find $tmOff $mk]] = "num")) do={:set tmSrvMap ($tmSrvMap . $nm . "→" . $tb . " ")}
        :if ([:typeof [:find $tmOff $mk]] = "num") do={
          :if ($tst != "link") do={
            :if ($tmDry = true) do={:put ("[dry] would enable " . $nm)} else={$srvSet $k "on"}
            :local p [:find $tmOff $mk]
            :set tmOff ([:pick $tmOff 0 $p] . "," . [:pick $tmOff ($p + [:len $mk]) [:len $tmOff]])
            :set dirty true
            :set tmQ ($tmQ, ($pre . "▶️ سرور " . $nm . " دوباره فعال شد (جدول " . $tb . " برگشت)"))
            :log info ("[TunnelMonitor] server " . $nm . " enabled again")
          }
        } else={
          :if (($tst = "link") && (($isOn->$k) = true)) do={
            :if ($tmDry = true) do={:put ("[dry] would disable " . $nm)} else={$srvSet $k "off"}
            :set tmOff ($tmOff . $k . ",")
            :set dirty true
            :set tmQ ($tmQ, ($pre . "⏸ سرور " . $nm . " موقتاً غیرفعال شد، چون جدول " . $tb . " مسیر اینترنت ندارد\\nوقتی جدول برگردد، خودکار فعال می‌شود"))
            :log warning ("[TunnelMonitor] server " . $nm . " disabled (table " . $tb . " down)")
          }
        }
        :if ($tmDebug = true) do={:put ("server " . $nm . " -> " . $tb . " table-state=" . $tst)}
      }
    }
  } do={:log error ("[TunnelMonitor] server control error: " . $srvErr)} }

  :local keepSt [:toarray ""]
  :foreach k,v in=$tmSt do={:if ([:len ($rc->$k)] > 0) do={:set ($keepSt->$k) $v}}
  :set tmSt $keepSt

  :if ($dirty && $tmDry != true && [:len [/system script find where name="TunnelMonitorLearn"]] > 0) do={
    /system script set [find where name="TunnelMonitorLearn"] source=(":global tmCapP \"" . $tmCapP . "\"; :global tmCapN \"" . $tmCapN . "\"; :global tmCapT \"" . $tmCapT . "\"; :global tmOff \"" . $tmOff . "\"")
  }
  :if ([:len $tmKuma] > 0 && $tmDry != true) do={
    :do {/tool fetch url=($tmKuma . "?status=up&msg=OK") output=none} on-error={:log warning "[TunnelMonitor] Kuma push failed"}
  }
  :set tmBusy 0
  :if ([:len $tmQ] > 0 && [:len [/system script find where name="TunnelMonitorSend"]] > 0) do={/system script run TunnelMonitorSend}
}

# ---------------------------------------------------------------------
# Daily report
# ---------------------------------------------------------------------
/system script add name=TunnelMonitorReport policy=read,write,policy,test,sensitive source={
  :global tmName
  :global tmPub
  :global tmSt
  :global tmSince
  :global tmRepN
  :global tmRepT
  :global tmRepAt
  :global tmQ
  :if ([:typeof $tmSt] = "array") do={
    :local now [:tonum [/system resource get uptime]]
    :if ([:typeof $tmRepAt] != "num") do={:set tmRepAt 0}
    :if ([:typeof $tmQ] != "array") do={:set tmQ [:toarray ""]}
    :local fmt do={
      :local s [:tonum $1]
      :local h ($s / 3600)
      :local m (($s % 3600) / 60)
      :if ($h > 0) do={:return ($h . " ساعت و " . $m . " دقیقه")}
      :if ($m > 0) do={:return ($m . " دقیقه")}
      :return ($s . " ثانیه")
    }
    :local who $tmName
    :if ([:len $who] = 0) do={:set who [/system identity get name]}
    :if ([:len $tmPub] > 0) do={:set who ($who . " | " . $tmPub)}
    :local ok 0
    :local bad 0
    :local lines ""
    :foreach k,v in=$tmSt do={
      :local n ($tmRepN->$k)
      :if ([:typeof $n] != "num") do={:set n 0}
      :local t ($tmRepT->$k)
      :if ([:typeof $t] != "num") do={:set t 0}
      :local cur ""
      :if ($v != "ok") do={
        :set bad ($bad + 1)
        :local s0 ($tmSince->$k)
        :if ([:typeof $s0] = "num") do={
          :set cur (" | الان قطع، از " . [$fmt ($now - $s0)] . " پیش")
          :local from $s0
          :if ($from < $tmRepAt) do={:set from $tmRepAt}
          :set t ($t + ($now - $from))
        }
      } else={
        :set ok ($ok + 1)
      }
      :local label $k
      :if ([:pick $k 0 6] = "table:") do={:set label ("جدول " . [:pick $k 6 [:len $k]])}
      :local e "🟢"
      :if ($v = "link") do={:set e "🔴"}
      :if ($v = "net") do={:set e "🟠"}
      :if ($n > 0 || $v != "ok") do={
        :set lines ($lines . "\\n" . $e . " " . $label . ": " . $n . " بار قطعی، مجموع " . [$fmt $t] . $cur)
      }
    }
    :local m ("[" . $who . "] 📊 گزارش روزانه\\nسالم: " . $ok . " | مشکل‌دار: " . $bad)
    :if ([:len $lines] > 0) do={:set m ($m . "\\n" . $lines)} else={:set m ($m . "\\nدر ۲۴ ساعت گذشته هیچ قطعی‌ای نبود.")}
    :set m ($m . "\\n\\nuptime روتر: " . [/system resource get uptime])
    :set tmQ ($tmQ, $m)
    :set tmRepN [:toarray ""]
    :set tmRepT [:toarray ""]
    :set tmRepAt $now
    :if ([:len [/system script find where name="TunnelMonitorSend"]] > 0) do={/system script run TunnelMonitorSend}
  }
}

# ---------------------------------------------------------------------
# Schedulers
# ---------------------------------------------------------------------
:put "[TunnelMonitor] installing schedulers..."
/system scheduler add name=TunnelMonitorBoot start-time=startup interval=0 policy=read,write,policy,test,sensitive comment="TunnelMonitor: reload settings after reboot" on-event="/system script run TunnelMonitorConfig; /system script run TunnelMonitorLearn; :global tmBoot true"
:if ($repAt != "no") do={
  /system scheduler add name=TunnelMonitorDaily start-time=$repAt interval=1d policy=read,write,policy,test,sensitive comment="TunnelMonitor: daily report" on-event="/system script run TunnelMonitorReport"
}

# ---------------------------------------------------------------------
# First run: learn which tunnels answer ping, then send a summary
# ---------------------------------------------------------------------
:global tmSt
:global tmPend
:global tmCnt
:global tmPendT
:global tmSince
:global tmWhy
:global tmRs
:global tmRsT
:global tmQ
:global tmRepN
:global tmRepT
:global tmRepAt
:global tmCapP
:global tmCapN
:global tmCapT
:global tmBusy
:global tmBoot
:set tmSt [:toarray ""]
:set tmPend [:toarray ""]
:set tmCnt [:toarray ""]
:set tmPendT [:toarray ""]
:set tmSince [:toarray ""]
:set tmWhy [:toarray ""]
:set tmRs [:toarray ""]
:set tmRsT [:toarray ""]
:set tmQ [:toarray ""]
:set tmRepN [:toarray ""]
:set tmRepT [:toarray ""]
:set tmRepAt [:tonum [/system resource get uptime]]
:set tmCapP ","
:set tmCapN ","
:set tmCapT ","
:set tmBusy 0
:set tmBoot false
/system script run TunnelMonitorConfig

:put "[TunnelMonitor] first check (learning which tunnels answer ping)..."
/system script run TunnelMonitor

:global tmPub
:local who $tmName
:if ([:len $who] = 0) do={:set who [/system identity get name]}
:if ([:len $tmPub] > 0) do={:set who ($who . " | " . $tmPub)}
:local full ""
:local pingOnly ""
:local runOnly ""
:local cnt 0
:local tWatch ""
:local tIdle ""
:local tCnt 0
:foreach k,v in=$tmSt do={
  :if ([:pick $k 0 6] = "table:") do={
    :local tn [:pick $k 6 [:len $k]]
    :if ([:typeof [:find $tmCapT ("," . $tn . ",")]] = "num") do={:set tWatch ($tWatch . $tn . " "); :set tCnt ($tCnt + 1)} else={:set tIdle ($tIdle . $tn . " ")}
  } else={
  :set cnt ($cnt + 1)
  :local key ("," . $k . ",")
  :if ([:typeof [:find $tmCapN $key]] = "num") do={
    :set full ($full . $k . " ")
  } else={
    :if ([:typeof [:find $tmCapP $key]] = "num") do={:set pingOnly ($pingOnly . $k . " ")} else={:set runOnly ($runOnly . $k . " ")}
  }
  }
}
:local modeFa "مانیتور (فقط هشدار)"
:if ($mode = "advanced") do={:set modeFa "پیشرفته (خارج کردن کاربران جدولِ قطع)"}
:local msg ("[" . $who . "] ✅ مانیتور تانل نصب شد\\nحالت: " . $modeFa . "\\nتعداد تانل: " . $cnt)
:if ([:len $full] > 0) do={:set msg ($msg . "\\n\\nپینگ + اینترنت: " . $full)}
:if ([:len $pingOnly] > 0) do={:set msg ($msg . "\\n\\nفقط پینگ: " . $pingOnly)}
:if ([:len $runOnly] > 0) do={:set msg ($msg . "\\n\\nبدون پاسخ پینگ (فقط وضعیت running): " . $runOnly)}
:if ([:len $tWatch] > 0) do={:set msg ($msg . "\\n\\nجدول‌های پایش‌شده (" . $tCnt . "): " . $tWatch)}
:if ([:len $tIdle] > 0) do={:set msg ($msg . "\\n\\nجدول‌های بدون مسیر فعال (پایش نمی‌شوند تا یک بار مسیر بگیرند): " . $tIdle)}
:if ($srv != "no") do={
  :if ([:len $tmSrvMap] > 0) do={
    :set msg ($msg . "\\n\\nسرورها ← جدول (با قطع جدول، سرور موقتاً غیرفعال می‌شود): " . $tmSrvMap)
  } else={
    :set msg ($msg . "\\n\\nسرورها: هیچ سروری به جدول‌ها وصل پیدا نشد")
  }
}
:if ([:len $tmTgRelay] > 0) do={:set msg ($msg . "\\n\\nرلهٔ تلگرام: فعال")}
:set msg ($msg . "\\n\\nمسیر تلگرام: " . $tgInfo)
:set tmQ ($tmQ, $msg)
# the new Telegram route may need a few seconds (check-gateway) - retry
:local try 0
:while ($try < 4 && [:len $tmQ] > 0) do={
  :if ($try > 0) do={:delay 10s}
  /system script run TunnelMonitorSend
  :set try ($try + 1)
}

/system scheduler add name=TunnelMonitorSched start-time=startup interval=1m policy=read,write,policy,test,sensitive comment="TunnelMonitor: check tunnels" on-event="/system script run TunnelMonitor"
:put ""
:put ("[TunnelMonitor] tunnels watched: " . $cnt)
:put ("  ping + internet : " . $full)
:put ("  ping only       : " . $pingOnly)
:put ("  running only    : " . $runOnly)
:put ("[TunnelMonitor] routing tables watched: " . $tWatch)
:put ("  no working route now (ignored): " . $tIdle)
:if ($tmDry != true) do={
  :if ([:len $tmQ] = 0) do={
    :put "[TunnelMonitor] OK - test message sent to Telegram."
  } else={
    :put "[TunnelMonitor] WARNING - Telegram not reachable yet; the message is queued and will be retried every minute."
  }
}
:put "[TunnelMonitor] Done. Log: /log print where message~\"TunnelMonitor\""
