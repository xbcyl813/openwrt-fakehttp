#!/bin/sh
# FakeHTTP OpenWrt 控制脚本：环境自检、fw4 规则构建/清理、24h 日志管理与状态输出

. /lib/functions.sh
. /usr/share/libubox/jshn.sh

LOG_FILE="/tmp/fakehttp.log"
PROG_BIN="/usr/sbin/fakehttp"
NFT_TABLE_4="ip fakehttp_fw4"
NFT_TABLE_6="ip6 fakehttp_fw4"
CUTOFF_SEC=86400
PAYLOAD_FIRST_ITEM=1

load_fh_config() {
	[ -f /etc/config/fakehttp ] || touch /etc/config/fakehttp
	config_load fakehttp 2>/dev/null || true
}

check_env_json() {
	local nft_ok=0 mod_nft_q=0 nfq_dev_ok=0 tmp_avail_kb=0
	local issues=""

	if command -v nft >/dev/null 2>&1 && nft list ruleset >/dev/null 2>&1; then
		nft_ok=1
	else
		issues="${issues}未检测到可用的 nftables (nft) fw4 防火墙命令；"
	fi

	if [ -d /sys/module/nft_queue ] || grep -qw nft_queue /proc/modules 2>/dev/null; then
		mod_nft_q=1
	fi

	if [ -e /dev/net/netfilter/nfnetlink_queue ] || [ "$mod_nft_q" -eq 1 ] || grep -qw nfnetlink_queue /proc/modules 2>/dev/null; then
		nfq_dev_ok=1
	else
		issues="${issues}缺少 NFQUEUE 内核模块（请安装 kmod-nft-queue 或检查内核模块编译选项）；"
	fi

	tmp_avail_kb=$(df -k /tmp 2>/dev/null | awk 'NR==2 {print $4}')
	[ -z "$tmp_avail_kb" ] && tmp_avail_kb=0

	json_init
	json_add_boolean nft_ok "$nft_ok"
	json_add_boolean mod_nft_q "$mod_nft_q"
	json_add_boolean nfq_dev_ok "$nfq_dev_ok"
	json_add_int tmp_avail_kb "$tmp_avail_kb"
	json_add_string issues "$issues"
	json_dump
}

parse_ports_nft() {
	local raw="$1"
	local items=""
	local tok start end p count=0

	raw=$(printf '%s' "$raw" | tr ',;，；' ' ')
	for tok in $raw; do
		[ "$count" -ge 64 ] && break
		case "$tok" in
			*-*)
				start="${tok%-*}"
				end="${tok#*-}"
				case "$start" in ''|*[!0-9]*) continue ;; esac
				case "$end" in ''|*[!0-9]*) continue ;; esac
				if [ "$start" -ge 1 ] && [ "$end" -le 65535 ] && [ "$start" -le "$end" ]; then
					items="${items}${items:+, }${start}-${end}"
					count=$((count + 1))
				fi
				;;
			*)
				p="$tok"
				case "$p" in ''|*[!0-9]*) continue ;; esac
				if [ "$p" -ge 1 ] && [ "$p" -le 65535 ]; then
					items="${items}${items:+, }${p}"
					count=$((count + 1))
				fi
				;;
		esac
	done
	printf "%s" "$items"
}

collect_ifaces_csv() {
	local list=""
	add_iface_item() {
		local v="$1"
		[ -n "$v" ] || return 0
		list="${list}${list:+, }\"$v\""
	}
	config_list_foreach config iface add_iface_item
	printf "%s" "$list"
}

cleanup_fw4_rules() {
	nft delete table $NFT_TABLE_4 >/dev/null 2>&1 || true
	nft delete table $NFT_TABLE_6 >/dev/null 2>&1 || true
}

apply_fw4_rules() {
	local enabled skipfw bypass_lan exclude_ports fwmark fwmask nfqnum ip_family direction alliface
	local port_set_expr="" ifaces_nft="" do_in=0 do_out=0

	load_fh_config
	config_get_bool enabled config enabled 0
	[ "$enabled" -eq 1 ] || {
		cleanup_fw4_rules
		return 0
	}

	config_get_bool skipfw config skipfw 0
	[ "$skipfw" -eq 1 ] && {
		cleanup_fw4_rules
		return 0
	}

	config_get_bool alliface config alliface 0
	config_get direction config direction "both"
	config_get_bool bypass_lan config bypass_lan 1
	config_get exclude_ports config exclude_ports ""
	config_get fwmark config fwmark "0x8000"
	config_get fwmask config fwmask "0"
	config_get nfqnum config nfqnum "512"
	config_get ip_family config ip_family "dual"

	[ -z "$fwmask" ] || [ "$fwmask" = "0" ] && fwmask="$fwmark"

	case "$direction" in
		inbound)
			do_in=1
			do_out=0
			;;
		outbound)
			do_in=0
			do_out=1
			;;
		both|*)
			do_in=1
			do_out=1
			;;
	esac

	port_set_expr=$(parse_ports_nft "$exclude_ports")
	ifaces_nft=$(collect_ifaces_csv)

	cleanup_fw4_rules

	if [ "$ip_family" = "dual" ] || [ "$ip_family" = "ipv4" ]; then
		{
			echo "table ip fakehttp_fw4 {"
			echo "  chain fh_filter {"
			echo "    type filter hook prerouting priority mangle - 10; policy accept;"
			echo "    ip saddr 127.0.0.0/8 return;"
			echo "    ip daddr 127.0.0.0/8 return;"
			echo "    ip saddr 224.0.0.0/3 return;"
			echo "    ip daddr 224.0.0.0/3 return;"
			if [ "$bypass_lan" -eq 1 ]; then
				echo "    ip saddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16 } return;"
				echo "    ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16 } return;"
			fi
			if [ "$alliface" -eq 0 ]; then
				if [ -z "$ifaces_nft" ]; then
					echo "    return;"
				elif [ "$do_in" -eq 1 ] && [ "$do_out" -eq 1 ]; then
					echo "    iifname != { $ifaces_nft } oifname != { $ifaces_nft } return;"
				elif [ "$do_in" -eq 1 ]; then
					echo "    iifname != { $ifaces_nft } return;"
				elif [ "$do_out" -eq 1 ]; then
					echo "    oifname != { $ifaces_nft } return;"
				fi
			fi
			if [ -n "$port_set_expr" ]; then
				echo "    tcp sport { $port_set_expr } return;"
				echo "    tcp dport { $port_set_expr } return;"
			fi
			echo "    meta mark and $fwmask == $fwmark return;"
			echo "    tcp flags & (syn | fin | rst) == syn queue num $nfqnum bypass;"
			echo "    tcp flags & (syn | ack | fin | rst) == ack ct packets 2-4 queue num $nfqnum bypass;"
			echo "  }"
			echo "}"
		} | nft -f -
	fi

	if [ "$ip_family" = "dual" ] || [ "$ip_family" = "ipv6" ]; then
		{
			echo "table ip6 fakehttp_fw4 {"
			echo "  chain fh_filter {"
			echo "    type filter hook prerouting priority mangle - 10; policy accept;"
			echo "    ip6 saddr ::1/128 return;"
			echo "    ip6 daddr ::1/128 return;"
			echo "    ip6 saddr ff00::/8 return;"
			echo "    ip6 daddr ff00::/8 return;"
			if [ "$bypass_lan" -eq 1 ]; then
				echo "    ip6 saddr { ::/127, ::ffff:0:0/96, 64:ff9b::/96, 64:ff9b:1::/48, 2002::/16, fc00::/7, fe80::/10 } return;"
				echo "    ip6 daddr { ::/127, ::ffff:0:0/96, 64:ff9b::/96, 64:ff9b:1::/48, 2002::/16, fc00::/7, fe80::/10 } return;"
			fi
			if [ "$alliface" -eq 0 ]; then
				if [ -z "$ifaces_nft" ]; then
					echo "    return;"
				elif [ "$do_in" -eq 1 ] && [ "$do_out" -eq 1 ]; then
					echo "    iifname != { $ifaces_nft } oifname != { $ifaces_nft } return;"
				elif [ "$do_in" -eq 1 ]; then
					echo "    iifname != { $ifaces_nft } return;"
				elif [ "$do_out" -eq 1 ]; then
					echo "    oifname != { $ifaces_nft } return;"
				fi
			fi
			if [ -n "$port_set_expr" ]; then
				echo "    tcp sport { $port_set_expr } return;"
				echo "    tcp dport { $port_set_expr } return;"
			fi
			echo "    meta mark and $fwmask == $fwmark return;"
			echo "    tcp flags & (syn | fin | rst) == syn queue num $nfqnum bypass;"
			echo "    tcp flags & (syn | ack | fin | rst) == ack ct packets 2-4 queue num $nfqnum bypass;"
			echo "  }"
			echo "}"
		} | nft -f -
	fi
}

line_to_epoch() {
	local ts="$1"
	local ep=""

	ep=$(date -d "$ts" +%s 2>/dev/null) || ep=""
	if [ -n "$ep" ] && [ "$ep" -gt 0 ] 2>/dev/null; then
		printf "%s" "$ep"
		return 0
	fi

	local ts_iso
	ts_iso=$(printf "%s" "$ts" | tr ' ' 'T')
	ep=$(date -d "$ts_iso" +%s 2>/dev/null) || ep=""
	if [ -n "$ep" ] && [ "$ep" -gt 0 ] 2>/dev/null; then
		printf "%s" "$ep"
		return 0
	fi

	printf "0"
}

prune_log_24h() {
	local file="${1:-$LOG_FILE}"
	local now_sec min_sec tmp_file avail line ts ep

	[ -f "$file" ] || return 0

	avail=$(df -k /tmp 2>/dev/null | awk 'NR==2 {print $4}')
	if [ -n "$avail" ] && [ "$avail" -lt 512 ]; then
		: > "$file"
		return 0
	fi

	now_sec=$(date +%s 2>/dev/null || echo 0)
	[ "$now_sec" -le 0 ] && return 0
	min_sec=$((now_sec - CUTOFF_SEC))

	tmp_file="${file}.tmp.$$"
	: > "$tmp_file"

	while IFS= read -r line || [ -n "$line" ]; do
		ts=$(printf "%s\n" "$line" | sed -n 's/.*\([0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9] [0-9][0-9]:[0-9][0-9]:[0-9][0-9]\).*/\1/p' | head -n 1)
		if [ -n "$ts" ]; then
			ep=$(line_to_epoch "$ts")
			if [ "$ep" -gt 0 ] && [ "$ep" -lt "$min_sec" ]; then
				continue
			fi
		fi
		printf "%s\n" "$line" >> "$tmp_file"
	done < "$file"

	mv "$tmp_file" "$file" 2>/dev/null || rm -f "$tmp_file"
}

find_running_pid() {
	local pid="" exe=""

	if command -v ubus >/dev/null 2>&1; then
		local svc_json
		svc_json=$(ubus call service list '{"name":"fakehttp"}' 2>/dev/null)
		if [ -n "$svc_json" ]; then
			pid=$(printf '%s' "$svc_json" | jsonfilter -e '@.fakehttp.instances[*].pid' 2>/dev/null | head -n 1)
			if [ -n "$pid" ] && [ -d "/proc/$pid" ]; then
				printf "%s" "$pid"
				return 0
			fi
		fi
	fi

	for p in /proc/[0-9]*; do
		[ -d "$p" ] || continue
		exe=$(readlink "$p/exe" 2>/dev/null)
		if [ "$exe" = "$PROG_BIN" ]; then
			printf "%s" "${p#/proc/}"
			return 0
		fi
	done

	return 1
}

emit_payload_json_item() {
	local ptype="$1" plabel="$2" pval="$3" esc
	[ -n "$pval" ] || return 0
	esc=$(printf '%s' "$pval" | tr -d '\000-\037' | sed 's/\\/\\\\/g; s/"/\\"/g')
	[ "$PAYLOAD_FIRST_ITEM" -eq 0 ] && printf ","
	printf '{"type":"%s","label":"%s","value":"%s"}' "$ptype" "$plabel" "$esc"
	PAYLOAD_FIRST_ITEM=0
}

collect_active_payloads_json() {
	local http_enabled https_enabled custom_enabled

	PAYLOAD_FIRST_ITEM=1
	load_fh_config
	config_get_bool http_enabled config http_enabled 0
	config_get_bool https_enabled config https_enabled 0
	config_get_bool custom_enabled config custom_enabled 0

	printf "["

	if [ "$http_enabled" -eq 1 ]; then
		add_http_item() { emit_payload_json_item "http" "HTTP (-h)" "$1"; }
		config_list_foreach config http_host add_http_item
	fi

	if [ "$https_enabled" -eq 1 ]; then
		add_https_item() { emit_payload_json_item "https" "HTTPS (-e)" "$1"; }
		config_list_foreach config https_host add_https_item
	fi

	if [ "$custom_enabled" -eq 1 ]; then
		add_custom_item() { emit_payload_json_item "custom" "自定义文件 (-b)" "$1"; }
		config_list_foreach config custom_payload add_custom_item
	fi

	printf "]"
}

get_status_json() {
	local running=0 pid="" backend="nft (fw4)" nfqnum="512" ifaces_str="" skipfw=0
	local direction="both" ip_family="dual"
	local log_enabled=0 log_lines=0 log_content="" active_payloads_json="[]"

	pid=$(find_running_pid)
	if [ -n "$pid" ]; then
		running=1
	fi

	load_fh_config
	config_get nfqnum config nfqnum "512"
	config_get direction config direction "both"
	config_get ip_family config ip_family "dual"
	config_get_bool log_enabled config log_enabled 0
	config_get_bool skipfw config skipfw 0

	if [ "$skipfw" -eq 1 ]; then
		backend="none (skipfw)"
	else
		backend="nft (fw4)"
	fi

	handle_iface_item() {
		ifaces_str="${ifaces_str}${ifaces_str:+, }$1"
	}
	config_list_foreach config iface handle_iface_item
	[ -z "$ifaces_str" ] && ifaces_str="未选择"

	active_payloads_json=$(collect_active_payloads_json)

	if [ "$log_enabled" -eq 1 ] && [ -f "$LOG_FILE" ]; then
		prune_log_24h "$LOG_FILE"
		log_lines=$(wc -l < "$LOG_FILE" 2>/dev/null || echo 0)
		log_content=$(tail -n 200 "$LOG_FILE" 2>/dev/null)
	fi

	json_init
	json_add_boolean running "$running"
	json_add_string pid "$pid"
	json_add_string backend "$backend"
	json_add_string nfqnum "$nfqnum"
	json_add_string direction "$direction"
	json_add_string ip_family "$ip_family"
	json_add_string interfaces "$ifaces_str"
	json_add_boolean log_enabled "$log_enabled"
	json_add_int log_lines "$log_lines"
	json_add_string log_content "$log_content"
	json_add_string active_payloads "$active_payloads_json"
	json_dump
}

case "$1" in
	check-env)
		check_env_json
		;;
	apply-fw4)
		apply_fw4_rules
		;;
	cleanup-fw4)
		cleanup_fw4_rules
		;;
	prune-log)
		prune_log_24h "$LOG_FILE"
		;;
	clear-log)
		: > "$LOG_FILE"
		;;
	status)
		get_status_json
		;;
	*)
		echo "Usage: $0 {check-env|apply-fw4|cleanup-fw4|prune-log|clear-log|status}" >&2
		exit 1
		;;
esac