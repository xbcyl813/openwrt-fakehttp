#!/bin/sh
# FakeHTTP OpenWrt 控制脚本：环境自检、fw4 规则构建/清理、24h 日志管理、二进制载荷测试抓取与状态输出

. /lib/functions.sh
. /usr/share/libubox/jshn.sh

LOG_FILE="/tmp/fakehttp.log"
PROG_BIN="/usr/sbin/fakehttp"
PAYLOAD_DIR="/etc/fakehttp/payloads"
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
	local lan4_set="{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16 }"
	local lan6_set="{ ::/127, ::ffff:0:0/96, 64:ff9b::/96, 64:ff9b:1::/48, 2002::/16, fc00::/7, fe80::/10 }"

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
				case "$direction" in
					outbound)
						echo "    ip daddr $lan4_set return;"
						;;
					inbound)
						echo "    ip saddr $lan4_set return;"
						;;
					both|*)
						echo "    ip saddr $lan4_set ip daddr $lan4_set return;"
						;;
				esac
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
				case "$direction" in
					outbound)
						echo "    ip6 daddr $lan6_set return;"
						;;
					inbound)
						echo "    ip6 saddr $lan6_set return;"
						;;
					both|*)
						echo "    ip6 saddr $lan6_set ip6 daddr $lan6_set return;"
						;;
				esac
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

emit_capture_result() {
	local ok="$1" msg="$2" proto="$3" host="$4" port="$5" resolved_ip="$6" file_path="$7" file_name="$8" size="$9"
	json_init
	json_add_boolean ok "$ok"
	json_add_string message "$msg"
	json_add_string protocol "$proto"
	json_add_string host "$host"
	json_add_int port "${port:-0}"
	json_add_string resolved_ip "$resolved_ip"
	json_add_string file_path "$file_path"
	json_add_string file_name "$file_name"
	json_add_int size "${size:-0}"
	json_dump
}

resolve_target_ip() {
	local host="$1" ip=""
	if command -v nslookup >/dev/null 2>&1; then
		ip=$(nslookup "$host" 2>/dev/null | awk '
			/^Server:/ { in_srv=1; next }
			/^Name:/ { in_srv=0; next }
			/^Address([[:space:]]+[0-9]+)?:/ {
				if (in_srv) next
				line=$0
				sub(/^Address([[:space:]]+[0-9]+)?:[[:space:]]*/, "", line)
				sub(/[[:space:]].*$/, "", line)
				sub(/#[0-9]+$/, "", line)
				if (line != "" && line !~ /^127\.0\.0\./ && line != "::1") {
					print line
					exit
				}
			}
		')
	fi
	if [ -z "$ip" ] && command -v getent >/dev/null 2>&1; then
		ip=$(getent hosts "$host" 2>/dev/null | awk '$1 !~ /^127\.0\.0\./ && $1 != "::1" {print $1; exit}')
	fi
	printf "%s" "$ip"
}

tiny_wait_100ms() {
	if command -v usleep >/dev/null 2>&1; then
		usleep 100000 2>/dev/null || sleep 1
	else
		sleep 1
	fi
}

run_with_timeout() {
	local sec="$1"
	shift
	local cmd_pid="" killer_pid="" rc=0

	if command -v timeout >/dev/null 2>&1; then
		timeout -k 1 "$sec" "$@"
		return $?
	fi

	"$@" &
	cmd_pid=$!
	(
		sleep "$sec" 2>/dev/null || true
		kill -TERM "$cmd_pid" 2>/dev/null || true
		sleep 1 2>/dev/null || true
		kill -KILL "$cmd_pid" 2>/dev/null || true
	) </dev/null >/dev/null 2>&1 &
	killer_pid=$!

	wait "$cmd_pid" 2>/dev/null
	rc=$?
	kill "$killer_pid" 2>/dev/null || true
	wait "$killer_pid" 2>/dev/null || true
	return "$rc"
}

probe_remote_endpoint() {
	local proto="$1" host="$2" port="$3" path="$4"
	local url="${proto}://${host}:${port}${path}"
	local code=""

	if command -v curl >/dev/null 2>&1; then
		code=$(run_with_timeout 8 curl -k -s -o /dev/null -w '%{http_code}' --connect-timeout 4 --max-time 6 \
			-A "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36" \
			"$url" 2>/dev/null || true)
		if [ -n "$code" ] && [ "$code" != "000" ]; then
			printf "HTTP %s" "$code"
			return 0
		fi
		return 1
	fi

	if command -v uclient-fetch >/dev/null 2>&1; then
		if run_with_timeout 8 uclient-fetch --no-check-certificate -q -T 5 -O /dev/null "$url" >/dev/null 2>&1; then
			printf "连接成功 (uclient-fetch)"
			return 0
		fi
	fi

	if [ "$proto" = "https" ] && command -v openssl >/dev/null 2>&1; then
		if printf 'Q\n' | run_with_timeout 6 openssl s_client -connect "${host}:${port}" -servername "$host" -brief >/dev/null 2>&1; then
			printf "TLS 握手成功"
			return 0
		fi
	fi

	if command -v nc >/dev/null 2>&1; then
		if run_with_timeout 5 nc -z -w 3 "$host" "$port" >/dev/null 2>&1; then
			printf "TCP 端口可达"
			return 0
		fi
	fi

	return 1
}

capture_local_tls_client_hello() {
	local sni="$1" out_file="$2"
	local port_file="/tmp/fh_cap_port.$$"
	local ready_file="/tmp/fh_cap_ready.$$"
	local helper_script="/tmp/fh_cap_srv.$$"
	local msg_log="/tmp/fh_cap_msg.$$"
	local cap_pid="" local_port="" i=0

	rm -f "$port_file" "$ready_file" "$out_file" "$helper_script" "$msg_log"

	# 1. 优先尝试 Lua nixio 监听本地回环捕获原始字节（严格按首个 TLS Record 5 + rec_len 截取）
	if command -v lua >/dev/null 2>&1 && lua -e 'local ok, n = pcall(require, "nixio"); os.exit((ok and n and n.bind) and 0 or 1)' >/dev/null 2>&1; then
		cat <<'EOF' > "$helper_script"
local nixio = require("nixio")
local port_file, ready_file, out_file = arg[1], arg[2], arg[3]

local srv, err = nixio.bind("127.0.0.1", 0, "inet", "stream")
if not srv then os.exit(1) end
srv:setsockopt("socket", "reuseaddr", 1)
srv:listen(1)

local _, port = srv:getsockname()
local pf = io.open(port_file, "w")
if pf then pf:write(tostring(port)); pf:close() end
local rf = io.open(ready_file, "w")
if rf then rf:write("1"); rf:close() end

local poll_res = nixio.poll({{ fd = srv, events = nixio.poll_flags("in") }}, 5000)
if poll_res and poll_res > 0 then
	local cli = srv:accept()
	if cli then
		local chunks = {}
		local total = 0
		while total < 1200 do
			local r = nixio.poll({{ fd = cli, events = nixio.poll_flags("in") }}, 1500)
			if not r or r <= 0 then break end
			local data = cli:recv(1200 - total)
			if not data or #data == 0 then break end
			chunks[#chunks + 1] = data
			total = total + #data
			local full = table.concat(chunks)
			if #full >= 5 then
				local b3 = string.byte(full, 4) or 0
				local b4 = string.byte(full, 5) or 0
				local rec_len = b3 * 256 + b4
				local target_len = 5 + rec_len
				if target_len > 5 and #full >= target_len then
					full = string.sub(full, 1, target_len)
					chunks = { full }
					break
				end
			end
		end
		local buf = string.sub(table.concat(chunks), 1, 1200)
		if #buf > 0 then
			local of = io.open(out_file, "wb")
			if of then of:write(buf); of:close() end
		end
		pcall(function() cli:close() end)
	end
end
pcall(function() srv:close() end)
EOF
		lua "$helper_script" "$port_file" "$ready_file" "$out_file" </dev/null >/dev/null 2>&1 &
		cap_pid=$!

		while [ "$i" -lt 40 ]; do
			if [ -s "$ready_file" ] && [ -s "$port_file" ]; then
				local_port=$(cat "$port_file" 2>/dev/null)
				break
			fi
			i=$((i + 1))
			tiny_wait_100ms
		done

		if [ -n "$local_port" ] && command -v openssl >/dev/null 2>&1; then
			printf 'Q\n' | run_with_timeout 4 openssl s_client -connect "127.0.0.1:${local_port}" -servername "$sni" \
				-curves X25519:P-256:P-384 >/dev/null 2>&1 || \
			printf 'Q\n' | run_with_timeout 4 openssl s_client -connect "127.0.0.1:${local_port}" -servername "$sni" >/dev/null 2>&1 || true
		fi

		tiny_wait_100ms
		if [ -n "$cap_pid" ] && kill -0 "$cap_pid" >/dev/null 2>&1; then
			kill "$cap_pid" >/dev/null 2>&1 || true
		fi
		[ -n "$cap_pid" ] && wait "$cap_pid" 2>/dev/null || true
		rm -f "$port_file" "$ready_file" "$helper_script" "$msg_log"
		[ -s "$out_file" ] && return 0
	fi

	# 2. 兜底：使用 openssl s_client -curves X25519:P-256:P-384 -msg 抓取并严格按首个完整 TLS Record（5 + rec_len）截取
	if command -v openssl >/dev/null 2>&1 && command -v lua >/dev/null 2>&1; then
		printf 'Q\n' | run_with_timeout 5 openssl s_client -connect "${sni}:443" -servername "$sni" \
			-curves X25519:P-256:P-384 -msg >"$msg_log" 2>&1 || true
		if [ ! -s "$msg_log" ]; then
			printf 'Q\n' | run_with_timeout 5 openssl s_client -connect "${sni}:443" -servername "$sni" \
				-msg >"$msg_log" 2>&1 || true
		fi

		cat <<'EOF' > "$helper_script"
local in_path, out_path = arg[1], arg[2]
local f = io.open(in_path, "r")
if not f then os.exit(1) end

local sending = false
local hex_bytes = {}
local target_len = nil

for line in f:lines() do
	if line:match("^%s*>>>") then
		sending = true
	elseif line:match("^%s*<<<") then
		if #hex_bytes > 0 then break end
		sending = false
	elseif sending then
		local body = line:match("^%s*[0-9a-fA-F]+%s*%-%s*(.+)$")
		if body then
			body = body:match("^(.-)%s+%-") or body
			for byte_hex in body:gmatch("%f[%x][0-9a-fA-F][0-9a-fA-F]%f[^%x]") do
				hex_bytes[#hex_bytes + 1] = tonumber(byte_hex, 16)
				if not target_len and #hex_bytes >= 5 then
					local b3 = hex_bytes[4] or 0
					local b4 = hex_bytes[5] or 0
					local rec_len = b3 * 256 + b4
					if rec_len > 0 then
						target_len = 5 + rec_len
					end
				end
				if target_len and #hex_bytes >= target_len then
					break
				end
				if #hex_bytes >= 1200 then
					break
				end
			end
			if target_len and #hex_bytes >= target_len then
				break
			end
			if #hex_bytes >= 1200 then
				break
			end
		end
	end
end
f:close()

if #hex_bytes == 0 then os.exit(1) end

local limit = #hex_bytes
if target_len and #hex_bytes >= target_len then
	limit = target_len
end
if limit > 1200 then
	limit = 1200
end

local of = io.open(out_path, "wb")
if not of then os.exit(1) end
for i = 1, limit do
	of:write(string.char(hex_bytes[i]))
end
of:close()
os.exit(0)
EOF
		if lua "$helper_script" "$msg_log" "$out_file" >/dev/null 2>&1 && [ -s "$out_file" ]; then
			rm -f "$port_file" "$ready_file" "$helper_script" "$msg_log"
			return 0
		fi
	fi

	rm -f "$port_file" "$ready_file" "$helper_script" "$msg_log"
	return 2
}

build_http_payload_file() {
	local host="$1" port="$2" path="$3" out_file="$4"
	local host_hdr="$host"
	[ "$port" != "80" ] && host_hdr="${host}:${port}"

	printf 'GET %s HTTP/1.1\r\nHost: %s\r\nConnection: keep-alive\r\nUpgrade-Insecure-Requests: 1\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8\r\nAccept-Language: zh-CN,zh;q=0.9,en;q=0.8\r\nAccept-Encoding: gzip, deflate\r\n\r\n' \
		"$path" "$host_hdr" | head -c 1200 > "$out_file"
	[ -s "$out_file" ]
}

capture_payload_json() {
	local raw_target="$1"
	local mode="${2:-auto}"
	local custom_name="$3"
	local scheme="" rest="" hostport="" path="/" host="" port=""
	local resolved_ip="" chosen_proto="" probe_info=""
	local tmp_bin="/tmp/fh_capture_$$.bin"
	local safe_base="" final_name="" final_path="" file_size=0
	local cap_rc=0 p_https="" p_http=""

	raw_target=$(printf '%s' "$raw_target" | tr -d ' \t\r\n')
	if [ -z "$raw_target" ]; then
		emit_capture_result 0 "请输入目标域名或 URL。" "" "" 0 "" "" "" 0
		return 1
	fi

	case "$raw_target" in
		https://*)
			scheme="https"
			rest="${raw_target#https://}"
			;;
		http://*)
			scheme="http"
			rest="${raw_target#http://}"
			;;
		*://*)
			emit_capture_result 0 "仅支持 http:// 或 https:// 协议前缀。" "" "" 0 "" "" "" 0
			return 1
			;;
		*)
			rest="$raw_target"
			;;
	esac

	case "$rest" in
		*/*)
			hostport="${rest%%/*}"
			path="/${rest#*/}"
			;;
		*)
			hostport="$rest"
			path="/"
			;;
	esac

	case "$hostport" in
		*:*)
			host="${hostport%%:*}"
			port="${hostport#*:}"
			;;
		*)
			host="$hostport"
			port=""
			;;
	esac

	if [ -z "$host" ] || [ "${#host}" -gt 253 ]; then
		emit_capture_result 0 "目标域名长度无效（需 1~253 字符）。" "" "$host" 0 "" "" "" 0
		return 1
	fi
	case "$host" in
		*[!a-zA-Z0-9.-]*|.*|*..*|*.)
			emit_capture_result 0 "目标域名格式非法，仅允许字母、数字、点号和连字符。" "" "$host" 0 "" "" "" 0
			return 1
			;;
	esac

	if [ -n "$port" ]; then
		case "$port" in ''|*[!0-9]*)
			emit_capture_result 0 "目标端口号非法。" "" "$host" 0 "" "" "" 0
			return 1
			;;
		esac
		if [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
			emit_capture_result 0 "目标端口号超出 1~65535 范围。" "" "$host" 0 "" "" "" 0
			return 1
		fi
	fi

	case "$mode" in
		http|https|auto) ;;
		*) mode="auto" ;;
	esac
	[ "$mode" = "auto" ] && [ -n "$scheme" ] && mode="$scheme"

	resolved_ip=$(resolve_target_ip "$host")
	if [ -z "$resolved_ip" ]; then
		emit_capture_result 0 "DNS 解析失败：无法解析域名 ${host}，请检查网络或域名拼写。" "$mode" "$host" "${port:-0}" "" "" "" 0
		return 1
	fi

	if [ "$mode" = "https" ]; then
		[ -z "$port" ] && port=443
		probe_info=$(probe_remote_endpoint "https" "$host" "$port" "$path") || {
			emit_capture_result 0 "HTTPS 连通性测试失败：无法连接到 ${host}:${port}（${resolved_ip}）。" "https" "$host" "$port" "$resolved_ip" "" "" 0
			return 1
		}
		chosen_proto="https"
	elif [ "$mode" = "http" ]; then
		[ -z "$port" ] && port=80
		probe_info=$(probe_remote_endpoint "http" "$host" "$port" "$path") || {
			emit_capture_result 0 "HTTP 连通性测试失败：无法连接到 ${host}:${port}（${resolved_ip}）。" "http" "$host" "$port" "$resolved_ip" "" "" 0
			return 1
		}
		chosen_proto="http"
	else
		p_https="${port:-443}"
		p_http="${port:-80}"
		if probe_info=$(probe_remote_endpoint "https" "$host" "$p_https" "$path"); then
			chosen_proto="https"
			port="$p_https"
		elif probe_info=$(probe_remote_endpoint "http" "$host" "$p_http" "$path"); then
			chosen_proto="http"
			port="$p_http"
		else
			emit_capture_result 0 "连通性测试失败：${host}（${resolved_ip}）的 HTTPS(${p_https}) 与 HTTP(${p_http}) 均无法连通。" "auto" "$host" 0 "$resolved_ip" "" "" 0
			return 1
		fi
	fi

	rm -f "$tmp_bin"
	if [ "$chosen_proto" = "https" ]; then
		capture_local_tls_client_hello "$host" "$tmp_bin"
		cap_rc=$?
		if [ "$cap_rc" -eq 2 ]; then
			rm -f "$tmp_bin"
			emit_capture_result 0 "路由器缺少本地捕获运行环境（需 lua nixio 或 openssl -msg）。" "https" "$host" "$port" "$resolved_ip" "" "" 0
			return 1
		elif [ "$cap_rc" -eq 3 ]; then
			rm -f "$tmp_bin"
			emit_capture_result 0 "路由器缺少 TLS 客户端工具（需 openssl 或 curl）以生成 ClientHello。" "https" "$host" "$port" "$resolved_ip" "" "" 0
			return 1
		elif [ "$cap_rc" -ne 0 ] || [ ! -s "$tmp_bin" ]; then
			rm -f "$tmp_bin"
			emit_capture_result 0 "连通性测试通过（${probe_info}），但本地捕获 TLS ClientHello 首包失败（rc=${cap_rc}）。" "https" "$host" "$port" "$resolved_ip" "" "" 0
			return 1
		fi
	else
		if ! build_http_payload_file "$host" "$port" "$path" "$tmp_bin"; then
			rm -f "$tmp_bin"
			emit_capture_result 0 "构建 HTTP 首包载荷失败。" "http" "$host" "$port" "$resolved_ip" "" "" 0
			return 1
		fi
	fi

	file_size=$(wc -c < "$tmp_bin" 2>/dev/null | tr -d ' ')
	if [ -z "$file_size" ] || [ "$file_size" -lt 1 ] || [ "$file_size" -gt 1200 ]; then
		rm -f "$tmp_bin"
		emit_capture_result 0 "捕获的数据包大小（${file_size:-0} 字节）不符合 FakeHTTP 1~1200 字节要求。" "$chosen_proto" "$host" "$port" "$resolved_ip" "" "" "${file_size:-0}"
		return 1
	fi

	mkdir -p "$PAYLOAD_DIR"
	if [ -n "$custom_name" ]; then
		safe_base=$(printf '%s' "$custom_name" | sed 's/[^a-zA-Z0-9._-]/_/g; s/^\.*//; s/\.*$//')
	fi
	if [ -z "$safe_base" ]; then
		safe_base=$(printf '%s_%s.bin' "$host" "$chosen_proto" | sed 's/[^a-zA-Z0-9._-]/_/g')
	else
		case "$safe_base" in
			*.bin|*.dat|*.raw|*.payload) ;;
			*) safe_base="${safe_base}.bin" ;;
		esac
	fi
	safe_base=$(printf '%s' "$safe_base" | head -c 96)
	final_name="$safe_base"
	final_path="${PAYLOAD_DIR}/${final_name}"

	if ! mv "$tmp_bin" "$final_path"; then
		rm -f "$tmp_bin"
		emit_capture_result 0 "保存二进制载荷文件到 ${final_path} 失败，请检查目录写权限。" "$chosen_proto" "$host" "$port" "$resolved_ip" "" "" "$file_size"
		return 1
	fi
	chmod 644 "$final_path" 2>/dev/null || true

	emit_capture_result 1 \
		"测试通过（${resolved_ip} · ${probe_info}），已抓取 ${chosen_proto} 真实首包并保存为 ${final_name}（${file_size} 字节）。" \
		"$chosen_proto" "$host" "$port" "$resolved_ip" "$final_path" "$final_name" "$file_size"
	return 0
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
	capture-payload)
		capture_payload_json "$2" "$3" "$4"
		;;
	status)
		get_status_json
		;;
	*)
		echo "Usage: $0 {check-env|apply-fw4|cleanup-fw4|prune-log|clear-log|capture-payload|status}" >&2
		exit 1
		;;
esac
