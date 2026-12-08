'use strict';
'require dom';
'require form';
'require fs';
'require poll';
'require uci';
'require ui';
'require view';

var PAYLOAD_DIR = '/etc/fakehttp/payloads';
var CTL_BIN = '/usr/sbin/fakehttp-ctl';
var MAX_EXCLUDE_PORTS = 64;

function ensureConfigSection() {
	if (!uci.get('fakehttp', 'config')) {
		uci.add('fakehttp', 'fakehttp', 'config');
	}
}

function isValidHost(host) {
	if (!host || typeof host !== 'string') return false;
	var h = host.trim();
	if (h.length < 1 || h.length > 253) return false;
	if (/\s/.test(h) || h.indexOf('://') !== -1 || h.indexOf('/') !== -1) return false;
	return /^[a-zA-Z0-9.-]+$/.test(h) && h.indexOf('..') === -1 && !/^\.|\.$/.test(h);
}

function isValidCaptureTarget(raw) {
	if (!raw || typeof raw !== 'string') return false;
	var s = raw.trim();
	if (!s || /\s/.test(s)) return false;
	s = s.replace(/^https?:\/\//i, '');
	var hostport = s.split('/')[0];
	var parts = hostport.split(':');
	if (parts.length > 2) return false;
	if (!isValidHost(parts[0])) return false;
	if (parts.length === 2) {
		if (!/^\d+$/.test(parts[1])) return false;
		var p = parseInt(parts[1], 10);
		if (p < 1 || p > 65535) return false;
	}
	return true;
}

function validatePortList(val) {
	if (!val || !val.trim()) return true;
	var parts = val.trim().split(/[\s,;，；]+/).filter(Boolean);
	if (parts.length > MAX_EXCLUDE_PORTS) {
		return _('排除端口条目过多（最多允许 ' + MAX_EXCLUDE_PORTS + ' 个端口或区间）。');
	}
	for (var i = 0; i < parts.length; i++) {
		var p = parts[i];
		if (/^\d+$/.test(p)) {
			var n = parseInt(p, 10);
			if (n < 1 || n > 65535) {
				return _('端口号 "' + p + '" 超出有效范围（1~65535）。');
			}
		} else if (/^\d+-\d+$/.test(p)) {
			var ab = p.split('-');
			var a = parseInt(ab[0], 10);
			var b = parseInt(ab[1], 10);
			if (a < 1 || b > 65535 || a > b) {
				return _('端口区间 "' + p + '" 无效（需满足 1 <= 起始 <= 结束 <= 65535）。');
			}
		} else {
			return _('格式错误："' + p + '" 不是有效的端口或 start-end 区间，请使用逗号或空格分隔。');
		}
	}
	return true;
}

function sanitizeUploadFilename(rawName) {
	var base = String(rawName || '').split(/[\\/]/).pop() || '';
	base = base.replace(/[^a-zA-Z0-9._-]/g, '_').replace(/^\.+|\.+$/g, '');
	if (!base || base === '.' || base === '..') {
		base = 'payload_' + Date.now() + '.bin';
	}
	return base.slice(0, 96);
}

function ensurePayloadDir() {
	return fs.exec('/bin/mkdir', ['-p', PAYLOAD_DIR]).catch(function () {
		return fs.exec('/usr/bin/mkdir', ['-p', PAYLOAD_DIR]);
	});
}

function getRealNetIfaces() {
	var seen = {};
	var list = [];

	uci.sections('network', 'interface', function (sec) {
		var name = sec['.name'];
		if (!name || name === 'loopback' || name === 'wan6') return;
		if (sec.device && !seen[name]) {
			seen[name] = true;
			list.push({
				id: name,
				label: name + ' (' + sec.device + ')'
			});
		}
	});

	if (list.length === 0) {
		uci.sections('network', 'interface', function (sec) {
			var name = sec['.name'];
			if (!name || name === 'loopback' || name === 'wan6' || seen[name]) return;
			seen[name] = true;
			list.push({
				id: name,
				label: name
			});
		});
	}

	return list;
}

function getUciArray(secName, optName) {
	var cur = uci.get('fakehttp', secName, optName);
	return Array.isArray(cur) ? cur.slice() : (cur ? [String(cur)] : []);
}

function appendUniqueListValue(secName, optName, newVal) {
	ensureConfigSection();
	var arr = getUciArray(secName, optName);
	if (arr.indexOf(newVal) === -1) {
		arr.push(newVal);
		uci.set('fakehttp', secName, optName, arr);
		return true;
	}
	return false;
}

function removeListValue(secName, optName, targetVal) {
	ensureConfigSection();
	var arr = getUciArray(secName, optName);
	var filtered = arr.filter(function (v) { return v !== targetVal; });
	if (filtered.length !== arr.length) {
		uci.set('fakehttp', secName, optName, filtered);
		if (filtered.length === 0 && optName === 'custom_payload') {
			uci.set('fakehttp', secName, 'custom_enabled', '0');
		}
		return true;
	}
	return false;
}

function findDynListRoot(optName) {
	var prefix = 'cbid.fakehttp.config.' + optName;
	var el = document.getElementById(prefix) || document.querySelector('[id^="' + prefix + '"]');
	if (!el) return null;
	return (el.classList && el.classList.contains('cbi-dynlist')) ? el : (el.querySelector('.cbi-dynlist') || el);
}

function getDynListValues(optName) {
	var root = findDynListRoot(optName);
	var vals = [];
	if (!root) return getUciArray('config', optName);

	var items = root.querySelectorAll('.item');
	if (items && items.length > 0) {
		for (var i = 0; i < items.length; i++) {
			var v = (items[i].getAttribute('data-value') || items[i].textContent || '').replace(/×$/, '').trim();
			if (v && vals.indexOf(v) === -1) vals.push(v);
		}
		return vals;
	}

	var inputs = root.querySelectorAll('input[type="text"]');
	for (var j = 0; j < inputs.length; j++) {
		var iv = (inputs[j].value || '').trim();
		if (iv && vals.indexOf(iv) === -1) vals.push(iv);
	}
	return vals;
}

function addItemToDynamicListDom(optName, newVal) {
	var root = findDynListRoot(optName);
	if (!root) return;

	if (getDynListValues(optName).indexOf(newVal) !== -1) return;

	var addInput = root.querySelector('.add-item input[type="text"], input[type="text"]');
	if (addInput) {
		addInput.value = newVal;
		addInput.dispatchEvent(new Event('input', { bubbles: true }));
		addInput.dispatchEvent(new KeyboardEvent('keydown', {
			key: 'Enter',
			code: 'Enter',
			keyCode: 13,
			which: 13,
			bubbles: true
		}));
		addInput.dispatchEvent(new Event('change', { bubbles: true }));
	}

	if (getDynListValues(optName).indexOf(newVal) === -1) {
		var addBox = root.querySelector('.add-item');
		var itemEl = E('div', { 'class': 'item', 'data-value': newVal }, [
			newVal,
			E('span', {
				'class': 'remove',
				'click': function (ev) {
					var p = ev.currentTarget.parentNode;
					if (p && p.parentNode) p.parentNode.removeChild(p);
				}
			}, '×')
		]);
		if (addBox && addBox.parentNode === root) {
			root.insertBefore(itemEl, addBox);
		} else {
			root.appendChild(itemEl);
		}
	}

	root.dispatchEvent(new Event('change', { bubbles: true }));
}

function removeItemFromDynamicListDom(optName, targetVal) {
	var root = findDynListRoot(optName);
	if (!root) return;

	var items = root.querySelectorAll('.item');
	for (var i = 0; i < items.length; i++) {
		var v = (items[i].getAttribute('data-value') || items[i].textContent || '').replace(/×$/, '').trim();
		if (v === targetVal && items[i].parentNode) {
			items[i].parentNode.removeChild(items[i]);
		}
	}

	var inputs = root.querySelectorAll('input[type="text"]');
	for (var j = 0; j < inputs.length; j++) {
		if ((inputs[j].value || '').trim() === targetVal) {
			var row = inputs[j].closest('.cbi-dynlist-item') || inputs[j].parentNode;
			if (row && row !== root && row.parentNode) {
				row.parentNode.removeChild(row);
			} else {
				inputs[j].value = '';
			}
		}
	}

	root.dispatchEvent(new Event('change', { bubbles: true }));
}

function notifySaveAndApply() {
	ui.addNotification(null, E('p', {}, _('已更新并暂存，请点击页面右下角“保存并应用”提交并生效。')), 'info');
}

function parseActivePayloads(st) {
	if (!st || !st.active_payloads) return [];
	if (Array.isArray(st.active_payloads)) return st.active_payloads;
	if (typeof st.active_payloads === 'string') {
		try {
			var parsed = JSON.parse(st.active_payloads);
			return Array.isArray(parsed) ? parsed : [];
		} catch (e) {}
	}
	return [];
}

function formatDirectionLabel(dir) {
	if (dir === 'outbound') return _('仅出站 (-1)');
	if (dir === 'inbound') return _('仅入站 (-0)');
	return _('双向（入站 + 出站）');
}

function formatIpFamilyLabel(fam) {
	if (fam === 'ipv4') return _('仅 IPv4 (-4)');
	if (fam === 'ipv6') return _('仅 IPv6 (-6)');
	return _('双栈（IPv4 + IPv6）');
}

/**
 * 收集合并后的载荷模板项（按 host 去重合并，同时保留对应 section 列表）
 */
function collectMergedPayloadEntries() {
	var mapByHost = {};
	var order = [];

	uci.sections('fakehttp', 'template', function (sec) {
		var sid = sec['.name'];
		var host = (sec.host || '').trim();
		var name = (sec.name || host || '').trim();
		if (!host) return;

		if (!mapByHost[host]) {
			mapByHost[host] = {
				host: host,
				name: name,
				sids: [sid],
				activeHttp: false,
				activeHttps: false
			};
			order.push(host);
		} else {
			if (name && (!mapByHost[host].name || mapByHost[host].name === host)) {
				mapByHost[host].name = name;
			}
			mapByHost[host].sids.push(sid);
		}

		if (sec.active === '1') {
			if (sec.type === 'https') {
				mapByHost[host].activeHttps = true;
			} else {
				mapByHost[host].activeHttp = true;
			}
		}
	});

	var httpList = getUciArray('config', 'http_host');
	var httpsList = getUciArray('config', 'https_host');

	order.forEach(function (host) {
		if (httpList.indexOf(host) !== -1) {
			mapByHost[host].activeHttp = true;
		}
		if (httpsList.indexOf(host) !== -1) {
			mapByHost[host].activeHttps = true;
		}
	});

	return order.map(function (host) { return mapByHost[host]; });
}

function formatPayloadStatusText(entry) {
	var tags = [];
	if (entry.activeHttp) tags.push(_('已激活http载荷'));
	if (entry.activeHttps) tags.push(_('已激活https载荷'));
	return tags.length ? tags.join(' / ') : _('未激活');
}

return view.extend({
	load: function () {
		return Promise.all([
			uci.load('fakehttp').catch(function () { return null; }),
			uci.load('network').catch(function () { return null; }),
			fs.exec(CTL_BIN, ['status']).catch(function () { return { stdout: '{}' }; }),
			fs.exec(CTL_BIN, ['check-env']).catch(function () { return { stdout: '{}' }; }),
			fs.list(PAYLOAD_DIR).catch(function () { return []; })
		]);
	},

	render: function (data) {
		ensureConfigSection();

		var statusObj = {};
		var envObj = {};
		var uploadedFiles = Array.isArray(data[4]) ? data[4] : [];

		try { statusObj = JSON.parse((data[2] && data[2].stdout) || '{}'); } catch (e) {}
		try { envObj = JSON.parse((data[3] && data[3].stdout) || '{}'); } catch (e) {}

		var statusBadgeCell = E('td', { 'class': 'td' });
		var backendCell = E('td', { 'class': 'td' });
		var nfqCell = E('td', { 'class': 'td' });
		var ifaceCell = E('td', { 'class': 'td' });
		var directionCell = E('td', { 'class': 'td' });
		var ipFamilyCell = E('td', { 'class': 'td' });
		var payloadTitle = E('h4', {});
		var payloadTbody = E('tbody', {});
		var logTitle = E('h4', {});
		var logArea = E('textarea', {
			'readonly': true,
			'rows': 14,
			'style': 'width:100%;font-family:monospace;font-size:12px;margin-top:8px;'
		});
		var btnClearLog = E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-reset',
			'style': 'margin-left:8px;'
		}, _('清空日志'));

		function applyStatusSnapshot(st) {
			var running = !!st.running;
			var logEnabled = !!st.log_enabled;
			var activePayloads = parseActivePayloads(st);

			dom.content(statusBadgeCell, E('span', {
				'style': 'display:inline-block;padding:3px 10px;border-radius:4px;font-weight:bold;color:#fff;background:' + (running ? '#2e7d32' : '#c62828')
			}, running ? _('运行中 (PID: ' + (st.pid || '-') + ')') : _('已停止')));

			dom.content(backendCell, st.backend || 'nft (fw4)');
			dom.content(nfqCell, st.nfqnum || '512');
			dom.content(ifaceCell, st.interfaces || _('未选择'));
			dom.content(directionCell, formatDirectionLabel(st.direction));
			dom.content(ipFamilyCell, formatIpFamilyLabel(st.ip_family));

			dom.content(payloadTitle, _('已启用载荷状态（只读 · 共 ' + activePayloads.length + ' 项，支持多载荷循环轮换）'));
			var rows = activePayloads.length
				? activePayloads.map(function (p, idx) {
					return E('tr', { 'class': 'tr' }, [
						E('td', { 'class': 'td' }, '#' + (idx + 1)),
						E('td', { 'class': 'td' }, p.label || p.type),
						E('td', { 'class': 'td' }, E('code', {}, p.value || '')),
						E('td', { 'class': 'td' }, _('已启用（参与轮换）'))
					]);
				})
				: [E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td', 'colspan': '4' }, _('当前尚未启用任何伪装载荷，请前往“载荷管理”配置并保存应用。'))
				])];
			dom.content(payloadTbody, rows);

			dom.content(logTitle, _('最近 24 小时日志（/tmp/fakehttp.log · 行数：' + (st.log_lines || 0) + '）'));
			logArea.value = logEnabled
				? (st.log_content || _('最近 24 小时内暂无日志记录（请确认已点击“保存并应用”且有匹配流量经过）。'))
				: _('日志功能当前已关闭。如需查看日志，请在“基础设置”中开启“启用日志”并保存应用。');

			btnClearLog.disabled = !logEnabled;
			btnClearLog.title = !logEnabled ? _('日志未启用，不可清空') : _('清空当前日志文件');
		}

		function refreshStatusNow() {
			return fs.exec(CTL_BIN, ['status']).then(function (res) {
				if (!res || res.code !== 0) return;
				var parsed = {};
				try { parsed = JSON.parse(res.stdout || '{}'); } catch (e) { return; }
				if (typeof parsed.running !== 'undefined') {
					applyStatusSnapshot(parsed);
				}
			}).catch(function (err) {
				console.warn('fakehttp status poll error:', err);
			});
		}

		function schedulePostApplyRefresh() {
			window.setTimeout(refreshStatusNow, 600);
			window.setTimeout(refreshStatusNow, 1800);
			window.setTimeout(refreshStatusNow, 3500);
		}

		document.addEventListener('uci-applied', schedulePostApplyRefresh);

		var m = new form.Map('fakehttp', _('FakeHTTP'),
			_('基于 nftables 与 Netfilter Queue (NFQUEUE) 的 TCP 握手阶段协议混淆工具（面向 fw4）；所有参数均在配置文件中管理，配置并保存应用后生效。'));

		var s = m.section(form.NamedSection, 'config', 'fakehttp');
		s.anonymous = false;
		s.addremove = false;

		s.tab('status', _('运行状态'));
		s.tab('general', _('基础设置'));
		s.tab('payloads', _('载荷管理'));
		s.tab('advanced', _('高级设置'));

		/* ================= Tab 1: 运行状态 ================= */
		var stPanel = s.taboption('status', form.DummyValue, '_status_panel', _('服务状态、环境自检与载荷加载状态'));
		stPanel.render = function () {
			var envAlerts = [];
			if (!envObj.nft_ok) {
				envAlerts.push(E('div', { 'class': 'alert-message warning' },
					_('防火墙提示：未检测到可用的 nftables (nft) fw4 命令。')));
			}
			if (!envObj.nfq_dev_ok) {
				envAlerts.push(E('div', { 'class': 'alert-message error' },
					_('内核依赖缺失：未检测到 NFQUEUE 内核支持，请安装 kmod-nft-queue。')));
			}
			if (envObj.tmp_avail_kb !== undefined && envObj.tmp_avail_kb < 1024) {
				envAlerts.push(E('div', { 'class': 'alert-message warning' },
					_('存储空间提示：/tmp 可用内存仅 ' + envObj.tmp_avail_kb + ' KB。')));
			}

			var summaryTable = E('table', { 'class': 'table' }, [
				E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td', 'width': '25%' }, E('strong', {}, _('当前运行状态'))),
					statusBadgeCell
				]),
				E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, E('strong', {}, _('防火墙规则后端'))),
					backendCell
				]),
				E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, E('strong', {}, _('NFQUEUE 队列号'))),
					nfqCell
				]),
				E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, E('strong', {}, _('作用网络接口'))),
					ifaceCell
				]),
				E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, E('strong', {}, _('连接方向'))),
					directionCell
				]),
				E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, E('strong', {}, _('IP 协议栈'))),
					ipFamilyCell
				]),
				E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, E('strong', {}, _('环境检测'))),
					E('td', { 'class': 'td' },
						(envObj.nft_ok && envObj.nfq_dev_ok)
							? _('正常')
							: (envObj.issues || _('存在依赖提示')))
				])
			]);

			var payloadReadonlyBox = E('div', { 'style': 'margin-top:14px;' }, [
				payloadTitle,
				E('div', { 'class': 'alert-message info', 'style': 'margin-bottom:8px;' },
					_('轮换说明：当启用多条载荷时，FakeHTTP 会在每次触发伪装时按顺序循环轮换使用已启用的载荷。')),
				E('table', { 'class': 'table' }, [
					E('thead', {}, [
						E('tr', { 'class': 'tr table-titles' }, [
							E('th', { 'class': 'th', 'width': '8%' }, _('序号')),
							E('th', { 'class': 'th' }, _('载荷类型')),
							E('th', { 'class': 'th' }, _('目标主机名 / 文件路径')),
							E('th', { 'class': 'th' }, _('状态'))
						])
					]),
					payloadTbody
				])
			]);

			var btnRefresh = E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-action',
				'click': function () { refreshStatusNow(); }
			}, _('刷新状态与日志'));

			btnClearLog.addEventListener('click', function () {
				if (btnClearLog.disabled) return;
				fs.exec(CTL_BIN, ['clear-log']).then(function () {
					refreshStatusNow();
				});
			});

			var logBottomBox = E('div', { 'style': 'margin-top:16px;padding-top:12px;border-top:1px solid #ddd;' }, [
				logTitle,
				E('div', { 'style': 'margin-top:6px;' }, [btnRefresh, btnClearLog]),
				logArea
			]);

			applyStatusSnapshot(statusObj);
			poll.add(refreshStatusNow, 3);

			return E('div', {}, [
				E('div', {}, envAlerts),
				summaryTable,
				payloadReadonlyBox,
				logBottomBox
			]);
		};

		/* ================= Tab 2: 基础设置 ================= */
		var oEnabled = s.taboption('general', form.Flag, 'enabled', _('启用插件 (enabled)'));
		oEnabled.default = '0';
		oEnabled.rmempty = false;

		var oIface = s.taboption('general', form.MultiValue, 'iface', _('作用网络接口 (iface / -i)'));
		getRealNetIfaces().forEach(function (item) {
			oIface.value(item.id, item.label);
		});
		oIface.validate = function (section_id, value) {
			var enEl = document.getElementById('cbid.fakehttp.' + section_id + '.enabled');
			var skipEl = document.getElementById('cbid.fakehttp.' + section_id + '.skipfw');
			var isEnabled = enEl ? enEl.checked : (uci.get('fakehttp', section_id, 'enabled') === '1');
			var isSkipFw = skipEl ? skipEl.checked : (uci.get('fakehttp', section_id, 'skipfw') === '1');
			var selected = Array.isArray(value) ? value.filter(Boolean) : (value ? String(value).split(/\s+/).filter(Boolean) : []);
			if (isEnabled && !isSkipFw && selected.length === 0) {
				return _('启用插件时，必须至少选择一个作用网络接口。');
			}
			return true;
		};

		var o;
		o = s.taboption('general', form.ListValue, 'direction', _('连接方向 (direction)'));
		o.default = 'both';
		o.value('both', _('双向（入站 + 出站）'));
		o.value('outbound', _('仅出站 (-1)'));
		o.value('inbound', _('仅入站 (-0)'));

		o = s.taboption('general', form.ListValue, 'ip_family', _('IP 协议栈 (ip_family)'));
		o.default = 'dual';
		o.value('dual', _('双栈（IPv4 + IPv6）'));
		o.value('ipv4', _('仅 IPv4 (-4)'));
		o.value('ipv6', _('仅 IPv6 (-6)'));

		o = s.taboption('general', form.Flag, 'bypass_lan', _('绕过内网地址 (bypass_lan)'));
		o.default = '1';

		o = s.taboption('general', form.Value, 'exclude_ports', _('排除端口 (exclude_ports)'));
		o.default = '';
		o.optional = true;
		o.rmempty = false;
		o.placeholder = _('留空表示不额外排除端口，如：80, 22, 8000-9000');
		o.validate = function (section_id, value) {
			return validatePortList(value);
		};

		var oLogEnabled = s.taboption('general', form.Flag, 'log_enabled', _('启用日志 (log_enabled)'));
		oLogEnabled.default = '0';

		var oSilent = s.taboption('general', form.Flag, 'silent', _('日志静默模式 (silent / -s)'));
		oSilent.default = '0';
		oSilent.depends('log_enabled', '1');
		oSilent.description = _('仅在开启“启用日志”后可用；开启后写入精简日志（传入 -s，不记录连接明细 IP）。');
		oLogEnabled.onchange = function (ev, section_id, value) {
			if (value !== '1') {
				uci.set('fakehttp', section_id, 'silent', '0');
				var silentInput = document.getElementById('cbid.fakehttp.' + section_id + '.silent');
				if (silentInput) silentInput.checked = false;
			}
		};

		/* ================= Tab 3: 载荷管理 ================= */
		var plNotice = s.taboption('payloads', form.DummyValue, '_rotation_notice', _('多载荷轮换说明'));
		plNotice.render = function () {
			return E('div', { 'class': 'alert-message info' },
				_('统一载荷管理：新增载荷默认未激活，点击“加入http轮换”或“加入https轮换”后激活并加入对应轮换队列；完成后请点击右下角“保存并应用”。'));
		};

		var oHttpEn = s.taboption('payloads', form.Flag, 'http_enabled', _('启用 HTTP 载荷轮换 (-h)'));
		oHttpEn.default = '0';
		oHttpEn.description = _('开启后，下方 HTTP 轮换列表中的域名将按顺序循环轮换使用。');

		var oHttpList = s.taboption('payloads', form.DynamicList, 'http_host', _('已选 HTTP 混淆域名列表（支持多条轮换）'));
		oHttpList.description = _('可添加多条合法域名（1~253 字符），按顺序循环轮换。');
		oHttpList.validate = function (section_id, value) {
			if (value && !isValidHost(value)) {
				return _('请输入合法的 HTTP 域名（1~253 字符，不含协议头/路径/空格）。');
			}
			return true;
		};

		var oHttpsEn = s.taboption('payloads', form.Flag, 'https_enabled', _('启用 HTTPS 载荷轮换 (-e)'));
		oHttpsEn.default = '0';
		oHttpsEn.description = _('开启后，下方 HTTPS 轮换列表中的主机名将按顺序循环轮换使用。');

		var oHttpsList = s.taboption('payloads', form.DynamicList, 'https_host', _('已选 HTTPS 混淆主机名列表（支持多条轮换）'));
		oHttpsList.description = _('可添加多条合法主机名（1~253 字符），按顺序循环轮换。');
		oHttpsList.validate = function (section_id, value) {
			if (value && !isValidHost(value)) {
				return _('请输入合法的 HTTPS 主机名（1~253 字符，不含协议头/路径/空格）。');
			}
			return true;
		};

		var oCustomEn = s.taboption('payloads', form.Flag, 'custom_enabled', _('启用自定义二进制载荷轮换 (-b)'));
		oCustomEn.default = '0';
		oCustomEn.description = _('开启后，下方二进制载荷文件列表中的多个文件将按顺序循环轮换使用。');

		var oCustomList = s.taboption('payloads', form.DynamicList, 'custom_payload', _('已选二进制载荷文件路径列表（支持多条轮换）'));
		oCustomList.description = _('可配置多个 1~1200 字节的二进制载荷文件路径，按顺序循环轮换。');

		var tplPanel = s.taboption('payloads', form.DummyValue, '_tpl_mgr', _('载荷列表与二进制抓取/上传'));
		tplPanel.render = function () {
			var container = E('div', {});
			var lastCaptureFeedback = null;

			function renderPayloadManager() {
				var newNameInput = E('input', {
					'type': 'text',
					'class': 'cbi-input-text',
					'placeholder': _('载荷名称'),
					'style': 'width:170px;margin-right:6px;'
				});
				var newHostInput = E('input', {
					'type': 'text',
					'class': 'cbi-input-text',
					'placeholder': _('载荷域名'),
					'style': 'width:240px;margin-right:6px;'
				});

				function joinRotation(kind, entry) {
					if (!isValidHost(entry.host)) {
						ui.addNotification(null, E('p', {}, _('载荷域名不合法。')), 'error');
						return;
					}
					var listOpt = (kind === 'https') ? 'https_host' : 'http_host';
					var enOpt = (kind === 'https') ? 'https_enabled' : 'http_enabled';

					appendUniqueListValue('config', listOpt, entry.host);
					uci.set('fakehttp', 'config', enOpt, '1');

					entry.sids.forEach(function (sid) {
						var sec = uci.get('fakehttp', sid);
						if (sec && sec.type === kind) {
							uci.set('fakehttp', sid, 'active', '1');
						}
					});

					var enInput = document.getElementById('cbid.fakehttp.config.' + enOpt);
					if (enInput) {
						enInput.checked = true;
						enInput.dispatchEvent(new Event('change', { bubbles: true }));
					}
					addItemToDynamicListDom(listOpt, entry.host);

					uci.save().then(function () {
						notifySaveAndApply();
						renderPayloadManager();
					});
				}

				function openEditEntryModal(entry) {
					var nameInput = E('input', {
						'type': 'text',
						'class': 'cbi-input-text',
						'style': 'width:100%;'
					});
					nameInput.value = entry.name;

					var hostInput = E('input', {
						'type': 'text',
						'class': 'cbi-input-text',
						'style': 'width:100%;'
					});
					hostInput.value = entry.host;

					ui.showModal(_('编辑载荷'), [
						E('div', { 'class': 'cbi-value' }, [
							E('label', { 'class': 'cbi-value-title' }, _('载荷名称')),
							E('div', { 'class': 'cbi-value-field' }, [nameInput])
						]),
						E('div', { 'class': 'cbi-value' }, [
							E('label', { 'class': 'cbi-value-title' }, _('载荷域名')),
							E('div', { 'class': 'cbi-value-field' }, [hostInput])
						]),
						E('div', { 'class': 'right', 'style': 'margin-top:16px;' }, [
							E('button', {
								'type': 'button',
								'class': 'btn cbi-button cbi-button-reset',
								'style': 'margin-right:8px;',
								'click': function () { ui.hideModal(); }
							}, _('取消')),
							E('button', {
								'type': 'button',
								'class': 'btn cbi-button cbi-button-apply',
								'click': function () {
									var nextName = (nameInput.value || '').trim();
									var nextHost = (hostInput.value || '').trim();
									if (!nextName) {
										ui.addNotification(null, E('p', {}, _('载荷名称不能为空。')), 'error');
										return;
									}
									if (!isValidHost(nextHost)) {
										ui.addNotification(null, E('p', {}, _('载荷域名格式不合法（1~253 字符，不含协议头/路径/空格）。')), 'error');
										return;
									}
									ui.hideModal();

									entry.sids.forEach(function (sid) {
										if (uci.get('fakehttp', sid)) {
											uci.set('fakehttp', sid, 'name', nextName);
											uci.set('fakehttp', sid, 'host', nextHost);
										}
									});

									if (nextHost !== entry.host) {
										['http_host', 'https_host'].forEach(function (listOpt) {
											var arr = getUciArray('config', listOpt);
											var idx = arr.indexOf(entry.host);
											if (idx !== -1) {
												arr[idx] = nextHost;
												uci.set('fakehttp', 'config', listOpt, arr);
												removeItemFromDynamicListDom(listOpt, entry.host);
												addItemToDynamicListDom(listOpt, nextHost);
											}
										});
									}

									uci.save().then(function () {
										notifySaveAndApply();
										renderPayloadManager();
									});
								}
							}, _('确定'))
						])
					]);
				}

				function deleteEntry(entry) {
					entry.sids.forEach(function (sid) {
						if (uci.get('fakehttp', sid)) {
							uci.remove('fakehttp', sid);
						}
					});
					removeListValue('config', 'http_host', entry.host);
					removeListValue('config', 'https_host', entry.host);
					removeItemFromDynamicListDom('http_host', entry.host);
					removeItemFromDynamicListDom('https_host', entry.host);

					uci.save().then(function () {
						notifySaveAndApply();
						renderPayloadManager();
					});
				}

				var mergedEntries = collectMergedPayloadEntries();
				var tableRows = mergedEntries.length
					? mergedEntries.map(function (entry) {
						return E('tr', { 'class': 'tr' }, [
							E('td', { 'class': 'td' }, entry.name),
							E('td', { 'class': 'td' }, E('code', {}, entry.host)),
							E('td', { 'class': 'td' }, formatPayloadStatusText(entry)),
							E('td', { 'class': 'td', 'style': 'white-space:nowrap;' }, [
								E('button', {
									'type': 'button',
									'class': 'btn cbi-button cbi-button-apply',
									'click': function () { joinRotation('http', entry); }
								}, _('加入http轮换')),
								E('button', {
									'type': 'button',
									'class': 'btn cbi-button cbi-button-apply',
									'style': 'margin-left:4px;',
									'click': function () { joinRotation('https', entry); }
								}, _('加入https轮换')),
								E('button', {
									'type': 'button',
									'class': 'btn cbi-button cbi-button-edit',
									'style': 'margin-left:4px;',
									'click': function () { openEditEntryModal(entry); }
								}, _('编辑')),
								E('button', {
									'type': 'button',
									'class': 'btn cbi-button cbi-button-remove',
									'style': 'margin-left:4px;',
									'click': function () { deleteEntry(entry); }
								}, _('删除'))
							])
						]);
					})
					: [E('tr', { 'class': 'tr' }, [
						E('td', { 'class': 'td', 'colspan': '4' }, _('暂无载荷记录，请在上方输入载荷名称和域名后添加。'))
					])];

				var addEntryBtn = E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-add',
					'click': function () {
						var nm = (newNameInput.value || '').trim();
						var hs = (newHostInput.value || '').trim();
						if (!isValidHost(hs)) {
							ui.addNotification(null, E('p', {}, _('请输入合法的载荷域名（1~253 字符，不含协议头/路径/空格）。')), 'error');
							return;
						}
						var tid = uci.add('fakehttp', 'template');
						uci.set('fakehttp', tid, 'type', 'http');
						uci.set('fakehttp', tid, 'name', nm || hs);
						uci.set('fakehttp', tid, 'host', hs);
						uci.set('fakehttp', tid, 'active', '0');
						uci.save().then(function () {
							notifySaveAndApply();
							renderPayloadManager();
						});
					}
				}, _('添加载荷'));

				var mergedPayloadBox = E('div', { 'style': 'margin-top:12px;' }, [
					E('h4', {}, _('载荷列表（统一管理 HTTP / HTTPS 域名载荷）')),
					E('div', { 'style': 'margin-bottom:8px;' }, [newNameInput, newHostInput, addEntryBtn]),
					E('table', { 'class': 'table' }, [
						E('tr', { 'class': 'tr table-titles' }, [
							E('th', { 'class': 'th' }, _('载荷名称')),
							E('th', { 'class': 'th' }, _('载荷域名')),
							E('th', { 'class': 'th' }, _('状态')),
							E('th', { 'class': 'th' }, _('操作'))
						])
					].concat(tableRows))
				]);

				/* ---- 抓取二进制 payload 区域 ---- */
				var captureTargetInput = E('input', {
					'type': 'text',
					'class': 'cbi-input-text',
					'placeholder': _('目标域名或 URL，如：speedtest.189.cn 或 https://cloud.189.cn'),
					'style': 'width:290px;margin-right:6px;'
				});
				var captureModeSelect = E('select', {
					'class': 'cbi-input-select',
					'style': 'width:155px;margin-right:6px;'
				}, [
					E('option', { 'value': 'auto' }, _('自动探测 (HTTPS优先)')),
					E('option', { 'value': 'https' }, _('HTTPS (TLS ClientHello)')),
					E('option', { 'value': 'http' }, _('HTTP (GET 首包)'))
				]);
				var captureNameInput = E('input', {
					'type': 'text',
					'class': 'cbi-input-text',
					'placeholder': _('保存文件名（可选，自动加 .bin）'),
					'style': 'width:190px;margin-right:6px;'
				});
				var captureStatusBox = E('div', { 'style': 'margin-top:8px;' });
				if (lastCaptureFeedback) {
					dom.content(captureStatusBox, E('div', {
						'class': 'alert-message ' + (lastCaptureFeedback.ok ? 'success' : 'error')
					}, lastCaptureFeedback.message));
				}

				var captureBtn = E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-apply',
					'click': function () {
						var target = (captureTargetInput.value || '').trim();
						var mode = captureModeSelect.value || 'auto';
						var customName = (captureNameInput.value || '').trim();

						if (!isValidCaptureTarget(target)) {
							ui.addNotification(null, E('p', {}, _('请输入合法的目标域名或 URL（如 speedtest.189.cn 或 https://example.com:8443）。')), 'error');
							return;
						}

						captureBtn.disabled = true;
						captureTargetInput.disabled = true;
						captureModeSelect.disabled = true;
						captureNameInput.disabled = true;
						var origText = captureBtn.textContent;
						captureBtn.textContent = _('正在测试并抓取...');
						dom.content(captureStatusBox, E('div', { 'class': 'alert-message info' },
							_('正在执行域名解析、连通性测试与本地首包捕获，请稍候...')));

						fs.exec(CTL_BIN, ['capture-payload', target, mode, customName]).then(function (res) {
							var parsed = null;
							try {
								parsed = JSON.parse((res && res.stdout) || '{}');
							} catch (e) {}

							if (!parsed || typeof parsed.ok === 'undefined') {
								lastCaptureFeedback = {
									ok: false,
									message: _('抓取脚本返回异常：') + ((res && (res.stderr || res.stdout)) || _('无输出'))
								};
							} else {
								lastCaptureFeedback = {
									ok: !!parsed.ok,
									message: parsed.message || (parsed.ok ? _('抓取成功。') : _('抓取失败。'))
								};
							}

							return fs.list(PAYLOAD_DIR).catch(function () { return uploadedFiles; });
						}).then(function (files) {
							uploadedFiles = Array.isArray(files) ? files : uploadedFiles;
							renderPayloadManager();
						}).catch(function (err) {
							lastCaptureFeedback = {
								ok: false,
								message: _('执行抓取失败：') + (err && err.message ? err.message : err)
							};
							renderPayloadManager();
						}).finally(function () {
							captureBtn.disabled = false;
							captureTargetInput.disabled = false;
							captureModeSelect.disabled = false;
							captureNameInput.disabled = false;
							captureBtn.textContent = origText;
						});
					}
				}, _('测试并抓取'));

				/* ---- 本地上传二进制文件区域 ---- */
				var fileInput = E('input', { 'type': 'file', 'style': 'margin-right:8px;' });
				var uploadBtn = E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-action',
					'click': function () {
						var f = fileInput.files && fileInput.files[0];
						if (!f) {
							ui.addNotification(null, E('p', {}, _('请先选择要上传的二进制文件。')), 'warning');
							return;
						}
						if (f.size < 1 || f.size > 1200) {
							ui.addNotification(null, E('p', {}, _('文件大小必须在 1 ~ 1200 字节之间，当前大小：' + f.size + ' 字节。')), 'error');
							return;
						}
						var safeName = sanitizeUploadFilename(f.name);
						var targetPath = PAYLOAD_DIR + '/' + safeName;
						var reader = new FileReader();
						reader.onload = function () {
							var arr = new Uint8Array(reader.result);
							var chunks = [];
							for (var i = 0; i < arr.length; i++) {
								chunks.push(String.fromCharCode(arr[i]));
							}
							var b64 = btoa(chunks.join(''));
							ensurePayloadDir().then(function () {
								return fs.write(targetPath, b64, true);
							}).then(function () {
								appendUniqueListValue('config', 'custom_payload', targetPath);
								uci.set('fakehttp', 'config', 'custom_enabled', '1');
								var enInput = document.getElementById('cbid.fakehttp.config.custom_enabled');
								if (enInput) {
									enInput.checked = true;
									enInput.dispatchEvent(new Event('change', { bubbles: true }));
								}
								addItemToDynamicListDom('custom_payload', targetPath);
								return Promise.all([uci.save(), fs.list(PAYLOAD_DIR).catch(function () { return []; })]);
							}).then(function (res) {
								uploadedFiles = Array.isArray(res[1]) ? res[1] : uploadedFiles;
								notifySaveAndApply();
								renderPayloadManager();
							}).catch(function (err) {
								ui.addNotification(null, E('p', {}, _('上传失败：' + (err && err.message ? err.message : err))), 'error');
							});
						};
						reader.readAsArrayBuffer(f);
					}
				}, _('上传二进制载荷 (-b)'));

				var activeCustomList = getUciArray('config', 'custom_payload');
				var fileListNodes = uploadedFiles.map(function (item) {
					if (!item || item.type !== 'file') return null;
					var fpath = PAYLOAD_DIR + '/' + item.name;
					var isInRotation = activeCustomList.indexOf(fpath) !== -1;
					return E('li', { 'style': 'margin-bottom:6px;' }, [
						E('code', {}, fpath),
						E('span', {}, ' (' + item.size + ' bytes) '),
						isInRotation
							? E('span', { 'style': 'color:#2e7d32;font-weight:bold;margin-left:4px;' }, _('[已加入轮换]'))
							: E('span', {}, ''),
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button cbi-button-apply',
							'style': 'margin-left:6px;',
							'click': function () {
								appendUniqueListValue('config', 'custom_payload', fpath);
								uci.set('fakehttp', 'config', 'custom_enabled', '1');
								var enInput = document.getElementById('cbid.fakehttp.config.custom_enabled');
								if (enInput) {
									enInput.checked = true;
									enInput.dispatchEvent(new Event('change', { bubbles: true }));
								}
								addItemToDynamicListDom('custom_payload', fpath);
								uci.save().then(function () {
									notifySaveAndApply();
									renderPayloadManager();
								});
							}
						}, _('加入轮换')),
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button cbi-button-remove',
							'style': 'margin-left:4px;',
							'click': function () {
								fs.remove(fpath).then(function () {
									removeListValue('config', 'custom_payload', fpath);
									removeItemFromDynamicListDom('custom_payload', fpath);
									var enInput = document.getElementById('cbid.fakehttp.config.custom_enabled');
									if (enInput && uci.get('fakehttp', 'config', 'custom_enabled') === '0') {
										enInput.checked = false;
									}
									return Promise.all([uci.save(), fs.list(PAYLOAD_DIR).catch(function () { return []; })]);
								}).then(function (res) {
									uploadedFiles = Array.isArray(res[1]) ? res[1] : [];
									notifySaveAndApply();
									renderPayloadManager();
								}).catch(function (err) {
									ui.addNotification(null, E('p', {}, _('删除失败：' + (err && err.message ? err.message : err))), 'error');
								});
							}
						}, _('删除文件'))
					]);
				}).filter(Boolean);

				dom.content(container, [
					mergedPayloadBox,
					E('div', { 'style': 'margin-top:16px;padding-top:12px;border-top:1px solid #ddd;' }, [
						E('h4', {}, _('抓取二进制 payload（连通性测试 + 本地抓取真实首包）')),
						E('div', { 'class': 'cbi-value-description', 'style': 'margin-bottom:8px;' },
							_('输入目标域名后，路由器将先进行连通性测试，再抓取真实 TLS ClientHello 或 HTTP 首包（1~1200 字节）并存入 /etc/fakehttp/payloads/。')),
						E('div', {}, [captureTargetInput, captureModeSelect, captureNameInput, captureBtn]),
						captureStatusBox
					]),
					E('div', { 'style': 'margin-top:16px;padding-top:12px;border-top:1px solid #ddd;' }, [
						E('h4', {}, _('二进制载荷文件列表与本地上传（/etc/fakehttp/payloads · 1~1200 字节）')),
						E('div', {}, [fileInput, uploadBtn]),
						E('ul', { 'style': 'margin-top:8px;' }, fileListNodes.length ? fileListNodes : [E('li', {}, _('暂无二进制载荷文件，可通过上方“测试并抓取”或手动上传生成。'))])
					])
				]);
			}

			renderPayloadManager();
			return container;
		};

		/* ================= Tab 4: 高级设置 ================= */
		o = s.taboption('advanced', form.Flag, 'fw4_reload', _('FW4 重载自动生效 (fw4_reload)'));
		o.default = '1';

		o = s.taboption('advanced', form.Flag, 'skipfw', _('跳过防火墙规则 (skipfw / -f)'));
		o.default = '0';

		o = s.taboption('advanced', form.Flag, 'nohopest', _('禁用跃点估算 (nohopest / -g)'));
		o.default = '0';

		o = s.taboption('advanced', form.Value, 'fwmark', _('绕过队列 fwmark (fwmark / -m)'));
		o.default = '0x8000';

		o = s.taboption('advanced', form.Value, 'nfqnum', _('NFQUEUE 队列编号 (nfqnum / -n)'));
		o.default = '512';
		o.datatype = 'uinteger';

		o = s.taboption('advanced', form.Value, 'repeat', _('伪装包重复次数 (repeat / -r)'));
		o.default = '2';
		o.datatype = 'range(1,10)';

		o = s.taboption('advanced', form.Value, 'ttl', _('伪装包 TTL (ttl / -t)'));
		o.default = '3';
		o.datatype = 'range(1,255)';

		o = s.taboption('advanced', form.Value, 'fwmask', _('fwmark 掩码 (fwmask / -x)'));
		o.default = '0';

		o = s.taboption('advanced', form.Value, 'dynamic_pct', _('动态跃点 TTL 百分比 (dynamic_pct / -y)'));
		o.default = '0';
		o.datatype = 'range(0,99)';

		return m.render();
	}
});
