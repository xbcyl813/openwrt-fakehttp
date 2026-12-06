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

function isValidPortList(val) {
	if (!val || !val.trim()) return true;
	var parts = val.trim().split(/[\s,]+/);
	for (var i = 0; i < parts.length; i++) {
		var p = parts[i];
		if (/^\d+$/.test(p)) {
			var n = parseInt(p, 10);
			if (n < 1 || n > 65535) return false;
		} else if (/^\d+-\d+$/.test(p)) {
			var ab = p.split('-');
			var a = parseInt(ab[0], 10);
			var b = parseInt(ab[1], 10);
			if (a < 1 || b > 65535 || a > b) return false;
		} else {
			return false;
		}
	}
	return true;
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

function appendUniqueListValue(secName, optName, newVal) {
	ensureConfigSection();
	var cur = uci.get('fakehttp', secName, optName);
	var arr = Array.isArray(cur) ? cur.slice() : (cur ? [String(cur)] : []);
	if (arr.indexOf(newVal) === -1) {
		arr.push(newVal);
		uci.set('fakehttp', secName, optName, arr);
	}
}

function removeListValue(secName, optName, targetVal) {
	ensureConfigSection();
	var cur = uci.get('fakehttp', secName, optName);
	var arr = Array.isArray(cur) ? cur.slice() : (cur ? [String(cur)] : []);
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

function notifySaveAndApply() {
	ui.addNotification(null, E('p', {}, _('点击右下角“保存并应用”后设置才会生效。')), 'info');
}

function parseActivePayloads(st) {
	try {
		if (typeof st.active_payloads === 'string') {
			return JSON.parse(st.active_payloads || '[]');
		}
		if (Array.isArray(st.active_payloads)) {
			return st.active_payloads;
		}
	} catch (e) {}
	return [];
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
		var payloadTitle = E('h4', {});
		var payloadTbody = E('tbody', {});
		var logTitle = E('h4', {});
		var logArea = E('textarea', {
			'readonly': true,
			'rows': 14,
			'style': 'width:100%;font-family:monospace;font-size:12px;margin-top:8px;'
		});
		var btnClearLog = E('button', {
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
					E('td', { 'class': 'td', 'colspan': '4' }, _('当前尚未启用任何伪装载荷，请前往“载荷管理”配置并启用。'))
				])];
			dom.content(payloadTbody, rows);

			dom.content(logTitle, _('最近 24 小时日志（行数：' + (st.log_lines || 0) + '）'));
			logArea.value = logEnabled
				? (st.log_content || _('最近 24 小时内暂无日志记录。'))
				: _('日志功能当前已关闭。如需查看日志，请在“基础设置”中开启“启用日志”。');

			btnClearLog.disabled = !logEnabled;
			btnClearLog.title = !logEnabled ? _('日志未启用，不可清空') : _('清空当前日志文件');
		}

		function refreshStatusNow() {
			return fs.exec(CTL_BIN, ['status']).then(function (res) {
				var parsed = {};
				try { parsed = JSON.parse((res && res.stdout) || '{}'); } catch (e) {}
				applyStatusSnapshot(parsed);
			}).catch(function () {});
		}

		var m = new form.Map('fakehttp', _('FakeHTTP'),
			_('基于 nftables 与 Netfilter Queue (NFQUEUE) 的 TCP 握手阶段协议混淆工具（面向 fw4）；所有参数均在配置文件中管理，配置并启用后生效。'));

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
		var o;
		o = s.taboption('general', form.Flag, 'enabled', _('启用插件 (enabled)'));
		o.default = '0';
		o.rmempty = false;

		o = s.taboption('general', form.MultiValue, 'iface', _('作用网络接口 (iface / -i)'));
		getRealNetIfaces().forEach(function (item) {
			o.value(item.id, item.label);
		});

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
		o.default = '80, 22';
		o.optional = true;
		o.rmempty = false;
		o.validate = function (section_id, value) {
			if (!isValidPortList(value)) {
				return _('端口格式无效，请输入 1~65535 的端口或 start-end 区间，多个以逗号或空格分隔。');
			}
			return true;
		};

		o = s.taboption('general', form.Flag, 'log_enabled', _('启用日志 (log_enabled)'));
		o.default = '0';

		o = s.taboption('general', form.Flag, 'silent', _('日志静默模式 (silent / -s)'));
		o.default = '0';
		o.description = _('开启后以静默模式运行（传入 -s），减少运行日志输出。');

		/* ================= Tab 3: 载荷管理 ================= */
		var plNotice = s.taboption('payloads', form.DummyValue, '_rotation_notice', _('多载荷轮换说明'));
		plNotice.render = function () {
			return E('div', { 'class': 'alert-message info' },
				_('支持多载荷轮换：本插件支持为 HTTP、HTTPS 和自定义二进制载荷配置多条数据。你可以从配置文件中的预置域名库选择加入轮换，或手动输入多条域名；启用多条后，FakeHTTP 将按顺序循环轮换使用。'));
		};

		var oHttpEn = s.taboption('payloads', form.Flag, 'http_enabled', _('启用 HTTP 载荷轮换 (-h)'));
		oHttpEn.default = '0';
		oHttpEn.description = _('支持多载荷轮换：开启后，下方 HTTP 域名列表中的多条域名将按顺序循环轮换使用。');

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
		oHttpsEn.description = _('支持多载荷轮换：开启后，下方 HTTPS 主机名列表中的多条主机名将按顺序循环轮换使用。');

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
		oCustomEn.description = _('支持多载荷轮换：开启后，下方二进制载荷文件列表中的多个文件将按顺序循环轮换使用。');

		var oCustomList = s.taboption('payloads', form.DynamicList, 'custom_payload', _('已选二进制载荷文件路径列表（支持多条轮换）'));
		oCustomList.description = _('可配置多个 1~1200 字节的二进制载荷文件路径，按顺序循环轮换。');

		var tplPanel = s.taboption('payloads', form.DummyValue, '_tpl_mgr', _('配置文件预置域名库与二进制上传'));
		tplPanel.render = function () {
			var newHttpName = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': _('载荷名称'), 'style': 'width:150px;margin-right:6px;' });
			var newHttpHost = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': _('载荷域名'), 'style': 'width:210px;margin-right:6px;' });

			var newHttpsName = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': _('载荷名称'), 'style': 'width:150px;margin-right:6px;' });
			var newHttpsHost = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': _('载荷域名'), 'style': 'width:210px;margin-right:6px;' });

			function addTemplateToRotation(ptype, host) {
				if (!isValidHost(host)) {
					ui.addNotification(null, E('p', {}, _('载荷域名不合法。')), 'error');
					return;
				}
				if (ptype === 'https') {
					appendUniqueListValue('config', 'https_host', host);
					uci.set('fakehttp', 'config', 'https_enabled', '1');
				} else {
					appendUniqueListValue('config', 'http_host', host);
					uci.set('fakehttp', 'config', 'http_enabled', '1');
				}
				uci.save().then(function () {
					notifySaveAndApply();
					window.location.reload();
				});
			}

			function openEditTemplateModal(kind, sid, curName, curHost) {
				var nameInput = E('input', {
					'type': 'text',
					'class': 'cbi-input-text',
					'style': 'width:100%;'
				});
				nameInput.value = curName;

				var hostInput = E('input', {
					'type': 'text',
					'class': 'cbi-input-text',
					'style': 'width:100%;'
				});
				hostInput.value = curHost;

				ui.showModal(_('编辑载荷（' + kind.toUpperCase() + '）'), [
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
							'class': 'btn cbi-button cbi-button-reset',
							'style': 'margin-right:8px;',
							'click': function () { ui.hideModal(); }
						}, _('取消')),
						E('button', {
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
								uci.set('fakehttp', sid, 'name', nextName);
								uci.set('fakehttp', sid, 'host', nextHost);
								uci.save().then(function () {
									notifySaveAndApply();
									window.location.reload();
								});
							}
						}, _('确定'))
					])
				]);
			}

			function buildTemplateTable(kind, titleText, nameInput, hostInput) {
				var rows = [];
				uci.sections('fakehttp', 'template', function (sec) {
					if (sec.type !== kind) return;
					var sid = sec['.name'];
					var hVal = sec.host || '';
					var nVal = sec.name || hVal;
					rows.push(E('tr', { 'class': 'tr' }, [
						E('td', { 'class': 'td' }, nVal),
						E('td', { 'class': 'td' }, E('code', {}, hVal)),
						E('td', { 'class': 'td', 'style': 'white-space:nowrap;' }, [
							E('button', {
								'class': 'btn cbi-button cbi-button-apply',
								'click': function () { addTemplateToRotation(kind, hVal); }
							}, _('加入' + kind.toUpperCase() + '轮换')),
							E('button', {
								'class': 'btn cbi-button cbi-button-edit',
								'style': 'margin-left:4px;',
								'click': function () { openEditTemplateModal(kind, sid, nVal, hVal); }
							}, _('编辑')),
							E('button', {
								'class': 'btn cbi-button cbi-button-remove',
								'style': 'margin-left:4px;',
								'click': function () {
									uci.remove('fakehttp', sid);
									uci.save().then(function () {
										notifySaveAndApply();
										window.location.reload();
									});
								}
							}, _('删除'))
						])
					]));
				});

				var addBtn = E('button', {
					'class': 'btn cbi-button cbi-button-add',
					'click': function () {
						var nm = (nameInput.value || '').trim();
						var hs = (hostInput.value || '').trim();
						if (!isValidHost(hs)) {
							ui.addNotification(null, E('p', {}, _('请输入合法的载荷域名（1~253 字符）。')), 'error');
							return;
						}
						var tid = uci.add('fakehttp', 'template');
						uci.set('fakehttp', tid, 'type', kind);
						uci.set('fakehttp', tid, 'name', nm || hs);
						uci.set('fakehttp', tid, 'host', hs);
						uci.set('fakehttp', tid, 'active', '1');
						uci.save().then(function () {
							notifySaveAndApply();
							window.location.reload();
						});
					}
				}, _('添加到配置文件'));

				return E('div', { 'style': 'margin-top:12px;' }, [
					E('h4', {}, titleText),
					E('div', { 'style': 'margin-bottom:8px;' }, [nameInput, hostInput, addBtn]),
					E('table', { 'class': 'table' }, [
						E('tr', { 'class': 'tr table-titles' }, [
							E('th', { 'class': 'th' }, _('载荷名称')),
							E('th', { 'class': 'th' }, _('载荷域名')),
							E('th', { 'class': 'th' }, _('操作'))
						])
					].concat(rows))
				]);
			}

			var fileInput = E('input', { 'type': 'file', 'style': 'margin-right:8px;' });
			var uploadBtn = E('button', {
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
					var safeName = f.name.replace(/[^a-zA-Z0-9._-]/g, '_') || 'payload.bin';
					var targetPath = PAYLOAD_DIR + '/' + safeName;
					var reader = new FileReader();
					reader.onload = function () {
						var arr = new Uint8Array(reader.result);
						var binStr = '';
						for (var i = 0; i < arr.length; i++) {
							binStr += String.fromCharCode(arr[i]);
						}
						var b64 = btoa(binStr);
						ensurePayloadDir().then(function () {
							return fs.write(targetPath, b64, true);
						}).then(function () {
							appendUniqueListValue('config', 'custom_payload', targetPath);
							uci.set('fakehttp', 'config', 'custom_enabled', '1');
							return uci.save();
						}).then(function () {
							notifySaveAndApply();
							window.location.reload();
						}).catch(function (err) {
							ui.addNotification(null, E('p', {}, _('上传失败：' + (err && err.message ? err.message : err))), 'error');
						});
					};
					reader.readAsArrayBuffer(f);
				}
			}, _('上传二进制载荷 (-b)'));

			var fileListNodes = uploadedFiles.map(function (item) {
				if (!item || item.type !== 'file') return null;
				var fpath = PAYLOAD_DIR + '/' + item.name;
				return E('li', { 'style': 'margin-bottom:4px;' }, [
					E('code', {}, fpath),
					E('span', {}, ' (' + item.size + ' bytes) '),
					E('button', {
						'class': 'btn cbi-button cbi-button-apply',
						'style': 'margin-left:6px;',
						'click': function () {
							appendUniqueListValue('config', 'custom_payload', fpath);
							uci.set('fakehttp', 'config', 'custom_enabled', '1');
							uci.save().then(function () {
								notifySaveAndApply();
								window.location.reload();
							});
						}
					}, _('加入轮换')),
					E('button', {
						'class': 'btn cbi-button cbi-button-remove',
						'style': 'margin-left:4px;',
						'click': function () {
							fs.remove(fpath).then(function () {
								var removed = removeListValue('config', 'custom_payload', fpath);
								if (removed) {
									return uci.save().then(function () {
										notifySaveAndApply();
										window.location.reload();
									});
								}
								window.location.reload();
							}).catch(function (err) {
								ui.addNotification(null, E('p', {}, _('删除失败：' + (err && err.message ? err.message : err))), 'error');
							});
						}
					}, _('删除文件'))
				]);
			}).filter(Boolean);

			return E('div', {}, [
				buildTemplateTable('http', _('HTTP 混淆域名库 (-h，点击“加入HTTP轮换”生效)'), newHttpName, newHttpHost),
				buildTemplateTable('https', _('HTTPS 混淆主机名库 (-e，点击“加入HTTPS轮换”生效)'), newHttpsName, newHttpsHost),
				E('div', { 'style': 'margin-top:16px;padding-top:10px;border-top:1px solid #ddd;' }, [
					E('h4', {}, _('自定义二进制载荷上传 (-b，1 ~ 1200 字节，支持多文件轮换)')),
					E('div', {}, [fileInput, uploadBtn]),
					E('ul', { 'style': 'margin-top:8px;' }, fileListNodes.length ? fileListNodes : [E('li', {}, _('暂无已上传的二进制载荷文件。'))])
				])
			]);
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