// ==============================================================================
// 模块名称: memex 壳启动器前端逻辑
// 版本: v1.0.14-20261216235244
// 更新时间: 2026-12-16 23:52:44 UTC+8
// 总函数数: 58
// File Name: main.js
// File Path: /本地界面与云端授权部署权威设计/memex-shell/src/main.js
// 项目: memex
// 基于: 27-1 壳启动器预览 v1.0.1 + 27-2 骨架 v1.0.1 + 27-3 门1 清单 v1.0.1
// ==============================================================================

// === 1. 常量与状态 ===
var ST = 'stopped'; // stopped | running | installing
var INSTALLED = false;
var HAS_TAURI = typeof window !== 'undefined' && window.__TAURI__ && window.__TAURI__.core;
var SERVICE_URL = '';
var logLines = [];
var IMAGE_STATE = 'not_installed';
var NET_WL = null;
var NET_LAST_OK = null;
var FILE_BOUNDARY = null;
var CRED_STATUS = null;
var CRED_TIMER = null;

// === 2. 通用工具 ===
function $(id) { return document.getElementById(id); }

function tip(text) {
  var e = $('toast');
  e.textContent = text;
  e.classList.add('on');
  clearTimeout(window._toastTimer);
  window._toastTimer = setTimeout(function () { e.classList.remove('on'); }, 1600);
}

function log(text, cls) {
  logLines.push({ text: text, cls: cls || '' });
  var e = $('log');
  if (cls) {
    var span = document.createElement('span');
    span.className = cls;
    span.textContent = text;
    e.appendChild(span);
    e.appendChild(document.createTextNode('\n'));
  } else {
    e.appendChild(document.createTextNode(text + '\n'));
  }
  e.scrollTop = e.scrollHeight;
}

function invoke(cmd, args) {
  if (!HAS_TAURI) {
    return Promise.reject(new Error('浏览器预览模式：未连接 Tauri 后端'));
  }
  return window.__TAURI__.core.invoke(cmd, args || {});
}

function errText(err) {
  if (!err) return '未知错误';
  if (typeof err === 'string') return err;
  return err.message || String(err);
}

function esc(s) {
  return String(s).replace(/[&<>"']/g, function (c) {
    return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
  });
}

function formatSize(n) {
  if (!n || n <= 0) return '—';
  if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MB';
  if (n >= 1024) return (n / 1024).toFixed(1) + ' KB';
  return n + ' B';
}

// === 3. 状态机 ===
function setState(s) {
  ST = s;
  var map = {
    stopped: ['未运行', 'no'],
    running: ['运行中', 'run'],
    installing: ['安装中…', 'stop']
  };
  var cur = map[s] || map.stopped;
  $('stTxt').textContent = cur[0];
  $('stPill').textContent = cur[0];
  $('stPill').className = 'pill ' + cur[1];
  if ($('envPill')) { $('envPill').textContent = cur[0]; $('envPill').className = 'pill ' + cur[1]; }
  $('btnStop').disabled = (s !== 'running');
  $('btnStart').disabled = (s === 'running' || s === 'installing');
  $('btnStart').textContent = (s === 'running') ? '▶ 运行中' : '▶ 一键启动';
  $('foot').textContent = ({
    stopped: '就绪',
    running: '运行中 · http://127.0.0.1:43141',
    installing: '正在加载: 安装隔离环境…'
  })[s] || '就绪';
}

// === 4. 启动校验 ===
function renderBoot(items) {
  var box = $('bootList');
  box.innerHTML = '';
  var allOk = items.length > 0;
  items.forEach(function (it) {
    if (!it.ok) allOk = false;
    var row = document.createElement('div');
    row.className = 'boot-item';
    var left = document.createElement('span');
    left.textContent = (it.ok ? '✔ ' : '✘ ') + it.label;
    var right = document.createElement('span');
    right.className = 'detail';
    right.textContent = it.detail || '';
    row.appendChild(left);
    row.appendChild(right);
    box.appendChild(row);
  });
  $('bootEnter').disabled = !allOk;
  return allOk;
}

function bootValidate() {
  $('bootEnter').disabled = true;
  $('bootList').innerHTML = '<div class="boot-item"><span>正在校验...</span></div>';
  invoke('validate_environment').then(function (items) {
    renderBoot(items || []);
  }).catch(function (err) {
    renderBoot([
      { key: 'runtime', label: '运行时', ok: true, detail: '浏览器预览模式（未连接 Tauri 后端）' },
      { key: 'port', label: '端口 43141', ok: true, detail: '预览模式跳过真实端口检查' },
      { key: 'disk', label: '磁盘', ok: true, detail: '预览模式跳过' },
      { key: 'update', label: '更新', ok: true, detail: '已跳过更新' }
    ]);
    log('浏览器预览模式：后端校验不可用（' + errText(err) + '）', 'dim');
  });
}

// === 5. 镜像状态渲染 ===
function renderImageStatus(st) {
  if (!st) return;
  IMAGE_STATE = st.state || 'not_installed';
  INSTALLED = (IMAGE_STATE === 'installed' || IMAGE_STATE === 'update_available');
  var map = {
    not_installed: ['未安装', 'no'],
    downloading: ['下载中', 'run'],
    verifying: ['校验中', 'stop'],
    installed: ['已安装', 'run'],
    update_available: ['有更新', 'stop'],
    failed: ['校验失败', 'stop']
  };
  var cur = map[IMAGE_STATE] || map.not_installed;
  if ($('imgPill')) { $('imgPill').textContent = cur[0]; $('imgPill').className = 'pill ' + cur[1]; }
  var ver = st.installedVersion || st.manifestVersion || '—';
  $('imgTxt').textContent = '镜像 ' + (st.installedVersion || st.manifestVersion || '未配置');
  if ($('imgVer')) $('imgVer').textContent = ver;
  if ($('imgSize')) $('imgSize').textContent = formatSize(st.size);
  if ($('imgChk')) $('imgChk').textContent = (IMAGE_STATE === 'installed') ? '通过' : (IMAGE_STATE === 'failed' ? '失败' : '未校验');
  if ($('imgPath')) $('imgPath').textContent = st.path || '—';
  if ($('chkAt')) $('chkAt').textContent = st.lastVerify || '—';

  var btn = $('btnInstall');
  var label = '安装镜像';
  if (IMAGE_STATE === 'update_available') label = '更新镜像';
  else if (IMAGE_STATE === 'installed') label = '重新安装镜像';
  else if (IMAGE_STATE === 'failed') label = '重新下载';
  else if (IMAGE_STATE === 'downloading') label = '下载中...';
  else if (IMAGE_STATE === 'verifying') label = '校验中...';
  btn.textContent = label;
  btn.disabled = (IMAGE_STATE === 'downloading' || IMAGE_STATE === 'verifying' || !st.manifestConfigured);
  if ($('btnCheck')) $('btnCheck').disabled = !(IMAGE_STATE === 'installed' || IMAGE_STATE === 'failed');

  var note = st.message || '';
  if (!st.manifestConfigured) note = '未配置镜像清单（请在用户数据目录放置 image-manifest.json 或设置 MEMEX_IMAGE_MANIFEST）';
  if (!st.qemuReady) note += (note ? '；' : '') + 'QEMU 未就绪（待提供，不阻塞镜像链路）';
  if ($('imgNote')) $('imgNote').textContent = note || '就绪';
  if (IMAGE_STATE === 'installed') {
    $('bar').style.width = '100%';
    $('instTxt').textContent = '100%';
  } else if (IMAGE_STATE === 'not_installed') {
    $('bar').style.width = '0%';
    $('instTxt').textContent = '—';
  }
}

function refreshImageStatus() {
  return invoke('get_image_status').then(function (st) {
    renderImageStatus(st);
    return st;
  }).catch(function (err) {
    if ($('imgNote')) $('imgNote').textContent = '浏览器预览模式：镜像状态不可用（' + errText(err) + '）';
    if ($('btnInstall')) $('btnInstall').disabled = true;
    return null;
  });
}

// === 6. 本地服务与浏览器打开 ===
function startEnv() {
  if (ST === 'running' || ST === 'installing') return;
  if (!INSTALLED) {
    tip('请先安装镜像');
    log('本地服务未启动：尚未安装镜像，请先在「隔离环境」页安装镜像', 'dim');
    return;
  }
  setState('installing');
  log('启动隔离环境（启动内置本地服务）...', 'dim');
  invoke('start_service').then(function (info) {
    SERVICE_URL = info.url;
    setState('running');
    log('Running on local URL: http://127.0.0.1:43141');
    log('已生成会话：?session=' + info.session);
    return invoke('open_session_url', { url: info.url });
  }).then(function () {
    log('已打开浏览器：' + SERVICE_URL);
    tip('已启动本地服务');
  }).catch(function (err) {
    setState('stopped');
    log('启动失败：' + errText(err), 'dim');
    tip('启动失败，请查看日志');
  });
}

function stopEnv() {
  invoke('stop_service').then(function () {
    appendStopLog();
  }).catch(function () {
    appendStopLog();
  });
}

function appendStopLog() {
  log('----');
  log('[程序已被用户终止]');
  setState('stopped');
  tip('已终止；日志保留，可再次一键启动');
}

// === 7. 镜像安装、校验、重置 ===
function installEnv() {
  if (IMAGE_STATE === 'downloading' || IMAGE_STATE === 'verifying') return;
  if ($('btnInstall').disabled) {
    tip('未配置镜像清单或当前不可操作');
    return;
  }
  log(IMAGE_STATE === 'update_available' ? '开始更新镜像...' : '开始安装镜像...', 'dim');
  if (ST === 'stopped') setState('installing');
  $('btnInstall').disabled = true;
  invoke('install_image').then(function (msg) {
    log(String(msg || '镜像安装完成'), 'dim');
    tip('镜像安装完成');
    return refreshImageStatus();
  }).catch(function (err) {
    log('镜像安装失败：' + errText(err), 'dim');
    tip('镜像安装失败，请查看日志');
    return refreshImageStatus();
  }).then(function () {
    if (ST === 'installing') setState('stopped');
  });
}

function runCheck() {
  invoke('verify_image').then(function (msg) {
    log(String(msg || '重新校验通过'), 'dim');
    tip('重新校验通过');
    return refreshImageStatus();
  }).catch(function (err) {
    log('重新校验失败：' + errText(err), 'dim');
    tip('校验失败，请查看日志');
    return refreshImageStatus();
  });
}

function resetEnv() {
  $('resetModal').classList.add('on');
}

function closeResetModal() {
  $('resetModal').classList.remove('on');
  tip('已取消');
}

function confirmReset() {
  closeResetModal();
  invoke('reset_environment').then(function (msg) {
    tip('环境已重置（宿主项目目录未触碰）');
    return Promise.all([refreshImageStatus(), refreshGuestStatus(), refreshNetworkStatus(), refreshFileBoundary(), refreshCredentialStatus(), refreshSecondaryApi()]);
  }).catch(function (err) {
    log('重置失败：' + errText(err), 'dim');
    tip('重置失败，请查看日志');
  });
}

// === 7.1 27-4 guest 身份、网络白名单与连通性自检 ===
function renderGuestStatus(st) {
  var ok = !!(st && st.configured);
  var pill = $('guestPill');
  if (pill) { pill.textContent = ok ? '已配置' : '未配置'; pill.className = 'pill ' + (ok ? 'run' : 'no'); }
  if ($('gUser')) $('gUser').textContent = ok ? (st.username || 'guest') : '—';
  if ($('gHost')) $('gHost').textContent = ok ? (st.hostname || '—') : '—';
  if ($('gWhen')) $('gWhen').textContent = ok && st.updatedAt ? ('已更新（' + st.updatedAt + '）') : '—';
}

function refreshGuestStatus() {
  return invoke('get_guest_status').then(function (st) {
    renderGuestStatus(st);
    return st;
  }).catch(function () { return null; });
}

function ensureGuest() {
  invoke('ensure_guest_identity', { hostname: null }).then(function (st) {
    renderGuestStatus(st);
    tip('guest 身份已配置');
  }).catch(function (err) {
    log('配置 guest 身份失败：' + errText(err), 'dim');
    tip('配置失败：' + errText(err));
  });
}

function openGuestReset() { $('guestResetModal').classList.add('on'); }
function closeGuestReset() { $('guestResetModal').classList.remove('on'); tip('已取消'); }

function confirmGuestReset() {
  $('guestResetModal').classList.remove('on');
  invoke('reset_guest_identity').then(function (msg) {
    tip('guest 配置已重置');
    return refreshGuestStatus();
  }).catch(function (err) {
    log('重置 guest 失败：' + errText(err), 'dim');
    tip('重置 guest 失败');
  });
}

function renderNetworkStatus(st) {
  NET_WL = st || null;
  var configured = !!(st && st.configured);
  var pill = $('netPill');
  if (pill) {
    if (!configured) { pill.textContent = '未配置'; pill.className = 'pill no'; }
    else if (NET_LAST_OK === true) { pill.textContent = '自检通过'; pill.className = 'pill run'; }
    else if (NET_LAST_OK === false) { pill.textContent = '自检失败'; pill.className = 'pill stop'; }
    else { pill.textContent = '已配置'; pill.className = 'pill run'; }
  }
  var domains = (st && st.allowedDomains) ? st.allowedDomains : ['api.blueberrypie.co', 'pay.blueberrypie.co'];
  if ($('netAllowed')) $('netAllowed').textContent = domains.join(' / ');
}

function refreshNetworkStatus() {
  return invoke('get_network_status').then(function (st) {
    renderNetworkStatus(st);
    return st;
  }).catch(function () { return null; });
}

function openWlModal() {
  var domains = (NET_WL && NET_WL.allowedDomains && NET_WL.allowedDomains.length)
    ? NET_WL.allowedDomains
    : ['api.blueberrypie.co', 'pay.blueberrypie.co'];
  $('wlText').value = domains.join(String.fromCharCode(10));
  $('wlModal').classList.add('on');
}

function closeWlModal() { $('wlModal').classList.remove('on'); tip('已取消'); }

function confirmWlEdit() {
  var lines = $('wlText').value.split(String.fromCharCode(10)).map(function (x) { return x.trim(); }).filter(function (x) { return !!x; });
  invoke('update_network_whitelist', { allowedDomains: lines }).then(function (st) {
    NET_LAST_OK = null;
    renderNetworkStatus(st);
    $('wlModal').classList.remove('on');
    if ($('netChk')) $('netChk').textContent = '—';
    tip('白名单已更新');
  }).catch(function (err) {
    log('修改白名单失败：' + errText(err), 'dim');
    tip('修改失败：' + errText(err));
  });
}

function openAuditModal() {
  invoke('get_audit_log').then(function (list) {
    var text = '暂无审计记录';
    if (list && list.length) {
      text = list.map(function (e) {
        return (e.time || '') + ' | ' + (e.action || '') + ' | ' + (e.target || '') + ' | ' + (e.result || '') + ' | ' + (e.detail || '');
      }).join(String.fromCharCode(10));
    }
    $('auditLogBox').textContent = text;
    $('auditModal').classList.add('on');
  }).catch(function (err) {
    log('读取审计日志失败：' + errText(err), 'dim');
    tip('读取审计失败');
  });
}

function closeAuditModal() { $('auditModal').classList.remove('on'); }

function networkCheck() {
  invoke('run_network_check').then(function (r) {
    var items = r.results || [];
    var allOk = items.every(function (x) { return !!x.reachable; });
    var ok = !!r.configOk && allOk;
    NET_LAST_OK = ok;
    var html = items.map(function (x) {
      return '<span class="' + (x.reachable ? 'ok' : 'bad') + '">' + (x.reachable ? '✔ ' : '✘ ') + esc(x.domain) + ' ' + esc(x.detail || '') + '</span>';
    }).join('<br>');
    html += '<br><span class="bad">' + esc(r.vendorBlockedSample || 'api.deepseek.com') + '：配置判定：拒绝（真实拦截待 QEMU 接入）</span>';
    if ($('netChk')) $('netChk').innerHTML = html;
    renderNetworkStatus(NET_WL || { configured: true, allowedDomains: items.map(function (x) { return x.domain; }) });
    tip(ok ? '网络自检通过（真实 VM 拦截待 QEMU）' : '网络自检部分失败');
  }).catch(function (err) {
    log('网络自检失败：' + errText(err), 'dim');
    tip('网络自检失败');
  });
}

// === 8. 导航与隔离环境页 ===
function showLog() {
  $('side').classList.remove('on');
  if ($('n-run')) $('n-run').classList.remove('on');
  if ($('n-env')) $('n-env').classList.remove('on');
  $('n-log').classList.add('on');
  var e = $('log');
  e.scrollTop = e.scrollHeight;
  tip('日志已打开');
}

function showPage(page) {
  if ($('n-run')) $('n-run').classList.toggle('on', page === 'run');
  if ($('n-env')) $('n-env').classList.toggle('on', page === 'env');
  if ($('n-log')) $('n-log').classList.remove('on');
  $('side').classList.toggle('on', page === 'env');
  if (page === 'env') {
    setState(ST);
    refreshImageStatus();
  }
}

function renderFileBoundary(st) {
  FILE_BOUNDARY = st || null;
  var configured = !!(st && st.configured);
  var valid = !!(st && st.valid);
  var writeAuth = !!(st && st.writeAuthorized);
  var pill = $('fpPill');
  if (pill) {
    var label = !configured ? '未配置' : (!valid ? '非法' : (writeAuth ? '已授权写入' : '只读'));
    pill.textContent = label;
    pill.className = 'pill ' + (!configured ? 'no' : ((!valid || writeAuth) ? 'stop' : 'run'));
  }
  if ($('fpPath')) $('fpPath').textContent = configured ? (st.projectPath || '—') : '—（示例 ~/projects/demo）';
  if ($('fpMode')) $('fpMode').textContent = writeAuth ? '可写（需授权）' : '只读（默认）';
  if ($('wTxt')) $('wTxt').textContent = writeAuth ? '开' : '关';
  if ($('wSw')) {
    $('wSw').classList.toggle('on', writeAuth);
    $('wSw').style.opacity = (configured && valid) ? 1 : 0.4;
  }
  if ($('auditTxt')) $('auditTxt').textContent = writeAuth ? '写入授权：guest 打开（已记审计）' : (configured ? '已撤销写入授权（已记审计）' : '无写入授权');
  if ($('btnWrite')) {
    $('btnWrite').textContent = writeAuth ? '撤销写入' : '允许写入';
    $('btnWrite').disabled = !(configured && valid);
  }
  if ($('fpMount')) $('fpMount').textContent = '待 QEMU 接入';
  var note = (st && st.message) ? st.message : '';
  if (st && !st.qemuReady) note += (note ? '；' : '') + 'QEMU 未就绪（待提供）';
  if ($('fpNote')) $('fpNote').textContent = note || '就绪';
}

function refreshFileBoundary() {
  return invoke('get_file_boundary_status').then(function (st) {
    renderFileBoundary(st);
    return st;
  }).catch(function () { return null; });
}

function openPathModal() {
  $('pathInput').value = (FILE_BOUNDARY && FILE_BOUNDARY.projectPath) ? FILE_BOUNDARY.projectPath : 'C:/Users/User/projects/demo';
  $('pathModal').classList.add('on');
}

function closePathModal() { $('pathModal').classList.remove('on'); tip('已取消'); }

function confirmPathEdit() {
  var val = $('pathInput').value.trim();
  invoke('update_project_path', { path: val }).then(function (st) {
    renderFileBoundary(st);
    $('pathModal').classList.remove('on');
    tip('项目目录已更新');
  }).catch(function (err) {
    log('修改项目目录失败：' + errText(err), 'dim');
    tip('修改失败：' + errText(err));
  });
}

function closeWriteModal() { $('writeModal').classList.remove('on'); tip('已取消'); }

function confirmGrantWrite() {
  $('writeModal').classList.remove('on');
  invoke('grant_write_access').then(function (st) {
    renderFileBoundary(st);
    tip('已授予写入授权');
  }).catch(function (err) {
    log('授予写授权失败：' + errText(err), 'dim');
    tip('授予失败：' + errText(err));
  });
}

function toggleWrite() {
  if (!FILE_BOUNDARY || !FILE_BOUNDARY.configured) {
    tip('请先修改项目目录');
    log('未配置项目目录，不能授权写入', 'dim');
    return;
  }
  if (!FILE_BOUNDARY.valid) {
    tip('路径非法，不能授权写入');
    return;
  }
  if (!FILE_BOUNDARY.writeAuthorized) {
    $('wModalText').textContent = '项目目录：' + FILE_BOUNDARY.projectPath + '；确认后 writeAuthorized=true 并写入审计。';
    $('writeModal').classList.add('on');
    return;
  }
  invoke('revoke_write_access').then(function (st) {
    renderFileBoundary(st);
    tip('已撤销写入授权');
  }).catch(function (err) {
    log('撤销写授权失败：' + errText(err), 'dim');
    tip('撤销失败');
  });
}

function checkFilePath() {
  invoke('run_file_boundary_check').then(function (r) {
    return refreshFileBoundary().then(function () {
      if ($('fpNote') && r && r.message) {
        $('fpNote').textContent = r.message + (r.qemuReady ? '' : '；QEMU 未就绪（待提供）');
      }
      tip(r && r.valid ? '路径校验通过' : '路径校验失败');
    });
  }).catch(function (err) {
    log('校验路径失败：' + errText(err), 'dim');
    tip('校验失败');
  });
}

function renderCredentialStatus(st) {
  CRED_STATUS = st || null;
  var refreshSaved = !!(st && st.refreshSaved);
  var accessState = (st && st.accessState) ? st.accessState : 'none';
  var valid = accessState === 'valid';
  var expired = accessState === 'expired';
  var pill = $('credPill');
  if (pill) {
    var label = !refreshSaved ? '未登录' : (valid ? 'access 有效' : (expired ? 'access 已过期' : '已保存 refresh'));
    pill.textContent = label;
    pill.className = 'pill ' + (!refreshSaved ? 'no' : (valid ? 'run' : (expired ? 'stop' : 'run')));
  }
  if ($('credLogin')) $('credLogin').textContent = refreshSaved ? '已保存 refresh（仅宿主，本地骨架）' : '未登录（本地骨架，未接真实云端）';
  if ($('credRefresh')) $('credRefresh').textContent = refreshSaved ? '已保存宿主系统凭据库（不显示）' : '未保存';
  if ($('credAccess')) $('credAccess').textContent = valid ? '有效（仅内存 · 1 小时 · 占位）' : (expired ? '已过期' : '无（仅内存 · 1 小时）');
  if ($('credRemain')) {
    if (valid) {
      var rem = (st && st.remainingSec) ? st.remainingSec : 0;
      var mm = Math.floor(rem / 60), ss = rem % 60;
      $('credRemain').textContent = ('0' + mm).slice(-2) + ':' + ('0' + ss).slice(-2);
    } else {
      $('credRemain').textContent = '—';
    }
  }
  if ($('subApiState')) $('subApiState').textContent = !refreshSaved ? '未登录 / 待云端接入' : (valid ? '已签发（占位）/ 待云端接入' : (expired ? '已过期 / 待云端接入' : '待云端接入'));
  if ($('btnIssueAccess')) $('btnIssueAccess').disabled = !refreshSaved;
  if ($('btnLogout')) $('btnLogout').disabled = (!refreshSaved && !valid);
}

function refreshCredentialStatus() {
  return invoke('get_credential_status').then(function (st) {
    renderCredentialStatus(st);
    startCredCountdown();
    return st;
  }).catch(function () { return null; });
}

function saveTestRefresh() {
  invoke('save_test_refresh').then(function () {
    tip('已保存 refresh（占位）');
    return refreshCredentialStatus();
  }).catch(function (err) {
    log('保存 refresh 失败：' + errText(err), 'dim');
    tip('保存失败：' + errText(err));
  });
}

function issueLocalAccess() {
  invoke('issue_local_access').then(function (st) {
    renderCredentialStatus(st);
    startCredCountdown();
    tip('access 已签发（1 小时 · 仅内存）');
    return refreshSecondaryApi();
  }).catch(function (err) {
    log('签发 access 失败：' + errText(err), 'dim');
    tip('签发失败：' + errText(err));
  });
}

function openLogoutModal() { $('logoutModal').classList.add('on'); }
function closeLogoutModal() { $('logoutModal').classList.remove('on'); tip('已取消'); }

function confirmLogout() {
  $('logoutModal').classList.remove('on');
  invoke('logout_clear_credentials').then(function () {
    tip('已退出登录');
    return Promise.all([refreshCredentialStatus(), refreshSecondaryApi()]);
  }).catch(function (err) {
    log('退出登录失败：' + errText(err), 'dim');
    tip('退出失败：' + errText(err));
  });
}

function startCredCountdown() {
  if (CRED_TIMER) clearInterval(CRED_TIMER);
  CRED_TIMER = setInterval(function () {
    if (CRED_STATUS && CRED_STATUS.accessState === 'valid') {
      if (CRED_STATUS.remainingSec > 1) {
        CRED_STATUS.remainingSec -= 1;
        renderCredentialStatus(CRED_STATUS);
      } else {
        CRED_STATUS.remainingSec = 0;
        CRED_STATUS.accessState = 'expired';
        renderCredentialStatus(CRED_STATUS);
        refreshSecondaryApi();
      }
    }
  }, 1000);
}

function renderSecondaryApi(st) {
  if (st && $('credNote')) {
    $('credNote').textContent = '本地凭据隔离骨架：refresh 仅宿主系统凭据库（不显示）；access 仅内存 1 小时；二级子API 契约：' + (st.requestHeader || '') + '；' + (st.tokenFormat || '') + '；' + (st.gateway || '');
  }
}

function refreshSecondaryApi() {
  return invoke('get_secondary_api_status').then(function (st) {
    renderSecondaryApi(st);
    return st;
  }).catch(function () { return null; });
}

function diagTip() {
  tip('生成诊断包（骨架占位，后续实现）');
}

// === 10. 手机接续（C14：登录独立 + 一登录一扫码一会话绑定，不持久化） ===
var _mobBindingActive = false;
var _mobLoginTicket = null;
var _mobLoginTicketType = "";
var _mobWasLoggedIn = false;
function _mobSetQr(text) {
  if ($('mobQr')) { $('mobQr').style.display = 'block'; $('mobQr').textContent = text; }
  if ($('mobQrBox')) {
    $('mobQrBox').innerHTML = '';
    var gen = _mobPairGen;
    invoke('mobile_pair_qr_svg', { text: text }).then(function (svg) { if (gen !== _mobPairGen) return; $('mobQrBox').innerHTML = svg; }).catch(function (e) { if (gen === _mobPairGen) tip('二维码生成失败：' + errText(e)); });
  }
}
function refreshMobile() {
  if (!HAS_TAURI) return;
  invoke('mobile_gateway_status').then(function (st) {
    if (!st) return;
    $('mobLock').textContent = st.locked === 'true' ? '已锁定' : '未锁定';
    if ($('mobTestMode')) $('mobTestMode').textContent = st.testMode ? '开启（TestRunner 测试模式，非真实云端）' : '关闭（真实云端未上线）';
    if ($('btnMobTestMode')) $('btnMobTestMode').textContent = st.testMode ? '关闭测试回复' : '开启测试回复（仅测试）';
    if (st.locked === 'true') { $('mobPill').textContent = '已锁定'; $('mobPill').className = 'pill no'; }
  }).catch(function () {});
  invoke('mobile_pair_status').then(function (st) {
    if (!st) return;
    if (st.hostFingerprint) $('mobHostFp').textContent = st.hostFingerprint;
    var auth = st.auth || {};
    $('mobLoginState').textContent = auth.loggedIn ? ('已登录：' + (auth.accountName || auth.accountId || '')) : '未登录（测试模式可手动登录）';
    if (auth.loggedIn && !_mobWasLoggedIn) { log('检测到登录成功：' + (auth.accountName || auth.accountId || '')); tip('登录成功'); }
    if (!auth.loggedIn && _mobWasLoggedIn) { log('已检测到退出登录'); }
    _mobWasLoggedIn = !!auth.loggedIn;
    var active = !!(st.binding && st.binding.state === 'active');
    if (active) {
      var b = st.binding;
      $('mobBinding').textContent = (b.hostName || 'Windows') + ' · ' + (b.deviceModel || '手机') + ' · 指纹 ' + String(b.deviceFingerprint || '').slice(0, 24) + '（仅本次登录会话）';
      $('mobPill').textContent = '本次会话已绑定';
      $('mobPill').className = 'pill run';
    } else if (auth.loggedIn) {
      $('mobBinding').textContent = '未建立（一登录一扫码一绑定，退出即解除）';
      $('mobPill').textContent = '已登录 · 未绑定';
      $('mobPill').className = 'pill no';
    } else {
      $('mobBinding').textContent = '未建立（请先登录）';
      $('mobPill').textContent = st.locked === 'true' ? '已锁定' : '未登录';
      $('mobPill').className = 'pill no';
    }
    if (_mobBindingActive === false && active) {
      log('当前登录会话绑定成功：' + (st.binding.hostName || 'Windows') + ' ' + (st.binding.deviceModel || '') + ' 指纹 ' + (st.binding.deviceFingerprint || ''));
      tip('当前登录会话绑定成功（退出即解除）');
    }
    _mobBindingActive = active;
    if (_mobLoginTicket) {
      invoke('mobile_auth_qr_status', { ticketId: _mobLoginTicket.ticketId }).then(function (t) {
        if (!t) return;
        if (t.status === 'approved') { log('手机已同意登录（本次登录票据已使用）'); tip('手机已同意登录'); _mobLoginTicket = null; refreshMobile(); }
        else if (t.status === 'expired' || t.status === 'denied') { tip('登录二维码已过期或被拒绝，请重新生成'); _mobLoginTicket = null; }
      }).catch(function () {});
    }
  }).catch(function () {});
}
var _mobPairGen = 0;
function mobilePairStart() {
  if (!HAS_TAURI) return;
  var gen = ++_mobPairGen;
  if ($('btnMobPair')) $('btnMobPair').disabled = true;
  invoke('mobile_pair_start').then(function (info) {
    if (gen !== _mobPairGen) return;
    $('mobPairCode').textContent = info.pairCode || '—';
    $('mobHostFp').textContent = info.hostFingerprint || '—';
    $('mobTlsFp').textContent = info.tlsCertFingerprint || '—';
    $('mobLanPort').textContent = String(info.lanPort || '—');
    var pkg = info.qrPayload || '{}';
    _mobSetQr(pkg);
    log('已生成本次会话绑定配对码（约 120 秒有效，一次性；仅当前登录会话绑定）');
  }).catch(function (e) { tip('生成绑定码失败：' + errText(e)); }).finally(function () { if (gen === _mobPairGen && $('btnMobPair')) $('btnMobPair').disabled = false; });
}
function mobileLoginManual() {
  if (!HAS_TAURI) return;
  var acc = ($('mobAccount').value || '').trim();
  if (!acc) { tip('请输入账号'); return; }
  invoke('mobile_login_manual', { account: acc, method: 'manual' }).then(function (ls) {
    log('已手动登录（本地测试替身，真实云端未上线）：' + (ls.accountName || acc));
    tip('已登录（测试替身；本次登录会话）');
    refreshMobile();
  }).catch(function (e) { tip('登录失败：' + errText(e)); });
}
function mobileLogout() {
  if (!HAS_TAURI) return;
  invoke('mobile_logout').then(function () {
    _mobBindingActive = false; _mobLoginTicket = null;
    log('已退出登录并解除当前登录会话绑定');
    tip('已退出登录并解除当前登录会话绑定');
    refreshMobile();
  }).catch(function (e) { tip('退出失败：' + errText(e)); });
}
function mobileLoginQr() {
  if (!HAS_TAURI) return;
  var gen = ++_mobPairGen;
  invoke('mobile_gateway_status').then(function (st) {
    if (gen !== _mobPairGen) return;
    var loggedIn = !!(st && st.loggedIn);
    var purpose = loggedIn ? 'clientLogin' : 'hostLogin';
    return invoke('mobile_auth_qr_create', { purpose: purpose }).then(function (res) {
      if (gen !== _mobPairGen) return;
      var t = res && res.ticket ? res.ticket : res;
      _mobLoginTicket = t;
      _mobLoginTicketType = purpose;
      var pkg = 'MEMEXLOGIN1:' + btoa(unescape(encodeURIComponent(JSON.stringify({ type: purpose, ticketId: t.ticketId, nonce: t.nonce, expiresAt: t.expiresAt, url: res.url || '', tlsCertFingerprint: res.tlsCertFingerprint || '' }))));
      _mobSetQr(pkg);
      if (loggedIn) {
        log('已生成登录二维码（clientLogin：Windows 已登录；手机扫码后手机端登录，约 120 秒一次性）');
      } else {
        log('已生成登录二维码（hostLogin：Windows 未登录；请用已登录手机扫码同意 Windows 登录，约 120 秒一次性）');
      }
    });
  }).catch(function (e) { tip('生成登录二维码失败：' + errText(e)); });
}
function mobileUnbind() {
  if (!HAS_TAURI) return;
  invoke('mobile_session_binding_revoke').then(function () {
    _mobBindingActive = false;
    log('已解除本次登录会话绑定（下次需重新扫码）');
    tip('已解除本次登录会话绑定');
    refreshMobile();
  }).catch(function (e) { tip('解除绑定失败：' + errText(e)); });
}
function mobileCopyPair() {
  var text = $('mobQr').textContent || '';
  if (!text || (text.indexOf('MEMEXPAIR1:') !== 0 && text.indexOf('MEMEXLOGIN1:') !== 0 && text.charAt(0) !== '{')) { tip('请先生成配对码/登录二维码'); return; }
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(function () { tip('已复制，可粘贴到手机'); })
      .catch(function () { tip('复制失败，请手动选中下方内容复制'); });
  } else { tip('请手动选中下方内容复制'); }
}
function mobileSaveRelay() {
  if (!HAS_TAURI) return;
  invoke('mobile_set_relay', { relayUrl: $('mobRelay').value || '' }).then(function (cfg) {
    tip('中继已保存：' + (cfg.relayUrl || '未配置'));
    log('手机接续中继地址已保存');
  }).catch(function (e) { tip('保存中继失败：' + errText(e)); });
}
function mobileToggleTestMode() {
  if (!HAS_TAURI) return;
  var on = ($('mobTestMode') && $('mobTestMode').textContent.indexOf('开启') >= 0);
  invoke('mobile_set_test_mode', { enabled: !on }).then(function (v) {
    tip(v ? '测试回复已开启（TestRunner，非真实云端）' : '测试回复已关闭（真实云端未上线，发送将如实失败）');
    log(v ? '已开启测试回复模式（TestRunner，仅测试）' : '已关闭测试回复模式');
    refreshMobile();
  }).catch(function (e) { tip('切换测试模式失败：' + errText(e)); });
}
function mobileToggleLock() {
  if (!HAS_TAURI) return;
  var locked = $('mobLock').textContent.indexOf('未锁定') >= 0;
  invoke('mobile_set_lock', { locked: locked }).then(function () {
    tip(locked ? '已锁定手机访问（工具仍可在本地使用）' : '已解除手机访问锁定');
    refreshMobile();
  }).catch(function (e) { tip('设置锁定失败：' + errText(e)); });
}

// === 9. 事件绑定与初始化 ===
function bindEvents() {
  $('n-run').addEventListener('click', function () { showPage('run'); });
  $('n-env').addEventListener('click', function () { showPage('env'); });
  $('n-log').addEventListener('click', showLog);
  Array.prototype.forEach.call(document.querySelectorAll('.nav .it[data-tip]'), function (el) {
    el.addEventListener('click', function () { tip(el.getAttribute('data-tip')); });
  });
  $('btnStart').addEventListener('click', startEnv);
  $('btnStop').addEventListener('click', stopEnv);
  $('btnDiag').addEventListener('click', diagTip);
  $('btnInstall').addEventListener('click', installEnv);
  $('btnCheck').addEventListener('click', runCheck);
  $('btnReset').addEventListener('click', resetEnv);
  $('wSw').addEventListener('click', toggleWrite);
  $('bootRetry').addEventListener('click', bootValidate);
  $('mCancel').addEventListener('click', closeResetModal);
  $('mOk').addEventListener('click', confirmReset);
  $('btnNetCheck').addEventListener('click', networkCheck);
  $('btnEditWl').addEventListener('click', openWlModal);
  $('wlCancel').addEventListener('click', closeWlModal);
  $('wlOk').addEventListener('click', confirmWlEdit);
  $('btnAudit').addEventListener('click', openAuditModal);
  $('auditClose').addEventListener('click', closeAuditModal);
  $('btnGuest').addEventListener('click', ensureGuest);
  $('btnGuestReset').addEventListener('click', openGuestReset);
  $('grCancel').addEventListener('click', closeGuestReset);
  $('grOk').addEventListener('click', confirmGuestReset);
  $('btnEditPath').addEventListener('click', openPathModal);
  $('pCancel').addEventListener('click', closePathModal);
  $('pOk').addEventListener('click', confirmPathEdit);
  $('wCancel').addEventListener('click', closeWriteModal);
  $('wOk').addEventListener('click', confirmGrantWrite);
  $('btnWrite').addEventListener('click', toggleWrite);
  $('btnCheckPath').addEventListener('click', checkFilePath);
  $('btnFpAudit').addEventListener('click', openAuditModal);
  $('btnSaveRefresh').addEventListener('click', saveTestRefresh);
  $('btnIssueAccess').addEventListener('click', issueLocalAccess);
  $('btnLogout').addEventListener('click', openLogoutModal);
  $('btnCredAudit').addEventListener('click', openAuditModal);
  if ($('btnMobPair')) $('btnMobPair').addEventListener('click', mobilePairStart);
  if ($('btnMobCopy')) $('btnMobCopy').addEventListener('click', mobileCopyPair);
  if ($('btnMobSaveRelay')) $('btnMobSaveRelay').addEventListener('click', mobileSaveRelay);
  if ($('btnMobLock')) $('btnMobLock').addEventListener('click', mobileToggleLock);
  if ($('btnMobLogin')) $('btnMobLogin').addEventListener('click', mobileLoginManual);
  if ($('btnMobLoginQr')) $('btnMobLoginQr').addEventListener('click', mobileLoginQr);
  if ($('btnMobLogout')) $('btnMobLogout').addEventListener('click', mobileLogout);
  if ($('btnMobUnbind')) $('btnMobUnbind').addEventListener('click', mobileUnbind);
  if ($('btnMobTestMode')) $('btnMobTestMode').addEventListener('click', mobileToggleTestMode);
  $('lCancel').addEventListener('click', closeLogoutModal);
  $('lOk').addEventListener('click', confirmLogout);
  $('bootEnter').addEventListener('click', function () {
    $('boot').classList.add('hide');
  });
}

function init() {
  bindEvents();
  setState('stopped');
  log('就绪：点右上角「一键启动」启动本地服务（请先安装镜像）');
  if (HAS_TAURI) {
    window.__TAURI__.event.listen('shell-log', function (ev) {
      var p = ev.payload || {};
      log(p.message || String(p), p.cls || 'dim');
    }).catch(function () {});
    window.__TAURI__.event.listen('image-progress', function (ev) {
      var p = ev.payload || {};
      if (typeof p.percent === 'number') {
        $('bar').style.width = p.percent + '%';
        $('instTxt').textContent = p.percent + '%';
      }
      if (p.message) {
        if ($('imgNote')) $('imgNote').textContent = p.message;
      }
    }).catch(function () {});
  }
  bootValidate();
  refreshImageStatus();
  refreshGuestStatus();
  refreshNetworkStatus();
  refreshFileBoundary();
  refreshCredentialStatus();
  refreshSecondaryApi();
  refreshMobile();
  if (!window._mobRefreshTimer) window._mobRefreshTimer = setInterval(refreshMobile, 2000);
}

document.addEventListener('DOMContentLoaded', init);

// ==============================================================================
// 模块名称: memex 壳启动器前端逻辑
// 版本: v1.0.14-20261216235244
// 更新时间: 2026-12-16 23:52:44 UTC+8
// 总函数数: 58
// File Name: main.js
// File Path: /本地界面与云端授权部署权威设计/memex-shell/src/main.js
// 项目: memex
// 基于: 27-1 壳启动器预览 v1.0.1 + 27-2 骨架 v1.0.1 + 27-3 门1 清单 v1.0.1
// ------------------------------------------------------------------------------
// 函数清单:
// 1. $() - 按编号取元素
// 2. tip() - 底部提示
// 3. log() - 日志追加
// 4. invoke() - 调用 Tauri 命令
// 5. formatSize() - 字节大小格式化
// 6. setState() - 五态切换
// 7. renderBoot() - 渲染启动校验项
// 8. bootValidate() - 启动校验
// 9. renderImageStatus() - 渲染镜像状态
// 10. refreshImageStatus() - 拉取镜像状态
// 11. startEnv() - 一键启动本地服务
// 12. stopEnv() - 终止本地服务
// 13. appendStopLog() - 终止日志追加
// 14. installEnv() - 安装/更新镜像
// 15. runCheck() - 重新校验镜像
// 16. resetEnv() - 打开重置确认弹层
// 17. closeResetModal() - 关闭重置弹层
// 18. confirmReset() - 确认重置环境
// 19. showLog() - 打开日志面板
// 20. showPage() - 切换页面
// 21. toggleWrite() - 写入授权开关
// 22. diagTip() - 诊断包提示
// 23. bindEvents() - 绑定事件
// 24. init() - 初始化入口
// 25. errText() - 提取错误文本（兼容 Tauri 字符串错误）
// 26. esc() - HTML 转义
// 27. renderGuestStatus() - 渲染 guest 状态
// 28. refreshGuestStatus() - 拉取 guest 状态
// 29. ensureGuest() - 创建/更新 guest 身份
// 30. openGuestReset() - 打开重置 guest 弹层
// 31. closeGuestReset() - 关闭重置 guest 弹层
// 32. confirmGuestReset() - 确认重置 guest
// 33. renderNetworkStatus() - 渲染白名单状态
// 34. refreshNetworkStatus() - 拉取白名单状态
// 35. openWlModal() - 打开修改白名单弹层
// 36. closeWlModal() - 关闭修改白名单弹层
// 37. confirmWlEdit() - 确认修改白名单
// 38. openAuditModal() - 打开审计弹层
// 39. closeAuditModal() - 关闭审计弹层
// 40. networkCheck() - 运行连通性自检
// 41. renderFileBoundary() - 渲染文件边界状态
// 42. refreshFileBoundary() - 拉取文件边界状态
// 43. openPathModal() - 打开修改项目目录弹层
// 44. closePathModal() - 关闭修改项目目录弹层
// 45. confirmPathEdit() - 确认修改项目目录
// 46. closeWriteModal() - 关闭写授权确认弹层
// 47. confirmGrantWrite() - 确认授予写授权
// 48. checkFilePath() - 校验项目目录路径
// 49. renderCredentialStatus() - 渲染凭据状态
// 50. refreshCredentialStatus() - 拉取凭据状态
// 51. saveTestRefresh() - 模拟保存 refresh
// 52. issueLocalAccess() - 签发本地 access（仅内存 1 小时）
// 53. openLogoutModal() - 打开退出登录确认弹层
// 54. closeLogoutModal() - 关闭退出登录确认弹层
// 55. confirmLogout() - 确认退出登录并清除凭据
// 56. startCredCountdown() - access 剩余时间倒计时
// 57. renderSecondaryApi() - 渲染二级子API 占位契约
// 58. refreshSecondaryApi() - 拉取二级子API 占位状态
// ------------------------------------------------------------------------------
// 变更日志:
// v1.0.9-20261216044853 (2026-12-16 04:48:53)
// - 新增：27-6 凭据状态渲染/倒计时、保存 refresh、签发 access、退出登录弹层、二级子API 占位契约（C8）
// - 修改：confirmReset 追加刷新凭据与二级子API；init 追加刷新
//
// v1.0.8-20261216033758 (2026-12-16 03:37:58)
// - 修正：文件边界卡新增 btnWrite（允许写入/撤销写入）按钮并绑定 toggleWrite，避免只用开关不易发现
//
// v1.0.7-20261216032129 (2026-12-16 03:21:29)
// - 新增：27-5 文件边界渲染/刷新、修改项目目录弹层、写授权确认、路径校验（C8）
// - 替换：toggleWrite 由演示改为真实授权/撤销；confirmReset 追加刷新文件边界；init 追加 refreshFileBoundary
//
// v1.0.6-20261216015102 (2026-12-16 01:51:02)
// - 修正：去掉与后端 shell-log 重复的成功日志（guest/白名单/网络自检/重置）
//
// v1.0.5-20261216013201 (2026-12-16 01:32:01)
// - 新增：27-4 guest 身份/网络白名单/审计/连通性自检前端逻辑与弹层（C8）
// - 修改：confirmReset 通过后刷新 guest 与网络状态；init 末尾追加 guest/网络状态刷新与绑定
//
// v1.0.4-20261216010343 (2026-12-16 01:03:43)
// - 修正：新增 errText()，Tauri 返回字符串错误时不再显示 undefined
//
// v1.0.3-20261216005535 (2026-12-16 00:55:35)
// - 修正：image-progress 监听不再重复写日志（shell-log 已写同条消息）
//
// v1.0.2-20261216002413 (2026-12-16 00:24:13)
// - 新增：镜像真实状态渲染、image-progress 监听、安装/更新、重新校验、重置确认弹层
// - 替换：installEnv/resetEnv 由演示改为真实 Tauri 命令；一键启动按真实镜像安装状态提示
//
// v1.0.1-20261215154956 (2026-12-15 15:49:56)
// - 修改：本地服务端口由 30141 换为 43141（状态栏、预览校验、启动日志）
//
// v1.0.0-20261215135925 (2026-12-15 13:59:25)
// - 初始版本：接入 Tauri 命令、启动校验、一键启动、日志保留与隔离环境骨架
// ==============================================================================
