/* 数据哨兵 · 集中管理控制台 */
(function () {
  'use strict';

  var state = {
    me: null,
    overview: null,
    users: [],
    events: [],
    eventsTotal: 0,
    eventsHits: 0,
    selectedEvents: {},
    facets: { users: [], hostnames: [], categories: [], severities: [] },
    agents: [],
    rules: null,
    builtin: [],
    history: [],
    sync: null,
    config: null,
    audit: [],
    filters: { user: '', category: '', severity: '', q: '' },
    page: 0,
    pageSize: 50,
    route: 'overview',
    loading: false
  };

  var SEVERITY_LABEL = {
    critical: '严重',
    high: '高危',
    medium: '中危',
    low: '低危',
    info: '提示'
  };

  var CATEGORY_LABEL = {
    identity: '身份信息',
    contact: '联系方式',
    financial: '金融账户',
    credential: '账号凭据',
    crypto: '密钥材料',
    internal: '内部数据'
  };

  var SEV_COLOR = {
    critical: '#d94b4b',
    high: '#d94b4b',
    medium: '#f28d00',
    low: '#1770e6',
    info: '#98a2bd'
  };

  var ROUTES = {
    overview: { title: '平台状态概览', sub: '', load: loadOverview },
    users: { title: '按用户', sub: '按终端使用者聚合的敏感数据类型分布', load: loadUsers },
    events: { title: '告警明细', sub: '按用户、类型、级别与内容筛选', load: loadEvents },
    rules: { title: '规则下发', sub: '统一维护检测规则，客户端按版本自动更新', load: loadRules },
    agents: { title: '终端', sub: '已接入的客户端与规则同步状态', load: loadAgents },
    settings: { title: '服务设置', sub: '接收、保留与审计', load: loadSettings }
  };

  /* ------------------------------------------------------------- 工具 */

  function $(sel, root) {
    return (root || document).querySelector(sel);
  }

  function esc(value) {
    return String(value == null ? '' : value)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function num(value) {
    return Number(value || 0).toLocaleString('zh-CN');
  }

  function sevBadge(severity) {
    var key = String(severity || 'medium').toLowerCase();
    var label = SEVERITY_LABEL[key] || key;
    return '<span class="sev sev-' + esc(key) + '">' + esc(label) + '</span>';
  }

  function categoryLabel(category) {
    if (!category) return '未分类';
    return CATEGORY_LABEL[category] || category;
  }

  function fmtTs(ts) {
    if (!ts) return '—';
    var d = new Date(Number(ts) * 1000);
    if (isNaN(d.getTime())) return '—';
    var pad = function (n) {
      return String(n).padStart(2, '0');
    };
    return (
      d.getFullYear() +
      '-' +
      pad(d.getMonth() + 1) +
      '-' +
      pad(d.getDate()) +
      ' ' +
      pad(d.getHours()) +
      ':' +
      pad(d.getMinutes())
    );
  }

  function relative(ts) {
    if (!ts) return '—';
    var diff = Math.floor(Date.now() / 1000) - Number(ts);
    if (diff < 60) return '刚刚';
    if (diff < 3600) return Math.floor(diff / 60) + ' 分钟前';
    if (diff < 86400) return Math.floor(diff / 3600) + ' 小时前';
    return Math.floor(diff / 86400) + ' 天前';
  }

  function toast(message, options) {
    options = options || {};
    var root = $('#toast-root');
    if (!root) return;
    var el = document.createElement('div');
    el.className = 'toast' + (options.type === 'error' ? ' error' : '');
    el.innerHTML = '<span>' + esc(message) + '</span>';
    root.appendChild(el);
    setTimeout(function () {
      el.remove();
    }, options.duration || 3200);
  }

  function api(path, options) {
    options = options || {};
    var init = {
      method: options.method || 'GET',
      headers: { Accept: 'application/json' },
      credentials: 'same-origin'
    };
    if (options.body !== undefined) {
      init.headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(options.body);
    }
    return fetch(path, init).then(function (response) {
      if (response.status === 401 && path !== '/api/login') {
        showLogin('登录已过期，请重新登录');
        throw new Error('未登录');
      }
      return response
        .json()
        .catch(function () {
          return {};
        })
        .then(function (data) {
          if (!response.ok) {
            throw new Error(data && data.error ? data.error : '请求失败（' + response.status + '）');
          }
          return data;
        });
    });
  }

  /* ------------------------------------------------------------- 登录 */

  function showLogin(message) {
    $('#app-view').hidden = true;
    $('#auth-view').hidden = false;
    var error = $('#auth-error');
    if (message) {
      error.textContent = message;
      error.hidden = false;
    } else {
      error.hidden = true;
    }
    var input = $('#auth-username');
    if (input) input.focus();
  }

  function showApp() {
    $('#auth-view').hidden = true;
    $('#app-view').hidden = false;
  }

  function setHeaderIdentity(name, version) {
    var username = String(name || 'admin').split('@')[0];
    var nameEl = $('#header-username');
    if (nameEl) nameEl.textContent = username;
    var verEl = $('#header-version');
    if (verEl) verEl.textContent = version ? 'v' + version : '';
  }

  $('#auth-form').addEventListener('submit', function (event) {
    event.preventDefault();
    var username = (($('#auth-username') || {}).value || 'admin').trim();
    var password = $('#auth-password').value;
    var submit = $('#auth-submit');
    submit.disabled = true;
    submit.textContent = '登录中…';
    api('/api/login', { method: 'POST', body: { username: username, password: password } })
      .then(function (data) {
        $('#auth-password').value = '';
        setHeaderIdentity((data && data.username) || username);
        showApp();
        boot();
        api('/api/me')
          .then(function (me) {
            setHeaderIdentity(me && me.actor, me && me.version);
          })
          .catch(function () {});
      })
      .catch(function (error) {
        $('#auth-error').textContent = error.message;
        $('#auth-error').hidden = false;
      })
      .finally(function () {
        submit.disabled = false;
        submit.textContent = '立即登录';
      });
  });

  var overviewTimer = null;

  var logoutBtn = $('#logout-btn');
  if (logoutBtn) {
    logoutBtn.addEventListener('click', function () {
      if (overviewTimer) {
        clearInterval(overviewTimer);
        overviewTimer = null;
      }
      api('/api/logout', { method: 'POST' }).finally(function () {
        showLogin();
      });
    });
  }

  /* 密码显示/隐藏切换 */
  var pwdToggle = $('#auth-pwd-toggle');
  var pwdInput = $('#auth-password');
  if (pwdToggle && pwdInput) {
    pwdToggle.addEventListener('click', function () {
      pwdInput.type = pwdInput.type === 'password' ? 'text' : 'password';
    });
  }

  /* 用户名回车跳到密码 */
  var userInput = $('#auth-username');
  if (userInput && pwdInput) {
    userInput.addEventListener('keydown', function (e) {
      if (e.key === 'Enter') {
        e.preventDefault();
        pwdInput.focus();
      }
    });
  }

  /* ------------------------------------------------------------- 路由 */

  function parseRoute() {
    var hash = (location.hash || '').replace(/^#\/?/, '');
    var name = hash.split('?')[0] || 'overview';
    return ROUTES[name] ? name : 'overview';
  }

  function renderRoute() {
    var name = parseRoute();
    state.route = name;
    var meta = ROUTES[name];
    $('#page-title').textContent = meta.title;
    $('#page-sub').textContent = meta.sub;
    var actions = $('#topbar-actions');
    if (actions) actions.innerHTML = '';
    Array.prototype.forEach.call(document.querySelectorAll('.nav-item'), function (item) {
      item.classList.toggle('active', item.dataset.route === name);
    });
    $('#view').innerHTML = '<div class="empty">加载中…</div>';
    meta.load().catch(function (error) {
      $('#view').innerHTML =
        '<div class="empty"><strong>加载失败</strong>' + esc(error.message) + '</div>';
    });
  }

  window.addEventListener('hashchange', renderRoute);

  /* ------------------------------------------------------------- 总览 */

  function overviewTrendSvg(events) {
    var days = 14;
    var now = Math.floor(Date.now() / 1000);
    var buckets = [];
    var i;
    for (i = 0; i < days; i++) buckets.push(0);
    (events || []).forEach(function (event) {
      var t = Number(event.last_seen || event.received_at) || 0;
      if (!t) return;
      var daysAgo = Math.floor((now - t) / 86400);
      if (daysAgo >= 0 && daysAgo < days) buckets[days - 1 - daysAgo]++;
    });
    var peak = Math.max.apply(null, buckets.concat([1]));
    var step = Math.max(1, Math.ceil(peak / 4));
    var yMax = step * 4;
    var W = 1000;
    var H = 230;
    var pl = 44;
    var pr = 18;
    var pt = 16;
    var pb = 34;
    var plotW = W - pl - pr;
    var plotH = H - pt - pb;
    var xAt = function (idx) {
      return pl + (plotW * idx) / (days - 1);
    };
    var yAt = function (val) {
      return pt + plotH - (plotH * val) / yMax;
    };
    var grid = '';
    for (i = 0; i <= 4; i++) {
      var val = step * i;
      var y = yAt(val);
      grid +=
        '<line x1="' + pl + '" y1="' + y + '" x2="' + (W - pr) + '" y2="' + y + '" stroke="#ebeef4" stroke-width="1"/>' +
        '<text x="' + (pl - 8) + '" y="' + (y + 4) + '" text-anchor="end" font-size="11" fill="#999">' + val + '</text>';
    }
    var points = [];
    for (i = 0; i < days; i++) {
      points.push([xAt(i), yAt(buckets[i])]);
    }
    var line = points.map(function (p, idx) {
      return (idx === 0 ? 'M' : 'L') + p[0].toFixed(1) + ' ' + p[1].toFixed(1);
    }).join(' ');
    var area = line + ' L' + xAt(days - 1).toFixed(1) + ' ' + yAt(0) + ' L' + xAt(0).toFixed(1) + ' ' + yAt(0) + ' Z';
    var labels = '';
    for (i = 0; i < days; i += 2) {
      var d = new Date((now - (days - 1 - i) * 86400) * 1000);
      var label = String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0');
      labels += '<text x="' + xAt(i) + '" y="' + (H - 10) + '" text-anchor="middle" font-size="11" fill="#999">' + label + '</text>';
    }
    var last = points[points.length - 1];
    return (
      '<svg class="vd-svg" viewBox="0 0 ' + W + ' ' + H + '" preserveAspectRatio="xMidYMid meet" aria-hidden="true">' +
      '<defs><linearGradient id="vdTrendFill" x1="0" y1="0" x2="0" y2="1">' +
      '<stop offset="0" stop-color="#1770e6" stop-opacity="0.16"/><stop offset="1" stop-color="#1770e6" stop-opacity="0.01"/>' +
      '</linearGradient></defs>' +
      grid +
      '<path d="' + area + '" fill="url(#vdTrendFill)"/>' +
      '<path d="' + line + '" fill="none" stroke="#1770e6" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>' +
      '<circle cx="' + last[0].toFixed(1) + '" cy="' + last[1].toFixed(1) + '" r="3.6" fill="#1770e6" stroke="#fff" stroke-width="1.5"/>' +
      labels +
      '</svg>'
    );
  }


  function loadOverview() {
    return Promise.all([
      api('/api/overview'),
      api('/api/events?limit=300'),
      api('/api/agents')
    ]).then(function (results) {
      var data = results[0];
      var eventPayload = results[1] || {};
      var agentPayload = results[2] || {};
      var allEvents = eventPayload.items || [];
      var recentEvents = allEvents.slice(0, 6);
      state.overviewEvents = recentEvents;
      var agents = agentPayload.items || [];
      var agent = agents[0] || null;
      state.overview = data;
      var sev = data.by_severity || {};
      var ingest = data.ingest || {};
      var sevTotal = ['critical', 'high', 'medium', 'low', 'info'].reduce(function (sum, k) {
        return sum + Number(sev[k] || 0);
      }, 0);

      var actions = $('#topbar-actions');
      if (actions) {
        actions.innerHTML =
          '<span class="vd-select" title="统计范围">近 14 天' +
          '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M6 9l6 6 6-6"/></svg>' +
          '</span>' +
          '<button class="vd-refresh" id="overview-refresh" type="button" title="刷新">' +
          '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 11-2.6-6.3"/><path d="M21 3v6h-6"/></svg>' +
          '</button>';
      }

      /* 左上：服务状态 */
      var serviceCard =
        '<section class="vd-card">' +
        '<div class="vd-status">' +
        '<span class="vd-status__icon" style="background-image:url(/static/img/vdc/vdc.svg)"></span>' +
        '<span class="vd-status__text"><span class="vd-count-title">数据哨兵服务</span>' +
        '<span class="vd-count-num vd-count-num--ok">运行中</span></span>' +
        '</div></section>';

      /* 左下：待处理告警（支持点击下钻） */
      var highCount = Number(sev.high || 0) + Number(sev.critical || 0);
      var pendingCard =
        '<section class="vd-card">' +
        '<div class="vd-approve">' +
        '<span class="vd-approve__icon vd-drillable" data-action="drill-events" title="点击查看全部告警" style="background-image:url(/static/img/vdc/locked.svg)"></span>' +
        '<span class="vd-approve__text vd-drillable" data-action="drill-events" title="点击查看全部告警"><span class="vd-count-title">待处理告警</span>' +
        '<span class="vd-count-num vd-count-num--dark">' + num(data.events) + '</span></span>' +
        '<span class="vd-approve__sort">' +
        '<span class="vd-sort-item vd-sort-item--critical vd-drillable" data-action="drill-events" data-severity="high" title="筛选高危告警"><span>高危告警</span><b>' + num(highCount) + '</b></span>' +
        '<span class="vd-sort-item vd-sort-item--alarm vd-drillable" data-action="drill-events" data-severity="medium" title="筛选中危告警"><span>中危告警</span><b>' + num(sev.medium || 0) + '</b></span>' +
        '</span></div></section>';

      /* 中间：接入状态 */
      var onlineCount = agents.filter(isAgentOnline).length;
      var offlineCount = Math.max(0, agents.length - onlineCount);
      var serviceOk = onlineCount > 0;
      var licenseCard =
        '<section class="vd-card vd-card--middle">' +
        '<div class="vd-license">' +
        '<span class="vd-license__icon" style="background-image:url(/static/img/vdc/license.svg)"></span>' +
        '<span class="vd-license__text"><span class="vd-count-title">接入状态</span>' +
        '<span class="vd-count-num ' + (serviceOk ? 'vd-count-num--ok' : 'vd-count-num--gray') + '">' + (agents.length ? (serviceOk ? '在线 ' + onlineCount : '全部离线') : '待接入') + '</span></span>' +
        '<div class="vd-license__list">' +
        '<div class="vd-license__item vd-drillable" data-action="drill-agents" title="查看接入终端"><span>接入终端：</span><b>' + num(data.agents) + '（在线 ' + num(onlineCount) + ' / 离线 ' + num(offlineCount) + '）</b></div>' +
        '<div class="vd-license__item"><span>接收报文：</span><b>' + num(ingest.packets || 0) + '</b></div>' +
        '<div class="vd-license__item vd-drillable" data-action="drill-events" title="查看告警明细"><span>入库事件：</span><b>' + num(data.events) + '</b></div>' +
        '<div class="vd-license__item"><span>拒绝报文：</span><b>' + num(ingest.rejected || 0) + '</b></div>' +
        '<a class="vd-showmore" href="#/agents"><span>查看更多</span><span aria-hidden="true">›</span></a>' +
        '</div></div></section>';

      /* 右侧：告警信息（支持点击单条直接弹出文件详情抽屉） */
      var eventListHtml = recentEvents.length
        ? recentEvents.map(function (event, idx) {
            var color = SEV_COLOR[event.severity] || '#999';
            var fileName =
              event.file_name ||
              (event.path ? String(event.path).split(/[/\\]/).filter(Boolean).pop() : '') ||
              '';
            var title = (event.rule_name || event.rule_id) + (fileName ? ' · ' + fileName : '');
            return (
              '<div class="vd-event-row vd-drillable" data-action="open-overview-drawer" data-overview-idx="' + idx + '" title="点击下钻查看文件敏感数据详情：' + esc(event.path || title) + '">' +
              '<span class="vd-event-row__desc-wrap">' +
              '<i class="vd-event-row__dot" style="background:' + color + '"></i>' +
              '<span class="vd-event-row__desc">' +
              esc(event.rule_name || event.rule_id) + ' · ' + esc(event.username || event.hostname || '—') +
              (fileName ? ' · ' + esc(fileName) : '') +
              '</span></span>' +
              '<span class="vd-event-row__time">' +
              esc(fmtTs(event.last_seen || event.received_at)) +
              '</span>' +
              '</div>'
            );
          }).join('')
        : '<div class="vd-empty">暂无告警</div>';

      var warningCard =
        '<section class="vd-card vd-card--warn">' +
        '<div class="vd-warn__detail"><a class="vd-btn-small" href="#/events">查看详情</a></div>' +
        '<div class="vd-warn">' +
        '<div class="vd-warn__count">' +
        '<div class="vd-warn__iconwrap vd-drillable" data-action="drill-events" title="查看全部告警">' +
        '<span class="vd-warn__icon" style="background-image:url(/static/img/vdc/warn.svg)"></span>' +
        '<span class="vd-warn__text"><span class="vd-count-title">告警信息</span>' +
        '<span class="vd-count-num vd-count-num--dark vd-count-num--warn">' + num(data.events) + '</span></span>' +
        '</div>' +
        '<div class="vd-warn__sort">' +
        '<span class="vd-sort-item vd-sort-item--critical vd-drillable" data-action="drill-events" data-severity="critical" title="下钻查看严重告警"><span>紧急告警</span><b>' + num(sev.critical || 0) + '</b></span>' +
        '<span class="vd-sort-item vd-sort-item--danger vd-drillable" data-action="drill-events" data-severity="high" title="下钻查看高危告警"><span>重要告警</span><b>' + num(sev.high || 0) + '</b></span>' +
        '<span class="vd-sort-item vd-sort-item--alarm vd-drillable" data-action="drill-events" data-severity="medium" title="下钻查看中危告警"><span>次要告警</span><b>' + num(sev.medium || 0) + '</b></span>' +
        '</div></div>' +
        '<div class="vd-warn__list">' + eventListHtml + '</div>' +
        '</div></section>';

      /* 严重级别分布（支持点击条形按级别下钻） */
      var sevOrder = ['critical', 'high', 'medium', 'low', 'info'];
      var sevBars = sevOrder.map(function (key) {
        var count = Number(sev[key] || 0);
        var pct = sevTotal ? Math.round((count / sevTotal) * 100) : 0;
        var color = SEV_COLOR[key] || '#98a2bd';
        return (
          '<div class="vd-bar-row vd-drillable" data-action="drill-events" data-severity="' + esc(key) + '" title="点击筛选「' + esc(SEVERITY_LABEL[key]) + '」级别告警">' +
          '<span class="vd-bar-row__label">' + esc(SEVERITY_LABEL[key]) + '</span>' +
          '<span class="vd-bar-row__track"><span class="vd-bar-row__fill" style="width:' + Math.max(pct, count ? 2 : 0) + '%;background:' + color + '"></span></span>' +
          '<span class="vd-bar-row__value">' + num(count) + ' · ' + pct + '%</span>' +
          '</div>'
        );
      }).join('');
      var severityCard =
        '<section class="vd-card vd-card--left">' +
        '<div class="vd-chart-wrap">' +
        '<div class="vd-chart-head"><span class="vd-chart-head__title">告警级别分布</span><span class="vd-chart-head__sub">点击级别下钻</span></div>' +
        '<div class="vd-bars vd-bars--center">' + sevBars + '</div>' +
        '</div></section>';

      /* 终端接入状态 */
      var lastSeen = agent ? relative(agent.last_seen) : '—';
      var netCard =
        '<section class="vd-card vd-card--left vd-drillable" data-action="drill-agents" title="点击查看全部接入终端">' +
        '<div class="vd-chart-wrap">' +
        '<div class="vd-chart-head"><span class="vd-chart-head__title">终端接入状态</span><span class="vd-chart-head__sub">点击查看终端</span></div>' +
        '<div class="vd-net">' +
        '<span class="vd-net__icon" style="background-image:url(/static/img/vdc/net.svg)"></span>' +
        '<span class="vd-net__text"><span class="vd-count-title">在线状态</span>' +
        '<span class="vd-count-num ' + (serviceOk ? 'vd-count-num--ok' : 'vd-count-num--gray') + '">' + (agents.length ? ('在线 ' + onlineCount + ' / ' + agents.length) : '待接入') + '</span></span>' +
        '<span class="vd-net__content">' +
        '<span class="vd-content-item"><span class="vd-content-label">接入地址</span>' +
        '<span class="vd-content-value">' + esc(agent ? (agent.remote_addr || '—') : '—') + '</span></span>' +
        '<span class="vd-content-item"><span class="vd-content-label">最近上报</span>' +
        '<span class="vd-content-value">' + esc(lastSeen) + '</span></span>' +
        '</span></div></div></section>';

      /* 高频规则（横向条形，支持按规则下钻） */
      var rules = data.top_rules || [];
      var ruleMax = rules.length ? Number(rules[0].count) || 1 : 1;
      var ruleRows = rules.length
        ? rules.slice(0, 8).map(function (rule) {
            var count = Number(rule.count || 0);
            var pct = Math.max(3, Math.round((count / ruleMax) * 100));
            var ruleQ = rule.rule_name || rule.rule_id || '';
            return (
              '<div class="vd-rank-row vd-drillable" data-action="drill-events" data-q="' + esc(ruleQ) + '" title="点击查看命中规则「' + esc(ruleQ) + '」的敏感文件">' +
              '<span class="vd-rank-row__label">' + esc(ruleQ) + '</span>' +
              '<span class="vd-rank-row__track"><span class="vd-rank-row__fill" style="width:' + pct + '%"></span></span>' +
              '<span class="vd-rank-row__value">' + num(count) + '</span>' +
              '</div>'
            );
          }).join('')
        : '<div class="vd-empty">暂无告警数据</div>';
      var rulesCard =
        '<section class="vd-card vd-card--rest">' +
        '<div class="vd-chart-wrap">' +
        '<div class="vd-chart-head"><span class="vd-chart-head__title">高频规则</span>' +
        '<span class="vd-chart-head__sub">Top ' + Math.min(8, rules.length) + ' · 点击规则下钻</span></div>' +
        '<div class="vd-rank">' + ruleRows + '</div>' +
        '</div></section>';

      var trendCard =
        '<section class="vd-card vd-card--rest">' +
        '<div class="vd-chart-wrap">' +
        '<div class="vd-chart-head"><span class="vd-chart-head__title">告警趋势</span>' +
        '<span class="vd-chart-head__sub">近 14 天 · <a href="#/events" style="color:var(--accent);text-decoration:none">查看明细 ›</a></span></div>' +
        '<div class="vd-chart"><div class="vd-chart__canvas">' + overviewTrendSvg(allEvents) + '</div>' +
        '<div class="vd-legend vd-drillable" data-action="drill-events"><span><i style="background:#1770e6"></i>告警文件（当前 ' +
        num(data.files == null ? data.events : data.files) +
        ' 个 / ' +
        num(data.events) +
        ' 处命中）</span></div>' +
        '</div></div></section>';

      var html =
        '<div class="vd-home">' +
        '<div class="vd-row vd-row--top">' +
        '<div class="vd-col vd-col--left">' + serviceCard + pendingCard + '</div>' +
        licenseCard +
        warningCard +
        '</div>' +
        '<div class="vd-row vd-row--chart">' +
        severityCard +
        trendCard +
        '</div>' +
        '<div class="vd-row vd-row--chart">' +
        netCard +
        rulesCard +
        '</div>' +
        '</div>';

      $('#view').innerHTML = html;
      setNavCount(data.events);

      var refreshBtn = $('#overview-refresh');
      if (refreshBtn) {
        refreshBtn.addEventListener('click', function () {
          refreshBtn.classList.add('is-loading');
          loadOverview().catch(function (error) {
            toast(error.message, { type: 'error' });
          });
        });
      }
      return data;
    });
  }
  function categoryBars(byCategory, title) {
    var entries = Object.keys(byCategory || {})
      .map(function (key) {
        return [key, Number(byCategory[key])];
      })
      .sort(function (a, b) {
        return b[1] - a[1];
      });
    var total = entries.reduce(function (sum, item) {
      return sum + item[1];
    }, 0);
    if (!entries.length) {
      return (
        '<section class="card"><div class="card-head"><div><h2>' +
        esc(title) +
        '</h2></div></div><div class="empty">暂无数据</div></section>'
      );
    }
    var max = entries[0][1] || 1;
    var rows = entries
      .map(function (item) {
        var pct = Math.max(2, Math.round((item[1] / max) * 100));
        return (
          '<div class="bar-row"><span class="bar-label">' +
          esc(categoryLabel(item[0])) +
          '</span><span class="bar-track"><span class="bar-fill" style="width:' +
          pct +
          '%"></span></span><span class="bar-value">' +
          num(item[1]) +
          '</span></div>'
        );
      })
      .join('');
    return (
      '<section class="card"><div class="card-head"><div><h2>' +
      esc(title) +
      '</h2><div class="small muted" style="margin-top:2px">共 ' +
      num(total) +
      ' 条告警</div></div></div><div class="bars">' +
      rows +
      '</div></section>'
    );
  }

  function setNavCount(count) {
    var el = $('#nav-count');
    if (!el) return;
    if (count > 0) {
      el.textContent = count > 999 ? '999+' : String(count);
      el.hidden = false;
    } else {
      el.hidden = true;
    }
  }

  /* ------------------------------------------------------------- 按用户 */

  function loadUsers() {
    return api('/api/users').then(function (data) {
      state.users = data.items || [];
      if (!state.users.length) {
        $('#view').innerHTML =
          '<div class="empty"><strong>还没有终端上报数据</strong>' +
          '在客户端配置 [syslog] enabled = true 并指向本服务端后，此处会显示按用户聚合的告警。</div>';
        return;
      }
      var rows = state.users
        .map(function (user) {
          var initial = (user.user || '?').slice(0, 1).toUpperCase();
          var cats = Object.keys(user.categories || {})
            .map(function (key) {
              return (
                '<span class="pill">' +
                esc(categoryLabel(key)) +
                ' ' +
                num(user.categories[key]) +
                '</span>'
              );
            })
            .join(' ');
          return (
            '<tr>' +
            '<td><div class="user-cell"><span class="avatar">' +
            esc(initial) +
            '</span><div><div><strong>' +
            esc(user.user) +
            '</strong></div><div class="cell-sub">' +
            esc(user.hostname) +
            ' · ' +
            num(user.agents) +
            ' 台终端</div></div></div></td>' +
            '<td>' +
            (user.critical ? '<span class="sev sev-critical">严重 ' + num(user.critical) + '</span> ' : '') +
            (user.high ? '<span class="sev sev-high">高危 ' + num(user.high) + '</span> ' : '') +
            (user.medium ? '<span class="sev sev-medium">中危 ' + num(user.medium) + '</span> ' : '') +
            (user.low ? '<span class="sev sev-low">低危 ' + num(user.low) + '</span>' : '') +
            '</td>' +
            '<td>' +
            (cats || '<span class="cell-sub">—</span>') +
            '</td>' +
            '<td style="text-align:right"><strong>' +
            num(user.events) +
            '</strong></td>' +
            '<td class="cell-sub">' +
            esc(relative(user.last_seen)) +
            '</td>' +
            '<td><button class="btn btn-sm" data-action="filter-user" data-user="' +
            esc(user.user) +
            '">查看明细</button></td>' +
            '</tr>'
          );
        })
        .join('');

      $('#view').innerHTML =
        '<section class="card"><div class="card-head"><div><h2>用户概览</h2>' +
        '<div class="small muted" style="margin-top:2px">按终端使用者聚合，共 ' +
        state.users.length +
        ' 个用户</div></div></div><div class="table-wrap"><table class="grid">' +
        '<thead><tr><th>用户</th><th>级别分布</th><th>敏感数据类型</th>' +
        '<th style="text-align:right">告警数</th><th>最近上报</th><th></th></tr></thead><tbody>' +
        rows +
        '</tbody></table></div></section>';
    });
  }

  /* ------------------------------------------------------------- 告警明细 */

  function loadEvents() {
    var params = [];
    if (state.filters.user) params.push('user=' + encodeURIComponent(state.filters.user));
    if (state.filters.category) params.push('category=' + encodeURIComponent(state.filters.category));
    if (state.filters.severity) params.push('severity=' + encodeURIComponent(state.filters.severity));
    if (state.filters.q) params.push('q=' + encodeURIComponent(state.filters.q));
    params.push('limit=' + state.pageSize);
    params.push('offset=' + state.page * state.pageSize);
    var query = params.join('&');

    return Promise.all([api('/api/events?' + query), loadFacets()]).then(function (results) {
      var data = results[0];
      state.events = data.items || [];
      state.eventsTotal = data.total || 0;
      state.eventsHits = data.hits_total || 0;
      state.selectedEvents = {};
      $('#view').innerHTML = eventsHtml();
      bindFilterInputs();
      bindEventSelection();
    });
  }

  function loadFacets() {
    return api('/api/facets').then(function (data) {
      state.facets = data || state.facets;
      return data;
    });
  }

  function optionHtml(value, label, current) {
    return (
      '<option value="' +
      esc(value) +
      '"' +
      (String(value) === String(current) ? ' selected' : '') +
      '>' +
      esc(label) +
      '</option>'
    );
  }

  var drawerState = {
    group: null,
    hits: [],
    total: 0,
    truncated: false,
    loading: false,
    error: '',
    q: '',
    sev: '',
    shownLimit: 50
  };

  function copyText(text) {
    if (!text) return;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(
        function () {
          toast('已复制到剪贴板');
        },
        function () {
          fallbackCopy(text);
        }
      );
    } else {
      fallbackCopy(text);
    }
  }

  function fallbackCopy(text) {
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand('copy');
      toast('已复制到剪贴板');
    } catch (e) {
      toast('复制失败，请在详情中手动复制', { kind: 'warn' });
    }
    document.body.removeChild(ta);
  }

  function closeEventDrawer() {
    var drawer = $('#detail-drawer');
    var overlay = $('#detail-drawer-overlay');
    if (drawer) {
      drawer.classList.remove('open');
      drawer.setAttribute('aria-hidden', 'true');
    }
    if (overlay) overlay.hidden = true;
    drawerState.group = null;
  }

  function filteredDrawerHits() {
    var q = (drawerState.q || '').trim().toLowerCase();
    var sev = drawerState.sev || '';
    return (drawerState.hits || []).filter(function (hit) {
      if (sev && hit.severity !== sev) return false;
      if (!q) return true;
      var hay = [hit.rule_name, hit.rule_id, hit.masked, hit.matched, hit.snippet]
        .join(' ')
        .toLowerCase();
      return hay.indexOf(q) >= 0;
    });
  }

  function renderDrawerHitsBody() {
    var listEl = $('#drawer-hits-list');
    var tipEl = $('#drawer-hits-tip');
    if (!listEl) return;
    if (drawerState.loading) {
      listEl.innerHTML = '<div class="empty">正在加载命中明细…</div>';
      if (tipEl) tipEl.textContent = '';
      return;
    }
    if (drawerState.error) {
      listEl.innerHTML = '<div class="empty">' + esc(drawerState.error) + '</div>';
      if (tipEl) tipEl.textContent = '';
      return;
    }
    var matched = filteredDrawerHits();
    if (!matched.length) {
      listEl.innerHTML = '<div class="empty">没有匹配的命中明细</div>';
      if (tipEl) tipEl.textContent = '共 0 处';
      return;
    }
    var visible = matched.slice(0, drawerState.shownLimit);
    var cards = visible
      .map(function (hit, idx) {
        var val = hit.matched || hit.masked || '—';
        var occ = Number(hit.occurrence_count) || 1;
        return (
          '<div class="hit-card">' +
          '<div class="hit-card__head">' +
          '<span class="pill">#' +
          (idx + 1) +
          '</span>' +
          sevBadge(hit.severity) +
          '<span class="hit-card__rule">' +
          esc(hit.rule_name || hit.rule_id) +
          '</span>' +
          (occ > 1 ? '<span class="pill warn">重复 ' + num(occ) + ' 次</span>' : '') +
          '<span class="hit-card__pos">第 ' +
          num(hit.line) +
          ' 行' +
          (hit.column > 0 ? ' :' + num(hit.column) : '') +
          '</span>' +
          '</div>' +
          '<div class="hit-card__val">' +
          esc(val) +
          '</div>' +
          (hit.snippet
            ? '<div class="hit-card__snippet">' + esc(hit.snippet) + '</div>'
            : '') +
          '</div>'
        );
      })
      .join('');

    if (matched.length > visible.length) {
      cards +=
        '<div style="text-align:center;padding:8px 0">' +
        '<button class="btn btn-sm" data-action="drawer-load-more">加载更多（还剩 ' +
        num(matched.length - visible.length) +
        ' 处）</button></div>';
    }
    listEl.innerHTML = cards;
    if (tipEl) {
      var summary = '显示 ' + num(visible.length) + ' / ' + num(matched.length) + ' 处';
      if (drawerState.truncated) {
        summary += '（文件总命中 ' + num(drawerState.total) + ' 处，完整数据请导出）';
      }
      tipEl.textContent = summary;
    }
  }

  function openEventDrawer(group) {
    if (!group) return;
    drawerState.group = group;
    drawerState.hits = [];
    drawerState.total = Number(group.hit_count) || 1;
    drawerState.truncated = false;
    drawerState.loading = true;
    drawerState.error = '';
    drawerState.q = '';
    drawerState.sev = '';
    drawerState.shownLimit = 50;

    var drawer = $('#detail-drawer');
    var overlay = $('#detail-drawer-overlay');
    if (!drawer || !overlay) return;

    var fileName =
      group.file_name ||
      (group.path ? String(group.path).split(/[/\\]/).filter(Boolean).pop() : '') ||
      '未命名文件';
    var statusPill = group.file_deleted
      ? '<span class="pill danger">已删除</span>'
      : group.file_encrypted
        ? '<span class="pill info">已加密</span>'
        : '<span class="pill ok">存在</span>';
    var actionBtns =
      '<button class="btn btn-sm" data-action="whitelist-event" data-path="' +
      esc(group.path || '') +
      '" data-value="' +
      esc(group.matched || group.masked || '') +
      '">加白名单</button>' +
      (group.file_deleted
        ? ''
        : group.file_encrypted
          ? '<button class="btn btn-sm" data-action="decrypt-event-file" data-id="' +
            esc(group.representative_id) +
            '" data-path="' +
            esc(group.path || '') +
            '">解密还原</button>'
          : group.path
            ? '<button class="btn btn-sm" data-action="encrypt-event-file" data-id="' +
              esc(group.representative_id) +
              '" data-path="' +
              esc(group.path || '') +
              '">加密文件</button>' +
              '<button class="btn btn-sm btn-danger" data-action="delete-event-file" data-id="' +
              esc(group.representative_id) +
              '" data-path="' +
              esc(group.path || '') +
              '">删除文件</button>'
            : '');

    drawer.innerHTML =
      '<div class="detail-drawer__head">' +
      '<div class="detail-drawer__title-wrap">' +
      '<h2 class="detail-drawer__title">' +
      esc(fileName) +
      '</h2>' +
      '<div class="detail-drawer__meta-line">' +
      sevBadge(group.severity) +
      statusPill +
      '<span class="pill">' +
      num(group.rule_count || 1) +
      ' 类规则 / ' +
      num(group.hit_count || 1) +
      ' 处命中</span>' +
      '</div></div>' +
      '<button class="icon-btn" data-action="close-drawer" title="关闭">✕</button>' +
      '</div>' +
      '<div class="detail-drawer__body">' +
      '<div class="detail-info-card">' +
      '<div class="detail-info-row"><span class="detail-info-label">文件路径</span>' +
      '<div class="detail-info-value cell-mono" style="display:flex;align-items:flex-start;gap:8px">' +
      '<span style="flex:1;min-width:0">' +
      esc(group.path || '—') +
      '</span>' +
      (group.path
        ? '<button class="btn-copy" data-action="copy-text" data-copy="' +
          esc(group.path) +
          '">复制</button>'
        : '') +
      '</div></div>' +
      '<div class="detail-info-row"><span class="detail-info-label">终端 / 用户</span>' +
      '<span class="detail-info-value">' +
      esc(group.username || group.hostname || '—') +
      ' · <span class="muted">' +
      esc(group.hostname || '—') +
      '</span></span></div>' +
      '<div class="detail-info-row"><span class="detail-info-label">发现时间</span>' +
      '<span class="detail-info-value">最近 ' +
      esc(fmtTs(group.last_seen)) +
      ' · 首次 ' +
      esc(fmtTs(group.first_seen || group.last_seen)) +
      '</span></div>' +
      '<div class="detail-info-actions">' +
      actionBtns +
      '</div></div>' +
      '<div class="hits-panel__bar">' +
      '<div class="hits-panel__filters">' +
      '<input class="input" id="drawer-hits-q" type="search" placeholder="筛选规则 / 敏感值 / 上下文">' +
      '<select class="select" id="drawer-hits-sev">' +
      '<option value="">全部级别</option>' +
      '<option value="critical">严重</option>' +
      '<option value="high">高危</option>' +
      '<option value="medium">中危</option>' +
      '<option value="low">低危</option>' +
      '</select></div>' +
      '<span class="small muted" id="drawer-hits-tip"></span>' +
      '</div>' +
      '<div class="hit-card-list" id="drawer-hits-list"></div>' +
      '</div>';

    overlay.hidden = false;
    drawer.setAttribute('aria-hidden', 'false');
    requestAnimationFrame(function () {
      drawer.classList.add('open');
    });
    renderDrawerHitsBody();

    var qInput = $('#drawer-hits-q');
    var sevSelect = $('#drawer-hits-sev');
    if (qInput) {
      qInput.addEventListener('input', function () {
        drawerState.q = qInput.value;
        drawerState.shownLimit = 50;
        renderDrawerHitsBody();
      });
    }
    if (sevSelect) {
      sevSelect.addEventListener('change', function () {
        drawerState.sev = sevSelect.value;
        drawerState.shownLimit = 50;
        renderDrawerHitsBody();
      });
    }

    api(
      '/api/events/hits?agent_id=' +
        encodeURIComponent(group.agent_id || '') +
        '&path=' +
        encodeURIComponent(group.path || '')
    )
      .then(function (data) {
        if (drawerState.group !== group) return;
        drawerState.loading = false;
        drawerState.hits = data.items || [];
        drawerState.total = Number(data.total) || drawerState.hits.length;
        drawerState.truncated = Boolean(data.truncated);
        renderDrawerHitsBody();
      })
      .catch(function (err) {
        if (drawerState.group !== group) return;
        drawerState.loading = false;
        drawerState.error = err && err.message ? err.message : '加载命中明细失败';
        renderDrawerHitsBody();
      });
  }

  function eventsHtml() {
    var users = (state.facets.users || [])
      .map(function (user) {
        return optionHtml(user, user, state.filters.user);
      })
      .join('');
    var categories = (state.facets.categories || [])
      .map(function (category) {
        return optionHtml(category, categoryLabel(category), state.filters.category);
      })
      .join('');
    var severities = ['critical', 'high', 'medium', 'low']
      .map(function (severity) {
        return optionHtml(severity, SEVERITY_LABEL[severity], state.filters.severity);
      })
      .join('');

    var rows = state.events.length
      ? state.events
          .map(function (group, idx) {
            var event = {
              id: group.representative_id,
              received_at: group.last_seen,
              file_name: group.file_name,
              path: group.path,
              line: group.line,
              column: group.column,
              matched: group.matched,
              masked: group.masked,
              snippet: group.snippet,
              severity: group.severity,
              rule_id: group.rule_id,
              rule_name: group.rule_name,
              category: group.category,
              username: group.username,
              hostname: group.hostname,
              file_deleted: group.file_deleted,
              file_encrypted: group.file_encrypted,
              rule_count: Number(group.rule_count) || 1,
              hit_count: Number(group.hit_count) || 1,
              first_seen: group.first_seen,
              agent_id: group.agent_id
            };
            var multi = event.rule_count > 1 || event.hit_count > 1;
            var fileName =
              event.file_name ||
              (event.path ? String(event.path).split(/[/\\]/).filter(Boolean).pop() : '') ||
              '—';
            var loc = event.path ? String(event.path) : '';
            if (event.line > 0) {
              loc += (loc ? ' :' : '第 ') + event.line + (event.column > 0 ? ':' + event.column : '') + (loc ? '' : ' 行');
            }
            var matchedText = event.matched || event.masked || '—';
            return (
              '<tr class="event-row" data-event-idx="' +
              idx +
              '">' +
              '<td class="col-check"><input type="checkbox" class="event-select-cb" data-event-idx="' +
              idx +
              '" aria-label="选择告警日志"></td>' +
              '<td class="cell-sub">' +
              '<div class="ellipsis" title="' +
              esc(fmtTs(event.received_at)) +
              '">' +
              esc(relative(event.received_at)) +
              '</div>' +
              '<div class="cell-sub ellipsis" style="font-size:11px">' +
              esc(fmtTs(event.received_at)) +
              '</div>' +
              '</td>' +
              '<td>' +
              '<strong class="ellipsis" title="' +
              esc(event.username || event.hostname) +
              '">' +
              esc(event.username || event.hostname) +
              '</strong>' +
              '<div class="cell-sub ellipsis" title="' +
              esc(event.hostname) +
              '">' +
              esc(event.hostname) +
              '</div></td>' +
              '<td><div class="sev-stack">' +
              sevBadge(event.severity) +
              (multi
                ? '<span class="pill">' +
                  num(event.rule_count) +
                  ' 种 / ' +
                  num(event.hit_count) +
                  ' 处</span>'
                : '<span class="pill">1 处</span>') +
              '</div></td>' +
              '<td>' +
              '<div class="ellipsis" title="' +
              esc(event.rule_name || event.rule_id) +
              '">' +
              esc(event.rule_name || event.rule_id) +
              '</div>' +
              '<div class="rule-id ellipsis" title="' +
              esc(event.rule_id) +
              '">' +
              esc(event.rule_id) +
              '</div></td>' +
              '<td>' +
              '<div class="file-title ellipsis" title="' +
              esc(fileName) +
              '">' +
              esc(fileName) +
              '</div>' +
              (loc
                ? '<div class="file-path-row">' +
                  '<span class="file-path-text" title="' +
                  esc(loc) +
                  '">' +
                  esc(loc) +
                  '</span>' +
                  (event.path
                    ? '<button class="btn-copy" data-action="copy-text" data-copy="' +
                      esc(event.path) +
                      '" title="复制完整路径">复制</button>'
                    : '') +
                  '</div>'
                : '') +
              '</td>' +
              '<td>' +
              '<div class="match-preview clamp-2" title="' +
              esc(matchedText) +
              '">' +
              esc(matchedText) +
              '</div>' +
              (event.snippet
                ? '<div class="snippet-preview clamp-2" title="' +
                  esc(event.snippet) +
                  '">' +
                  esc(event.snippet) +
                  '</div>'
                : '') +
              '</td>' +
              '<td><div class="action-group">' +
              '<button class="btn btn-sm" data-action="open-event-drawer" data-event-idx="' +
              idx +
              '">详情</button>' +
              '<button class="btn btn-sm" data-action="whitelist-event" data-path="' +
              esc(event.path || '') +
              '" data-value="' +
              esc(event.matched || event.masked || '') +
              '">加白</button>' +
              (event.file_deleted
                ? '<span class="pill danger">已删除</span>'
                : event.file_encrypted
                  ? '<span class="pill info">已加密</span>' +
                    '<button class="btn btn-sm" data-action="decrypt-event-file" data-id="' +
                    esc(event.id) +
                    '" data-path="' +
                    esc(event.path) +
                    '">解密</button>'
                  : event.path
                    ? '<button class="btn btn-sm" data-action="encrypt-event-file" data-id="' +
                      esc(event.id) +
                      '" data-path="' +
                      esc(event.path) +
                      '">加密</button>' +
                      '<button class="btn btn-sm btn-danger" data-action="delete-event-file" data-id="' +
                      esc(event.id) +
                      '" data-path="' +
                      esc(event.path) +
                      '">删文件</button>'
                    : '') +
              '<button class="btn btn-sm btn-danger" data-action="delete-event-log" data-event-idx="' +
              idx +
              '" title="仅删除服务端告警日志">删日志</button>' +
              '</div></td>' +
              '</tr>'
            );
          })
          .join('')
      : '<tr><td colspan="8"><div class="empty">没有符合条件的告警</div></td></tr>';

    var totalPages = Math.max(1, Math.ceil(state.eventsTotal / state.pageSize));
    var from = state.eventsTotal ? state.page * state.pageSize + 1 : 0;
    var to = Math.min(state.eventsTotal, (state.page + 1) * state.pageSize);

    return (
      '<section class="card"><div class="filters">' +
      '<select class="select" id="filter-user"><option value="">全部用户</option>' +
      users +
      '</select>' +
      '<select class="select" id="filter-category"><option value="">全部类型</option>' +
      categories +
      '</select>' +
      '<select class="select" id="filter-severity"><option value="">全部级别</option>' +
      severities +
      '</select>' +
      '<input class="input search" id="filter-q" type="search" placeholder="搜文件名 / 命中内容 / 路径 / 上下文 / 主机" value="' +
      esc(state.filters.q) +
      '">' +
      '<span class="spacer"></span>' +
      '<button class="btn btn-sm btn-danger" id="btn-batch-delete-events" data-action="delete-selected-events" disabled>批量删日志</button>' +
      '<button class="btn btn-sm" data-action="export-csv">导出 CSV</button>' +
      '<button class="btn btn-sm" data-action="export-html">导出 HTML</button>' +
      '<button class="btn btn-sm" data-action="reset-filters">重置</button>' +
      '</div>' +
      '<div class="table-wrap events-table-wrap"><table class="grid grid-fixed"><thead><tr>' +
      '<th class="col-check"><input type="checkbox" id="events-select-all" title="全选当前页"></th>' +
      '<th class="col-time">时间</th><th class="col-user">用户 / 主机</th>' +
      '<th class="col-sev">级别 / 命中</th><th class="col-rule">规则</th>' +
      '<th class="col-file">文件与路径</th><th class="col-match">命中内容与上下文</th>' +
      '<th class="col-actions">操作</th>' +
      '</tr></thead><tbody>' +
      rows +
      '</tbody></table></div>' +
      '<div class="pager"><span>共 ' +
      num(state.eventsTotal) +
      ' 个文件 / ' +
      num(state.eventsHits) +
      ' 处命中，当前 ' +
      from +
      '–' +
      to +
      '</span>' +
      '<button class="btn btn-sm" data-action="page-prev"' +
      (state.page <= 0 ? ' disabled' : '') +
      '>上一页</button>' +
      '<span>' +
      (state.page + 1) +
      ' / ' +
      totalPages +
      '</span>' +
      '<button class="btn btn-sm" data-action="page-next"' +
      (to >= state.eventsTotal ? ' disabled' : '') +
      '>下一页</button></div>' +
      '</section>'
    );
  }

  function bindFilterInputs() {
    var user = $('#filter-user');
    var category = $('#filter-category');
    var severity = $('#filter-severity');
    var q = $('#filter-q');
    if (user)
      user.addEventListener('change', function () {
        state.filters.user = user.value;
        state.page = 0;
        loadEvents().catch(showError);
      });
    if (category)
      category.addEventListener('change', function () {
        state.filters.category = category.value;
        state.page = 0;
        loadEvents().catch(showError);
      });
    if (severity)
      severity.addEventListener('change', function () {
        state.filters.severity = severity.value;
        state.page = 0;
        loadEvents().catch(showError);
      });
    if (q) {
      var timer = null;
      q.addEventListener('input', function () {
        clearTimeout(timer);
        timer = setTimeout(function () {
          state.filters.q = q.value.trim();
          state.page = 0;
          loadEvents()
            .then(function () {
              var input = $('#filter-q');
              if (input) {
                input.focus();
                input.setSelectionRange(input.value.length, input.value.length);
              }
            })
            .catch(showError);
        }, 260);
      });
    }
  }

  function updateBatchDeleteButton() {
    var btn = $('#btn-batch-delete-events');
    if (!btn) return;
    var count = Object.keys(state.selectedEvents).filter(function (k) {
      return !!state.selectedEvents[k];
    }).length;
    btn.disabled = count === 0;
    btn.textContent = count > 0 ? '批量删日志 (' + count + ')' : '批量删日志';
  }

  function bindEventSelection() {
    var selectAll = $('#events-select-all');
    var checkboxes = Array.prototype.slice.call(document.querySelectorAll('.event-select-cb'));
    if (selectAll) {
      selectAll.disabled = checkboxes.length === 0;
      selectAll.addEventListener('change', function () {
        var checked = !!selectAll.checked;
        checkboxes.forEach(function (cb) {
          cb.checked = checked;
          var idx = cb.dataset.eventIdx;
          if (checked) state.selectedEvents[idx] = true;
          else delete state.selectedEvents[idx];
        });
        selectAll.indeterminate = false;
        updateBatchDeleteButton();
      });
    }
    checkboxes.forEach(function (cb) {
      cb.addEventListener('change', function () {
        var idx = cb.dataset.eventIdx;
        if (cb.checked) state.selectedEvents[idx] = true;
        else delete state.selectedEvents[idx];
        if (selectAll) {
          var checkedCount = checkboxes.filter(function (c) {
            return c.checked;
          }).length;
          selectAll.checked = checkboxes.length > 0 && checkedCount === checkboxes.length;
          selectAll.indeterminate = checkedCount > 0 && checkedCount < checkboxes.length;
        }
        updateBatchDeleteButton();
      });
    });
    updateBatchDeleteButton();
  }

  /* ------------------------------------------------------------- 规则 */

  function loadRules() {
    return api('/api/rules').then(function (data) {
      state.rules = data.current;
      state.builtin = data.builtin || [];
      return api('/api/rules/history').then(function (history) {
        state.history = history.items || [];
        $('#view').innerHTML = rulesHtml();
      });
    });
  }

  function rulesHtml() {
    var current = state.rules || {};
    var rules = current.rules || {};
    var disabled = rules.disabled || [];
    var custom = rules.custom || [];

    var builtinRows = state.builtin
      .map(function (rule) {
        var off = disabled.indexOf(rule.id) >= 0;
        return (
          '<tr' +
          (off ? ' style="opacity:0.6"' : '') +
          '>' +
          '<td><label class="switch"><input type="checkbox" data-builtin="' +
          esc(rule.id) +
          '"' +
          (off ? '' : ' checked') +
          '><span></span></label></td>' +
          '<td><strong>' +
          esc(rule.name) +
          '</strong>' +
          (rule.description
            ? '<div class="cell-sub" style="margin-top:2px">' + esc(rule.description) + '</div>'
            : '') +
          '</td>' +
          '<td class="cell-mono">' +
          esc(rule.id) +
          '</td>' +
          '<td>' +
          sevBadge(rule.severity) +
          '</td>' +
          '<td><span class="pill">' +
          esc(categoryLabel(rule.category)) +
          '</span></td>' +
          '<td class="cell-mono">' +
          esc(rule.validators && rule.validators !== 'none' ? rule.validators : '—') +
          '</td>' +
          '<td><div class="rule-pattern-inline" title="' +
          esc(rule.pattern) +
          '">' +
          esc(rule.pattern) +
          '</div></td>' +
          '</tr>'
        );
      })
      .join('');

    var customCards = custom.length
      ? custom
          .map(function (rule, index) {
            return (
              '<div class="rule-card"><div class="rule-head"><strong>' +
              esc(rule.name || rule.id) +
              '</strong>' +
              sevBadge(rule.severity) +
              '<span class="pill">' +
              esc(categoryLabel(rule.category)) +
              '</span>' +
              '<span class="rule-id">' +
              esc(rule.id) +
              '</span>' +
              '<span class="spacer"></span>' +
              '<button class="btn btn-sm" data-action="edit-rule" data-index="' +
              index +
              '">编辑</button>' +
              '<button class="btn btn-sm" data-action="delete-rule" data-index="' +
              index +
              '">删除</button>' +
              '</div>' +
              '<div class="small muted">' +
              esc(rule.description || '') +
              '</div>' +
              '<div class="rule-pattern">' +
              esc(rule.pattern) +
              '</div>' +
              '<div class="small muted">校验器：<code>' +
              esc(rule.validator || 'none') +
              '</code>' +
              (rule.keywords && rule.keywords.length
                ? ' · 关键词：' + esc(rule.keywords.join(', '))
                : '') +
              '</div></div>'
            );
          })
          .join('')
      : '<div class="empty">还没有自定义规则</div>';

    var historyRows = state.history
      .map(function (item) {
        return (
          '<tr><td class="cell-mono">v' +
          esc(item.revision) +
          '</td><td>' +
          esc(item.note || '—') +
          '</td><td>' +
          num(item.rule_count) +
          ' 条</td><td class="cell-sub">' +
          esc(fmtTs(item.updated_at)) +
          '</td><td><button class="btn btn-sm" data-action="rollback" data-revision="' +
          esc(item.revision) +
          '">回滚到此版本</button></td></tr>'
        );
      })
      .join('');

    var policy = current.policy || {
      scan_roots: [],
      full_scan_interval_hours: null,
      scan_on_startup: null,
      allow_globs: [],
      allow_values: []
    };

    var policyCard =
      '<section class="card"><div class="card-head"><div><h2>客户端统一策略</h2>' +
      '<div class="small muted" style="margin-top:2px">统一下发扫描路径、定时扫描与白名单；客户端默认不扫描本地目录，以服务端下发为准</div></div>' +
      '<div style="display:flex;align-items:center;gap:10px">' +
      '<span class="small muted" id="policy-save-status"></span>' +
      '<button class="btn btn-sm btn-primary" data-action="save-policy">保存并发布策略</button></div></div>' +
      '<div style="padding:16px;display:grid;gap:14px">' +
      '<div class="row2">' +
      '<label class="field"><span>统一扫描路径（每行一个目录，支持 ~/Desktop、$HOME 等）</span>' +
      '<textarea class="input" id="policy-roots" rows="4" placeholder="~/Desktop&#10;~/Documents">' +
      esc((policy.scan_roots || []).join('\n')) +
      '</textarea></label>' +
      '<div style="display:grid;gap:12px">' +
      '<label class="field"><span>定时扫描间隔（小时，0 表示关闭；留空 = 不下发，沿用终端本地配置）</span>' +
      '<input class="input" type="number" min="0" id="policy-interval" placeholder="留空 = 不下发" value="' +
      (policy.full_scan_interval_hours == null ? '' : Number(policy.full_scan_interval_hours)) +
      '"></label>' +
      '<label class="field"><span>客户端启动时执行一次对账扫描</span>' +
      '<select class="input" id="policy-startup">' +
      '<option value=""' + (policy.scan_on_startup == null ? ' selected' : '') + '>不指定（沿用终端本地配置）</option>' +
      '<option value="1"' + (policy.scan_on_startup === true ? ' selected' : '') + '>启用</option>' +
      '<option value="0"' + (policy.scan_on_startup === false ? ' selected' : '') + '>禁用</option>' +
      '</select></label>' +
      '</div></div>' +
      '<div class="row2">' +
      '<label class="field"><span>路径白名单（glob，每行一条，命中的文件不扫描也不上报）</span>' +
      '<textarea class="input" id="policy-allow-globs" rows="4" placeholder="**/test/**&#10;*.example">' +
      esc((policy.allow_globs || []).join('\n')) +
      '</textarea></label>' +
      '<label class="field"><span>命中内容白名单（每行一个精确值或脱敏值，命中后不上报）</span>' +
      '<textarea class="input" id="policy-allow-values" rows="4" placeholder="13800138000&#10;example@example.com">' +
      esc((policy.allow_values || []).join('\n')) +
      '</textarea></label>' +
      '</div></div></section>';

    return (
      '<div class="stack">' +
      policyCard +
      '<section class="card"><div class="card-head"><div><h2>内置规则清单 v' +
      esc(current.revision || 0) +
      '</h2><div class="small muted" style="margin-top:2px">' +
      num(current.rule_count) +
      ' 条规则生效' +
      (current.note ? ' · ' + esc(current.note) : '') +
      ' · 发布后客户端下次拉取即生效</div></div>' +
      '<div style="display:flex;gap:8px">' +
      '<button class="btn btn-sm" data-action="add-rule">新增自定义规则</button>' +
      '<button class="btn btn-sm btn-primary" data-action="publish-rules">发布</button>' +
      '</div></div>' +
      '<div class="table-wrap"><table class="grid"><thead><tr>' +
      '<th style="width:58px">启用</th><th>规则名称</th><th>规则 ID</th><th>级别</th><th>分类</th><th>校验器</th><th>匹配模式</th>' +
      '</tr></thead><tbody>' +
      builtinRows +
      '</tbody></table></div></section>' +
      '<section class="card"><div class="card-head"><div><h2>自定义规则</h2>' +
      '<div class="small muted" style="margin-top:2px">服务端下发后，所有客户端自动应用</div></div></div>' +
      '<div style="padding:16px;display:grid;gap:12px">' +
      customCards +
      '</div></section>' +
      '<section class="card"><div class="card-head"><div><h2>版本历史</h2>' +
      '<div class="small muted" style="margin-top:2px">回滚会生成新版本，历史不会被删除</div></div></div>' +
      (historyRows
        ? '<div class="table-wrap"><table class="grid"><thead><tr><th>版本</th><th>说明</th>' +
          '<th>规则数</th><th>发布时间</th><th style="text-align:right">操作</th></tr></thead><tbody>' +
          historyRows +
          '</tbody></table></div>'
        : '<div class="empty">尚无版本记录</div>') +
      '</section>' +
      '</div>'
    );
  }

  function currentRulesConfig() {
    var rules = (state.rules && state.rules.rules) || {};
    return {
      disabled: (rules.disabled || []).slice(),
      min_severity: rules.min_severity || 'low',
      custom: (rules.custom || []).slice(),
      allow_values: (rules.allow_values || []).slice()
    };
  }

  function currentPolicyConfig() {
    var policy = (state.rules && state.rules.policy) || {};
    var splitLines = function (el) {
      return (el ? el.value : '')
        .split(/\r?\n/)
        .map(function (s) {
          return s.trim();
        })
        .filter(Boolean);
    };
    var rootsEl = $('#policy-roots');
    var intervalEl = $('#policy-interval');
    var startupEl = $('#policy-startup');
    var globsEl = $('#policy-allow-globs');
    var valuesEl = $('#policy-allow-values');
    if (rootsEl || intervalEl || startupEl || globsEl || valuesEl) {
      // 留空 = 不下发该项，而不是「下发默认值」——否则会覆盖终端本地配置。
      var rawHours = intervalEl ? String(intervalEl.value).trim() : '';
      var hours = rawHours === '' ? null : Number(rawHours);
      if (hours != null && (isNaN(hours) || hours < 0)) hours = null;
      var startup = null;
      if (startupEl && String(startupEl.value) !== '') {
        startup = String(startupEl.value) === '1';
      }
      return {
        scan_roots: splitLines(rootsEl),
        full_scan_interval_hours: hours == null ? null : Math.floor(hours),
        scan_on_startup: startup,
        allow_globs: splitLines(globsEl),
        allow_values: splitLines(valuesEl)
      };
    }
    return {
      scan_roots: (policy.scan_roots || []).slice(),
      full_scan_interval_hours:
        policy.full_scan_interval_hours == null ? null : policy.full_scan_interval_hours,
      scan_on_startup: policy.scan_on_startup == null ? null : !!policy.scan_on_startup,
      allow_globs: (policy.allow_globs || []).slice(),
      allow_values: (policy.allow_values || []).slice()
    };
  }

  function publishRules(config, note, policy) {
    var payload = { rules: config, note: note || '' };
    if (policy) payload.policy = policy;
    return api('/api/rules', {
      method: 'POST',
      body: payload
    })
      .then(function (result) {
        toast('已发布策略 v' + result.revision + '（' + result.rule_count + ' 条规则）');
        return loadRules();
      })
      .catch(function (error) {
        toast(error.message, { type: 'error', duration: 6000 });
      });
  }

  function ruleEditor(rule, index) {
    rule = rule || {
      id: '',
      name: '',
      category: 'internal',
      severity: 'medium',
      pattern: '',
      keywords: [],
      validator: 'none',
      description: '',
      context_chars: 160
    };
    var categories = Object.keys(CATEGORY_LABEL)
      .map(function (key) {
        return optionHtml(key, CATEGORY_LABEL[key], rule.category);
      })
      .join('');
    var severities = ['low', 'medium', 'high', 'critical']
      .map(function (key) {
        return optionHtml(key, SEVERITY_LABEL[key], rule.severity);
      })
      .join('');

    openModal(
      '<div class="modal" style="width:620px"><div class="modal-head"><h3>' +
        (index == null ? '新增自定义规则' : '编辑自定义规则') +
        '</h3><span class="spacer"></span>' +
        '<button class="icon-btn" data-action="close-modal">✕</button></div>' +
        '<div class="modal-body"><div class="rule-form">' +
        '<div class="row2"><label class="field"><span>规则 ID</span>' +
        '<input class="input" id="rule-id" value="' +
        esc(rule.id) +
        '"' +
        (index == null ? '' : ' readonly') +
        '></label>' +
        '<label class="field"><span>名称</span><input class="input" id="rule-name" value="' +
        esc(rule.name) +
        '"></label></div>' +
        '<div class="row2"><label class="field"><span>类型</span>' +
        '<select class="select" id="rule-category">' +
        categories +
        '</select></label>' +
        '<label class="field"><span>级别</span><select class="select" id="rule-severity">' +
        severities +
        '</select></label></div>' +
        '<label class="field"><span>正则（Rust regex，第一个捕获组为敏感值）</span>' +
        '<textarea class="input" id="rule-pattern">' +
        esc(rule.pattern) +
        '</textarea></label>' +
        '<label class="field"><span>关键词（可选，逗号分隔，命中附近需出现）</span>' +
        '<input class="input" id="rule-keywords" value="' +
        esc((rule.keywords || []).join(', ')) +
        '"></label>' +
        '<div class="row2"><label class="field"><span>校验器</span>' +
        '<input class="input" id="rule-validator" value="' +
        esc(rule.validator || 'none') +
        '" placeholder="none / luhn / bank_card / cn_id / phone ...">' +
        '</label>' +
        '<label class="field"><span>上下文长度</span>' +
        '<input class="input" type="number" id="rule-context" value="' +
        Number(rule.context_chars || 160) +
        '"></label></div>' +
        '<label class="field"><span>说明</span><input class="input" id="rule-description" value="' +
        esc(rule.description || '') +
        '"></label>' +
        '</div></div>' +
        '<div class="modal-foot"><button class="btn" data-action="close-modal">取消</button>' +
        '<button class="btn btn-primary" data-action="save-rule" data-index="' +
        (index == null ? '' : index) +
        '">保存</button></div></div>'
    );
  }

  function readRuleForm() {
    return {
      id: ($('#rule-id') || {}).value.trim(),
      name: ($('#rule-name') || {}).value.trim(),
      category: ($('#rule-category') || {}).value,
      severity: ($('#rule-severity') || {}).value,
      pattern: ($('#rule-pattern') || {}).value.trim(),
      keywords: ($('#rule-keywords') || {})
        .value.split(',')
        .map(function (item) {
          return item.trim();
        })
        .filter(Boolean),
      validator: ($('#rule-validator') || {}).value.trim() || 'none',
      context_chars: Number(($('#rule-context') || {}).value || 160),
      description: ($('#rule-description') || {}).value.trim()
    };
  }

  /* ------------------------------------------------------------- 终端 */

  function loadAgents() {
    return Promise.all([api('/api/agents'), api('/api/rules/sync')]).then(function (results) {
      state.agents = results[0].items || [];
      state.sync = results[1];
      $('#view').innerHTML = agentsHtml();
    });
  }

  // 客户端心跳周期为 300 秒（5 分钟）；超过 11 分钟（660 秒）未上报视为离线。
  var AGENT_ONLINE_WINDOW_SECS = 660;

  function isAgentOnline(agent) {
    if (!agent || !agent.last_seen) return false;
    var nowSec = Math.floor(Date.now() / 1000);
    return nowSec - Number(agent.last_seen) <= AGENT_ONLINE_WINDOW_SECS;
  }

  function agentsHtml() {
    var latest = (state.sync && state.sync.latest_revision) || 0;
    var byAgent = {};
    ((state.sync && state.sync.agents) || []).forEach(function (item) {
      byAgent[item.agent_id] = item.applied_revision;
    });
    var onlineCount = state.agents.filter(isAgentOnline).length;
    var offlineCount = Math.max(0, state.agents.length - onlineCount);
    var pendingAgents = state.agents.filter(function (a) {
      return a.auth_status === 'pending';
    });

    var pendingCard = pendingAgents.length
      ? '<section class="card" style="margin-bottom:16px;border-left:4px solid var(--warn)">' +
        '<div class="card-head"><div><h2>待绑定终端（' +
        pendingAgents.length +
        ' 台）</h2>' +
        '<div class="small muted" style="margin-top:2px">以下客户端已自动上线申请，核对主机名与来源 IP 无误后点击确认绑定，客户端将自动获取 Token 并开始同步。</div>' +
        '</div><span class="spacer"></span>' +
        '<button class="btn btn-sm btn-primary" data-action="approve-all-pending">全部确认绑定</button></div>' +
        '<div class="table-wrap"><table class="grid"><thead><tr>' +
        '<th>主机</th><th>来源 IP</th><th>用户</th><th>平台</th><th>版本</th><th>申请时间</th><th></th>' +
        '</tr></thead><tbody>' +
        pendingAgents
          .map(function (agent) {
            return (
              '<tr><td><strong>' +
              esc(agent.hostname) +
              '</strong><div class="cell-sub">' +
              esc(agent.mac_addr || agent.id.slice(0, 12) + '…') +
              '</div></td>' +
              '<td class="cell-sub">' +
              esc(agent.remote_addr || '—') +
              '</td><td>' +
              (agent.username ? esc(agent.username) : '<span class="cell-sub">—</span>') +
              '</td><td class="cell-sub">' +
              esc(agent.platform || '—') +
              '</td><td class="cell-sub">' +
              esc(agent.version || '—') +
              '</td><td class="cell-sub" title="' +
              esc(fmtTs(agent.last_seen)) +
              '">' +
              esc(relative(agent.last_seen)) +
              '</td><td style="white-space:nowrap;text-align:right">' +
              '<button class="btn btn-sm btn-primary" data-action="approve-agent" data-agent="' +
              esc(agent.id) +
              '" data-host="' +
              esc(agent.hostname) +
              '">确认绑定</button> ' +
              '<button class="btn btn-sm btn-danger" data-action="reject-agent" data-agent="' +
              esc(agent.id) +
              '" data-host="' +
              esc(agent.hostname) +
              '">拒绝</button></td></tr>'
            );
          })
          .join('') +
        '</tbody></table></div></section>'
      : '';

    var rows = state.agents.length
      ? state.agents
          .map(function (agent) {
            var applied = byAgent[agent.id] || 0;
            var inSync = applied >= latest;
            var online = isAgentOnline(agent);
            var authBadge =
              agent.auth_status === 'pending'
                ? '<span class="pill warn">待绑定</span>'
                : agent.auth_status === 'rejected'
                  ? '<span class="pill danger">已拒绝</span>'
                  : '<span class="pill ok">已绑定</span>';
            return (
              '<tr><td><strong>' +
              esc(agent.hostname) +
              '</strong><div class="cell-sub">' +
              esc(agent.mac_addr ? agent.mac_addr : agent.id.slice(0, 12) + '…') +
              '</div></td>' +
              '<td>' +
              (online
                ? '<span class="pill ok" title="最近心跳：' + esc(fmtTs(agent.last_seen)) + '">● 在线</span>'
                : '<span class="pill danger" title="最后在线：' + esc(fmtTs(agent.last_seen)) + '">● 离线</span>') +
              ' ' +
              authBadge +
              '</td>' +
              '<td>' +
              (agent.username ? esc(agent.username) : '<span class="cell-sub">—</span>') +
              '</td>' +
              '<td class="cell-sub">' +
              esc(agent.platform || '—') +
              '</td>' +
              '<td class="cell-sub">' +
              esc(agent.version || '—') +
              '</td>' +
              '<td>' +
              (inSync
                ? '<span class="pill ok">已同步 v' + applied + '</span>'
                : '<span class="pill warn">v' + applied + ' / 最新 v' + latest + '</span>') +
              '</td>' +
              '<td class="cell-sub" title="' +
              esc(fmtTs(agent.last_seen)) +
              '">' +
              esc(relative(agent.last_seen)) +
              '<div style="font-size:11px">' +
              esc(agent.remote_addr || '') +
              '</div></td>' +
              '<td style="white-space:nowrap;text-align:right">' +
              (agent.auth_status !== 'approved'
                ? '<button class="btn btn-sm btn-primary" data-action="approve-agent" data-agent="' +
                  esc(agent.id) +
                  '" data-host="' +
                  esc(agent.hostname) +
                  '">确认绑定</button> '
                : '') +
              '<button class="btn btn-sm" data-action="stop-agent" data-agent="' +
              esc(agent.id) +
              '" data-host="' +
              esc(agent.hostname) +
              '">停止</button> ' +
              '<button class="btn btn-sm btn-danger" data-action="uninstall-agent" data-agent="' +
              esc(agent.id) +
              '" data-host="' +
              esc(agent.hostname) +
              '">卸载</button> ' +
              '<button class="btn btn-sm" data-action="delete-agent" data-agent="' +
              esc(agent.id) +
              '" data-host="' +
              esc(agent.hostname) +
              '">移除</button></td></tr>'
            );
          })
          .join('')
      : '<tr><td colspan="8"><div class="empty">还没有终端接入</div></td></tr>';

    return (
      pendingCard +
      '<section class="card"><div class="card-head"><div><h2>已接入终端</h2>' +
      '<div class="small muted" style="margin-top:2px">共 ' +
      state.agents.length +
      ' 台（在线 ' +
      onlineCount +
      ' 台 · 离线 ' +
      offlineCount +
      ' 台），' +
      ((state.sync && state.sync.up_to_date) || 0) +
      ' 台已应用最新规则 v' +
      latest +
      '</div></div></div><div class="table-wrap"><table class="grid">' +
      '<thead><tr><th>主机</th><th>在线状态</th><th>用户</th><th>平台</th><th>客户端版本</th>' +
      '<th>规则同步</th><th>最近上报</th><th></th></tr></thead><tbody>' +
      rows +
      '</tbody></table></div></section>'
    );
  }

  /* ------------------------------------------------------------- 设置 */

  function loadSettings() {
    return Promise.all([api('/api/config'), api('/api/audit'), api('/api/admins')]).then(function (results) {
      state.config = results[0];
      state.audit = results[1].items || [];
      state.admins = results[2].items || [];
      $('#view').innerHTML = settingsHtml();
    });
  }

  function settingsHtml() {
    var config = state.config || {};
    var ingest = config.ingest || {};
    var adminRows = (state.admins || []).length
      ? state.admins
          .map(function (admin) {
            return (
              '<tr><td><strong>' +
              esc(admin.username) +
              '</strong></td><td class="cell-sub">' +
              esc(fmtTs(admin.created_at)) +
              '</td><td style="text-align:right;white-space:nowrap">' +
              '<button class="btn btn-sm" data-action="edit-admin-pwd" data-username="' +
              esc(admin.username) +
              '">改密</button> ' +
              '<button class="btn btn-sm btn-danger" data-action="delete-admin" data-username="' +
              esc(admin.username) +
              '">删除</button></td></tr>'
            );
          })
          .join('')
      : '<tr><td colspan="3"><div class="empty">暂无管理员账号</div></td></tr>';
    var auditRows = state.audit.length
      ? state.audit
          .map(function (item) {
            return (
              '<tr><td class="cell-sub">' +
              esc(fmtTs(item.at)) +
              '</td><td>' +
              esc(item.actor) +
              '</td><td class="cell-mono">' +
              esc(item.action) +
              '</td><td class="cell-sub audit-detail-cell">' +
              esc(item.detail) +
              '</td></tr>'
            );
          })
          .join('')
      : '<tr><td colspan="4"><div class="empty">暂无审计记录</div></td></tr>';

    return (
      '<section class="card"><div class="card-head"><div><h2>syslog 接收</h2>' +
      '<div class="small muted" style="margin-top:2px">修改需编辑 server.toml 并重启</div></div></div>' +
      '<div class="stat-grid">' +
      '<div class="stat-card"><div class="stat-label">状态</div><div class="stat-value" style="font-size:18px">' +
      (ingest.enabled ? '已启用' : '已关闭') +
      '</div><div class="stat-hint">' +
      esc(ingest.protocol || '—') +
      '</div></div>' +
      '<div class="stat-card"><div class="stat-label">监听地址</div>' +
      '<div class="cell-mono" style="margin-top:6px">' +
      esc(ingest.bind || '—') +
      '</div></div>' +
      '<div class="stat-card"><div class="stat-label">来源白名单</div>' +
      '<div class="stat-value" style="font-size:18px">' +
      ((ingest.allow_cidrs || []).length || '不限') +
      '</div><div class="stat-hint">' +
      esc(((ingest.allow_cidrs || []).join(', ') || '未配置')) +
      '</div></div>' +
      '<div class="stat-card"><div class="stat-label">告警日志保留时间（天）</div>' +
      '<div style="display:flex;gap:8px;align-items:center;margin-top:6px">' +
      '<input class="input" id="retention-days-input" type="number" min="0" max="3650" style="width:100px" value="' +
      esc(String(config.retention_days == null ? 180 : config.retention_days)) +
      '">' +
      '<button class="btn btn-sm btn-primary" data-action="save-retention">保存</button>' +
      '</div><div class="stat-hint" id="retention-save-hint">默认 180 天，0 为永久；超过时间自动删除最早一天日志</div></div>' +
      '</div></section>' +
      '<section class="card"><div class="card-head"><div><h2>接入地址</h2>' +
      '<div class="small muted" style="margin-top:2px">客户端两种接入方式：mDNS 自动发现，或手填静态地址</div></div></div>' +
      '<div class="stat-grid">' +
      '<div class="stat-card"><div class="stat-label">控制台</div>' +
      '<div class="cell-mono" style="margin-top:6px">' +
      esc((config.tls ? 'https://' : 'http://') + (location.host || config.console_bind || '—')) +
      '</div><div class="stat-hint">' +
      (config.tls ? '已启用 HTTPS' : '明文 HTTP（建议配置 [tls]）') +
      ' · 监听 ' +
      esc(config.console_bind || '—') +
      '</div></div>' +
      '<div class="stat-card"><div class="stat-label">mDNS 广播</div>' +
      '<div class="stat-value" style="font-size:18px">' +
      (config.discover && config.discover.enabled
        ? (ingest.enabled ? '已启用' : '已跳过')
        : '已关闭') +
      '</div><div class="stat-hint">' +
      (config.discover && config.discover.enabled && !ingest.enabled
        ? 'syslog 接收已关闭，无地址可广播'
        : esc((config.discover && config.discover.service) || '—')) +
      '</div></div>' +
      '<div class="stat-card"><div class="stat-label">广播实例名</div>' +
      '<div class="cell-mono" style="margin-top:6px">' +
      esc((config.discover && config.discover.instance) || '—') +
      '</div></div>' +
      '</div></section>' +
      '<section class="card"><div class="card-head"><div><h2>客户端接入方式</h2>' +
      '<div class="small muted" style="margin-top:2px">发现本服务端：sentinel syslog discover</div></div></div>' +
      '<div style="padding:16px"><div class="rule-pattern">' +
      esc(
        '[syslog]\nenabled = true\ndiscovery = "mdns"   # 或填 discovery = "static" 并指定 server\nserver = "<本服务端地址>:5514"\n\n[server]\nurl = "' +
          ((config.tls ? 'https://' : 'http://') + (location.host || '<本服务端地址>:8443')) +
          '"\nagent_token = "<在服务端配置文件 server.toml 中查看>"'
      ) +
      '</div><div class="small muted" style="margin-top:10px">' +
      '客户端拉取规则：GET /api/agent/rules（Authorization: Bearer &lt;Agent Token&gt;）' +
      '</div></div></section>' +
      '<section class="card"><div class="card-head"><div><h2>主动告警推送（Webhook）</h2>' +
      '<div class="small muted" style="margin-top:2px">配置位于 server.toml [webhook] 段，收到高危告警时主动推送到企业微信 / 钉钉 / 飞书</div></div>' +
      '<button class="btn btn-sm" data-action="test-webhook">发送测试告警</button></div>' +
      '<div class="stat-grid">' +
      '<div class="stat-card"><div class="stat-label">状态</div><div class="stat-value" style="font-size:18px">' +
      (config.webhook && config.webhook.enabled ? '已启用' : '已关闭') +
      '</div><div class="stat-hint">' +
      esc((config.webhook && config.webhook.format) || 'generic') +
      '</div></div>' +
      '<div class="stat-card"><div class="stat-label">最低推送级别</div><div class="stat-value" style="font-size:18px">' +
      esc(SEVERITY_LABEL[(config.webhook && config.webhook.min_severity) || 'high'] || '高危') +
      '</div></div>' +
      '<div class="stat-card"><div class="stat-label">Webhook 地址</div><div class="stat-value" style="font-size:18px">' +
      (config.webhook && config.webhook.has_url ? '已配置' : '未配置') +
      '</div></div>' +
      '</div></section>' +
      (function () {
        var sf = config.syslog_forward || {};
        var sfProto = (sf.protocol || 'udp').toLowerCase();
        var sfSev = sf.min_severity || 'medium';
        return (
          '<section class="card"><div class="card-head"><div><h2>Syslog 外发转发</h2>' +
          '<div class="small muted" style="margin-top:2px">将客户端上报的敏感告警实时转发到上游 SIEM / 第三方 Syslog 服务端（支持 UDP 与 TCP，保存后立即热生效）</div></div>' +
          '<div style="display:flex;align-items:center;gap:8px">' +
          '<span class="small muted" id="sf-save-status"></span>' +
          '<button class="btn btn-sm" data-action="test-syslog-forward">测试发送</button>' +
          '<button class="btn btn-sm btn-primary" data-action="save-syslog-forward">保存配置</button>' +
          '</div></div>' +
          '<div style="padding:16px;display:grid;gap:12px">' +
          '<div class="row2">' +
          '<label class="field"><span>转发状态</span><select class="select" id="sf-enabled">' +
          '<option value="0"' + (!sf.enabled ? ' selected' : '') + '>已关闭</option>' +
          '<option value="1"' + (sf.enabled ? ' selected' : '') + '>已启用</option>' +
          '</select></label>' +
          '<label class="field"><span>传输协议</span><select class="select" id="sf-protocol">' +
          '<option value="udp"' + (sfProto === 'udp' ? ' selected' : '') + '>UDP</option>' +
          '<option value="tcp"' + (sfProto === 'tcp' ? ' selected' : '') + '>TCP</option>' +
          '</select></label>' +
          '</div>' +
          '<div class="row2">' +
          '<label class="field"><span>目标 Syslog 地址（host:port）</span>' +
          '<input class="input" id="sf-server" type="text" placeholder="例如 10.0.0.10:514" value="' +
          esc(sf.server || '') +
          '"></label>' +
          '<label class="field"><span>最低转发级别</span><select class="select" id="sf-min-sev">' +
          '<option value="low"' + (sfSev === 'low' ? ' selected' : '') + '>低危</option>' +
          '<option value="medium"' + (sfSev === 'medium' ? ' selected' : '') + '>中危</option>' +
          '<option value="high"' + (sfSev === 'high' ? ' selected' : '') + '>高危</option>' +
          '<option value="critical"' + (sfSev === 'critical' ? ' selected' : '') + '>严重</option>' +
          '</select></label>' +
          '</div>' +
          '<label style="display:inline-flex;align-items:center;gap:8px;font-size:13px;cursor:pointer">' +
          '<input type="checkbox" id="sf-snippet"' +
          (sf.include_snippet !== false ? ' checked' : '') +
          '> 转发报文包含脱敏上下文片段（snippet）</label>' +
          '</div></section>'
        );
      })() +
      '<section class="card"><div class="card-head"><div><h2>管理员账号</h2>' +
      '<div class="small muted" style="margin-top:2px">支持配置多个控制台管理员（默认账号 admin / admin123）</div></div>' +
      '<button class="btn btn-sm btn-primary" data-action="add-admin">新增管理员</button></div>' +
      '<div class="table-wrap"><table class="grid"><thead><tr><th>用户名</th><th>创建时间</th>' +
      '<th style="text-align:right">操作</th></tr></thead><tbody>' +
      adminRows +
      '</tbody></table></div></section>' +
      '<section class="card"><div class="card-head"><div><h2>数据维护</h2>' +
      '<div class="small muted" style="margin-top:2px">清理不可恢复，请谨慎操作</div></div>' +
      '<button class="btn btn-sm" data-action="purge">清理过期告警</button></div>' +
      '<div class="empty">按 config 中的保留天数删除历史告警</div></section>' +
      '<section class="card"><div class="card-head"><div><h2>审计日志</h2>' +
      '<div class="small muted" style="margin-top:2px">规则发布、回滚、清理等管理操作</div></div></div>' +
      '<div class="table-wrap"><table class="grid"><thead><tr><th>时间</th><th>操作者</th>' +
      '<th>动作</th><th>详情</th></tr></thead><tbody>' +
      auditRows +
      '</tbody></table></div></section>'
    );
  }

  /* ------------------------------------------------------------- 弹窗 */

  var modalStack = [];

  function openModal(html) {
    modalStack.push(html);
    renderModal();
  }

  function closeModal() {
    modalStack.pop();
    renderModal();
  }

  function renderModal() {
    var root = $('#modal-root');
    if (!root) return;
    if (!modalStack.length) {
      root.innerHTML = '';
      return;
    }
    root.innerHTML = '<div class="modal-backdrop">' + modalStack[modalStack.length - 1] + '</div>';
  }

  function confirmDialog(title, message, onConfirm) {
    openModal(
      '<div class="modal" style="width:440px"><div class="modal-head"><h3>' +
        esc(title) +
        '</h3><span class="spacer"></span>' +
        '<button class="icon-btn" data-action="close-modal">✕</button></div>' +
        '<div class="modal-body"><p class="small" style="color:var(--text-2);line-height:1.7">' +
        esc(message) +
        '</p></div><div class="modal-foot">' +
        '<button class="btn" data-action="close-modal">取消</button>' +
        '<button class="btn btn-primary" data-action="confirm-ok">确认</button></div></div>'
    );
    window.__pendingConfirm = onConfirm;
  }

  function showError(error) {
    toast(error && error.message ? error.message : String(error), { type: 'error' });
  }

  /* ------------------------------------------------------------- 事件 */

  document.addEventListener('click', function (event) {
    var actionEl = event.target.closest('[data-action]');
    if (!actionEl) {
      if (event.target.classList && event.target.classList.contains('modal-backdrop')) closeModal();
      if (event.target.id === 'detail-drawer-overlay') closeEventDrawer();
      var rowEl = event.target.closest('tr.event-row[data-event-idx]');
      if (rowEl && !event.target.closest('button, a, input, select, .col-check')) {
        var idx = Number(rowEl.dataset.eventIdx);
        if (!isNaN(idx) && state.events[idx]) {
          openEventDrawer(state.events[idx]);
        }
      }
      return;
    }
    var action = actionEl.dataset.action;

    switch (action) {
      case 'close-modal':
        closeModal();
        break;
      case 'confirm-ok': {
        var callback = window.__pendingConfirm;
        window.__pendingConfirm = null;
        closeModal();
        if (callback) callback();
        break;
      }
      case 'open-overview-drawer': {
        var ovIdx = Number(actionEl.dataset.overviewIdx);
        if (!isNaN(ovIdx) && state.overviewEvents && state.overviewEvents[ovIdx]) {
          openEventDrawer(state.overviewEvents[ovIdx]);
        }
        break;
      }
      case 'drill-events': {
        state.filters = {
          user: actionEl.dataset.user || '',
          category: actionEl.dataset.category || '',
          severity: actionEl.dataset.severity || '',
          q: actionEl.dataset.q || ''
        };
        state.page = 0;
        location.hash = '#/events';
        break;
      }
      case 'drill-agents': {
        location.hash = '#/agents';
        break;
      }
      case 'filter-user':
        state.filters.user = actionEl.dataset.user || '';
        state.page = 0;
        location.hash = '#/events';
        break;
      case 'reset-filters':
        state.filters = { user: '', category: '', severity: '', q: '' };
        state.page = 0;
        loadEvents().catch(showError);
        break;
      case 'page-prev':
        if (state.page > 0) {
          state.page -= 1;
          loadEvents().catch(showError);
        }
        break;
      case 'page-next':
        if ((state.page + 1) * state.pageSize < state.eventsTotal) {
          state.page += 1;
          loadEvents().catch(showError);
        }
        break;
      case 'add-rule':
        ruleEditor(null, null);
        break;
      case 'edit-rule': {
        var index = Number(actionEl.dataset.index);
        var list = currentRulesConfig().custom;
        ruleEditor(list[index], index);
        break;
      }
      case 'delete-rule': {
        var delIndex = Number(actionEl.dataset.index);
        var current = currentRulesConfig();
        var target = current.custom[delIndex];
        if (!target) break;
        confirmDialog('删除规则？', '将从下发规则中移除「' + target.name + '」，发布后客户端不再检测该项。', function () {
          current.custom.splice(delIndex, 1);
          publishRules(current, '删除规则 ' + target.id);
        });
        break;
      }
      case 'save-rule': {
        var rule = readRuleForm();
        if (!rule.id || !rule.name || !rule.pattern) {
          toast('规则 ID、名称、正则均不能为空', { type: 'error' });
          break;
        }
        var config = currentRulesConfig();
        var editIndex = actionEl.dataset.index;
        if (editIndex === '') {
          if (config.custom.some(function (item) {
            return item.id === rule.id;
          })) {
            toast('规则 ID 已存在', { type: 'error' });
            break;
          }
          config.custom.push(rule);
        } else {
          config.custom[Number(editIndex)] = rule;
        }
        closeModal();
        publishRules(config, '保存规则 ' + rule.id);
        break;
      }
      case 'export-csv':
      case 'export-html': {
        var fmt = action === 'export-html' ? 'html' : 'csv';
        var qParams = ['format=' + fmt];
        if (state.filters.user) qParams.push('user=' + encodeURIComponent(state.filters.user));
        if (state.filters.category) qParams.push('category=' + encodeURIComponent(state.filters.category));
        if (state.filters.severity) qParams.push('severity=' + encodeURIComponent(state.filters.severity));
        if (state.filters.q) qParams.push('q=' + encodeURIComponent(state.filters.q));
        var link = document.createElement('a');
        link.href = '/api/events/export?' + qParams.join('&');
        link.download = '';
        document.body.appendChild(link);
        link.click();
        link.remove();
        break;
      }
      case 'encrypt-event-file': {
        var evId = Number(actionEl.dataset.id);
        var filePath = actionEl.dataset.path || '';
        confirmDialog(
          '加密客户端敏感文件？',
          '确定向该终端下发 AES-256-GCM 加密指令，加密本地文件「' + filePath + '」吗？加密后仅可由服务端下发解密还原。',
          function () {
            api('/api/events/encrypt-file', { method: 'POST', body: { event_id: evId } })
              .then(function () {
                toast('已下发加密指令，客户端将在数秒内执行');
                setTimeout(function () {
                  if (state.route === 'events') loadEvents().catch(function () {});
                }, 8000);
              })
              .catch(showError);
          }
        );
        break;
      }
      case 'decrypt-event-file': {
        var evId = Number(actionEl.dataset.id);
        var filePath = actionEl.dataset.path || '';
        confirmDialog(
          '解密还原客户端文件？',
          '确定由服务端下发托管密钥，将该终端上的加密文件「' + filePath + '.dsenc」解密还原为原文件吗？',
          function () {
            api('/api/events/decrypt-file', { method: 'POST', body: { event_id: evId } })
              .then(function () {
                toast('已下发解密还原指令，客户端将在数秒内执行');
                setTimeout(function () {
                  if (state.route === 'events') loadEvents().catch(function () {});
                }, 8000);
              })
              .catch(showError);
          }
        );
        break;
      }
      case 'delete-event-file': {
        var evId = Number(actionEl.dataset.id);
        var filePath = actionEl.dataset.path || '';
        confirmDialog(
          '删除客户端敏感文件？',
          '确定向该终端下发删除指令，永久删除本地文件「' + filePath + '」吗？此操作不可恢复。',
          function () {
            api('/api/events/delete-file', { method: 'POST', body: { event_id: evId } })
              .then(function () {
                toast('已下发删除指令，客户端将在数秒内执行');
                setTimeout(function () {
                  if (state.route === 'events') loadEvents().catch(function () {});
                }, 8000);
              })
              .catch(showError);
          }
        );
        break;
      }
      case 'delete-event-log': {
        var delIdx = Number(actionEl.dataset.eventIdx);
        var target = !isNaN(delIdx) ? state.events[delIdx] : null;
        if (!target) break;
        var hitCount = Number(target.hit_count) || 1;
        confirmModal(
          '确认删除告警日志',
          '确定删除文件「' +
            (target.file_name || target.path || '未知') +
            '」对应的 ' +
            hitCount +
            ' 条服务端告警日志记录吗？此操作仅删除服务端日志，不会删除终端本地文件。',
          '删除日志',
          true,
          function () {
            api('/api/events/delete', {
              method: 'POST',
              body: {
                items: [{ agent_id: target.agent_id, path: target.path || '' }]
              }
            })
              .then(function (resp) {
                toast('已删除 ' + ((resp && resp.deleted) || 0) + ' 条告警日志');
                return loadEvents();
              })
              .catch(showError);
          }
        );
        break;
      }
      case 'delete-selected-events': {
        var selectedItems = Object.keys(state.selectedEvents)
          .filter(function (k) {
            return !!state.selectedEvents[k];
          })
          .map(function (k) {
            return state.events[Number(k)];
          })
          .filter(Boolean);
        if (!selectedItems.length) break;
        confirmModal(
          '确认批量删除告警日志',
          '确定删除已选中的 ' +
            selectedItems.length +
            ' 个文件的全部服务端告警日志记录吗？此操作仅删除服务端日志，不会删除终端本地文件。',
          '批量删除',
          true,
          function () {
            api('/api/events/delete', {
              method: 'POST',
              body: {
                items: selectedItems.map(function (item) {
                  return { agent_id: item.agent_id, path: item.path || '' };
                })
              }
            })
              .then(function (resp) {
                toast('已批量删除 ' + ((resp && resp.deleted) || 0) + ' 条告警日志');
                return loadEvents();
              })
              .catch(showError);
          }
        );
        break;
      }
      case 'test-webhook':
        api('/api/webhook/test', { method: 'POST', body: {} })
          .then(function () {
            toast('测试告警已发送');
          })
          .catch(showError);
        break;
      case 'save-retention': {
        var retInput = $('#retention-days-input');
        var rawDays = retInput ? Number(String(retInput.value).trim()) : NaN;
        if (isNaN(rawDays) || rawDays < 0 || rawDays > 3650 || Math.floor(rawDays) !== rawDays) {
          toast('保留天数需为 0–3650 的整数', { type: 'error' });
          break;
        }
        var retBtn = actionEl;
        retBtn.disabled = true;
        api('/api/retention', { method: 'POST', body: { event_days: rawDays } })
          .then(function (resp) {
            if (state.config && resp) {
              state.config.retention_days = resp.retention_days;
            }
            var hint = $('#retention-save-hint');
            if (hint) {
              hint.textContent = '✓ 已保存并热生效（' + resp.retention_days + ' 天）';
              hint.style.color = 'var(--success)';
            }
            toast('告警日志保留时间已更新为 ' + resp.retention_days + ' 天');
          })
          .catch(showError)
          .finally(function () {
            retBtn.disabled = false;
          });
        break;
      }
      case 'save-syslog-forward': {
        var sfBtn = actionEl;
        var sfStatus = $('#sf-save-status');
        var payload = {
          enabled: $('#sf-enabled') ? $('#sf-enabled').value === '1' : false,
          protocol: $('#sf-protocol') ? $('#sf-protocol').value : 'udp',
          server: $('#sf-server') ? $('#sf-server').value.trim() : '',
          min_severity: $('#sf-min-sev') ? $('#sf-min-sev').value : 'medium',
          include_snippet: $('#sf-snippet') ? $('#sf-snippet').checked : true
        };
        sfBtn.disabled = true;
        sfBtn.textContent = '保存中…';
        if (sfStatus) sfStatus.textContent = '';
        api('/api/syslog-forward', { method: 'POST', body: payload })
          .then(function (resp) {
            if (state.config && resp && resp.syslog_forward) {
              state.config.syslog_forward = resp.syslog_forward;
            }
            var nextTip = $('#sf-save-status');
            if (nextTip) nextTip.textContent = '✓ 已保存并热生效';
            toast('Syslog 转发配置已保存并立即生效');
          })
          .catch(showError)
          .finally(function () {
            sfBtn.disabled = false;
            sfBtn.textContent = '保存配置';
          });
        break;
      }
      case 'test-syslog-forward':
        api('/api/syslog-forward/test', { method: 'POST', body: {} })
          .then(function () {
            toast('Syslog 测试报文已发送');
          })
          .catch(showError);
        break;
      case 'save-policy': {
        var btn = actionEl;
        var statusEl = $('#policy-save-status');
        btn.disabled = true;
        btn.textContent = '保存中…';
        if (statusEl) statusEl.textContent = '';
        publishRules(currentRulesConfig(), '更新客户端扫描策略与白名单', currentPolicyConfig())
          .then(function () {
            var nextStatus = $('#policy-save-status');
            if (nextStatus) {
              nextStatus.textContent = '✓ 已保存并发布';
              nextStatus.style.color = 'var(--success)';
            }
          })
          .finally(function () {
            btn.disabled = false;
            btn.textContent = '保存并发布策略';
          });
        break;
      }
      case 'add-admin':
      case 'edit-admin-pwd': {
        var presetUser = action === 'edit-admin-pwd' ? (actionEl.dataset.username || '') : '';
        openModal(
          '<div class="modal" style="width:440px"><div class="modal-head"><h3>' +
            (presetUser ? '修改管理员密码' : '新增管理员账号') +
            '</h3><span class="spacer"></span><button class="icon-btn" data-action="close-modal">✕</button></div>' +
            '<div class="modal-body" style="display:grid;gap:12px">' +
            '<label class="field"><span>用户名</span><input class="input" id="admin-user-input" value="' +
            esc(presetUser) +
            '"' +
            (presetUser ? ' readonly' : ' placeholder="例如 ops"') +
            '></label>' +
            '<label class="field"><span>登录密码（至少 4 位）</span><input class="input" type="password" id="admin-pwd-input" placeholder="请输入新密码"></label>' +
            '</div><div class="modal-foot"><button class="btn btn-sm" data-action="close-modal">取消</button>' +
            '<button class="btn btn-sm btn-primary" data-action="submit-admin">保存</button></div></div>'
        );
        break;
      }
      case 'submit-admin': {
        var u = (($('#admin-user-input') || {}).value || '').trim();
        var p = ($('#admin-pwd-input') || {}).value || '';
        api('/api/admins', { method: 'POST', body: { username: u, password: p } })
          .then(function () {
            closeModal();
            toast('管理员账号「' + u + '」已保存');
            return loadSettings();
          })
          .catch(showError);
        break;
      }
      case 'delete-admin': {
        var delUser = actionEl.dataset.username || '';
        confirmDialog('删除管理员账号？', '确定删除管理员「' + delUser + '」吗？', function () {
          api('/api/admins?username=' + encodeURIComponent(delUser), { method: 'DELETE' })
            .then(function () {
              toast('已删除管理员「' + delUser + '」');
              return loadSettings();
            })
            .catch(showError);
        });
        break;
      }
      case 'copy-text': {
        copyText(actionEl.dataset.copy || '');
        break;
      }
      case 'open-event-drawer': {
        var evIdx = Number(actionEl.dataset.eventIdx);
        if (!isNaN(evIdx) && state.events[evIdx]) {
          openEventDrawer(state.events[evIdx]);
        }
        break;
      }
      case 'close-drawer': {
        closeEventDrawer();
        break;
      }
      case 'drawer-load-more': {
        drawerState.shownLimit += 50;
        renderDrawerHitsBody();
        break;
      }
      case 'whitelist-event': {
        var evPath = actionEl.dataset.path || '';
        var evVal = actionEl.dataset.value || '';
        openModal(
          '<div class="modal" style="width:500px"><div class="modal-head"><h3>加入白名单</h3><span class="spacer"></span>' +
            '<button class="icon-btn" data-action="close-modal">✕</button></div>' +
            '<div class="modal-body" style="display:grid;gap:12px">' +
            '<p class="small muted">加入白名单并发布后，客户端同步即不再扫描或上报对应误报内容。</p>' +
            '<label class="field"><span>白名单类型</span><select class="select" id="wl-kind">' +
            (evVal ? '<option value="value">按命中内容过滤</option>' : '') +
            (evPath ? '<option value="glob">按文件路径过滤</option>' : '') +
            '</select></label>' +
            '<label class="field"><span>匹配值 / 路径规则</span><input class="input" id="wl-value" value="' +
            esc(evVal || evPath) +
            '" data-ev-path="' +
            esc(evPath) +
            '" data-ev-val="' +
            esc(evVal) +
            '"></label>' +
            '</div><div class="modal-foot"><button class="btn" data-action="close-modal">取消</button>' +
            '<button class="btn btn-primary" data-action="submit-whitelist">加入并发布</button></div></div>'
        );
        var kindSel = $('#wl-kind');
        var valInput = $('#wl-value');
        if (kindSel && valInput) {
          kindSel.addEventListener('change', function () {
            valInput.value =
              kindSel.value === 'glob' ? valInput.dataset.evPath || '' : valInput.dataset.evVal || '';
          });
        }
        break;
      }
      case 'submit-whitelist': {
        var wlKind = ($('#wl-kind') || {}).value || 'value';
        var wlValue = (($('#wl-value') || {}).value || '').trim();
        if (!wlValue) {
          toast('白名单内容不能为空', { type: 'error' });
          break;
        }
        api('/api/whitelist', { method: 'POST', body: { kind: wlKind, value: wlValue } })
          .then(function (res) {
            closeModal();
            state.rules = null;
            toast('已加入白名单并发布 v' + res.revision);
            if (state.route === 'rules') return loadRules();
          })
          .catch(showError);
        break;
      }
      case 'publish-rules':
        publishRules(currentRulesConfig(), '手动发布');
        break;
      case 'rollback': {
        var revision = Number(actionEl.dataset.revision);
        confirmDialog('回滚规则？', '将把 v' + revision + ' 的内容作为新版本发布，客户端随后同步。', function () {
          api('/api/rules/rollback', { method: 'POST', body: { revision: revision } })
            .then(function (result) {
              toast('已回滚，新版本 v' + result.revision);
              return loadRules();
            })
            .catch(showError);
        });
        break;
      }
      case 'approve-agent': {
        var apId = actionEl.dataset.agent;
        var apHost = actionEl.dataset.host;
        api('/api/agents/approve', { method: 'POST', body: { agent_id: apId } })
          .then(function () {
            toast('已绑定终端「' + apHost + '」');
            return loadAgents();
          })
          .catch(showError);
        break;
      }
      case 'reject-agent': {
        var rejId = actionEl.dataset.agent;
        var rejHost = actionEl.dataset.host;
        confirmDialog('拒绝绑定？', '将拒绝「' + rejHost + '」的上线绑定请求。', function () {
          api('/api/agents/reject', { method: 'POST', body: { agent_id: rejId } })
            .then(function () {
              toast('已拒绝绑定「' + rejHost + '」');
              return loadAgents();
            })
            .catch(showError);
        });
        break;
      }
      case 'approve-all-pending': {
        var pendingIds = state.agents
          .filter(function (a) {
            return a.auth_status === 'pending';
          })
          .map(function (a) {
            return a.id;
          });
        if (!pendingIds.length) break;
        confirmDialog(
          '批量确认绑定？',
          '确定将全部 ' + pendingIds.length + ' 台待绑定终端一键确认绑定吗？',
          function () {
            api('/api/agents/approve', { method: 'POST', body: { ids: pendingIds } })
              .then(function (resp) {
                toast('已批量绑定 ' + ((resp && resp.updated) || pendingIds.length) + ' 台终端');
                return loadAgents();
              })
              .catch(showError);
          }
        );
        break;
      }
      case 'stop-agent': {
        var stopId = actionEl.dataset.agent;
        var stopHost = actionEl.dataset.host;
        confirmDialog(
          '停止客户端？',
          '将通知「' + stopHost + '」停止当前守护进程运行（下次开机仍会自启）。',
          function () {
            api('/api/agents/stop', { method: 'POST', body: { agent_id: stopId } })
              .then(function () {
                toast('已下发停止指令，终端将在数秒内响应');
              })
              .catch(showError);
          }
        );
        break;
      }
      case 'uninstall-agent': {
        var unId = actionEl.dataset.agent;
        var unHost = actionEl.dataset.host;
        confirmDialog(
          '卸载客户端？',
          '将通知「' + unHost + '」移除开机自启、清理本地配置与台账并退出进程。',
          function () {
            api('/api/agents/uninstall', { method: 'POST', body: { agent_id: unId } })
              .then(function () {
                toast('已下发卸载指令，终端将在数秒内清理并退出');
              })
              .catch(showError);
          }
        );
        break;
      }
      case 'delete-agent': {
        var agentId = actionEl.dataset.agent;
        var host = actionEl.dataset.host;
        confirmDialog('移除终端？', '将删除「' + host + '」及其全部告警记录。', function () {
          api('/api/agents?id=' + encodeURIComponent(agentId), { method: 'DELETE' })
            .then(function () {
              toast('已移除');
              return loadAgents();
            })
            .catch(showError);
        });
        break;
      }
      case 'purge':
        confirmDialog('清理过期告警？', '按配置的保留天数删除历史告警，操作不可恢复。', function () {
          api('/api/purge', { method: 'POST', body: {} })
            .then(function (result) {
              toast('已清理 ' + result.removed + ' 条');
              return loadSettings();
            })
            .catch(showError);
        });
        break;
      default:
        break;
    }
  });

  /* 内置规则开关：勾选状态即 enabled，取反写入 disabled 列表后立即发布。 */
  document.addEventListener('change', function (event) {
    var toggle = event.target.closest('[data-builtin]');
    if (!toggle) return;
    var id = toggle.dataset.builtin;
    var config = currentRulesConfig();
    var index = config.disabled.indexOf(id);
    if (toggle.checked) {
      if (index >= 0) config.disabled.splice(index, 1);
    } else if (index < 0) {
      config.disabled.push(id);
    }
    publishRules(config, (toggle.checked ? '启用 ' : '停用 ') + id);
  });

  /* ------------------------------------------------------------- 启动 */

  function boot() {
    renderRoute();
    if (overviewTimer) clearInterval(overviewTimer);
    overviewTimer = setInterval(function () {
      if (state.route === 'overview') {
        loadOverview().catch(function () {});
      }
    }, 30000);
  }

  api('/api/me')
    .then(function (me) {
      state.me = me;
      setHeaderIdentity(me && me.actor, me && me.version);
      showApp();
      boot();
    })
    .catch(function () {
      showLogin();
    });

  /* 菜单折叠 */
  var navToggle = $('#nav-toggle');
  var appView = $('#app-view');
  if (navToggle && appView) {
    navToggle.addEventListener('click', function () {
      appView.classList.toggle('nav-collapsed');
    });
  }

  /* 顶栏搜索：回车跳到告警明细并带关键词 */
  var headerSearch = $('#header-search');
  if (headerSearch) {
    headerSearch.addEventListener('keydown', function (e) {
      if (e.key === 'Enter') {
        var keyword = headerSearch.value.trim();
        state.filters.q = keyword;
        state.page = 0;
        location.hash = '#/events';
      }
    });
  }

  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape') {
      closeEventDrawer();
    }
  });
})();
