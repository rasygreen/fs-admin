(() => {
  const state = {
    token: localStorage.getItem("fs_admin_token") || "",
    activeTab: "overview",
    overview: null,
    users: [],
    gateways: [],
    interconnect: null,
    currentConfigPath: "",
    autoTimer: null,
    editingUser: false,
    editingGateway: false,
    editingFed: false,
  };

  const $ = (id) => document.getElementById(id);

  function escapeHtml(s) {
    return String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function toast(msg, type = "info") {
    const el = document.createElement("div");
    el.className = `toast ${type}`;
    el.textContent = msg;
    $("toastArea").appendChild(el);
    setTimeout(() => el.remove(), 4200);
  }

  function openLoginModal(errMsg = "") {
    stopAutoRefresh();
    $("tokenModal").classList.remove("hidden");
    const errEl = $("tokenError");
    if (errMsg) {
      errEl.textContent = errMsg;
      errEl.classList.remove("hidden");
    } else {
      errEl.textContent = "";
      errEl.classList.add("hidden");
    }
    setTimeout(() => $("tokenInput").focus(), 0);
  }

  async function api(path, opts = {}) {
    const headers = Object.assign({ "Content-Type": "application/json" }, opts.headers || {});
    if (state.token) {
      headers["X-Admin-Token"] = state.token;
    }
    const resp = await fetch(path, { ...opts, headers });
    let data = null;
    try {
      data = await resp.json();
    } catch {
      data = {};
    }
    if (resp.status === 401) {
      openLoginModal(data?.error || "请输入管理密码");
      throw new Error(data?.error || "需要有效的管理密码");
    }
    if (resp.status === 429) {
      const msg = data?.retry_after
        ? `输错次数过多，请在 ${data.retry_after} 秒后重试`
        : (data?.error || "请求过于频繁，请稍后重试");
      if (!$("tokenModal").classList.contains("hidden")) {
        openLoginModal(msg);
      }
      throw new Error(msg);
    }
    if (!resp.ok) {
      throw new Error(data?.error || `HTTP ${resp.status}`);
    }
    return data;
  }

  function fmtBytes(n) {
    if (!n && n !== 0) return "-";
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / 1024 / 1024).toFixed(2)} MB`;
  }

  function fmtSecs(sec) {
    sec = Number(sec || 0);
    if (!sec) return "-";
    const m = Math.floor(sec / 60);
    const s = sec % 60;
    return `${m}m ${s}s`;
  }

  function switchTab(name) {
    state.activeTab = name;
    document.querySelectorAll(".tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${name}`));
    if (name === "overview") loadOverview();
    if (name === "users") loadUsers();
    if (name === "gateways") loadGateways();
    if (name === "configs") loadConfigList();
    if (name === "logs") loadLogs();
  }

  // --- Overview ---
  async function loadOverview() {
    try {
      const data = await api("/api/overview");
      state.overview = data;

      $("headerMeta").textContent = `监听: ${data.listen_addr} · 仅限内网 IPv4`;
      $("btnLogout").classList.toggle("hidden", !data.auth_enabled);
      $("lastUpdated").textContent = `更新于 ${new Date(data.server_time).toLocaleTimeString()}`;

      const st = data.status || {};
      $("kpiUptime").textContent = st.uptime ? st.uptime.replace(/,\s*\d+\s*milliseconds.*/i, "") : "-";
      $("kpiVersion").textContent = st.version || "-";

      const regs = data.registrations || [];
      $("kpiRegs").textContent = String(regs.length);
      $("kpiDomain").textContent = `默认域: ${data.default_domain || "-"}`;
      $("regCountLabel").textContent = `${regs.length} 台`;

      const chs = data.channels || [];
      $("kpiChannels").textContent = String(chs.length);
      $("kpiSessions").textContent = st.sessions_since_start || st.peak_sessions || "-";

      const tls = data.tls || {};
      if (tls.error) {
        $("kpiTlsDays").textContent = "异常";
        $("kpiTlsSub").textContent = tls.error;
      } else {
        $("kpiTlsDays").textContent = `${tls.days_left} 天`;
        $("kpiTlsSub").textContent = `${tls.subject || ""} · 到期 ${tls.not_after ? tls.not_after.slice(0, 10) : "-"}`;
      }

      // Warnings
      const warns = data.warnings || [];
      if (warns.length > 0) {
        $("warningBanner").classList.remove("hidden");
        $("warningBanner").textContent = warns.join(" | ");
      } else {
        $("warningBanner").classList.add("hidden");
      }

      // Services
      const svcs = data.services || [];
      $("servicesBar").innerHTML = svcs.map((s) => {
        const ok = s.active_state === "active";
        return `<div class="service-pill">
          <span class="dot ${ok ? "ok" : "bad"}"></span>
          <strong>${escapeHtml(s.name)}</strong>
          <span class="muted">${escapeHtml(s.active_state)}/${escapeHtml(s.sub_state)}</span>
        </div>`;
      }).join("");

      // Profiles
      const profiles = data.profiles || [];
      $("profilesBody").innerHTML = profiles.length === 0
        ? `<tr><td colspan="4" class="empty">无 SIP Profile 数据</td></tr>`
        : profiles.map((p) => {
          const ok = String(p.state).toUpperCase().includes("RUNNING");
          return `<tr>
            <td class="mono"><strong>${escapeHtml(p.name)}</strong></td>
            <td class="mono">${escapeHtml(p.data)}</td>
            <td><span class="badge ${ok ? "badge-ok" : "badge-warn"}">${escapeHtml(p.state)}</span></td>
            <td class="right">
              <button class="btn btn-sm btn-secondary" data-rescan="${escapeHtml(p.name)}">rescan</button>
            </td>
          </tr>`;
        }).join("");

      // Registrations
      $("regsBody").innerHTML = regs.length === 0
        ? `<tr><td colspan="8" class="empty">暂无在线终端</td></tr>`
        : regs.map((r) => {
          const pingOk = String(r.ping_status).toLowerCase() === "reachable";
          const pingTxt = r.ping_time ? `${escapeHtml(r.ping_time)} ms` : escapeHtml(r.ping_status || "-");
          return `<tr>
            <td class="mono">${escapeHtml(r.profile)}</td>
            <td class="mono"><strong>${escapeHtml(r.user)}</strong></td>
            <td>${escapeHtml(r.agent || "-")}</td>
            <td class="mono">${escapeHtml(r.ip)}:${escapeHtml(r.port)}</td>
            <td class="mono">${r.p2pmux_port ? escapeHtml(r.p2pmux_port) : "-"}</td>
            <td><span class="badge ${pingOk ? "badge-ok" : "badge-neutral"}">${pingTxt}</span></td>
            <td>${fmtSecs(r.exp_secs)}</td>
            <td class="right">
              <button class="btn btn-sm btn-danger" data-flush-profile="${escapeHtml(r.profile)}" data-flush-user="${escapeHtml(r.user)}">踢下线</button>
            </td>
          </tr>`;
        }).join("");

      // Channels
      $("channelsBody").innerHTML = chs.length === 0
        ? `<tr><td colspan="7" class="empty">当前无活跃通话</td></tr>`
        : chs.map((c) => `<tr>
            <td>${escapeHtml(c.direction)}</td>
            <td class="mono">${escapeHtml(c.cid_name)} &lt;${escapeHtml(c.cid_num)}&gt;</td>
            <td class="mono">${escapeHtml(c.dest)}</td>
            <td><span class="badge badge-ok">${escapeHtml(c.callstate || c.state)}</span></td>
            <td class="mono">${escapeHtml(c.read_codec || "-")} / ${escapeHtml(c.write_codec || "-")}</td>
            <td>${escapeHtml(c.created)}</td>
            <td class="right">
              <button class="btn btn-sm btn-danger" data-hangup="${escapeHtml(c.uuid)}">挂断</button>
            </td>
          </tr>`).join("");

      if (state.activeTab === "users") renderUsers();
    } catch (e) {
      toast(`获取状态失败: ${e.message}`, "err");
    }
  }

  // --- Users ---
  async function loadUsers() {
    try {
      const data = await api("/api/users");
      state.users = data.users || [];
      renderUsers();
    } catch (e) {
      toast(`加载分机列表失败: ${e.message}`, "err");
    }
  }

  function renderUsers() {
    const q = ($("userSearch").value || "").trim().toLowerCase();
    const onlineSet = new Set();
    for (const r of state.overview?.registrations || []) {
      const id = String(r.user || "").split("@")[0];
      if (id) onlineSet.add(id);
    }
    const rows = state.users.filter((u) => {
      if (!q) return true;
      return `${u.id} ${u.caller_id_name} ${u.user_context}`.toLowerCase().includes(q);
    });
    $("usersBody").innerHTML = rows.length === 0
      ? `<tr><td colspan="7" class="empty">未找到分机记录</td></tr>`
      : rows.map((u) => {
        const online = onlineSet.has(u.id);
        const sipBadge = u.auth_type === "a1-hash"
          ? '<span class="badge badge-ok">a1-hash</span>'
          : (u.auth_type === "plaintext" ? '<span class="badge badge-warn">明文(待升级)</span>' : '<span class="badge badge-neutral">未设</span>');
        const authBadge = u.auth_disabled
          ? '<span class="badge badge-err">已停用</span>'
          : (u.auth_enabled
            ? `<span class="badge badge-ok">已启用${u.totp_enabled ? " · 2FA" : ""}</span>`
            : '<span class="badge badge-neutral">未设置</span>');
        return `<tr>
          <td class="mono"><strong>${escapeHtml(u.id)}</strong></td>
          <td><span class="badge ${online ? "badge-ok" : "badge-neutral"}">${online ? "在线" : "离线"}</span></td>
          <td>${escapeHtml(u.caller_id_name || "-")}</td>
          <td class="mono">${escapeHtml(u.user_context || "default")}</td>
          <td>${sipBadge}</td>
          <td>${authBadge}</td>
          <td class="right">
            <button class="btn btn-sm btn-secondary" data-pa-user="${escapeHtml(u.id)}">登录/2FA</button>
            <button class="btn btn-sm btn-secondary" data-edit-user="${escapeHtml(u.id)}">编辑</button>
            <button class="btn btn-sm btn-danger" data-del-user="${escapeHtml(u.id)}">删除</button>
          </td>
        </tr>`;
      }).join("");
  }

  function openUserModal(user = null) {
    state.editingUser = !!user;
    $("userModalTitle").textContent = user ? `编辑分机: ${user.id}` : "新增分机";
    $("uId").value = user ? user.id : "";
    $("uId").readOnly = !!user;
    $("uPass").value = "";
    $("uPass").required = !user;
    $("uPassHint").textContent = user ? "(留空保持原密码)" : "(必填)";
    $("uCidName").value = user ? user.caller_id_name : "";
    $("uCidNum").value = user ? user.caller_id_number : "";
    $("uCtx").value = user ? (user.user_context || "default") : "default";
    $("uAccount").value = user ? user.accountcode : "";
    $("uToll").value = user ? user.toll_allow : "domestic,international,local";
    $("uVm").checked = user ? !!user.vm_enabled : false;
    $("uFlush").checked = !!user;
    $("userModal").classList.remove("hidden");
  }

  function generateStrongPassword(len = 20) {
    const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789_-";
    const arr = new Uint32Array(len);
    crypto.getRandomValues(arr);
    return Array.from(arr, (n) => chars[n % chars.length]).join("");
  }

  // --- Gateways & Federation Interconnect ---
  async function loadGateways() {
    try {
      const data = await api("/api/interconnect");
      state.interconnect = data;
      state.gateways = data.gateways || [];
      const cfg = data.config || {};
      const hooks = data.hooks || {};

      $("icLocalDomain").value = cfg.local_domain || "";
      $("icLocalExtRegex").value = cfg.local_ext_regex || "^(1\\d{3})$";
      $("icEffectiveDomain").textContent = `当前生效域名: ${data.effective_domain || "未检测到（请手动填写）"}`;

      const pill = (ok, label) => `<div class="service-pill"><span class="dot ${ok ? "ok" : ""}"></span><span>${escapeHtml(label)}</span></div>`;
      $("hookStatusBar").innerHTML = [
        pill(!!hooks.default_outbound_hook, "default.xml 出站Hook"),
        pill(!!hooks.public_include_hook, "public.xml Include"),
        pill(!!(hooks.profile_gateway_hooks && hooks.profile_gateway_hooks["internal"]), "internal <gateways>"),
        pill(!!(hooks.profile_gateway_hooks && hooks.profile_gateway_hooks["internal-ipv6"]), "internal-ipv6 <gateways>"),
      ].join("");

      const routeMap = new Map();
      for (const rt of cfg.gateway_routes || []) {
        routeMap.set(rt.gateway_name, rt);
      }

      $("gatewaysBody").innerHTML = state.gateways.length === 0
        ? `<tr><td colspan="8" class="empty">暂无跨服网关配置</td></tr>`
        : state.gateways.map((g) => {
          const st = g.live_state || "未加载";
          const ok = String(st).toUpperCase().includes("REGED");
          const rt = routeMap.get(g.name);
          const routeBadge = rt && rt.enabled
            ? `<span class="badge badge-ok">已联动${rt.p2p_mux ? " · P2PMux" : ""}</span>`
            : `<span class="badge badge-neutral">仅网关</span>`;
          return `<tr>
            <td class="mono">${escapeHtml(g.profile)}</td>
            <td class="mono"><strong>${escapeHtml(g.name)}</strong></td>
            <td class="mono">${escapeHtml(g.realm)}${g.proxy && g.proxy !== g.realm ? `<br><span class="muted">proxy: ${escapeHtml(g.proxy)}</span>` : ""}</td>
            <td class="mono">${escapeHtml(g.username || "-")}</td>
            <td class="mono">${escapeHtml(g.register_transport || "tls")}</td>
            <td><span class="badge ${ok ? "badge-ok" : "badge-neutral"}">${escapeHtml(st)}</span></td>
            <td>${routeBadge}</td>
            <td class="right">
              <button class="btn btn-sm btn-secondary" data-edit-gw="${escapeHtml(g.profile)}::${escapeHtml(g.name)}">编辑</button>
              <button class="btn btn-sm btn-danger" data-del-gw="${escapeHtml(g.profile)}::${escapeHtml(g.name)}">删除</button>
            </td>
          </tr>`;
        }).join("");

      const feds = cfg.federation_peers || [];
      $("fedBody").innerHTML = feds.length === 0
        ? `<tr><td colspan="7" class="empty">暂无联邦域名配置</td></tr>`
        : feds.map((f) => {
          const outBadge = (f.enabled && f.allow_outbound) ? '<span class="badge badge-ok">放行</span>' : '<span class="badge badge-neutral">关闭</span>';
          const inBadge = (f.enabled && f.allow_inbound) ? '<span class="badge badge-ok">放行</span>' : '<span class="badge badge-neutral">关闭</span>';
          return `<tr>
            <td class="mono"><strong>${escapeHtml(f.domain)}</strong></td>
            <td class="mono">${escapeHtml(f.outbound_profile || "internal")}</td>
            <td>${outBadge}</td>
            <td>${inBadge}</td>
            <td class="mono">${escapeHtml(f.dest_regex || "^([a-zA-Z0-9_.+-]+)$")}</td>
            <td>${escapeHtml(f.note || "-")}</td>
            <td class="right">
              <button class="btn btn-sm btn-secondary" data-edit-fed="${escapeHtml(f.domain)}">编辑</button>
              <button class="btn btn-sm btn-danger" data-del-fed="${escapeHtml(f.domain)}">删除</button>
            </td>
          </tr>`;
        }).join("");
    } catch (e) {
      toast(`加载跨服互通配置失败: ${e.message}`, "err");
    }
  }

  function openGatewayModal(gw = null) {
    state.editingGateway = !!gw;
    $("gwModalTitle").textContent = gw ? `编辑网关: ${gw.profile}::${gw.name}` : "新增跨服网关";
    $("gProfile").value = gw ? gw.profile : "internal";
    $("gProfile").disabled = !!gw;
    $("gName").value = gw ? gw.name : "";
    $("gName").readOnly = !!gw;
    $("gRealm").value = gw ? gw.realm : "";
    $("gProxy").value = gw ? gw.proxy : "";
    $("gUser").value = gw ? gw.username : "";
    $("gPass").value = "";
    $("gTransport").value = gw ? (gw.register_transport || "tls") : "tls";
    $("gCtx").value = gw ? (gw.context || "from_peer_trunk") : "from_peer_trunk";
    $("gExpire").value = gw ? (gw.expire_seconds || "300") : "300";
    $("gPing").value = gw ? (gw.ping || "30") : "30";
    $("gRegister").checked = gw ? !!gw.register : true;
    $("gCidFrom").checked = gw ? !!gw.caller_id_in_from : true;
    const rt = gw && state.interconnect?.config?.gateway_routes?.find((x) => x.gateway_name === gw.name);
    $("gAutoRoute").checked = gw ? !!rt : true;
    $("gP2PMux").checked = rt ? !!rt.p2p_mux : true;
    $("gwModal").classList.remove("hidden");
  }

  function openFedModal(fed = null) {
    state.editingFed = !!fed;
    $("fedModalTitle").textContent = fed ? `编辑联邦域名: ${fed.domain}` : "新增联邦域名";
    $("fDomain").value = fed ? fed.domain : "";
    $("fDomain").readOnly = !!fed;
    $("fProfile").value = fed ? (fed.outbound_profile || "internal") : "internal";
    $("fDestRegex").value = fed ? (fed.dest_regex || "^([a-zA-Z0-9_.+-]+)$") : "^([a-zA-Z0-9_.+-]+)$";
    $("fNote").value = fed ? (fed.note || "") : "";
    $("fAllowOut").checked = fed ? !!fed.allow_outbound : true;
    $("fAllowIn").checked = fed ? !!fed.allow_inbound : true;
    $("fEnabled").checked = fed ? !!fed.enabled : true;
    $("fedModal").classList.remove("hidden");
  }

  // --- Configs ---
  async function loadConfigList() {
    try {
      const data = await api("/api/configs");
      const files = data.files || [];
      $("configList").innerHTML = files.length === 0
        ? `<div class="muted">未找到可编辑 XML 文件</div>`
        : files.map((f) => `<button class="config-item ${f.path === state.currentConfigPath ? "active" : ""}" data-cfg="${escapeHtml(f.path)}">
            ${escapeHtml(f.path)}
          </button>`).join("");
    } catch (e) {
      toast(`加载配置列表失败: ${e.message}`, "err");
    }
  }

  async function openConfig(path) {
    try {
      const data = await api(`/api/configs/file?path=${encodeURIComponent(path)}`);
      state.currentConfigPath = path;
      $("editorTitle").textContent = path;
      $("editorMeta").textContent = `大小: ${fmtBytes(data.meta.size)} · 修改时间: ${new Date(data.meta.mod_time).toLocaleString()}`;
      $("xmlEditor").value = data.content || "";
      $("btnSaveConfig").disabled = false;
      $("cfgReloadACL").checked = path.endsWith("acl.conf.xml");
      document.querySelectorAll(".config-item").forEach((el) => el.classList.toggle("active", el.dataset.cfg === path));
      await loadBackups(path);
    } catch (e) {
      toast(`读取配置失败: ${e.message}`, "err");
    }
  }

  async function loadBackups(path) {
    try {
      const data = await api(`/api/configs/backups?path=${encodeURIComponent(path)}`);
      const list = data.backups || [];
      $("backupSelect").innerHTML = `<option value="">历史备份 (${list.length})</option>` +
        list.map((b) => `<option value="${escapeHtml(b.name)}">${escapeHtml(new Date(b.mod_time).toLocaleString())} (${fmtBytes(b.size)})</option>`).join("");
      $("btnRestoreBackup").disabled = true;
    } catch {
      $("backupSelect").innerHTML = `<option value="">无备份</option>`;
      $("btnRestoreBackup").disabled = true;
    }
  }

  // --- Logs & CLI ---
  async function loadLogs() {
    try {
      const lines = $("logLines").value;
      const q = $("logQuery").value || "";
      const data = await api(`/api/logs?lines=${encodeURIComponent(lines)}&q=${encodeURIComponent(q)}`);
      $("logMeta").textContent = `${data.path} · ${fmtBytes(data.total_bytes)} · 更新于 ${new Date(data.mod_time).toLocaleString()}${data.truncated ? " (仅扫描末尾 512KB)" : ""}`;
      const rows = data.lines || [];
      $("logBox").innerHTML = rows.length === 0
        ? "无匹配日志行"
        : rows.map((line) => {
          let cls = "";
          if (/\[ERR\]|\[CRIT\]|\[ALERT\]|error/i.test(line)) cls = "log-line-err";
          else if (/\[WARNING\]|\[WARN\]/i.test(line)) cls = "log-line-warn";
          else if (/\[INFO\]|\[NOTICE\]/i.test(line)) cls = "log-line-info";
          return `<div class="${cls}">${escapeHtml(line)}</div>`;
        }).join("");
      $("logBox").scrollTop = $("logBox").scrollHeight;
    } catch (e) {
      toast(`读取日志失败: ${e.message}`, "err");
    }
  }

  async function runCLI(cmd) {
    cmd = String(cmd || "").trim();
    if (!cmd) return;
    $("cliOutput").textContent = `> ${cmd}\n执行中...`;
    try {
      const data = await api("/api/actions/fscli", { method: "POST", body: JSON.stringify({ command: cmd }) });
      $("cliOutput").textContent = `> ${cmd}\n${data.output || "(无输出)"}`;
    } catch (e) {
      $("cliOutput").textContent = `> ${cmd}\n错误: ${e.message}`;
    }
  }

  // --- Event Bindings ---
  document.querySelectorAll(".tab").forEach((b) => {
    b.addEventListener("click", () => switchTab(b.dataset.tab));
  });

  document.querySelectorAll("[data-close]").forEach((btn) => {
    btn.addEventListener("click", () => $(btn.dataset.close).classList.add("hidden"));
  });

  $("btnRefreshNow").addEventListener("click", () => switchTab(state.activeTab));
  $("btnReloadXML").addEventListener("click", async () => {
    try {
      const d = await api("/api/actions/reloadxml", { method: "POST" });
      toast(`reloadxml 完成: ${d.output || "OK"}`, "ok");
    } catch (e) { toast(`reloadxml 失败: ${e.message}`, "err"); }
  });
  $("btnReloadACL").addEventListener("click", async () => {
    try {
      const d = await api("/api/actions/reloadacl", { method: "POST" });
      toast(`reloadacl 完成: ${d.output || "OK"}`, "ok");
    } catch (e) { toast(`reloadacl 失败: ${e.message}`, "err"); }
  });

  $("autoRefreshToggle").addEventListener("change", () => {
    if ($("autoRefreshToggle").checked) startAutoRefresh();
    else stopAutoRefresh();
  });

  // Delegated actions in overview
  $("tab-overview").addEventListener("click", async (e) => {
    const rescan = e.target.closest("[data-rescan]");
    if (rescan) {
      const p = rescan.dataset.rescan;
      try {
        await api("/api/actions/rescan", { method: "POST", body: JSON.stringify({ profile: p }) });
        toast(`已 rescan ${p}`, "ok");
        loadOverview();
      } catch (err) { toast(err.message, "err"); }
      return;
    }
    const flush = e.target.closest("[data-flush-user]");
    if (flush) {
      const p = flush.dataset.flushProfile;
      const u = flush.dataset.flushUser;
      if (!confirm(`确定踢下线 ${u} (${p})？`)) return;
      try {
        await api("/api/actions/flush-reg", { method: "POST", body: JSON.stringify({ profile: p, user_domain: u }) });
        toast(`已踢下线 ${u}`, "ok");
        loadOverview();
      } catch (err) { toast(err.message, "err"); }
      return;
    }
    const hang = e.target.closest("[data-hangup]");
    if (hang) {
      const uuid = hang.dataset.hangup;
      if (!confirm(`确定挂断该通话通道？`)) return;
      try {
        await api("/api/actions/hangup", { method: "POST", body: JSON.stringify({ uuid }) });
        toast(`已挂断通道`, "ok");
        loadOverview();
      } catch (err) { toast(err.message, "err"); }
    }
  });

  // Users
  $("userSearch").addEventListener("input", renderUsers);
  $("btnNewUser").addEventListener("click", () => openUserModal(null));
  $("btnGenPass").addEventListener("click", () => { $("uPass").value = generateStrongPassword(20); });

  $("usersBody").addEventListener("click", async (e) => {
    const paBtn = e.target.closest("[data-pa-user]");
    if (paBtn) {
      const u = state.users.find((x) => x.id === paBtn.dataset.paUser);
      if (u) {
        $("paModalTitle").textContent = `现代认证 / 2FA: ${u.id}`;
        $("paUserId").value = u.id;
        $("paPassword").value = "";
        $("paDisabled").checked = !!u.auth_disabled;
        $("paRotateResult").classList.add("hidden");
        $("paRotateSecret").textContent = "";
        $("portalAuthModal").classList.remove("hidden");
      }
      return;
    }
    const editBtn = e.target.closest("[data-edit-user]");
    if (editBtn) {
      const u = state.users.find((x) => x.id === editBtn.dataset.editUser);
      if (u) openUserModal(u);
      return;
    }
    const delBtn = e.target.closest("[data-del-user]");
    if (delBtn) {
      const id = delBtn.dataset.delUser;
      if (!confirm(`确定删除分机 ${id} 并踢掉其在线注册？(会自动备份 XML)`)) return;
      try {
        await api(`/api/users/${encodeURIComponent(id)}?flush_reg=1`, { method: "DELETE" });
        toast(`已删除分机 ${id} 并执行 reloadxml`, "ok");
        loadUsers();
        loadOverview();
      } catch (err) { toast(err.message, "err"); }
    }
  });

  $("userForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const payload = {
      id: $("uId").value.trim(),
      password: $("uPass").value,
      caller_id_name: $("uCidName").value.trim(),
      caller_id_number: $("uCidNum").value.trim(),
      user_context: $("uCtx").value.trim(),
      accountcode: $("uAccount").value.trim(),
      toll_allow: $("uToll").value.trim(),
      vm_enabled: $("uVm").checked,
      flush_reg: $("uFlush").checked,
    };
    try {
      const res = await api("/api/users", { method: "POST", body: JSON.stringify(payload) });
      $("userModal").classList.add("hidden");
      toast(`分机 ${res.user.id} 已保存并热重载`, "ok");
      loadUsers();
      loadOverview();
    } catch (err) { toast(err.message, "err"); }
  });

  // Portal Auth Modal
  $("portalAuthForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const id = $("paUserId").value;
    try {
      await api(`/api/users/${encodeURIComponent(id)}/portal-auth`, {
        method: "POST",
        body: JSON.stringify({
          password: $("paPassword").value,
          disabled: $("paDisabled").checked,
        }),
      });
      toast(`已更新 ${id} 的现代认证设置`, "ok");
      $("portalAuthModal").classList.add("hidden");
      loadUsers();
    } catch (err) { toast(err.message, "err"); }
  });

  $("btnResetTOTP").addEventListener("click", async () => {
    const id = $("paUserId").value;
    if (!confirm(`确定强制重置分机 ${id} 的 TOTP 两步验证？`)) return;
    try {
      await api(`/api/users/${encodeURIComponent(id)}/reset-totp`, { method: "POST" });
      toast(`已重置 ${id} 的 2FA`, "ok");
      loadUsers();
    } catch (err) { toast(err.message, "err"); }
  });

  $("btnRotateSIP").addEventListener("click", async () => {
    const id = $("paUserId").value;
    if (!confirm(`确定轮换分机 ${id} 的 SIP 密钥（写入 a1-hash 并踢掉旧设备）？`)) return;
    try {
      const res = await api(`/api/users/${encodeURIComponent(id)}/rotate-sip`, { method: "POST" });
      $("paRotateSecret").textContent = res.sip_secret || "";
      $("paRotateResult").classList.remove("hidden");
      toast(`已轮换 ${id} 的 SIP 密钥并刷新`, "ok");
      loadUsers();
      loadOverview();
    } catch (err) { toast(err.message, "err"); }
  });

  // Gateways & Federation Interconnect
  $("icSettingsForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api("/api/interconnect/settings", {
        method: "PUT",
        body: JSON.stringify({
          local_domain: $("icLocalDomain").value.trim(),
          local_ext_regex: $("icLocalExtRegex").value.trim(),
        }),
      });
      toast("跨服设置已保存并同步 XML", "ok");
      loadGateways();
    } catch (err) { toast(err.message, "err"); }
  });

  $("btnNewGateway").addEventListener("click", () => openGatewayModal(null));
  $("gatewaysBody").addEventListener("click", async (e) => {
    const editBtn = e.target.closest("[data-edit-gw]");
    if (editBtn) {
      const [p, n] = editBtn.dataset.editGw.split("::");
      const g = state.gateways.find((x) => x.profile === p && x.name === n);
      if (g) openGatewayModal(g);
      return;
    }
    const delBtn = e.target.closest("[data-del-gw]");
    if (delBtn) {
      const [p, n] = delBtn.dataset.delGw.split("::");
      if (!confirm(`确定删除网关 ${p}::${n} 及其联动路由？(会先执行 killgw 再删除并 rescan)`)) return;
      try {
        await api(`/api/gateways/${encodeURIComponent(p)}/${encodeURIComponent(n)}?remove_route=1`, { method: "DELETE" });
        toast(`已删除网关 ${p}::${n}`, "ok");
        loadGateways();
      } catch (err) { toast(err.message, "err"); }
    }
  });

  $("gwForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const payload = {
      profile: $("gProfile").value,
      name: $("gName").value.trim(),
      realm: $("gRealm").value.trim(),
      proxy: $("gProxy").value.trim(),
      username: $("gUser").value.trim(),
      password: $("gPass").value,
      register_transport: $("gTransport").value,
      context: $("gCtx").value.trim(),
      expire_seconds: $("gExpire").value.trim(),
      ping: $("gPing").value.trim(),
      register: $("gRegister").checked,
      caller_id_in_from: $("gCidFrom").checked,
      auto_route: $("gAutoRoute").checked,
      p2p_mux: $("gP2PMux").checked,
    };
    try {
      const res = await api("/api/gateways", { method: "POST", body: JSON.stringify(payload) });
      $("gwModal").classList.add("hidden");
      toast(`网关 ${res.gateway.profile}::${res.gateway.name} 已保存并 rescan`, "ok");
      loadGateways();
    } catch (err) { toast(err.message, "err"); }
  });

  $("btnNewFederation").addEventListener("click", () => openFedModal(null));
  $("fedBody").addEventListener("click", async (e) => {
    const editBtn = e.target.closest("[data-edit-fed]");
    if (editBtn) {
      const dom = editBtn.dataset.editFed;
      const f = state.interconnect?.config?.federation_peers?.find((x) => x.domain === dom);
      if (f) openFedModal(f);
      return;
    }
    const delBtn = e.target.closest("[data-del-fed]");
    if (delBtn) {
      const dom = delBtn.dataset.delFed;
      if (!confirm(`确定删除联邦域名 ${dom}？`)) return;
      try {
        await api(`/api/interconnect/federation/${encodeURIComponent(dom)}`, { method: "DELETE" });
        toast(`已删除联邦域名 ${dom}`, "ok");
        loadGateways();
      } catch (err) { toast(err.message, "err"); }
    }
  });

  $("fedForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const payload = {
      domain: $("fDomain").value.trim(),
      outbound_profile: $("fProfile").value,
      dest_regex: $("fDestRegex").value.trim(),
      note: $("fNote").value.trim(),
      allow_outbound: $("fAllowOut").checked,
      allow_inbound: $("fAllowIn").checked,
      enabled: $("fEnabled").checked,
    };
    try {
      const res = await api("/api/interconnect/federation", { method: "POST", body: JSON.stringify(payload) });
      $("fedModal").classList.add("hidden");
      toast(`联邦域名 ${res.peer.domain} 已保存并 reloadxml`, "ok");
      loadGateways();
    } catch (err) { toast(err.message, "err"); }
  });

  // Config editor
  $("btnReloadConfigList").addEventListener("click", loadConfigList);
  $("configList").addEventListener("click", (e) => {
    const btn = e.target.closest("[data-cfg]");
    if (btn) openConfig(btn.dataset.cfg);
  });
  $("backupSelect").addEventListener("change", () => {
    $("btnRestoreBackup").disabled = !$("backupSelect").value;
  });
  $("btnSaveConfig").addEventListener("click", async () => {
    if (!state.currentConfigPath) return;
    try {
      await api("/api/configs/file", {
        method: "PUT",
        body: JSON.stringify({
          path: state.currentConfigPath,
          content: $("xmlEditor").value,
          reload_xml: $("cfgReloadXML").checked,
          reload_acl: $("cfgReloadACL").checked,
        }),
      });
      toast(`已保存 ${state.currentConfigPath}`, "ok");
      await loadBackups(state.currentConfigPath);
    } catch (err) { toast(`保存失败: ${err.message}`, "err"); }
  });
  $("btnRestoreBackup").addEventListener("click", async () => {
    const bk = $("backupSelect").value;
    if (!state.currentConfigPath || !bk) return;
    if (!confirm(`确定将 ${state.currentConfigPath} 回滚至备份 ${bk}？`)) return;
    try {
      await api("/api/configs/restore", {
        method: "POST",
        body: JSON.stringify({
          path: state.currentConfigPath,
          backup: bk,
          reload_xml: $("cfgReloadXML").checked,
        }),
      });
      toast(`已回滚并刷新 ${state.currentConfigPath}`, "ok");
      openConfig(state.currentConfigPath);
    } catch (err) { toast(err.message, "err"); }
  });

  // Console & logs
  document.querySelectorAll(".chip[data-cmd]").forEach((c) => {
    c.addEventListener("click", () => {
      $("cliInput").value = c.dataset.cmd;
      runCLI(c.dataset.cmd);
    });
  });
  $("cliForm").addEventListener("submit", (e) => {
    e.preventDefault();
    runCLI($("cliInput").value);
  });
  $("btnSipTraceOn").addEventListener("click", async () => {
    try {
      await api("/api/actions/siptrace", { method: "POST", body: JSON.stringify({ enabled: true }) });
      toast("已开启 SIP Trace", "ok");
    } catch (e) { toast(e.message, "err"); }
  });
  $("btnSipTraceOff").addEventListener("click", async () => {
    try {
      await api("/api/actions/siptrace", { method: "POST", body: JSON.stringify({ enabled: false }) });
      toast("已关闭 SIP Trace", "ok");
    } catch (e) { toast(e.message, "err"); }
  });
  $("btnLoadLogs").addEventListener("click", loadLogs);
  $("logQuery").addEventListener("keydown", (e) => { if (e.key === "Enter") loadLogs(); });

  // Logout & Token modal
  $("btnLogout").addEventListener("click", () => {
    state.token = "";
    localStorage.removeItem("fs_admin_token");
    $("btnLogout").classList.add("hidden");
    $("tokenInput").value = "";
    openLoginModal("已退出登录");
  });

  $("tokenForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const candidate = $("tokenInput").value.trim();
    if (!candidate) return;
    state.token = candidate;
    try {
      await api("/api/overview");
      localStorage.setItem("fs_admin_token", candidate);
      $("tokenModal").classList.add("hidden");
      $("tokenError").textContent = "";
      $("tokenError").classList.add("hidden");
      if ($("autoRefreshToggle").checked) startAutoRefresh();
      toast("登录成功", "ok");
    } catch (err) {
      state.token = "";
      localStorage.removeItem("fs_admin_token");
      openLoginModal(err.message || "密码错误或已被限流");
    }
  });

  function startAutoRefresh() {
    stopAutoRefresh();
    state.autoTimer = setInterval(() => {
      if (state.activeTab === "overview") loadOverview();
    }, 5000);
  }
  function stopAutoRefresh() {
    if (state.autoTimer) {
      clearInterval(state.autoTimer);
      state.autoTimer = null;
    }
  }

  loadOverview();
  startAutoRefresh();
})();
