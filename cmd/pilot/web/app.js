"use strict";

const byId = id => document.getElementById(id);
const bridge = window.chrome?.webview;
const postNative = (type, fields = {}) => bridge?.postMessage({ type, ...fields });
const put = (element, text) => {
  text = String(text ?? "");
  if (element.textContent !== text) element.textContent = text;
};
const press = (button, selected) => {
  const value = String(selected);
  if (button.getAttribute("aria-pressed") !== value) button.setAttribute("aria-pressed", value);
};

async function request(path, data) {
  const options = { headers: { "X-AWG-Control": "1" }, cache: "no-store" };
  if (data !== undefined) {
    options.method = "POST";
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(data);
  }
  const response = await fetch(path, options);
  if (!response.ok) throw new Error((await response.text()).trim() || "Нет ответа от приложения.");
  return response.status === 204 ? null : response.json();
}

function formatBytes(value) {
  const units = ["Б", "КиБ", "МиБ", "ГиБ", "ТиБ"];
  let i = 0;
  for (; value >= 1024 && i < units.length - 1; i++) value /= 1024;
  return new Intl.NumberFormat("ru", { maximumFractionDigits: i ? 1 : 0 }).format(value) + " " + units[i];
}

const localTime = new Intl.DateTimeFormat("ru-RU", { timeStyle: "medium" });
const localDateTime = new Intl.DateTimeFormat("ru-RU", { dateStyle: "short", timeStyle: "medium" });

function smoothLatency(samples) {
  const trend = [...samples];
  for (let start = 0; start < samples.length;) {
    if (!samples[start].Millis) {
      start++;
      continue;
    }
    let end = start + 1;
    while (end < samples.length && samples[end].Millis) end++;
    if (end - start >= 3) {
      let average;
      for (let i = start; i < end; i++) {
        const nearby = samples.slice(Math.max(start, i - 2), Math.min(end, i + 3))
          .map(sample => sample.Millis).sort((a, b) => a - b);
        const middle = (nearby.length - 1) / 2;
        const median = (nearby[Math.floor(middle)] + nearby[Math.ceil(middle)]) / 2;
        average ??= median;
        average += (median - average) / 10;
        trend[i] = { At: samples[i].At, Millis: average };
      }
    }
    start = end;
  }
  return trend;
}

function latencyLimits(trend) {
  const replies = trend.filter(sample => sample.Millis > 0).map(sample => sample.Millis);
  if (!replies.length) return [0, 100];
  const low = Math.min(...replies);
  const high = Math.max(...replies);
  const padding = Math.max(5, (high - low) * 0.15);
  const step = Math.max(5, 10 ** Math.floor(Math.log10((high - low + 2 * padding) / 4)));
  return [
    Math.max(0, Math.floor((low - padding) / step) * step),
    Math.ceil((high + padding) / step) * step
  ];
}

const themes = new Set(["system", "light", "dark"]);
const themeUpdates = new BroadcastChannel("awg-vless-theme");
function applyTheme(theme) {
  document.documentElement.dataset.theme = themes.has(theme) ? theme : "system";
}

function startJournal() {
  let themeChanged = false;
  themeUpdates.addEventListener("message", ({ data }) => {
    if (!themes.has(data)) return;
    themeChanged = true;
    applyTheme(data);
  });
  request("layout").then(saved => {
    if (!themeChanged) applyTheme(saved?.theme);
  }).catch(() => {});
  const events = byId("events");
  const notice = byId("journal-error");
  byId("copy-journal").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(events.textContent);
      put(notice, "");
    } catch {
      put(notice, "Не удалось скопировать журнал.");
    }
  });
  async function poll() {
    try {
      const state = await request("api");
      const bottom = events.scrollHeight - events.scrollTop - events.clientHeight <= 10;
      put(events, (state.Events ?? []).join("\n"));
      if (bottom) events.scrollTop = events.scrollHeight;
    } catch {
      put(notice, "Нет связи с приложением.");
    } finally {
      setTimeout(poll, 1100);
    }
  }
  poll();
}

function startDesktop() {
  let snapshot = null;
  let selected = "";
  let profile = -1;
  let editing = -1;
  let busy = false;
  let version = 0;
  let trayState = "";
  let choicesKey = "";
  let serverKey = "";
  let profileKey = "";
  let previewQueued = "";
  let previewRunning = false;
  let previewTimer = 0;
  let chartMode = "combined";
  const notes = new Map();
  const choiceButtons = new Map();
  let serverRows = [];
  let profileButtons = [];
  const root = document.documentElement;
  const transport = byId("transport");
  const wgToggle = byId("wg-toggle");
  const url = byId("subscription");
  const serverModes = document.querySelectorAll("#server-mode button");
  const graph = byId("sparkline");
  const chartModes = document.querySelectorAll("[data-chart-mode]");
  const chartSeries = document.querySelectorAll("[data-chart-series]");
  const clamp = (n, low, high) => Math.max(low, Math.min(high, n));

  function notice(key, message = "") {
    if (message) notes.set(key, message);
    else notes.delete(key);
    const mostRecent = Array.from(notes.values()).at(-1) || "";
    const target = byId("notice");
    put(target, mostRecent);
    target.title = mostRecent;
  }

  function makePreference(id, save) {
    const input = byId(id);
    let confirmed = false;
    let touched = false;
    let desired = false;
    let pending = null;
    async function flush() {
      while (confirmed !== desired) {
        const requested = desired;
        try {
          await save(requested);
          confirmed = requested;
          notice(id);
        } catch (error) {
          if (desired !== requested) continue;
          desired = confirmed;
          input.checked = confirmed;
          notice(id, error.message);
        }
      }
    }
    input.addEventListener("change", () => {
      touched = true;
      desired = input.checked;
      notice(id);
      if (!pending) pending = flush().finally(() => { pending = null; });
    });
    return {
      sync(value) {
        if (touched || typeof value !== "boolean") return;
        confirmed = desired = value;
        if (input.checked !== value) input.checked = value;
      },
      finish() { return pending; }
    };
  }

  const autoload = makePreference("autoload", enabled => request("startup", { Enabled: enabled }));
  const remember = makePreference("remember", enabled => request("api", { Action: "remember-state", Enabled: enabled }));
  const killSwitch = makePreference("kill-switch", enabled => request("api", { Action: "kill-switch", Enabled: enabled }));

  async function readStartup() {
    try {
      const state = await request("startup");
      if (state.Known) autoload.sync(state.Enabled);
      else if (!state.Unavailable) setTimeout(readStartup, 700);
    } catch {}
  }

  function updateButtons() {
    const free = snapshot && !busy;
    const canSelect = snapshot?.AllServers ? snapshot.HasSubscription : Boolean(selected);
    transport.disabled = !(free && (canSelect || snapshot.Transport));
    wgToggle.disabled = !(free && (snapshot.VPN || (canSelect && profile >= 0)));
    for (const button of serverModes) button.disabled = !free;
    byId("refresh").disabled = !(free && snapshot.HasSubscription);
    byId("load").disabled = !(free && url.value.trim());
    byId("open-schedule").disabled = !free;
    byId("create").disabled = !free;
    byId("import").disabled = !free;
    byId("edit").disabled = !(free && profile >= 0);
    const tray = { enabled: !wgToggle.disabled, vpn: Boolean(snapshot?.VPN), connected: Boolean(snapshot?.DataOK) };
    const key = JSON.stringify(tray);
    if (key !== trayState) {
      trayState = key;
      postNative("tray", tray);
    }
  }

  function rowButton(name) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "choice";
    button.title = name;
    const label = document.createElement("span");
    label.className = "choice-label";
    label.textContent = name;
    button.append(label);
    return button;
  }

  function renderChoices(details) {
    const key = JSON.stringify(details.map(choice => [choice.Name, choice.Nodes?.length]));
    if (key !== choicesKey) {
      choicesKey = key;
      choiceButtons.clear();
      const fragment = document.createDocumentFragment();
      const sets = [
        ["Группы", details.filter(choice => choice.Nodes?.length > 1)],
        ["Серверы", details.filter(choice => choice.Nodes?.length === 1)]
      ];
      for (const [label, entries] of sets) {
        if (!entries.length) continue;
        const heading = document.createElement("span");
        heading.className = "subheading";
        heading.textContent = label;
        fragment.append(heading);
        for (const choice of entries) {
          const name = choice.Name;
          const button = rowButton(name);
          if (choice.Nodes.length > 1) {
            const count = document.createElement("span");
            count.className = "count";
            count.textContent = choice.Nodes.length;
            button.append(count);
          }
          button.addEventListener("click", event => { if (event.detail <= 1) selectChoice(name); });
          button.addEventListener("dblclick", () => enableTransport(name));
          fragment.append(button);
          choiceButtons.set(name, button);
        }
      }
      byId("choices").replaceChildren(fragment);
      if (!choiceButtons.has(selected)) selected = choiceButtons.has(snapshot.Choice) ? snapshot.Choice : choiceButtons.keys().next().value ?? "";
      if (selected) queuePreview(selected);
    }
    for (const [name, button] of choiceButtons) press(button, name === selected);
  }

  const sortButtons = Array.from(document.querySelectorAll("[data-sort]"));
  const percent = new Intl.NumberFormat("ru", { maximumFractionDigits: 1 });
  let serverSort = "Success";
  let serverSortDescending = true;
  for (const button of sortButtons) {
    button.addEventListener("click", () => {
      const field = button.dataset.sort;
      serverSortDescending = serverSort === field ? !serverSortDescending : field !== "Millis";
      serverSort = field;
      renderServers();
    });
  }

  byId("open-settings").addEventListener("click", () => {
    if (!snapshot) return;
    byId("probe-slots").value = snapshot.ProbeSlots;
    byId("probe-urls").value = (snapshot.ProbeURLs ?? []).join("\n");
    const dialog = byId("settings-dialog");
    put(dialog.querySelector(".dialog-notice"), "");
    dialog.showModal();
  });
  byId("save-probes").addEventListener("click", async () => {
    const slots = byId("probe-slots");
    if (!slots.reportValidity()) return;
    if (await act({ Action: "quality-settings", ID: slots.valueAsNumber, Value: byId("probe-urls").value })) {
      put(byId("settings-dialog").querySelector(".dialog-notice"), "Настройки проверки сохранены");
    }
  });

  function renderServers() {
    const choice = (snapshot?.ChoiceDetails ?? []).find(item => item.Name === selected);
    const all = snapshot.AllServers;
    let nodes = (all ? snapshot.RankedServers : choice?.Nodes) ?? [];
    if (all) {
      nodes = [...nodes].sort((a, b) => {
        const x = serverSort === "Success" ? a.Success : a[serverSort] || null;
        const y = serverSort === "Success" ? b.Success : b[serverSort] || null;
        if (x == null || y == null) return Number(x == null) - Number(y == null);
        return (serverSortDescending ? y - x : x - y);
      });
    }
    const key = JSON.stringify([all, selected, nodes.map(node => [node.ID, node.Name])]);
    const allTitle = snapshot.ServerScan && !nodes.length ? "Проверка серверов…" : nodes.length ? "Доступные серверы" :
      snapshot.HasSubscription ? "Нет доступных серверов" : "Загрузите подписку";
    put(byId("group-title"), all ? allTitle : selected || "Серверы");
    const ranking = byId("ranking-updated");
    ranking.hidden = !all || !snapshot.HasSubscription;
    if (!ranking.hidden) {
      const at = snapshot.ServerRankingAt;
      put(ranking, at ? "Рейтинг в " + localTime.format(at) : "Первый обход…");
      ranking.title = at ? "Рейтинг HTTPS за 2 мин · обход " + snapshot.ServerCycleSeconds + " с" : "Рейтинг появится после первого обхода серверов";
    }
    byId("group-server-check").hidden = all;
    byId("group-server-time").hidden = all;
    byId("server-checked").hidden = !all;
    for (const button of sortButtons) {
      button.hidden = !all;
      const direction = all && button.dataset.sort === serverSort ? (serverSortDescending ? "descending" : "ascending") : null;
      if (direction) button.parentElement.setAttribute("aria-sort", direction);
      else button.parentElement.removeAttribute("aria-sort");
    }
    if (key !== serverKey) {
      serverKey = key;
      const table = byId("servers");
      const focused = document.activeElement;
      const existing = new Map(all ? serverRows.filter(row => row.all).map(row => [row.id, row]) : []);
      serverRows = nodes.map(node => {
        if (existing.has(node.ID)) return existing.get(node.ID);
        const row = document.createElement("tr");
        const name = row.insertCell();
        const label = document.createElement("button");
        label.className = "member";
        label.type = "button";
        label.title = all ? "Двойной щелчок для подключения · " + node.Name : node.Name;
        (all ? row : label).addEventListener("dblclick", () => enableTransport(selected, node.ID));
        label.addEventListener("click", event => { if (event.detail === 0) enableTransport(selected, node.ID); });
        name.append(label);
        const status = row.insertCell();
        status.className = "state";
        const time = row.insertCell();
        time.className = "time";
        const checkedAt = all ? row.insertCell() : null;
        if (checkedAt) checkedAt.className = "time";
        return { id: node.ID, all, row, label, status, time, checkedAt };
      });
      const visible = new Set(serverRows.map(item => item.row));
      for (const row of Array.from(table.rows)) {
        if (!visible.has(row)) row.remove();
      }
      for (const [i, { row }] of serverRows.entries()) {
        if (table.rows[i] !== row) table.insertBefore(row, table.rows[i] ?? null);
      }
      if (table.contains(focused) && document.activeElement !== focused) focused.focus({ preventScroll: true });
    }
    for (const [i, row] of serverRows.entries()) {
      const node = nodes[i];
      const active = node.ID === snapshot?.ActiveNode;
      row.label.toggleAttribute("data-active", active);
      put(row.label, (active ? "● " : "") + node.Name);
      const label = all ? (node.Success == null ? "" : percent.format(node.Success) + "%") :
        node.Status || (previewQueued === selected ? "Проверка…" : "");
      if (row.status.dataset.state !== label) row.status.dataset.state = label;
      put(row.status, label || "—");
      put(row.time, node.Millis > 0 ? node.Millis + " мс" : "—");
      if (all) {
        row.status.title = node.Status || "";
        put(row.checkedAt, node.CheckedAt ? localTime.format(node.CheckedAt) : "—");
      }
    }
  }

  function renderProfiles(profiles) {
    const key = JSON.stringify(profiles);
    if (key !== profileKey) {
      profileKey = key;
      if (profile < 0 || profile >= profiles.length) profile = snapshot.Selected;
      if (profile < 0 && profiles.length) profile = 0;
      profileButtons = profiles.map((name, i) => {
        const button = rowButton(name);
        button.addEventListener("click", () => {
          profile = i;
          renderProfiles(profiles);
          updateButtons();
        });
        return button;
      });
      byId("profiles").replaceChildren(...profileButtons);
    }
    profileButtons.forEach((button, i) => {
      press(button, i === profile);
      button.classList.toggle("active-tunnel", snapshot.VPN && i === snapshot.Selected);
    });
  }

  function drawConnectionChart() {
    const now = Date.now();
    const windowMs = 120000;
    const showTraffic = chartMode !== "latency";
    const showLatency = chartMode !== "traffic";
    const allTraffic = snapshot?.Traffic ?? [];
    const traffic = showTraffic ? allTraffic.flatMap((sample, index) => {
      if (sample.At < now - windowMs) return [];
      const duration = index ? Math.max(1, sample.At - allTraffic[index - 1].At) : 2000;
      return [{ ...sample, down: sample.Received * 1000 / duration, up: sample.Sent * 1000 / duration }];
    }) : [];
    const latency = showLatency ? (snapshot?.Latency ?? []).filter(sample => sample.At >= now - windowMs) : [];
    const trend = smoothLatency(latency);
    const peakRate = Math.max(1, ...traffic.map(sample => Math.max(sample.down, sample.up)));
    const rateStep = 10 ** Math.floor(Math.log10(peakRate));
    const rateMax = Math.ceil(peakRate / rateStep) * rateStep;
    const [latencyMin, latencyMax] = latencyLimits(trend);
    if (showTraffic) {
      put(byId("xray-traffic-axis"), formatBytes(rateMax) + "/с");
      put(byId("xray-rx-total"), "↓ " + formatBytes(traffic.reduce((sum, sample) => sum + sample.Received, 0)));
      put(byId("xray-tx-total"), "↑ " + formatBytes(traffic.reduce((sum, sample) => sum + sample.Sent, 0)));
    }
    if (showLatency) {
      const latest = latency.at(-1);
      const timeouts = latency.filter(sample => sample.Millis === 0).length;
      const value = latest ? (latest.Millis ? latest.Millis + " мс" : "Нет ответа") :
        snapshot?.ActiveServer ? "Проверка…" : "—";
      put(byId("xray-latency-max"), latencyMax + " мс");
      put(byId("xray-latency-min"), latencyMin);
      put(byId("xray-latency-legend"), "HTTPS через Xray · " + value);
      put(byId("xray-timeouts"), timeouts ? timeouts + " без ответа" : "");
    }
    const width = graph.clientWidth;
    const height = graph.clientHeight;
    if (!width || !height) return;
    const scale = window.devicePixelRatio || 1;
    const pxWidth = Math.round(width * scale);
    const pxHeight = Math.round(height * scale);
    if (graph.width !== pxWidth) graph.width = pxWidth;
    if (graph.height !== pxHeight) graph.height = pxHeight;
    const context = graph.getContext("2d");
    context.setTransform(scale, 0, 0, scale, 0, 0);
    context.clearRect(0, 0, width, height);
    const x = at => 3 + clamp(1 - (now - at) / windowMs, 0, 1) * (width - 6);
    const y = (value, maximum, minimum = 0) =>
      height - 3 - (value - minimum) * (height - 6) / (maximum - minimum);
    const color = id => getComputedStyle(byId(id)).color;
    context.strokeStyle = getComputedStyle(graph).color;
    context.globalAlpha = 0.23;
    context.setLineDash([]);
    context.lineWidth = 1;
    context.beginPath();
    for (const position of [3, height / 2, height - 3]) {
      context.moveTo(0, position + 0.5);
      context.lineTo(width, position + 0.5);
    }
    context.stroke();
    context.globalAlpha = 1;
    const line = (series, property, maximum, ink, dash = [], minimum = 0) => {
      context.beginPath();
      context.strokeStyle = ink;
      context.lineWidth = 1.7;
      context.lineJoin = "round";
      context.setLineDash(dash);
      let previous = false;
      for (const sample of series) {
        if (property === "Millis" && sample.Millis === 0) {
          previous = false;
          continue;
        }
        const left = x(sample.At);
        const top = y(sample[property], maximum, minimum);
        if (previous) context.lineTo(left, top);
        else {
          context.moveTo(left, top);
          context.lineTo(left + 0.5, top);
        }
        previous = true;
      }
      context.stroke();
    };
    if (showTraffic) {
      line(traffic, "down", rateMax, color("xray-rx"));
      line(traffic, "up", rateMax, color("xray-tx"), [3, 2]);
    }
    if (showLatency) {
      const ink = color("xray-latency-legend");
      line(trend, "Millis", latencyMax, ink, [], latencyMin);
      context.fillStyle = color("xray-timeouts");
      for (const sample of latency) {
        if (sample.Millis === 0) context.fillRect(x(sample.At) - 1, height - 2, 2, 2);
      }
      const latest = trend.at(-1);
      if (latest?.Millis) {
        context.fillStyle = ink;
        context.beginPath();
        context.arc(x(latest.At), y(latest.Millis, latencyMax, latencyMin), 2.5, 0, 2 * Math.PI);
        context.fill();
      }
    }
  }

  const chartLabels = {
    traffic: "Входящая и исходящая скорость Xray",
    latency: "Сглаженная задержка HTTPS",
    combined: "Скорость и сглаженная задержка HTTPS через Xray"
  };
  for (const button of chartModes) {
    button.addEventListener("click", () => {
      chartMode = button.dataset.chartMode;
      for (const mode of chartModes) press(mode, mode === button);
      for (const series of chartSeries) {
        series.hidden = chartMode !== "combined" && series.dataset.chartSeries !== chartMode;
      }
      byId("xray-latency").hidden = chartMode !== "traffic";
      graph.setAttribute("aria-label", chartLabels[chartMode] + " за последние две минуты");
      drawConnectionChart();
    });
  }

  const wgStatusMarks = { off: "–", pending: "…", ok: "✓", fail: "×" };
  const icmpStatuses = {
    reply: ["ok", "есть ответ"],
    "no-reply": ["fail", "нет ответа"],
    "no-target": ["off", "контрольные адреса вне маршрутов туннеля"],
    "route-error": ["fail", "проблема с маршрутом"]
  };

  function showWGIndicator(id, style, description) {
    const indicator = byId(id);
    if (indicator.dataset.status !== style) indicator.dataset.status = style;
    if (indicator.getAttribute("aria-label") !== description) indicator.setAttribute("aria-label", description);
    put(indicator.querySelector(".wg-mark"), wgStatusMarks[style]);
  }

  function renderWGIndicators(state) {
    if (!state.VPN) {
      showWGIndicator("wg-handshake", "off", "Рукопожатие · туннель отключён");
      showWGIndicator("wg-icmp", "off", "ICMP · туннель отключён");
      return;
    }

    const handshakeAt = state.Counters?.Handshake;
    const tunnelStatus = state.Routes ? "" : state.WGStatus;
    const handshakeText = handshakeAt ? "последнее " + localDateTime.format(handshakeAt * 1000) : tunnelStatus || "ожидается";
    showWGIndicator("wg-handshake", handshakeAt ? "ok" : "pending", "Рукопожатие · " + handshakeText);

    const probe = state.WGICMP;
    const [style, label] = icmpStatuses[probe?.Status] ?? ["pending", "ждём замер"];
    const at = probe?.At ? localDateTime.format(probe.At) : "";
    const description = ["ICMP", label, probe?.Detail, at].filter(Boolean).join(" · ");
    showWGIndicator("wg-icmp", style, description);
  }

  function render(state) {
    const modeChanged = snapshot?.AllServers !== state.AllServers;
    snapshot = state;
    const mode = state.AllServers ? "all" : "groups";
    for (const button of serverModes) press(button, button.dataset.serverMode === mode);
    byId("vless-boards").classList.toggle("all-servers", state.AllServers);
    if (state.AllServers) {
      if (modeChanged) {
        previewQueued = "";
        clearTimeout(previewTimer);
        notice("preview");
      }
    } else {
      if (modeChanged) choicesKey = "";
      renderChoices(state.ChoiceDetails ?? []);
    }
    renderServers();
    put(byId("probe-cadence"), "Активный сервер — каждые " + state.ActiveCheckSeconds + " с. " +
      (state.ServerCycleSeconds ? "Последний обход резервов — " + state.ServerCycleSeconds + " с." : "Рейтинг обновляется после полного обхода."));
    renderProfiles(state.Profiles ?? []);
    remember.sync(state.RememberState);
    killSwitch.sync(state.KillSwitch);
    byId("kill-switch").disabled = !state.KillSwitchAvailable;
    const killState = byId("kill-switch-state");
    killState.dataset.active = String(Boolean(state.KillSwitchActive));
    put(killState, !state.KillSwitchAvailable ? "Доступно только в Windows" : state.KillSwitchActive
      ? (state.VPN ? "Защита активна · AllowedIPs защищены" : "AllowedIPs заблокированы · подключите VPN или снимите галочку")
      : state.KillSwitch ? "Защита включится вместе с AmneziaWG" : "Защищать AllowedIPs при обрыве VPN");
    put(byId("updated"), state.Updated ? "Подписка обновлена " + state.Updated : "");
    put(byId("open-schedule"), state.AutoRefresh ? "Автообновление · " + state.Hours + " ч" : "Автообновление выключено");
    const switching = !state.AllServers && state.Transport && selected && selected !== state.Choice;
    put(transport, switching ? "Переключить Xray" : state.Transport ? "Остановить Xray" : "Включить Xray");
    const xrayText = state.VLESSStatus || (state.Transport ? "Xray · подключение" : "Xray отключён");
    let latency = "";
    if (state.ActiveServer) {
      const latest = state.Latency?.at(-1);
      const millis = latest?.Millis ?? state.ActiveLatency;
      latency = millis > 0 ? millis + " мс" : latest || state.ActiveNoReply ? "Нет ответа" : "Проверка…";
    }
    const endpoint = byId("xray-endpoint");
    put(endpoint, state.ActiveServer || xrayText);
    endpoint.toggleAttribute("data-active", Boolean(state.ActiveServer));
    put(byId("xray-latency"), latency);
    byId("xray-status").title = state.ActiveServer ? [state.ActiveServer, latency, xrayText].join(" · ") : xrayText;
    const switched = state.LastAutoSwitch;
    const switchLabel = byId("xray-switch");
    switchLabel.hidden = !state.ActiveServer || !switched;
    if (!switchLabel.hidden) {
      put(switchLabel, "Автопереход " + localTime.format(switched.At) + " · " + switched.Reason);
      switchLabel.title = [localDateTime.format(switched.At), switched.Reason, switched.From + " → " + switched.To].join(" · ");
    }
    put(wgToggle, state.VPN ? "Отключить" : "Подключить");
    renderWGIndicators(state);
    put(byId("wg-counters"), "↓ " + formatBytes(state.Counters?.Received ?? 0) + " · ↑ " + formatBytes(state.Counters?.Sent ?? 0));
    drawConnectionChart();
    notice("backend", state.RefreshNotice || state.Notice || "");
    updateButtons();
  }

  function queuePreview(name) {
    previewQueued = name;
    clearTimeout(previewTimer);
    previewTimer = setTimeout(sendPreview, 250);
  }

  async function sendPreview() {
    if (!previewQueued || previewRunning || busy || snapshot?.AllServers) return;
    const name = previewQueued;
    const started = version;
    previewQueued = "";
    previewRunning = true;
    try {
      const state = await request("api", { Action: "preview", Value: name });
      if (started === version && name === selected && !busy) render(state);
    } catch (error) {
      if (!snapshot?.AllServers && name === selected) notice("preview", error.message);
    } finally {
      previewRunning = false;
      if (previewQueued) queuePreview(previewQueued);
    }
  }

  function selectChoice(name) {
    if (busy) return;
    notice("preview");
    selected = name;
    queuePreview(name);
    render(snapshot);
  }

  async function act(data, after = render) {
    if (!snapshot || busy) return false;
    busy = true;
    version++;
    notice("action");
    const dialogNotice = document.querySelector("dialog[open] .dialog-notice");
    if (dialogNotice) put(dialogNotice, "");
    updateButtons();
    try {
      after(await request("api", data));
      return true;
    } catch (error) {
      if (dialogNotice) put(dialogNotice, error.message);
      else notice("action", error.message);
      return false;
    } finally {
      busy = false;
      updateButtons();
      if (previewQueued) queuePreview(previewQueued);
    }
  }

  function enableTransport(name, node) {
    if (busy || !(snapshot?.AllServers ? node : name)) return;
    previewQueued = "";
    act({ Action: "transport", Value: name, Node: node, ID: profile, Enabled: true });
  }

  transport.addEventListener("click", () => {
    if (snapshot.AllServers) {
      act({ Action: "transport", ID: profile, Enabled: !snapshot.Transport });
      return;
    }
    if (!snapshot.Transport || (selected && selected !== snapshot.Choice)) {
      enableTransport(selected);
    } else {
      previewQueued = "";
      act({ Action: "transport", Enabled: false });
    }
  });

  function toggleTunnel() {
    if (!snapshot || wgToggle.disabled) return;
    if (snapshot.VPN) act({ Action: "vpn", Enabled: false });
    else act({ Action: "activate", Value: snapshot.Transport || snapshot.AllServers ? "" : selected, ID: profile });
  }

  wgToggle.addEventListener("click", toggleTunnel);
  window.awgToggleTunnel = toggleTunnel;
  url.addEventListener("input", updateButtons);
  byId("load").addEventListener("click", async () => {
    if (await act({ Action: "subscription", Value: url.value.trim() })) {
      url.value = "";
      updateButtons();
    }
  });
  url.addEventListener("keydown", event => { if (event.key === "Enter") byId("load").click(); });
  byId("refresh").addEventListener("click", () => act({ Action: "subscription" }));
  for (const button of serverModes) {
    button.addEventListener("click", () => {
      const all = button.dataset.serverMode === "all";
      if (all !== snapshot?.AllServers) act({ Action: "server-mode", Enabled: all });
    });
  }

  byId("open-schedule").addEventListener("click", () => {
    byId("auto").checked = Boolean(snapshot.AutoRefresh);
    byId("hours").value = snapshot.Hours;
    put(byId("schedule-dialog").querySelector(".dialog-notice"), "");
    byId("schedule-dialog").showModal();
  });
  byId("save-schedule").addEventListener("click", async () => {
    if (!byId("hours").reportValidity()) return;
    if (await act({ Action: "schedule", Enabled: byId("auto").checked, Hours: Number(byId("hours").value) })) {
      byId("schedule-dialog").close();
    }
  });

  function editProfile(id, data = {}) {
    editing = id;
    put(byId("profile-title"), id < 0 ? "Создать туннель" : "Редактировать туннель");
    byId("profile-name").value = data.Name ?? "";
    byId("profile-text").value = data.Text ?? "";
    put(byId("profile-dialog").querySelector(".dialog-notice"), "");
    byId("profile-dialog").showModal();
  }

  byId("create").addEventListener("click", () => editProfile(-1));
  byId("edit").addEventListener("click", () => {
    const id = profile;
    act({ Action: "profile", ID: id }, data => editProfile(id, data));
  });
  byId("profile-dialog").addEventListener("close", () => {
    byId("profile-name").value = "";
    byId("profile-text").value = "";
  });
  byId("save-profile").addEventListener("click", async () => {
    if (await act({ Action: editing < 0 ? "import" : "edit", ID: editing, Name: byId("profile-name").value, Value: byId("profile-text").value })) {
      byId("profile-dialog").close();
    }
  });
  const fileInput = byId("file");
  byId("import").addEventListener("click", () => fileInput.click());
  fileInput.addEventListener("change", async () => {
    const file = fileInput.files[0];
    fileInput.value = "";
    if (!file) return;
    if (file.size > 262144) {
      notice("action", "Файл больше 256 КиБ.");
      return;
    }
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      const encoding = bytes[0] === 0xff && bytes[1] === 0xfe ? "utf-16le" :
        bytes[0] === 0xfe && bytes[1] === 0xff ? "utf-16be" : "utf-8";
      await act({ Action: "import", Name: file.name.replace(/\.[^.]*$/, ""), Value: new TextDecoder(encoding).decode(bytes) });
    } catch (error) { notice("action", error.message); }
  });
  for (const button of document.querySelectorAll("[data-close]")) {
    button.addEventListener("click", () => byId(button.dataset.close).close());
  }

  byId("journal").addEventListener("click", () => {
    if (bridge) postNative("journal");
    else window.open("journal", "AWGJournal", "popup,width=560,height=390");
  });
  for (const button of document.querySelectorAll("[data-window]")) {
    if (!bridge) button.hidden = true;
    button.addEventListener("click", () => postNative("window-" + button.dataset.window));
  }
  if (!bridge) {
    const quit = byId("browser-quit");
    quit.hidden = false;
    quit.addEventListener("click", async () => {
      await window.awgBeforeExit();
      await request("api", { Action: "quit" });
      location.replace("about:blank");
    });
  }
  byId("titlebar").addEventListener("pointerdown", event => {
    if (event.button === 0 && !event.target.closest("button")) postNative("window-drag");
  });
  byId("titlebar").addEventListener("dblclick", event => {
    if (!event.target.closest("button")) postNative("window-maximize");
  });

  const themeControl = byId("theme");
  const layout = { split: 32, wgSplit: 50, height: 406, theme: "system" };
  let layoutChanged = false;
  let layoutPending = null;
  let layoutDirty = false;
  function applyLayout() {
    root.style.setProperty("--group-width", layout.split + "%");
    root.style.setProperty("--wg-group-width", layout.wgSplit + "%");
    root.style.setProperty("--vless-height", layout.height + "px");
  }
  async function loadLayout() {
    try {
      const saved = await request("layout");
      if (themes.has(saved?.theme)) {
        layout.theme = saved.theme;
        themeControl.value = layout.theme;
        applyTheme(layout.theme);
        drawConnectionChart();
      }
      if (layoutChanged || !saved) return;
      layout.split = clamp(Number(saved.split ?? saved.VlessSplit) || 32, 23, 60);
      layout.wgSplit = clamp(Number(saved.wgSplit ?? saved.WgSplit) || 50, 27, 68);
      const savedHeight = saved.height ?? (Number(saved.Vless) ? Number(saved.Vless) - 20 : 406);
      layout.height = clamp(Number(savedHeight) || 406, 240, 900);
      applyLayout();
    } catch {} finally {
      themeControl.disabled = false;
    }
  }
  const layoutReady = loadLayout();
  function saveLayout() {
    layoutDirty = true;
    if (!layoutPending) {
      layoutPending = (async () => {
        await layoutReady;
        while (layoutDirty) {
          layoutDirty = false;
          try {
            const settings = { ...layout };
            await request("layout", settings);
            if (!layoutDirty) themeUpdates.postMessage(settings.theme);
            notice("layout");
          } catch (error) { notice("layout", error.message); }
        }
      })().finally(() => { layoutPending = null; });
    }
    return layoutPending;
  }
  themeControl.addEventListener("change", () => {
    layout.theme = themeControl.value;
    applyTheme(layout.theme);
    drawConnectionChart();
    themeUpdates.postMessage(layout.theme);
    saveLayout();
  });
  for (const grip of document.querySelectorAll("[data-resize]")) {
    const key = grip.dataset.resize;
    const vertical = key === "height";
    const board = byId(key === "split" ? "vless-boards" : "wg-boards");
    let drag = null;
    function set(value) {
      layoutChanged = true;
      layout[key] = Math.round(vertical ? clamp(value, 240, Math.max(240, byId("content").clientHeight - 200)) :
        key === "split" ? clamp(value, 23, 60) : clamp(value, 27, 68));
      applyLayout();
    }
    grip.addEventListener("pointerdown", event => {
      if (event.button !== 0) return;
      grip.setPointerCapture(event.pointerId);
      grip.dataset.dragging = "";
      drag = vertical ? { at: event.clientY, size: document.querySelector(".vless").offsetHeight, scale: 1 } :
        { at: event.clientX, size: layout[key], scale: 100 / board.clientWidth };
    });
    grip.addEventListener("pointermove", event => {
      if (drag) set(drag.size + ((vertical ? event.clientY : event.clientX) - drag.at) * drag.scale);
    });
    grip.addEventListener("lostpointercapture", () => {
      delete grip.dataset.dragging;
      if (drag && layout[key] !== drag.size) saveLayout();
      drag = null;
    });
    grip.addEventListener("keydown", event => {
      const delta = event.key === (vertical ? "ArrowDown" : "ArrowRight") ? 1 :
        event.key === (vertical ? "ArrowUp" : "ArrowLeft") ? -1 : 0;
      if (!delta) return;
      event.preventDefault();
      set((vertical ? document.querySelector(".vless").offsetHeight : layout[key]) + delta * (vertical ? 10 : 2));
      saveLayout();
    });
  }
  for (const grip of document.querySelectorAll("[data-edge]")) {
    const axes = grip.dataset.edge;
    let drag = null;
    let frame = 0;
    let next = null;
    grip.addEventListener("pointerdown", event => {
      if (event.button !== 0) return;
      grip.setPointerCapture(event.pointerId);
      drag = { x: event.screenX, y: event.screenY, width: innerWidth, height: innerHeight, scale: devicePixelRatio };
    });
    grip.addEventListener("pointermove", event => {
      if (!drag) return;
      next = {
        width: Math.round((drag.width + (axes.includes("x") ? event.screenX - drag.x : 0)) * drag.scale),
        height: Math.round((drag.height + (axes.includes("y") ? event.screenY - drag.y : 0)) * drag.scale)
      };
      if (!frame) frame = requestAnimationFrame(() => {
        postNative("window-size", next);
        frame = 0;
      });
    });
    grip.addEventListener("lostpointercapture", () => { drag = null; });
  }

  window.awgBeforeExit = async () => {
    await Promise.allSettled([autoload.finish(), remember.finish(), killSwitch.finish(), layoutPending]);
    postNative("exit-ready");
  };
  new ResizeObserver(drawConnectionChart).observe(graph);
  matchMedia("(prefers-color-scheme: dark)").addEventListener("change", drawConnectionChart);
  readStartup();

  async function poll() {
    if (!busy) {
      const started = version;
      try {
        const state = await request("api");
        if (!busy && started === version) {
          notice("connection");
          render(state);
        }
      } catch {
        if (!snapshot) notice("connection", "Ожидаем запуска фонового процесса…");
      }
    }
    setTimeout(poll, 1000);
  }
  poll();
}

if (document.body.classList.contains("journal-page")) startJournal();
else startDesktop();
