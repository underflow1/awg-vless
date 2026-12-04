const get = id => document.getElementById(id);
const key = new URLSearchParams(location.search).get("key");
let enabled = false;
let loaded = false;
let working = false;
let sourceEdited = false;
let policyEdited = false;

async function request(payload) {
    const headers = { "X-Proxy-Key": key };
    const options = { headers };
    if (payload) {
        options.method = "POST";
        headers["Content-Type"] = "application/json";
        options.body = JSON.stringify(payload);
    }
    const response = await fetch("/api", options);
    if (!response.ok) throw new Error(await response.text());
    return response.json();
}

function show(state) {
    if (state.Busy) {
        get("status").textContent = "Проверка серверов или обновление настроек…";
        return;
    }
    enabled = state.Enabled;
    loaded = true;
    get("toggle").textContent = enabled ? "Выключить системный прокси" : "Включить системный прокси";
    get("status").textContent = enabled
        ? (state.Ready ? "Системный прокси включён · " : "Идёт восстановление подключения · ") + state.Server
        : "Системный прокси выключен";
    get("message").textContent = state.Message;
    get("nodes").textContent = "Серверов в подписке: " + state.Nodes;
    if (!sourceEdited) get("source").value = state.Source;
    if (!policyEdited) {
        get("routing").checked = state.Policy.Enabled;
        get("rules").value = state.Policy.Rules;
        get("fallback").value = state.Policy.Default;
    }
}

function updateButtons() {
    for (const button of document.querySelectorAll("button")) button.disabled = working || !loaded;
}

async function act(payload) {
    if (working) return;
    working = true;
    updateButtons();
    get("status").textContent = "Выполняется…";
    try {
        const state = await request(payload);
        if (!state.Busy && !state.Message) {
            if (payload.Action === "refresh" && get("source").value === payload.Source) sourceEdited = false;
            if (payload.Action === "policy" && get("rules").value === payload.Policy.Rules &&
                get("routing").checked === payload.Policy.Enabled && get("fallback").value === payload.Policy.Default) policyEdited = false;
        }
        show(state);
        if (state.Busy) get("message").textContent = "Дождитесь окончания проверки и повторите команду.";
    } catch (error) {
        get("message").textContent = error.message;
    } finally {
        working = false;
        updateButtons();
    }
}

async function poll() {
    try {
        if (!working) {
            const state = await request();
            if (!working) show(state);
        }
    } catch (error) {
        get("message").textContent = error.message;
    } finally {
        updateButtons();
        setTimeout(poll, 2000);
    }
}

get("toggle").onclick = () => act({ Action: enabled ? "disable" : "enable" });
get("source").oninput = () => { sourceEdited = true; };
get("policy").oninput = () => { policyEdited = true; };
get("subscription").onsubmit = event => {
    event.preventDefault();
    act({ Action: "refresh", Source: get("source").value });
};
get("policy").onsubmit = event => {
    event.preventDefault();
    act({ Action: "policy", Policy: { Enabled: get("routing").checked, Rules: get("rules").value, Default: get("fallback").value } });
};
window.awgBeforeExit = () => window.chrome.webview.postMessage({ type: "exit-ready" });
updateButtons();
poll();
