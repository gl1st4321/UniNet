"use strict";

const $ = selector => document.querySelector(selector);
const $$ = selector => [...document.querySelectorAll(selector)];
const sections = new Set(["overview", "vpn", "routing", "zapret-settings", "diagnostics", "guides", "settings"]);
const routeNames = {
  selected: "Только выбранные приложения",
  excluded: "Все, кроме выбранных",
  all: "Все приложения",
};
const routeModeHints = {
  selected: "Добавьте программы из каталога Windows и укажите, какие из них должны идти через VPN.",
  excluded: "Добавьте программы, которые должны подключаться напрямую.",
  all: "VPN используется по умолчанию. Отдельные маршруты можно задать для приложений и сайтов.",
};
const actionNames = {
  test: "Проверяем стратегии Zapret. Это может занять несколько минут.",
  "test-quick": "Проверяем до пяти стратегий Zapret.",
  diagnostics: "Проверяем доступность сервисов.",
  update: "Проверяем официальный релиз Flowseal.",
  "roblox-check": "Проверяем DNS и загрузку превью Roblox…",
  "ping-profiles": "Измеряем задержку HTTPS через серверы…",
  rollback: "Восстанавливаем предыдущую стратегию.",
};
let state = { modules: {}, versions: {}, profiles: [], routing: { mode: "selected", apps: [] }, checks: [] };
let available = false;
let pending = false;
let pendingAction = "";
let importAttempt;
let routesDirty = false;
let draft = [];
let disabledApps = new Set();
let appRoutes = {};
let domainRoutes = {};
let autopilotDirty = false;
let startupLoading = false;
let routeView = "list";
let draggingApp = "";
let catalog = { open: [], all: [] };
let catalogView = "open";
let catalogLoading = false;
let catalogFailed = false;
const targets = { direct: "Напрямую", zapret: "Zapret", vpn: "VPN UniNet" };
const routePresets = { directRU: "#direct-ru", aiProxy: "#ai-proxy", gamesDirect: "#games-direct", twitchProxy: "#twitch-proxy" };
const autoControls = { enabled: "#autopilot", zapret: "#auto-zapret", telegram: "#auto-telegram", games: "#auto-games" };
const scrollPositions = new Map();
let zapretOptionsDirty = false;
let zapretDocument = null;
let fingerprint = "";
const renderedViews = new Map();
let stateRequest = false;
let actionRevision = 0;
let currentPage = "overview";
let noticeKind = "";
let encryptedImport = false;
let happRestriction = "";
let pageAnimation;
let noticeTimer;
let vpnCountry = "";
let dnsDirty = false;
let scannedConflicts = false;
let legacySelection = [];
let guidesLoading = false;
let trayLoading = false;
let warpState = "";
let warpBusy = false;

function bridge() {
  return window.go?.main?.App;
}

function showPage(page, focus = false) {
  if (!sections.has(page)) return;
  const changed = page !== currentPage;
  const workspace = $("#workspace");
  scrollPositions.set(currentPage, workspace.scrollTop);
  currentPage = page;
  if (page !== "vpn" && noticeKind === "import-error") message("");
  for (const name of sections) $("#" + name).hidden = name !== page;
  for (const button of $$(".top nav [data-page]")) {
    if (button.dataset.page === page) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  }
  renderVisibleState();
  if (changed) renderControls();
  workspace.scrollTop = scrollPositions.get(page) || 0;
  if (changed && !staticFlag.matches) {
    pageAnimation?.cancel();
    pageAnimation = $("#" + page).animate(
      [{ opacity: .45, transform: "translateY(5px)" }, { opacity: 1, transform: "translateY(0)" }],
      { duration: 210, easing: "cubic-bezier(.2,.7,.25,1)" }
    );
  }
  syncFlagAnimation();
  if (page === "settings") {
    void readStartup();
    void readTray();
    void readQuickHotkey();
  }
  if (page === "routing") void loadRouteCatalog();
  if (page === "guides") void loadGuides();
  if (page === "overview") void refreshWarp();
  if (focus) {
    const heading = $("#" + page + " h1");
    heading.tabIndex = -1;
    heading.focus({ preventScroll: true });
  }
}

function message(text, kind = "") {
  const card = $("#notice-card");
  const entering = card.hidden || noticeKind !== kind;
  clearTimeout(noticeTimer);
  noticeKind = kind;
  $("#notice").textContent = text;
  card.hidden = !text;
  card.dataset.kind = kind;
  $("#notice-close").hidden = kind === "pending";
  $("#cancel-import").hidden = kind !== "pending" || !importAttempt;
  if (!text) return;
  if (entering && !staticFlag.matches) {
    card.animate([{ opacity: 0, transform: "translateY(7px)" }, { opacity: 1, transform: "translateY(0)" }], { duration: 170, easing: "ease-out" });
  }
  if (!kind) noticeTimer = setTimeout(() => message(""), 4000);
}

function errorText(err) {
  return typeof err === "string" ? err : err?.message || "Операция не выполнена.";
}

function element(tag, className, content) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (content !== undefined) node.textContent = content;
  return node;
}

function action(label, handler, className = "quiet") {
  const button = element("button", className, label);
  button.type = "button";
  button.dataset.write = "";
  button.addEventListener("click", handler);
  return button;
}

function empty(container, text) {
  container.replaceChildren(element("p", "empty", text));
}

function row(icon, title, detail) {
  const article = element("article", "row");
  const symbol = element("span", "symbol small", icon);
  symbol.setAttribute("aria-hidden", "true");
  const copy = element("div", "row-text");
  copy.append(element("h3", "", title));
  if (detail) copy.append(element("p", "", detail));
  article.append(symbol, copy);
  return article;
}

function renderProfiles() {
  const subs = state.subscriptions || [];
  const standalones = state.profiles.filter(profile => !profile.subscriptionId);
  $("#vpn-tools").hidden = !state.profiles.length;
  $("#vpn-empty").hidden = !!state.profiles.length || !!subs.length;
  $("#refresh-all-subscriptions").hidden = !subs.length;
  $("#subscription-group").hidden = !subs.length;
  $("#standalone-group").hidden = !standalones.length;
  const list = $("#subscriptions");
  const open = new Map([...list.querySelectorAll("details[data-subscription]")].map(node => [node.dataset.subscription, node.open]));
  list.replaceChildren(...subs.map(sub => subscriptionCard(sub, open.get(sub.id) ?? true)));
  $("#profiles").replaceChildren(...standalones.map(profileRow));
}

function latencyRating(ms) {
  return ms <= 0 || !ms ? "" : ms <= 80 ? "fast" : ms <= 180 ? "middle" : "slow";
}

const flagCodes = new Set(("AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ " +
  "CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET EU FI FJ FK FM FO FR " +
  "GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP " +
  "KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT " +
  "MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW " +
  "SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG " +
  "UM US UY UZ VA VC VE VG VI VN VU WF WS XK YE YT ZA ZM ZW").split(" "));
const countryNames = new Intl.DisplayNames("ru", { type: "region", fallback: "none" });
const englishCountries = new Intl.DisplayNames("en", { type: "region", fallback: "none" });
const locationLabels = new Map([["сша", "US"], ["usa", "US"], ["голландия", "NL"], ["оаэ", "AE"], ["uk", "GB"],
  ["южная корея", "KR"], ["великобритания", "GB"], ["тайвань", "TW"]]);
for (const code of flagCodes) {
  for (const name of [countryNames.of(code), englishCountries.of(code)]) {
    if (name) locationLabels.set(name.toLowerCase(), code);
  }
}

function profileCountry(profile) {
  const name = profile.name;
  const emoji = name.match(/[\u{1F1E6}-\u{1F1FF}]{2}/u)?.[0];
  if (emoji) {
    const code = Array.from(emoji, letter => String.fromCharCode(letter.codePointAt(0) - 0x1F1E6 + 65)).join("");
    if (flagCodes.has(code)) return code;
  }
  const normalized = name.normalize("NFKC").trim();
  const explicit = normalized.match(/(?:[\[(]([A-Za-z]{2})[\])]|(?:^|\s|[·|–—])([A-Z]{2}))$/u);
  const short = (explicit?.[1] || explicit?.[2] || "").toUpperCase();
  if (flagCodes.has(short)) return short;
  if (short === "UK") return "GB";
  const lower = normalized.toLowerCase().replace(/[ᴀʙᴄᴅᴇғɢʜɪᴊᴋʟᴍɴᴏᴘǫʀꜱᴛᴜᴠᴡʏᴢ]+[a-z]?$/u, "").trimEnd();
  for (const [label, code] of locationLabels) {
    const suffix = lower.endsWith(label) ? label : label + code.toLowerCase();
    if (lower.endsWith(suffix) && !/[\p{L}\p{N}]/u.test(lower.slice(0, -suffix.length).at(-1) || "")) return code;
  }
  const subdomains = profile.endpoint.replace(/:\d+$/, "").split(".").slice(0, -2);
  for (const subdomain of subdomains) {
    const code = subdomain.match(/^([a-z]{2})\d+$/i)?.[1].toUpperCase();
    if (flagCodes.has(code)) return code;
  }
  return profile.id === state.active && flagCodes.has(vpnCountry) ? vpnCountry : "";
}

function profileRow(profile) {
    const selected = profile.id === state.active;
    const article = row("◎", profile.name, profile.scheme.toUpperCase() + " · " + profile.endpoint);
    article.toggleAttribute("data-selected", selected);
    const code = profileCountry(profile);
    if (code) {
      const badge = article.firstElementChild;
      const flag = element("img", "server-flag");
      flag.alt = "";
      flag.src = "/flags/" + code.toLowerCase() + ".png";
      badge.title = countryNames.of(code) || code;
      badge.replaceChildren(flag);
    }
    const controls = element("div", "row-actions");
    if (profile.pingMsHttps) {
      const ping=element("span","profile-latency secondary",profile.pingMsHttps>0?profile.pingMsHttps+" мс":"Нет ответа");
      ping.dataset.rating=latencyRating(profile.pingMsHttps);
      ping.title="Время HTTPS-запроса через этот сервер";
      controls.append(ping);
    }
    if (selected) controls.append(element("span", "pill", "Выбран"));
    else {
      const select = () => perform({ action: "select", value: profile.id });
      controls.append(action("Выбрать", select));
      article.dataset.selectable = "";
      article.addEventListener("click", event => {
        if (!event.target.closest("button, a, input") && !window.getSelection()?.toString()) void select();
      });
    }
    const remove = action("Удалить", () => perform({ action: "delete", value: profile.id }));
    remove.setAttribute("aria-label", "Удалить " + profile.name);
    controls.append(remove);
    article.append(controls);
    return article;
}

function bytesLabel(value) {
  const units=["Б","КиБ","МиБ","ГиБ","ТиБ","ПиБ"];
  let unit=0;
  while(value>=1024 && unit<units.length-1){value/=1024;unit++;}
  return new Intl.NumberFormat("ru",{maximumFractionDigits:1}).format(value)+" "+units[unit];
}

function subscriptionCard(sub, open) {
  const card=element("details","subscription-card");
  card.dataset.subscription=sub.id;
  card.open=open;
  const title=element("summary","",sub.name);
  const updated=new Date(sub.updatedAt);
  if (!Number.isNaN(updated.getTime())) title.append(element("span","sub-meta","Обновлено "+updated.toLocaleString("ru")));
  card.append(title);
  if(sub.expire>0)card.append(element("p","secondary","Истекает "+new Date(sub.expire*1000).toLocaleDateString("ru")));
  if(sub.hasUsage) {
    const usage=element("div","sub-usage secondary");
    const used=(sub.upload || 0)+(sub.download || 0);
    if(sub.total>0) {
      const progress=element("progress");
      progress.max=sub.total;progress.value=Math.min(used,sub.total);
      progress.setAttribute("aria-label","Использованный трафик");
      usage.append(progress);
    }
    usage.append(element("span","",bytesLabel(used)+" / "+(sub.total?bytesLabel(sub.total):"∞")));
    card.append(usage);
  }
  if(sub.lastError)card.append(element("p","secondary",sub.lastError));
  const controls=element("div","actions");
  for(const [label,id] of [["Обновить","refresh-subscription"],["Пинг","ping-profiles"],["Лучший","select-fastest"],["Удалить","delete-subscription"]]){
    controls.append(action(label,()=>perform({action:id,value:sub.id})));
  }
  if(sub.webUrl) controls.append(action("Страница ↗",()=>openProviderPage(sub.webUrl)));
  const list=element("div","list");
  list.append(...state.profiles.filter(p=>p.subscriptionId===sub.id).map(profileRow));
  card.append(controls,list);
  return card;
}

const routeIcons = new Map();
const iconQueue = [];
let loadingIcons = 0;
function loadQueuedIcons() {
  while (loadingIcons < 3 && iconQueue.length) {
    const { path, resolve } = iconQueue.shift();
    loadingIcons++;
    void Promise.resolve().then(() => bridge()?.RouteApplicationIcon?.(path)).then(resolve, () => resolve("")).finally(() => {
      loadingIcons--;
      loadQueuedIcons();
    });
  }
}
const iconObserver = new IntersectionObserver(entries => {
  for (const {target, isIntersecting} of entries) {
    if (!isIntersecting) continue;
    iconObserver.unobserve(target);
    const path = target.dataset.iconPath;
    const app = bridge();
    if (!app?.RouteApplicationIcon) continue;
    const key = path.toLowerCase();
    if (!routeIcons.has(key)) {
      if (routeIcons.size >= 192) routeIcons.delete(routeIcons.keys().next().value);
      routeIcons.set(key, new Promise(resolve => { iconQueue.push({ path, resolve }); }));
      loadQueuedIcons();
    }
    void routeIcons.get(key).then(data => {
      if (!target.isConnected || !data) return;
      const image = element("img");
      image.alt = "";
      image.width = image.height = 24;
      image.src = "data:image/png;base64," + data;
      target.replaceChildren(image);
    });
  }
});

function routeIcon(path) {
  const icon = element("span", "route-icon", "▤");
  icon.setAttribute("aria-hidden", "true");
  icon.dataset.iconPath = path;
  iconObserver.observe(icon);
  return icon;
}

function renderApps() {
  const list = $("#apps");
  for (const icon of list.querySelectorAll("[data-icon-path]")) iconObserver.unobserve(icon);
  renderCatalog();
  if (!draft.length) {
    empty(list, "Добавьте приложения из списка программ Windows.");
    renderMatrix();
    return;
  }
  const items = draft.map(path => {
    const displayName = path.split(/[\\/]/).at(-1);
    const article = row("▤", displayName, path === displayName ? "" : path);
    article.firstElementChild.replaceWith(routeIcon(path));
    const controls = element("div", "row-actions");
    const mode = $("#route-mode").value;
    const throughVPN = enabled => mode === "all" || (mode === "selected" ? enabled : !enabled);
    const label = element("label", "app-route");
    const caption = element("span");
    const toggle = element("span", "switch");
    const input = element("input");
    input.type = "checkbox";
    input.dataset.appVpn = "";
    if (gameIsDirect(path)) input.dataset.forcedDirect = "";
    input.setAttribute("aria-label", "VPN для " + displayName);
    const updateToggle = () => {
      input.checked = !gameIsDirect(path) && throughVPN(!disabledApps.has(path));
      caption.textContent = input.checked ? "Через VPN" : "Напрямую";
      label.toggleAttribute("data-vpn", input.checked);
    };
    input.addEventListener("change", () => {
      const ruleEnabled = mode === "selected" ? input.checked : !input.checked;
      if (ruleEnabled) disabledApps.delete(path);
      else disabledApps.add(path);
      routesDirty = true;
      updateToggle();
      renderControls();
    });
    toggle.append(input, element("span"));
    label.append(caption, toggle);
    updateToggle();
    label.hidden = !!appRoutes[path];
    const remove = action("Убрать", () => {
      draft = draft.filter(item => item !== path);
      disabledApps.delete(path);
      delete appRoutes[path];
      routesDirty = true;
      renderApps();
      renderControls();
    });
    remove.setAttribute("aria-label", "Убрать " + displayName);
    controls.append(routePicker(path), label, remove);
    article.append(controls);
    return article;
  });
  list.replaceChildren(...items);
  renderMatrix();
}

function routePicker(path, immediate = false) {
  const select = element("select", "route-select");
  select.dataset.write = "";
  select.setAttribute("aria-label", "Маршрут для " + path.split(/[\\/]/).at(-1));
  const values = { "": "По режиму", ...targets };
  for (const [value, title] of Object.entries(values)) {
    const option = element("option", "", title);
    option.value = value;
    select.append(option);
  }
  select.value = appRoutes[path] || "";
  select.addEventListener("change", () => changeAppRoute(path, select.value, immediate));
  return select;
}

function destination(path) {
  if (appRoutes[path]) return appRoutes[path];
  if (gameIsDirect(path)) return "direct";
  const mode = $("#route-mode").value;
  if (mode === "all") return "vpn";
  const enabled = !disabledApps.has(path);
  return (mode === "selected" ? enabled : !enabled) ? "vpn" : "direct";
}

function gameIsDirect(path) {
  const games = state.autopilot?.settings;
  return ($("#games-direct").checked || games?.enabled && games.games) && /^(steam|steamwebhelper|cs2)\.exe$/i.test(path.split(/[\\/]/).at(-1));
}

function routeEntry(path) {
  const key = path.toLowerCase();
  const file = key.split(/[\\/]/).at(-1);
  return draft.find(entry => entry.toLowerCase() === key || entry.toLowerCase() === file);
}

function addRouteApp(path) {
  const existing = routeEntry(path);
  if (existing) return existing;
  if (draft.length >= 100) {
    message("В маршруты можно добавить до 100 программ.", "error");
    return "";
  }
  draft.push(path);
  return path;
}

function changeAppRoute(path, route, immediate) {
  if (!available || pending || state.busy) return;
  path = addRouteApp(path);
  if (!path || (appRoutes[path] || "") === route) return;
  const commit = immediate && !routesDirty;
  if (route) appRoutes[path] = route;
  else delete appRoutes[path];
  routesDirty = true;
  renderApps();
  renderControls();
  if (commit) void submitRoutes();
}

function showRouteView(view) {
  routeView = view;
  $("#route-workspace").dataset.view = view;
  $("#apps").hidden = view !== "list";
  $("#route-board").hidden = view !== "matrix";
  $("#route-note").hidden = view !== "matrix";
  for (const button of $$("[data-route-view]")) button.setAttribute("aria-pressed", String(button.dataset.routeView === view));
  renderCatalog();
  if (view === "matrix") renderMatrix();
  renderControls();
}

function bindAppDrag(card, path) {
  card.draggable = true;
  card.addEventListener("dragstart", event => {
    if (!available || pending || state.busy || event.target.closest("select, button")) {
      event.preventDefault();
      return;
    }
    draggingApp = path;
    event.dataTransfer.effectAllowed = "move";
    event.dataTransfer.setData("text/plain", path.split(/[\\/]/).at(-1));
    card.classList.add("dragging");
  });
  card.addEventListener("dragend", () => {
    draggingApp = "";
    card.classList.remove("dragging");
    for (const item of $$("[data-route-lane]")) item.removeAttribute("data-drop");
  });
}

async function loadRouteCatalog() {
  const app = bridge();
  if (!app?.ListRouteApplications || catalogLoading) return;
  catalogFailed = false;
  catalogLoading = true;
  renderCatalog();
  try {
    const list = await app.ListRouteApplications();
    catalog = { open: list.open || [], all: list.all || [] };
  } catch {
    catalogFailed = true;
  } finally {
    catalogLoading = false;
    renderCatalog();
    renderControls();
  }
}

function renderCatalog() {
  const container = $("#catalog-apps");
  for (const icon of container.querySelectorAll("[data-icon-path]")) iconObserver.unobserve(icon);
  const position = container.scrollTop;
  $("#refresh-catalog").disabled = catalogLoading;
  const query = $("#search-catalog").value.trim().toLowerCase();
  const items = catalog[catalogView].filter(app => (app.name + " " + app.path).toLowerCase().includes(query));
  if (items.length === 0) {
    const text = catalogLoading ? "Читаем программы Windows…" : catalogFailed ? "Список Windows недоступен. Можно добавить .exe вручную." :
      query ? "Совпадений нет." : catalogView === "open" ? "Открытые программы не найдены." : "Программы не найдены.";
    container.replaceChildren(element("p", "secondary catalog-message", text));
    return;
  }
  container.replaceChildren(...items.map(app => {
    const card = element("article", "catalog-app");
    card.title = app.path;
    card.append(routeIcon(app.path), element("strong", "", app.name));
    const add = action(routeEntry(app.path) ? "Добавлено" : "Добавить", () => {
      if (routeEntry(app.path) || !addRouteApp(app.path)) return;
      routesDirty = true;
      renderApps();
      renderControls();
    });
    add.dataset.catalogAdd = app.path;
    add.setAttribute("aria-label", "Добавить " + app.name);
    card.append(add);
    if (routeView === "matrix") bindAppDrag(card, app.path);
    return card;
  }));
  container.scrollTop = position;
}

function renderMatrix() {
  const board = $("#route-board");
  for (const icon of board.querySelectorAll("[data-icon-path]")) iconObserver.unobserve(icon);
  if (routeView !== "matrix") { board.replaceChildren(); return; }
  const lanes = Object.entries(targets).map(([route, title]) => {
    const lane = element("section", "route-lane");
    lane.dataset.routeLane = route;
    lane.setAttribute("aria-label", title);
    const paths = draft.filter(path => destination(path) === route);
    const heading = element("header", "lane-heading");
    heading.append(element("h3", "", title), element("span", "secondary", String(paths.length)));
    lane.append(heading);
    for (const path of paths) {
      const name = path.split(/[\\/]/).at(-1);
      const card = element("article", "route-card");
      bindAppDrag(card, path);
      card.append(routeIcon(path), element("strong", "", name), routePicker(path, true));
      lane.append(card);
    }
    if (paths.length === 0) lane.append(element("p", "route-empty secondary", "Перетащите программу из каталога"));
    lane.addEventListener("dragover", event => {
      if (!draggingApp || pending || state.busy) return;
      event.preventDefault();
      event.dataTransfer.dropEffect = "move";
      lane.setAttribute("data-drop", "");
    });
    lane.addEventListener("dragleave", event => {
      if (!lane.contains(event.relatedTarget)) lane.removeAttribute("data-drop");
    });
    lane.addEventListener("drop", event => {
      event.preventDefault();
      const path = draggingApp;
      draggingApp = "";
      lane.removeAttribute("data-drop");
      if (path) changeAppRoute(path, route, true);
    });
    return lane;
  });
  board.replaceChildren(...lanes);
}

function renderDomains() {
  const list = $("#domain-rules");
  list.replaceChildren(...Object.entries(domainRoutes).map(([domain, route]) => {
    const item = element("div", "domain-rule");
    const clear = action("Убрать", () => {
      delete domainRoutes[domain];
      routesDirty = true;
      renderDomains();
      renderControls();
    });
    clear.setAttribute("aria-label", "Убрать " + domain);
    item.append(element("strong", "", domain), element("span", "secondary", targets[route]), clear);
    return item;
  }));
}

function submitRoutes() {
  const presets = Object.fromEntries(Object.entries(routePresets).map(([key, id]) => [key, $(id).checked]));
  const routing = { mode: $("#route-mode").value, apps: draft, disabledApps: [...disabledApps], appRoutes, domainRoutes, ...presets };
  return perform({ action: "routing", routing }, () => { routesDirty = false; });
}

function renderChecks() {
  const list = $("#checks");
  if (!state.checks.length) {
    empty(list, "Результаты появятся после проверки.");
    return;
  }
  list.replaceChildren(...state.checks.map(check => {
    const article = row(check.ok ? "✓" : "·", check.name, check.detail);
    const signal = element("span", "pill", check.ok ? "Доступен" : "Не прошёл");
    signal.toggleAttribute("data-on", check.ok);
    article.append(signal);
    return article;
  }));
}

function setZapretDocument(doc) {
  zapretDocument = doc;
  $("#zapret-document").hidden = !doc;
  if (!doc) return;
  const editor = $("#zapret-text");
  editor.value = doc.text;
  zapretDocument.text = editor.value;
  const source = doc.edited ? "Ваш список" : "Список Flowseal";
  $("#zapret-list-label").textContent = doc.name + " · " + source;
}

function renderControls() {
  const blocked = !available || pending || !!state.busy;
  $("#install-hpwnr").disabled = blocked || !bridge()?.InstallHappDecoder;
  $("#profile-input").readOnly = pendingAction === "import";
  $("#vpn-file").disabled = blocked || !bridge()?.ReadVPNConfig;
  $("#copy-local-proxy").disabled = blocked || !state.proxyUrl;
  $("#roblox-route").disabled = blocked;
  $("#roblox-route").checked = !!state.routing.robloxProxy;
  $("#rutracker-vpn").disabled = blocked;
  $("#rutracker-vpn").checked = !!state.routing.ruTrackerProxy;
  $("#rutracker-zapret").disabled = blocked;
  $("#rutracker-zapret").checked = !!state.zapret?.ruTracker;
  $("#warp-enabled").disabled = blocked || warpBusy || !["connected", "disconnected"].includes(warpState);
  for (const control of $$("[data-toggle], [data-module], [data-action], [data-write], [data-bypass], #auto-update, #import-form [type=submit], #route-mode, #choose-app, #domain-form :is(input,select,button), .rule-toggles input, #autopilot, #reset-network")) {
    control.disabled = blocked;
  }
  for (const toggle of $$("[data-app-vpn]")) toggle.disabled = blocked || $("#route-mode").value === "all" || "forcedDirect" in toggle.dataset;
  for (const button of $$("[data-catalog-add]")) button.disabled = blocked || !!routeEntry(button.dataset.catalogAdd);
  $("#zapret-game").disabled = blocked;
  $("#zapret-ipset").disabled = blocked;
  $("#zapret-spotify-covers").disabled = blocked;
  $("#save-zapret-options").disabled = blocked || !zapretOptionsDirty;
  $("#zapret-strategy").disabled = blocked || !state.strategies?.length;
  $("#apply-zapret-strategy").disabled = blocked || !state.strategies?.length || $("#zapret-strategy").value === state.strategy;
  $("#load-strategies").hidden = !!state.strategies?.length;
  $("#save-dns-settings").disabled = blocked || !dnsDirty;
  const cleanupBlocked = blocked || !!state.modules.zapret || !selectedConflicts().length;
  $("#stop-legacy").disabled = cleanupBlocked;
  $("#delete-legacy").disabled = cleanupBlocked;
  for (const input of $$("#legacy-conflicts input")) input.disabled = blocked || !!state.modules.zapret;
  const edited = zapretDocument && $("#zapret-text").value !== zapretDocument.text;
  $("#zapret-list").disabled = blocked || !!edited;
  $("#open-zapret-list").disabled = blocked || !!edited;
  $("#save-zapret-list").disabled = blocked || !edited;
  $("#discard-zapret-edits").disabled = blocked || !edited;
  $("#reset-zapret-list").disabled = blocked || !zapretDocument?.edited || !!edited;
  $("#open-telegram").disabled = blocked || !state.telegramLink;
  $("#copy-telegram").disabled = blocked || !state.telegramLink;
  $("#save-routes").disabled = blocked || !routesDirty;
  const saveStatus = $("#route-save-status");
  const status = pendingAction === "routing" ? "Применяем маршруты…" :
    !available ? "Служба UniNet недоступна" : routesDirty ? "Есть несохранённые изменения" : "Маршруты сохранены";
  if (saveStatus.textContent !== status) saveStatus.textContent = status;
  saveStatus.toggleAttribute("data-dirty", routesDirty && pendingAction !== "routing");
  const modeHint = $("#route-mode-hint");
  const hint = routeModeHints[$("#route-mode").value] || "";
  if (modeHint.textContent !== hint) modeHint.textContent = hint;
  $("#save-autopilot").disabled = blocked || !autopilotDirty;
  $("#refresh-all-subscriptions").disabled = blocked || !state.subscriptions?.length;
  for (const id of ["#external-mode","#encrypted-external","#external-form button"]) $(id).disabled=blocked;
  $("#master-toggle").disabled = blocked;
  $("#master-settings").disabled = blocked;
  $("#save-master").disabled = blocked;
  const selected = state.masterModules || ["zapret", "telegram"];
  $("#master-toggle").textContent = selected.length && selected.every(id => state.modules[id]) ? "Выключить всё" : "Включить всё";
  const health = $("#service-status");
  health.toggleAttribute("data-ok", available);
  health.lastElementChild.textContent = available ? "Служба подключена" : "Служба недоступна";
  const count = Object.values(state.modules).filter(Boolean).length;
  $("#active-status").textContent = state.busy || "Активные модули · " + (count + (warpState === "connected" ? 1 : 0));
}

function renderWarp() {
  const known = ["connected", "disconnected", "connecting", "disconnecting"].includes(warpState);
  $("#warp-card").toggleAttribute("data-active", warpState === "connected");
  $("#warp-switch").hidden = !known;
  $("#warp-enabled").checked = warpState === "connected";
  const labels = {
    connected: "Клиент подключён",
    disconnected: "Клиент готов к подключению",
    connecting: "Подключается…",
    disconnecting: "Отключается…",
    missing: "Требуется официальный клиент Cloudflare",
    external: "Управление через приложение Cloudflare",
    unknown: "Проверьте настройки клиента Cloudflare",
  };
  $("#warp-status").textContent = labels[warpState] || "Клиент Cloudflare";
  $("#warp-open").textContent = warpState === "missing" ? "Установить WARP ↗" : "Клиент WARP ↗";
  renderControls();
}

async function refreshWarp() {
  const app = bridge();
  if (!app?.WarpStatus || warpBusy) return;
  warpBusy = true;
  try { warpState = await app.WarpStatus(); }
  catch { warpState = "unknown"; }
  finally { warpBusy = false; renderWarp(); }
}

function renderVPNFlag() {
  const flag = $("#vpn-flag");
  const country = $("#flag-enabled").checked ? vpnCountry : "";
  if (country !== flag.dataset.country) {
    flag.dataset.country = country;
    flag.hidden = true;
    if (country) {
      const image = new Image();
      image.onload = () => {
        if (flag.dataset.country !== country) return;
        flagTexture = image;
        flag.hidden = false;
        syncFlagAnimation();
      };
      image.src = "/flags/" + country.toLowerCase() + ".png";
    }
  }
  syncFlagAnimation();
}

let flagTexture;
let flagFrame = 0;
let lastFlagPaint = 0;
const staticFlag = matchMedia("(prefers-reduced-motion: reduce)");
let paintedFlag;
function syncFlagAnimation() {
  const flag = $("#vpn-flag");
  if (flag.hidden || currentPage !== "overview" || !flagTexture) {
    cancelAnimationFrame(flagFrame);
    flagFrame = 0;
    return;
  }
  if (staticFlag.matches || document.hidden || !document.hasFocus()) {
    cancelAnimationFrame(flagFrame);
    flagFrame = 0;
    if (paintedFlag !== flagTexture) paintFlag(0);
  } else if (!flagFrame) {
    flagFrame = requestAnimationFrame(animateFlag);
  }
}

function animateFlag(time) {
  if (time - lastFlagPaint >= 58) {
    paintFlag(time / 680);
    lastFlagPaint = time;
  }
  flagFrame = requestAnimationFrame(animateFlag);
}

function paintFlag(phase) {
  const flag = $("#vpn-flag");
  const ctx = flag.getContext("2d");
  if (!ctx) return;
  paintedFlag = flagTexture;
  const count = 48;
  const scale = flag.width / 400;
  const width = 370;
  const height = Math.min(190, width * flagTexture.height / flagTexture.width);
  const top = (272 - height) / 2;
  const xStep = width / count;
  const sourceStep = flagTexture.width / count;
  ctx.setTransform(scale, 0, 0, scale, 0, 0);
  ctx.clearRect(0, 0, 400, 272);
  for (let i = 0; i < count; i++) {
    const u = i / count;
    const angle = phase - u * 10.2;
    const amplitude = Math.pow(u, .82);
    const y = top + amplitude * (Math.sin(angle) * 27 + Math.sin(angle * 1.8) * 5);
    const h = height * (1 + .10 * amplitude * Math.cos(angle + .52));
    const x = 10 + i * xStep;
    ctx.drawImage(flagTexture, i * sourceStep, 0, sourceStep, flagTexture.height, x, y, xStep + .5, h);
    ctx.fillStyle = Math.cos(angle) >= 0 ? "white" : "black";
    ctx.globalAlpha = Math.abs(Math.cos(angle) * amplitude * .22);
    ctx.fillRect(x, y, xStep + .5, h);
    ctx.globalAlpha = 1;
  }
}
function renderZapretProgress(progress) {
  const block = $("#zapret-progress");
  block.hidden = !progress;
  if (!progress) return;
  $("#zapret-progress-label").textContent = "Стратегия " + progress.current + " из " + progress.total + " · " + progress.name;
  const bar = block.querySelector("progress");
  bar.max = progress.total;
  bar.value = progress.current;
}

function selectedConflicts() {
  return $$("#legacy-conflicts input:checked").map(input => input.value);
}

function renderConflicts() {
  const target = $("#legacy-conflicts");
  const checked = new Set(selectedConflicts());
  const conflicts = state.conflicts || [];
  target.replaceChildren(...conflicts.map(item => {
    const row = element("label", "conflict-row");
    if (!item.shared) {
      const input = element("input");
      input.type = "checkbox";
      input.value = item.name;
      input.checked = checked.has(item.name);
      row.append(input);
    }
    const info = element("span", "conflict-info");
    info.append(element("strong", "", item.displayName || item.name), element("span", "secondary", item.path));
    row.append(info, element("span", "pill", item.shared ? "Общий драйвер" : item.running ? "Запущена" : "Остановлена"));
    return row;
  }));
  if (scannedConflicts && !conflicts.length) target.append(element("p", "secondary", "Сторонние службы перехвата не найдены."));
  $("#legacy-actions").hidden = !conflicts.some(item => !item.shared);
}

function applyState(next) {
  const { pingMs, zapretList, ...snapshot } = next;
  const ping = $("#vpn-ping");
  ping.hidden = !snapshot.modules.vpn;
  vpnCountry = snapshot.modules.vpn && /^[A-Z]{2}$/.test(snapshot.country || "") ? snapshot.country : "";
  ping.lastElementChild.textContent = (vpnCountry ? vpnCountry + " · " : "") + (pingMs > 0 ? pingMs + " мс" : pingMs < 0 ? "Нет ответа" : "—");
  renderVPNFlag();
  renderZapretProgress(snapshot.zapretProgress);
  ping.dataset.rating = !pingMs || pingMs < 0 ? "" : pingMs <= 80 ? "fast" : pingMs <= 180 ? "middle" : "slow";
  const nextFingerprint = JSON.stringify(snapshot);
  const reconnecting = !available;
  available = true;
  if (fingerprint === nextFingerprint) {
    if (reconnecting) renderControls();
    return;
  }
  fingerprint = nextFingerprint;
  state = { ...snapshot, profiles: snapshot.profiles || [], checks: snapshot.checks || [] };
  const robloxEnabled = !!state.routing.robloxProxy;
  $("#roblox-card").toggleAttribute("data-active", robloxEnabled && (!!state.modules.vpn || !!state.robloxDns));
  $("#roblox-status").textContent = !robloxEnabled ? "Точечный DNS для иконок и аватарок" :
    state.robloxDns && state.modules.vpn ? "DNS и маршрут VPN активны" :
    state.robloxDns ? "Точечный DNS активен" :
    state.modules.vpn ? "Маршрут VPN активен · DNS не запущен" : "Правило сохранено · DNS не запущен";
  const trackerVPN = state.routing.ruTrackerProxy && state.modules.vpn;
  const trackerZapret = state.zapret?.ruTracker && state.modules.zapret;
  $("#rutracker-card").toggleAttribute("data-active", !!(trackerVPN || trackerZapret));
  $("#rutracker-status").textContent = trackerVPN ? "Сайт через VPN UniNet" :
    trackerZapret ? "Домен в активном списке Zapret" :
    state.routing.ruTrackerProxy ? "Правило сохранено · подключите VPN UniNet" :
    state.zapret?.ruTracker ? "Домен добавлен · подключите Zapret" : "Маршрут для rutracker.org";
  const robloxResults = $("#roblox-results");
  const checks = state.robloxChecks || [];
  robloxResults.hidden = !checks.length;
  robloxResults.replaceChildren(...checks.map(result => {
    const line = element("li");
    const signal = element("span", "signal", result.ok ? "✓" : "×");
    signal.toggleAttribute("data-ok", result.ok);
    line.append(signal, document.createTextNode(result.name + " · " + result.detail));
    return line;
  }));
  for (const card of $$("[data-module-card]")) card.toggleAttribute("data-active", !!state.modules[card.dataset.moduleCard]);
  for (const name of ["vpn", "zapret"]) {
    const on = !!state.modules[name];
    const pill = $("#" + name + "-state");
    pill.textContent = on ? (name === "vpn" ? "Ядро запущено" : "Включён") : name==="vpn"&&state.externalMode?"Внешний TUN":"Отключён";
    pill.toggleAttribute("data-on", on);
  }
  for (const button of $$("[data-toggle]")) {
    const module = button.dataset.toggle;
    const label = module === "zapret" ? "Zapret" : "VPN";
    button.textContent = (state.modules[module] ? "Отключить " : "Подключить ") + label;
  }
  $("#external-mode").textContent=state.externalMode?"Вернуться к VPN UniNet":"Внешний VPN без TUN UniNet";
  $("#external-status").textContent=state.externalMode?"Маршрут задаёт внешний клиент. Локальные модули доступны.":"";
  for (const input of $$("[data-module]")) input.checked = !!state.modules[input.dataset.module];
  for (const button of $$("[data-bypass]")) {
    const module = button.dataset.bypass;
    button.hidden = state.routing.mode !== "all";
    button.setAttribute("aria-pressed", String(!!state.routing[module + "Direct"]));
  }
  for (const name of ["zapret", "telegram"]) $("#" + name + "-version").textContent = state.versions[name] || "";
  $("#zapret-summary").textContent = state.strategy ? "Flowseal · " + state.strategy.replace(/\.bat$/i, "") : "Flowseal · YouTube и Discord";
  const profile = state.profiles.find(item => item.id === state.active);
  $("#vpn-summary").textContent = profile ? profile.name + " · " + routeNames[state.routing.mode] : "Импортируйте ключ или подписку.";
  $("#auto-update").checked = state.autoUpdate;
  const strategy = $("#zapret-strategy");
  const names = state.strategies || [];
  if (strategy.dataset.active !== (state.strategy || "") || [...strategy.options].slice(1).map(option => option.value).join("\n") !== names.join("\n") || !strategy.options.length) {
    strategy.dataset.active = state.strategy || "";
    strategy.replaceChildren(new Option(names.length ? "Выберите стратегию" : "Стратегии не загружены", ""),
      ...names.map(name => new Option(name.replace(/\.bat$/i, ""), name)));
    strategy.value = names.includes(state.strategy) ? state.strategy : "";
  }
  if (!dnsDirty && state.dnsSettings) {
    $("#dns-profile").value = state.dnsSettings.profile;
    $("#dns-backup").checked = state.dnsSettings.backup;
    $("#dns-domains").value = (state.dnsSettings.domains || []).join("\n");
  }
  if (!zapretOptionsDirty) {
    $("#zapret-game").value = state.zapret?.game || "disabled";
    $("#zapret-ipset").value = state.zapret?.ipset || "none";
    $("#zapret-spotify-covers").checked = !!state.zapret?.spotifyCovers;
  }
  if (!routesDirty) {
    draft = [...(state.routing.apps || [])];
    disabledApps = new Set(state.routing.disabledApps || []);
    appRoutes = { ...state.routing.appRoutes };
    domainRoutes = { ...state.routing.domainRoutes };
    $("#route-mode").value = state.routing.mode;
    for (const [key, id] of Object.entries(routePresets)) $(id).checked = Boolean(state.routing[key]);
  }
  const auto = state.autopilot;
  if (!autopilotDirty) {
    for (const [key, id] of Object.entries(autoControls)) $(id).checked = auto?.settings?.[key] ?? key !== "enabled";
  }
  const managed = [];
  if (auto?.zapret) managed.push("Zapret");
  if (auto?.telegram) managed.push("TG WS Proxy");
  if (auto?.games) managed.push("Игровой обход");
  $("#autopilot-status").textContent = auto?.waitingZapret ? "Подберите стратегию Zapret один раз, чтобы автопилот мог его запускать." :
    managed.length ? "Автопилот активировал " + managed.join(", ") : auto?.settings?.enabled ? "Ожидает запуска приложений." : "Выключен";
  renderVisibleState();
  renderControls();
}

function renderVisibleState() {
  let view, render;
  if (currentPage === "vpn") {
    view = [state.profiles, state.subscriptions, state.active, vpnCountry];
    render = renderProfiles;
  } else if (currentPage === "routing" && !routesDirty) {
    view = state.routing;
    render = () => { renderApps(); renderDomains(); };
  } else if (currentPage === "diagnostics") {
    view = [state.checks, state.conflicts, scannedConflicts];
    render = () => { renderChecks(); renderConflicts(); };
  }
  if (!render) return;
  const key = JSON.stringify(view);
  if (key === renderedViews.get(currentPage)) return;
  renderedViews.set(currentPage, key);
  render();
}

async function refresh() {
  const showsProgress = () => ["test", "test-quick", "update"].includes(pendingAction);
  if (stateRequest || (pending && !showsProgress())) return;
  const app = bridge();
  if (!app) return;
  stateRequest = true;
  const revision = actionRevision;
  try {
    const next = await app.Call({ action: "state" });
    if (revision !== actionRevision) return;
    if (pending) {
      if (showsProgress()) renderZapretProgress(next.zapretProgress);
      return;
    }
    applyState(next);
    if (noticeKind === "service") message("");
  } catch (err) {
    if (pending || revision !== actionRevision) return;
    available = false;
    renderControls();
    message(errorText(err), "service");
  } finally {
    stateRequest = false;
  }
}

async function readStartup() {
  const input = $("#startup-enabled");
  const app = bridge();
  if (!app?.StartupEnabled || startupLoading) return;
  startupLoading = true;
  input.disabled = true;
  try {
    input.checked = await app.StartupEnabled();
    input.disabled = false;
  } catch (err) {
    message(errorText(err), "error");
  } finally {
    startupLoading = false;
  }
}

const trayFields = { hideOnClose: "#tray-close", startHidden: "#tray-start" };
async function readTray() {
  const app = bridge();
  if (!app?.TrayPreferences || trayLoading) return;
  trayLoading = true;
  try {
    const preferences = await app.TrayPreferences();
    for (const [key, id] of Object.entries(trayFields)) {
      $(id).checked = preferences[key];
      $(id).disabled = false;
    }
  } catch (err) { message(errorText(err), "error"); }
  finally { trayLoading = false; }
}

async function loadGuides() {
  const body = $("#guide-body");
  const app = bridge();
  if (!app?.GuidesHTML || guidesLoading || body.dataset.loaded) return;
  guidesLoading = true;
  body.textContent = "Загружаем гайды…";
  try {
    body.innerHTML = await app.GuidesHTML();
    body.dataset.loaded = "true";
    const toc = $("#guide-toc");
    for (const [index, heading] of [...body.querySelectorAll("h2,h3")].entries()) {
      if (!heading.id) heading.id = "guide-section-" + index;
      const link = element("a", "", heading.textContent);
      link.href = "#" + heading.id;
      if (heading.tagName === "H3") link.className = "guide-subsection";
      toc.append(link);
    }
    toc.hidden = !toc.children.length;
  } catch { body.textContent = "Гайды не загрузились. Попробуйте открыть вкладку ещё раз."; }
  finally { guidesLoading = false; }
}

async function happStep(work, timeout, detail, signal) {
  let timer;
  const canceled = () => !signal || signal.aborted;
  let onAbort;
  try {
    if (canceled()) throw Error("Ожидание импорта отменено.");
    const stop = new Promise((_, reject) => {
      onAbort = () => reject(Error("Ожидание импорта отменено."));
      signal.addEventListener("abort", onAbort, { once: true });
      timer = setTimeout(() => reject(Error(detail)), timeout);
    });
    return await Promise.race([stop, work()]);
  } finally {
    clearTimeout(timer);
    if (onAbort) signal.removeEventListener("abort", onAbort);
  }
}

async function perform(req, success, installDecoder = false) {
  const app = bridge();
  if (!app || !available || pending || state.busy) return false;
  pending = true;
  actionRevision++;
  pendingAction = req.action;
  const importing = req.action === "import";
  if (importing) {
    importAttempt = { id: String(crypto.getRandomValues(new Uint32Array(2))), controller: new AbortController(), started: false };
    req.importId = importAttempt.id;
  }
  message(installDecoder ? "Загружаем hpwnr с GitHub…" : importing ? "Читаем подписку или ключ…" : actionNames[req.action] || "Применяем изменения…", "pending");
  renderControls();
  try {
    if (installDecoder) {
      await happStep(() => app.InstallHappDecoder(), 37000, "Не удалось загрузить hpwnr вовремя.", importAttempt.controller.signal);
      message("Читаем подписку через hpwnr…", "pending");
    }
    if (importing) importAttempt.started = true;
    const next = importing
      ? await happStep(() => app.Call(req), 33000, "UniNet не получил ответ об импорте. Проверьте список серверов перед повтором.", importAttempt.controller.signal)
      : await app.Call(req);
    success?.(next);
    fingerprint = "";
    applyState(next);
    message(importing ? "Серверы добавлены." : ["test", "test-quick"].includes(req.action) ? "Стратегия выбрана." : "");
    return true;
  } catch (err) {
    const detail=errorText(err);
    if (importing && /зашифрованную подписку Happ|ограничил импорт этой ссылки Happ|ссылку активации Happ/i.test(detail)) {
      encryptedImport=true;
      happRestriction = /ссылку активации Happ/i.test(detail) ? "relay" : /ограничил импорт/i.test(detail) ? "provider" : "";
      showImportHelp();
      message(happRestriction ? "Серверы не добавлены. Подробнее под полем импорта." : "");
    } else message(detail,importing?"import-error":"error");
    return false;
  } finally {
    importAttempt = undefined;
    pending = false;
    actionRevision++;
    pendingAction = "";
    fingerprint = "";
    renderControls();
    await refresh();
  }
}

document.addEventListener("click", event => {
  const button = event.target.closest("button");
  if (!button) return;
  if (button.dataset.page) showPage(button.dataset.page, !button.closest("nav"));
  if (button.dataset.action) {
    const action = button.dataset.action;
    void perform({ action }, action === "conflict-scan" ? () => { scannedConflicts = true; } : undefined);
  }
  if (button.dataset.bypass) {
    void perform({ action: "bypass", module: button.dataset.bypass, enabled: button.getAttribute("aria-pressed") !== "true" });
  }
  if (button.dataset.window) void windowAction(button.dataset.window);
  if (button.dataset.routeView) showRouteView(button.dataset.routeView);
  if (button.dataset.catalogView) {
    catalogView = button.dataset.catalogView;
    for (const tab of $$("[data-catalog-view]")) tab.setAttribute("aria-pressed", String(tab === button));
    renderCatalog();
    renderControls();
  }
  if (button.dataset.toggle) {
    const module = button.dataset.toggle;
    if (module==="vpn"&&state.externalMode){showPage("vpn",true);openExternalPanel();return;}
    if (module === "vpn" && !state.active) {
      showPage("vpn", true);
      $("#profile-input").focus();
      return;
    }
    void perform({ action: "toggle", module, enabled: !state.modules[module] });
  }
});

async function windowAction(action) {
  const app = bridge();
  if (!app?.WindowAction) return;
  try {
    const maximized = await app.WindowAction(action);
    const button = $("[data-window=maximize]");
    button.toggleAttribute("data-maximized", maximized);
    button.setAttribute("aria-label", maximized ? "Восстановить окно" : "Развернуть");
  } catch (err) { message(errorText(err), "error"); }
}

$(".top").addEventListener("dblclick", event => {
  if (!event.target.closest("button, select, label")) void windowAction("maximize");
});
for (const input of $$("[data-module]")) {
  input.addEventListener("change", () => perform({ action: "toggle", module: input.dataset.module, enabled: input.checked }));
}
$("#auto-update").addEventListener("change", event => perform({ action: "auto", enabled: event.target.checked }));
$("#roblox-route").addEventListener("change", event => void perform({ action: "roblox-route", enabled: event.target.checked }));
for (const id of ["rutracker-vpn", "rutracker-zapret"]) {
  $("#" + id).addEventListener("change", event => void perform({ action: id, enabled: event.target.checked }));
}
$("#open-rutracker").addEventListener("click", () => void openProviderPage("https://rutracker.org/"));
$("#startup-enabled").addEventListener("change", async event => {
  const input = event.target;
  const enabled = input.checked;
  startupLoading = true;
  input.disabled = true;
  try { await bridge().SetStartup(enabled); }
  catch (err) { input.checked = !enabled; message(errorText(err), "error"); }
  finally { startupLoading = false; input.disabled = false; }
});
const hotkeyInput = $("#quick-hotkey");
const hotkeyStatus = $("#hotkey-status");
let savedHotkey = "";

async function readQuickHotkey() {
  const app = bridge();
  if (!app?.QuickHotkey) return;
  try {
    const info = await app.QuickHotkey();
    hotkeyInput.value = savedHotkey = info.binding;
    hotkeyInput.disabled = false;
    $("#reset-hotkey").disabled = false;
    $("#save-hotkey").disabled = info.active;
    hotkeyStatus.textContent = info.active ? "" : "Сочетание пока не зарегистрировано. Попробуйте сохранить его или выберите другое.";
  } catch (err) { hotkeyStatus.textContent = errorText(err); }
}

hotkeyInput.addEventListener("keydown", event => {
  if (event.key === "Tab" || event.key === "Escape") return;
  event.preventDefault();
  event.stopPropagation();
  if (!event.ctrlKey && !event.altKey && !event.metaKey) return;
  const key = /^(?:Key[A-Z]|Digit[0-9]|F(?:[1-9]|1[0-2]))$/.test(event.code) ? event.code.replace(/^(?:Key|Digit)/, "") : "";
  if (!key) return;
  hotkeyInput.value = [event.ctrlKey && "Ctrl", event.shiftKey && "Shift", event.altKey && "Alt", event.metaKey && "Win", key].filter(Boolean).join("+");
  $("#save-hotkey").disabled = false;
  hotkeyStatus.textContent = "Нажмите «Сохранить», чтобы применить сочетание.";
});
$("#reset-hotkey").addEventListener("click", () => {
  hotkeyInput.value = "Ctrl+Shift+Alt+U";
  $("#save-hotkey").disabled = false;
  hotkeyStatus.textContent = "Нажмите «Сохранить», чтобы применить сочетание.";
});
$("#hotkey-form").addEventListener("submit", async event => {
  event.preventDefault();
  const save = $("#save-hotkey");
  if (save.disabled || !bridge()?.SetQuickHotkey) return;
  save.disabled = hotkeyInput.disabled = $("#reset-hotkey").disabled = true;
  try {
    await bridge().SetQuickHotkey(hotkeyInput.value);
    savedHotkey = hotkeyInput.value;
    hotkeyStatus.textContent = "Сочетание сохранено.";
  } catch (err) {
    save.disabled = false;
    hotkeyStatus.textContent = errorText(err) + (savedHotkey ? " · Сохранённое сочетание: " + savedHotkey : "");
  } finally {
    hotkeyInput.disabled = $("#reset-hotkey").disabled = false;
  }
});
for (const id of Object.values(trayFields)) {
  $(id).addEventListener("change", async event => {
    const input = event.target;
    const preferences = Object.fromEntries(Object.entries(trayFields).map(([key, selector]) => [key, $(selector).checked]));
    const fields = Object.values(trayFields).map($);
    trayLoading = true;
    fields.forEach(field => { field.disabled = true; });
    try { await bridge().SetTrayPreferences(preferences); }
    catch (err) { input.checked = !input.checked; message(errorText(err), "error"); }
    finally {
      fields.forEach(field => { field.disabled = false; });
      trayLoading = false;
    }
  });
}
const flagSetting = $("#flag-enabled");
try { flagSetting.checked = localStorage.getItem("uninet-vpn-flag") !== "off"; } catch {}
flagSetting.addEventListener("change", () => {
  try { localStorage.setItem("uninet-vpn-flag", flagSetting.checked ? "on" : "off"); } catch {}
  renderVPNFlag();
});
staticFlag.addEventListener("change", syncFlagAnimation);
$("#open-dns-settings").addEventListener("click", () => {
  showPage("settings", true);
  const panel = $("#dns-settings");
  panel.open = true;
  panel.scrollIntoView({ block: "nearest" });
  $("#dns-profile").focus({ preventScroll: true });
});
$("#dns-form").addEventListener("input", () => { dnsDirty = true; renderControls(); });
$("#dns-form").addEventListener("submit", event => {
  event.preventDefault();
  const domains = [];
  for (const line of $("#dns-domains").value.split(/\r?\n/)) {
    const name = line.trim();
    if (!name) continue;
    try {
      if (/[\s:/?#@%\\]/.test(name)) throw Error();
      domains.push(new URL("https://" + name).hostname);
    } catch { message("Проверьте домен «" + name + "». Укажите только имя сайта.", "error"); return; }
  }
  void perform({ action: "dns-settings", dns: { profile: $("#dns-profile").value, domains, backup: $("#dns-backup").checked } },
    () => { dnsDirty = false; });
});
$("#zapret-strategy").addEventListener("change", renderControls);
$("#apply-zapret-strategy").addEventListener("click", () => perform({ action: "zapret-strategy", value: $("#zapret-strategy").value }));
$("#legacy-conflicts").addEventListener("change", renderControls);
$("#stop-legacy").addEventListener("click", () => perform({ action: "conflict-cleanup", modules: selectedConflicts() }));
$("#delete-legacy").addEventListener("click", () => {
  legacySelection = selectedConflicts();
  $("#legacy-selection").textContent = legacySelection.join(", ");
  const dialog = $("#legacy-dialog");
  dialog.returnValue = "";
  dialog.showModal();
});
$("#legacy-dialog").addEventListener("close", event => {
  if (event.currentTarget.returnValue === "delete") void perform({ action: "conflict-cleanup", modules: legacySelection, enabled: true });
  legacySelection = [];
});
$("#open-defender").addEventListener("click", async () => {
  try { await bridge().OpenDefenderSettings(); }
  catch (err) { message(errorText(err), "error"); }
});
$("#guides").addEventListener("click", event => {
  const link = event.target.closest("a[href]");
  if (!link) return;
  event.preventDefault();
  const target = link.getAttribute("href");
  if (target.startsWith("#")) {
    try {
      const body = $("#guide-body");
      const heading = document.getElementById(decodeURIComponent(target.slice(1)));
      if (!heading || !body.contains(heading)) return;
      body.scrollTo({
        top: body.scrollTop + heading.getBoundingClientRect().top - body.getBoundingClientRect().top - 12,
        behavior: staticFlag.matches ? "instant" : "smooth"
      });
      for (const entry of $$("#guide-toc a")) {
        if (entry.hash === link.hash) entry.setAttribute("aria-current", "location");
        else entry.removeAttribute("aria-current");
      }
    } catch {}
  } else if (link.protocol === "https:") {
    void openProviderPage(link.href);
  }
});
$("#master-toggle").addEventListener("click", () => {
  const selected = state.masterModules || ["zapret", "telegram"];
  void perform({ action: "master", enabled: !selected.every(id => state.modules[id]) });
});
$("#master-settings").addEventListener("click", () => {
  const selected = state.masterModules || ["zapret", "telegram"];
  for (const checkbox of $$("#master-form input")) checkbox.checked = selected.includes(checkbox.value);
  $("#master-error").textContent = "";
  $("#master-dialog").showModal();
});
$("#cancel-master").addEventListener("click", () => $("#master-dialog").close());
$("#master-form").addEventListener("submit", async event => {
  event.preventDefault();
  const modules = $$("#master-form input:checked").map(input => input.value);
  if (!modules.length) {
    $("#master-error").textContent = "Выберите хотя бы один модуль.";
    return;
  }
  $("#master-error").textContent = "";
  const ok = await perform({ action: "master-options", modules });
  if (ok) $("#master-dialog").close();
  else $("#master-error").textContent = $("#notice").textContent;
});
$("#import-form").addEventListener("submit", event => {
  event.preventDefault();
  importVPN();
});
function importVPN(installDecoder = false) {
  const input = $("#profile-input");
  const value = input.value;
  if (!value.trim()) return;
  void perform({ action: "import", value }, () => {
    if (input.value === value) input.value = "";
    encryptedImport = false;
    happRestriction = "";
    showImportHelp();
  }, installDecoder);
}
function showImportHelp() {
  const value=$("#profile-input").value.trim();
  const https=value.startsWith("https://");
  const encrypted=encryptedImport||/^happ:\/\/crypt/i.test(value);
  $("#import-help").hidden=!encrypted;
  $("#import-help").toggleAttribute("data-encrypted",encrypted);
  $("#open-subscription-page").hidden=!https||!encrypted;
  for(const id of ["#encrypted-subscription","#encrypted-proxy","#encrypted-external"])$(id).hidden=!encrypted;
  $("#install-hpwnr").hidden = !encrypted || !!happRestriction;
  $("#copy-provider-request").hidden = !happRestriction;
  const relay = happRestriction === "relay";
  $("#happ-import-title").textContent = relay ? "Ссылка активации Happ" : "Зашифрованная ссылка Happ";
  const help = {
    relay: "Поставщик ответил, но эта ссылка только открывает Happ. Для импорта в UniNet нужна универсальная HTTPS-подписка или отдельный ключ VLESS.",
    provider: "В ссылке есть ограничение поставщика. Запросите у него универсальную HTTPS-подписку или отдельный ключ для UniNet.",
  };
  $("#happ-import-status").textContent = help[happRestriction] || "UniNet может прочитать совместимую ссылку через hpwnr.";
}
$("#profile-input").addEventListener("input", () => {
  encryptedImport=false;
  happRestriction="";
  if(noticeKind==="import-error")message("");
  showImportHelp();
});
function importPastedVPN(text) {
  const value = text?.trim();
  if (!value || value.length > 524288 || pending || state.busy || !available) return false;
  if (!/^(?:https:\/\/\S+$|(?:vless|vmess|trojan|ss|hysteria2|hy2|tuic|wireguard|socks5?|http|happ):\/\/|\[Interface\]|\{)/i.test(value)) return false;
  const input = $("#profile-input");
  input.value = value;
  input.dispatchEvent(new Event("input"));
  importVPN();
  return true;
}
document.addEventListener("paste", event => {
  if (currentPage !== "vpn" || event.target.closest("input,textarea,select,[contenteditable]:not([contenteditable=false])") &&
      event.target !== $("#profile-input")) return;
  if (importPastedVPN(event.clipboardData?.getData("text/plain"))) event.preventDefault();
});
document.addEventListener("keydown", async event => {
  if (currentPage !== "vpn" || !event.ctrlKey || event.altKey || event.shiftKey || event.key.toLowerCase() !== "v" ||
      event.repeat || pending || event.target.closest("input,textarea,select,[contenteditable]:not([contenteditable=false])") ||
      !window.runtime?.ClipboardGetText) return;
  event.preventDefault();
  try {
    const text = await window.runtime.ClipboardGetText();
    if (currentPage === "vpn") importPastedVPN(text);
  } catch (err) { message(errorText(err), "import-error"); }
});
async function openProviderPage(url) {
  try { await bridge().OpenSubscriptionPage(url); message(""); }
  catch (err) { message(errorText(err),"error"); }
}
$("#open-subscription-page").addEventListener("click", async () => {
  await openProviderPage($("#profile-input").value.trim());
});
function openExternalPanel() {
  $("#vpn-extra").open = true;
  const panel=$("#external-panel");
  panel.open=true;
  panel.scrollIntoView({block:"nearest"});
}
$("#install-hpwnr").addEventListener("click", () => importVPN(true));
$("#copy-provider-request").addEventListener("click", async () => {
  const text = "Здравствуйте! Можно получить для моей подписки универсальную HTTPS-ссылку со списком серверов для sing-box или отдельный ключ VLESS для стороннего клиента?";
  try { await navigator.clipboard.writeText(text); message("Запрос скопирован."); }
  catch (err) { message(errorText(err), "error"); }
});
$("#notice-close").addEventListener("click", () => message(""));
$("#cancel-import").addEventListener("click", () => {
  const attempt = importAttempt;
  if (!attempt) return;
  attempt.controller.abort();
  if (attempt.started) void bridge()?.CancelImport?.(attempt.id)?.catch(() => {});
});
$("#vpn-file").addEventListener("click", async () => {
  const button = $("#vpn-file");
  try {
    button.disabled = true;
    const text = await bridge().ReadVPNConfig();
    if (!text) return;
    $("#profile-input").value = text;
    encryptedImport = false;
    happRestriction = "";
    showImportHelp();
    importVPN();
  } catch (err) { message(errorText(err), "import-error"); }
  finally { renderControls(); }
});
$("#warp-open").addEventListener("click", async () => {
  try { await bridge()?.OpenWarp(); }
  catch (err) { message(errorText(err), "error"); }
});
$("#warp-enabled").addEventListener("change", async event => {
  warpBusy = true;
  renderControls();
  try { warpState = await bridge().ToggleWarp(event.target.checked); }
  catch (err) { message(errorText(err), "error"); }
  finally {
    warpBusy = false;
    renderWarp();
    setTimeout(refreshWarp, 1500);
  }
});
$("#copy-local-proxy").addEventListener("click", async () => {
  try { await navigator.clipboard.writeText(state.proxyUrl); message("Адрес и пароль SOCKS5 скопированы."); }
  catch (err) { message(errorText(err), "error"); }
});
$("#remote-proxy-guide").addEventListener("click", () => {
  void openProviderPage("https://docs.amnezia.org/documentation/instructions/socks5-proxy-server/");
});
$("#setup-vless").addEventListener("click", () => {
  const dialog = $("#vless-dialog");
  dialog.returnValue = "";
  dialog.showModal();
});
$("#vless-dialog").addEventListener("close", event => {
  if (event.currentTarget.returnValue !== "import") return;
  showPage("vpn", true);
  $("#profile-input").focus({ preventScroll: true });
});
$("#amnezia-guide").addEventListener("click", () => {
  void openProviderPage("https://docs.amnezia.org/documentation/instructions/install-vpn-on-server/");
});
$("#encrypted-proxy").addEventListener("click",()=>{
  $("#external-protocol").value="socks5";
  $("#external-port").value="10808";
  $("#external-name").value="Happ (локальный порт)";
  message("");
  openExternalPanel();
  $("#external-port").focus();
});
$("#external-form").addEventListener("submit",event=>{
  event.preventDefault();
  const protocol=$("#external-protocol").value;
  const port=$("#external-port").value;
  const name=encodeURIComponent($("#external-name").value.trim());
  const value=protocol+"://127.0.0.1:"+port+(protocol==="https"?"?proxy=1":"")+(name?"#"+name:"");
  void perform({action:"import",value},()=>{encryptedImport=false;showImportHelp();});
});
$("#external-mode").addEventListener("click",()=>perform({action:"external-mode",enabled:!state.externalMode}));
$("#encrypted-external").addEventListener("click",()=>perform({action:"external-mode",enabled:true},()=>{
  encryptedImport=false;
  showImportHelp();
  openExternalPanel();
}));
$("#sources-panel").addEventListener("toggle",async event=>{
  const target=$("#subscription-sources");
  if(!event.currentTarget.open||target.children.length)return;
  try{
    const response=await fetch("/subscription-sources.json");
    if(!response.ok)throw new Error();
    const sources=await response.json();
    target.replaceChildren(...sources.map(source=>{
      const card=element("div","source-item");
      card.append(element("strong","",source.name),element("span","pill",source.compatibility),element("span","secondary",source.description));
      const link=element("button","quiet","Открыть ↗");
      link.type="button";
      link.addEventListener("click",()=>openProviderPage(source.url));
      card.append(link);
      return card;
    }));
  }catch{target.replaceChildren(element("p","secondary","Каталог недоступен."));}
});
$("#route-mode").addEventListener("change", () => {
  routesDirty = true;
  renderApps();
  renderControls();
});
$("#save-routes").addEventListener("click", submitRoutes);
$("#search-catalog").addEventListener("input", () => { renderCatalog(); renderControls(); });
$("#refresh-catalog").addEventListener("click", loadRouteCatalog);
for (const id of Object.values(routePresets)) {
  $(id).addEventListener("change", () => { routesDirty = true; renderApps(); renderControls(); });
}
$("#domain-form").addEventListener("submit", event => {
  event.preventDefault();
  const input = $("#domain-name");
  let domain = input.value.trim().toLowerCase().replace(/\.$/, "");
  try {
    if (!domain.includes(".") || /[\s:/?#@%\\]/.test(domain)) throw Error();
    domain = new URL("https://" + domain).hostname;
  } catch { message("Укажите домен без протокола, порта и пути.", "error"); return; }
  domainRoutes[domain] = $("#domain-route").value;
  routesDirty = true;
  input.value = "";
  renderDomains();
  renderControls();
});
for (const id of Object.values(autoControls)) {
  $(id).addEventListener("change", () => { autopilotDirty = true; renderControls(); });
}
$("#autopilot-form").addEventListener("submit", event => {
  event.preventDefault();
  const autopilot = Object.fromEntries(Object.entries(autoControls).map(([key,id]) => [key, $(id).checked]));
  void perform({ action: "autopilot", autopilot }, () => { autopilotDirty = false; });
});
$("#copy-report").addEventListener("click", async () => {
  const modules = Object.entries(state.modules).map(([name,on]) => name + " · " + (on ? "активен" : "выключен"));
  const known = new Set(["Интернет", "YouTube", "Discord", "TG WS Proxy", "DNS AI", "VPN UniNet", "Cloudflare 1.1.1.1", "Свой прокси"]);
  const checks = state.checks.filter(check => known.has(check.name)).map(check => check.name + " · " + (check.ok ? "доступен" : "нет ответа"));
  try {
    await navigator.clipboard.writeText(["UniNet · диагностика", ...modules, ...checks].join("\n"));
    message("Отчёт скопирован.");
  } catch (err) { message(errorText(err), "error"); }
});
$("#reset-network").addEventListener("click", () => {
  void perform({ action: "network-reset" });
});
for (const selector of ["#zapret-game", "#zapret-ipset", "#zapret-spotify-covers"]) {
  $(selector).addEventListener("change", () => { zapretOptionsDirty = true; renderControls(); });
}
$("#zapret-options").addEventListener("submit", event => {
  event.preventDefault();
  const zapret = {
    game: $("#zapret-game").value,
    ipset: $("#zapret-ipset").value,
    spotifyCovers: $("#zapret-spotify-covers").checked,
  };
  void perform({ action: "zapret-options", zapret }, () => { zapretOptionsDirty = false; });
});
$("#zapret-list").addEventListener("change", () => { setZapretDocument(null); renderControls(); });
$("#open-zapret-list").addEventListener("click", () => {
  void perform({ action: "zapret-list", value: $("#zapret-list").value }, result => setZapretDocument(result.zapretList));
});
$("#zapret-text").addEventListener("input", renderControls);
$("#discard-zapret-edits").addEventListener("click", () => { setZapretDocument(zapretDocument); renderControls(); });
$("#save-zapret-list").addEventListener("click", () => {
  void perform({ action: "zapret-save-list", value: zapretDocument.name, text: $("#zapret-text").value }, result => setZapretDocument(result.zapretList));
});
$("#reset-zapret-list").addEventListener("click", () => {
  void perform({ action: "zapret-reset-list", value: zapretDocument.name }, result => setZapretDocument(result.zapretList));
});
$("#choose-app").addEventListener("click", async () => {
  try {
    const path = await bridge().ChooseApplication();
    if (path && !routeEntry(path) && addRouteApp(path)) {
      routesDirty = true;
      renderApps();
      renderControls();
    }
  } catch (err) { message(errorText(err), "error"); }
});
$("#open-telegram").addEventListener("click", async () => {
  try { await bridge().OpenTelegram(); }
  catch (err) { message(errorText(err), "error"); }
});
$("#copy-telegram").addEventListener("click", async () => {
  try { await navigator.clipboard.writeText(state.telegramLink); message("Ссылка Telegram скопирована."); }
  catch (err) { message(errorText(err), "error"); }
});
const themes = new Set(["violet", "ocean", "graphite"]);
const theme = $("#theme");
try {
  const retained = localStorage.getItem("uninet-theme");
  if (themes.has(retained)) theme.value = retained;
} catch {}
function applyTheme() {
  document.body.dataset.theme = theme.value;
  $("#brand-avatar").src = "/avatar-" + theme.value + ".webp";
}
applyTheme();
theme.addEventListener("change", () => {
  applyTheme();
  try { localStorage.setItem("uninet-theme", theme.value); } catch {}
});
showPage(currentPage);
renderControls();
if (bridge()) void refresh();
let importProgressListening = false;
function listenImportProgress() {
  if (importProgressListening || !window.runtime?.EventsOn) return;
  importProgressListening = true;
  window.runtime.EventsOn("uninet:import-progress", (id, stage) => {
    if (importAttempt?.id === id && !importAttempt.controller.signal.aborted) message(stage, "pending");
  });
}
listenImportProgress();
window.addEventListener("wails:ready", listenImportProgress);
window.addEventListener("wails:ready", refresh);
window.addEventListener("wails:ready", refreshWarp);
const updateStatus = $("#app-update-status");
const checkUpdateButton = $("#check-app-update");
const installUpdateButton = $("#install-app-update");
const updateShortcut = $("#app-update-shortcut");
let startedUpdateChecks = false;

async function checkAppUpdate() {
  const app = bridge();
  if (!app?.CheckAppUpdate || checkUpdateButton.disabled) return;
  checkUpdateButton.disabled = installUpdateButton.disabled = true;
  updateStatus.textContent = "Проверяем обновления…";
  try {
    const result = await app.CheckAppUpdate();
    updateShortcut.hidden = installUpdateButton.hidden = !result.version;
    updateStatus.textContent = result.version
      ? `Доступна версия ${result.version}. Установлена ${result.current}.`
      : `Установлена актуальная версия ${result.current}.`;
  } catch (err) {
    updateStatus.textContent = `Не удалось проверить обновления. ${errorText(err)}`;
  } finally {
    checkUpdateButton.disabled = installUpdateButton.disabled = false;
  }
}

function startUpdateChecks() {
  if (startedUpdateChecks || !bridge()?.CheckAppUpdate) return;
  startedUpdateChecks = true;
  void checkAppUpdate();
  setInterval(checkAppUpdate, 6 * 60 * 60 * 1000);
}

checkUpdateButton.addEventListener("click", checkAppUpdate);
updateShortcut.addEventListener("click", () => {
  showPage("settings", true);
  $("#app-updates").scrollIntoView({ block: "nearest" });
  installUpdateButton.focus({ preventScroll: true });
});
installUpdateButton.addEventListener("click", async () => {
  checkUpdateButton.disabled = installUpdateButton.disabled = true;
  updateStatus.textContent = "Скачиваем установщик. Windows запросит подтверждение.";
  try {
    await bridge().InstallAppUpdate();
  } catch (err) {
    updateStatus.textContent = `Не удалось запустить обновление. ${errorText(err)}`;
    checkUpdateButton.disabled = installUpdateButton.disabled = false;
  }
});
window.addEventListener("wails:ready", startUpdateChecks);
startUpdateChecks();
window.addEventListener("wails:ready", () => {
  if (currentPage === "settings") {
    void readStartup();
    void readQuickHotkey();
  }
});
function syncWindowActivity() {
  const inactive = document.hidden || !document.hasFocus();
  document.body.toggleAttribute("data-inactive", inactive);
  syncFlagAnimation();
  if (!inactive) {
    void refresh();
    if (currentPage === "overview") void refreshWarp();
  }
}
for (const event of ["focus", "blur"]) window.addEventListener(event, syncWindowActivity);
document.addEventListener("visibilitychange", syncWindowActivity);
syncWindowActivity();
setInterval(() => { if (!document.body.hasAttribute("data-inactive") && currentPage === "overview") void refreshWarp(); }, 30000);
setInterval(() => { if (!document.body.hasAttribute("data-inactive")) void refresh(); }, 5000);
