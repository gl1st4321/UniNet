"use strict";

const buttons = [...document.querySelectorAll(".quick-module")];
const status = document.querySelector("#quick-status");
let loading = false;
let applying = false;
let revision = 0;
let current;
const app = () => window.go?.main?.App;
try {
  const theme = localStorage.getItem("uninet-theme");
  if (["violet", "ocean", "graphite"].includes(theme)) document.body.dataset.theme = theme;
} catch {}

function render() {
  for (const button of buttons) {
    const enabled = !!current?.modules?.[button.dataset.module];
    button.setAttribute("aria-pressed", String(enabled));
    button.disabled = !current?.modules || applying || !!current.busy ||
      (button.dataset.module === "vpn" && !!current.externalMode);
    button.lastElementChild.textContent = enabled ? "Включён" : "Выключен";
  }
}

async function refresh() {
  if (!app() || loading || applying) return;
  loading = true;
  const started = revision;
  try {
    const next = await app().Call({ action: "tray-state" });
    if (!applying && started === revision) {
      current = next;
      if (!status.dataset.error) status.textContent = next.busy || "1–4 · переключить выбранный модуль";
      render();
    }
  } catch {
    if (!applying && started === revision) {
      current = undefined;
      status.textContent = "Служба UniNet недоступна";
      render();
    }
  } finally { loading = false; }
}

async function toggle(button) {
  if (button.disabled || applying || !app()) return;
  applying = true;
  revision++;
  delete status.dataset.error;
  const module = button.dataset.module;
  status.textContent = "Применяем изменение…";
  render();
  try {
    current = await app().Call({ action: "toggle", module, enabled: !current.modules[module] });
    status.textContent = "1–4 · переключить выбранный модуль";
  } catch (err) {
    status.dataset.error = "true";
    status.textContent = typeof err === "string" ? err : err?.message || "Не удалось переключить модуль";
  } finally {
    applying = false;
    render();
    void refresh();
  }
}

function closePanel() {
  void app()?.WindowAction("close");
}
for (const button of buttons) button.addEventListener("click", () => void toggle(button));
document.querySelector(".quick-close").addEventListener("click", closePanel);
document.addEventListener("keydown", event => {
  if (event.key === "Escape") {
    event.preventDefault();
    closePanel();
  } else if (!event.repeat && !event.ctrlKey && !event.altKey && !event.metaKey && !event.shiftKey && /^[1-4]$/.test(event.key)) {
    event.preventDefault();
    void toggle(buttons[Number(event.key) - 1]);
  }
});

async function ready() {
  if (!app()) return;
  void refresh();
  try {
    const key = await app().QuickHotkey();
    document.querySelector("#quick-binding").textContent = key.binding + " · закрыть";
  } catch {}
}
window.addEventListener("wails:ready", ready);
void ready();
setInterval(refresh, 2000);
