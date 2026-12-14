// dcb admin panel. Talks to /admin/api/*; the login cookie is HttpOnly, and every
// change carries the session's CSRF token.
"use strict";

const $ = (s) => document.querySelector(s);
let csrf = "";
let current = "overview";
const pages = { users: 0, guilds: 0, audit: 0 };
const PAGE = 50;

function el(tag, props, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (k === "class") e.className = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (v !== undefined && v !== null && v !== false) e.setAttribute(k, v === true ? "" : v);
  }
  for (const k of kids.flat()) if (k !== null && k !== undefined && k !== false) e.append(k instanceof Node ? k : String(k));
  return e;
}

async function api(method, path, body) {
  const opts = { method, headers: {}, credentials: "same-origin" };
  if (method !== "GET") opts.headers["X-CSRF-Token"] = csrf;
  if (body !== undefined) { opts.headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(body); }
  const res = await fetch("/admin/api" + path, opts);
  if (res.status === 401) { showLogin(); throw new Error("Your admin login ended. Log in again."); }
  const text = await res.text();
  const data = text ? JSON.parse(text) : null;
  if (!res.ok) throw Object.assign(new Error(errorText(data) || ("Request failed (" + res.status + ")")), { data });
  return data;
}

function errorText(d) {
  if (!d) return "";
  if (d.errors) {
    for (const f of Object.values(d.errors)) if (f && f._errors && f._errors[0]) return f._errors[0].message;
  }
  if (d.retry_after) return "Too many tries. Wait " + Math.ceil(d.retry_after) + " seconds.";
  return d.message || "";
}

function flash(msg, bad) {
  const f = $("#flash");
  f.textContent = msg; f.hidden = false; f.className = "flash" + (bad ? " bad" : "");
  clearTimeout(flash.t); flash.t = setTimeout(() => { f.hidden = true; }, 5000);
}

const fmtDate = (s) => s ? new Date(s).toLocaleString() : "";
const fmtNum = (n) => Number(n || 0).toLocaleString();
const fmtBytes = (n) => { let u = ["B", "KB", "MB", "GB", "TB"], i = 0; n = Number(n || 0); while (n >= 1024 && i < 4) { n /= 1024; i++; } return n.toFixed(i ? 1 : 0) + " " + u[i]; };

// ---- login ----
function showLogin() { $("#app").hidden = true; $("#login").hidden = false; }

document.addEventListener("DOMContentLoaded", () => {
  $("#login-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = ev.target, err = $("#login-error");
    err.textContent = "";
    const body = { login: f.login.value, password: f.password.value };
    if (!$("#code-row").hidden && f.code.value) body.code = f.code.value;
    try {
      const r = await api("POST", "/login", body);
      csrf = r.csrf; f.password.value = ""; f.code.value = "";
      start(r.user);
    } catch (e) {
      const errs = (e.data && e.data.errors) || {};
      if (errs.code && errs.code._errors && errs.code._errors[0].code === "MFA_REQUIRED") {
        $("#code-row").hidden = false; f.code.focus();
      }
      err.textContent = e.message;
    }
  });
  $("#logout").addEventListener("click", async () => { try { await api("POST", "/logout"); } catch (_) {} csrf = ""; showLogin(); });
  for (const b of document.querySelectorAll(".tab")) b.addEventListener("click", () => openTab(b.dataset.tab));
  for (const b of document.querySelectorAll("#reg-buttons button")) b.addEventListener("click", () => setRegistration(b.dataset.mode));
  $("#reg-reset").addEventListener("click", () => setRegistration(null));
  $("#user-search").addEventListener("submit", (e) => { e.preventDefault(); pages.users = 0; loadUsers(); });
  $("#user-search").filter.addEventListener("change", () => { pages.users = 0; loadUsers(); });
  $("#guild-search").addEventListener("submit", (e) => { e.preventDefault(); pages.guilds = 0; loadGuilds(); });
  boot();
});

async function boot() {
  try {
    const r = await api("GET", "/me");
    csrf = r.csrf;
    $("#instance-name").textContent = r.instance || "dcb";
    start(r.user);
  } catch (_) { showLogin(); }
}

function start(user) {
  $("#login").hidden = true; $("#app").hidden = false;
  $("#me").textContent = user.username;
  const tab = (location.hash || "").slice(1);
  openTab(["overview", "users", "guilds", "audit"].includes(tab) ? tab : "overview");
}

function openTab(name) {
  current = name;
  history.replaceState(null, "", "#" + name);
  for (const b of document.querySelectorAll(".tab")) b.classList.toggle("active", b.dataset.tab === name);
  for (const s of document.querySelectorAll("section")) s.hidden = s.id !== "tab-" + name;
  ({ overview: loadOverview, users: loadUsers, guilds: loadGuilds, audit: loadAudit })[name]().catch((e) => flash(e.message, true));
}

// ---- overview ----
const MODE_TEXT = {
  open: "Anyone can register.",
  invite: "Only people with a server invite link can register.",
  closed: "Nobody can register. Existing accounts still log in.",
};

function showRegistration(r) {
  for (const b of document.querySelectorAll("#reg-buttons button")) b.classList.toggle("on", b.dataset.mode === r.mode);
  $("#reg-note").textContent = MODE_TEXT[r.mode] + " " + (r.from_panel
    ? "Set here; the config file says “" + r.config_mode + "”."
    : "This is the config file's setting (registration.mode).");
  $("#reg-reset").hidden = !r.from_panel;
}

async function setRegistration(mode) {
  if (mode === "closed" && !confirm("Close registration? Nobody will be able to make a new account.")) return;
  try {
    showRegistration(await api("PUT", "/registration", { mode }));
    flash(mode ? "Registration is now " + mode + "." : "Registration follows the config file again.");
  } catch (e) { flash(e.message, true); }
}

async function loadOverview() {
  const s = await api("GET", "/stats");
  showRegistration(s.registration);
  const tiles = [
    ["Users", s.users], ["New today", s.new_users_day], ["New this week", s.new_users_week],
    ["Servers", s.guilds], ["Channels", s.channels], ["Messages (about)", s.messages_estimate],
    ["Bots", s.bots], ["Admins", s.admins], ["Disabled", s.disabled_users], ["Banned", s.banned_users],
    ["Logged in, last day", s.active_sessions_day], ["Gateway connections", s.gateway_connections],
  ];
  $("#stats").replaceChildren(
    ...tiles.map(([k, v]) => el("div", { class: "stat" }, el("b", {}, fmtNum(v)), el("span", { class: "muted" }, k))),
    el("div", { class: "stat" }, el("b", {}, fmtBytes(s.database_bytes)), el("span", { class: "muted" }, "Database size")),
    el("div", { class: "stat" }, el("b", {}, s.version), el("span", { class: "muted" }, "dcb version")),
  );
}

// ---- users ----
function pager(id, key, total, count, reload) {
  const p = pages[key];
  const from = total ? p * PAGE + 1 : 0, to = p * PAGE + count;
  $(id).replaceChildren(
    el("button", { class: "ghost", disabled: p === 0, onclick: () => { pages[key]--; reload(); } }, "Previous"),
    el("span", { class: "muted" }, total === undefined ? "" : from + "–" + to + " of " + fmtNum(total)),
    el("button", { class: "ghost", disabled: total !== undefined ? to >= total : count < PAGE, onclick: () => { pages[key]++; reload(); } }, "Next"),
  );
}

function userBadges(u) {
  return [
    u.admin && el("span", { class: "badge acc" }, "admin"),
    u.bot && el("span", { class: "badge" }, "bot"),
    u.deleted && el("span", { class: "badge bad" }, "deleted"),
    !u.deleted && u.ban_reason && el("span", { class: "badge bad", title: u.ban_reason }, "banned"),
    !u.deleted && u.disabled && !u.ban_reason && el("span", { class: "badge bad" }, u.self_disabled ? "closed by owner" : "disabled"),
    u.mfa_enabled && el("span", { class: "badge ok" }, "2FA"),
    u.email && !u.verified && el("span", { class: "badge" }, "unverified"),
  ];
}

async function userAction(u, action, confirmText, withReason) {
  let body;
  if (withReason) {
    const reason = prompt("Ban " + u.username + "? They're logged out at once. Reason (kept in the audit log):", "");
    if (reason === null) return;
    body = { reason };
  } else if (confirmText && !confirm(confirmText)) return;
  try {
    await api("POST", "/users/" + u.id + "/" + action, body);
    flash("Done: " + action.replace("-", " ") + " " + u.username + ".");
    loadUsers();
  } catch (e) { flash(e.message, true); }
}

async function deleteUser(u) {
  let owned = [];
  try { owned = (await api("GET", "/users/" + u.id)).guilds.filter((g) => g.owner); } catch (_) {}
  const extra = owned.length ? "\n\nThey own " + owned.length + " server(s), which are deleted too: " + owned.map((g) => g.name).join(", ") : "";
  if (!confirm("Delete " + u.username + " for good? Their profile, friends and memberships are erased; their messages stay as “Deleted User”." + extra)) return;
  try { await api("DELETE", "/users/" + u.id); flash("Deleted " + u.username + "."); loadUsers(); } catch (e) { flash(e.message, true); }
}

async function loadUsers() {
  const f = $("#user-search");
  const q = new URLSearchParams({ q: f.q.value, filter: f.filter.value, offset: pages.users * PAGE, limit: PAGE });
  const r = await api("GET", "/users?" + q);
  const meName = $("#me").textContent;
  $("#users").replaceChildren(...r.users.map((u) => {
    const self = u.username === meName;
    const acts = [];
    if (!u.deleted) {
      if (u.disabled) acts.push(el("button", { class: "small ghost", onclick: () => userAction(u, u.ban_reason ? "unban" : "enable", "Let " + u.username + " log in again?") }, u.ban_reason ? "Unban" : "Enable"));
      else if (!self) {
        acts.push(el("button", { class: "small ghost", onclick: () => userAction(u, "disable", "Disable " + u.username + "? They're logged out and can't log in until enabled.") }, "Disable"));
        acts.push(el("button", { class: "small danger", onclick: () => userAction(u, "ban", null, true) }, "Ban"));
      }
      acts.push(el("button", { class: "small ghost", onclick: () => userAction(u, "logout", "Log " + u.username + " out on every device?") }, "Log out"));
      if (u.email && !u.verified) acts.push(el("button", { class: "small ghost", onclick: () => userAction(u, "verify-email") }, "Verify email"));
      if (!u.bot && !u.admin_in_db) acts.push(el("button", { class: "small ghost", onclick: () => userAction(u, "grant-admin", "Make " + u.username + " an admin? They can do everything this panel does.") }, "Make admin"));
      if (u.admin_in_db && !self) acts.push(el("button", { class: "small ghost", onclick: () => userAction(u, "revoke-admin", "Remove " + u.username + "'s admin rights?") }, "Remove admin"));
      if (!self) acts.push(el("button", { class: "small danger", onclick: () => deleteUser(u) }, "Delete"));
    }
    return el("tr", {},
      el("td", {}, el("div", {}, u.global_name || u.username), el("div", { class: "muted" }, "@" + u.username + " · ", el("code", {}, u.id))),
      el("td", {}, u.email || u.phone || el("span", { class: "muted" }, "none")),
      el("td", {}, fmtDate(u.created_at)),
      el("td", {}, fmtNum(u.guild_count)),
      el("td", {}, userBadges(u), u.ban_reason ? el("div", { class: "muted" }, u.ban_reason) : null),
      el("td", { class: "actions" }, acts),
    );
  }));
  if (!r.users.length) $("#users").append(el("tr", {}, el("td", { colspan: 6, class: "muted" }, "No users found.")));
  pager("#users-pager", "users", r.total, r.users.length, loadUsers);
}

// ---- servers ----
async function loadGuilds() {
  const f = $("#guild-search");
  const q = new URLSearchParams({ q: f.q.value, offset: pages.guilds * PAGE, limit: PAGE });
  const r = await api("GET", "/guilds?" + q);
  $("#guilds").replaceChildren(...r.guilds.map((g) => el("tr", {},
    el("td", {}, el("div", {}, g.name), el("code", { class: "muted" }, g.id)),
    el("td", {}, g.owner_username || "", el("div", {}, el("code", { class: "muted" }, g.owner_id))),
    el("td", {}, fmtNum(g.member_count)),
    el("td", {}, fmtNum(g.channel_count)),
    el("td", {}, fmtDate(g.created_at)),
    el("td", { class: "actions" }, el("button", { class: "small danger", onclick: async () => {
      if (!confirm("Delete the server “" + g.name + "” with all its channels and messages? This can't be undone.")) return;
      try { await api("DELETE", "/guilds/" + g.id); flash("Deleted " + g.name + "."); loadGuilds(); } catch (e) { flash(e.message, true); }
    } }, "Delete")),
  )));
  if (!r.guilds.length) $("#guilds").append(el("tr", {}, el("td", { colspan: 6, class: "muted" }, "No servers found.")));
  pager("#guilds-pager", "guilds", r.total, r.guilds.length, loadGuilds);
}

// ---- audit ----
async function loadAudit() {
  const r = await api("GET", "/audit?" + new URLSearchParams({ offset: pages.audit * PAGE, limit: PAGE }));
  $("#audit").replaceChildren(...r.entries.map((a) => el("tr", {},
    el("td", {}, fmtDate(a.at)),
    el("td", {}, a.admin_username || (a.admin_id ? a.admin_id : "command line")),
    el("td", {}, el("code", {}, a.action)),
    el("td", {}, a.target_id ? a.target_type + " " : a.target_type, a.target_id ? el("code", {}, a.target_id) : null),
    el("td", {}, el("code", {}, JSON.stringify(a.detail))),
    el("td", {}, a.ip),
  )));
  if (!r.entries.length) $("#audit").append(el("tr", {}, el("td", { colspan: 6, class: "muted" }, "Nothing yet.")));
  pager("#audit-pager", "audit", undefined, r.entries.length, loadAudit);
}
