"use strict";

// Admin page. Uses helpers from tessera.js. Data is only ever written as text, never as HTML.

const when = (secs) => (secs ? new Date(secs * 1000).toLocaleString() : "never");

function row(cells) {
  const tr = document.createElement("tr");
  for (const cell of cells) {
    const td = document.createElement("td");
    if (cell instanceof Node) td.append(cell);
    else td.textContent = cell ?? "";
    tr.append(td);
  }
  return tr;
}

function fill(id, rows, empty) {
  const body = document.getElementById(id);
  body.replaceChildren(...(rows.length ? rows : [row([empty])]));
}

async function refresh() {
  const res = await fetch("/api/overview", { credentials: "same-origin" });
  if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || `error ${res.status}`);
  const data = await res.json();
  document.getElementById("me").textContent = data.me;
  fill("passkeys", data.passkeys.map((p) => row([p.name, when(p.created_at), when(p.last_used_at)])), "No passkeys yet.");
  fill("sessions", data.sessions.map((s) => row([s.passkey, when(s.created_at), when(s.last_seen_at), s.user_agent])), "Nobody is signed in.");
  fill("audit", data.audit.map((a) => row([when(a.at), a.event, a.detail, a.ip])), "Nothing yet.");
}

refresh().catch((err) => setStatus(explain(err), true));
