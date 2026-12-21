// AgentGuard web approvals: OIDC authorization code + PKCE in the browser, then the verified approval API.
// The server re-verifies the identity token on every request (signature, issuer, audience, age, group, MFA);
// this page holds no authority of its own. Everything from the server is rendered as text, never as HTML.
(function () {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const store = window.sessionStorage;
  let cfg, oidc;

  const b64url = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const random = (n) => b64url(crypto.getRandomValues(new Uint8Array(n)));
  const sha256 = (s) => crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  const claims = (jwt) => { try { return JSON.parse(atob(jwt.split(".")[1].replace(/-/g, "+").replace(/_/g, "/"))); } catch (e) { return {}; } };
  const status = (t) => { $("status").textContent = t || ""; };

  async function discover() {
    const r = await fetch(cfg.issuer.replace(/\/$/, "") + "/.well-known/openid-configuration");
    const d = await r.json();
    if (d.issuer !== cfg.issuer) throw new Error("identity provider issuer mismatch");
    return d;
  }

  async function signIn() {
    const verifier = random(48), state = random(24), nonce = random(24);
    store.setItem("ag.pkce", JSON.stringify({ verifier, state, nonce, hash: location.hash }));
    const q = new URLSearchParams({
      response_type: "code", client_id: cfg.client_id, redirect_uri: cfg.redirect_uri, scope: cfg.scope,
      state, nonce, code_challenge: b64url(await sha256(verifier)), code_challenge_method: "S256",
    });
    location.assign(oidc.authorization_endpoint + "?" + q.toString());
  }

  async function finishSignIn(params) {
    const saved = JSON.parse(store.getItem("ag.pkce") || "{}");
    store.removeItem("ag.pkce");
    if (!saved.state || params.get("state") !== saved.state) throw new Error("sign-in state mismatch; try again");
    const body = new URLSearchParams({
      grant_type: "authorization_code", code: params.get("code"), redirect_uri: cfg.redirect_uri,
      client_id: cfg.client_id, code_verifier: saved.verifier,
    });
    const r = await fetch(oidc.token_endpoint, { method: "POST", body, headers: { "Content-Type": "application/x-www-form-urlencoded" } });
    if (!r.ok) throw new Error("sign-in failed (" + r.status + ")");
    const t = await r.json();
    if (t.id_token && claims(t.id_token).nonce !== saved.nonce) throw new Error("sign-in nonce mismatch");
    const token = cfg.use_token === "access_token" ? t.access_token : t.id_token;
    if (!token) throw new Error("identity provider returned no " + cfg.use_token);
    store.setItem("ag.token", token);
    history.replaceState(null, "", cfg.redirect_uri + (saved.hash || ""));
  }

  async function api(path, opts) {
    const r = await fetch(cfg.api_base + path, Object.assign({}, opts, {
      headers: Object.assign({ Authorization: "Bearer " + store.getItem("ag.token"), "Content-Type": "application/json" }, (opts || {}).headers),
    }));
    if (r.status === 401) { store.removeItem("ag.token"); showSignIn("Your sign-in expired or was not accepted. Sign in again."); throw new Error("unauthorized"); }
    const data = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(data.error || ("request failed (" + r.status + ")"));
    return data;
  }

  function showSignIn(msg) {
    $("signin").hidden = false; $("list").textContent = ""; $("who").textContent = ""; status(msg || "");
  }

  function render(items) {
    const list = $("list"), tpl = $("card"), focus = decodeURIComponent(location.hash.slice(1));
    list.textContent = "";
    if (!items.length) { status("No actions are waiting for approval."); return; }
    status(items.length + " action" + (items.length > 1 ? "s" : "") + " waiting for approval.");
    items.sort((a, b) => (b.id === focus) - (a.id === focus) || a.expires - b.expires);
    for (const it of items) {
      const node = tpl.content.cloneNode(true), card = node.querySelector(".card");
      if (it.id === focus) card.classList.add("focus");
      card.querySelector(".tool").textContent = it.tool;
      card.querySelector(".tier").textContent = "risk tier " + it.tier + (it.required > 1 ? " · needs " + it.required + " different approvers" : "");
      card.querySelector(".principal").textContent = it.principal;
      card.querySelector(".id").textContent = it.id;
      card.querySelector(".count").textContent = it.approvals.length + " of " + it.required + (it.approvers.length ? " (" + it.approvers.join(", ") + ")" : "");
      card.querySelector(".expires").textContent = new Date(it.expires * 1000).toLocaleString();
      card.querySelector(".args").textContent = JSON.stringify(it.arguments, null, 2);
      const result = card.querySelector(".result"), buttons = card.querySelectorAll("button");
      const decide = async (action) => {
        let note;
        if (action === "reject") { note = prompt("Reason for rejecting (optional):"); if (note === null) return; }
        else if (!confirm("Approve " + it.tool + " for " + it.principal + " with exactly these arguments?")) return;
        buttons.forEach((b) => { b.disabled = true; });
        try {
          const r = await api("/v1/approvals/" + encodeURIComponent(it.id) + "/" + action, { method: "POST", body: JSON.stringify(note ? { note } : {}) });
          result.textContent = action === "approve"
            ? (r.status === "approved" ? "Approved. The agent may now run this exact action once." : "Your approval is recorded; waiting for another approver.")
            : "Rejected. The action will not run.";
        } catch (e) { result.textContent = "Not accepted: " + e.message; buttons.forEach((b) => { b.disabled = false; }); }
      };
      card.querySelector(".approve").addEventListener("click", () => decide("approve"));
      card.querySelector(".reject").addEventListener("click", () => decide("reject"));
      list.appendChild(node);
    }
  }

  async function main() {
    cfg = await (await fetch("/ui/config.json")).json();
    oidc = await discover();
    $("signin-btn").addEventListener("click", () => signIn().catch((e) => status(e.message)));
    const params = new URLSearchParams(location.search);
    if (params.get("error")) { showSignIn("Sign-in was refused: " + params.get("error")); return; }
    if (params.get("code")) await finishSignIn(params);
    if (!store.getItem("ag.token")) { showSignIn(); return; }
    $("signin").hidden = true;
    const c = claims(store.getItem("ag.token"));
    $("who").textContent = c.email || c.preferred_username || c.sub || "";
    render((await api("/v1/approvals?status=pending")).approvals);
  }

  main().catch((e) => { if (e.message !== "unauthorized") status("Error: " + e.message); });
})();
