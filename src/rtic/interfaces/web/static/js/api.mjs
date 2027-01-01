// Same-origin JSON client. Writes carry the per-session CSRF token; the server also checks Origin.

let csrf = null;
const listeners = new Set();
export let connection = "connecting"; // connecting | ok | disconnected | unauthenticated

function setConnection(state) {
  if (connection === state) return;
  connection = state;
  for (const fn of listeners) fn(state);
}

export function onConnection(fn) {
  listeners.add(fn);
}

export class ApiError extends Error {
  constructor(status, error) {
    super(error?.message || `HTTP ${status}`);
    this.status = status;
    this.code = error?.code || "error";
    this.details = error?.details;
    this.request_id = error?.request_id;
  }
}

function qs(params) {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(params || {})) {
    if (v !== undefined && v !== null && v !== "") p.set(k, String(v));
  }
  const text = p.toString();
  return text ? `?${text}` : "";
}

async function call(method, path, { params, body } = {}) {
  const opts = { method, credentials: "same-origin", headers: { Accept: "application/json" } };
  if (body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.headers["X-RTIC-CSRF"] = csrf || "";
    opts.body = JSON.stringify(body);
  }
  let res;
  try {
    res = await fetch(`/api${path}${qs(params)}`, opts);
  } catch {
    setConnection("disconnected");
    throw new ApiError(0, { code: "disconnected", message: "The workbench server is not reachable. Is `rtic ui` still running?" });
  }
  let payload = null;
  try {
    payload = await res.json();
  } catch {
    payload = null;
  }
  if (res.status === 401) {
    setConnection("unauthenticated");
    throw new ApiError(401, payload?.error || { code: "unauthenticated", message: "Session expired" });
  }
  setConnection("ok");
  if (!res.ok || !payload?.ok) throw new ApiError(res.status, payload?.error);
  return payload.result;
}

export async function startSession() {
  const s = await call("GET", "/session");
  csrf = s.csrf;
  return s;
}

export const api = {
  get: (path, params) => call("GET", path, { params }),
  post: (path, body = {}) => call("POST", path, { body }),
};

// Audited downloads are POSTs (CSRF-checked). The response bytes are saved through a blob URL.
export async function download(path) {
  let res;
  try {
    res = await fetch(`/api${path}`, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-RTIC-CSRF": csrf || "" },
      body: "{}",
    });
  } catch {
    setConnection("disconnected");
    throw new ApiError(0, { code: "disconnected", message: "The workbench server is not reachable." });
  }
  if (!res.ok) {
    let payload = null;
    try {
      payload = await res.json();
    } catch {
      payload = null;
    }
    throw new ApiError(res.status, payload?.error);
  }
  const disposition = res.headers.get("Content-Disposition") || "";
  const name = /filename="([^"]+)"/.exec(disposition)?.[1] || "download";
  const blob = await res.blob();
  saveBlob(blob, name);
  return { name, bytes: blob.size };
}

export function saveBlob(blob, name) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}
