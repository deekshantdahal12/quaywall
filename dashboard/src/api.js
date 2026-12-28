function readToken() {
  const match = window.location.hash.match(/token=([^&]+)/);
  if (match) {
    sessionStorage.setItem("token", match[1]);
    window.history.replaceState(null, "", "/");
  }
  return sessionStorage.getItem("token") ?? "";
}
let token = readToken();

async function request(path, body) {
  const response = await fetch(`/api${path}`, {
    method: body ? "POST" : "GET",
    headers: { "X-Quaywall-Token": token, "Content-Type": "application/json" },
    body: body && JSON.stringify(body),
  });
  if (!response.ok) {
    const data = await response.json().catch(() => ({}));
    const error = new Error(typeof data.detail === "string" ? data.detail : "The dashboard server had an error.");
    error.status = response.status;
    throw error;
  }
  return response;
}

export const api = async (path, body) => (await request(path, body)).json();

export async function signIn(name, password) {
  token = (await api("/login", { name, password })).token;
  sessionStorage.setItem("token", token);
}

export async function signOut() {
  await api("/logout", {});
  token = "";
  sessionStorage.removeItem("token");
}

export async function loadAll(search) {
  const q = `?q=${encodeURIComponent(search)}`;
  const [me, status, events, attacks, tools] = await Promise.all(
    ["/me", "/status", `/events${q}`, `/attacks${q}`, "/tools"].map((path) => api(path)),
  );
  return { me, status, events, attacks, tools };
}

export async function saveReport(id) {
  const text = await (await request(`/attacks/${id}/report`)).text();
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([text], { type: "text/markdown" }));
  link.download = `quaywall-alert-${id}.md`;
  link.click();
  URL.revokeObjectURL(link.href);
}
