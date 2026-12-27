function readToken() {
  const match = window.location.hash.match(/token=([^&]+)/);
  if (match) {
    sessionStorage.setItem("token", match[1]);
    window.history.replaceState(null, "", "/");
  }
  return sessionStorage.getItem("token") ?? "";
}
const TOKEN = readToken();

export async function api(path, body) {
  const response = await fetch(`/api${path}`, {
    method: body ? "POST" : "GET",
    headers: { "X-Quaywall-Token": TOKEN, "Content-Type": "application/json" },
    body: body && JSON.stringify(body),
  });
  const data = await response.json().catch(() => ({ detail: "The dashboard server had an error." }));
  if (!response.ok) throw new Error(data.detail ?? "Request failed");
  return data;
}

export async function loadAll() {
  const [status, events, attacks, tools] = await Promise.all(
    ["/status", "/events", "/attacks", "/tools"].map((path) => api(path)),
  );
  return { status, events, attacks, tools };
}
