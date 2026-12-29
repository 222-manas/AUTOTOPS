// Every request is same-origin, with an ephemeral bearer token. No persistence
// or credential forwarding. Operations are never automatically retried.
export class ApiError extends Error {
  constructor(status, code) { super(code); this.status = status; this.code = code; }
}

export class ApiClient {
  #token = null;
  #generation = 0;
  #controllers = new Set();

  clear() {
    this.#generation++;
    this.#token = null;
    for (const controller of this.#controllers) controller.abort();
    this.#controllers.clear();
  }

  async #request(path, {method = "GET", body, publicRequest = false} = {}) {
    if (!publicRequest && !this.#token) throw new ApiError(401, "authentication_required");
    const controller = new AbortController();
    this.#controllers.add(controller);
    const timer = setTimeout(() => controller.abort(), 15000);
    const headers = {"Accept": "application/json"};
    if (body !== undefined) headers["Content-Type"] = "application/json";
    if (!publicRequest) headers.Authorization = "Bearer " + this.#token;
    try {
      const response = await fetch("/api/v1" + path, {
        method, headers, body: body === undefined ? undefined : JSON.stringify(body),
        signal: controller.signal, mode: "same-origin", credentials: "omit",
        cache: "no-store", redirect: "error", referrerPolicy: "no-referrer"
      });
      const data = response.status === 204 ? null : await response.json();
      if (!response.ok) throw new ApiError(response.status, "request_rejected");
      return data;
    } catch (error) {
      if (error instanceof ApiError) throw error;
      throw new ApiError(0, "network_error");
    } finally {
      clearTimeout(timer);
      this.#controllers.delete(controller);
    }
  }

  async login(username, password) {
    const generation = this.#generation;
    const result = await this.#request("/auth/login", {method: "POST", publicRequest: true, body: {username, password}});
    if (generation !== this.#generation) throw new ApiError(0, "session_changed");
    this.#token = result.access_token;
    return result.expires_in;
  }

  me() { return this.#request("/auth/me"); }
  logout() { return this.#request("/auth/logout", {method: "POST"}); }
  topology() { return this.#request("/topology"); }
  overview() { return this.#request("/overview"); }
  #query(path, params) {
    const query = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) if (v !== null && v !== "") query.set(k, v);
    return this.#request(path + "?" + query.toString());
  }
  incidents(state, after) { return this.#query("/incidents", {state, after, limit: 15}); }
  #incidentPath(id) { return "/incidents/" + encodeURIComponent(id); }
  incident(id) { return this.#request(this.#incidentPath(id)); }
  history(id, before = null) { return this.#query(this.#incidentPath(id) + "/history", {before, limit: 30}); }
  audit(before) { return this.#query("/audit", {before, limit: 30}); }
  incidentAudit(id) { return this.#query(this.#incidentPath(id) + "/audit", {limit: 30}); }
  decide(id, action, body) {
    if (!["approve", "reject", "escalate"].includes(action)) throw new Error("Invalid action");
    return this.#request(this.#incidentPath(id) + "/" + action, {method: "POST", body});
  }
}
