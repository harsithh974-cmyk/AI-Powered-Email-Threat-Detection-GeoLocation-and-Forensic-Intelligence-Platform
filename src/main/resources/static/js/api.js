/**
 * Shared HTTP helper for ThreatGuard REST API calls.
 * Sends session cookies via credentials: "same-origin" and returns parsed JSON or clear error messages.
 */
const Api = {
    async request(url, options = {}) {
        const config = {
            credentials: "same-origin",
            ...options,
            headers: {
                ...(options.headers || {})
            }
        };

        const response = await fetch(url, config);
        let payload = null;
        const contentType = response.headers.get("content-type") || "";
        if (contentType.includes("application/json")) {
            try {
                payload = await response.json();
            } catch {
                payload = null;
            }
        }

        if (!response.ok) {
            const error = new Error(
                (payload && payload.message) ? payload.message : `Request failed (HTTP ${response.status}).`
            );
            error.status = response.status;
            error.payload = payload;
            throw error;
        }

        return payload;
    },

    get(url) {
        return this.request(url, { method: "GET" });
    },

    postJson(url, body) {
        return this.request(url, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(body)
        });
    },

    postFile(url, formData) {
        return this.request(url, {
            method: "POST",
            body: formData
        });
    },

    delete(url) {
        return this.request(url, { method: "DELETE" });
    }
};
