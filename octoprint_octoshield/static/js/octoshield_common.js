/*
 * OctoShield — shared helpers (API calls, formatting, status styles).
 * Monitor. Protect. Control.
 */
(function (global) {
    "use strict";

    var BASE = OctoPrint.getBlueprintUrl("octoshield");

    function api(method, path, data) {
        if (method === "GET") return OctoPrint.get(BASE + path);
        if (method === "DELETE") return OctoPrint.ajax("DELETE", BASE + path);
        return OctoPrint.postJson(BASE + path, data || {});
    }

    function errorText(xhr) {
        try {
            return JSON.parse(xhr.responseText).error || xhr.statusText;
        } catch (e) {
            return (xhr && xhr.statusText) || "Request failed";
        }
    }

    function notify(title, text, type) {
        new PNotify({title: title, text: text, type: type || "error", hide: true, delay: 6000});
    }

    // Bytes: null/undefined means "not measured" and must never be shown as 0.
    function bytes(v) {
        if (v === null || v === undefined) return "unknown";
        var units = ["B", "KB", "MB", "GB", "TB"], i = 0;
        while (Math.abs(v) >= 1024 && i < units.length - 1) {
            v /= 1024;
            i++;
        }
        return (i === 0 ? v : v.toFixed(1)) + " " + units[i];
    }

    function time(ts) {
        if (!ts) return "never";
        return new Date(ts * 1000).toLocaleString();
    }

    function ago(ts) {
        if (!ts) return "never";
        var s = Math.max(0, Math.round(Date.now() / 1000 - ts));
        if (s < 60) return s + " s ago";
        if (s < 3600) return Math.round(s / 60) + " min ago";
        if (s < 86400) return Math.round(s / 3600) + " h ago";
        return Math.round(s / 86400) + " d ago";
    }

    function countdown(until) {
        var s = Math.max(0, Math.round(until - Date.now() / 1000));
        var m = Math.floor(s / 60);
        return m + ":" + ("0" + (s % 60)).slice(-2);
    }

    var STATE_CLASS = {
        protected_verified: "label-success",
        protected_unverified: "label-info",
        partially_protected: "label-warning",
        monitoring_only: "",
        maintenance: "label-warning",
        unprotected: "label-important",
        provider_unavailable: "label-important",
        configuration_error: "label-important",
        simulation: "label-inverse",
        not_applicable: ""
    };
    var STATE_ICON = {
        protected_verified: "fa-shield-alt",
        protected_unverified: "fa-shield-alt",
        partially_protected: "fa-adjust",
        monitoring_only: "fa-eye",
        maintenance: "fa-tools",
        unprotected: "fa-exclamation-triangle",
        provider_unavailable: "fa-plug",
        configuration_error: "fa-times-circle",
        simulation: "fa-flask",
        not_applicable: "fa-usb"
    };

    function permission(loginState, access, key) {
        var perms = access && access.permissions;
        var p = perms && perms["PLUGIN_OCTOSHIELD_" + key];
        return p ? loginState.hasPermission(p) : loginState.isAdmin();
    }

    function download(path) {
        // GET downloads go through a hidden link so the browser keeps the session cookie.
        var a = document.createElement("a");
        a.href = BASE + path;
        a.rel = "noopener";
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
    }

    global.OctoShield = {
        BASE: BASE, api: api, errorText: errorText, notify: notify, bytes: bytes, time: time, ago: ago,
        countdown: countdown, STATE_CLASS: STATE_CLASS, STATE_ICON: STATE_ICON, permission: permission,
        download: download,
        MODES: [
            {id: "monitor", name: "Monitor Mode", text: "Log traffic, block nothing"},
            {id: "privacy", name: "Privacy Mode", text: "Block listed cloud and telemetry destinations"},
            {id: "strict", name: "Strict Mode", text: "Block all internet access, keep approved local traffic"}
        ],
        ECOSYSTEMS: ["generic", "bambu", "creality", "prusa", "anycubic", "elegoo", "qidi", "snapmaker",
                     "flashforge", "klipper", "moonraker", "usb"]
    };
})(window);
