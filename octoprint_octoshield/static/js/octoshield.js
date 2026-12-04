/*
 * OctoShield — main tab view model.
 * Monitor. Protect. Control.
 */
$(function () {
    "use strict";

    var OS = window.OctoShield;
    var api = OS.api;

    function blankPrinter() {
        return {id: "", name: "", ecosystem: "generic", manufacturer: "", model: "", identity_confirmed: false,
                connection: "network", ipv4: "", ipv6: "", mac: "", hostname: "", iface: "", vlan: "",
                mode: "monitor", restrict_lan: false, allow_local: "", allow_external: "", block_external: "",
                block_domains: "", dns_servers: "", log: true, notes: ""};
    }

    function endpointsToText(list) {
        return (list || []).map(function (e) {
            var s = e.addr;
            if (e.proto && e.proto !== "any") s += " " + e.proto + (e.ports && e.ports.length ? " " + e.ports.join(",") : "");
            return s;
        }).join("\n");
    }

    function textToEndpoints(text) {
        return (text || "").split("\n").map(function (l) { return l.trim(); }).filter(Boolean).map(function (l) {
            var parts = l.split(/\s+/);
            var ep = {addr: parts[0], proto: parts[1] || "any"};
            if (parts[2]) ep.ports = parts[2].split(",").map(function (p) { return parseInt(p, 10); });
            return ep;
        });
    }

    function lines(text) {
        return (text || "").split(/[\n,]/).map(function (l) { return l.trim(); }).filter(Boolean);
    }

    function OctoShieldViewModel(parameters) {
        var self = this;
        self.loginState = parameters[0];
        self.access = parameters[1];
        self.settingsVM = parameters[2];
        self.OS = OS;

        self.section = ko.observable("overview");
        self.sections = [
            {id: "overview", name: "Overview", icon: "fa-shield-alt"},
            {id: "activity", name: "Network activity", icon: "fa-exchange-alt"},
            {id: "devices", name: "Devices", icon: "fa-print"},
            {id: "policies", name: "Firewall policies", icon: "fa-list-alt"},
            {id: "reports", name: "Reports", icon: "fa-chart-bar"},
            {id: "diagnostics", name: "Diagnostics", icon: "fa-stethoscope"}
        ];

        function can(key) {
            return ko.pureComputed(function () {
                self.loginState.currentUser();
                return OS.permission(self.loginState, self.access, key);
            });
        }
        self.canView = can("VIEW");
        self.canLogs = can("LOGS");
        self.canDevices = can("DEVICES");
        self.canPolicies = can("POLICIES");
        self.canApply = can("APPLY");
        self.canMaintenance = can("MAINTENANCE");
        self.canExport = can("EXPORT");
        self.canSecurity = can("SECURITY");
        self.canProviders = can("PROVIDERS");

        self.now = ko.observable(Date.now() / 1000);
        setInterval(function () { self.now(Date.now() / 1000); }, 1000);

        // ------------------------------------------------------------------ overview
        self.overview = ko.observable(null);
        self.hours = ko.observable(24);
        self.loadingOverview = ko.observable(false);
        self.status = ko.pureComputed(function () {
            var o = self.overview();
            return o ? o.status : {printers: [], overall: {counts: {}}};
        });
        self.printerStatus = function (id) {
            return ko.utils.arrayFirst(self.status().printers || [], function (p) { return p.printer_id === id; });
        };
        self.loadOverview = function () {
            if (!self.canView()) return;
            self.loadingOverview(true);
            api("GET", "/overview?hours=" + self.hours()).done(function (d) {
                self.overview(d);
            }).fail(function (x) {
                OS.notify("OctoShield", OS.errorText(x));
            }).always(function () { self.loadingOverview(false); });
        };
        self.verifyNow = function () {
            api("POST", "/policy/verify").done(function () {
                self.loadOverview();
                OS.notify("OctoShield", "Verification finished", "success");
            }).fail(function (x) { OS.notify("Verification failed", OS.errorText(x)); });
        };
        self.ackAlerts = function () {
            api("POST", "/alerts/ack", {}).done(self.loadOverview);
        };
        self.providerLabel = ko.pureComputed(function () {
            var o = self.overview();
            if (!o) return "";
            var p = o.status.provider;
            if (p === "none") return "No provider";
            var state = o.status.provider_ok === false ? " — unreachable" : (o.status.provider_ok === true ? " — connected" : "");
            return p + state;
        });

        // ------------------------------------------------------------------ activity
        self.activity = ko.observableArray([]);
        self.activityTotal = ko.observable(0);
        self.filter = {printer: ko.observable(""), scope: ko.observable(""), action: ko.observable(""),
                       country: ko.observable(""), search: ko.observable(""), hours: ko.observable(24)};
        self.offset = ko.observable(0);
        self.pageSize = 50;
        self.stats = ko.observable(null);
        self.loadActivity = function () {
            if (!self.canLogs()) return;
            var f = self.filter;
            var q = "?limit=" + self.pageSize + "&offset=" + self.offset() +
                "&since=" + Math.floor(Date.now() / 1000 - f.hours() * 3600);
            ["printer", "scope", "action", "country", "search"].forEach(function (k) {
                if (f[k]()) q += "&" + k + "=" + encodeURIComponent(f[k]());
            });
            api("GET", "/activity" + q).done(function (d) {
                self.activity(d.rows);
                self.activityTotal(d.total);
            }).fail(function (x) { OS.notify("Network activity", OS.errorText(x)); });
            api("GET", "/stats?hours=" + f.hours()).done(self.stats);
        };
        self.nextPage = function () {
            if (self.offset() + self.pageSize < self.activityTotal()) {
                self.offset(self.offset() + self.pageSize);
                self.loadActivity();
            }
        };
        self.prevPage = function () {
            self.offset(Math.max(0, self.offset() - self.pageSize));
            self.loadActivity();
        };
        self.applyFilter = function () {
            self.offset(0);
            self.loadActivity();
        };
        self.filterCountry = function (c) {
            self.filter.country(c === "??" ? "" : c);
            self.applyFilter();
        };
        self.chartBars = ko.pureComputed(function () {
            // simple stacked bars (no chart library): connections per bucket
            var s = self.stats();
            if (!s || !s.timeseries.length) return [];
            var buckets = {};
            s.timeseries.forEach(function (r) {
                var b = buckets[r.t] || (buckets[r.t] = {t: r.t, ext: 0, local: 0, blocked: 0});
                if (r.action === "blocked") b.blocked += r.n;
                else if (r.scope === "external") b.ext += r.n;
                else b.local += r.n;
            });
            var list = Object.keys(buckets).sort().map(function (k) { return buckets[k]; });
            var max = Math.max.apply(null, list.map(function (b) { return b.ext + b.local + b.blocked; }).concat([1]));
            return list.map(function (b) {
                return {t: b.t, title: OS.time(b.t) + ": " + b.ext + " external, " + b.local + " local, " + b.blocked + " blocked",
                        ext: 100 * b.ext / max, local: 100 * b.local / max, blocked: 100 * b.blocked / max};
            });
        });

        // ------------------------------------------------------------------ devices
        self.devices = ko.observableArray([]);
        self.discovering = ko.observable(false);
        self.printers = ko.observableArray([]);
        self.editing = ko.observable(null);
        self.editError = ko.observable("");
        self.loadPrinters = function () {
            var s = self.settingsVM.settings && self.settingsVM.settings.plugins && self.settingsVM.settings.plugins.octoshield;
            self.printers(s ? ko.toJS(s.printers) || [] : []);
        };
        self.loadDevices = function () {
            if (!self.canDevices()) return;
            api("GET", "/devices").done(function (d) { self.devices(d.devices); });
        };
        self.discover = function () {
            self.discovering(true);
            api("POST", "/discover", {}).done(function (d) {
                self.devices(d.devices);
                if (d.errors.length) OS.notify("Discovery", d.errors.join("\n"), "notice");
            }).fail(function (x) { OS.notify("Discovery", OS.errorText(x)); })
              .always(function () { self.discovering(false); });
        };
        self.dismissDevice = function (d) {
            api("POST", "/devices/dismiss", {key: d.key}).done(self.loadDevices);
        };
        self.managedMac = function (mac) {
            return mac && self.printers().some(function (p) { return p.mac === mac; });
        };
        self.addPrinter = function (fromDevice) {
            var p = blankPrinter();
            if (fromDevice && fromDevice.key) {
                p.name = fromDevice.name || fromDevice.hostname || "";
                p.mac = fromDevice.mac || "";
                p.ipv4 = fromDevice.ipv4 || "";
                p.ipv6 = fromDevice.ipv6 || "";
                p.hostname = fromDevice.hostname || "";
                p.iface = fromDevice.iface || "";
                p.ecosystem = fromDevice.ecosystem || "generic";
                p.manufacturer = fromDevice.manufacturer || "";
            }
            p._new = true;
            self.editError("");
            self.editing(ko.mapping.fromJS(p));
        };
        self.editPrinter = function (p) {
            var e = $.extend(blankPrinter(), JSON.parse(JSON.stringify(p)));
            e.ipv4 = (p.ipv4 || []).join("\n");
            e.ipv6 = (p.ipv6 || []).join("\n");
            e.dns_servers = (p.dns_servers || []).join("\n");
            e.block_external = (p.block_external || []).join("\n");
            e.block_domains = (p.block_domains || []).join("\n");
            e.allow_local = endpointsToText(p.allow_local);
            e.allow_external = endpointsToText(p.allow_external);
            e.mac = p.mac || "";
            e.iface = p.iface || "";
            e._new = false;
            self.editError("");
            self.editing(ko.mapping.fromJS(e));
        };
        self.savePrinter = function () {
            var e = ko.mapping.toJS(self.editing());
            var body = $.extend({}, e, {
                ipv4: lines(e.ipv4), ipv6: lines(e.ipv6), dns_servers: lines(e.dns_servers),
                block_external: lines(e.block_external), block_domains: lines(e.block_domains),
                allow_local: textToEndpoints(e.allow_local), allow_external: textToEndpoints(e.allow_external),
                mac: e.mac || null, iface: e.iface || null
            });
            if (!body.id) {
                body.id = (body.name || "printer").toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 20) || "printer";
                if (!/^[a-z0-9]/.test(body.id)) body.id = "p" + body.id;
            }
            delete body._new;
            api("POST", "/printers", body).done(function (d) {
                self.editing(null);
                OS.notify("OctoShield", d.note, "success");
                self.settingsVM.requestData().done(function () {
                    self.loadPrinters();
                    self.loadOverview();
                });
            }).fail(function (x) { self.editError(OS.errorText(x)); });
        };
        self.removePrinter = function (p) {
            if (!window.confirm("Remove " + p.name + " from OctoShield? Its firewall rules stay until you apply the updated policy.")) return;
            api("DELETE", "/printers/" + encodeURIComponent(p.id)).done(function (d) {
                OS.notify("OctoShield", d.note, "success");
                self.settingsVM.requestData().done(self.loadPrinters);
            }).fail(function (x) { OS.notify("OctoShield", OS.errorText(x)); });
        };

        // ------------------------------------------------------------------ policies
        self.preview = ko.observable(null);
        self.previewing = ko.observable(false);
        self.applying = ko.observable(false);
        self.acknowledged = ko.observable(false);
        self.allowWhilePrinting = ko.observable(false);
        self.useConfirmWindow = ko.observable(true);
        self.confirmSeconds = ko.observable(90);
        self.history = ko.observableArray([]);
        self.removePhrase = ko.observable("");
        self.doPreview = function () {
            self.previewing(true);
            self.acknowledged(false);
            api("POST", "/policy/preview").done(self.preview)
                .fail(function (x) { OS.notify("Preview", OS.errorText(x)); self.preview(null); })
                .always(function () { self.previewing(false); });
        };
        self.doApply = function (dry) {
            var pv = self.preview();
            if (!pv) return;
            self.applying(true);
            api("POST", "/policy/apply", {token: pv.token, acknowledged: self.acknowledged() || dry === true,
                                         dry_run: dry === true, allow_while_printing: self.allowWhilePrinting(),
                                         confirm_timeout: self.useConfirmWindow() && dry !== true ? parseInt(self.confirmSeconds(), 10) : null})
                .done(function (d) {
                    if (d.dry_run) {
                        OS.notify("Dry run", "The firewall accepted the policy. Nothing was changed.", "success");
                        return;
                    }
                    self.preview(null);
                    OS.notify("OctoShield", d.deferred ? d.message : "Policy applied" +
                        (d.confirm_deadline ? ". Confirm it within the countdown or it will be rolled back." : ""),
                        d.deferred ? "notice" : "success");
                    self.loadOverview();
                    self.loadHistory();
                }).fail(function (x) { OS.notify("Apply", OS.errorText(x)); })
                .always(function () { self.applying(false); });
        };
        self.dryRun = function () { self.doApply(true); };
        self.confirmPolicy = function () {
            api("POST", "/policy/confirm").done(function () {
                OS.notify("OctoShield", "Policy kept", "success");
                self.loadOverview();
            }).fail(function (x) { OS.notify("Confirm", OS.errorText(x)); });
        };
        self.rollback = function (h) {
            var msg = h && h.id ? "Restore the policy from " + OS.time(h.ts) + "?" : "Roll back to the previously applied policy?";
            if (!window.confirm(msg)) return;
            api("POST", "/policy/rollback", h && h.id ? {history_id: h.id} : {}).done(function () {
                OS.notify("OctoShield", "Rolled back", "success");
                self.loadOverview();
                self.loadHistory();
            }).fail(function (x) { OS.notify("Rollback", OS.errorText(x)); });
        };
        self.loadHistory = function () {
            if (!self.canLogs()) return;
            api("GET", "/policy/history?limit=50").done(function (d) { self.history(d.history); });
        };
        self.removeAll = function () {
            api("POST", "/policy/remove", {phrase: self.removePhrase()}).done(function () {
                self.removePhrase("");
                OS.notify("OctoShield", "All OctoShield-managed rules were removed", "success");
                self.loadOverview();
            }).fail(function (x) { OS.notify("Remove", OS.errorText(x)); });
        };
        self.pendingConfirm = ko.pureComputed(function () {
            var o = self.overview();
            return o && o.status.pending_confirm;
        });

        // ------------------------------------------------------------------ maintenance
        self.maintPrinter = ko.observable("");
        self.maintMinutes = ko.observable(30);
        self.maintDestinations = ko.observable("");
        self.startMaintenance = function () {
            api("POST", "/maintenance/start", {printer: self.maintPrinter(), minutes: parseInt(self.maintMinutes(), 10),
                                              destinations: lines(self.maintDestinations())})
                .done(function () {
                    OS.notify("Maintenance", "Temporary access opened", "success");
                    self.loadOverview();
                }).fail(function (x) { OS.notify("Maintenance", OS.errorText(x)); });
        };
        self.endMaintenance = function (pid) {
            api("POST", "/maintenance/end", {printer: pid}).done(function () {
                OS.notify("Maintenance", "Protection restored", "success");
                self.loadOverview();
            }).fail(function (x) { OS.notify("Maintenance", OS.errorText(x)); });
        };
        self.maintenanceList = ko.pureComputed(function () {
            var o = self.overview();
            var m = (o && o.status.maintenance) || {};
            var now = self.now();
            return Object.keys(m).filter(function (k) { return m[k].until > now; }).map(function (k) {
                return {printer: k, until: m[k].until, left: OS.countdown(m[k].until), by: m[k].enforced_by};
            });
        });

        // ------------------------------------------------------------------ reports & diagnostics
        self.reportDays = ko.observable(7);
        self.exportReport = function (fmt) { OS.download("/export?format=" + fmt + "&days=" + self.reportDays()); };
        self.alerts = ko.observableArray([]);
        self.loadAlerts = function () {
            if (!self.canLogs()) return;
            api("GET", "/alerts?limit=100").done(function (d) { self.alerts(d.alerts); });
        };
        self.diagnostics = ko.observable(null);
        self.loadDiagnostics = function () {
            if (!(self.canSecurity() || self.canProviders())) return;
            api("GET", "/diagnostics").done(self.diagnostics).fail(function (x) { OS.notify("Diagnostics", OS.errorText(x)); });
        };
        self.downloadDiagnostics = function () { OS.download("/diagnostics/report"); };
        self.downloadBackup = function () { OS.download("/db/backup"); };

        // ------------------------------------------------------------------ navigation & push
        self.show = function (s) {
            self.section(s.id || s);
            var id = self.section();
            if (id === "overview") self.loadOverview();
            if (id === "activity") self.loadActivity();
            if (id === "devices") { self.loadPrinters(); self.loadDevices(); }
            if (id === "policies") { self.loadPrinters(); self.loadHistory(); self.loadOverview(); }
            if (id === "reports") { self.loadAlerts(); self.loadHistory(); }
            if (id === "diagnostics") self.loadDiagnostics();
        };
        self.onTabChange = function (current) {
            self.tabActive = current === "#tab_plugin_octoshield";
            if (self.tabActive) self.show(self.section());
        };
        self.onAfterBinding = function () { self.loadPrinters(); };
        self.onUserLoggedIn = function () { self.loadOverview(); };
        self.onSettingsHidden = function () { self.loadPrinters(); };
        self.onDataUpdaterPluginMessage = function (plugin, msg) {
            if (plugin !== "octoshield") return;
            if (msg.type === "settings_error") {
                OS.notify("OctoShield settings not saved", msg.data.message, "error");
                return;
            }
            if (!self.tabActive) return;
            if (msg.type === "alert") {
                OS.notify("OctoShield: " + msg.data.title, msg.data.detail || "",
                          msg.data.severity === "error" ? "error" : (msg.data.severity === "warning" ? "notice" : "info"));
            }
            if (self.section() === "overview" && ["status", "policy", "maintenance", "alert"].indexOf(msg.type) >= 0) {
                self.loadOverview();
            }
        };
        setInterval(function () {
            if (self.tabActive && self.section() === "overview") self.loadOverview();
        }, 30000);
    }

    OCTOPRINT_VIEWMODELS.push({
        construct: OctoShieldViewModel,
        dependencies: ["loginStateViewModel", "accessViewModel", "settingsViewModel"],
        elements: ["#tab_plugin_octoshield"]
    });
});
