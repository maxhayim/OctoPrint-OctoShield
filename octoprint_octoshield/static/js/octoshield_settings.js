/*
 * OctoShield — settings view model (Settings → OctoShield).
 */
$(function () {
    "use strict";

    var OS = window.OctoShield;

    function OctoShieldSettingsViewModel(parameters) {
        var self = this;
        self.settingsVM = parameters[0];
        self.loginState = parameters[1];
        self.access = parameters[2];
        self.OS = OS;
        self.s = null;

        self.section = ko.observable("general");
        self.sections = [
            ["general", "General"], ["printers", "Printers"], ["discovery", "Network Discovery"],
            ["providers", "Firewall Providers"], ["modes", "Protection Modes"], ["policies", "Firewall Policies"],
            ["allowlist", "Allowlist"], ["blocklist", "Blocklist"], ["dns", "DNS Monitoring"], ["geoip", "GeoIP"],
            ["maintenance", "Maintenance"], ["alerts", "Alerts"], ["logging", "Logging"],
            ["retention", "Data Retention"], ["security", "Security"], ["diagnostics", "Diagnostics"],
            ["advanced", "Advanced"], ["about", "About"]
        ].map(function (x) { return {id: x[0], name: x[1]}; });

        self.providers = ko.observableArray([]);
        self.testResult = ko.observable(null);
        self.testing = ko.observable(false);
        self.suggestions = ko.observable(null);

        // list editors bound to textareas (one entry per line)
        function listField(getter) {
            return ko.pureComputed({
                read: function () {
                    var o = getter();
                    return o ? (o() || []).map(function (e) { return typeof e === "string" ? e : (e.addr + (e.proto && e.proto !== "any" ? " " + e.proto : "") + (e.ports && e.ports.length ? " " + e.ports.join(",") : "")); }).join("\n") : "";
                },
                write: function (text) {
                    var o = getter();
                    if (o) o((text || "").split(/[\n,]/).map(function (l) { return l.trim(); }).filter(Boolean));
                }
            });
        }
        function endpointField(getter) {
            var asText = listField(getter);
            return ko.pureComputed({
                read: function () { return asText(); },
                write: function (text) {
                    var o = getter();
                    if (!o) return;
                    o((text || "").split("\n").map(function (l) { return l.trim(); }).filter(Boolean).map(function (l) {
                        var p = l.split(/\s+/);
                        var ep = {addr: p[0], proto: p[1] || "any"};
                        if (p[2]) ep.ports = p[2].split(",").map(function (x) { return parseInt(x, 10); });
                        return ep;
                    }));
                }
            });
        }
        self.lanNetworks = listField(function () { return self.s && self.s.network.lan_networks; });
        self.protectedAddresses = listField(function () { return self.s && self.s.network.protected_addresses; });
        self.globalAllow = endpointField(function () { return self.s && self.s.lists.global_allow_external; });
        self.globalBlock = listField(function () { return self.s && self.s.lists.global_block_external; });
        self.blockDomains = listField(function () { return self.s && self.s.lists.block_domains; });
        self.leaseFiles = listField(function () { return self.s && self.s.discovery.dhcp_lease_files; });
        self.approvedDestinations = listField(function () { return self.s && self.s.security.approved_destinations; });
        self.syslogSources = listField(function () { return self.s && self.s.monitoring.syslog.allowed_sources; });

        self.providerType = ko.pureComputed(function () {
            return self.s ? self.s.provider.type() : "none";
        });
        self.providerInfo = ko.pureComputed(function () {
            var t = self.providerType();
            return ko.utils.arrayFirst(self.providers(), function (p) { return p.key === t; });
        });
        self.caps = ko.pureComputed(function () {
            var p = self.providerInfo();
            return p ? p.capabilities : {};
        });
        self.alertKinds = ["new_destination", "blocked_attempt", "provider_disconnect", "policy_drift", "ip_change",
                           "unexpected_external", "maintenance_expired", "verification_failed", "new_printer", "ipv6_gap"];
        self.alertLabels = {
            new_destination: "New external destinations", blocked_attempt: "Blocked connection attempts",
            provider_disconnect: "Firewall provider disconnects", policy_drift: "Unauthorised policy changes",
            ip_change: "Printer IP address changes", unexpected_external: "Unexpected external traffic",
            maintenance_expired: "Maintenance mode expiration", verification_failed: "Verification failures",
            new_printer: "New printers", ipv6_gap: "Missing IPv6 protection"
        };

        self.onBeforeBinding = function () {
            self.s = self.settingsVM.settings.plugins.octoshield;
        };
        self.onSettingsShown = function () {
            OS.api("GET", "/providers").done(function (d) { self.providers(d.providers); });
            self.testResult(null);
        };
        self.show = function (s) { self.section(s.id); };

        self.testProvider = function () {
            self.testing(true);
            self.testResult(null);
            // the provider must be saved first: the server tests the stored configuration
            self.settingsVM.saveData(undefined, function () {
                OS.api("POST", "/provider/test").done(function (d) {
                    self.testResult({ok: d.ok, text: JSON.stringify(d, null, 2)});
                }).fail(function (x) {
                    self.testResult({ok: false, text: OS.errorText(x)});
                }).always(function () { self.testing(false); });
            });
        };
        self.loadSuggestions = function () {
            OS.api("GET", "/suggestions").done(self.suggestions);
        };
        self.useSuggestions = function () {
            var sg = self.suggestions();
            if (!sg) return;
            self.s.network.lan_networks(sg.lan_networks);
            self.s.network.protected_addresses(sg.protected_addresses);
        };
        self.sendTestAlert = function () {
            self.settingsVM.saveData(undefined, function () {
                OS.api("POST", "/alerts/test").done(function (d) {
                    OS.notify("OctoShield", d.note || "Test alert sent to the enabled channels", "success");
                }).fail(function (x) { OS.notify("Test alert", OS.errorText(x)); });
            });
        };
        self.restoreDatabase = function () {
            var input = document.getElementById("octoshield_restore_file");
            if (!input || !input.files.length) return;
            OctoPrint.upload(OS.BASE + "/db/restore", input.files[0], input.files[0].name)
                .done(function (d) { OS.notify("OctoShield", d.note, "success"); })
                .fail(function (x) { OS.notify("Restore", OS.errorText(x)); });
        };
        self.openTab = function () {
            $("#settings_dialog").modal("hide");
            $("a[href='#tab_plugin_octoshield']").tab("show");
        };
    }

    OCTOPRINT_VIEWMODELS.push({
        construct: OctoShieldSettingsViewModel,
        dependencies: ["settingsViewModel", "loginStateViewModel", "accessViewModel"],
        elements: ["#settings_plugin_octoshield"]
    });
});
