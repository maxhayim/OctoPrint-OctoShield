/*
 * OctoShield — first-run wizard. Defaults to monitoring; nothing is enforced
 * unless the administrator previews and explicitly approves a policy.
 */
$(function () {
    "use strict";

    var OS = window.OctoShield;

    function lines(t) {
        return (t || "").split(/[\n,]/).map(function (l) { return l.trim(); }).filter(Boolean);
    }

    function OctoShieldWizardViewModel(parameters) {
        var self = this;
        self.settingsVM = parameters[0];
        self.OS = OS;
        self.steps = ["Introduction", "Network topology", "Firewall provider", "Connect and test",
                      "Find printers", "Confirm identity", "Protection mode", "Local services",
                      "Policy preview", "Approval", "Apply and verify", "Recovery", "Done"];
        self.step = ko.observable(1);
        self.busy = ko.observable(false);
        self.error = ko.observable("");

        self.topologies = [
            {id: "gateway", name: "Through this OctoPrint host", text: "the printer is on a second interface of this computer (nftables)"},
            {id: "router", name: "Through a router I control", text: "UniFi or another firewall"},
            {id: "isolated", name: "It has no internet route", text: "isolated network or VLAN"},
            {id: "unknown", name: "Not sure", text: "start by monitoring"}
        ];
        self.providerChoices = [
            {id: "nftables", name: "Linux nftables", text: "this host is the printer's gateway"},
            {id: "unifi", name: "UniFi", text: "Cloud Gateway Ultra and other zone-based UniFi gateways"},
            {id: "manual", name: "Manual", text: "generate rules for another firewall"},
            {id: "simulated", name: "Simulation", text: "try OctoShield without a firewall (nothing is enforced)"},
            {id: "none", name: "Decide later", text: ""}
        ];
        self.topology = ko.observable("unknown");
        self.lanText = ko.observable("");
        self.protectedText = ko.observable("");
        self.provider = ko.observable("none");
        self.unifiUrl = ko.observable("");
        self.unifiKey = ko.observable("");
        self.unifiCa = ko.observable("");
        self.helperCommands = ko.observable("");
        self.testText = ko.observable("");
        self.testOk = ko.observable(false);
        self.devices = ko.observableArray([]);
        self.chosen = ko.observableArray([]);
        self.manualName = ko.observable("");
        self.manualIp = ko.observable("");
        self.manualMac = ko.observable("");
        self.mode = ko.observable("monitor");
        self.dnsText = ko.observable("");
        self.restrictLan = ko.observable(false);
        self.allowLocalText = ko.observable("");
        self.preview = ko.observable(null);
        self.approved = ko.observable(false);
        self.applied = ko.observable(false);
        self.confirmed = ko.observable(false);
        self.statusList = ko.observableArray([]);

        function s() { return self.settingsVM.settings.plugins.octoshield; }

        self.onWizardDetails = function () {};
        self.onBeforeWizardTabChange = function () { return true; };
        self.onAfterBinding = function () {};
        self.onWizardShow = self.onStartup = function () {
            OS.api("GET", "/suggestions").done(function (d) {
                if (!self.lanText()) self.lanText(d.lan_networks.join("\n"));
                if (!self.protectedText()) self.protectedText(d.protected_addresses.join("\n"));
            });
        };

        function saveSettings(extra) {
            var d = $.Deferred();
            var st = s();
            st.network.topology(self.topology());
            st.network.lan_networks(lines(self.lanText()));
            st.network.protected_addresses(lines(self.protectedText()));
            st.provider.type(self.provider());
            if (self.provider() === "unifi") {
                st.provider.unifi.url(self.unifiUrl());
                if (self.unifiKey()) st.provider.unifi.api_key(self.unifiKey());
                st.provider.unifi.ca_cert_path(self.unifiCa());
            }
            if (extra) extra(st);
            self.settingsVM.saveData(undefined, function () { d.resolve(); });
            return d.promise();
        }

        self.testProvider = function () {
            self.busy(true);
            saveSettings().then(function () {
                OS.api("POST", "/provider/test").done(function (d) {
                    self.testOk(!!d.ok);
                    self.testText(d.ok ? "Connected." : (d.problems || []).join("\n"));
                }).fail(function (x) {
                    self.testOk(false);
                    self.testText(OS.errorText(x));
                }).always(function () { self.busy(false); });
            });
        };
        self.discover = function () {
            self.busy(true);
            OS.api("POST", "/discover", {}).done(function (d) {
                self.devices(d.devices);
            }).fail(function (x) { self.error(OS.errorText(x)); }).always(function () { self.busy(false); });
        };
        self.addManual = function () {
            if (!self.manualIp() && !self.manualMac()) return;
            self.chosen.push({name: self.manualName() || self.manualIp(), ipv4: self.manualIp(), mac: self.manualMac(),
                              ecosystem: "generic", sources: ["manual"]});
            self.manualName("");
            self.manualIp("");
            self.manualMac("");
        };

        function printerRecords() {
            var used = {};
            return self.chosen().map(function (c) {
                var base = (ko.unwrap(c.name) || c.hostname || "printer").toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 18) || "printer";
                if (!/^[a-z0-9]/.test(base)) base = "p" + base;
                var id = base, n = 2;
                while (used[id]) id = base + "_" + n++;
                used[id] = true;
                return {id: id, name: ko.unwrap(c.name) || id, ecosystem: ko.unwrap(c.ecosystem) || "generic",
                        identity_confirmed: !!ko.unwrap(c.confirmed), ipv4: c.ipv4 ? [c.ipv4] : [],
                        ipv6: c.ipv6 ? [c.ipv6] : [], mac: c.mac || null, iface: c.iface || null,
                        hostname: c.hostname || "", manufacturer: c.manufacturer || "", mode: self.mode(),
                        dns_servers: lines(self.dnsText()), restrict_lan: self.restrictLan(),
                        allow_local: lines(self.allowLocalText()).map(function (l) {
                            var p = l.split(/\s+/), ep = {addr: p[0], proto: p[1] || "any"};
                            if (p[2]) ep.ports = p[2].split(",").map(function (x) { return parseInt(x, 10); });
                            return ep;
                        }),
                        connection: c.ecosystem === "usb" ? "usb" : "network", log: true};
            });
        }

        self.doPreview = function () {
            self.busy(true);
            self.error("");
            var recs = printerRecords();
            var chain = $.when();
            recs.forEach(function (r) {
                chain = chain.then(function () { return OS.api("POST", "/printers", r); });
            });
            chain.then(function () {
                return OS.api("POST", "/policy/preview").done(self.preview);
            }).fail(function (x) { self.error(OS.errorText(x)); }).always(function () { self.busy(false); });
        };
        self.doApply = function () {
            if (!self.approved() || !self.preview()) return;
            self.busy(true);
            OS.api("POST", "/policy/apply", {token: self.preview().token, acknowledged: true, confirm_timeout: 90})
                .done(function () {
                    self.applied(true);
                    OS.api("GET", "/overview").done(function (o) { self.statusList(o.status.printers); });
                }).fail(function (x) { self.error(OS.errorText(x)); }).always(function () { self.busy(false); });
        };
        self.doConfirm = function () {
            OS.api("POST", "/policy/confirm").done(function () { self.confirmed(true); });
        };

        self.next = function () {
            self.error("");
            var st = self.step();
            if (st === 2 && !lines(self.lanText()).length) {
                self.error("List at least one local network.");
                return;
            }
            if (st === 3 && self.provider() === "nftables") {
                OS.api("GET", "/diagnostics").done(function (d) {
                    self.helperCommands(d.nftables_helper.install_commands.join("\n"));
                });
            }
            if (st === 3 || st === 2) saveSettings();
            if (st === 9 && !self.preview() && self.chosen().length && self.provider() !== "none") {
                self.error("Preview the policy first (or go back and choose no printers to only monitor).");
                return;
            }
            if (st === 5) {
                // make identity fields editable on the next step
                self.chosen(self.chosen().map(function (c) {
                    return $.extend({}, c, {name: ko.observable(ko.unwrap(c.name) || c.hostname || c.ipv4 || ""),
                                            ecosystem: ko.observable(ko.unwrap(c.ecosystem) || "generic"),
                                            confirmed: ko.observable(false)});
                }));
            }
            self.step(Math.min(self.steps.length, st + 1));
        };
        self.back = function () { self.step(Math.max(1, self.step() - 1)); };

        self.onBeforeWizardFinish = function () {
            if (self.applied() && !self.confirmed()) {
                self.error("Confirm or roll back the applied policy before finishing.");
                return false;
            }
            return true;
        };
        self.onWizardFinish = function () {
            s().wizard.completed(true);
        };
    }

    OCTOPRINT_VIEWMODELS.push({
        construct: OctoShieldWizardViewModel,
        dependencies: ["settingsViewModel"],
        elements: ["#wizard_plugin_octoshield"]
    });
});
