"""End to end: a real OctoPrint server with the plugin, the virtual printer and the simulated provider.

Runs OctoPrint on 127.0.0.1 in a throwaway basedir. Bundled plugins that reach the internet or announce
on the LAN are disabled, so the test makes no outside connections. Run with:  pytest -m e2e tests/e2e
"""
import os
import socket
import subprocess
import sys
import time

import pytest

requests = pytest.importorskip("requests")
pytest.importorskip("octoprint")

pytestmark = pytest.mark.e2e

MASK = "__octoshield_secret__"
SECRET = "e2e-unifi-key-7f3a9c"
ADMIN, ADMIN_PW = "admin", "admin-pass-e2e"
VIEWER, VIEWER_PW = "viewer", "viewer-pass-e2e"

CONFIG = """\
server:
  firstRun: false
  onlineCheck: {enabled: false}
  pluginBlacklist: {enabled: false}
  seenWizards: {corewizard: 4}
plugins:
  _disabled: [tracking, announcements, softwareupdate, discovery, pluginmanager, firmware_check]
  virtual_printer:
    enabled: true
    okAfterResend: false
    simulateReset: false
printerProfiles: {default: _default}
"""


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    base = tmp_path_factory.mktemp("octoprint")
    (base / "config.yaml").write_text(CONFIG)
    octoprint = [sys.executable, "-m", "octoprint", "--basedir", str(base)]
    for args in (["user", "add", "--password", ADMIN_PW, "--admin", ADMIN],
                 ["user", "add", "--password", VIEWER_PW, "-g", "users", VIEWER]):
        subprocess.run(octoprint + args, check=True, capture_output=True, timeout=120)
    port = free_port()
    log = open(base / "serve.log", "w")
    proc = subprocess.Popen(octoprint + ["serve", "--host", "127.0.0.1", "--port", str(port)],
                            stdout=log, stderr=subprocess.STDOUT)
    url = f"http://127.0.0.1:{port}"
    deadline = time.time() + 120
    while time.time() < deadline:
        try:
            # a placeholder "starting up" server answers first; wait for the real API
            r = requests.get(url + "/api/version", timeout=2)
            if r.status_code in (200, 401, 403) and "json" in r.headers.get("Content-Type", ""):
                break
        except requests.RequestException:
            pass
        if proc.poll() is not None:
            raise RuntimeError("OctoPrint exited:\n" + (base / "serve.log").read_text()[-3000:])
        time.sleep(1)
    else:
        proc.terminate()
        raise RuntimeError("OctoPrint did not start:\n" + (base / "serve.log").read_text()[-3000:])
    yield {"url": url, "base": base, "proc": proc}
    proc.terminate()
    try:
        proc.wait(30)
    except subprocess.TimeoutExpired:
        proc.kill()
    log.close()


class Client:
    def __init__(self, url, user=None, password=None):
        self.url = url
        self.s = requests.Session()
        self.s.get(url + "/", timeout=10)            # sets the CSRF cookie
        if user:
            r = self.post("/api/login", {"user": user, "pass": password, "remember": False})
            assert r.status_code == 200, r.text

    def csrf(self):
        return next((c.value for c in self.s.cookies if c.name.startswith("csrf_token")), "")

    def get(self, path, **kw):
        return self.s.get(self.url + path, timeout=30, **kw)

    def post(self, path, body=None, csrf=True, **kw):
        headers = {"X-CSRF-Token": self.csrf()} if csrf else {}
        return self.s.post(self.url + path, json=body or {}, headers=headers, timeout=60, **kw)

    def delete(self, path):
        return self.s.delete(self.url + path, headers={"X-CSRF-Token": self.csrf()}, timeout=30)


P = "/plugin/octoshield"


@pytest.fixture(scope="module")
def admin(server):
    return Client(server["url"], ADMIN, ADMIN_PW)


@pytest.fixture(scope="module")
def viewer(server):
    return Client(server["url"], VIEWER, VIEWER_PW)


def test_plugin_loaded(admin):
    plugins = admin.get("/api/plugin/pluginmanager").status_code  # pluginmanager disabled → 404
    assert plugins in (404, 403)
    r = admin.get(P + "/overview")
    assert r.status_code == 200, r.text
    ov = r.json()
    assert "status" in ov and "provider" in str(ov)
    # The version is defined only in pyproject.toml; OctoPrint reads it from the package metadata.
    import tomllib
    with open(os.path.join(os.path.dirname(__file__), "..", "..", "pyproject.toml"), "rb") as fh:
        assert ov["version"] == tomllib.load(fh)["project"]["version"]


def test_ui_assets_and_markers(server, admin):
    html = admin.get("/").text
    assert 'id="tab_plugin_octoshield"' in html
    assert "octoshield" in html.lower()
    # OctoPrint packs plugin JS into a bundle; the bundle must contain the view models
    import re
    srcs = re.findall(r'src="([^"]*(?:packed_plugins|octoshield)[^"]*\.js[^"]*)"', html)
    assert srcs, "no plugin JS referenced"
    js = "".join(admin.get(s if s.startswith("http") else s).text if s.startswith("http")
                 else admin.s.get(server["url"] + s, timeout=30).text for s in srcs)
    assert "OctoShieldViewModel" in js and "OctoShieldSettingsViewModel" in js and "OctoShieldWizardViewModel" in js
    assert admin.s.get(server["url"] + "/plugin/octoshield/static/img/octoshield.svg", timeout=10).status_code == 200


def test_anonymous_refused(server):
    anon = Client(server["url"])
    assert anon.get(P + "/overview").status_code in (401, 403)
    assert anon.post(P + "/policy/preview").status_code in (401, 403)


def test_csrf_required_for_session_posts(admin):
    r = admin.post(P + "/policy/preview", csrf=False)
    assert r.status_code == 400 and "CSRF" in r.text


def test_viewer_can_view_but_not_change(viewer):
    assert viewer.get(P + "/overview").status_code == 200
    for path in ("/policy/preview", "/policy/apply", "/policy/remove", "/maintenance/start",
                 "/provider/test", "/discover"):
        assert viewer.post(P + path, {}).status_code == 403, path
    assert viewer.get(P + "/diagnostics").status_code == 403
    assert viewer.get(P + "/db/backup").status_code == 403


def test_restricted_settings_hidden_from_viewer(viewer):
    s = viewer.get("/api/settings").json().get("plugins", {}).get("octoshield", {})
    # OctoPrint returns restricted paths as empty objects
    assert not s.get("provider") and not s.get("printers") and not s.get("network")


def test_configure_and_secrets_are_masked(server, admin):
    body = {"plugins": {"octoshield": {
        "provider": {"type": "simulated", "unifi": {"url": "https://192.168.1.1", "api_key": SECRET}},
        "network": {"lan_networks": ["192.168.1.0/24", "fd00::/64"],
                    "protected_addresses": ["192.168.1.1", "192.168.1.10"]}}}}
    r = admin.post("/api/settings", body)
    assert r.status_code == 200, r.text
    s = admin.get("/api/settings").json()["plugins"]["octoshield"]
    assert s["provider"]["type"] == "simulated"
    assert s["provider"]["unifi"]["api_key"] == MASK
    # saving the masked value back must keep the real secret, not overwrite it with the mask
    admin.post("/api/settings", {"plugins": {"octoshield": {"provider": s["provider"]}}})
    stored = (server["base"] / "config.yaml").read_text()
    assert SECRET in stored and MASK not in stored
    # nothing user-facing leaks it
    for path in ("/diagnostics", "/diagnostics/report", "/overview", "/providers"):
        assert SECRET not in admin.get(P + path).text, path
    assert SECRET not in admin.get(P + "/export?format=json").text


def test_settings_validation_rejects_bad_values(admin):
    r = admin.post("/api/settings", {"plugins": {"octoshield": {"network": {"lan_networks": ["0.0.0.0/0"]}}}})
    s = admin.get("/api/settings").json()["plugins"]["octoshield"]
    assert "0.0.0.0/0" not in s["network"]["lan_networks"], r.text


def test_printer_validation_and_injection(admin):
    bad = admin.post(P + "/printers", {"id": "x; flush ruleset", "name": "bad", "ipv4": ["192.168.1.60"]})
    assert bad.status_code == 400
    bad = admin.post(P + "/printers", {"id": "gw", "name": "gw", "ipv4": ["192.168.1.1"]})
    assert bad.status_code == 400 and "protected" in bad.text


def test_policy_lifecycle_with_simulator(admin):
    r = admin.post(P + "/printers", {"id": "bambu", "name": "Bambu P1S", "ecosystem": "bambu",
                                     "ipv4": ["192.168.1.50"], "mac": "02:00:00:00:00:50", "mode": "strict",
                                     "dns_servers": ["192.168.1.1"]})
    assert r.status_code == 200, r.text
    pv = admin.post(P + "/policy/preview").json()
    assert pv["token"] and "bambu" in pv["preview"]["text"]
    assert admin.post(P + "/policy/apply", {"token": pv["token"]}).status_code == 400   # no approval
    dry = admin.post(P + "/policy/apply", {"token": pv["token"], "dry_run": True}).json()
    assert dry["dry_run"]
    pv = admin.post(P + "/policy/preview").json()
    res = admin.post(P + "/policy/apply", {"token": pv["token"], "acknowledged": True})
    assert res.status_code == 200 and res.json()["ok"], res.text
    ov = admin.get(P + "/overview").json()
    st = [p for p in ov["status"]["printers"] if p["printer_id"] == "bambu"][0]
    assert st["state"] == "simulation" and st["label"] == "Simulation Mode"
    hist = admin.get(P + "/policy/history").json()
    assert hist["history"][0]["user"] == ADMIN


def test_simulated_traffic_is_labelled(admin):
    admin.post(P + "/policy/verify")
    time.sleep(1)
    ov = admin.get(P + "/overview").json()
    assert ov["simulation"] is True
    assert all(p["state"] == "simulation" for p in ov["status"]["printers"])


def test_maintenance_window(admin):
    r = admin.post(P + "/maintenance/start", {"printer": "bambu", "minutes": 5, "reason": "firmware"})
    assert r.status_code == 200, r.text
    ov = admin.get(P + "/overview").json()
    assert "bambu" in ov["status"]["maintenance"]
    assert admin.post(P + "/maintenance/end", {"printer": "bambu"}).status_code == 200
    assert "bambu" not in admin.get(P + "/overview").json()["status"]["maintenance"]


def wait_state(admin, want, timeout=60):
    deadline = time.time() + timeout
    while time.time() < deadline:
        st = admin.get("/api/printer").json() if want != "Offline" else {}
        text = st.get("state", {}).get("text", "") if st else ""
        if want.lower() in text.lower():
            return True
        time.sleep(0.5)
    return False


def test_change_is_deferred_while_virtual_printer_prints(admin):
    r = admin.post("/api/connection", {"command": "connect", "port": "VIRTUAL", "baudrate": 115200})
    assert r.status_code == 204, r.text
    assert wait_state(admin, "Operational"), admin.get("/api/connection").text
    gcode = "G28\n" + "G4 P1000\n" * 60 + "M84\n"
    files = {"file": ("slow.gcode", gcode, "application/octet-stream")}
    r = admin.s.post(admin.url + "/api/files/local", files=files, data={"select": "true", "print": "true"},
                     headers={"X-CSRF-Token": admin.csrf()}, timeout=30)
    assert r.status_code == 201, r.text
    assert wait_state(admin, "Printing")

    r = admin.post(P + "/printers", {"id": "bambu", "name": "Bambu P1S", "ecosystem": "bambu",
                                     "ipv4": ["192.168.1.50"], "mac": "02:00:00:00:00:50", "mode": "monitor",
                                     "dns_servers": ["192.168.1.1"]})
    assert r.status_code == 200
    before = admin.get(P + "/policy/history").json()["history"]
    pv = admin.post(P + "/policy/preview").json()
    res = admin.post(P + "/policy/apply", {"token": pv["token"], "acknowledged": True}).json()
    assert res.get("deferred"), res
    # nothing was applied while the job runs
    assert admin.get(P + "/policy/history").json()["history"] == before

    r = admin.post("/api/job", {"command": "cancel"})
    assert r.status_code == 204
    # PRINT_CANCELLED makes the plugin apply the deferred change
    deadline = time.time() + 60
    hist = before
    while time.time() < deadline:
        hist = admin.get(P + "/policy/history").json()["history"]
        if len(hist) > len(before):
            break
        time.sleep(1)
    assert len(hist) == len(before) + 1, hist[:2]
    assert hist[0]["action"] == "apply" and hist[0]["ok"]
    st = [p for p in admin.get(P + "/overview").json()["status"]["printers"] if p["printer_id"] == "bambu"][0]
    assert st["state"] == "simulation"
    admin.post("/api/connection", {"command": "disconnect"})


def test_remove_needs_phrase_and_audit_is_kept(admin):
    assert admin.post(P + "/policy/remove", {"phrase": "yes"}).status_code == 400
    assert admin.post(P + "/policy/remove", {"phrase": "remove octoshield"}).status_code == 200
    diag = admin.get(P + "/diagnostics").json()
    assert diag


def test_report_exports(admin):
    for fmt in ("csv", "json", "html"):
        r = admin.get(P + f"/export?format={fmt}")
        assert r.status_code == 200, (fmt, r.text[:200])
    assert "<script" not in admin.get(P + "/export?format=html").text.lower()


def test_backup_download_is_sqlite(admin):
    r = admin.get(P + "/db/backup")
    assert r.status_code == 200 and r.content[:16] == b"SQLite format 3\x00"


def test_no_errors_logged(server):
    log = (server["base"] / "logs" / "octoprint.log").read_text()
    ours = [ln for ln in log.splitlines() if "octoshield" in ln.lower() and (" - ERROR - " in ln or "Traceback" in ln)]
    assert not ours, "\n".join(ours[:20])


if __name__ == "__main__":
    sys.exit(pytest.main([os.path.abspath(__file__), "-v", "-m", "e2e"]))
