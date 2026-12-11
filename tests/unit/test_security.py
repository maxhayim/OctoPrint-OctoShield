import pytest

from octoprint_octoshield import security as s


def test_mask_restore_roundtrip():
    stored = {"provider": {"unifi": {"url": "https://10.0.0.1", "api_key": "k-123"}},
              "alerts": {"smtp": {"password": "pw"}, "webhook": {"secret": ""}}}
    masked = s.mask_secrets(stored)
    assert masked["provider"]["unifi"]["api_key"] == s.MASK
    assert masked["alerts"]["webhook"]["secret"] == ""        # empty stays empty (shows "not set")
    assert "k-123" not in repr(masked)
    back = s.restore_secrets(masked, stored)
    assert back == stored
    changed = s.restore_secrets({"provider": {"unifi": {"api_key": "new"}}}, stored)
    assert changed["provider"]["unifi"]["api_key"] == "new"


def test_restore_by_id_never_swaps_secrets():
    old = [{"id": "a", "password": "pa"}, {"id": "b", "password": "pb"}]
    new = [{"id": "b", "password": s.MASK}, {"id": "a", "password": s.MASK}, {"id": "c", "password": s.MASK}]
    out = s.restore_secrets(new, old)
    assert out == [{"id": "b", "password": "pb"}, {"id": "a", "password": "pa"}, {"id": "c"}]


def test_strip_and_collect():
    d = {"a": {"api_key": "zzzz", "x": 1}, "smtp_password": "qqqq"}
    assert s.strip_secrets(d) == {"a": {"x": 1}}
    assert set(s.collect_secrets(d)) == {"zzzz", "qqqq"}


@pytest.mark.parametrize("text,leak", [
    ("GET https://admin:hunter2@10.0.0.1/api failed", "hunter2"),
    ("X-API-KEY: abcdef123456", "abcdef123456"),
    ('{"api_key": "abcdef123456"}', "abcdef123456"),
    ("url?token=abcdef&x=1", "abcdef"),
    ("password=swordfish", "swordfish"),
])
def test_redact(text, leak):
    assert leak not in s.redact(text)


def test_redact_extra_secrets():
    assert "s3cr3t" not in s.redact("value s3cr3t here", ["s3cr3t"])


@pytest.mark.parametrize("url", [
    "file:///etc/passwd", "gopher://10.0.0.1", "http://169.254.169.254/latest/meta-data",
    "http://127.0.0.1:5000/api", "http://[::1]/", "http://user:pw@10.0.0.1/", "http://0.0.0.0/",
    "http://8.8.8.8/", "https://[fe80::1]/", "http://224.0.0.1/", "-http://10.0.0.1", "http://10.0.0.1:99999/",
])
def test_ssrf_guard_refuses(url):
    with pytest.raises(s.ValidationError):
        s.validate_provider_url(url, resolve=False)


def test_ssrf_guard_allows_lan_and_approved():
    assert s.validate_provider_url("https://192.168.1.1", resolve=False)
    assert s.validate_provider_url("https://[fd00::1]:8443/x", resolve=False)
    assert s.validate_provider_url("https://hooks.example.net/x", ["hooks.example.net"],
                                   resolver=lambda h: [__import__("ipaddress").ip_address("203.0.113.9")])


def test_ssrf_dns_rebinding_any_bad_address_refused():
    import ipaddress
    resolver = lambda h: [ipaddress.ip_address("192.168.1.5"), ipaddress.ip_address("169.254.169.254")]  # noqa: E731
    with pytest.raises(s.ValidationError):
        s.validate_provider_url("https://unifi.lan", resolver=resolver)
    with pytest.raises(s.ValidationError, match="not a local"):
        s.validate_provider_url("https://unifi.lan", resolver=lambda h: [ipaddress.ip_address("8.8.8.8")])


def test_validators():
    assert s.normalise_mac("AA-BB-CC-DD-EE-FF") == "aa:bb:cc:dd:ee:ff"
    with pytest.raises(s.ValidationError):
        s.normalise_mac("01:00:5e:00:00:01")
    with pytest.raises(s.ValidationError):
        s.validate_id("p1\n")
    assert s.validate_domain("Telemetry.Example.com.") == "telemetry.example.com"
    assert s.validate_domain("*.example.com") == "*.example.com"
    with pytest.raises(s.ValidationError):
        s.validate_domain("exa mple.com")
    assert s.clean_text("a\x00b\nc", 10) == "abc"


def test_rate_limiter():
    t = [0.0]
    rl = s.RateLimiter(1, 2, clock=lambda: t[0])
    assert rl.allow("u") and rl.allow("u") and not rl.allow("u")
    t[0] += 1.0
    assert rl.allow("u")


def test_lan_network_refuses_default_route():
    assert s.validate_lan_network("192.168.1.7/24") == "192.168.1.0/24"
    for bad in ("0.0.0.0/0", "::/0"):
        with pytest.raises(s.ValidationError):
            s.validate_lan_network(bad)


def test_secret_is_not_restored_when_destination_changes():
    from octoprint_octoshield import security as sec
    old = {"provider": {"unifi": {"url": "https://192.168.1.1", "api_key": "real-key"}}}
    same = {"provider": {"unifi": {"url": "https://192.168.1.1", "api_key": sec.MASK}}}
    moved = {"provider": {"unifi": {"url": "https://192.168.1.66", "api_key": sec.MASK}}}
    assert sec.restore_secrets(same, old)["provider"]["unifi"]["api_key"] == "real-key"
    assert "api_key" not in sec.restore_secrets(moved, old)["provider"]["unifi"]
    smtp_old = {"smtp": {"host": "mail.lan", "password": "pw"}}
    assert "password" not in sec.restore_secrets({"smtp": {"host": "evil.lan", "password": sec.MASK}}, smtp_old)["smtp"]
