import os
import stat
import sys
import textwrap

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


def base_policy(**printer):
    p = {"id": "p1", "mode": "strict", "ipv4": ["10.77.0.2"], "ipv6": ["fd77::2"], "mac": "02:00:00:00:00:02",
         "allow_local": [{"addr": "10.66.0.2", "proto": "tcp", "ports": [8883]}], "restrict_lan": True,
         "dns_servers": ["10.77.0.1"]}
    p.update(printer)
    return {"version": 1, "owner": "test-owner", "generation": 1,
            "lan_networks": ["10.77.0.0/24", "10.66.0.0/24", "fd77::/64"],
            "protected_addresses": ["10.77.0.1"], "printers": [p]}


@pytest.fixture
def fake_nft(tmp_path, monkeypatch):
    """A stand-in nft binary: records every call, keeps 'table present' state,
    and fails on demand (FAKE_NFT_FAIL=check|apply)."""
    state = tmp_path / "nftstate"
    state.mkdir()
    script = tmp_path / "nft"
    script.write_text(textwrap.dedent(f"""\
        #!{sys.executable}
        import json, os, sys
        st = {str(state)!r}
        args = sys.argv[1:]
        data = sys.stdin.read() if "-f" in args else ""
        with open(os.path.join(st, "calls.jsonl"), "a") as fh:
            fh.write(json.dumps({{"args": args, "stdin": data}}) + "\\n")
        present = os.path.join(st, "present")
        fail = open(os.path.join(st, "fail")).read().strip() if os.path.exists(os.path.join(st, "fail")) else ""
        if args[:1] == ["--version"]:
            print("nftables v1.0.6 (fake)"); sys.exit(0)
        if args[:1] == ["-c"]:
            if fail == "check":
                sys.stderr.write("Error: syntax error"); sys.exit(1)
            sys.exit(0)
        if args[:2] == ["-f", "-"]:
            if fail == "apply":
                sys.stderr.write("Error: kernel said no"); sys.exit(1)
            if "table inet octoshield {{" in data:
                open(present, "w").write(data)
            sys.exit(0)
        if args[:3] == ["list", "table", "inet"] or args[:4] == ["-j", "list", "table", "inet"]:
            if not os.path.exists(present):
                sys.stderr.write("Error: No such file or directory"); sys.exit(1)
            if args[0] == "-j":
                print(json.dumps({{"nftables": [{{"rule": {{"comment": "octoshield owner=test-owner gen=1 hash=x",
                    "expr": [{{"counter": {{"packets": 0, "bytes": 0}}}}]}}}},
                    {{"rule": {{"comment": "p1:ext-drop", "expr": [{{"counter": {{"packets": 3, "bytes": 180}}}}]}}}}]}}))
            else:
                print(open(present).read())
            sys.exit(0)
        if args[:3] == ["delete", "table", "inet"]:
            if os.path.exists(present): os.unlink(present)
            sys.exit(0)
        if args[:2] == ["flush", "set"]:
            sys.exit(0)
        sys.exit(0)
    """))
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    sd = tmp_path / "etc-octoshield"
    monkeypatch.setenv("OCTOSHIELD_NFT", str(script))
    monkeypatch.setenv("OCTOSHIELD_STATE_DIR", str(sd))

    class Fake:
        dir = state
        state_dir = sd

        def calls(self):
            import json
            p = state / "calls.jsonl"
            return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []

        def fail(self, what):
            (state / "fail").write_text(what)

        def present(self):
            return (state / "present").exists()
    return Fake()
