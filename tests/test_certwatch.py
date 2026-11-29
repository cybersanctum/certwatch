import datetime as dt
import json
import socket
import ssl
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from certwatch import checks, cli, ct, live, lookalike
from certwatch.live import LiveResult
from certwatch.models import Cert
from certwatch.state import State

NOW = dt.datetime.now(dt.timezone.utc)
DOMAINS = ["example.com"]


# ---------------------------------------------------------------- look-alikes

def test_lookalike_variations():
    names = lookalike.generate("example.com")
    for expected in ["exmaple.com", "examp1e.com", "exarnple.com", "example-login.com", "example.co", "exampl.com"]:
        assert expected in names, expected
    assert "example.com" not in names
    assert all(lookalike.VALID_LABEL.match(n.split(".")[0]) for n in names)


def test_lookalike_multi_part_suffix():
    names = lookalike.generate("example.co.uk")
    assert "exmaple.co.uk" in names and "exampleco.uk" in names


# ------------------------------------------------------------------ CT parsing

def test_crtsh_rows():
    rows = [{"id": 1, "issuer_name": "C=US, O=Let's Encrypt, CN=R11", "common_name": "www.example.com",
             "name_value": "www.example.com\nexample.com", "not_before": "2026-11-01T00:00:00",
             "not_after": "2027-01-30T00:00:00"},
            {"id": 1, "issuer_name": "dup", "common_name": "", "name_value": "x.example.com",
             "not_before": "", "not_after": ""}]
    certs = ct._crtsh_rows_to_certs(rows)
    assert len(certs) == 1 and certs[0].id == "crtsh:1"
    assert certs[0].names[0] in ("example.com", "x.example.com")


def test_certspotter_items_skip_expired_and_read_key():
    future = (NOW + dt.timedelta(days=60)).isoformat()
    past = (NOW - dt.timedelta(days=1)).isoformat()
    items = [{"id": "10", "dns_names": ["a.example.com"], "not_before": "2026-11-01T00:00:00Z",
              "not_after": future, "issuer": {"friendly_name": "DigiCert"},
              "pubkey": {"type": "rsa", "bit_length": 1024}},
             {"id": "11", "dns_names": ["old.example.com"], "not_after": past, "issuer": {}}]
    certs = ct._certspotter_items_to_certs(items)
    assert len(certs) == 1 and certs[0].key == "RSA 1024" and certs[0].issuer == "DigiCert"


# --------------------------------------------------------------------- checks

def cert(cid="crtsh:1", names=("www.example.com",), issuer="C=US, O=Let's Encrypt, CN=R11", key=""):
    return Cert(cid, "crtsh", list(names), issuer, "2026-11-01", "2027-01-30", key)


def test_unexpected_issuer_and_weak_ct_key():
    certs = [cert(), cert("crtsh:2", issuer="CN=Shady CA", key="RSA 1024"), cert("crtsh:3", names=["other.net"])]
    f = checks.check_ct(certs, DOMAINS, ["Let's Encrypt", "DigiCert"])
    assert {(x.check, x.severity) for x in f} == {("unexpected-issuer", "high"), ("weak-key", "medium")}
    assert checks.check_ct(certs, DOMAINS, []) and all(x.check != "unexpected-issuer"
                                                       for x in checks.check_ct(certs, DOMAINS, []))


def test_new_certificates():
    f = checks.new_certificates([cert(), cert("crtsh:9", names=["*.example.com"])], DOMAINS, {"crtsh:1"})
    assert len(f) == 1 and "wildcard" in f[0].detail


def lr(**kw):
    base = dict(host="a.example.com", reachable=True, trusted=True, not_after=NOW + dt.timedelta(days=200),
                key="RSA 2048", key_bits=2048, signature_hash="sha256")
    base.update(kw)
    return LiveResult(**base)


def test_live_checks():
    results = [
        lr(host="expired.example.com", not_after=NOW - dt.timedelta(days=2), trusted=False,
           error="certificate has expired"),
        lr(host="soon.example.com", not_after=NOW + dt.timedelta(days=5, hours=1)),
        lr(host="later.example.com", not_after=NOW + dt.timedelta(days=20, hours=1)),
        lr(host="self.example.com", trusted=False, self_signed=True, error="self-signed certificate"),
        lr(host="weak.example.com", key="RSA 1024", key_bits=1024, signature_hash="sha1"),
        lr(host="down.example.com", reachable=False),
        lr(host="fine.example.com"),
    ]
    got = {(f.target, f.check, f.severity) for f in checks.check_live(results, warn_days=30)}
    assert got == {
        ("expired.example.com", "expired", "high"),
        ("soon.example.com", "expiring-soon", "high"),
        ("later.example.com", "expiring-soon", "medium"),
        ("self.example.com", "untrusted-certificate", "high"),
        ("weak.example.com", "weak-key", "medium"),
        ("weak.example.com", "weak-signature", "medium"),
    }


def test_lookalike_findings():
    f = checks.check_lookalikes({"exmaple.com": {"a": ["1.2.3.4"], "mx": ["mx.evil.net"], "technique": "transposition"},
                                 "examp1e.com": {"a": [], "mx": [], "technique": "homoglyph"}})
    sev = {x.target: x.severity for x in f}
    assert sev == {"exmaple.com": "high", "examp1e.com": "medium"}


def test_lookalike_certs_respect_allow_list():
    certs = [cert("crtsh:5", names=["example-login.net", "www.example.com"]),
             cert("crtsh:6", names=["examplegroup.org"])]
    f = checks.check_lookalike_certs(certs, DOMAINS, allow=["examplegroup.org"])
    assert [x.target for x in f] == ["example-login.net"]


def test_inventory():
    inv = checks.inventory([cert(), cert("crtsh:2", names=["www.example.com", "api.example.com"])], DOMAINS)
    assert inv["www.example.com"]["certificates"] == 2 and "api.example.com" in inv


def test_state_roundtrip(tmp_path):
    s = State(tmp_path / "state.json")
    assert s.first_run
    s.save({"crtsh:1"}, {"k1"})
    s2 = State(tmp_path / "state.json")
    assert not s2.first_run and s2.cert_ids == {"crtsh:1"} and s2.finding_keys == {"k1"}


# ------------------------------------------------- live TLS against a real server

def _make_ca_and_leaf(tmp_path, days_valid):
    def key():
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)

    ca_key, leaf_key = key(), key()
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "certwatch test CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(NOW - dt.timedelta(days=1))
          .not_valid_after(NOW + dt.timedelta(days=365))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
          .sign(ca_key, hashes.SHA256()))
    leaf = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]))
            .issuer_name(ca_name).public_key(leaf_key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(NOW - dt.timedelta(days=1)).not_valid_after(NOW + dt.timedelta(days=days_valid))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))
    pem = lambda c: c.public_bytes(serialization.Encoding.PEM)
    (tmp_path / "ca.pem").write_bytes(pem(ca))
    (tmp_path / "leaf.pem").write_bytes(pem(leaf) + pem(ca))
    (tmp_path / "leaf.key").write_bytes(leaf_key.private_bytes(serialization.Encoding.PEM,
                                                               serialization.PrivateFormat.PKCS8,
                                                               serialization.NoEncryption()))
    return tmp_path / "ca.pem"


@pytest.fixture
def tls_server(tmp_path):
    cafile = _make_ca_and_leaf(tmp_path, days_valid=5)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(tmp_path / "leaf.pem", tmp_path / "leaf.key")
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def serve():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except OSError:
                continue
            try:
                with ctx.wrap_socket(conn, server_side=True):
                    pass
            except (ssl.SSLError, OSError):
                pass

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    yield port, str(cafile)
    stop.set()
    t.join(1)
    srv.close()


def test_live_untrusted_then_trusted(tls_server):
    port, cafile = tls_server
    r = live.check_host("localhost", port, timeout=3)
    assert r.reachable and not r.trusted and r.issuer.endswith("certwatch test CA")
    assert r.key == "RSA 2048" and r.signature_hash == "sha256" and r.names == ["localhost"]
    found = {f.check for f in checks.check_live([r], warn_days=30)}
    assert found == {"expiring-soon", "untrusted-certificate"}

    r2 = live.check_host("localhost", port, timeout=3, cafile=cafile)
    assert r2.trusted and not r2.error


def test_live_unreachable():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()                                   # nothing listening there now
    r = live.check_host("127.0.0.1", port, timeout=1)
    assert not r.reachable and checks.check_live([r]) == []


def test_parse_target():
    assert live.parse_target("Mail.Example.com:8443") == ("mail.example.com", 8443)
    assert live.parse_target("example.com") == ("example.com", 443)


# -------------------------------------------------------------- full run (offline)

def test_run_end_to_end(tmp_path, monkeypatch, capsys):
    state = {"certs": [cert(), cert("crtsh:2", issuer="CN=Shady CA")]}
    monkeypatch.setitem(ct.SOURCES, "crtsh", lambda d: list(state["certs"]))
    monkeypatch.setattr(lookalike, "find_registered",
                        lambda c: {"exmaple.com": {"a": ["1.2.3.4"], "mx": [], "technique": "transposition"}})
    monkeypatch.setattr(live, "check_many",
                        lambda hosts, **kw: [lr(host=h, not_after=NOW + dt.timedelta(days=10, hours=1)) for h in hosts])
    out = tmp_path / "out"
    args = ["run", "-d", "example.com", "--issuer", "Let's Encrypt", "-o", str(out)]

    assert cli.main(args) == 0
    first = json.loads((out / "findings.json").read_text())
    checks_seen = {f["check"] for f in first}
    assert checks_seen == {"unexpected-issuer", "expiring-soon", "lookalike-domain"}
    assert all(f["new"] for f in first)
    assert (out / "report.html").exists() and "www.example.com" in (out / "inventory.csv").read_text()

    state["certs"].append(cert("crtsh:3", names=["new.example.com"]))
    assert cli.main(args + ["--fail-on", "high"]) == 3
    second = json.loads((out / "findings.json").read_text())
    new = [f for f in second if f["new"]]
    # only the new host shows up as new: its certificate, and its live expiry warning
    assert {(f["check"], f["target"]) for f in new} == {("new-certificate", "new.example.com"),
                                                        ("expiring-soon", "new.example.com")}


def test_init_writes_valid_config(tmp_path):
    from certwatch import config
    p = tmp_path / "certwatch.yml"
    assert cli.main(["init", str(p)]) == 0
    cfg = config.load(p)
    assert cfg["domains"] == ["example.com"] and cfg["live"]["max_hosts"] == 200


def test_webhook_summary(monkeypatch):
    from certwatch import notify
    from certwatch.models import Finding
    sent = {}

    class Resp:
        ok = True

    monkeypatch.setattr(notify.requests, "post", lambda url, json, timeout: sent.update(json) or Resp())
    fs = [Finding("high", "expired", "a.example.com", "x", "expired 2026-11-01"),
          Finding("low", "new-certificate", "b.example.com", "y", "z")]
    assert notify.send_webhook("https://hooks.example/abc", fs, DOMAINS)
    assert "high 1" in sent["text"] and "a.example.com" in sent["text"] and "b.example.com" not in sent["text"]

