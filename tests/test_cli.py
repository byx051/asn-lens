import json

from asn_lens import cli

RDAP = {
    "name": "GOGL", "startAddress": "8.8.8.0", "endAddress": "8.8.8.255", "country": "US",
    "events": [{"eventAction": "registration", "eventDate": "2023-12-28T17:24:33-05:00"}],
    "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Google LLC"]]],
                  "entities": [{"roles": ["abuse"], "vcardArray": ["vcard", [["email", {}, "text", "network-abuse@google.com"]]]}]}],
}


def test_dns_names():
    assert cli.cymru_name("8.8.4.4") == "4.4.8.8.origin.asn.cymru.com"
    assert cli.cymru_name("2001:4860:4860::8888").endswith(".origin6.asn.cymru.com")
    assert cli.reverse_name("1.2.3.4") == "4.3.2.1.in-addr.arpa"


def test_parsers():
    o = cli.parse_cymru_origin("15169 | 8.8.8.0/24 | US | arin | 2023-12-28")
    assert o == {"asn": "15169", "prefix": "8.8.8.0/24", "country": "US", "registry": "arin", "allocated": "2023-12-28"}
    assert cli.parse_cymru_as("15169 | US | arin | 2000-03-30 | GOOGLE, US") == "GOOGLE, US"
    r = cli.parse_rdap(RDAP)
    assert r["net_range"] == "8.8.8.0/24" and r["org"] == "Google LLC" and r["abuse"] == "network-abuse@google.com"
    assert r["registered"] == "2023-12-28"


def test_classify():
    assert "hosting" in cli.classify("DigitalOcean, LLC", None, None)
    assert cli.classify(None, "CLOUDFLARENET, US", None)[0] == "cdn"
    assert "residential" in cli.classify("Some ISP", None, "dsl-123.pool.isp.test")


def test_lookup_ip_end_to_end(monkeypatch):
    dns = {("8.8.8.8.in-addr.arpa", "PTR"): ["dns.google"], ("8.8.8.8.origin.asn.cymru.com", "TXT"): ["15169 | 8.0.0.0/9 | US | arin | 1992-12-01", "15169 | 8.8.8.0/24 | US | arin | 2023-12-28"],
           ("AS15169.asn.cymru.com", "TXT"): ["15169 | US | arin | 2000-03-30 | GOOGLE, US"], ("dns.google", "A"): ["8.8.8.8", "8.8.4.4"]}
    monkeypatch.setattr(cli, "doh", lambda n, t: dns.get((n, t), []))
    monkeypatch.setattr(cli, "http_json", lambda url, headers=None: RDAP)
    r = cli.lookup_ip("8.8.8.8")
    assert r["prefix"] == "8.8.8.0/24" and r["asn"] == "15169" and r["as_name"] == "GOOGLE, US" and r["ptr"] == "dns.google" and r["ptr_confirmed"]
    assert r["abuse"] == "network-abuse@google.com" and "hosting" in r["tags"]
    out = cli.render("8.8.8.8", [r], False)
    assert "AS15169  GOOGLE, US" in out and "forward confirmed" in out


def test_private_and_cli(monkeypatch, capsys):
    assert "private" in cli.lookup_ip("192.168.1.1")["error"]
    monkeypatch.setattr(cli, "doh", lambda n, t: [])
    assert cli.main(["10.0.0.1", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["results"][0]["error"]
