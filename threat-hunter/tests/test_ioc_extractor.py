from threathunter.ioc_extractor import extract_iocs, refang


def vals(iocs, t):
    return {i.value for i in iocs if i.type.value == t}


def test_refang():
    assert refang("hxxps://evil[.]com/a") == "https://evil.com/a"
    assert refang("bad(dot)org and user[@]x[.]net") == "bad.org and user@x.net"


def test_defanged_network_iocs():
    text = "C2 at hxxps://update-cdn[.]com/api and 203.0.113[.]45, contact ops[@]evil[.]top"
    iocs = extract_iocs(text)
    assert "https://update-cdn.com/api" in vals(iocs, "url")
    assert "update-cdn.com" in vals(iocs, "domain")
    assert "203.0.113.45" in vals(iocs, "ipv4")
    assert "ops@evil.top" in vals(iocs, "email")
    assert "evil.top" not in vals(iocs, "domain")  # email domain not double-counted


def test_hashes_classified_by_length():
    sha256 = "74986aaa7880d12802a9dcf60e3bd95667d9dfecdb03d807c6e27d0beb5c053b"
    sha1 = "51f4292b60da89556531a33255cf550791c392b9"
    md5 = "a781bc531efd451225738a58a4264015"
    iocs = extract_iocs(f"{sha256.upper()} {sha1} {md5}")
    assert vals(iocs, "sha256") == {sha256}
    assert vals(iocs, "sha1") == {sha1}
    assert vals(iocs, "md5") == {md5}


def test_cve_registry_paths():
    text = (r"Exploited CVE-2026-21762. Persisted via HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Edge "
            r"and dropped C:\ProgramData\Microsoft\svchost32.exe plus /tmp/.x/miner")
    iocs = extract_iocs(text)
    assert "CVE-2026-21762" in vals(iocs, "cve")
    assert any(v.startswith("HKCU\\Software") for v in vals(iocs, "registry_key"))
    assert r"C:\ProgramData\Microsoft\svchost32.exe" in vals(iocs, "file_path")
    assert "/tmp/.x/miner" in vals(iocs, "file_path")


def test_false_positives_filtered():
    iocs = extract_iocs("Upgrade to version 10.2.3.4 and open config.json or readme.txt")
    assert not vals(iocs, "ipv4")
    assert not vals(iocs, "domain")


def test_internal_ip_flagged_and_dedup():
    iocs = extract_iocs("10.20.4.11 seen twice: 10.20.4.11")
    ips = [i for i in iocs if i.type.value == "ipv4"]
    assert len(ips) == 1 and "internal" in ips[0].context


def test_url_trailing_punctuation():
    iocs = extract_iocs("Beacon to hxxp://192.0.2[.]14/gate.php.")
    assert "http://192.0.2.14/gate.php" in vals(iocs, "url")
    assert "192.0.2.14" in vals(iocs, "ipv4")
