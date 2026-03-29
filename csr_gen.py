#!/usr/bin/env python3
"""CSR (Certificate Signing Request) generator and parser."""
import base64, re, subprocess, tempfile, os

def parse_csr_openssl(pem: str) -> dict:
    """Parse CSR using openssl command."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".pem", delete=False) as f:
        f.write(pem)
        f.flush()
        try:
            r = subprocess.run(["openssl", "req", "-in", f.name, "-noout", "-text"],
                             capture_output=True, text=True, check=True)
            text = r.stdout
        finally:
            os.unlink(f.name)
    info = {"raw": text}
    m = re.search(r"Subject:\s*(.+)", text)
    if m:
        info["subject"] = m.group(1).strip()
    m = re.search(r"Public Key Algorithm:\s*(\S+)", text)
    if m:
        info["algorithm"] = m.group(1)
    m = re.search(r"Public-Key:\s*\((\d+) bit\)", text)
    if m:
        info["key_bits"] = int(m.group(1))
    return info

def generate_csr(cn: str, org: str = "", country: str = "", key_bits: int = 2048) -> tuple:
    """Generate a CSR and private key. Returns (csr_pem, key_pem)."""
    subj_parts = [f"/CN={cn}"]
    if org: subj_parts.append(f"/O={org}")
    if country: subj_parts.append(f"/C={country}")
    subj = "".join(subj_parts)
    with tempfile.TemporaryDirectory() as td:
        key_f = os.path.join(td, "key.pem")
        csr_f = os.path.join(td, "csr.pem")
        subprocess.run(["openssl", "req", "-new", "-newkey", f"rsa:{key_bits}",
                       "-nodes", "-keyout", key_f, "-out", csr_f, "-subj", subj],
                      capture_output=True, check=True)
        with open(csr_f) as f: csr = f.read()
        with open(key_f) as f: key = f.read()
    return csr, key

if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("Usage: csr_gen.py generate <CN> | csr_gen.py parse <file.pem>"); sys.exit(1)
    if sys.argv[1] == "generate":
        csr, key = generate_csr(sys.argv[2] if len(sys.argv) > 2 else "example.com")
        print(csr)
    elif sys.argv[1] == "parse":
        with open(sys.argv[2]) as f: pem = f.read()
        info = parse_csr_openssl(pem)
        for k, v in info.items():
            if k != "raw": print(f"{k}: {v}")

def test():
    csr, key = generate_csr("test.example.com", org="TestOrg", country="US", key_bits=2048)
    assert "BEGIN CERTIFICATE REQUEST" in csr
    assert "BEGIN PRIVATE KEY" in key
    info = parse_csr_openssl(csr)
    assert "test.example.com" in info["subject"]
    assert info["key_bits"] == 2048
    assert "rsa" in info["algorithm"].lower()
    print("  csr_gen: ALL TESTS PASSED")
