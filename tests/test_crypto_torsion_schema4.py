"""Unit tests for Schema-4 Argon2id + HKDFExpand key derivation, Curve25519 E[8]
low-order torsion & non-canonical field rejection, canonical Base64 padding,
single-pass unlock_active(), IOC IPv6/IDN/UTS#46/email/WHATWG defanging, and
display Zalgo combining-mark capping.
"""

from __future__ import annotations

import base64
import unicodedata

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

from vhir_cli import approval_auth, credentials, defang, display, keys


class TestStrictBase64AndEd25519Torsion:
    def test_strict_unb64_rejects_non_canonical_padding_bits(self):
        # Canonical 1-byte b"\x01" is "AQ=="; "AR==" has non-zero padding bit 0
        assert keys.strict_unb64("AQ==", expected_len=1) == b"\x01"
        assert base64.b64decode("AR==") == b"\x01"
        with pytest.raises(ValueError, match="non-canonical base64"):
            keys.strict_unb64("AR==")
        with pytest.raises(ValueError, match="expected 32 bytes"):
            keys.strict_unb64("AQ==", expected_len=32)

    @pytest.mark.parametrize(
        "point_bytes",
        sorted(keys._ED25519_LOW_ORDER_E8),
        ids=lambda b: b.hex()[:12],
    )
    def test_all_eight_curve25519_low_order_torsion_points_are_rejected(
        self, point_bytes
    ):
        assert len(keys._ED25519_LOW_ORDER_E8) == 8
        with pytest.raises(ValueError, match="low-order"):
            keys.validate_ed25519_public_bytes(point_bytes)
        pub_b64 = keys.b64(point_bytes)
        assert not credentials._is_public_key(pub_b64)
        container = keys.public_only()
        with pytest.raises(ValueError, match="low-order"):
            keys.add_retired(container, pub_b64, "restored from a backup")

    @pytest.mark.parametrize("neg_zero", sorted(keys._ED25519_NEG_ZERO_X))
    def test_negative_zero_x_encodings_are_rejected(self, neg_zero):
        with pytest.raises(ValueError, match="negative-zero"):
            keys.validate_ed25519_public_bytes(neg_zero)

    @pytest.mark.parametrize(
        "y_val",
        [
            keys._ED25519_P,  # 2^255 - 19 (non-canonical y = 0)
            keys._ED25519_P + 1,  # 2^255 - 18 (non-canonical y = 1)
            (1 << 255) - 1,  # 2^255 - 1  (non-canonical y = 18)
        ],
    )
    def test_non_canonical_field_elements_y_ge_p_are_rejected(self, y_val):
        encoded = y_val.to_bytes(32, "little")
        with pytest.raises(ValueError, match="y >= p"):
            keys.validate_ed25519_public_bytes(encoded)

    def test_signature_validation_rejects_non_canonical_s_ge_l(self):
        priv = Ed25519PrivateKey.generate()
        valid_sig = priv.sign(b"ledger body")
        assert keys.validate_ed25519_signature_bytes(valid_sig) == valid_sig

        non_canonical_s = valid_sig[:32] + keys._ED25519_L.to_bytes(32, "little")
        with pytest.raises(ValueError, match="S >= L"):
            keys.validate_ed25519_signature_bytes(non_canonical_s)


class TestSchema4Argon2idAndSinglePassUnlock:
    def test_schema4_matches_argon2id_hkdf_expand_domain_separation(self):
        pw = "albatross lantern quiet harbor"
        sa = "11" * 32
        sl = "22" * 32
        auth_hex, kek = keys.derive_v4_pair(pw, sa, sl)

        master = Argon2id(
            salt=bytes.fromhex(sa) + bytes.fromhex(sl),
            length=32,
            iterations=3,
            lanes=4,
            memory_cost=65536,
        ).derive(pw.encode("utf-8"))
        want_auth = (
            HKDFExpand(hashes.SHA256(), 32, b"vhir-auth\x00v4").derive(master).hex()
        )
        want_kek = HKDFExpand(hashes.SHA256(), 32, b"vhir-kek\x00v4").derive(master)
        assert auth_hex == want_auth
        assert kek == want_kek

    def test_credentials_unlock_runs_exactly_one_argon2id_derivation(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.setattr(approval_auth, "_LOCKOUT_FILE", tmp_path / "lockout")
        pw = "lantern harbour quiet meadow"
        cred = keys.new_credential("steve", pw)
        keys.save("steve", cred)

        calls = [0]
        real_derive = keys.derive_v4_pair

        def counted_derive(*args, **kwargs):
            calls[0] += 1
            return real_derive(*args, **kwargs)

        monkeypatch.setattr(keys, "derive_v4_pair", counted_derive)
        monkeypatch.setattr(approval_auth, "getpass_prompt", lambda p="": pw)

        priv, pub_b64 = credentials.unlock("steve", "Passphrase: ")
        assert calls[0] == 1
        assert keys.b64(keys.public_raw(priv)) == pub_b64

    def test_nfc_and_nfd_passphrases_authenticate_identically(self):
        nfc_pw = unicodedata.normalize("NFC", "tiếng việt mật mã an toàn")
        nfd_pw = unicodedata.normalize("NFD", nfc_pw)
        assert nfc_pw != nfd_pw

        cred = keys.new_credential("steve", nfd_pw)
        assert keys.check_password(cred, nfc_pw)
        assert keys.check_password(cred, nfd_pw)
        k1 = keys.open_key(cred, "steve", nfc_pw)
        k2 = keys.open_key(cred, "steve", nfd_pw)
        assert keys.public_raw(k1) == keys.public_raw(k2)

    def test_schema3_custom_iterations_honored_and_dos_ceiling_enforced(self):
        pw = "harbour lantern copper field"
        v3 = keys.new_credential("steve", pw, schema=3)
        priv = keys.open_key(v3, "steve", pw)
        # Re-derive under 650,000 iterations and confirm keys.py honors kdf.iterations
        v3["kdf"]["iterations"] = 650_000
        v3["auth_hash"] = keys.derive_auth(pw, v3["salt_auth"], iterations=650_000)
        kek_650k = keys.derive_kek(pw, v3["salt_ledger"], iterations=650_000)
        _, wrapped = keys.wrap(priv, kek_650k, "steve", schema=3)
        keys.active(v3)["wrapped_private"] = wrapped

        assert keys.check_password(v3, pw)
        assert keys.public_raw(keys.open_key(v3, "steve", pw)) == keys.public_raw(priv)

        v3["kdf"]["iterations"] = keys.MAX_PBKDF2_ITERATIONS + 1
        with pytest.raises(keys.KeysFileInvalid, match="iterations above"):
            keys._validate(v3)


class TestIocIpv6IdnUts46EmailAndZalgoDisplay:
    def test_ipv6_and_ipv4_mapped_ipv6_urls_and_literals_are_defanged(self):
        url_mapped = "http://[::ffff:185.220.101.45]:8080/p.exe"
        assert defang.url_host(url_mapped) == "::ffff:185.220.101.45"
        expanded = defang.expand_report_iocs([url_mapped])
        assert "::ffff:185.220.101.45" in expanded
        assert "185.220.101.45" in expanded

        text = (
            f"Connected to {url_mapped}, host ::ffff:185.220.101.45, "
            "and https://[2001:4860:4860::8888]:443/a"
        )
        iocs = defang.expand_report_iocs(
            [url_mapped, "https://[2001:4860:4860::8888]:443/a"]
        )
        out = defang.defang_iocs(text, iocs)
        assert "185.220.101.45" not in out
        assert "2001:4860:4860::8888" not in out
        assert "http://" not in out and "https://" not in out
        assert ":8080/p.exe" in out and ":443/a" in out

    def test_idn_homoglyphs_punycode_pairs_and_uts46_fullwidth_dots_are_defanged(self):
        cyrillic_apple = "\u0430pple.com"  # Cyrillic 'а' U+0430
        assert (
            defang.select_network_ioc(cyrillic_apple, "domain-name") == cyrillic_apple
        )
        assert defang.select_network_ioc("bücher.de", "domain-name") == "bücher.de"
        assert defang.select_network_ioc("evil\u3002com", "domain-name") == "evil.com"

        # Recording only Punycode defangs both Punycode and Unicode U-label in text
        puny = "xn--80ak6aa92e.com"
        uni = "\u0430\u0440\u0440\u04cf\u0435.com"
        report_text = (
            f"Visited https://{uni}/login, {uni}, {puny}, "
            "https://evil\u3002com/a, https://evil\u3002com\u3002/b, "
            "evil\uff0ecom, and evil\uff61com"
        )
        targets = defang.expand_report_iocs(
            [puny, f"https://{uni}/login", "https://evil.com/a", "evil.com"]
        )
        out = defang.defang_iocs(report_text, targets)
        assert uni not in out
        assert puny not in out
        assert "evil\u3002com" not in out
        assert "evil\uff0ecom" not in out
        assert "evil\uff61com" not in out
        assert "https://" not in out

    def test_email_addr_hostname_underscore_and_whatwg_backslash_url(self):
        email = "attacker@evil.com"
        assert defang.select_network_ioc(email, "email-addr") == email
        assert defang.select_network_ioc("c2.evil.com", "hostname") == "c2.evil.com"
        assert (
            defang.select_network_ioc("_c2.evil.com", "domain-name") == "_c2.evil.com"
        )

        whatwg_url = r"https://evil.com\payload.exe"
        assert defang.url_host(whatwg_url) == "evil.com"

        targets = defang.expand_report_iocs([email, whatwg_url, "_c2.evil.com"])
        text = f"Phish from {email}, URL {whatwg_url}, DNS _c2.evil.com, host evil.com"
        out = defang.defang_iocs(text, targets)
        assert "attacker[@]evil[.]com" in out
        assert r"hxxps://evil[.]com\payload.exe" in out
        assert "_c2[.]evil[.]com" in out
        assert "evil.com" not in out

    def test_display_caps_zalgo_combining_marks_while_preserving_vietnamese_diacritics(
        self,
    ):
        zalgo = "e" + ("\u0301" * 25) + "vil"
        capped = display.one_line(zalgo)
        assert capped == "e" + ("\u0301" * 3) + "vil"

        # Vietnamese NFD 'ê' + acute has 2 combining marks (<= 3) and stays intact
        vn_nfd = unicodedata.normalize("NFD", "tiếng Việt")
        assert display.one_line(vn_nfd) == vn_nfd
