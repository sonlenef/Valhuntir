"""RFC 8785 (JCS) canonical JSON, RFC 3161 Time-Stamp Protocol (TSP) DER client
and verifier, and offline-safe detached ledger head-anchor receipts (`M-MED-47`
/ `CV-05` & `M-MED-16` / `LEDG-04`).

Offline-safe by default: zero network connections are ever attempted unless an
explicit `tsa_url` is supplied on the command line or configured under
`timestamping.tsa_url` in `~/.vhir/config.yaml`.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import secrets
import ssl
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID

from vhir_cli.atomic_io import append_jsonl_line, atomic_write_text

OID_SHA256 = "2.16.840.1.101.3.4.2.1"
OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_TST_INFO = "1.2.840.113549.1.9.16.1.4"
OID_CONTENT_TYPE = "1.2.840.113549.1.9.3"
OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
OID_TIME_STAMPING = ExtendedKeyUsageOID.TIME_STAMPING.dotted_string  # 1.3.6.1.5.5.7.3.8


LEDGER_DIR = Path("/var/lib/vhir/ledger")


class TimestampError(ValueError):
    """Raised when an RFC 3161 TimeStampReq/TimeStampResp fails validation."""


# ---------------------------------------------------------------------------
# RFC 8785 JSON Canonicalization Scheme (JCS)
# ---------------------------------------------------------------------------

_JCS_ESCAPES = {
    0x08: "\\b",
    0x09: "\\t",
    0x0A: "\\n",
    0x0C: "\\f",
    0x0D: "\\r",
    0x22: '\\"',
    0x5C: "\\\\",
}


def _jcs_string(s: str, *, allow_lone_surrogates: bool = False) -> str:
    out = ['"']
    for ch in s:
        cp = ord(ch)
        if cp in _JCS_ESCAPES:
            out.append(_JCS_ESCAPES[cp])
        elif cp < 0x20:
            out.append(f"\\u{cp:04x}")
        elif 0xD800 <= cp <= 0xDFFF:
            if not allow_lone_surrogates:
                raise ValueError(
                    f"RFC 8785 JCS forbids lone UTF-16 surrogate U+{cp:04X}"
                )
            out.append(f"\\u{cp:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _jcs_number(val: int | float) -> str:
    if isinstance(val, int) and not isinstance(val, bool):
        return str(val)
    fval = float(val)
    if not math.isfinite(fval):
        raise ValueError("RFC 8785 JCS forbids NaN and Infinity")
    if fval == 0.0:
        return "0"
    neg = fval < 0
    aval = -fval if neg else fval
    # Python's shortest round-trip repr gives exact significant digits & exponent
    raw = repr(aval).lower()
    if "e" in raw:
        mant, exp_str = raw.split("e", 1)
        digits = mant.replace(".", "")
        dot_pos = mant.index(".") if "." in mant else len(mant)
        exp10 = int(exp_str) + dot_pos - 1
    else:
        if "." in raw:
            int_part, frac_part = raw.split(".", 1)
            frac_part = frac_part.rstrip("0")
            if int_part != "0":
                digits = (int_part + frac_part).rstrip("0") or "0"
                exp10 = len(int_part) - 1
            else:
                stripped = frac_part.lstrip("0")
                zeros = len(frac_part) - len(stripped)
                digits = stripped.rstrip("0") or "0"
                exp10 = -(zeros + 1)
        else:
            digits = raw.rstrip("0") or "0"
            exp10 = len(raw) - 1

    k = len(digits)
    n = exp10 + 1
    # ECMAScript Number::toString formatting rules (RFC 8785 §3.2.2.3)
    if 0 < n <= 21:
        if k <= n:
            body = digits + ("0" * (n - k))
        else:
            body = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        body = "0." + ("0" * (-n)) + digits
    else:
        sign = "+" if (n - 1) >= 0 else "-"
        mant_str = digits if k == 1 else (digits[0] + "." + digits[1:])
        body = f"{mant_str}e{sign}{abs(n - 1)}"
    return ("-" + body) if neg else body


def jcs_dumps(value: Any, *, allow_lone_surrogates: bool = False) -> str:
    """Serialize `value` to an RFC 8785 (JCS) canonical JSON string."""
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, (int, float)):
        return _jcs_number(value)
    if isinstance(value, str):
        return _jcs_string(value, allow_lone_surrogates=allow_lone_surrogates)
    if isinstance(value, (list, tuple)):
        return (
            "["
            + ",".join(
                jcs_dumps(item, allow_lone_surrogates=allow_lone_surrogates)
                for item in value
            )
            + "]"
        )
    if isinstance(value, dict):
        pairs: list[tuple[bytes, str, Any]] = []
        for k, v in value.items():
            if not isinstance(k, str):
                raise TypeError(f"JSON object key must be str, got {type(k).__name__}")
            key_u16 = k.encode(
                "utf-16-be", "surrogatepass" if allow_lone_surrogates else "strict"
            )
            pairs.append((key_u16, k, v))
        pairs.sort(key=lambda item: item[0])
        return (
            "{"
            + ",".join(
                _jcs_string(k, allow_lone_surrogates=allow_lone_surrogates)
                + ":"
                + jcs_dumps(v, allow_lone_surrogates=allow_lone_surrogates)
                for _, k, v in pairs
            )
            + "}"
        )
    raise TypeError(f"Unsupported type for RFC 8785 JCS: {type(value).__name__}")


def jcs_canonicalize(value: Any, *, allow_lone_surrogates: bool = False) -> bytes:
    """Serialize `value` to UTF-8 bytes per RFC 8785 (JCS)."""
    return jcs_dumps(value, allow_lone_surrogates=allow_lone_surrogates).encode("utf-8")


# ---------------------------------------------------------------------------
# Minimal Deterministic ASN.1 DER Codec for RFC 3161 / RFC 5652 CMS
# ---------------------------------------------------------------------------


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    enc = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(enc)]) + enc


def _der_tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(body)) + body


def _der_int(value: int) -> bytes:
    if value == 0:
        return _der_tlv(0x02, b"\x00")
    length = (value.bit_length() + 8) // 8
    return _der_tlv(0x02, value.to_bytes(length, "big", signed=True))


def _der_oid(dotted: str) -> bytes:
    arcs = [int(x) for x in dotted.split(".")]
    if len(arcs) < 2:
        raise TimestampError(f"Invalid OID: {dotted}")
    out = bytearray([40 * arcs[0] + arcs[1]])
    for val in arcs[2:]:
        if val == 0:
            out.append(0)
            continue
        chunks: list[int] = []
        while val:
            chunks.append(val & 0x7F)
            val >>= 7
        for b in reversed(chunks[1:]):
            out.append(0x80 | b)
        out.append(chunks[0])
    return _der_tlv(0x06, bytes(out))


def _der_read_tlv(buf: bytes, offset: int = 0) -> tuple[int, bytes, int]:
    if offset + 2 > len(buf):
        raise TimestampError("Truncated ASN.1 DER header")
    tag = buf[offset]
    first_len = buf[offset + 1]
    pos = offset + 2
    if first_len == 0x80:
        raise TimestampError("Indefinite ASN.1 BER length forbidden in DER")
    if first_len < 0x80:
        length = first_len
    else:
        num = first_len & 0x7F
        if num > 4 or pos + num > len(buf):
            raise TimestampError("Invalid ASN.1 DER length octets")
        length = int.from_bytes(buf[pos : pos + num], "big")
        pos += num
    if pos + length > len(buf):
        raise TimestampError("Truncated ASN.1 DER value")
    return tag, buf[pos : pos + length], pos + length


def _decode_int(raw: bytes) -> int:
    if not raw:
        raise TimestampError("Empty ASN.1 INTEGER")
    return int.from_bytes(raw, "big", signed=True)


def _decode_oid(raw: bytes) -> str:
    if not raw:
        raise TimestampError("Empty ASN.1 OID")
    first = raw[0]
    first_arc = min(first // 40, 2)
    second_arc = first - 40 * first_arc
    arcs = [first_arc, second_arc]
    val = 0
    in_arc = False
    for b in raw[1:]:
        val = (val << 7) | (b & 0x7F)
        in_arc = True
        if not (b & 0x80):
            arcs.append(val)
            val = 0
            in_arc = False
    if in_arc:
        raise TimestampError("Unterminated ASN.1 OID arc")
    return ".".join(str(a) for a in arcs)


def build_anchor_payload(
    case_id: str,
    case_uuid: str,
    chain_id: str,
    head_seq: int,
    head_hash: str,
) -> bytes:
    """Return RFC 8785 JCS domain-separated ledger head anchor bytes."""
    return jcs_canonicalize(
        {
            "domain": "vhir-ledger-anchor-v1",
            "case_id": case_id,
            "case_uuid": case_uuid,
            "chain_id": chain_id,
            "head_seq": head_seq,
            "head_hash": head_hash,
        }
    )


def build_timestamp_req(
    imprint_sha256: bytes,
    *,
    nonce: int | None = None,
    cert_req: bool = True,
) -> tuple[bytes, int]:
    """Build an ASN.1 DER RFC 3161 `TimeStampReq` over a 32-byte SHA-256 digest."""
    if len(imprint_sha256) != 32:
        raise TimestampError("SHA-256 messageImprint must be 32 bytes")
    req_nonce = nonce if nonce is not None else (secrets.randbits(62) | (1 << 61))
    if req_nonce <= 0:
        raise TimestampError("RFC 3161 nonce must be positive")
    sha256_alg = _der_tlv(0x30, _der_oid(OID_SHA256) + _der_tlv(0x05, b""))
    imprint = _der_tlv(0x30, sha256_alg + _der_tlv(0x04, imprint_sha256))
    body = _der_int(1) + imprint + _der_int(req_nonce)
    if cert_req:
        body += _der_tlv(0x01, b"\xff")
    return _der_tlv(0x30, body), req_nonce


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        raise urllib.error.HTTPError(
            req.full_url, code, f"RFC 3161 TSA redirect refused ({code})", headers, fp
        )


def request_timestamp(
    tsa_url: str,
    der_req: bytes,
    *,
    ca_cert: Path | str | None = None,
    timeout: float = 10.0,
) -> bytes:
    """POST a DER `TimeStampReq` (`application/timestamp-query`) to `tsa_url`."""
    if not tsa_url.startswith(("https://", "http://")):
        raise TimestampError(f"Unsupported TSA URL scheme: {tsa_url!r}")
    req = urllib.request.Request(
        tsa_url,
        data=der_req,
        method="POST",
        headers={
            "Content-Type": "application/timestamp-query",
            "Accept": "application/timestamp-reply",
        },
    )
    handlers: list[urllib.request.BaseHandler] = [
        urllib.request.ProxyHandler({}),
        _NoRedirectHandler(),
    ]
    if tsa_url.startswith("https://"):
        ctx = ssl.create_default_context(
            cafile=str(ca_cert) if ca_cert is not None else None
        )
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    opener = urllib.request.build_opener(*handlers)
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw: bytes = resp.read(1 << 20)
            return raw
    except (urllib.error.URLError, OSError) as e:
        raise TimestampError(f"TSA request to {tsa_url} failed: {e}") from e


def _verify_cms_signature(
    cert: x509.Certificate,
    payload: bytes,
    signature: bytes,
    sig_alg_oid: str,
) -> None:
    pub = cert.public_key()
    try:
        if isinstance(pub, ec.EllipticCurvePublicKey):
            hash_alg: hashes.HashAlgorithm = hashes.SHA256()
            if sig_alg_oid == "1.2.840.10045.4.3.3":
                hash_alg = hashes.SHA384()
            elif sig_alg_oid == "1.2.840.10045.4.3.4":
                hash_alg = hashes.SHA512()
            pub.verify(signature, payload, ec.ECDSA(hash_alg))
        elif isinstance(pub, rsa.RSAPublicKey):
            rsa_hash: hashes.HashAlgorithm = hashes.SHA256()
            if sig_alg_oid == "1.2.840.113549.1.1.12":
                rsa_hash = hashes.SHA384()
            elif sig_alg_oid == "1.2.840.113549.1.1.13":
                rsa_hash = hashes.SHA512()
            pub.verify(signature, payload, padding.PKCS1v15(), rsa_hash)
        elif isinstance(pub, ed25519.Ed25519PublicKey):
            pub.verify(signature, payload)
        else:
            raise TimestampError(
                f"Unsupported TSA public key type: {type(pub).__name__}"
            )
    except InvalidSignature as e:
        raise TimestampError("RFC 3161 CMS signature verification failed") from e


def _verify_cert_against_ca(cert: x509.Certificate, ca_cert_path: Path) -> None:
    pem_data = ca_cert_path.read_bytes()
    ca_certs = x509.load_pem_x509_certificates(pem_data)
    if not ca_certs:
        raise TimestampError(f"No CA certificates found in {ca_cert_path}")
    for ca in ca_certs:
        if cert == ca:
            return
        if cert.issuer == ca.subject:
            pub = ca.public_key()
            try:
                if isinstance(pub, ec.EllipticCurvePublicKey):
                    assert cert.signature_hash_algorithm is not None
                    pub.verify(
                        cert.signature,
                        cert.tbs_certificate_bytes,
                        ec.ECDSA(cert.signature_hash_algorithm),
                    )
                    return
                if isinstance(pub, rsa.RSAPublicKey):
                    assert cert.signature_hash_algorithm is not None
                    pub.verify(
                        cert.signature,
                        cert.tbs_certificate_bytes,
                        padding.PKCS1v15(),
                        cert.signature_hash_algorithm,
                    )
                    return
                if isinstance(pub, ed25519.Ed25519PublicKey):
                    pub.verify(cert.signature, cert.tbs_certificate_bytes)
                    return
            except InvalidSignature:
                continue
    raise TimestampError("TSA certificate is not trusted by configured CA bundle")


def verify_timestamp_resp(
    der_resp: bytes,
    expected_imprint: bytes,
    expected_nonce: int | None = None,
    *,
    ca_cert: Path | str | None = None,
) -> dict[str, Any]:
    """Parse and cryptographically verify an ASN.1 DER RFC 3161 `TimeStampResp`."""
    tag, resp_seq, end = _der_read_tlv(der_resp, 0)
    if tag != 0x30 or end != len(der_resp):
        raise TimestampError("Malformed outer TimeStampResp SEQUENCE")

    st_tag, st_body, pos = _der_read_tlv(resp_seq, 0)
    if st_tag != 0x30:
        raise TimestampError("Malformed PKIStatusInfo")
    int_tag, int_raw, _ = _der_read_tlv(st_body, 0)
    if int_tag != 0x02:
        raise TimestampError("Missing PKIStatus INTEGER")
    pki_status = _decode_int(int_raw)
    if pki_status not in (0, 1):
        raise TimestampError(f"TSA rejected timestamp request (PKIStatus={pki_status})")
    if pos >= len(resp_seq):
        raise TimestampError("TimeStampResp missing timeStampToken")

    ci_tag, ci_body, ci_end = _der_read_tlv(resp_seq, pos)
    if ci_tag != 0x30 or ci_end != len(resp_seq):
        raise TimestampError("Malformed ContentInfo in TimeStampResp")
    oid_tag, oid_raw, ci_pos = _der_read_tlv(ci_body, 0)
    if oid_tag != 0x06 or _decode_oid(oid_raw) != OID_SIGNED_DATA:
        raise TimestampError("timeStampToken is not CMS SignedData")
    exp_tag, exp_body, _ = _der_read_tlv(ci_body, ci_pos)
    if exp_tag != 0xA0:
        raise TimestampError("Missing [0] EXPLICIT SignedData wrapper")

    sd_tag, sd_body, _ = _der_read_tlv(exp_body, 0)
    if sd_tag != 0x30:
        raise TimestampError("Malformed SignedData SEQUENCE")
    _, _sd_ver, sd_pos = _der_read_tlv(sd_body, 0)
    _, _sd_digests, sd_pos = _der_read_tlv(sd_body, sd_pos)
    enc_tag, enc_body, sd_pos = _der_read_tlv(sd_body, sd_pos)
    if enc_tag != 0x30:
        raise TimestampError("Malformed encapContentInfo")
    ec_oid_tag, ec_oid_raw, enc_pos = _der_read_tlv(enc_body, 0)
    if ec_oid_tag != 0x06 or _decode_oid(ec_oid_raw) != OID_TST_INFO:
        raise TimestampError("encapContentInfo is not id-ct-TSTInfo")
    ec_wrap_tag, ec_wrap_body, _ = _der_read_tlv(enc_body, enc_pos)
    if ec_wrap_tag != 0xA0:
        raise TimestampError("Missing encapContentInfo eContent")
    oct_tag, tst_info_der, _ = _der_read_tlv(ec_wrap_body, 0)
    if oct_tag != 0x04:
        raise TimestampError("TSTInfo eContent is not OCTET STRING")

    certs: list[x509.Certificate] = []
    signer_infos_body = b""
    while sd_pos < len(sd_body):
        sub_tag, sub_body, next_pos = _der_read_tlv(sd_body, sd_pos)
        if sub_tag == 0xA0:  # certificates [0] IMPLICIT
            c_pos = 0
            while c_pos < len(sub_body):
                c_tag, c_val, c_next = _der_read_tlv(sub_body, c_pos)
                if c_tag == 0x30:
                    cert_der = sub_body[c_pos:c_next]
                    certs.append(x509.load_der_x509_certificate(cert_der))
                else:
                    _ = c_val
                c_pos = c_next
        elif sub_tag == 0x31:  # signerInfos SET
            signer_infos_body = sub_body
        sd_pos = next_pos

    if not certs:
        raise TimestampError("TimeStampResp contains no TSA X.509 certificate")
    if not signer_infos_body:
        raise TimestampError("TimeStampResp contains no CMS SignerInfo")

    # Parse TSTInfo
    t_tag, t_body, t_end = _der_read_tlv(tst_info_der, 0)
    if t_tag != 0x30 or t_end != len(tst_info_der):
        raise TimestampError("Malformed TSTInfo SEQUENCE")
    tv_tag, tv_raw, t_pos = _der_read_tlv(t_body, 0)
    if tv_tag != 0x02 or _decode_int(tv_raw) != 1:
        raise TimestampError("Unsupported TSTInfo version")
    tp_tag, tp_raw, t_pos = _der_read_tlv(t_body, t_pos)
    if tp_tag != 0x06:
        raise TimestampError("Missing TSTInfo policy OID")
    policy_oid = _decode_oid(tp_raw)

    imp_tag, imp_body, t_pos = _der_read_tlv(t_body, t_pos)
    if imp_tag != 0x30:
        raise TimestampError("Malformed TSTInfo messageImprint")
    alg_tag, alg_body, imp_pos = _der_read_tlv(imp_body, 0)
    if alg_tag != 0x30:
        raise TimestampError("Malformed messageImprint hashAlgorithm")
    alg_oid_tag, alg_oid_raw, _ = _der_read_tlv(alg_body, 0)
    if alg_oid_tag != 0x06 or _decode_oid(alg_oid_raw) != OID_SHA256:
        raise TimestampError("TSTInfo hashAlgorithm is not SHA-256")
    hm_tag, hashed_msg, _ = _der_read_tlv(imp_body, imp_pos)
    if hm_tag != 0x04 or not secrets.compare_digest(hashed_msg, expected_imprint):
        raise TimestampError("TSTInfo messageImprint does not match anchor SHA-256")

    sn_tag, sn_raw, t_pos = _der_read_tlv(t_body, t_pos)
    if sn_tag != 0x02:
        raise TimestampError("Missing TSTInfo serialNumber")
    serial_number = _decode_int(sn_raw)

    gt_tag, gt_raw, t_pos = _der_read_tlv(t_body, t_pos)
    if gt_tag != 0x18:
        raise TimestampError("Missing TSTInfo genTime")
    gen_time = gt_raw.decode("ascii")

    resp_nonce: int | None = None
    while t_pos < len(t_body):
        f_tag, f_val, t_pos = _der_read_tlv(t_body, t_pos)
        if f_tag == 0x02:
            resp_nonce = _decode_int(f_val)

    if expected_nonce is not None and resp_nonce != expected_nonce:
        raise TimestampError(
            f"TSTInfo nonce mismatch (expected {expected_nonce}, got {resp_nonce})"
        )

    # Parse SignerInfo & verify CMS signature
    si_tag, si_body, _ = _der_read_tlv(signer_infos_body, 0)
    if si_tag != 0x30:
        raise TimestampError("Malformed SignerInfo SEQUENCE")
    _, _si_ver, si_pos = _der_read_tlv(si_body, 0)
    sid_tag, sid_body, si_pos = _der_read_tlv(si_body, si_pos)
    signer_serial: int | None = None
    if sid_tag == 0x30:
        _, _, sid_pos = _der_read_tlv(sid_body, 0)  # issuer Name
        ser_tag, ser_raw, _ = _der_read_tlv(sid_body, sid_pos)
        if ser_tag == 0x02:
            signer_serial = _decode_int(ser_raw)

    _, _dig_alg, si_pos = _der_read_tlv(si_body, si_pos)
    next_tag, next_val, si_pos = _der_read_tlv(si_body, si_pos)
    signed_payload = tst_info_der
    if next_tag == 0xA0:  # signedAttrs [0] IMPLICIT
        attrs_body = next_val
        signed_payload = _der_tlv(0x31, attrs_body)
        # Validate message-digest and content-type inside signedAttrs
        found_digest: bytes | None = None
        found_ct: str | None = None
        a_pos = 0
        while a_pos < len(attrs_body):
            a_tag, a_body, a_pos = _der_read_tlv(attrs_body, a_pos)
            if a_tag != 0x30:
                continue
            ao_tag, ao_raw, av_pos = _der_read_tlv(a_body, 0)
            if ao_tag != 0x06:
                continue
            attr_oid = _decode_oid(ao_raw)
            set_tag, set_body, _ = _der_read_tlv(a_body, av_pos)
            if set_tag != 0x31 or not set_body:
                continue
            val_tag, val_raw, _ = _der_read_tlv(set_body, 0)
            if attr_oid == OID_CONTENT_TYPE and val_tag == 0x06:
                found_ct = _decode_oid(val_raw)
            elif attr_oid == OID_MESSAGE_DIGEST and val_tag == 0x04:
                found_digest = val_raw
        if found_ct != OID_TST_INFO:
            raise TimestampError("CMS signedAttrs content-type is not id-ct-TSTInfo")
        expected_tst_digest = hashlib.sha256(tst_info_der).digest()
        if found_digest is None or not secrets.compare_digest(
            found_digest, expected_tst_digest
        ):
            raise TimestampError("CMS signedAttrs message-digest mismatch")
        sig_alg_tag, sig_alg_body, si_pos = _der_read_tlv(si_body, si_pos)
    else:
        sig_alg_tag, sig_alg_body = next_tag, next_val

    if sig_alg_tag != 0x30:
        raise TimestampError("Malformed SignerInfo signatureAlgorithm")
    sa_oid_tag, sa_oid_raw, _ = _der_read_tlv(sig_alg_body, 0)
    if sa_oid_tag != 0x06:
        raise TimestampError("Missing signatureAlgorithm OID")
    sig_alg_oid = _decode_oid(sa_oid_raw)

    sig_tag, sig_bytes, _ = _der_read_tlv(si_body, si_pos)
    if sig_tag != 0x04:
        raise TimestampError("Missing SignerInfo signature OCTET STRING")

    tsa_cert = next(
        (c for c in certs if signer_serial is None or c.serial_number == signer_serial),
        certs[0],
    )
    try:
        eku = tsa_cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
        if ExtendedKeyUsageOID.TIME_STAMPING not in eku.value:
            raise TimestampError("TSA certificate lacks id-kp-timeStamping EKU")
    except x509.ExtensionNotFound as e:
        raise TimestampError(
            "TSA certificate missing ExtendedKeyUsage extension"
        ) from e

    if ca_cert is not None:
        _verify_cert_against_ca(tsa_cert, Path(ca_cert))

    _verify_cms_signature(tsa_cert, signed_payload, sig_bytes, sig_alg_oid)

    cert_der = tsa_cert.public_bytes(serialization.Encoding.DER)
    return {
        "status": pki_status,
        "policy_oid": policy_oid,
        "serial_number": serial_number,
        "gen_time": gen_time,
        "nonce": resp_nonce,
        "imprint_sha256": expected_imprint.hex(),
        "tsa_subject": tsa_cert.subject.rfc4514_string(),
        "tsa_cert_sha256": hashlib.sha256(cert_der).hexdigest(),
    }


def _configured_tsa(
    config_path: Path | None = None,
) -> tuple[str | None, str | None, bool]:
    """Read optional `timestamping` settings from `~/.vhir/config.yaml`."""
    import yaml

    cfg_file = config_path or (Path.home() / ".vhir" / "config.yaml")
    if not cfg_file.is_file():
        return None, None, False
    try:
        doc = yaml.safe_load(cfg_file.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return None, None, False
    if not isinstance(doc, dict):
        return None, None, False
    ts_cfg = doc.get("timestamping")
    if isinstance(ts_cfg, dict):
        url = ts_cfg.get("tsa_url")
        ca = ts_cfg.get("ca_bundle")
        req = bool(ts_cfg.get("required", False))
        return (
            str(url).strip() if isinstance(url, str) and url.strip() else None,
            str(ca).strip() if isinstance(ca, str) and ca.strip() else None,
            req,
        )
    top_url = doc.get("tsa_url")
    if isinstance(top_url, str) and top_url.strip():
        return top_url.strip(), None, False
    return None, None, False


def _tier0_read_regular(path: Path) -> bytes:
    """Read a regular file without following symlinks or blocking on FIFOs."""
    import os
    import stat

    from vhir_cli._platform import (
        O_CLOEXEC,
        O_NOFOLLOW,
        O_NONBLOCK,
        is_reparse_or_symlink,
    )

    if is_reparse_or_symlink(path):
        raise ValueError(f"{path} is a symbolic link")
    fd = os.open(path, os.O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{path} is not a regular file")
        chunks: list[bytes] = []
        while True:
            buf = os.read(fd, 1 << 20)
            if not buf:
                break
            chunks.append(buf)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _tier0_case_meta(case_dir: Path) -> tuple[str, str]:
    """Return `(case_id, case_uuid)` from `<case_dir>/CASE.yaml` using only Tier-0 primitives."""
    import yaml

    meta_file = case_dir / "CASE.yaml"
    meta: dict[str, Any] = {}
    if meta_file.exists():
        try:
            loaded = yaml.safe_load(_tier0_read_regular(meta_file).decode("utf-8"))
            if isinstance(loaded, dict):
                meta = loaded
        except (OSError, ValueError, yaml.YAMLError):
            meta = {}
    case_id = str(meta.get("case_id") or case_dir.name)
    case_uuid = str(meta.get("case_uuid") or "")
    return case_id, case_uuid


def _tier0_seen_chains(case_dir: Path, case_id: str) -> dict[str, list[dict[str, Any]]]:
    """Parse and verify Ed25519 ledger chains for `case_id` using strictly Tier-0 `keys`."""
    from vhir_cli import keys

    chain_candidates: list[Path] = []
    box_chain = LEDGER_DIR / f"{case_id}.jsonl"
    if box_chain.exists():
        chain_candidates.append(box_chain)
    copies_dir = case_dir / "ledger" / "chains"
    if copies_dir.is_dir():
        chain_candidates.extend(sorted(copies_dir.glob("*.jsonl")))

    seen_chains: dict[str, list[dict[str, Any]]] = {}
    for cpath in chain_candidates:
        try:
            raw_text = _tier0_read_regular(cpath).decode("utf-8")
        except (OSError, ValueError):
            continue
        raw_lines = [ln for ln in raw_text.splitlines() if ln.strip()]
        if not raw_lines:
            continue
        parsed_lines: list[dict[str, Any]] = []
        expected_seq = 1
        expected_prev = hashlib.sha256(
            f"vhir-ledger-genesis|{case_id}".encode()
        ).hexdigest()
        valid_chain = True
        for raw in raw_lines:
            try:
                obj = json.loads(raw)
                if not isinstance(obj, dict):
                    valid_chain = False
                    break
                if obj.get("case_id") != case_id or obj.get("seq") != expected_seq:
                    valid_chain = False
                    break
                if obj.get("prev") != expected_prev:
                    valid_chain = False
                    break
                body = {k: v for k, v in obj.items() if k != "sig"}
                body_bytes = json.dumps(
                    body,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=True,
                    allow_nan=False,
                ).encode("ascii")
                pub_raw = keys.strict_unb64(
                    str(obj.get("public_key", "")), expected_len=32
                )
                pub = keys.validate_ed25519_public_bytes(pub_raw)
                sig_raw = keys.strict_unb64(str(obj.get("sig", "")), expected_len=64)
                keys.validate_ed25519_signature_bytes(sig_raw)
                pub.verify(sig_raw, body_bytes)
                bhash = hashlib.sha256(body_bytes).hexdigest()
                parsed_lines.append(
                    {
                        "seq": expected_seq,
                        "examiner": str(obj.get("examiner") or ""),
                        "public_key": str(obj.get("public_key") or ""),
                        "fingerprint": keys.fingerprint(pub_raw),
                        "body_hash": bhash,
                        "v": obj.get("v"),
                    }
                )
                expected_prev = bhash
                expected_seq += 1
            except Exception:
                valid_chain = False
                break
        if not valid_chain or not parsed_lines:
            continue
        first_v = parsed_lines[0]["v"]
        width = (
            32
            if isinstance(first_v, int)
            and not isinstance(first_v, bool)
            and first_v >= 5
            else 16
        )
        cid = str(parsed_lines[0]["body_hash"])[:width]
        if cid not in seen_chains or len(parsed_lines) > len(seen_chains[cid]):
            seen_chains[cid] = parsed_lines
    return seen_chains


def _tier0_case_chain_hashes(case_dir: Path, case_id: str) -> dict[str, dict[int, str]]:
    """Return `{chain_id: {seq: body_hash}}` for verified ledger chains in `case_dir`."""
    return {
        cid: {int(ln["seq"]): str(ln["body_hash"]) for ln in clines}
        for cid, clines in _tier0_seen_chains(case_dir, case_id).items()
    }


def _tier0_case_heads_and_keys(
    case_dir: Path, case_id: str
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Extract verified signing heads and keys from the box chain and/or case
    ledger copies using strictly Tier-0 `keys` Ed25519 validation."""
    seen_chains = _tier0_seen_chains(case_dir, case_id)
    heads: list[dict[str, Any]] = []
    key_ranges: dict[tuple[str, str, str], tuple[str, int, int]] = {}
    for cid in sorted(seen_chains):
        clines = seen_chains[cid]
        last = clines[-1]
        heads.append({"chain_id": cid, "seq": last["seq"], "hash": last["body_hash"]})
        for ln in clines:
            k_id = (ln["examiner"], ln["fingerprint"], cid)
            if k_id not in key_ranges:
                key_ranges[k_id] = (ln["public_key"], ln["seq"], ln["seq"])
            else:
                pk, first_s, last_s = key_ranges[k_id]
                key_ranges[k_id] = (pk, min(first_s, ln["seq"]), max(last_s, ln["seq"]))

    key_entries = [
        {
            "examiner": ex,
            "fingerprint": fp,
            "public_key": pk,
            "chain_id": cid,
            "first_seq": first_s,
            "last_seq": last_s,
        }
        for (ex, fp, cid), (pk, first_s, last_s) in sorted(key_ranges.items())
    ]
    return heads, key_entries


def request_timestamp_token(
    imprint_sha256: bytes,
    tsa_url: str,
    *,
    ca_cert: Path | str | None = None,
    timeout: float = 10.0,
) -> tuple[bytes, dict[str, Any]]:
    """Build an RFC 3161 `TimeStampReq` for `imprint_sha256`, POST it to
    `tsa_url`, cryptographically verify the returned `TimeStampResp`, and
    return `(der_resp, verified_metadata)`."""
    der_req, nonce = build_timestamp_req(imprint_sha256)
    der_resp = request_timestamp(tsa_url, der_req, ca_cert=ca_cert, timeout=timeout)
    verified = verify_timestamp_resp(der_resp, imprint_sha256, nonce, ca_cert=ca_cert)
    return der_resp, verified


def create_head_anchor_receipt(
    case_dir: Path,
    *,
    tsa_url: str | None = None,
    tsa_ca_cert: Path | str | None = None,
    anchor_out: Path | str | None = None,
    config_path: Path | None = None,
    persist_in_case: bool = True,
) -> dict[str, Any]:
    """Create a detached head-anchor receipt (and optional RFC 3161 timestamp
    tokens when `tsa_url` is supplied or configured). Offline-safe by default."""
    cdir = Path(case_dir)
    case_id, case_uuid = _tier0_case_meta(cdir)
    heads_list, keys_list = _tier0_case_heads_and_keys(cdir, case_id)

    cfg_url, cfg_ca, cfg_required = _configured_tsa(config_path)
    effective_url = tsa_url or cfg_url
    effective_ca = tsa_ca_cert or cfg_ca
    explicit_cli_tsa = bool(tsa_url)

    timestamps: list[dict[str, Any]] = []
    tsa_errors: list[str] = []

    if effective_url:
        for head in heads_list:
            cid = str(head["chain_id"])
            seq = int(head["seq"])
            hhash = str(head["hash"])
            payload = build_anchor_payload(case_id, case_uuid, cid, seq, hhash)
            imprint = hashlib.sha256(payload).digest()
            try:
                der_resp, verified = request_timestamp_token(
                    imprint, effective_url, ca_cert=effective_ca
                )
                timestamps.append(
                    {
                        "chain_id": cid,
                        "head_seq": seq,
                        "head_hash": hhash,
                        "tsa_url": effective_url,
                        **verified,
                        "timestamp_resp_b64": base64.b64encode(der_resp).decode(
                            "ascii"
                        ),
                    }
                )
            except TimestampError as e:
                if explicit_cli_tsa or cfg_required:
                    raise
                tsa_errors.append(str(e))

    receipt: dict[str, Any] = {
        "schema": 1,
        "domain": "vhir-ledger-anchor-v1",
        "mode": "rfc3161" if timestamps else "offline-head-receipt",
        "case_id": case_id,
        "case_uuid": case_uuid,
        "created_at": datetime.now(UTC).isoformat(),
        "heads": heads_list,
        "keys": keys_list,
    }
    if timestamps:
        receipt["rfc3161_timestamps"] = timestamps
    if tsa_errors:
        receipt["tsa_warnings"] = tsa_errors

    if anchor_out is not None:
        out_path = Path(anchor_out)
        atomic_write_text(
            out_path, json.dumps(receipt, indent=2, sort_keys=True) + "\n", mode=0o600
        )

    if persist_in_case and (timestamps or anchor_out is not None):
        anchors_log = cdir / "ledger" / "anchors.jsonl"
        try:
            append_jsonl_line(
                anchors_log,
                json.dumps(receipt, sort_keys=True, separators=(",", ":")),
                mode=0o644,
            )
        except (OSError, ValueError):
            pass

    return receipt


build_head_anchor_receipt = create_head_anchor_receipt


TSA_ANCHOR_HINT = (
    "Set timestamping.ca_bundle in ~/.vhir/config.yaml or pass --tsa-ca-cert "
    "to verify it against the TSA's CA."
)


def configured_tsa_ca_cert(config_path: Path | None = None) -> str | None:
    """The TSA trust anchor (`timestamping.ca_bundle`) configured on this box."""
    return _configured_tsa(config_path)[1]


def verify_head_anchor_receipt(
    receipt: dict[str, Any], *, ca_cert: Path | str | None = None
) -> list[str]:
    """Verify a detached head-anchor receipt dictionary, raising `TimestampError`
    if metadata types, head bindings, or any embedded RFC 3161 `TimeStampResp` fail.

    A token is reported as verified only when `ca_cert` (the TSA trust anchor)
    is given; without one it is reported as UNTRUSTED, never as verified."""
    if (
        not isinstance(receipt, dict)
        or receipt.get("domain") != "vhir-ledger-anchor-v1"
    ):
        raise TimestampError("Invalid head-anchor receipt envelope")
    raw_mode = receipt.get("mode")
    if raw_mode is not None and not isinstance(raw_mode, str):
        raise TimestampError("Malformed receipt mode")
    raw_case_id = receipt.get("case_id")
    if raw_case_id is not None and not isinstance(raw_case_id, str):
        raise TimestampError("Malformed receipt case_id")
    raw_case_uuid = receipt.get("case_uuid")
    if raw_case_uuid is not None and not isinstance(raw_case_uuid, str):
        raise TimestampError("Malformed receipt case_uuid")
    case_id = raw_case_id or ""
    case_uuid = raw_case_uuid or ""

    raw_heads = receipt.get("heads")
    heads_set: set[tuple[str, int, str]] | None = None
    if raw_heads is not None:
        if not isinstance(raw_heads, list):
            raise TimestampError("Malformed receipt heads")
        heads_set = set()
        for h in raw_heads:
            if (
                not isinstance(h, dict)
                or not isinstance(h.get("chain_id"), str)
                or not h["chain_id"]
                or not isinstance(h.get("seq"), int)
                or isinstance(h.get("seq"), bool)
                or h["seq"] < 1
                or not isinstance(h.get("hash"), str)
                or not h["hash"]
            ):
                raise TimestampError("Malformed receipt heads entry")
            heads_set.add((h["chain_id"], h["seq"], h["hash"]))

    raw_ts = receipt.get("rfc3161_timestamps")
    if raw_ts is not None and not isinstance(raw_ts, list):
        raise TimestampError("Malformed rfc3161_timestamps: expected list")
    ts_list = raw_ts or []
    if raw_mode == "rfc3161" and not ts_list:
        raise TimestampError("Invalid rfc3161 receipt: rfc3161_timestamps is empty")

    notices: list[str] = []
    ts_heads_set: set[tuple[str, int, str]] = set()
    for ts in ts_list:
        if not isinstance(ts, dict):
            raise TimestampError("Malformed rfc3161_timestamps entry")
        raw_b64 = ts.get("timestamp_resp_b64")
        if not isinstance(raw_b64, str) or not raw_b64:
            raise TimestampError("Invalid base64 timestamp token: missing token")
        try:
            der_resp = base64.b64decode(raw_b64, validate=True)
        except ValueError as e:
            raise TimestampError(f"Invalid base64 timestamp token: {e}") from e
        cid = ts.get("chain_id")
        raw_seq = ts.get("head_seq")
        hhash = ts.get("head_hash")
        if (
            not isinstance(cid, str)
            or not cid
            or not isinstance(raw_seq, int)
            or isinstance(raw_seq, bool)
            or raw_seq < 1
            or not isinstance(hhash, str)
            or not hhash
        ):
            raise TimestampError("Malformed rfc3161_timestamps head metadata")
        raw_nonce = ts.get("nonce")
        if raw_nonce is not None and (
            not isinstance(raw_nonce, int) or isinstance(raw_nonce, bool)
        ):
            raise TimestampError("Malformed rfc3161_timestamps nonce")
        payload = build_anchor_payload(case_id, case_uuid, cid, raw_seq, hhash)
        imprint = hashlib.sha256(payload).digest()
        info = verify_timestamp_resp(
            der_resp,
            imprint,
            raw_nonce,
            ca_cert=ca_cert,
        )
        ts_heads_set.add((cid, raw_seq, hhash))
        if ca_cert is not None:
            notices.append(
                f"RFC 3161 timestamp verified: chain {cid} seq {raw_seq} at "
                f"{info['gen_time']} ({info['tsa_subject']})"
            )
        else:
            # Without a trust anchor the CMS signature is checked only against
            # the certificate the token itself carries: anyone can mint such a
            # token with a self-signed certificate, any subject and any time.
            notices.append(
                f"RFC 3161 timestamp UNTRUSTED: chain {cid} seq {raw_seq} claims "
                f"{info['gen_time']} from {info['tsa_subject']!r}, but no TSA trust "
                f"anchor is configured, so the token is only self-consistent. "
                f"{TSA_ANCHOR_HINT}"
            )

    if (
        ts_list
        and (raw_mode == "rfc3161" or heads_set is not None)
        and (heads_set is None or heads_set != ts_heads_set)
    ):
        raise TimestampError("Receipt heads do not match rfc3161_timestamps heads")
    return notices


def verify_case_anchors_log(
    case_dir: Path,
    *,
    case_id: str | None = None,
    case_uuid: str | None = None,
    chain_hashes: dict[str, dict[int, str]] | None = None,
    ca_cert: Path | str | None = None,
) -> tuple[list[str], list[tuple[str, str]]]:
    """Verify RFC 3161 / head-anchor receipts in `<case_dir>/ledger/anchors.jsonl`
    and bind every anchored `(chain_id, seq, hash)` to the case's live ledger chains."""
    cdir = Path(case_dir)
    anchors_log = cdir / "ledger" / "anchors.jsonl"
    if not anchors_log.exists():
        return [], []
    meta_cid, meta_uuid = _tier0_case_meta(cdir)
    expected_cid = case_id if case_id is not None else meta_cid
    expected_uuid = case_uuid if case_uuid is not None else meta_uuid
    expected_chains = (
        chain_hashes
        if chain_hashes is not None
        else _tier0_case_chain_hashes(cdir, expected_cid)
    )
    notices: list[str] = []
    failures: list[tuple[str, str]] = []
    max_anchored_seq: dict[str, int] = {}
    if ca_cert is not None and not Path(ca_cert).is_file():
        failures.append(
            (
                "TSA_INVALID",
                f"TSA trust anchor {str(ca_cert)!r} is not a readable file; "
                "no RFC 3161 timestamp was verified",
            )
        )
        return notices, failures
    try:
        raw_lines = _tier0_read_regular(anchors_log).decode("utf-8").splitlines()
        for idx, line in enumerate(raw_lines, 1):
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                failures.append(
                    ("TSA_INVALID", f"ledger/anchors.jsonl line {idx} is invalid JSON")
                )
                continue
            if not isinstance(rec, dict):
                failures.append(
                    (
                        "TSA_INVALID",
                        f"ledger/anchors.jsonl line {idx} is not a JSON object",
                    )
                )
                continue
            try:
                line_notices = verify_head_anchor_receipt(rec, ca_cert=ca_cert)
                rec_cid = rec.get("case_id")
                if not isinstance(rec_cid, str) or rec_cid != expected_cid:
                    raise TimestampError(
                        f"ledger/anchors.jsonl line {idx}: case_id {rec_cid!r} != {expected_cid!r}"
                    )
                rec_uuid = rec.get("case_uuid") or ""
                if (expected_uuid and rec_uuid and rec_uuid != expected_uuid) or (
                    rec_uuid and not expected_uuid
                ):
                    raise TimestampError(
                        f"ledger/anchors.jsonl line {idx}: case_uuid {rec_uuid!r} != {expected_uuid!r}"
                    )
                anchored_heads: set[tuple[str, int, str]] = set()
                for h in rec.get("heads") or []:
                    anchored_heads.add((h["chain_id"], h["seq"], h["hash"]))
                for ts in rec.get("rfc3161_timestamps") or []:
                    anchored_heads.add(
                        (ts["chain_id"], ts["head_seq"], ts["head_hash"])
                    )
                for a_cid, a_seq, a_hash in sorted(anchored_heads):
                    seq_map = expected_chains.get(a_cid)
                    if seq_map is None or seq_map.get(a_seq) != a_hash:
                        raise TimestampError(
                            f"ledger/anchors.jsonl line {idx}: anchored head "
                            f"{a_cid}@{a_seq}:{a_hash} missing from case ledger (rollback or tamper)"
                        )
                    max_anchored_seq[a_cid] = max(max_anchored_seq.get(a_cid, 0), a_seq)
                notices.extend(line_notices)
            except TimestampError as e:
                failures.append(("TSA_INVALID", str(e)))
        for a_cid, max_seq in sorted(max_anchored_seq.items()):
            tip_seq = max(expected_chains.get(a_cid) or {0: ""})
            if tip_seq > max_seq:
                notices.append(
                    f"Anchor notice: chain {a_cid} has {tip_seq - max_seq} line(s) after latest anchored seq {max_seq}"
                )
    except (OSError, ValueError) as e:
        failures.append(("TSA_INVALID", f"ledger/anchors.jsonl unreadable: {e}"))
    return notices, failures


__all__ = [
    "OID_SHA256",
    "OID_SIGNED_DATA",
    "OID_TIME_STAMPING",
    "OID_TST_INFO",
    "TimestampError",
    "build_anchor_payload",
    "build_head_anchor_receipt",
    "build_timestamp_req",
    "configured_tsa_ca_cert",
    "create_head_anchor_receipt",
    "jcs_canonicalize",
    "jcs_dumps",
    "request_timestamp",
    "request_timestamp_token",
    "verify_case_anchors_log",
    "verify_head_anchor_receipt",
    "verify_timestamp_resp",
]
