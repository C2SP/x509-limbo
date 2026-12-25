"""
Helpers for generating Merkle Tree Certificates (MTCs).

This implements just enough of a Merkle Tree CA to produce testcases, per
draft-ietf-plants-merkle-tree-certs-09. Section numbers below refer to that
document, unless stated otherwise.

`cryptography` can't issue these certificates, so we use it to produce
an ordinary "template" certificate and then rewrite the parts that differ.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from typing import Annotated

from cryptography import x509
from cryptography.hazmat import asn1
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa

from limbo.assets import Certificate, CertificatePair

CosignerKey = ec.EllipticCurvePrivateKey | mldsa.MLDSA44PrivateKey

MTC_CA_EXTENSION_OID = x509.ObjectIdentifier("1.3.6.1.5.5.7.1.38")

# The arc that trust anchor IDs are relative to.
_PEN_ARC = "1.3.6.1.4.1"

# The number of bits in a serial number that hold the entry's index.
_INDEX_BITS = 48


@asn1.sequence
class AlgorithmIdentifier:
    algorithm: x509.ObjectIdentifier
    parameters: asn1.Null | None = None


MTC_PROOF_ALGORITHM = AlgorithmIdentifier(algorithm=x509.ObjectIdentifier("1.3.6.1.5.5.7.6.67"))
MTC_PROOF_ALGORITHM_NULL_PARAMETERS = replace(MTC_PROOF_ALGORITHM, parameters=asn1.Null())
ECDSA_WITH_SHA256_ALGORITHM = AlgorithmIdentifier(
    algorithm=x509.SignatureAlgorithmOID.ECDSA_WITH_SHA256
)
_ML_DSA_44_ALGORITHM = AlgorithmIdentifier(
    algorithm=x509.ObjectIdentifier("2.16.840.1.101.3.4.3.17")
)
_UNSIGNED_ALGORITHM = AlgorithmIdentifier(algorithm=x509.ObjectIdentifier("1.3.6.1.5.5.7.6.36"))


@asn1.sequence
class _AttributeTypeAndValue:
    type: x509.ObjectIdentifier
    value: asn1.TLV


@asn1.sequence
class _Name:
    """
    A `Name` with a single relative distinguished name.
    """

    rdn: asn1.SetOf[_AttributeTypeAndValue]


@asn1.sequence
class _SubjectPublicKeyInfo:
    algorithm: asn1.TLV
    subject_public_key: asn1.BitString


@asn1.sequence
class _TBSCertificate:
    version: Annotated[int, asn1.Explicit(0)]
    serial_number: int
    signature: AlgorithmIdentifier
    issuer: asn1.TLV
    validity: asn1.TLV
    subject: asn1.TLV
    subject_public_key_info: asn1.TLV
    extensions: Annotated[asn1.TLV, asn1.Explicit(3)]


@asn1.sequence
class _Certificate:
    tbs_certificate: _TBSCertificate
    signature_algorithm: AlgorithmIdentifier
    signature: asn1.BitString


@asn1.sequence
class _TBSCertificateLogEntry:
    """
    A `TBSCertificateLogEntry` (5.2.1).
    """

    version: Annotated[int, asn1.Explicit(0)]
    issuer: asn1.TLV
    validity: asn1.TLV
    subject: asn1.TLV
    subject_public_key_algorithm: asn1.TLV
    subject_public_key_info_hash: bytes
    extensions: Annotated[asn1.TLV, asn1.Explicit(3)]


@asn1.sequence
class _MTCCertificationAuthority:
    """
    The `MTCCertificationAuthority` extension's value (5.5).
    """

    signature_algorithm: AlgorithmIdentifier
    min_serial: int
    max_serial: int


def _tlv(der: bytes) -> asn1.TLV:
    return asn1.decode_der(asn1.TLV, der)


def _relative_oid(dotted: str) -> bytes:
    """
    Encodes the contents octets of a relative OID.
    """
    encoded = b""
    for component in map(int, dotted.split(".")):
        septets = [component & 0x7F]
        while component := component >> 7:
            septets.append(0x80 | component & 0x7F)
        encoded += bytes(reversed(septets))
    return encoded


def _vector(length_size: int, contents: bytes) -> bytes:
    """
    Encodes a variable-length vector in the TLS presentation language.
    """
    return len(contents).to_bytes(length_size, "big") + contents


def leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def _node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def evaluate_unchecked(
    proof: Sequence[bytes], index: int, entry_hash: bytes, start: int, end: int
) -> bytes:
    """
    Evaluates an inclusion proof (4.3.2) without any of the required checks.

    This is what an implementation that lacks one of these checks computes.
    Signing its result produces certificates that only fail due to that check.
    """
    fn, sn = index - start, end - start - 1
    r = entry_hash
    for p in proof:
        if fn & 1 or fn == sn:
            r = _node_hash(p, r)
            while fn and not fn & 1:
                fn, sn = fn >> 1, sn >> 1
        else:
            r = _node_hash(r, p)
        fn, sn = fn >> 1, sn >> 1
    return r


def synthetic_inclusion_proof(index: int, start: int, end: int) -> list[bytes]:
    """
    Returns an inclusion proof made of arbitrary hashes, for subtrees that are too
    large to compute.

    Any hashes will do, as long as there's the right number of them: the subtree's
    hash can be obtained by evaluating the proof.
    """
    fn, sn = index - start, end - start - 1
    proof: list[bytes] = []
    while sn:
        proof.append(hashlib.sha256(f"sibling {len(proof)}".encode()).digest())
        if fn == sn:
            while not fn & 1:
                fn, sn = fn >> 1, sn >> 1
        fn, sn = fn >> 1, sn >> 1
    return proof


def _split_point(size: int) -> int:
    """
    Returns the largest power of two smaller than `size`.
    """
    return 1 << ((size - 1).bit_length() - 1)


def tree_hash(leaves: Sequence[bytes]) -> bytes:
    """
    Computes the Merkle Tree Hash of the given leaf hashes (RFC 9162 2.1.1).
    """
    if not leaves:
        return hashlib.sha256().digest()
    if len(leaves) == 1:
        return leaves[0]
    k = _split_point(len(leaves))
    return _node_hash(tree_hash(leaves[:k]), tree_hash(leaves[k:]))


def inclusion_proof(leaves: Sequence[bytes], index: int) -> list[bytes]:
    """
    Computes the inclusion proof for the leaf at `index` (RFC 9162 2.1.3.1).
    """
    if len(leaves) == 1:
        return []
    k = _split_point(len(leaves))
    if index < k:
        return [*inclusion_proof(leaves[:k], index), tree_hash(leaves[k:])]
    return [*inclusion_proof(leaves[k:], index - k), tree_hash(leaves[:k])]


@dataclass(frozen=True)
class Cosigner:
    """
    A cosigner (5.3), identified by its trust anchor ID.
    """

    id: str
    key: CosignerKey

    @property
    def encoded_id(self) -> bytes:
        return _relative_oid(self.id)

    def cosign(self, log_id: str, start: int, end: int, subtree_hash: bytes) -> tuple[bytes, bytes]:
        """
        Signs a subtree (5.3.1), returning the cosigner's ID and its signature.
        """
        message = (
            b"subtree/v1\n\x00"
            + _vector(1, f"oid/{_PEN_ARC}.{self.id}".encode())
            + (0).to_bytes(8, "big")
            + _vector(1, f"oid/{_PEN_ARC}.{log_id}".encode())
            + start.to_bytes(8, "big")
            + end.to_bytes(8, "big")
            + subtree_hash
        )
        return self.encoded_id, self.sign(message)

    def sign(self, message: bytes) -> bytes:
        match self.key:
            case mldsa.MLDSA44PrivateKey():
                return self.key.sign(message)
            case _:
                return self.key.sign(message, ec.ECDSA(hashes.SHA256()))


@dataclass
class Proof:
    """
    An `MTCProof` (6.2).
    """

    start: int
    end: int
    inclusion_proof: list[bytes]
    cosignatures: list[tuple[bytes, bytes]] = field(default_factory=list)
    extensions: bytes = b""

    def encode(self) -> bytes:
        return (
            _vector(2, self.extensions)
            + self.start.to_bytes(6, "big")
            + self.end.to_bytes(6, "big")
            + _vector(2, b"".join(self.inclusion_proof))
            + _vector(
                3,
                b"".join(
                    _vector(1, id) + _vector(2, signature) for id, signature in self.cosignatures
                ),
            )
        )


@dataclass(frozen=True)
class Entry:
    """
    An end-entity certificate that has been added to an issuance log, along
    with the hashes of the log's entries.
    """

    template: CertificatePair
    issuer: asn1.TLV
    log_number: int
    index: int
    leaves: list[bytes]

    def proof(self, start: int, end: int, *, extensions: bytes = b"") -> Proof:
        """
        Returns a proof of this entry's inclusion in `[start, end)`, without
        any cosignatures.
        """
        return Proof(
            start,
            end,
            inclusion_proof(self.leaves[start:end], self.index - start),
            extensions=extensions,
        )

    def subtree_hash(self, start: int, end: int) -> bytes:
        return tree_hash(self.leaves[start:end])

    def certificate(
        self,
        proof: Proof,
        *,
        algorithm: AlgorithmIdentifier = MTC_PROOF_ALGORITHM,
        tbs_algorithm: AlgorithmIdentifier | None = None,
        key: ec.EllipticCurvePrivateKey | None = None,
        trailing_data: bytes = b"",
    ) -> CertificatePair:
        """
        Assembles this entry's certificate (6.2) from the given proof. If `key` is
        given, it replaces the subject's key without updating the log entry.
        """
        tbs = self.tbs_certificate(algorithm if tbs_algorithm is None else tbs_algorithm, key)
        return CertificatePair(
            _certificate(tbs, algorithm, proof.encode() + trailing_data),
            self.template.key if key is None else key,
        )

    def tbs_certificate(
        self, algorithm: AlgorithmIdentifier, key: ec.EllipticCurvePrivateKey | None = None
    ) -> _TBSCertificate:
        tbs = replace(
            _template_tbs(self.template),
            serial_number=self.log_number << _INDEX_BITS | self.index,
            signature=algorithm,
            issuer=self.issuer,
        )
        if key is not None:
            spki = key.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            )
            tbs = replace(tbs, subject_public_key_info=_tlv(spki))
        return tbs


def _template_tbs(template: CertificatePair) -> _TBSCertificate:
    return asn1.decode_der(_TBSCertificate, template.cert.tbs_certificate_bytes)


def _certificate(
    tbs: _TBSCertificate, algorithm: AlgorithmIdentifier, signature: bytes
) -> x509.Certificate:
    certificate = _Certificate(
        tbs_certificate=tbs,
        signature_algorithm=algorithm,
        signature=asn1.BitString(signature, 0),
    )
    return x509.load_der_x509_certificate(asn1.encode_der(certificate))


def _log_entry(template: CertificatePair, issuer: asn1.TLV, extensions: bytes) -> bytes:
    """
    Encodes the `MTCLogEntry` (5.2.1) for the given certificate.
    """
    tbs = _template_tbs(template)
    spki = tbs.subject_public_key_info
    entry = _TBSCertificateLogEntry(
        version=tbs.version,
        issuer=issuer,
        validity=tbs.validity,
        subject=tbs.subject,
        subject_public_key_algorithm=spki.parse(_SubjectPublicKeyInfo).algorithm,
        subject_public_key_info_hash=hashlib.sha256(asn1.encode_der(spki)).digest(),
        extensions=tbs.extensions,
    )
    # The `tbs_cert_entry` entry type is followed by the contents octets of the
    # `TBSCertificateLogEntry`, without its tag and length.
    return _vector(2, extensions) + b"\x00\x01" + bytes(_tlv(asn1.encode_der(entry)).data)


class MerkleTreeCA(Cosigner):
    """
    A Merkle Tree CA, which is also its own CA cosigner (5.4).
    """

    @property
    def name(self) -> asn1.TLV:
        """
        The CA's distinguished name (draft-ietf-tls-trust-anchor-ids-08 4.1).
        """
        # NOTE: The `asn1` module doesn't support `RELATIVE-OID`, whose tag is 0x0D.
        attribute = _AttributeTypeAndValue(
            type=x509.ObjectIdentifier("1.3.6.1.5.5.7.25.3"),
            value=_tlv(b"\x0d" + _vector(1, self.encoded_id)),
        )
        return _tlv(asn1.encode_der(_Name(rdn=asn1.SetOf([attribute]))))

    def ca_extension(self, min_serial: int, max_serial: int) -> x509.UnrecognizedExtension:
        """
        The `MTCCertificationAuthority` extension (5.5).
        """
        match self.key:
            case mldsa.MLDSA44PrivateKey():
                algorithm = _ML_DSA_44_ALGORITHM
            case _:
                algorithm = ECDSA_WITH_SHA256_ALGORITHM
        value = _MTCCertificationAuthority(
            signature_algorithm=algorithm, min_serial=min_serial, max_serial=max_serial
        )
        return x509.UnrecognizedExtension(MTC_CA_EXTENSION_OID, asn1.encode_der(value))

    def ca_certificate(self, template: CertificatePair) -> Certificate:
        """
        Turns `template` into this CA's certificate (5.5), which is unsigned
        (RFC 9925).
        """
        tbs = replace(
            _template_tbs(template),
            signature=_UNSIGNED_ALGORITHM,
            issuer=self.name,
            subject=self.name,
        )
        return Certificate(_certificate(tbs, _UNSIGNED_ALGORITHM, b""))

    def log_id(self, log_number: int) -> str:
        return f"{self.id}.0.{log_number}"

    def add_entry(
        self,
        template: CertificatePair,
        *,
        log_number: int = 1,
        index: int = 5,
        tree_size: int = 13,
        extensions: bytes = b"",
    ) -> Entry:
        """
        Adds an entry for `template` to an issuance log. The log's other entries
        are all `null_entry`.
        """
        # An `MTCLogEntry` with no extensions, and the `null_entry` type.
        leaves = [leaf_hash(b"\x00\x00\x00\x00")] * tree_size
        leaves[index] = leaf_hash(_log_entry(template, self.name, extensions))
        return Entry(template, self.name, log_number, index, leaves)

    def sign_directly(self, entry: Entry) -> CertificatePair:
        """
        Signs a `TBSCertificate` with this CA's key, which is forbidden (5.4).
        """
        assert isinstance(self.key, ec.EllipticCurvePrivateKey)
        tbs = entry.tbs_certificate(ECDSA_WITH_SHA256_ALGORITHM)
        return CertificatePair(
            _certificate(tbs, ECDSA_WITH_SHA256_ALGORITHM, self.sign(asn1.encode_der(tbs))),
            entry.template.key,
        )
