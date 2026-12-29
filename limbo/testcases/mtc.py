"""
Merkle Tree Certificate (MTC) testcases, per
draft-ietf-plants-merkle-tree-certs-09.

These cover standalone certificates only. The CA is trusted through its
certificate, and only its own cosignature is required.
"""

from __future__ import annotations

from dataclasses import replace

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, mldsa

from limbo.assets import Certificate, CertificatePair, ext
from limbo.models import Feature, Importance, PeerName
from limbo.mtc import (
    ECDSA_WITH_SHA256_ALGORITHM,
    MTC_PROOF_ALGORITHM_NULL_PARAMETERS,
    Cosigner,
    CosignerKey,
    Entry,
    MerkleTreeCA,
    Proof,
    evaluate_unchecked,
    synthetic_inclusion_proof,
)
from limbo.testcases._core import Builder, testcase

# NOTE: These are under the private enterprise number reserved for examples.
_CA_ID = "32473.1"
_WITNESS_ID = "32473.2"

_MIN_SERIAL = 1 << 48
_MAX_SERIAL = (1 << 64) - 1


def _ca(key: CosignerKey | None = None) -> MerkleTreeCA:
    return MerkleTreeCA(_CA_ID, key or ec.generate_private_key(ec.SECP256R1()))


def _witness() -> Cosigner:
    return Cosigner(_WITNESS_ID, ec.generate_private_key(ec.SECP256R1()))


def _root(
    builder: Builder,
    ca: MerkleTreeCA,
    *,
    min_serial: int = _MIN_SERIAL,
    max_serial: int = _MAX_SERIAL,
) -> Certificate:
    template = builder.root_ca(
        key=ca.key,
        san=None,
        ski=ext(x509.SubjectKeyIdentifier(ca.encoded_id), critical=False),
        extra_extension=ext(ca.ca_extension(min_serial, max_serial), critical=True),
    )
    return ca.ca_certificate(template)


def _leaf(builder: Builder, ca: MerkleTreeCA) -> CertificatePair:
    """
    Returns a template for an EE certificate. Its issuer, serial number and
    signature are placeholders.
    """
    return builder.leaf_cert(
        builder.root_ca(),
        aki=ext(
            x509.AuthorityKeyIdentifier(
                key_identifier=ca.encoded_id,
                authority_cert_issuer=None,
                authority_cert_serial_number=None,
            ),
            critical=False,
        ),
    )


def _issue(
    builder: Builder,
    ca: MerkleTreeCA,
    *,
    log_number: int = 1,
    index: int = 5,
    start: int = 0,
    end: int = 13,
    extensions: bytes = b"",
) -> tuple[Entry, Proof]:
    """
    Adds an EE certificate to one of the CA's logs, and returns its entry with a
    proof of its inclusion in `[start, end)`, which is signed by the CA.

    `entry.certificate(proof)` is the resulting standalone certificate. Testcases
    can alter the proof before that.
    """
    entry = ca.add_entry(
        _leaf(builder, ca), log_number=log_number, index=index, extensions=extensions
    )
    proof = entry.proof(start, end, extensions=extensions)
    proof.cosignatures = [
        ca.cosign(ca.log_id(log_number), start, end, entry.subtree_hash(start, end))
    ]
    return entry, proof


def _server_validation(
    builder: Builder, root: Certificate, leaf: CertificatePair, *features: Feature
) -> Builder:
    return (
        builder.server_validation()
        .features([Feature.has_mtc, *features])
        .importance(Importance.HIGH)
        .trusted_certs(root)
        .peer_certificate(leaf)
        .expected_peer_name(PeerName(kind="DNS", value="example.com"))
    )


@testcase
def standalone(builder: Builder) -> None:
    """
    Produces the following **valid** chain:

    ```
    root -> EE
    ```

    The root is a Merkle Tree CA with an ECDSA key. The EE is a standalone
    certificate, which proves its inclusion in a subtree that is signed by
    the CA.
    """
    ca = _ca()
    entry, proof = _issue(builder, ca)

    _server_validation(builder, _root(builder, ca), entry.certificate(proof)).succeeds()


@testcase
def standalone_ml_dsa_44(builder: Builder) -> None:
    """
    Produces the following **valid** chain:

    ```
    root -> EE
    ```

    This is a standalone certificate from a Merkle Tree CA with an ML-DSA-44 key.
    """
    ca = _ca(mldsa.MLDSA44PrivateKey.generate())
    entry, proof = _issue(builder, ca)

    _server_validation(
        builder, _root(builder, ca), entry.certificate(proof), Feature.has_mldsa
    ).succeeds()


@testcase
def partial_subtree(builder: Builder) -> None:
    """
    Produces the following **valid** chain:

    ```
    root -> EE
    ```

    The EE is entry 10 of the CA's second issuance log, and proves its inclusion
    in the subtree `[8, 13)`. This subtree doesn't start at zero, and isn't a
    complete binary tree.
    """
    ca = _ca()
    entry, proof = _issue(builder, ca, log_number=2, index=10, start=8, end=13)

    _server_validation(builder, _root(builder, ca), entry.certificate(proof)).succeeds()


@testcase
def single_entry_subtree(builder: Builder) -> None:
    """
    Produces the following **valid** chain:

    ```
    root -> EE
    ```

    The EE is the only entry in its subtree, so its inclusion proof is empty.
    """
    ca = _ca()
    entry, proof = _issue(builder, ca, start=5, end=6)
    assert proof.inclusion_proof == []

    _server_validation(builder, _root(builder, ca), entry.certificate(proof)).succeeds()


@testcase
def large_index(builder: Builder) -> None:
    """
    Produces the following **valid** chain:

    ```
    root -> EE
    ```

    The EE is entry `2^47 + 5` of the CA's last possible issuance log, and proves
    its inclusion in the largest possible subtree, `[0, 2^48 - 1)`. Its serial
    number doesn't fit in a signed 64-bit integer.
    """
    log_number, index, end = (1 << 16) - 1, (1 << 47) + 5, (1 << 48) - 1
    ca = _ca()
    # NOTE: The log entry's contents don't depend on its index, so we can use the
    # hash from a small tree.
    entry = ca.add_entry(_leaf(builder, ca))
    entry_hash = entry.leaves[entry.index]
    entry = replace(entry, log_number=log_number, index=index)
    proof = Proof(0, end, synthetic_inclusion_proof(index, 0, end))
    subtree_hash = evaluate_unchecked(proof.inclusion_proof, index, entry_hash, 0, end)
    proof.cosignatures = [ca.cosign(ca.log_id(log_number), 0, end, subtree_hash)]

    _server_validation(builder, _root(builder, ca), entry.certificate(proof)).succeeds()


@testcase
def unrecognized_cosigner(builder: Builder) -> None:
    """
    Produces the following **valid** chain:

    ```
    root -> EE
    ```

    In addition to the CA's cosignature, the EE has a cosignature from an unknown
    cosigner. Its value isn't a valid signature, like the GREASE cosignatures
    described in draft-ietf-plants-merkle-tree-certs-09 6.2. Per section 7.2:

    > Unrecognized cosigners MUST be ignored.
    """
    ca, witness = _ca(), _witness()
    entry, proof = _issue(builder, ca)
    proof.cosignatures.append((witness.encoded_id, b"GREASE"))

    _server_validation(builder, _root(builder, ca), entry.certificate(proof)).succeeds()


@testcase
def unrecognized_entry_extension(builder: Builder) -> None:
    """
    Produces the following **valid** chain:

    ```
    root -> EE
    ```

    The EE's log entry has an extension with a private use type. Such extensions
    are part of the log entry's hash, but are otherwise ignored, per
    draft-ietf-plants-merkle-tree-certs-09 12.5:

    > However, unrecognized entry extensions will be ignored by relying
    > parties, analogously to a non-critical X.509 extension.
    """
    ca = _ca()
    entry, proof = _issue(builder, ca, extensions=b"\xf0\x00\x00\x04test")

    _server_validation(builder, _root(builder, ca), entry.certificate(proof)).succeeds()


@testcase
def no_cosignatures(builder: Builder) -> None:
    """
    Produces the following **invalid** chain:

    ```
    root -> EE
    ```

    The EE has a valid inclusion proof, but no cosignatures. This is what a
    landmark-relative certificate looks like to an implementation that hasn't
    been configured with the corresponding trusted subtree.
    """
    ca = _ca()
    entry, proof = _issue(builder, ca)
    proof.cosignatures = []

    _server_validation(builder, _root(builder, ca), entry.certificate(proof)).importance(
        Importance.CRITICAL
    ).fails()


@testcase
def no_ca_cosignature(builder: Builder) -> None:
    """
    Produces the following **invalid** chain:

    ```
    root -> EE
    ```

    The EE only has a cosignature from an unknown cosigner, and none from the CA.
    """
    ca, witness = _ca(), _witness()
    entry, proof = _issue(builder, ca)
    proof.cosignatures = [witness.cosign(ca.log_id(1), 0, 13, entry.subtree_hash(0, 13))]

    _server_validation(builder, _root(builder, ca), entry.certificate(proof)).importance(
        Importance.CRITICAL
    ).fails()


@testcase
def bad_ca_cosignature(builder: Builder) -> None:
    """
    Produces the following **invalid** chain:

    ```
    root -> EE
    ```

    The EE's cosignature has the CA's cosigner ID, but is signed with a key that
    isn't the CA's.
    """
    ca, impostor = _ca(), _ca()
    entry, proof = _issue(builder, ca)
    proof.cosignatures = [impostor.cosign(ca.log_id(1), 0, 13, entry.subtree_hash(0, 13))]

    _server_validation(builder, _root(builder, ca), entry.certificate(proof)).importance(
        Importance.CRITICAL
    ).fails()


@testcase
def log_number_mismatch(builder: Builder) -> None:
    """
    Produces the following **invalid** chain:

    ```
    root -> EE
    ```

    The EE's serial number says that it is in the CA's second issuance log, but
    the CA signed the subtree for its first one.
    """
    ca = _ca()
    entry, proof = _issue(builder, ca, log_number=2)
    proof.cosignatures = [ca.cosign(ca.log_id(1), 0, 13, entry.subtree_hash(0, 13))]

    _server_validation(builder, _root(builder, ca), entry.certificate(proof)).fails()


@testcase
def misordered_cosignatures(builder: Builder) -> None:
    """
    Produces the following **invalid** chain:

    ```
    root -> EE
    ```

    The EE's cosignatures are valid, but aren't sorted by cosigner ID. This is
    forbidden under draft-ietf-plants-merkle-tree-certs-09 6.2:

    > An MTCProof parser MUST reject the input if there are duplicate
    > cosigner_id values, or if they are not ordered correctly.
    """
    ca, witness = _ca(), _witness()
    entry, proof = _issue(builder, ca)
    proof.cosignatures.insert(0, witness.cosign(ca.log_id(1), 0, 13, entry.subtree_hash(0, 13)))

    _server_validation(builder, _root(builder, ca), entry.certificate(proof)).importance(
        Importance.MEDIUM
    ).fails()


@testcase
def duplicate_cosignatures(builder: Builder) -> None:
    """
    Produces the following **invalid** chain:

    ```
    root -> EE
    ```

    The EE has the CA's cosignature twice. This is forbidden under
    draft-ietf-plants-merkle-tree-certs-09 6.2:

    > An MTCProof parser MUST reject the input if there are duplicate
    > cosigner_id values, or if they are not ordered correctly.
    """
    ca = _ca()
    entry, proof = _issue(builder, ca)
    proof.cosignatures *= 2

    _server_validation(builder, _root(builder, ca), entry.certificate(proof)).importance(
        Importance.MEDIUM
    ).fails()


@testcase
def trailing_data(builder: Builder) -> None:
    """
    Produces the following **invalid** chain:

    ```
    root -> EE
    ```

    The EE's signature has an extra byte after the `MTCProof`. This is forbidden
    under draft-ietf-plants-merkle-tree-certs-09 7.2.
    """
    ca = _ca()
    entry, proof = _issue(builder, ca)

    _server_validation(
        builder, _root(builder, ca), entry.certificate(proof, trailing_data=b"\x00")
    ).importance(Importance.MEDIUM).fails()


@testcase
def bad_inclusion_proof(builder: Builder) -> None:
    """
    Produces the following **invalid** chain:

    ```
    root -> EE
    ```

    The CA signed the subtree that the EE refers to, but one of the hashes in the
    EE's inclusion proof is wrong.
    """
    ca = _ca()
    entry, proof = _issue(builder, ca)
    proof.inclusion_proof[1] = bytes(32)

    _server_validation(builder, _root(builder, ca), entry.certificate(proof)).importance(
        Importance.CRITICAL
    ).fails()


@testcase
def inclusion_proof_too_short(builder: Builder) -> None:
    """
    Produces the following **invalid** chain:

    ```
    root -> EE
    ```

    The EE's inclusion proof lacks its last hash. The CA's cosignature is over
    the hash that this proof evaluates to, so an implementation that doesn't
    check the length of the proof will accept this chain.
    """
    ca = _ca()
    entry, proof = _issue(builder, ca)
    proof.inclusion_proof.pop()
    subtree_hash = evaluate_unchecked(proof.inclusion_proof, 5, entry.leaves[5], 0, 13)
    proof.cosignatures = [ca.cosign(ca.log_id(1), 0, 13, subtree_hash)]

    _server_validation(builder, _root(builder, ca), entry.certificate(proof)).fails()


@testcase
def inclusion_proof_too_long(builder: Builder) -> None:
    """
    Produces the following **invalid** chain:

    ```
    root -> EE
    ```

    The EE's inclusion proof has an extra hash at the end. The CA's cosignature is
    over the actual subtree, so an implementation that ignores the extra hash will
    accept this chain.
    """
    ca = _ca()
    entry, proof = _issue(builder, ca)
    proof.inclusion_proof.append(bytes(32))

    _server_validation(builder, _root(builder, ca), entry.certificate(proof)).fails()


@testcase
def misaligned_subtree(builder: Builder) -> None:
    """
    Produces the following **invalid** chain:

    ```
    root -> EE
    ```

    The EE proves its inclusion in `[4, 12)`, which the CA signed. This isn't a
    valid subtree, as its start isn't a multiple of its size, per
    draft-ietf-plants-merkle-tree-certs-09 4.1.
    """
    ca = _ca()
    entry, proof = _issue(builder, ca, start=4, end=12)

    _server_validation(builder, _root(builder, ca), entry.certificate(proof)).fails()


@testcase
def index_outside_subtree(builder: Builder) -> None:
    """
    Produces the following **invalid** chain:

    ```
    root -> EE
    ```

    The EE's serial number says that it is entry 5, but it refers to the subtree
    `[0, 4)`. The CA's cosignature is over the hash that the EE's inclusion proof
    evaluates to, so an implementation that doesn't check that the entry is in the
    subtree will accept this chain.
    """
    ca = _ca()
    entry, proof = _issue(builder, ca, start=4, end=8)
    proof.start, proof.end = 0, 4
    subtree_hash = evaluate_unchecked(proof.inclusion_proof, 5, entry.leaves[5], 0, 4)
    proof.cosignatures = [ca.cosign(ca.log_id(1), 0, 4, subtree_hash)]

    _server_validation(builder, _root(builder, ca), entry.certificate(proof)).fails()


@testcase
def public_key_mismatch(builder: Builder) -> None:
    """
    Produces the following **invalid** chain:

    ```
    root -> EE
    ```

    The EE's public key isn't the one in its log entry. Log entries only contain
    a hash of the public key, so an implementation that doesn't check this hash
    will accept this chain.
    """
    ca = _ca()
    entry, proof = _issue(builder, ca)
    leaf = entry.certificate(proof, key=ec.generate_private_key(ec.SECP256R1()))

    _server_validation(builder, _root(builder, ca), leaf).importance(Importance.CRITICAL).fails()


@testcase
def serial_below_minimum(builder: Builder) -> None:
    """
    Produces the following **invalid** chain:

    ```
    root -> EE
    ```

    The EE's serial number is one less than the `minSerial` in the CA's
    certificate, which means that it is revoked, per
    draft-ietf-plants-merkle-tree-certs-09 7.1.
    """
    ca = _ca()
    entry, proof = _issue(builder, ca)
    leaf = entry.certificate(proof)
    root = _root(builder, ca, min_serial=leaf.cert.serial_number + 1)

    _server_validation(builder, root, leaf).fails()


@testcase
def serial_above_maximum(builder: Builder) -> None:
    """
    Produces the following **invalid** chain:

    ```
    root -> EE
    ```

    The EE's serial number is one more than the `maxSerial` in the CA's
    certificate, which means that it is revoked, per
    draft-ietf-plants-merkle-tree-certs-09 7.1.
    """
    ca = _ca()
    entry, proof = _issue(builder, ca)
    leaf = entry.certificate(proof)
    root = _root(builder, ca, max_serial=leaf.cert.serial_number - 1)

    _server_validation(builder, root, leaf).fails()


@testcase
def serial_at_limits(builder: Builder) -> None:
    """
    Produces the following **valid** chain:

    ```
    root -> EE
    ```

    The EE's serial number is equal to both the `minSerial` and the `maxSerial` in
    the CA's certificate. Both limits are inclusive, per
    draft-ietf-plants-merkle-tree-certs-09 5.5.
    """
    ca = _ca()
    entry, proof = _issue(builder, ca)
    leaf = entry.certificate(proof)
    serial = leaf.cert.serial_number
    root = _root(builder, ca, min_serial=serial, max_serial=serial)

    _server_validation(builder, root, leaf).succeeds()


@testcase
def algorithm_with_null_parameters(builder: Builder) -> None:
    """
    Produces the following **invalid** chain:

    ```
    root -> EE
    ```

    Both of the EE's `id-alg-mtcProof` algorithm identifiers have `NULL`
    parameters, but these must be omitted. The algorithm identifiers aren't part of
    the log entry, so this has to be checked explicitly, per
    draft-ietf-plants-merkle-tree-certs-09 7.2:

    > Check that the TBSCertificate's signature field is id-alg-
    > mtcProof with omitted parameters.  If this check fails, abort
    > this process and fail verification.
    """
    ca = _ca()
    entry, proof = _issue(builder, ca)
    leaf = entry.certificate(proof, algorithm=MTC_PROOF_ALGORITHM_NULL_PARAMETERS)

    _server_validation(builder, _root(builder, ca), leaf).importance(Importance.MEDIUM).fails()


@testcase
def tbs_algorithm_mismatch(builder: Builder) -> None:
    """
    Produces the following **invalid** chain:

    ```
    root -> EE
    ```

    The `signature` field in the EE's `TBSCertificate` is `ecdsa-with-SHA256`,
    instead of `id-alg-mtcProof`. This field isn't part of the log entry, so it has
    to be checked explicitly, per draft-ietf-plants-merkle-tree-certs-09 7.2:

    > Check that the TBSCertificate's signature field is id-alg-
    > mtcProof with omitted parameters.  If this check fails, abort
    > this process and fail verification.
    """
    ca = _ca()
    entry, proof = _issue(builder, ca)
    leaf = entry.certificate(proof, tbs_algorithm=ECDSA_WITH_SHA256_ALGORITHM)

    _server_validation(builder, _root(builder, ca), leaf).importance(Importance.MEDIUM).fails()


@testcase
def signed_directly_by_ca(builder: Builder) -> None:
    """
    Produces the following **invalid** chain:

    ```
    root -> EE
    ```

    The EE isn't a Merkle Tree Certificate. It has an ordinary ECDSA signature,
    made with the Merkle Tree CA's key. This is forbidden under
    draft-ietf-plants-merkle-tree-certs-09 5.4:

    > In particular, a CA cosigner key MUST NOT be used to directly sign
    > TBSCertificate structures.
    """
    ca = _ca()
    leaf = ca.sign_directly(ca.add_entry(_leaf(builder, ca)))

    _server_validation(builder, _root(builder, ca), leaf).fails()
