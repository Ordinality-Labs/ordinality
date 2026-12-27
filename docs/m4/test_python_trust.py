#!/usr/bin/env python3
"""AT-C21/AT-13 tests for the independent Python trust/report layer."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from docs.m4 import python_reader, python_trust


def B(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def U(value: int) -> bytes:
    return value.to_bytes(8, "big")


def L(items) -> bytes:
    return len(items).to_bytes(4, "big") + b"".join(items)


def ID(digest: bytes, alg: bytes = b"sha384") -> bytes:
    return B(alg) + B(digest)


def typed_key(algorithm: bytes, public: bytes) -> bytes:
    return B(algorithm) + B(public)


def sh_strict(component_key_id: bytes) -> bytes:
    return B(python_reader.PROFILE_STRICT_ID) + B(python_reader.ALG_STRICT) + L([B(component_key_id)])


def sh_default(component_ids: tuple[bytes, bytes], algorithm: bytes = python_reader.ALG_COMPOSITE_RFC) -> bytes:
    return B(python_reader.PROFILE_DEFAULT_ID) + B(algorithm) + L([B(component_ids[0]), B(component_ids[1])])


def strict_witness_payload(component_key_id: bytes, kind: int = 1) -> tuple[bytes, dict[str, int]]:
    out = bytearray(b"pqvcs/strict-witness/v1\0")
    out += sh_strict(component_key_id)
    out += B(bytes(range(16)))  # operator
    out += U(7)  # rosterEpoch
    out += B(bytes(range(16, 32)))  # domain
    out += B(bytes(range(32, 48)))  # log
    kind_start = len(out)
    out += U(kind)
    kind_end = len(out) - 1
    out += U(2)  # size
    out += ID(bytes(48))
    out += U(1)  # cutSize
    out += ID(bytes(48))
    out += ID(bytes(48))  # nativeHeadPayload
    out += B(b"publication-origin")
    out += U(4)
    out += B(b"note-body")
    return bytes(out), {"kind_start": kind_start, "kind_end": kind_end}


def checkpoint_payload(
    header: bytes,
    cert_id: bytes = bytes(48),
    kind: int = 1,
    profile: bytes = python_reader.PROFILE_STRICT_ID,
) -> bytes:
    out = bytearray(b"pqvcs/checkpoint/v2\0")
    out += header
    out += B(bytes(range(16)))
    out += B(bytes(range(16, 32)))
    out += U(kind)
    out += B(profile)
    out += B(b"sha384")
    out += B(cert_id)
    out += U(0)  # epoch
    out += U(2)  # size
    out += ID(bytes(48))
    out += U(1)  # cutSize
    out += ID(bytes(48))
    out += U(0)  # identitySize
    out += ID(bytes(48))
    out += U(1)  # heartbeatSerial
    out += U(1)  # publicationPosition
    out += B(b"publication-origin")
    out += U(0)  # anchorIndex = publicationPosition - 1
    out += B(bytes(48))
    out += U(100)  # checkpointMs
    out += U(99)  # coveredThroughMs
    return bytes(out)


def certificate_payload(
    root_key_id: bytes,
    log_key_id: bytes,
    log_typed_key: bytes,
    root_profile: bytes = python_reader.PROFILE_DEFAULT_ID,
) -> bytes:
    out = bytearray(b"pqvcs/logkeycert/v2\0")
    out += B(bytes(range(16)))  # domain
    out += U(1)  # exact log
    out += B(bytes(range(16, 32)))  # log
    out += U(1)  # kindMask: Repo
    out += B(python_reader.PROFILE_STRICT_ID)
    out += B(root_key_id)
    out += B(root_profile)
    out += U(1)  # usage: checkpoint
    out += B(b"sha384")
    out += B(log_key_id)
    out += log_typed_key
    out += U(0)  # notBeforeMs
    out += U(1000)  # notAfterMs
    out += U(0)  # epoch
    out += B(b"")  # previousCertificateID
    out += U(0)  # first rotation
    return bytes(out)


def cert_package(payload: bytes, root_algorithm: bytes, index: bytes, signature: bytes) -> bytes:
    return B(payload) + B(root_algorithm) + B(index) + B(signature)


class FakeBoundary(python_trust.PrimitiveBoundary):
    """Unit-test seam. Integration tests use the real AWS-LC subprocess boundary."""

    def __init__(
        self,
        verify_outcome: str = "true",
        verify_detail: str = "",
        agreement: python_trust.PrimitiveAgreement | None = None,
    ):
        self.verify_outcome = verify_outcome
        self.verify_detail = verify_detail
        self.verify_calls = []
        self.digest_calls = []
        self._agreement = agreement or python_trust.PrimitiveAgreement(
            provider="aws-lc-rs",
            provider_version="1.19.0",
            sys_version="0.47.0",
            backend="unit-test-seam",
            algorithms=frozenset(
                (
                    python_trust.ALG_STRICT,
                    python_trust.ALG_COMPOSITE_RFC,
                    python_trust.ALG_COMPOSITE_INTERIM,
                )
            ),
            digests=frozenset(("sha256", "sha384", "sha512")),
            hss=python_trust.ALG_HSS,
        )

    def agreement(self) -> python_trust.PrimitiveAgreement:
        return self._agreement

    def digest(self, algorithm: str, data: bytes) -> bytes:
        self.digest_calls.append((algorithm, data))
        if algorithm == "sha256":
            return hashlib.sha256(data).digest()
        if algorithm == "sha384":
            return hashlib.sha384(data).digest()
        if algorithm == "sha512":
            return hashlib.sha512(data).digest()
        raise python_trust.BoundaryError("unknown digest")

    def verify(self, algorithm: bytes, key: bytes, payload: bytes, signature: bytes):
        self.verify_calls.append((algorithm, key, payload, signature))
        return python_trust.PrimitiveVerifyResult(self.verify_outcome, self.verify_detail)


class FailingDigestBoundary(FakeBoundary):
    def digest(self, algorithm: str, data: bytes) -> bytes:
        raise python_trust.BoundaryError("digest primitive unavailable")


class PythonTrustUnitTests(unittest.TestCase):
    def strict_fixture(self, boundary: python_trust.PrimitiveBoundary) -> tuple[bytes, bytes, bytes]:
        public = bytes((index % 251 for index in range(python_trust.MLDSA87_PUBLIC_KEY_LEN)))
        typed = typed_key(python_trust.ALG_STRICT, public)
        key_id = python_trust.key_id_for_typed_key(boundary, typed)
        payload, offsets = strict_witness_payload(key_id)
        return typed, payload, key_id

    def test_positive_signed_payload_reports_verified(self):
        boundary = FakeBoundary()
        typed, payload, key_id = self.strict_fixture(boundary)
        report = python_trust.TrustVerifier(boundary).verify_signed_payload(
            payload, python_trust.ALG_STRICT, b"signature-bytes", typed
        )
        self.assertEqual(python_trust.STATUS_VERIFIED, report.status)
        self.assertEqual("strict-witness/v1", report.object_type)
        self.assertEqual((key_id,), report.signer_key_ids)
        self.assertEqual(48, len(report.payload_id))
        self.assertEqual("pass", report.check("key-binding").outcome)  # type: ignore[union-attr]
        self.assertEqual("pass", report.check("signature").outcome)  # type: ignore[union-attr]
        self.assertEqual(1, len(boundary.verify_calls))
        self.assertEqual(b"signature-bytes", boundary.verify_calls[0][3])
        encoded = json.dumps(report.plain(), sort_keys=True)
        decoded = json.loads(encoded)
        self.assertEqual("verified", decoded["status"])
        self.assertEqual(["key-binding", "signature"], [x["name"] for x in decoded["checks"]])

    def test_intended_signature_mutant_is_invalid_even_when_key_ids_match(self):
        boundary = FakeBoundary(verify_outcome="false", verify_detail="StrictFailed")
        typed, payload, _key_id = self.strict_fixture(boundary)
        report = python_trust.TrustVerifier(boundary).verify_signed_payload(
            payload, python_trust.ALG_STRICT, b"mutated-signature", typed
        )
        self.assertEqual(python_trust.STATUS_INVALID, report.status)
        self.assertEqual("signature verification failed", report.detail)
        self.assertEqual("fail", report.check("signature").outcome)  # type: ignore[union-attr]
        self.assertEqual(1, len(boundary.verify_calls))

    def test_key_id_mutant_refuses_before_signature_verification(self):
        boundary = FakeBoundary()
        typed, payload, key_id = self.strict_fixture(boundary)
        mutated = bytearray(payload)
        needle = key_id
        at = payload.find(needle)
        self.assertGreaterEqual(at, 0)
        mutated[at] ^= 1
        report = python_trust.TrustVerifier(boundary).verify_signed_payload(
            bytes(mutated), python_trust.ALG_STRICT, b"signature", typed
        )
        self.assertEqual(python_trust.STATUS_INVALID, report.status)
        self.assertEqual("key-binding", report.checks[0].name)
        self.assertEqual(0, len(boundary.verify_calls))

    def test_decode_mutant_reports_exact_error_position_and_no_durable_write(self):
        boundary = FakeBoundary()
        typed, payload, _key_id = self.strict_fixture(boundary)
        _payload, offsets = strict_witness_payload(bytes(48))
        mutant = bytearray(payload)
        mutant[0] ^= 1
        with tempfile.TemporaryDirectory() as tmp:
            before = sorted(os.listdir(tmp))
            report = python_trust.TrustVerifier(boundary).verify_signed_payload(
                bytes(mutant), python_trust.ALG_STRICT, b"signature", typed
            )
            after = sorted(os.listdir(tmp))
        self.assertEqual(before, after)
        self.assertEqual(python_trust.STATUS_INVALID, report.status)
        self.assertEqual("decode", report.checks[0].name)
        self.assertEqual(0, report.checks[0].offset)
        self.assertIn("ERR_WIRE_UNKNOWN_RECORD", report.checks[0].detail)

    def test_missing_provider_agreement_returns_unverified_and_never_verifies(self):
        agreement = python_trust.PrimitiveAgreement(
            provider="not-aws-lc",
            provider_version="1.19.0",
            sys_version="0.47.0",
            backend="test",
            algorithms=frozenset((python_trust.ALG_STRICT,)),
            digests=frozenset(("sha256", "sha384", "sha512")),
            hss=python_trust.ALG_HSS,
        )
        boundary = FakeBoundary(agreement=agreement)
        typed, payload, _key_id = self.strict_fixture(boundary)
        report = python_trust.TrustVerifier(boundary).verify_signed_payload(
            payload, python_trust.ALG_STRICT, b"signature", typed
        )
        self.assertEqual(python_trust.STATUS_UNVERIFIED, report.status)
        self.assertIn("missing cryptographic agreement", report.detail)
        self.assertEqual(0, len(boundary.verify_calls))

    def test_missing_algorithm_agreement_returns_unverified(self):
        boundary = FakeBoundary(
            agreement=python_trust.PrimitiveAgreement(
                provider="aws-lc-rs",
                provider_version="1.19.0",
                sys_version="0.47.0",
                backend="test",
                algorithms=frozenset(),
                digests=frozenset(("sha256", "sha384", "sha512")),
                hss=None,
            )
        )
        typed, payload, _key_id = self.strict_fixture(boundary)
        report = python_trust.TrustVerifier(boundary).verify_signed_payload(
            payload, python_trust.ALG_STRICT, b"signature", typed
        )
        self.assertEqual(python_trust.STATUS_UNVERIFIED, report.status)
        self.assertEqual(0, len(boundary.verify_calls))

    def test_digest_boundary_failure_returns_unverified_not_structural_pass(self):
        boundary = FailingDigestBoundary()
        public = bytes(python_trust.MLDSA87_PUBLIC_KEY_LEN)
        typed = typed_key(python_trust.ALG_STRICT, public)
        payload, _offsets = strict_witness_payload(bytes(48))
        report = python_trust.TrustVerifier(boundary).verify_signed_payload(
            payload, python_trust.ALG_STRICT, b"signature", typed
        )
        self.assertEqual(python_trust.STATUS_UNVERIFIED, report.status)
        self.assertEqual(0, len(boundary.verify_calls))

    def test_boundary_unavailable_signature_returns_unverified(self):
        boundary = FakeBoundary(verify_outcome="unavailable", verify_detail="unknown-algorithm")
        typed, payload, _key_id = self.strict_fixture(boundary)
        report = python_trust.TrustVerifier(boundary).verify_signed_payload(
            payload, python_trust.ALG_STRICT, b"signature", typed
        )
        self.assertEqual(python_trust.STATUS_UNVERIFIED, report.status)
        self.assertEqual("unavailable", report.check("signature").outcome)  # type: ignore[union-attr]

    def test_carrier_algorithm_mismatch_is_invalid(self):
        boundary = FakeBoundary()
        typed, payload, _key_id = self.strict_fixture(boundary)
        report = python_trust.TrustVerifier(boundary).verify_signed_payload(
            payload, python_trust.ALG_COMPOSITE_INTERIM, b"signature", typed
        )
        self.assertEqual(python_trust.STATUS_INVALID, report.status)
        self.assertEqual("algorithm-binding", report.checks[0].name)
        self.assertEqual(0, len(boundary.verify_calls))

    def test_malformed_strict_key_is_invalid(self):
        boundary = FakeBoundary()
        typed, payload, key_id = self.strict_fixture(boundary)
        bad_typed = typed_key(python_trust.ALG_STRICT, bytes(2591))
        report = python_trust.TrustVerifier(boundary).verify_signed_payload(
            payload, python_trust.ALG_STRICT, b"signature", bad_typed
        )
        self.assertEqual(python_trust.STATUS_INVALID, report.status)
        self.assertEqual("typed-key", report.checks[0].name)
        self.assertEqual(0, len(boundary.verify_calls))

    def test_p384_point_validation_rejects_off_curve_point(self):
        good = bytearray(97)
        good[0] = 4
        # x=1,y=1 is not on P-384; the parser must reject before verification.
        good[48] = 1
        good[96] = 1
        self.assertFalse(python_trust.p384_point_on_curve(bytes(good)))

    def test_missing_external_root_key_returns_unverified(self):
        boundary = FakeBoundary()
        log_public = bytes(python_trust.MLDSA87_PUBLIC_KEY_LEN)
        log_typed = typed_key(python_trust.ALG_STRICT, log_public)
        log_id = python_trust.key_id_for_typed_key(boundary, log_typed)
        cert = certificate_payload(bytes(48), log_id, log_typed)
        package = cert_package(cert, python_trust.ALG_HSS, bytes(4), bytes(python_trust.HSS_SIGNATURE_LEN))
        report = python_trust.TrustVerifier(boundary).verify_certificate_package(package, {})
        self.assertEqual(python_trust.STATUS_UNVERIFIED, report.status)
        self.assertIn("missing trusted root key", report.detail)

    def test_hss_index_q_mutant_refuses_before_root_signature_call(self):
        boundary = FakeBoundary()
        root_public = bytes(python_trust.HSS_PUBLIC_KEY_LEN)
        root_typed = typed_key(python_trust.ALG_HSS, root_public)
        root_id = python_trust.key_id_for_typed_key(boundary, root_typed)
        log_public = bytes(python_trust.MLDSA87_PUBLIC_KEY_LEN)
        log_typed = typed_key(python_trust.ALG_STRICT, log_public)
        log_id = python_trust.key_id_for_typed_key(boundary, log_typed)
        cert = certificate_payload(root_id, log_id, log_typed, root_profile=python_reader.PROFILE_STRICT_ID)
        sig = bytearray(python_trust.HSS_SIGNATURE_LEN)
        sig[4:8] = (5).to_bytes(4, "big")
        package = cert_package(cert, python_trust.ALG_HSS, (6).to_bytes(4, "big"), bytes(sig))
        report = python_trust.TrustVerifier(boundary).verify_certificate_package(package, {root_id: root_typed})
        self.assertEqual(python_trust.STATUS_INVALID, report.status)
        self.assertEqual("hss-framing", report.checks[-1].name)
        self.assertEqual(0, len(boundary.verify_calls))

    def test_certificate_package_trailing_byte_has_exact_offset(self):
        boundary = FakeBoundary()
        package = B(b"abc") + B(python_trust.ALG_HSS) + B(b"") + B(b"sig") + b"x"
        report = python_trust.TrustVerifier(boundary).verify_certificate_package(package, {})
        self.assertEqual(python_trust.STATUS_INVALID, report.status)
        self.assertEqual(len(package) - 1, report.checks[0].offset)

    def test_subprocess_boundary_prefers_prebuilt_binary_and_falls_back_to_cargo(self):
        with tempfile.TemporaryDirectory() as temp_name:
            root = Path(temp_name)
            env_clear = {"PQVCS_PRIMITIVE_BOUNDARY": "", "CARGO_TARGET_DIR": ""}
            with mock.patch.dict(os.environ, env_clear, clear=False):
                fallback = python_trust.SubprocessPrimitiveBoundary(cwd=root)
                self.assertEqual(
                    [
                        "cargo",
                        "run",
                        "-q",
                        "--locked",
                        "-p",
                        "pqvcs-server-sim",
                        "--features",
                        "primitive-boundary",
                        "--example",
                        "aws_lc_primitive_boundary",
                    ],
                    fallback._command,
                )

                binary_name = "aws_lc_primitive_boundary.exe" if os.name == "nt" else "aws_lc_primitive_boundary"
                prebuilt = root / "target" / "debug" / "examples" / binary_name
                prebuilt.parent.mkdir(parents=True)
                prebuilt.write_bytes(b"#!/bin/sh\n")
                prebuilt.chmod(prebuilt.stat().st_mode | stat.S_IXUSR)

                resolved = python_trust.SubprocessPrimitiveBoundary(cwd=root)
                self.assertEqual([str(prebuilt)], resolved._command)

            custom_target = root / "custom-target"
            custom_bin = custom_target / "debug" / "examples" / binary_name
            custom_bin.parent.mkdir(parents=True)
            custom_bin.write_bytes(b"#!/bin/sh\n")
            custom_bin.chmod(custom_bin.stat().st_mode | stat.S_IXUSR)
            with mock.patch.dict(
                os.environ,
                {"PQVCS_PRIMITIVE_BOUNDARY": "", "CARGO_TARGET_DIR": str(custom_target)},
                clear=False,
            ):
                from_target_dir = python_trust.SubprocessPrimitiveBoundary(cwd=root)
                self.assertEqual([str(custom_bin)], from_target_dir._command)

            with mock.patch.dict(
                os.environ,
                {"PQVCS_PRIMITIVE_BOUNDARY": "/custom/boundary --flag", "CARGO_TARGET_DIR": str(custom_target)},
                clear=False,
            ):
                overridden = python_trust.SubprocessPrimitiveBoundary(cwd=root)
                self.assertEqual(["/custom/boundary", "--flag"], overridden._command)

            win_target = root / "win-target"
            win_bin = win_target / "debug" / "examples" / "aws_lc_primitive_boundary.exe"
            win_bin.parent.mkdir(parents=True)
            win_bin.write_bytes(b"MZ")
            win_bin.chmod(win_bin.stat().st_mode | stat.S_IXUSR)
            with (
                mock.patch.object(python_trust.os, "name", "nt"),
                mock.patch.dict(
                    os.environ,
                    {"PQVCS_PRIMITIVE_BOUNDARY": "", "CARGO_TARGET_DIR": str(win_target)},
                    clear=False,
                ),
            ):
                win_resolved = python_trust.SubprocessPrimitiveBoundary(cwd=root)
                self.assertEqual([str(win_bin)], win_resolved._command)


@unittest.skipUnless(os.environ.get("PQVCS_RUN_AWS_LC_INTEGRATION", "1") != "0", "AWS-LC integration disabled")
class AwsLcBoundaryIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.boundary = python_trust.SubprocessPrimitiveBoundary()
        cls.boundary._start()

    @classmethod
    def tearDownClass(cls):
        cls.boundary.close()

    def test_agreement_is_exact_pinned_aws_lc_boundary(self):
        agreement = self.boundary.agreement()
        self.assertEqual([], agreement.missing_reasons())
        self.assertEqual("aws-lc-rs", agreement.provider)
        self.assertEqual("1.19.0", agreement.provider_version)
        self.assertEqual("0.47.0", agreement.sys_version)
        self.assertIn("sha384", agreement.digests)

    def test_boundary_digest_matches_independent_sha384_oracle(self):
        self.assertEqual(hashlib.sha384(b"oracle").digest(), self.boundary.digest("sha384", b"oracle"))

    def test_strict_generation_sign_verify_positive_and_signature_mutant(self):
        generated = self.boundary.generate_ephemeral_key("strict")
        key_id = generated["keyid"]
        typed = generated["typedkey"]
        components = python_trust.component_key_ids(self.boundary, python_trust.parse_typed_public_key(typed))
        payload, _offsets = strict_witness_payload(components[0])
        signed = self.boundary.sign_ephemeral(key_id, payload)
        report = python_trust.TrustVerifier(self.boundary).verify_signed_payload(
            payload, signed["alg"], signed["signature"], typed
        )
        self.assertEqual(python_trust.STATUS_VERIFIED, report.status, report.plain())

        mutant_sig = bytearray(signed["signature"])
        mutant_sig[-1] ^= 1
        mutant = python_trust.TrustVerifier(self.boundary).verify_signed_payload(
            payload, signed["alg"], bytes(mutant_sig), typed
        )
        self.assertEqual(python_trust.STATUS_INVALID, mutant.status)
        self.assertEqual("fail", mutant.check("signature").outcome)  # type: ignore[union-attr]

    def test_composite_generation_sign_verify_positive(self):
        generated = self.boundary.generate_ephemeral_key("composite")
        key_id = generated["keyid"]
        typed = generated["typedkey"]
        parsed = python_trust.parse_typed_public_key(typed)
        components = python_trust.component_key_ids(self.boundary, parsed)
        self.assertEqual(2, len(components))
        header = sh_default((components[0], components[1]), generated["alg"])
        payload = checkpoint_payload(header, profile=python_reader.PROFILE_DEFAULT_ID)
        signed = self.boundary.sign_ephemeral(key_id, payload)
        report = python_trust.TrustVerifier(self.boundary).verify_signed_payload(
            payload, signed["alg"], signed["signature"], typed, expected_type="checkpoint/v2"
        )
        self.assertEqual(python_trust.STATUS_VERIFIED, report.status, report.plain())

    def test_hss_certificate_fixture_positive_and_mutants(self):
        fixture = self.boundary.hss_fixture()
        root_typed = python_trust.typed_public_key(python_trust.ALG_HSS, fixture["publickey"])
        root_id = python_trust.key_id_for_typed_key(self.boundary, root_typed)
        q = fixture["signature"][4:8]
        package = cert_package(fixture["payload"], python_trust.ALG_HSS, q, fixture["signature"])
        verifier = python_trust.TrustVerifier(self.boundary)
        report = verifier.verify_certificate_package(package, {root_id: root_typed})
        self.assertEqual(python_trust.STATUS_VERIFIED, report.status, report.plain())
        self.assertEqual(hashlib.sha384(fixture["payload"]).digest(), report.payload_id)

        mutant_sig = bytearray(fixture["signature"])
        mutant_sig[-1] ^= 1
        mutant_package = cert_package(fixture["payload"], python_trust.ALG_HSS, q, bytes(mutant_sig))
        mutant = verifier.verify_certificate_package(mutant_package, {root_id: root_typed})
        self.assertEqual(python_trust.STATUS_INVALID, mutant.status)

        missing = verifier.verify_certificate_package(package, {})
        self.assertEqual(python_trust.STATUS_UNVERIFIED, missing.status)

    def test_full_checkpoint_certificate_chain_positive_and_chain_mutants(self):
        verifier = python_trust.TrustVerifier(self.boundary)
        root = self.boundary.generate_ephemeral_key("composite")
        log = self.boundary.generate_ephemeral_key("strict")
        root_typed = root["typedkey"]
        log_typed = log["typedkey"]
        root_id = python_trust.key_id_for_typed_key(self.boundary, root_typed)
        log_id = python_trust.key_id_for_typed_key(self.boundary, log_typed)

        cert = certificate_payload(root_id, log_id, log_typed, root_profile=python_reader.PROFILE_DEFAULT_ID)
        digest_input = python_trust.rootdigest_v2(1, cert)
        root_message = self.boundary.digest("sha384", digest_input)
        root_signed = self.boundary.sign_ephemeral(root["keyid"], root_message)
        package = cert_package(cert, root_signed["alg"], b"", root_signed["signature"])
        cert_report = verifier.verify_certificate_package(package, {root_id: root_typed})
        self.assertEqual(python_trust.STATUS_VERIFIED, cert_report.status, cert_report.plain())

        cert_id = self.boundary.digest("sha384", cert)
        log_components = python_trust.component_key_ids(self.boundary, python_trust.parse_typed_public_key(log_typed))
        checkpoint = checkpoint_payload(sh_strict(log_components[0]), cert_id=cert_id)
        checkpoint_signed = self.boundary.sign_ephemeral(log["keyid"], checkpoint)
        report = verifier.verify_checkpoint(
            checkpoint,
            checkpoint_signed["alg"],
            checkpoint_signed["signature"],
            package,
            {root_id: root_typed},
        )
        self.assertEqual(python_trust.STATUS_VERIFIED, report.status, report.plain())
        self.assertEqual("pass", report.check("certificate").outcome)  # type: ignore[union-attr]
        self.assertEqual("pass", report.check("signature").outcome)  # type: ignore[union-attr]

        bad_sig = bytearray(checkpoint_signed["signature"])
        bad_sig[-1] ^= 1
        bad_sig_report = verifier.verify_checkpoint(
            checkpoint,
            checkpoint_signed["alg"],
            bytes(bad_sig),
            package,
            {root_id: root_typed},
        )
        self.assertEqual(python_trust.STATUS_INVALID, bad_sig_report.status)

        out_of_scope = checkpoint_payload(sh_strict(log_components[0]), cert_id=cert_id, kind=4)
        out_of_scope_signed = self.boundary.sign_ephemeral(log["keyid"], out_of_scope)
        scope_report = verifier.verify_checkpoint(
            out_of_scope,
            out_of_scope_signed["alg"],
            out_of_scope_signed["signature"],
            package,
            {root_id: root_typed},
        )
        self.assertEqual(python_trust.STATUS_INVALID, scope_report.status)
        self.assertEqual("certificate-scope", scope_report.checks[0].name)
        self.assertIn("kind is outside certificate kind mask", scope_report.checks[0].detail)

        bad_cert_ref = bytearray(checkpoint)
        cert_pos = checkpoint.find(cert_id)
        self.assertGreaterEqual(cert_pos, 0)
        bad_cert_ref[cert_pos] ^= 1
        bad_checkpoint = bytes(bad_cert_ref)
        resigned = self.boundary.sign_ephemeral(log["keyid"], bad_checkpoint)
        bad_chain = verifier.verify_checkpoint(
            bad_checkpoint,
            resigned["alg"],
            resigned["signature"],
            package,
            {root_id: root_typed},
        )
        self.assertEqual(python_trust.STATUS_INVALID, bad_chain.status)
        self.assertEqual("certificate-binding", bad_chain.checks[0].name)

        missing_root = verifier.verify_checkpoint(
            checkpoint,
            checkpoint_signed["alg"],
            checkpoint_signed["signature"],
            package,
            {},
        )
        self.assertEqual(python_trust.STATUS_UNVERIFIED, missing_root.status)


if __name__ == "__main__":
    unittest.main()
