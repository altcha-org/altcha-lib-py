import base64
import datetime
import hashlib
import hmac
import json
import time
import unittest
from collections.abc import Callable

from altcha.altcha import (
    ChallengeOptions,
    Payload,
    create_challenge,
    extract_params,
    hash_algorithm,
    hash_hex,
    hmac_hex,
    solve_challenge,
    verify_server_signature,
    verify_solution,
)


class TestALTCHA(unittest.TestCase):
    def setUp(self):
        self.hmac_key = "test-key"

    def test_create_challenge(self):
        options = ChallengeOptions(
            algorithm="SHA-256",
            max_number=1000,
            salt_length=16,
            hmac_key=self.hmac_key,
            salt="somesalt",
            number=123,
        )
        challenge = create_challenge(options)
        self.assertIsNotNone(challenge)
        self.assertEqual(challenge.algorithm, "SHA-256")

    def test_verify_solution_success(self):
        options = ChallengeOptions(
            algorithm="SHA-256",
            max_number=1000,
            salt_length=16,
            hmac_key=self.hmac_key,
            salt="somesalt",
            number=123,
        )
        challenge = create_challenge(options)
        payload = Payload(
            algorithm="SHA-256",
            challenge=challenge.challenge,
            number=123,
            salt="somesalt",
            signature=challenge.signature,
        )
        payload_encoded = base64.b64encode(
            json.dumps(payload.__dict__).encode()
        ).decode()
        result, _ = verify_solution(payload_encoded, self.hmac_key, check_expires=False)
        self.assertTrue(result)

    def test_verify_solution_bytes_hmac_key(self):
        # Non-UTF-8 binary key must be accepted (issue #20)
        key = bytes(range(256))
        options = ChallengeOptions(
            algorithm="SHA-256",
            max_number=1000,
            salt_length=16,
            hmac_key=key,
            salt="somesalt",
            number=123,
        )
        challenge = create_challenge(options)
        payload = Payload(
            algorithm="SHA-256",
            challenge=challenge.challenge,
            number=123,
            salt="somesalt",
            signature=challenge.signature,
        )
        payload_encoded = base64.b64encode(
            json.dumps(payload.__dict__).encode()
        ).decode()
        result, _ = verify_solution(payload_encoded, key, check_expires=False)
        self.assertTrue(result)

    def test_verify_solution_failure(self):
        options = ChallengeOptions(
            algorithm="SHA-256",
            max_number=1000,
            salt_length=16,
            hmac_key=self.hmac_key,
            salt="somesalt",
            number=123,
        )
        challenge = create_challenge(options)
        payload = Payload(
            algorithm="SHA-256",
            challenge=challenge.challenge,
            number=123,
            salt="somesalt",
            signature="wrong-signature",
        )
        payload_encoded = base64.b64encode(
            json.dumps(payload.__dict__).encode()
        ).decode()
        result, _ = verify_solution(payload_encoded, self.hmac_key, check_expires=False)
        self.assertFalse(result)

    # Test for number=0
    def test_verify_solution_zero(self):
        options = ChallengeOptions(
            algorithm="SHA-256",
            max_number=10,
            salt_length=16,
            hmac_key=self.hmac_key,
            salt="somesalt",
            number=0,
        )
        challenge = create_challenge(options)
        payload = Payload(
            algorithm="SHA-256",
            challenge=challenge.challenge,
            number=0,
            salt="somesalt",
            signature=challenge.signature,
        )
        payload_encoded = base64.b64encode(
            json.dumps(payload.__dict__).encode()
        ).decode()
        result, _ = verify_solution(payload_encoded, self.hmac_key, check_expires=False)
        self.assertTrue(result)

    # Test for number being inclusive with max_number
    def test_verify_solution_max_number(self):
        options = ChallengeOptions(
            algorithm="SHA-256",
            max_number=10,
            salt_length=16,
            hmac_key=self.hmac_key,
            salt="somesalt",
            number=10,
        )
        challenge = create_challenge(options)
        payload = Payload(
            algorithm="SHA-256",
            challenge=challenge.challenge,
            number=10,
            salt="somesalt",
            signature=challenge.signature,
        )
        payload_encoded = base64.b64encode(
            json.dumps(payload.__dict__).encode()
        ).decode()
        result, _ = verify_solution(payload_encoded, self.hmac_key, check_expires=False)
        self.assertTrue(result)

    def test_verify_solution_expires_utc(self):
        options = ChallengeOptions(
            algorithm="SHA-256",
            max_number=1000,
            salt_length=16,
            hmac_key=self.hmac_key,
            salt="somesalt",
            number=123,
            expires=datetime.datetime.now(datetime.timezone.utc),
        )
        challenge = create_challenge(options)
        payload = Payload(
            algorithm="SHA-256",
            challenge=challenge.challenge,
            number=123,
            salt=challenge.salt,
            signature=challenge.signature,
        )
        payload_encoded = base64.b64encode(
            json.dumps(payload.__dict__).encode()
        ).decode()
        result, _ = verify_solution(payload_encoded, self.hmac_key, check_expires=True)
        self.assertFalse(result)

    def test_verify_solution_not_expired(self):
        options = ChallengeOptions(
            algorithm="SHA-256",
            max_number=1000,
            salt_length=16,
            hmac_key=self.hmac_key,
            salt="somesalt",
            number=123,
            expires=datetime.datetime.now().astimezone()
            + datetime.timedelta(minutes=1),
        )
        challenge = create_challenge(options)
        payload = Payload(
            algorithm="SHA-256",
            challenge=challenge.challenge,
            number=123,
            salt=challenge.salt,
            signature=challenge.signature,
        )
        payload_encoded = base64.b64encode(
            json.dumps(payload.__dict__).encode()
        ).decode()
        result, _ = verify_solution(payload_encoded, self.hmac_key, check_expires=True)
        self.assertTrue(result)

    def test_verify_solution_expired(self):
        options = ChallengeOptions(
            algorithm="SHA-256",
            max_number=1000,
            salt_length=16,
            hmac_key=self.hmac_key,
            salt="somesalt",
            number=123,
            expires=datetime.datetime.now().astimezone()
            - datetime.timedelta(minutes=1),
        )
        challenge = create_challenge(options)
        payload = Payload(
            algorithm="SHA-256",
            challenge=challenge.challenge,
            number=123,
            salt=challenge.salt,
            signature=challenge.signature,
        )
        payload_encoded = base64.b64encode(
            json.dumps(payload.__dict__).encode()
        ).decode()
        result, _ = verify_solution(payload_encoded, self.hmac_key, check_expires=True)
        self.assertFalse(result)

    def test_verify_solution_malformed_expiry(self):
        options = ChallengeOptions(
            algorithm="SHA-256",
            max_number=1000,
            salt_length=16,
            hmac_key=self.hmac_key,
            salt="somesalt",
            number=123,
            expires=datetime.datetime.now().astimezone()
            + datetime.timedelta(minutes=1),
        )
        challenge = create_challenge(options)
        payload = Payload(
            algorithm="SHA-256",
            challenge=challenge.challenge,
            number=123,
            salt="somesalt?expires=foobar",
            signature=challenge.signature,
        )
        payload_encoded = base64.b64encode(
            json.dumps(payload.__dict__).encode()
        ).decode()
        result, _ = verify_solution(payload_encoded, self.hmac_key, check_expires=True)
        self.assertFalse(result)

    def test_verify_solution_salt_splicing(self):
        options = ChallengeOptions(
            algorithm="SHA-256",
            max_number=1000,
            salt_length=16,
            hmac_key=self.hmac_key,
            expires=datetime.datetime.now().astimezone()
            + datetime.timedelta(minutes=1),
            number=123,
        )
        challenge = create_challenge(options)
        payload = Payload(
            algorithm="SHA-256",
            challenge=challenge.challenge,
            number=23,
            salt=challenge.salt + "1",
            signature=challenge.signature,
        )
        payload_encoded = base64.b64encode(
            json.dumps(payload.__dict__).encode()
        ).decode()
        result, _ = verify_solution(payload_encoded, self.hmac_key, check_expires=False)
        self.assertFalse(result)

    def _expired_payload_with_salt(
        self, salt_for: Callable[[str, str], str]
    ) -> Payload:
        options = ChallengeOptions(
            algorithm="SHA-256",
            max_number=1000,
            hmac_key=self.hmac_key,
            expires=datetime.datetime.now(datetime.timezone.utc)
            - datetime.timedelta(minutes=1),
            number=123,
        )
        challenge = create_challenge(options)
        base, query = challenge.salt.split("?", 1)
        original = query.split("expires=")[1].rstrip("&")
        return Payload(
            algorithm="SHA-256",
            challenge=challenge.challenge,
            number=123,
            salt=salt_for(base, original),
            signature=challenge.signature,
        )

    def test_verify_solution_duplicate_expires_rejected(self):
        future = str(int(time.time()) + 3600)
        payload = self._expired_payload_with_salt(
            lambda base, orig: f"{base}?expires={future}&expires={orig}&"
        )
        result, _ = verify_solution(payload, self.hmac_key, check_expires=True)
        self.assertFalse(result)

    def test_verify_solution_reencoded_salt_rejected(self):
        # A percent-encoded variant of the issued salt must not verify.
        payload = self._expired_payload_with_salt(
            lambda base, orig: f"{base}?expires=%{ord(orig[0]):02X}{orig[1:]}&"
        )
        result, _ = verify_solution(payload, self.hmac_key, check_expires=False)
        self.assertFalse(result)

    def _salt_tail_in_number(self, challenge, number: int, cut_at: str) -> dict:
        # Moves the tail of the signed salt, starting at "&<cut_at>", into a str
        # number; the verifier re-adds the "&" so the hashed bytes are unchanged.
        body = challenge.salt[:-1]
        cut = body.index(f"&{cut_at}=")
        return {
            "algorithm": challenge.algorithm,
            "challenge": challenge.challenge,
            "number": f"{body[cut + 1 :]}&{number}",
            "salt": body[:cut],
            "signature": challenge.signature,
        }

    def test_verify_solution_expires_moved_into_number_rejected(self):
        challenge = create_challenge(
            ChallengeOptions(
                hmac_key=self.hmac_key,
                salt="abcd?x=1",
                expires=datetime.datetime.now(datetime.timezone.utc)
                - datetime.timedelta(minutes=5),
                params={"user": "alice"},
                number=4242,
            )
        )
        payload = self._salt_tail_in_number(challenge, 4242, "expires")
        self.assertNotIn("expires", extract_params(payload))
        self.assertEqual(
            verify_solution(payload, self.hmac_key), (False, "Invalid number")
        )
        payload_encoded = base64.b64encode(json.dumps(payload).encode()).decode()
        self.assertEqual(
            verify_solution(payload_encoded, self.hmac_key),
            (False, "Invalid number"),
        )

    def test_verify_solution_params_moved_into_number_rejected(self):
        challenge = create_challenge(
            ChallengeOptions(
                hmac_key=self.hmac_key,
                expires=datetime.datetime.now(datetime.timezone.utc)
                + datetime.timedelta(minutes=5),
                params={"user": "alice", "scope": "admin-only"},
                number=7,
            )
        )
        payload = self._salt_tail_in_number(challenge, 7, "user")
        self.assertEqual(list(extract_params(payload)), ["expires"])
        self.assertEqual(
            verify_solution(payload, self.hmac_key), (False, "Invalid number")
        )

    def test_create_challenge_rejects_non_int_number(self):
        for number in ("expires=1&4242", True, 1.0):
            with self.subTest(number=number), self.assertRaises(TypeError):
                create_challenge(
                    ChallengeOptions(hmac_key=self.hmac_key, number=number)  # type: ignore[arg-type]
                )

    def test_valid_signature(self):
        expire_time = int(time.time()) + 600  # 10 minutes from now
        verification_data = (
            f"expire={expire_time}&fields=field1,field2&reasons=reason1,reason2"
            f"&score=3&time={int(time.time())}&verified=true"
            f"&location.countryCode=US"
        )
        hash_obj = hash_algorithm("SHA-256")
        hash_obj.update(verification_data.encode())
        expected_signature = hmac_hex("SHA-256", hash_obj.digest(), self.hmac_key)

        payload = {
            "algorithm": "SHA-256",
            "verificationData": verification_data,
            "signature": expected_signature,
            "verified": True,
        }
        payload_encoded = base64.b64encode(json.dumps(payload).encode()).decode()

        is_valid, data, error = verify_server_signature(payload_encoded, self.hmac_key)

        self.assertIsNone(error)
        self.assertTrue(is_valid)
        assert data is not None
        self.assertGreater(int(data.expire), 0)
        self.assertGreater(len(data.fields), 0)
        self.assertGreater(len(data.reasons), 0)
        self.assertGreater(int(data.score), 0)
        self.assertGreater(int(data.time), 0)
        self.assertTrue(data.verified)
        self.assertEqual(getattr(data, "location.countryCode"), "US")

    def test_invalid_signature(self):
        expire_time = int(time.time()) + 600
        verification_data = (
            f"expire={expire_time}&fields=field1,field2&reasons=reason1,reason2"
            f"&score=3&time={int(time.time())}&verified=true"
        )
        payload = {
            "algorithm": "SHA-256",
            "verificationData": verification_data,
            "signature": "invalidSignature",
            "verified": True,
        }
        payload_encoded = base64.b64encode(json.dumps(payload).encode()).decode()

        is_valid, _, error = verify_server_signature(payload_encoded, self.hmac_key)

        self.assertIsNone(error)
        self.assertFalse(is_valid)

    def test_rejects_signed_not_verified(self):
        # A validly signed rejection must not pass once the client sets the unsigned
        # outer `verified` field to True.
        expire_time = int(time.time()) + 600
        for verified_param in (
            "&verified=false",
            "&verified=0",
            "&verified=no",
            "&verified=",
            "",
        ):
            with self.subTest(verified_param=verified_param):
                verification_data = (
                    f"classification=BAD&expire={expire_time}{verified_param}"
                )
                hash_obj = hash_algorithm("SHA-256")
                hash_obj.update(verification_data.encode())
                signature = hmac_hex("SHA-256", hash_obj.digest(), self.hmac_key)
                payload = {
                    "algorithm": "SHA-256",
                    "verificationData": verification_data,
                    "signature": signature,
                    "verified": True,
                }
                payload_encoded = base64.b64encode(
                    json.dumps(payload).encode()
                ).decode()

                is_valid, data, error = verify_server_signature(
                    payload_encoded, self.hmac_key
                )

                self.assertIsNone(error)
                self.assertFalse(is_valid)
                self.assertIsNone(data)

    def test_non_string_signature(self):
        expire_time = int(time.time()) + 600
        payload = {
            "algorithm": "SHA-256",
            "verificationData": f"expire={expire_time}&verified=true",
            "signature": 123,
            "verified": True,
        }
        payload_encoded = base64.b64encode(json.dumps(payload).encode()).decode()

        is_valid, _, error = verify_server_signature(payload_encoded, self.hmac_key)

        self.assertIsNone(error)
        self.assertFalse(is_valid)

    def test_expired_payload(self):
        expire_time = int(time.time()) - 600  # 10 minutes ago
        verification_data = (
            f"expire={expire_time}&fields=field1,field2&reasons=reason1,reason2"
            f"&score=3&time={int(time.time())}&verified=true"
        )
        hash_obj = hash_algorithm("SHA-256")
        hash_obj.update(verification_data.encode())
        expected_signature = hmac_hex("SHA-256", hash_obj.digest(), self.hmac_key)

        payload = {
            "algorithm": "SHA-256",
            "verificationData": verification_data,
            "signature": expected_signature,
            "verified": True,
        }
        payload_encoded = base64.b64encode(json.dumps(payload).encode()).decode()

        is_valid, _, error = verify_server_signature(payload_encoded, self.hmac_key)

        self.assertIsNotNone(error)
        self.assertFalse(is_valid)

    def test_solve_challenge(self):
        start = 0
        options = ChallengeOptions(
            algorithm="SHA-256",
            max_number=1000,
            salt_length=16,
            hmac_key=self.hmac_key,
            salt="somesalt",
            number=123,
        )
        challenge = create_challenge(options)

        solution = solve_challenge(
            challenge.challenge,
            challenge.salt,
            challenge.algorithm,
            1000,
            start,
        )

        assert solution is not None
        self.assertEqual(
            challenge.challenge,
            hash_hex(
                challenge.algorithm, (challenge.salt + str(solution.number)).encode()
            ),
        )

    def test_solve_challenge_solution(self):
        # Create a challenge
        options = ChallengeOptions(
            algorithm="SHA-256", number=100, hmac_key=self.hmac_key
        )

        challenge = create_challenge(options)

        solution = solve_challenge(
            challenge.challenge,
            challenge.salt,
            challenge.algorithm,
            challenge.max_number,
            0,
        )

        # Verify the solution
        assert solution is not None
        self.assertEqual(solution.number, 100, "Solution be 100")

    def test_hash_hex(self):
        result = hash_hex("SHA-256", b"testdata")
        self.assertEqual(result, hashlib.sha256(b"testdata").hexdigest())

    def test_hmac_hex(self):
        result = hmac_hex("SHA-256", b"testdata", self.hmac_key)
        expected = hmac.new(
            self.hmac_key.encode(), b"testdata", hashlib.sha256
        ).hexdigest()
        self.assertEqual(result, expected)


if __name__ == "__main__":
    unittest.main()
