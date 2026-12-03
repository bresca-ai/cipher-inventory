"""Local synthetic verification of key rotation and rollback compatibility."""
from datetime import datetime, timedelta, timezone
import os
import unittest

import jwt
from cryptography.hazmat.primitives import keywrap
from cryptography.hazmat.primitives.asymmetric import rsa


class CompatibilityRehearsal(unittest.TestCase):
    def test_signing_key_overlap_and_retirement(self):
        old = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        new = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        claims = {"sub": "synthetic", "aud": "demo", "iss": "demo-issuer",
                  "exp": datetime.now(timezone.utc) + timedelta(minutes=5)}
        old_token = jwt.encode(claims, old, algorithm="RS256", headers={"kid": "previous"})
        new_token = jwt.encode(claims, new, algorithm="RS256", headers={"kid": "current"})
        keys = {"previous": old.public_key(), "current": new.public_key()}

        def verify(token):
            # A local, preconfigured key map. The header only selects its member.
            kid = jwt.get_unverified_header(token)["kid"]
            return jwt.decode(token, keys[kid], algorithms=["RS256"], audience="demo",
                              issuer="demo-issuer", options={"require": ["exp", "sub"]})

        for token in (old_token, new_token):
            self.assertEqual(verify(token)["sub"], "synthetic")
        with self.assertRaises(jwt.InvalidSignatureError):
            verify(jwt.encode(claims, old, algorithm="RS256", headers={"kid": "current"}))
        del keys["previous"]
        with self.assertRaises(KeyError):
            verify(old_token)
        self.assertEqual(verify(new_token)["sub"], "synthetic")

    def test_wrapping_key_rotation_and_restore(self):
        # Ephemeral synthetic material; both wrapping-key versions remain
        # available until a rehearsed restore succeeds on archived records.
        previous, current, data_key = (os.urandom(32) for _ in range(3))
        archived = keywrap.aes_key_wrap(previous, data_key)
        recovered = keywrap.aes_key_unwrap(previous, archived)
        rewritten = keywrap.aes_key_wrap(current, recovered)

        self.assertEqual(keywrap.aes_key_unwrap(current, rewritten), data_key)
        self.assertEqual(keywrap.aes_key_unwrap(previous, archived), data_key)
        with self.assertRaises(keywrap.InvalidUnwrap):
            keywrap.aes_key_unwrap(current, archived)


if __name__ == "__main__":
    unittest.main(verbosity=2)
