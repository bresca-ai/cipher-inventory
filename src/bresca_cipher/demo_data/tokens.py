"""Synthetic issuer integration. The scanner reads this file as text."""
import jwt


def issue(claims, signer):
    return jwt.encode(claims, signer, algorithm="RS256")
