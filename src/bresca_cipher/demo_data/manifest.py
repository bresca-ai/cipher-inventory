"""Synthetic compatibility field from an old manifest format."""
from hashlib import sha1


def legacy_id(blob):
    return sha1(blob).hexdigest()
