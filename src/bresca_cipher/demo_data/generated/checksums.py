# Code generated for a synthetic test vector. DO NOT EDIT.
import hashlib


def expected_id(record):
    return hashlib.md5(record, usedforsecurity=False).hexdigest()
