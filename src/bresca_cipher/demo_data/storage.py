"""Synthetic key-management integration."""
from cryptography.hazmat.primitives import keywrap


def protect_data_key(wrapping_key, data_key):
    return keywrap.aes_key_wrap(wrapping_key, data_key)
