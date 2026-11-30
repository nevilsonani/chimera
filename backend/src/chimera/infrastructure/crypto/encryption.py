"""Envelope encryption for target credentials and token signing.

Target API keys are the most sensitive data Chimera stores. They are encrypted
with **envelope encryption**: a fresh 256-bit data key per secret, used once
with AES-GCM, then itself wrapped by a root key derived from the configured
master key. This is the shape a real KMS deployment takes, so swapping the
in-process ``LocalKeyProvider`` for a cloud KMS later is a one-class change and
nothing above this module moves.

Why envelope rather than encrypting directly with the master key:

* per-secret data keys mean a single leaked ciphertext does not compromise the
  others and key rotation does not require re-reading every row;
* AES-GCM gives authenticated encryption, so tampering with a stored ciphertext
  fails loudly on decrypt instead of yielding attacker-chosen plaintext;
* the master key never touches user data directly -- it only ever wraps 32-byte
  data keys.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
from dataclasses import dataclass
from typing import Protocol

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from chimera.core.errors import DataIntegrityError

_VERSION = b"\x01"
_NONCE_BYTES = 12
_DATA_KEY_BYTES = 32


class KeyProvider(Protocol):
    def wrap(self, data_key: bytes) -> bytes: ...
    def unwrap(self, wrapped: bytes) -> bytes: ...
    @property
    def key_id(self) -> str: ...


class LocalKeyProvider:
    """Derives a root wrapping key from the master secret via HKDF-SHA256.

    Stand-in for a KMS. ``key_id`` is a non-secret fingerprint of the master
    key so ciphertexts can record which key wrapped them, enabling rotation.
    """

    def __init__(self, master_key: str) -> None:
        if not master_key or len(master_key) < 16:
            raise ValueError("master key must be at least 16 characters")
        self._root = self._hkdf(master_key.encode("utf-8"), b"chimera-root-wrap-v1", _DATA_KEY_BYTES)
        self._key_id = "local:" + hashlib.sha256(self._root).hexdigest()[:12]

    @staticmethod
    def _hkdf(ikm: bytes, info: bytes, length: int) -> bytes:
        prk = hmac.new(b"chimera-hkdf-salt", ikm, hashlib.sha256).digest()
        okm = b""
        block = b""
        counter = 1
        while len(okm) < length:
            block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
            okm += block
            counter += 1
        return okm[:length]

    @property
    def key_id(self) -> str:
        return self._key_id

    def wrap(self, data_key: bytes) -> bytes:
        aes = AESGCM(self._root)
        nonce = os.urandom(_NONCE_BYTES)
        return nonce + aes.encrypt(nonce, data_key, b"chimera-wrap")

    def unwrap(self, wrapped: bytes) -> bytes:
        nonce, ciphertext = wrapped[:_NONCE_BYTES], wrapped[_NONCE_BYTES:]
        aes = AESGCM(self._root)
        try:
            return aes.decrypt(nonce, ciphertext, b"chimera-wrap")
        except InvalidTag as exc:
            raise DataIntegrityError("wrapped data key failed authentication") from exc


@dataclass(frozen=True, slots=True)
class Ciphertext:
    """Self-describing envelope: everything needed to decrypt except the key."""

    key_id: str
    wrapped_data_key: bytes
    nonce: bytes
    ciphertext: bytes

    def serialise(self) -> str:
        parts = [
            _VERSION,
            self.key_id.encode("utf-8"),
            self.wrapped_data_key,
            self.nonce,
            self.ciphertext,
        ]
        encoded = b"\x1f".join(base64.b64encode(part) for part in parts)
        return encoded.decode("ascii")

    @classmethod
    def deserialise(cls, blob: str) -> "Ciphertext":
        try:
            raw = [base64.b64decode(part) for part in blob.encode("ascii").split(b"\x1f")]
        except (ValueError, UnicodeEncodeError) as exc:
            raise DataIntegrityError("ciphertext envelope is malformed") from exc
        if len(raw) != 5 or raw[0] != _VERSION:
            raise DataIntegrityError("unsupported ciphertext envelope version")
        return cls(
            key_id=raw[1].decode("utf-8"),
            wrapped_data_key=raw[2],
            nonce=raw[3],
            ciphertext=raw[4],
        )


class CredentialCipher:
    def __init__(self, provider: KeyProvider) -> None:
        self._provider = provider

    def encrypt(self, plaintext: str, *, associated: str = "") -> str:
        data_key = os.urandom(_DATA_KEY_BYTES)
        aes = AESGCM(data_key)
        nonce = os.urandom(_NONCE_BYTES)
        ciphertext = aes.encrypt(nonce, plaintext.encode("utf-8"), associated.encode("utf-8"))
        envelope = Ciphertext(
            key_id=self._provider.key_id,
            wrapped_data_key=self._provider.wrap(data_key),
            nonce=nonce,
            ciphertext=ciphertext,
        )
        return envelope.serialise()

    def decrypt(self, blob: str, *, associated: str = "") -> str:
        envelope = Ciphertext.deserialise(blob)
        data_key = self._provider.unwrap(envelope.wrapped_data_key)
        aes = AESGCM(data_key)
        try:
            plaintext = aes.decrypt(envelope.nonce, envelope.ciphertext, associated.encode("utf-8"))
        except InvalidTag as exc:
            raise DataIntegrityError("credential ciphertext failed authentication") from exc
        return plaintext.decode("utf-8")


def build_cipher(master_key: str) -> CredentialCipher:
    return CredentialCipher(LocalKeyProvider(master_key))
