"""Cifragem autenticada com ChaCha20-Poly1305 (hazmat).

Nonce e gerado com CSPRNG do sistema operacional.
"""

from __future__ import annotations

import os
from typing import Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305


class EncryptionError(Exception):
    """Falha durante operacao de cifragem AEAD."""


class DecryptionError(Exception):
    """Falha durante operacao de decifragem AEAD."""


class IntegrityError(DecryptionError):
    """Falha de integridade/autenticidade (tag invalida)."""


def encrypt_message(key: bytes, plaintext: bytes, aad: bytes | None = None) -> Tuple[bytes, bytes]:
    """Cifra mensagem com AEAD e retorna (nonce, ciphertext)."""
    if len(key) != 32:
        raise EncryptionError("Chave ChaCha20-Poly1305 deve ter 32 bytes.")

    try:
        nonce = os.urandom(12)
        cipher = ChaCha20Poly1305(key)
        ciphertext = cipher.encrypt(nonce, plaintext, aad)
        return nonce, ciphertext
    except Exception as exc:
        raise EncryptionError("Falha ao cifrar mensagem com ChaCha20-Poly1305.") from exc


def decrypt_message(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes | None = None) -> bytes:
    """Decifra mensagem AEAD e valida integridade/autenticidade."""
    if len(key) != 32:
        raise DecryptionError("Chave ChaCha20-Poly1305 deve ter 32 bytes.")
    if len(nonce) != 12:
        raise DecryptionError("Nonce ChaCha20-Poly1305 deve ter 12 bytes.")

    try:
        cipher = ChaCha20Poly1305(key)
        return cipher.decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise IntegrityError("Tag de autenticacao invalida: mensagem alterada ou chave incorreta.") from exc
    except Exception as exc:
        raise DecryptionError("Falha ao decifrar mensagem com ChaCha20-Poly1305.") from exc