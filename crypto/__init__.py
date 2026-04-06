"""Primitivas criptograficas da aplicacao SecureLink.

Este pacote expoe apenas interfaces de alto nivel e mantem chaves privadas
encapsuladas dentro dos modulos de criptografia.
"""

from .chacha20 import decrypt_message, encrypt_message
from .ecdh import ECDHSession
from .kdf import derive_session_key

__all__ = ["ECDHSession", "derive_session_key", "encrypt_message", "decrypt_message"]