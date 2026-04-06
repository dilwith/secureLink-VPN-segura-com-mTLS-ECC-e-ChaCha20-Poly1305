"""Derivacao de chaves simetricas com HKDF-SHA256 (hazmat)."""

from __future__ import annotations

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class KDFError(Exception):
    """Erro de seguranca na derivacao de chaves."""


def derive_session_key(shared_secret: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """Deriva chave de sessao autenticada a partir de um segredo ECDH.

    Args:
        shared_secret: segredo compartilhado de ECDH.
        salt: valor aleatorio por sessao.
        info: contexto da aplicacao/protocolo.
        length: tamanho da chave resultante.

    Returns:
        Chave simetrica derivada.
    """
    if not shared_secret:
        raise KDFError("Segredo compartilhado vazio.")
    if not salt:
        raise KDFError("Salt vazio.")
    if length not in (16, 24, 32):
        raise KDFError("Tamanho de chave invalido para uso geral com AEAD.")

    try:
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=length,
            salt=salt,
            info=info,
        )
        return hkdf.derive(shared_secret)
    except Exception as exc:
        raise KDFError("Falha na derivacao de chave com HKDF-SHA256.") from exc