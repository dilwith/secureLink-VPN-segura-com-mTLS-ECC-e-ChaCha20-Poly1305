"""Troca de chaves ECDH usando apenas a camada hazmat do cryptography.

Suporta curvas P-256 (SECP256R1) e X25519.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, Union

from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519

Algorithm = Literal["p256", "x25519"]


class ECDHError(Exception):
    """Erro de seguranca em operacoes ECDH."""


PrivateKeyType = Union[ec.EllipticCurvePrivateKey, x25519.X25519PrivateKey]
PublicKeyType = Union[ec.EllipticCurvePublicKey, x25519.X25519PublicKey]


@dataclass
class ECDHSession:
    """Mantem estado de uma sessao ECDH sem expor chave privada."""

    algorithm: Algorithm = "x25519"

    def __post_init__(self) -> None:
        if self.algorithm not in ("p256", "x25519"):
            raise ValueError("Algoritmo invalido. Use 'p256' ou 'x25519'.")
        self._private_key: PrivateKeyType = self._generate_private_key(self.algorithm)

    @staticmethod
    def _generate_private_key(algorithm: Algorithm) -> PrivateKeyType:
        if algorithm == "p256":
            return ec.generate_private_key(ec.SECP256R1())
        return x25519.X25519PrivateKey.generate()

    def public_key_bytes(self) -> bytes:
        """Retorna a chave publica serializada em formato DER."""
        public_key = self._private_key.public_key()

        if self.algorithm == "p256":
            return public_key.public_bytes(
                encoding=serialization.Encoding.DER,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )

        return public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    def _load_peer_public_key(self, peer_public_bytes: bytes) -> PublicKeyType:
        try:
            if self.algorithm == "p256":
                key = serialization.load_der_public_key(peer_public_bytes)
                if not isinstance(key, ec.EllipticCurvePublicKey):
                    raise ECDHError("Chave publica recebida nao e ECC valida para P-256.")
                return key

            if len(peer_public_bytes) != 32:
                raise ECDHError("Chave publica X25519 invalida: tamanho inesperado.")
            return x25519.X25519PublicKey.from_public_bytes(peer_public_bytes)
        except (ValueError, TypeError, InvalidKey) as exc:
            raise ECDHError("Falha ao carregar chave publica do par.") from exc

    def derive_shared_secret(self, peer_public_bytes: bytes) -> bytes:
        """Deriva segredo compartilhado com ECDH, sem expor chave privada."""
        peer_public_key = self._load_peer_public_key(peer_public_bytes)

        try:
            if self.algorithm == "p256":
                assert isinstance(peer_public_key, ec.EllipticCurvePublicKey)
                assert isinstance(self._private_key, ec.EllipticCurvePrivateKey)
                return self._private_key.exchange(ec.ECDH(), peer_public_key)

            assert isinstance(peer_public_key, x25519.X25519PublicKey)
            assert isinstance(self._private_key, x25519.X25519PrivateKey)
            return self._private_key.exchange(peer_public_key)
        except Exception as exc:
            raise ECDHError("Falha ao derivar segredo ECDH.") from exc