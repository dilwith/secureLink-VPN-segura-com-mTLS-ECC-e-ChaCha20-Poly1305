"""Cliente de mensagens seguro para a VPN SecureLink."""

from __future__ import annotations

import argparse
import base64
import json
import socket
from typing import Any, Dict

from crypto.chacha20 import DecryptionError, EncryptionError, IntegrityError, decrypt_message, encrypt_message
from crypto.ecdh import ECDHError, ECDHSession
from crypto.kdf import KDFError, derive_session_key


AAD = b"securelink-v1"
INFO = b"securelink-message-channel"


def _recv_json_line(conn: socket.socket) -> Dict[str, Any]:
    line = b""
    while not line.endswith(b"\n"):
        chunk = conn.recv(4096)
        if not chunk:
            raise ConnectionError("Conexao encerrada durante leitura de payload.")
        line += chunk
    return json.loads(line.decode("utf-8"))


def _send_json_line(conn: socket.socket, payload: Dict[str, Any]) -> None:
    conn.sendall((json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8"))


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"), validate=True)


def _perform_handshake(conn: socket.socket, algorithm: str = "x25519") -> bytes:
    session = ECDHSession(algorithm=algorithm)

    hello = {
        "type": "client_hello",
        "algorithm": algorithm,
        "public_key": _b64e(session.public_key_bytes()),
    }
    _send_json_line(conn, hello)

    server_hello = _recv_json_line(conn)
    if server_hello.get("type") != "server_hello":
        raise ValueError("Resposta de handshake invalida.")

    if server_hello.get("algorithm") != algorithm:
        raise ValueError("Incompatibilidade de algoritmo ECDH no handshake.")

    server_public = _b64d(server_hello["public_key"])
    salt = _b64d(server_hello["salt"])
    shared = session.derive_shared_secret(server_public)
    return derive_session_key(shared_secret=shared, salt=salt, info=INFO, length=32)


def send_secure_message(host: str, port: int, message: str, algorithm: str = "x25519") -> None:
    with socket.create_connection((host, port), timeout=10) as conn:
        session_key = _perform_handshake(conn, algorithm=algorithm)

        nonce, ciphertext = encrypt_message(session_key, message.encode("utf-8"), aad=AAD)
        _send_json_line(
            conn,
            {
                "type": "ciphertext",
                "nonce": _b64e(nonce),
                "ciphertext": _b64e(ciphertext),
            },
        )

        response = _recv_json_line(conn)
        if response.get("type") != "ciphertext":
            raise ValueError("Resposta criptografada esperada.")

        plaintext = decrypt_message(
            key=session_key,
            nonce=_b64d(response["nonce"]),
            ciphertext=_b64d(response["ciphertext"]),
            aad=AAD,
        )
        print(f"[i] Resposta do servidor: {plaintext.decode('utf-8')}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="SecureLink message_client")
    parser.add_argument("--host", default="127.0.0.1", help="Host do servidor de mensagens")
    parser.add_argument("--port", type=int, default=9000, help="Porta do servidor de mensagens")
    parser.add_argument("--message", required=True, help="Mensagem a ser enviada")
    parser.add_argument("--algorithm", choices=["x25519", "p256"], default="x25519", help="Curva ECDH")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    try:
        send_secure_message(args.host, args.port, args.message, algorithm=args.algorithm)
    except IntegrityError as exc:
        print(f"[!] Falha de integridade/autenticidade: {exc}")
    except (ECDHError, KDFError, EncryptionError, DecryptionError, ValueError, KeyError, ConnectionError, OSError) as exc:
        print(f"[!] Erro de seguranca/comunicacao: {exc}")


if __name__ == "__main__":
    main()