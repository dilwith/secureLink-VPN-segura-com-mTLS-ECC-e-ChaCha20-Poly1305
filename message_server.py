"""Servidor de mensagens seguro para a VPN SecureLink.

Handshake:
1) Cliente envia chave publica efemera.
2) Servidor responde com chave publica efemera e salt.
3) Ambos derivam chave de sessao com HKDF-SHA256.
4) Mensagens trafegam em ChaCha20-Poly1305.
"""

from __future__ import annotations

import base64
import json
import os
import socket
from typing import Any, Dict

from crypto.chacha20 import DecryptionError, EncryptionError, IntegrityError, decrypt_message, encrypt_message
from crypto.ecdh import ECDHError, ECDHSession
from crypto.kdf import KDFError, derive_session_key


HOST = "0.0.0.0"
PORT = 9000
AAD = b"securelink-v1"
INFO = b"securelink-message-channel"


def _recv_json_line(conn: socket.socket) -> Dict[str, Any]:
    line = b""
    while not line.endswith(b"\n"):
        chunk = conn.recv(4096)
        if not chunk:
            raise ConnectionError("Conexao encerrada durante leitura do handshake.")
        line += chunk
    return json.loads(line.decode("utf-8"))


def _send_json_line(conn: socket.socket, payload: Dict[str, Any]) -> None:
    conn.sendall((json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8"))


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"), validate=True)


def _perform_handshake(conn: socket.socket, algorithm: str = "x25519") -> bytes:
    client_hello = _recv_json_line(conn)
    if client_hello.get("type") != "client_hello":
        raise ValueError("Mensagem inicial invalida.")

    client_algorithm = client_hello.get("algorithm", algorithm)
    if client_algorithm not in ("x25519", "p256"):
        raise ValueError("Algoritmo ECDH do cliente nao suportado.")

    peer_public = _b64d(client_hello["public_key"])

    session = ECDHSession(algorithm=client_algorithm)
    salt = os.urandom(16)
    shared = session.derive_shared_secret(peer_public)
    key = derive_session_key(shared_secret=shared, salt=salt, info=INFO, length=32)

    server_hello = {
        "type": "server_hello",
        "algorithm": client_algorithm,
        "public_key": _b64e(session.public_key_bytes()),
        "salt": _b64e(salt),
    }
    _send_json_line(conn, server_hello)
    return key


def handle_client(conn: socket.socket, addr: tuple[str, int]) -> None:
    print(f"[+] Cliente conectado: {addr}")
    try:
        session_key = _perform_handshake(conn, algorithm="x25519")
        encrypted_request = _recv_json_line(conn)
        if encrypted_request.get("type") != "ciphertext":
            raise ValueError("Payload criptografado esperado.")

        plaintext = decrypt_message(
            key=session_key,
            nonce=_b64d(encrypted_request["nonce"]),
            ciphertext=_b64d(encrypted_request["ciphertext"]),
            aad=AAD,
        )
        text = plaintext.decode("utf-8")
        print(f"[>] Mensagem recebida de {addr}: {text}")

        response = f"ACK SecureLink: recebido '{text}'".encode("utf-8")
        nonce, ciphertext = encrypt_message(session_key, response, aad=AAD)
        _send_json_line(
            conn,
            {
                "type": "ciphertext",
                "nonce": _b64e(nonce),
                "ciphertext": _b64e(ciphertext),
            },
        )
    except IntegrityError as exc:
        print(f"[!] Falha de integridade para {addr}: {exc}")
    except (ECDHError, KDFError, EncryptionError, DecryptionError, ValueError, KeyError, ConnectionError) as exc:
        print(f"[!] Erro de seguranca/protocolo para {addr}: {exc}")
    finally:
        conn.close()
        print(f"[-] Conexao encerrada: {addr}")


def run_server() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((HOST, PORT))
        sock.listen(20)
        print(f"[i] SecureLink message_server escutando em {HOST}:{PORT}")

        while True:
            conn, addr = sock.accept()
            handle_client(conn, addr)


if __name__ == "__main__":
    run_server()