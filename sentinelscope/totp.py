"""Cópia de `kit_seguranca/totp.py` (kit-seguranca 0.5.0, MIT, do mesmo autor): o SentinelScope não depende do kit.

Segundo fator: o código que muda a cada 30 s (TOTP, RFC 6238), compatível com Google/Microsoft Authenticator,
Authy, 2FAS, Aegis etc.

- Semente de 160 bits do gerador seguro (`secrets`). Quem usa a biblioteca a guarda cifrada (ver `cofre`).
- Tolerância de ±1 passo (relógio do celular adiantado/atrasado), sempre conferindo os 3 (tempo igual).
- **Uso único:** `verificar` devolve o passo aceito; guardado como `ultimo_passo`, nenhum código igual ou anterior vale
  de novo (quem viu o código por cima do ombro não o reaproveita).
- Só dígitos ASCII (`[0-9]`, não `\\d`, que aceita dígitos de outras escritas).
- SHA-1 por padrão (o que os aplicativos aceitam); SHA-256 e SHA-512 também, conferidos com os vetores da RFC 6238.
- Códigos de recuperação de 120 bits (24 letras/números em 6 grupos), de uso único, para guardar como HMAC.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import struct
from dataclasses import dataclass
from urllib.parse import quote

_ALFABETO_REC = "abcdefghijklmnopqrstuvwxyz234567"     # base32 minúsculo: 5 bits por caractere, 24 × 5 = 120 bits
_ALGORITMOS = {"sha1": hashlib.sha1, "sha256": hashlib.sha256, "sha512": hashlib.sha512}


def novo_segredo(bytes_: int = 20) -> str:
    return base64.b32encode(secrets.token_bytes(bytes_)).decode("ascii").rstrip("=")


def _chave(segredo: str) -> bytes:
    return base64.b32decode(segredo + "=" * (-len(segredo) % 8), casefold=True)


@dataclass(frozen=True)
class Totp:
    emissor: str
    passo: int = 30
    digitos: int = 6
    algoritmo: str = "sha1"

    def __post_init__(self) -> None:
        if self.algoritmo not in _ALGORITMOS or not 6 <= self.digitos <= 8 or self.passo <= 0:
            raise ValueError("TOTP: algoritmo sha1/sha256/sha512, 6 a 8 dígitos, passo positivo")

    def passo_de(self, instante: float) -> int:
        return int(instante // self.passo)

    def codigo(self, segredo: str, passo: int) -> str:
        h = hmac.new(_chave(segredo), struct.pack(">Q", passo), _ALGORITMOS[self.algoritmo]).digest()
        o = h[-1] & 0x0F
        n = (struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 10 ** self.digitos
        return f"{n:0{self.digitos}d}"

    def verificar(self, segredo: str, informado: str, instante: float, ultimo_passo: int | None = None) -> int | None:
        """O passo aceito (guarde como `ultimo_passo`) ou None."""
        informado = re.sub(r"\s", "", informado or "")
        if not re.fullmatch(f"[0-9]{{{self.digitos}}}", informado):
            return None
        atual = self.passo_de(instante)
        aceito = None
        for passo in (atual - 1, atual, atual + 1):
            bate = hmac.compare_digest(self.codigo(segredo, passo), informado)
            if bate and (ultimo_passo is None or passo > ultimo_passo) and aceito is None:
                aceito = passo
        return aceito

    def uri(self, segredo: str, conta: str) -> str:
        """O endereço `otpauth://` que vira o QR code (ver `qrcode.svg_data_uri`). `conta` é só um rótulo."""
        rotulo = quote(f"{self.emissor}:{conta}")
        return (f"otpauth://totp/{rotulo}?secret={segredo}&issuer={quote(self.emissor)}"
                f"&algorithm={self.algoritmo.upper()}&digits={self.digitos}&period={self.passo}")


# ------------------------------------------------------------------ códigos de recuperação
def novo_codigo_recuperacao() -> str:
    c = "".join(secrets.choice(_ALFABETO_REC) for _ in range(24))
    return "-".join(c[i:i + 4] for i in range(0, 24, 4))


def normalizar_recuperacao(informado: str) -> str | None:
    """O código sem espaços, hífens e maiúsculas — ou None se não tem a cara de um código nosso."""
    c = re.sub(r"[\s\-]", "", (informado or "").lower())
    return c if re.fullmatch(f"[{_ALFABETO_REC}]{{24}}", c) else None


def guardar_recuperacao(chave: bytes, codigo: str) -> str:
    """O que vai para o banco: HMAC-SHA256 com uma chave do app (120 bits de entropia dispensam o scrypt)."""
    normal = normalizar_recuperacao(codigo)
    if normal is None:
        raise ValueError("código de recuperação inválido")
    return hmac.new(chave, normal.encode("ascii"), hashlib.sha256).hexdigest()
