"""Cofre do segundo fator: cifra a semente do aplicativo autenticador e a chave dos códigos de recuperação.

- **Windows:** DPAPI do sistema (CryptProtectData), pela `ctypes` da biblioteca padrão. A chave deriva da conta do
  Windows: o banco copiado para outro computador ou aberto por outra conta não abre a semente. Não protege contra um
  programa rodando como o próprio usuário (esse pode pedir a decifragem). O DPAPI é cópia do `kit_seguranca/cofre.py`
  (kit-seguranca 0.5.0, MIT, do mesmo autor).
- **Outro sistema:** o núcleo só usa a biblioteca padrão, e ela não tem cifra simétrica. O valor fica em claro, marcado
  `claro:`, e a pasta de dados é a do usuário (só ele lê). Decisão registrada no bilhete da sessão 02: cifra fora do
  Windows pede dependência nova, que pede o ok do adm.

CONTEXTO amarra o valor ao lugar dele (`segundo-fator/<id do usuário>`): a semente copiada para a linha de outro
usuário não abre. Formato: `"<nome>:<base64>"`.
"""
from __future__ import annotations

import base64
import ctypes
import sys

ENTROPIA = b"sentinelscope/segundo-fator/v1"


class CofreRecusou(ValueError):
    """O valor não abre: outro usuário do Windows, outro computador, outro contexto ou dado corrompido."""


class _Dpapi:
    nome = "dpapi"

    def __init__(self) -> None:
        from ctypes import wintypes

        class _Blob(ctypes.Structure):
            _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

        self._Blob = _Blob
        self._crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
        self._kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        for f in (self._crypt32.CryptProtectData, self._crypt32.CryptUnprotectData):
            f.restype = wintypes.BOOL
        self._crypt32.CryptProtectData.argtypes = [
            ctypes.POINTER(_Blob), wintypes.LPCWSTR, ctypes.POINTER(_Blob), ctypes.c_void_p, ctypes.c_void_p,
            wintypes.DWORD, ctypes.POINTER(_Blob)]
        self._crypt32.CryptUnprotectData.argtypes = [
            ctypes.POINTER(_Blob), ctypes.c_void_p, ctypes.POINTER(_Blob), ctypes.c_void_p, ctypes.c_void_p,
            wintypes.DWORD, ctypes.POINTER(_Blob)]
        self._kernel32.LocalFree.argtypes = [ctypes.c_void_p]

    def _blob(self, dados: bytes):
        buf = (ctypes.c_ubyte * max(1, len(dados))).from_buffer_copy(dados or b"\0")
        return self._Blob(len(dados), ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte))), buf

    def _chamar(self, cifrar: bool, dados: bytes, contexto: bytes) -> bytes:
        entrada, _b1 = self._blob(dados)
        entropia, _b2 = self._blob(ENTROPIA + b"\x00" + contexto)
        saida = self._Blob()
        sem_interface = 0x01  # CRYPTPROTECT_UI_FORBIDDEN
        if cifrar:
            ok = self._crypt32.CryptProtectData(ctypes.byref(entrada), "sentinelscope", ctypes.byref(entropia), None,
                                                None, sem_interface, ctypes.byref(saida))
        else:
            ok = self._crypt32.CryptUnprotectData(ctypes.byref(entrada), None, ctypes.byref(entropia), None, None,
                                                  sem_interface, ctypes.byref(saida))
        if not ok:
            raise CofreRecusou("o cofre do Windows recusou (outro usuário/computador, outro contexto ou dado corrompido)")
        try:
            return ctypes.string_at(saida.pbData, saida.cbData)
        finally:
            self._kernel32.LocalFree(ctypes.cast(saida.pbData, ctypes.c_void_p))

    def proteger(self, dados: bytes, contexto: bytes) -> bytes:
        return self._chamar(True, dados, contexto)

    def abrir(self, dados: bytes, contexto: bytes) -> bytes:
        return self._chamar(False, dados, contexto)


class _Claro:
    """Fora do Windows (ver o topo): guarda o valor como está, mas ainda amarrado ao contexto."""
    nome = "claro"

    def proteger(self, dados: bytes, contexto: bytes) -> bytes:
        return len(contexto).to_bytes(2, "big") + contexto + dados

    def abrir(self, dados: bytes, contexto: bytes) -> bytes:
        n = int.from_bytes(dados[:2], "big")
        if dados[2:2 + n] != contexto:
            raise CofreRecusou("o valor guardado é de outro lugar (contexto diferente)")
        return dados[2 + n:]


class Cofre:
    def __init__(self, implementacao=None) -> None:
        self._impl = implementacao or (_Dpapi() if sys.platform == "win32" else _Claro())
        self._por_nome = {self._impl.nome: self._impl}
        if self._impl.nome != "claro":
            self._por_nome["claro"] = _Claro()   # o que foi guardado fora do Windows (banco levado para cá) ainda abre

    @property
    def nome(self) -> str:
        return self._impl.nome

    def proteger_texto(self, texto: str, contexto: str) -> str:
        dados = self._impl.proteger(texto.encode("utf-8"), contexto.encode("utf-8"))
        return f"{self._impl.nome}:{base64.b64encode(dados).decode('ascii')}"

    def abrir_texto(self, guardado: str, contexto: str) -> str:
        nome, _, corpo = guardado.partition(":")
        impl = self._por_nome.get(nome)
        if impl is None:
            raise CofreRecusou(f"cofre desconhecido: {nome[:16]}")
        try:
            dados = base64.b64decode(corpo, validate=True)
        except ValueError:
            raise CofreRecusou("valor guardado corrompido") from None
        return impl.abrir(dados, contexto.encode("utf-8")).decode("utf-8")


__all__ = ["Cofre", "CofreRecusou"]
