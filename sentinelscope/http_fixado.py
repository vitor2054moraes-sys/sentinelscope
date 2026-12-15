"""Cliente HTTP que só fala com o que o validador de escopo aprovou.

- Conecta no IP FIXADO pela decisão (`Decisao.ip_conexao`): o nome nunca é resolvido de novo aqui.
- Manda `Host` (e, em HTTPS, o SNI e a conferência do certificado) com o nome da URL normalizada.
- Nunca segue redirecionamento: quem decide se o destino de um `Location` pode ser visitado é o chamador,
  passando o destino pelo validador de escopo.
- Lê no máximo `max_bytes` do corpo; tempo-limite em toda operação.
- Etapa 1: recusa qualquer IP que não seja loopback (`sentinelscope.SO_LOOPBACK`), mesmo se o escopo permitir.
"""
from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import time
from dataclasses import dataclass, field
from typing import Callable

from . import SO_LOOPBACK, __version__
from .erros import Negado
from .escopo import Decisao, ErroEscopo

USER_AGENT = f"SentinelScope/{__version__} (checagem passiva autorizada)"
MAX_BYTES = 64 * 1024


class ConexaoRecusada(Negado):
    pass


@dataclass
class RespostaHttp:
    status: int
    motivo: str
    cabecalhos: list[tuple[str, str]]
    corpo: bytes
    truncado: bool
    ip: str
    url: str = ""
    extra: dict = field(default_factory=dict)

    def cabecalho(self, nome: str) -> str | None:
        nome = nome.lower()
        for n, v in self.cabecalhos:
            if n.lower() == nome:
                return v
        return None

    def todos(self, nome: str) -> list[str]:
        nome = nome.lower()
        return [v for n, v in self.cabecalhos if n.lower() == nome]


class _ConexaoFixada(http.client.HTTPConnection):
    def __init__(self, nome: str, ip: str, porta: int, timeout: float):
        super().__init__(nome, porta, timeout=timeout)
        self._ip = ip

    def connect(self):
        self.sock = socket.create_connection((self._ip, self.port), self.timeout)


class _ConexaoFixadaTls(http.client.HTTPSConnection):
    def __init__(self, nome: str, ip: str, porta: int, timeout: float):
        super().__init__(nome, porta, timeout=timeout, context=ssl.create_default_context())
        self._ip = ip
        self._nome_tls = nome

    def connect(self):
        bruto = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(bruto, server_hostname=self._nome_tls)


def fabrica_padrao(esquema: str, nome: str, ip: str, porta: int, timeout: float) -> http.client.HTTPConnection:
    classe = _ConexaoFixadaTls if esquema == "https" else _ConexaoFixada
    return classe(nome, ip, porta, timeout)


FabricaConexao = Callable[[str, str, str, int, float], http.client.HTTPConnection]

PRAZO_TOTAL_FATOR = 3  # a requisição inteira tem até 3 × tempo_limite; o tempo_limite vale por operação de socket


def _ler_corpo(resposta, max_bytes: int, prazo: float) -> bytes:
    """Lê até `max_bytes` sem passar do prazo: um servidor que pinga um byte por vez não segura a execução."""
    ler1 = getattr(resposta, "read1", None)
    if ler1 is None:  # objeto sem leitura parcial (testes): lê de uma vez
        return resposta.read(max_bytes)
    partes, total = [], 0
    while total < max_bytes:
        if time.monotonic() > prazo:
            raise TimeoutError("prazo total da requisição esgotado (corpo chegando devagar demais)")
        parte = ler1(min(65536, max_bytes - total))
        if not parte:
            break
        partes.append(parte)
        total += len(parte)
    return b"".join(partes)


def get_fixado(decisao: Decisao, *, tempo_limite: float, max_bytes: int = MAX_BYTES,
               fabrica: FabricaConexao = fabrica_padrao, so_loopback: bool | None = None) -> RespostaHttp:
    if not decisao.permitido or decisao.url is None:
        raise ConexaoRecusada(f"alvo bloqueado pelo escopo: {decisao.motivo}")
    url = decisao.url
    ip = decisao.ip_conexao
    if ip not in decisao.ips:
        raise ErroEscopo("IP de conexão fora dos IPs conferidos")
    if (SO_LOOPBACK if so_loopback is None else so_loopback) and not ipaddress.ip_address(ip).is_loopback:
        raise ConexaoRecusada(f"Etapa 1: o cliente só conecta em loopback (127.0.0.1/::1); {ip} recusado")
    prazo = time.monotonic() + PRAZO_TOTAL_FATOR * tempo_limite
    conexao = fabrica(url.esquema, url.host, ip, url.porta, tempo_limite)
    try:
        conexao.putrequest("GET", url.alvo_requisicao, skip_host=True, skip_accept_encoding=True)
        conexao.putheader("Host", url.cabecalho_host)
        conexao.putheader("User-Agent", USER_AGENT)
        conexao.putheader("Accept", "*/*")
        conexao.putheader("Connection", "close")
        conexao.endheaders()
        resposta = conexao.getresponse()
        corpo = _ler_corpo(resposta, max_bytes + 1, prazo)
        return RespostaHttp(status=resposta.status, motivo=resposta.reason, cabecalhos=resposta.getheaders(),
                            corpo=corpo[:max_bytes], truncado=len(corpo) > max_bytes, ip=ip, url=url.texto())
    finally:
        conexao.close()
