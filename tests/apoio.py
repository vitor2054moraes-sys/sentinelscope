"""Apoio dos testes: DNS simulado, servidores locais em 127.0.0.1 e conexão falsa.

Nada aqui faz rede para fora da máquina:
- `ResolvedorSimulado` responde de um dicionário (nunca consulta DNS de verdade);
- `ServidorLocal` sobe em 127.0.0.1, numa porta livre escolhida pelo sistema, e cai no fim do `with`;
- `FabricaFalsa` substitui a conexão: registra para qual IP o cliente tentaria conectar e devolve uma resposta pronta.
"""
from __future__ import annotations

import sys
import threading
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
if str(RAIZ) not in sys.path:
    sys.path.insert(0, str(RAIZ))

from sentinelscope.escopo import ErroResolucao  # noqa: E402

# "@" separado: a guarda de privacidade lê usuário + arroba + domínio como e-mail; nos testes a URL é montada na hora.
AT = "@"


class ResolvedorSimulado:
    """DNS simulado. `respostas[nome]` é uma lista de IPs, ou uma lista de LISTAS (uma resposta por chamada,
    para simular DNS rebinding: a última se repete)."""

    def __init__(self, respostas: dict):
        self.respostas = respostas
        self.chamadas: Counter[str] = Counter()

    def __call__(self, host: str) -> list[str]:
        self.chamadas[host] += 1
        r = self.respostas.get(host)
        if r is None:
            raise ErroResolucao(f"nome desconhecido no DNS simulado: {host}")
        if r and isinstance(r[0], (list, tuple)):
            return list(r[min(self.chamadas[host] - 1, len(r) - 1)])
        return list(r)


class _Manipulador(BaseHTTPRequestHandler):
    server_version = "ServidorTeste"
    sys_version = ""

    def log_message(self, *args):  # silêncio nos testes
        pass

    def do_GET(self):
        self.server.pedidos.append({"caminho": self.path, "host": self.headers.get("Host"),
                                    "ua": self.headers.get("User-Agent")})
        status, cabecalhos, corpo = self.server.responder(self.path)
        self.send_response(status)
        for n, v in cabecalhos:
            self.send_header(n, v)
        self.send_header("Content-Length", str(len(corpo)))
        self.end_headers()
        self.wfile.write(corpo)


class ServidorLocal:
    """Servidor HTTP de teste em 127.0.0.1:<porta livre>. `responder(caminho) -> (status, cabecalhos, corpo)`."""

    def __init__(self, responder=None):
        self.responder = responder or (lambda caminho: (200, [("Content-Type", "text/plain")], b"ok"))

    def __enter__(self) -> "ServidorLocal":
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Manipulador)
        self.httpd.daemon_threads = True
        self.httpd.pedidos = []
        self.httpd.responder = self.responder
        self.porta = self.httpd.server_address[1]
        self._thread = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()
        self._thread.join(5)

    @property
    def pedidos(self) -> list[dict]:
        return self.httpd.pedidos

    def url(self, caminho: str = "/") -> str:
        return f"http://127.0.0.1:{self.porta}{caminho}"


def redireciona_para(destino: str, status: int = 302):
    return lambda caminho: (status, [("Location", destino), ("Content-Type", "text/plain")], b"")


class _RespostaFalsa:
    def __init__(self, status, cabecalhos, corpo):
        self.status, self.reason = status, "OK"
        self._cabecalhos, self._corpo = cabecalhos, corpo

    def getheaders(self):
        return list(self._cabecalhos)

    def read(self, n=-1):
        return self._corpo if n < 0 else self._corpo[:n]


class FabricaFalsa:
    """Substitui a conexão de rede: registra (esquema, nome, ip, porta) e devolve uma resposta pronta."""

    def __init__(self, status=200, cabecalhos=(("Content-Type", "text/plain"),), corpo=b"ok", efeito=None):
        self.conexoes: list[dict] = []
        self.status, self.cabecalhos, self.corpo, self.efeito = status, cabecalhos, corpo, efeito

    def __call__(self, esquema, nome, ip, porta, tempo_limite):
        fabrica = self

        class _Conexao:
            def __init__(self):
                self.registro = {"esquema": esquema, "nome": nome, "ip": ip, "porta": porta, "cabecalhos": {}}

            def putrequest(self, metodo, alvo, **_):
                self.registro.update(metodo=metodo, alvo=alvo)

            def putheader(self, n, v):
                self.registro["cabecalhos"][n] = v

            def endheaders(self):
                fabrica.conexoes.append(self.registro)
                if fabrica.efeito:
                    fabrica.efeito()

            def getresponse(self):
                return _RespostaFalsa(fabrica.status, fabrica.cabecalhos, fabrica.corpo)

            def close(self):
                pass

        return _Conexao()


def codigo_agora(srv, segredo: str) -> str:
    """O código do aplicativo autenticador no relógio do serviço (o dos testes pode estar parado)."""
    from sentinelscope import totp
    return totp.Totp("SentinelScope").codigo(segredo, int(srv.agora().timestamp() // 30))


def sessao_com_fator(srv, usuario) -> str:
    """Cadastra o segundo fator do usuário e devolve o token de SESSÃO (o admin sem 2º fator fica em pendência na API)."""
    cadastro = srv.iniciar_fator(usuario)
    return srv.confirmar_fator(usuario, codigo_agora(srv, cadastro["segredo"]))["token_sessao"]
