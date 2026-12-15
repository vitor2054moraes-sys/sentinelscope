"""Laboratório do SentinelScope: um app pequeno, INTENCIONALMENTE mal configurado, só para o loopback.

As falhas são só de configuração, do tipo que a checagem passiva acha olhando a resposta:
- faltam Content-Security-Policy, X-Content-Type-Options, X-Frame-Options/frame-ancestors e Referrer-Policy;
- o cookie de sessão (fictícia) sai sem HttpOnly, Secure e SameSite; o de preferência sai sem Secure;
- banner de versão (fictício) em Server e X-Powered-By;
- /erro devolve uma página de erro verbosa, com rastreamento de pilha fictício e um "segredo" de mentira gerado
  na hora (serve para provar que a redação esconde o valor nas evidências).

NÃO há falha explorável: nenhuma entrada do visitante é usada (nada de SQL, comando, arquivo, upload ou reflexo
de parâmetro na página), e /antigo redireciona sempre para "/" (não é redirecionamento aberto).

O servidor recusa escutar em qualquer endereço que não seja loopback (127.0.0.0/8 ou ::1).

Uso:  python -m laboratorio.servidor_lab [--porta 8771]
"""
from __future__ import annotations

import argparse
import ipaddress
import secrets
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BANNER_SERVIDOR = "LabServidor/2.4.1"
BANNER_FRAMEWORK = "LabFramework/0.9.3"

PAGINA = """<!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="utf-8"><title>{titulo} — laboratório</title></head>
<body><h1>{titulo}</h1><p>{texto}</p>
<p><a href="/">início</a> · <a href="/sobre">sobre</a> · <a href="/erro">erro</a> · <a href="/antigo">antigo</a></p>
<p><small>Laboratório local do SentinelScope: mal configurado de propósito, só em 127.0.0.1.</small></p>
</body></html>
"""

RASTRO = """<!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="utf-8"><title>500 — erro interno</title></head><body>
<h1>Erro interno do servidor</h1>
<pre>
Traceback (most recent call last):
  File "/srv/laboratorio/app.py", line 42, in mostrar_relatorio
    total = soma / quantidade
ZeroDivisionError: division by zero

Configuração carregada (modo de depuração LIGADO):
  DEBUG = True
  BANCO_URL = sqlite:///srv/laboratorio/lab.sqlite3
  senha_banco = {segredo}
  Authorization: Bearer {token}
</pre>
</body></html>
"""


def _exigir_loopback(host: str) -> int:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise ValueError(f"o laboratório só aceita IP de loopback escrito como IP (127.0.0.1 ou ::1), não {host!r}") \
            from None
    if not ip.is_loopback:
        raise ValueError(f"o laboratório só escuta em loopback; {host} recusado")
    return socket.AF_INET6 if ip.version == 6 else socket.AF_INET


class _Manipulador(BaseHTTPRequestHandler):
    server_version = BANNER_SERVIDOR
    sys_version = ""

    def version_string(self):  # sem o espaço que o http.server põe entre server_version e sys_version
        return BANNER_SERVIDOR

    def log_message(self, formato, *args):
        if self.server.verboso:
            super().log_message(formato, *args)

    def _enviar(self, status: int, corpo: str, tipo: str = "text/html; charset=utf-8", extra=()):
        dados = corpo.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", tipo)
        self.send_header("X-Powered-By", BANNER_FRAMEWORK)
        for n, v in extra:
            self.send_header(n, v)
        self.send_header("Content-Length", str(len(dados)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(dados)

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        self.server.contar(self)
        caminho = self.path.split("?", 1)[0]  # a consulta é ignorada: nenhuma entrada do visitante é usada
        if caminho == "/":
            cookies = (("Set-Cookie", f"sessao_lab={secrets.token_hex(16)}; Path=/"),
                       ("Set-Cookie", "preferencia=tema-escuro; Path=/; HttpOnly; SameSite=Lax"))
            self._enviar(200, PAGINA.format(titulo="Início", texto="Página inicial do laboratório."), extra=cookies)
        elif caminho == "/sobre":
            self._enviar(200, PAGINA.format(titulo="Sobre", texto="Um app de mentira para treinar a checagem."))
        elif caminho == "/erro":
            self._enviar(500, RASTRO.format(segredo=self.server.segredo_falso, token=self.server.token_falso))
        elif caminho == "/antigo":
            self._enviar(301, "", "text/plain; charset=utf-8", extra=(("Location", "/"),))
        elif caminho == "/saude":
            self._enviar(200, "ok\n", "text/plain; charset=utf-8")
        else:
            self._enviar(404, "não encontrado\n", "text/plain; charset=utf-8")


class ServidorLaboratorio(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, host: str = "127.0.0.1", porta: int = 0, verboso: bool = False):
        self.address_family = _exigir_loopback(host)
        super().__init__((host, porta), _Manipulador)
        self.verboso = verboso
        self.segredo_falso = "lab-" + secrets.token_hex(12)   # gerado na hora: não é segredo de verdade
        self.token_falso = secrets.token_hex(20)
        self.pedidos: list[dict] = []
        self._trava = threading.Lock()

    def contar(self, manipulador: _Manipulador) -> None:
        with self._trava:
            self.pedidos.append({"metodo": manipulador.command, "caminho": manipulador.path,
                                 "host": manipulador.headers.get("Host"),
                                 "ua": manipulador.headers.get("User-Agent")})

    @property
    def porta(self) -> int:
        return self.server_address[1]

    def url(self, caminho: str = "/") -> str:
        host = self.server_address[0]
        host = f"[{host}]" if ":" in host else host
        return f"http://{host}:{self.porta}{caminho}"


class Laboratorio:
    """Sobe o laboratório numa thread (porta livre por padrão) e derruba no fim do `with`."""

    def __init__(self, host: str = "127.0.0.1", porta: int = 0):
        self.servidor = ServidorLaboratorio(host, porta)

    def __enter__(self) -> ServidorLaboratorio:
        self._thread = threading.Thread(target=self.servidor.serve_forever, kwargs={"poll_interval": 0.05},
                                        daemon=True)
        self._thread.start()
        return self.servidor

    def __exit__(self, *exc):
        self.servidor.shutdown()
        self.servidor.server_close()
        self._thread.join(5)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Laboratório local do SentinelScope (só loopback).")
    ap.add_argument("--host", default="127.0.0.1", help="só 127.0.0.1 ou ::1")
    ap.add_argument("--porta", type=int, default=8771)
    args = ap.parse_args(argv)
    servidor = ServidorLaboratorio(args.host, args.porta, verboso=True)
    print(f"Laboratório em {servidor.url()} (Ctrl+C para parar). Só loopback; nada de rede externa.")
    try:
        servidor.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        servidor.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
