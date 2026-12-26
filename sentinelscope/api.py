"""API local do SentinelScope (http.server), presa em 127.0.0.1, e servidor da interface estática.

Defesas da própria API (ameaça A18 do plano de segurança):
- escuta só em loopback (recusa outro endereço);
- confere `Host` (só 127.0.0.1:<porta> ou localhost:<porta>): fecha DNS rebinding contra a API;
- confere `Origin` quando vier, e recusa `Sec-Fetch-Site: cross-site`;
- POST só com `Content-Type: application/json` (um formulário de outro site não consegue mandar isso sem CORS,
  e a API não responde CORS);
- token só no cabeçalho `Authorization: Bearer` (nunca em cookie, então o navegador não o manda sozinho);
- corpo até 64 KiB; erro interno responde mensagem genérica (sem rastreamento de pilha);
- cabeçalhos de segurança em toda resposta, e `Server` sem versão.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import re
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

from . import SO_LOOPBACK, __version__
from . import codigo, zap
from .adaptadores import CATALOGO
from .erros import Negado
from .escopo import ErroEscopo
from .limites import LimiteInvalido
from .papeis import PermissaoNegada, exigir
from .projetos import DadosInvalidos, frase_execucao
from .segundo_fator import CodigoInvalido
from .servico import Conflito, NaoEncontrado, Servico

RAIZ = Path(__file__).resolve().parent.parent
PASTA_INTERFACE = RAIZ / "interface"
MAX_CORPO = 64 * 1024
DRENO_MAX = 1024 * 1024  # corpo recusado até este tamanho é lido e descartado antes da resposta de erro
TIPOS = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
         ".js": "text/javascript; charset=utf-8", ".svg": "image/svg+xml", ".json": "application/json"}

CABECALHOS_SEGURANCA = (
    ("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                                "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; "
                                "object-src 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
)


def _familia_loopback(host: str) -> int:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise ValueError(f"a API só escuta em IP de loopback (127.0.0.1 ou ::1), não {host!r}") from None
    if not ip.is_loopback:
        raise ValueError(f"a API só escuta em loopback; {host} recusado")
    return socket.AF_INET6 if ip.version == 6 else socket.AF_INET


class ApiLocal(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, servico: Servico, porta: int = 8770, host: str = "127.0.0.1",
                 pasta_interface: Path | None = PASTA_INTERFACE, laboratorio_url: str | None = None,
                 arquivo_primeiro_acesso: Path | None = None, segredo_instancia: bytes | None = None):
        self.address_family = _familia_loopback(host)
        super().__init__((host, porta), _Manipulador)
        self.servico = servico
        self.laboratorio_url = laboratorio_url
        self.segredo_instancia = segredo_instancia
        self.arquivo_primeiro_acesso = Path(arquivo_primeiro_acesso) if arquivo_primeiro_acesso else None
        self.pasta_interface = Path(pasta_interface).resolve() if pasta_interface else None
        p = self.server_address[1]
        nomes = ["127.0.0.1", "localhost"] if self.address_family == socket.AF_INET else ["[::1]", "localhost"]
        self.hosts_ok = {f"{n}:{p}" for n in nomes}
        self.origens_ok = {f"http://{h}" for h in self.hosts_ok}

    @property
    def porta(self) -> int:
        return self.server_address[1]


class ErroHttp(Exception):
    def __init__(self, status: int, mensagem: str, **extra):
        super().__init__(mensagem)
        self.status = status
        self.extra = extra   # campos a mais no JSON do erro (ex.: precisa_codigo, codigo)


ROTAS: list[tuple[str, re.Pattern, str]] = [(m, re.compile(p), f) for m, p, f in (
    ("GET", r"/api/saude", "saude"),
    ("POST", r"/api/primeiro-acesso", "primeiro_acesso"),
    ("GET", r"/api/eu", "eu"),
    ("POST", r"/api/eu/guia", "marcar_guia"),
    ("POST", r"/api/sessao", "entrar"),
    ("POST", r"/api/sair", "sair"),
    ("GET", r"/api/segundo-fator", "fator"),
    ("POST", r"/api/segundo-fator/iniciar", "fator_iniciar"),
    ("POST", r"/api/segundo-fator/confirmar", "fator_confirmar"),
    ("POST", r"/api/segundo-fator/codigos", "fator_codigos"),
    ("POST", r"/api/segundo-fator/desativar", "fator_desativar"),
    ("POST", r"/api/usuarios/([A-Za-z0-9._-]{2,64})/segundo-fator/zerar", "fator_zerar"),
    ("GET", r"/api/usuarios", "listar_usuarios"),
    ("POST", r"/api/usuarios", "criar_usuario"),
    ("POST", r"/api/usuarios/([A-Za-z0-9._-]{2,64})/desativar", "desativar_usuario"),
    ("GET", r"/api/ferramentas", "ferramentas"),
    ("GET", r"/api/projetos", "listar_projetos"),
    ("POST", r"/api/projetos", "criar_projeto"),
    ("GET", r"/api/projetos/(\d+)", "ver_projeto"),
    ("GET", r"/api/projetos/(\d+)/escopo", "ver_escopo"),
    ("POST", r"/api/projetos/(\d+)/escopo", "adicionar_item"),
    ("POST", r"/api/projetos/(\d+)/verificar", "verificar_alvo"),
    ("GET", r"/api/projetos/(\d+)/execucoes", "listar_execucoes"),
    ("POST", r"/api/projetos/(\d+)/execucoes", "solicitar"),
    ("GET", r"/api/projetos/(\d+)/achados", "achados"),
    ("POST", r"/api/projetos/(\d+)/relatorio", "relatorio"),
    ("GET", r"/api/execucoes/pendentes", "pendentes"),
    ("GET", r"/api/execucoes/(\d+)", "ver_execucao"),
    ("POST", r"/api/execucoes/(\d+)/decisao", "decidir"),
    ("POST", r"/api/execucoes/(\d+)/iniciar", "iniciar"),
    ("POST", r"/api/execucoes/(\d+)/(pausar|retomar|parar)", "controlar"),
    ("POST", r"/api/execucoes/(\d+)/continuar", "continuar"),
    ("POST", r"/api/execucoes/(\d+)/encerrar", "encerrar"),
    ("POST", r"/api/desligar", "desligar"),
    ("GET", r"/api/achados/(\d+)/evidencias", "evidencias"),
    ("POST", r"/api/achados/(\d+)/status", "status_achado"),
    ("GET", r"/api/auditoria", "auditoria"),
    ("GET", r"/api/auditoria/verificar", "verificar_auditoria"),
)]
SEM_TOKEN = {"saude", "primeiro_acesso", "entrar"}  # primeiro acesso: código do arquivo local; entrar: token + código
# admin sem segundo fator (pendência): só alcança isto até cadastrar
PENDENCIA_LIBERA = {"eu", "marcar_guia", "sair", "fator", "fator_iniciar", "fator_confirmar"}


class _Manipulador(BaseHTTPRequestHandler):
    server: ApiLocal
    server_version = "SentinelScope"
    sys_version = ""
    timeout = 30  # cliente que promete um corpo e não manda não prende a thread para sempre

    def version_string(self):
        return "SentinelScope"

    def log_message(self, formato, *args):  # sem log de requisição: o que importa vai para a auditoria
        pass

    # ------------------------------------------------------------------ respostas
    def _enviar(self, status: int, corpo: bytes, tipo: str, extra=()):
        self.send_response(status)
        self.send_header("Content-Type", tipo)
        self.send_header("Content-Length", str(len(corpo)))
        self.send_header("Cache-Control", "no-store")
        for n, v in CABECALHOS_SEGURANCA + tuple(extra):
            self.send_header(n, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(corpo)

    def _json(self, status: int, obj, extra=()):
        self._enviar(status, json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8",
                     extra)

    def _drenar(self) -> None:
        """Descarta o corpo que a recusa não leu. Fechar o socket com dados não lidos manda um RST (no Windows,
        sempre), e o cliente pode receber o RST antes da resposta: a recusa vira "conexão anulada". Corpo maior
        que DRENO_MAX não é lido: a conexão fecha (ninguém prende o servidor mandando dados sem fim)."""
        if getattr(self, "_corpo_lido", True):
            return
        self._corpo_lido = True
        try:
            falta = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return
        if not 0 < falta <= DRENO_MAX:
            return
        try:
            while falta > 0:
                parte = self.rfile.read(min(65536, falta))
                if not parte:
                    break
                falta -= len(parte)
        except OSError:
            pass

    def _erro(self, status: int, mensagem: str, **campos):
        self._drenar()
        extra = (("WWW-Authenticate", "Bearer"),) if status == 401 else ()
        self._json(status, {"erro": mensagem, **campos}, extra)

    # ------------------------------------------------------------------ guardas
    def _guarda(self) -> None:
        host = self.headers.get("Host", "")
        if host not in self.server.hosts_ok:
            raise ErroHttp(421, "Host não aceito: use 127.0.0.1 ou localhost na porta da API")
        origem = self.headers.get("Origin")
        if origem is not None and origem not in self.server.origens_ok:
            raise ErroHttp(403, "Origin de outro site recusada")
        if self.headers.get("Sec-Fetch-Site", "").lower() == "cross-site":
            raise ErroHttp(403, "requisição de outro site recusada")

    def _token(self) -> str:
        esquema, _, token = self.headers.get("Authorization", "").partition(" ")
        return token.strip() if esquema.lower() == "bearer" else ""

    def _usuario(self):
        usuario, motivo = self.server.servico.identificar(self._token())
        if motivo == "precisa_codigo":
            raise ErroHttp(401, "este usuário tem segundo fator: informe o código do aplicativo (POST /api/sessao)",
                           precisa_codigo=True)
        if usuario is None:
            raise ErroHttp(401, "token ausente ou inválido (Authorization: Bearer <token>)")
        return usuario

    def _corpo(self) -> dict:
        tipo = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        if tipo != "application/json":
            raise ErroHttp(415, "POST só com Content-Type: application/json")
        try:
            tamanho = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise ErroHttp(400, "Content-Length inválido") from None
        if tamanho < 0 or tamanho > MAX_CORPO:
            raise ErroHttp(413, f"corpo maior que {MAX_CORPO} bytes")
        bruto = self.rfile.read(tamanho) if tamanho else b"{}"
        self._corpo_lido = True
        try:
            dados = json.loads(bruto.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ErroHttp(400, "JSON inválido") from None
        if not isinstance(dados, dict):
            raise ErroHttp(400, "o corpo precisa ser um objeto JSON")
        return dados

    # ------------------------------------------------------------------ despacho
    def _despachar(self, metodo: str):
        self._corpo_lido = metodo != "POST"
        try:
            self._guarda()
            partes = urlsplit(self.path)
            caminho = partes.path
            if metodo == "GET" and not caminho.startswith("/api/"):
                return self._estatico(caminho)
            for m, padrao, nome in ROTAS:
                achou = padrao.fullmatch(caminho)
                if achou and m == metodo:
                    self._rota = nome
                    usuario = None if nome in SEM_TOKEN else self._usuario()
                    if usuario is not None and nome not in PENDENCIA_LIBERA and self.server.servico.precisa_2fa(usuario):
                        raise ErroHttp(403, "cadastre o segundo fator primeiro: ele é obrigatório para o admin",
                                       codigo="pendencia_2fa")
                    if usuario is not None and metodo == "GET":
                        exigir(usuario, "ler")
                    corpo = self._corpo() if metodo == "POST" else {}
                    consulta = {k: v[-1] for k, v in parse_qs(partes.query).items()}
                    status, resposta = getattr(self, f"r_{nome}")(usuario, corpo, consulta, *achou.groups())
                    return self._json(status, resposta)
            if any(p.fullmatch(caminho) for _, p, _ in ROTAS):
                raise ErroHttp(405, "método não permitido nesta rota")
            raise ErroHttp(404, "rota não encontrada")
        except ErroHttp as e:
            self._erro(e.status, str(e), **e.extra)
        except CodigoInvalido as e:
            if getattr(self, "_rota", "") == "entrar":
                self._erro(401, str(e), precisa_codigo=True)
            else:
                self._erro(403, str(e))
        except NaoEncontrado as e:
            self._erro(404, str(e))
        except Conflito as e:
            self._erro(409, str(e))
        except (PermissaoNegada, Negado) as e:
            self._erro(403, str(e))
        except (DadosInvalidos, ErroEscopo, LimiteInvalido, ValueError, KeyError, TypeError) as e:
            self._erro(400, str(e))
        except Exception:  # nunca devolve detalhe interno (seria uma "página de erro verbosa")
            self._erro(500, "erro interno")

    def do_GET(self):
        self._despachar("GET")

    def do_HEAD(self):
        self._despachar("GET")

    def do_POST(self):
        self._despachar("POST")

    def _metodo_recusado(self):
        self._corpo_lido = False
        try:
            self._guarda()
            self._erro(405, "método não permitido")
        except ErroHttp as e:
            self._erro(e.status, str(e))

    do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _metodo_recusado

    def _estatico(self, caminho: str):
        pasta = self.server.pasta_interface
        if pasta is None:
            raise ErroHttp(404, "interface desligada")
        if caminho in ("/", ""):
            caminho = "/index.html"
        decodificado = unquote(caminho)
        if "\\" in decodificado or "\x00" in decodificado or any(s in ("..", ".") for s in decodificado.split("/")):
            raise ErroHttp(404, "arquivo não encontrado")
        alvo = (pasta / decodificado.lstrip("/")).resolve()
        if not alvo.is_relative_to(pasta) or not alvo.is_file() or alvo.suffix.lower() not in TIPOS:
            raise ErroHttp(404, "arquivo não encontrado")
        self._enviar(200, alvo.read_bytes(), TIPOS[alvo.suffix.lower()])

    # ------------------------------------------------------------------ rotas
    @property
    def s(self) -> Servico:
        return self.server.servico

    def r_saude(self, u, c, q):
        saude = {"ok": True, "nome": "SentinelScope", "versao": __version__, "modo": "passivo",
                 "testes_ativos": False, "so_loopback": SO_LOOPBACK,
                 "primeiro_acesso": self.s.primeiro_acesso_aberto, "laboratorio": self.server.laboratorio_url}
        desafio = q.get("desafio", "")
        if self.server.segredo_instancia and re.fullmatch(r"[0-9a-f]{32,128}", desafio):
            # prova para o atalho de que esta porta é o app que gravou instancia.chave (veja __main__._ja_no_ar)
            saude["prova"] = hmac.new(self.server.segredo_instancia, desafio.encode("ascii"), hashlib.sha256).hexdigest()
        return 200, saude

    def r_primeiro_acesso(self, u, c, q):
        try:
            usuario, token = self.s.primeiro_acesso(c.get("nome"), c.get("codigo"))
        except Negado:
            if not self.s.primeiro_acesso_aberto:
                self._apagar_codigo()  # o código morreu (erros demais, ou usuário criado por fora)
            raise
        self._apagar_codigo()  # o código já foi usado: não fica no disco
        return 201, {"nome": usuario.nome, "papeis": sorted(usuario.papeis), "token": token}

    def _apagar_codigo(self) -> None:
        if self.server.arquivo_primeiro_acesso is not None:
            self.server.arquivo_primeiro_acesso.unlink(missing_ok=True)

    def r_eu(self, u, c, q):
        return 200, {"nome": u.nome, "papeis": sorted(u.papeis), "guia_visto": self.s.guia_visto(u),
                     "segundo_fator": self.s.fator.ativo(u.id), "precisa_2fa": self.s.precisa_2fa(u)}

    def r_entrar(self, u, c, q):
        try:
            return 200, self.s.entrar(self._token(), c.get("codigo"))
        except CodigoInvalido:
            raise
        except Negado as e:
            raise ErroHttp(401, str(e)) from None

    def r_sair(self, u, c, q):
        return 200, self.s.sair(self._token())

    def r_fator(self, u, c, q):
        return 200, self.s.situacao_fator(u)

    def r_fator_iniciar(self, u, c, q):
        return 200, self.s.iniciar_fator(u, c.get("codigo"))

    def r_fator_confirmar(self, u, c, q):
        return 200, self.s.confirmar_fator(u, c.get("codigo"))

    def r_fator_codigos(self, u, c, q):
        return 200, self.s.novos_codigos(u, c.get("codigo"))

    def r_fator_desativar(self, u, c, q):
        return 200, self.s.desativar_fator(u, c.get("codigo"))

    def r_fator_zerar(self, u, c, q, nome):
        return 200, self.s.zerar_fator(u, nome)

    def r_marcar_guia(self, u, c, q):
        return 200, self.s.marcar_guia_visto(u)

    def r_listar_usuarios(self, u, c, q):
        return 200, self.s.listar_usuarios(u)

    def r_criar_usuario(self, u, c, q):
        papeis = c.get("papeis")
        if not isinstance(papeis, list):
            raise ErroHttp(400, "papeis: lista de papéis")
        usuario, token = self.s.criar_usuario(c.get("nome"), papeis, autor=u)
        return 201, {"nome": usuario.nome, "papeis": sorted(usuario.papeis), "token": token}

    def r_desativar_usuario(self, u, c, q, nome):
        return 200, self.s.desativar_usuario(u, nome)

    def r_ferramentas(self, u, c, q):
        de_codigo = [{"id": b.id, "nome": f"{b.nome} {b.versao}", "finalidade": b.finalidade, "risco": b.risco,
                      "tipo": "codigo", **codigo.situacao(b.id)} for b in codigo.BINARIOS.values()]
        de_zap = [{"id": zap.FERRAMENTA_ZAP, "nome": f"{zap.NOME} {zap.VERSAO}", "finalidade": zap.FINALIDADE,
                   "risco": zap.RISCO, "tipo": "web", **zap.situacao()}]
        return 200, de_codigo + de_zap + [{"id": f.id, "nome": f.nome, "finalidade": f.finalidade, "risco": f.risco,
                                  "tipo": f.tipo, "ligada": f.ligada, "motivo_desligada": f.motivo_desligada}
                                 for f in CATALOGO]

    def r_listar_projetos(self, u, c, q):
        return 200, self.s.listar_projetos()

    def r_criar_projeto(self, u, c, q):
        campos = ("nome", "responsavel", "objetivo", "autorizacao_ref", "inicio", "fim", "confirmacao")
        return 201, self.s.criar_projeto(u, **{k: c.get(k) for k in campos})

    def r_ver_projeto(self, u, c, q, pid):
        p = self.s.projeto(int(pid))
        return 200, {**p, "frase_execucao": frase_execucao(p["nome"])}

    def r_ver_escopo(self, u, c, q, pid):
        esc = self.s.escopo(int(pid))
        return 200, {"hash": esc.hash, "itens": [{"efeito": i.efeito, "tipo": i.tipo, "valor": i.valor}
                                                 for i in esc.itens]}

    def r_adicionar_item(self, u, c, q, pid):
        item = self.s.adicionar_item(u, int(pid), c.get("efeito"), c.get("tipo"), c.get("valor"),
                                     c.get("observacao") or "")
        return 201, {"efeito": item.efeito, "tipo": item.tipo, "valor": item.valor}

    def r_verificar_alvo(self, u, c, q, pid):
        if c.get("pasta") is not None:
            return 200, self.s.verificar_alvo(u, int(pid), c.get("pasta"), tipo="pasta").como_dict()
        return 200, self.s.verificar_alvo(u, int(pid), c.get("url")).como_dict()

    def r_solicitar(self, u, c, q, pid):
        return 201, self.s.solicitar_execucao(u, int(pid), alvos=c.get("alvos"), confirmacao=c.get("confirmacao"),
                                              limites=c.get("limites"), modo=c.get("modo", "passivo"),
                                              ferramenta=c.get("ferramenta", "checagem-passiva"))

    def r_listar_execucoes(self, u, c, q, pid):
        return 200, self.s.execucoes(int(pid))

    def r_ver_execucao(self, u, c, q, eid):
        return 200, self.s.execucao(int(eid))

    def r_decidir(self, u, c, q, eid):
        return 200, self.s.decidir_execucao(u, int(eid), c.get("decisao"), c.get("justificativa"))

    def r_iniciar(self, u, c, q, eid):
        return 202, self.s.iniciar_execucao(u, int(eid), em_segundo_plano=True,
                                            max_redirecionamentos=int(c.get("max_redirecionamentos", 0)))

    def r_controlar(self, u, c, q, eid, acao):
        return 200, getattr(self.s, acao)(u, int(eid))

    def r_pendentes(self, u, c, q):
        return 200, self.s.pendentes()

    def r_continuar(self, u, c, q, eid):
        return 202, self.s.continuar_execucao(u, int(eid), em_segundo_plano=True)

    def r_encerrar(self, u, c, q, eid):
        return 200, self.s.encerrar_interrompida(u, int(eid))

    def r_desligar(self, u, c, q):
        interrompidas = self.s.desligar(u)
        # a resposta sai primeiro; o servidor para logo depois, noutra thread (shutdown() espera o laço do servidor)
        threading.Timer(0.3, self.server.shutdown).start()
        return 202, {"desligando": True, "interrompidas": interrompidas}

    def r_achados(self, u, c, q, pid):
        return 200, self.s.achados(int(pid))

    def r_relatorio(self, u, c, q, pid):  # POST: deixa rastro na trilha
        return 201, self.s.relatorio(u, int(pid))

    def r_evidencias(self, u, c, q, aid):
        return 200, self.s.evidencias(int(aid))

    def r_status_achado(self, u, c, q, aid):
        return 200, self.s.decidir_achado(u, int(aid), c.get("status"), c.get("justificativa"))

    def r_auditoria(self, u, c, q):
        projeto = int(q["projeto"]) if q.get("projeto") else None
        return 200, self.s.auditoria.listar(projeto, int(q.get("limite", 200)))

    def r_verificar_auditoria(self, u, c, q):
        r = self.s.auditoria.verificar()
        return 200, {"integra": r.integra, "total": r.total, "primeira_quebra": r.primeira_quebra, "motivo": r.motivo}


def servir_em_thread(api: ApiLocal) -> threading.Thread:
    t = threading.Thread(target=api.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t.start()
    return t
