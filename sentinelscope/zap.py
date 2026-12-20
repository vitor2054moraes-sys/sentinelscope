"""OWASP ZAP ligado SÓ como spider + scanner passivo, SÓ contra o laboratório em 127.0.0.1.

Ok do adm de 16/12/2026 (CLAUDE.md): "O ZAP só entra no modo passivo/spider contra o laboratório; o scanner ativo
segue desligado". Ligado na sessão 04 (19/12/2026), com o "continue com os próximos passos" do adm para o passo 2 do
bilhete da sessão 02 ("rodar pelo Automation Framework com um plano que só tem spider e passivo").

Como fica contido (docs/05_seguranca_ameacas_testes.md, A27 a A31):
- **Instalação fixa:** o ZAP 2.17.1 e o Java Temurin 21.0.13.1 ficam na pasta de ferramentas de segurança; o sha256 de
  CADA arquivo das duas instalações entra numa impressão digital única, fixada aqui (outra instalação = não roda).
  Todos esses arquivos ficam abertos sem escrita durante toda a execução.
- **Plano gerado pelo app:** o Automation Framework recebe um plano escrito aqui, com uma lista FECHADA de jobs
  (passiveScan-config, spider, passiveScan-wait, report). Nada de activeScan, ajaxSpider, fuzz ou script; o spider não
  envia formulário (postForm/processForm falsos) nem lê robots.txt/sitemap.
- **Porteiro de escopo:** o ZAP não fala com a rede: o proxy de saída do plano é o porteiro do app, em 127.0.0.1, com
  usuário e senha sorteados a cada execução. Cada pedido passa pelo `Escopo.verificar_url`, pela porta do controle
  (pausa, parada, taxa, tetos) e sai pelo cliente fixado (`get_fixado`, que só conecta em loopback). Só GET; CONNECT
  (túnel, https) e qualquer outro método são recusados e anotados.
- **Vigia de rede:** a cada segundo o app confere as portas dos processos do Job Object (netstat do Windows). Porta
  aberta fora do loopback, conexão para fora de 127.0.0.1/::1 ou conexão direta a outra porta local (pulando o
  porteiro) = o processo morre na hora e a execução INTEIRA termina em erro (`ViolacaoDeRede`).
- **Processo contido:** `-cmd -silent` (sem checar atualização, sem notícias, sem telemetria), pasta de trabalho
  temporária própria (`-dir`, `user.home`, TEMP), ambiente mínimo, OAST só em 127.0.0.1, API desligada, Job Object,
  tempo-limite e parada que mata o processo.
- **Relatório:** só o JSON do próprio ZAP (traditional-json), lido com teto de tamanho e passado pela redação.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import http.client
import ipaddress
import json
import os
import re
import secrets
import socket
import subprocess
import tempfile
import threading
import time
from contextlib import ExitStack
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable

from .codigo import (MAX_ERRO, MAX_SAIDA, FerramentaIndisponivel, _abrir_sem_escrita, _conter, _fechar_trabalho,
                     _sha256, ambiente, pasta_ferramentas, sistema)
from .escopo import Decisao, ErroEscopo, Escopo, Resolvedor
from .http_fixado import ConexaoRecusada, FabricaConexao, fabrica_padrao, get_fixado
from .limites import ControleExecucao, ExecucaoParada, LimiteDoAlvo
from .passivo import Achado, ResultadoChecagem
from .projetos import ForaDoPeriodo
from .redacao import redigir_texto, redigir_url

FERRAMENTA_ZAP = "zap"
NOME = "OWASP ZAP"
VERSAO = "2.17.1"
VERSAO_JAVA = "21.0.13.1"
FINALIDADE = "spider e scanner passivo (o scanner ativo segue desligado), só contra o laboratório em 127.0.0.1"
RISCO = "R1"
PASTA_ZAP = "zap-2.17.1/ZAP_2.17.1"
PASTA_JAVA = "temurin-jre-21.0.13.1/jdk-21.0.13.1+2-jre"
JAR = "zap-2.17.1.jar"
# impressão digital de cada instalação: sha256 de "caminho\0sha256 do arquivo\n" de todos os arquivos, em ordem
# (calculada em 19/12/2026 sobre as instalações conferidas com o publicado em 16/12/2026; java.exe 780196e0…,
# zap-2.17.1.jar 6592d3a4…)
SHA_ZAP = {"win32-amd64": "56e82e7525547711c5203c66b7764d6c8ef49d0e34eabb7c61e46574b999a2d6"}
SHA_JAVA = {"win32-amd64": "f7689f8148987b54378018f9aaf38dcff2b63857f45249e427b2cc980b3b608d"}

JOBS_PERMITIDOS = ("passiveScan-config", "spider", "passiveScan-wait", "report")  # lista fechada, nessa ordem
SO_LOOPBACK_ZAP = True  # o ok do adm é só para o laboratório: mudar isto pede novo ok
MAX_ACHADOS_POR_ALVO = 200
MAX_INSTANCIAS = 3
MEMORIA_JAVA = "-Xmx512m"
INTERVALO_VIGIA_S = 1.0
MAX_TRATADORES = 16      # pedidos simultâneos ao porteiro (o resto recebe 503)
TEMPO_SOCKET_PORTEIRO = 20.0


class ViolacaoDeRede(RuntimeError):
    """O processo do ZAP abriu porta ou conexão que não devia (ou a vigia não conseguiu ver o processo). Não é um erro
    do alvo: a execução INTEIRA para e termina em "erro" (nunca "concluída")."""


_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection", "te", "trailer",
        "transfer-encoding", "upgrade", "content-length"}


# ------------------------------------------------------------------ instalação

def pasta_zap() -> Path:
    return pasta_ferramentas() / PASTA_ZAP


def pasta_java() -> Path:
    return pasta_ferramentas() / PASTA_JAVA


def executavel_java() -> Path:
    return pasta_java() / "bin" / ("java.exe" if os.name == "nt" else "java")


def _arquivos(raiz: Path) -> list[Path]:
    return sorted((p for p in raiz.rglob("*") if p.is_file()), key=lambda p: p.relative_to(raiz).as_posix())


def impressao(raiz: Path) -> str:
    """Um sha256 da instalação inteira (arquivo a mais, a menos ou trocado = outro valor)."""
    h = hashlib.sha256()
    for p in _arquivos(raiz):
        h.update(p.relative_to(raiz).as_posix().encode("utf-8") + b"\0" + _sha256(p).encode("ascii") + b"\n")
    return h.hexdigest()


def _assinatura(raiz: Path) -> tuple:
    infos = [p.stat() for p in _arquivos(raiz)]
    return (str(raiz), len(infos), sum(i.st_size for i in infos), max((i.st_mtime_ns for i in infos), default=0))


_conferidos: dict[tuple, str] = {}


def conferir(*, usar_cache: bool = False) -> Path:
    """Devolve o java.exe conferido (com o ZAP conferido junto), ou levanta FerramentaIndisponivel com o motivo."""
    for nome, raiz, fixos in ((f"Java Temurin {VERSAO_JAVA}", pasta_java(), SHA_JAVA), (f"{NOME} {VERSAO}", pasta_zap(), SHA_ZAP)):
        esperado = fixos.get(sistema())
        if not esperado:
            raise FerramentaIndisponivel(f"{nome}: sem impressão digital fixada para este sistema ({sistema()})")
        if not raiz.is_dir():
            raise FerramentaIndisponivel(f"{nome} não está instalado em {raiz}")
        try:
            chave = _assinatura(raiz)
            real = _conferidos.get(chave) if usar_cache else None
            if real is None:
                real = impressao(raiz)
                _conferidos[chave] = real
        except OSError:
            raise FerramentaIndisponivel(f"{nome}: não deu para ler a instalação") from None
        if real != esperado:
            raise FerramentaIndisponivel(f"{nome}: a instalação não é a fixada (sha256 diferente); não roda")
    return executavel_java()


def situacao() -> dict:
    try:
        conferir(usar_cache=True)
        return {"ligada": True, "versao": VERSAO, "motivo_desligada": ""}
    except FerramentaIndisponivel as e:
        return {"ligada": False, "versao": VERSAO, "motivo_desligada": str(e)}


def _travar_instalacao(pilha: ExitStack) -> None:
    """Abre sem escrita (Windows) TODOS os arquivos das duas instalações (umas 460 alças). Ficam travados até o fim
    da execução; a impressão é conferida de novo, sem cache, já com tudo travado."""
    travar = [*_arquivos(pasta_java()), *_arquivos(pasta_zap())]  # todos os arquivos das duas instalações
    try:
        for p in travar:
            pilha.enter_context(_abrir_sem_escrita(p))
    except OSError:
        raise FerramentaIndisponivel(f"{NOME}: não deu para abrir a instalação travada; não roda") from None
    for nome, raiz, fixos in (("Java", pasta_java(), SHA_JAVA), (NOME, pasta_zap(), SHA_ZAP)):
        if impressao(raiz) != fixos.get(sistema()):
            raise FerramentaIndisponivel(f"{nome}: a instalação não é a fixada (sha256 diferente); não roda")


# ------------------------------------------------------------------ alvo e plano

def motivo_fora_do_lab(decisao: Decisao) -> str:
    """'' se o alvo serve para o ZAP nesta etapa; senão o motivo. Vale além do escopo do projeto."""
    if not decisao.permitido or decisao.url is None:
        return decisao.motivo or "fora do escopo"
    if decisao.url.esquema != "http":
        return "o ZAP só roda em http:// nesta etapa (https pede túnel CONNECT, que o porteiro recusa)"
    if not decisao.ips or not all(ipaddress.ip_address(ip).is_loopback for ip in decisao.ips):
        return "o ZAP só roda contra o laboratório em 127.0.0.1/::1 nesta etapa (ok do adm de 16/12/2026)"
    return ""


def _q(texto: str) -> str:
    """Texto para o YAML do plano: JSON entre aspas é YAML válido (aspas duplas, escapes de JSON)."""
    return json.dumps(str(texto), ensure_ascii=True)


def plano(decisao: Decisao, *, porta_porteiro: int, usuario: str, senha: str, pasta_relatorio: Path,
          duracao_s: int) -> str:
    """O plano do Automation Framework. Só os jobs de JOBS_PERMITIDOS; o contexto é a origem do alvo."""
    url = decisao.url
    origem = f"{url.esquema}://{url.host_url}:{url.porta}"
    if "\\E" in origem:
        raise ErroEscopo("origem com sequência inválida para a expressão do contexto")
    minutos = max(1, min(10, duracao_s // 60 - 1))
    inclui = "^\\Q" + origem + "\\E(/.*)?$"  # \Q…\E: a origem vale como texto, não como expressão
    linhas = [
        "env:",
        "  contexts:",
        "    - name: \"sentinelscope\"",
        "      urls:",
        f"        - {_q(url.texto())}",
        "      includePaths:",
        f"        - {_q(inclui)}",
        "  parameters:",
        "    failOnError: true",
        "    failOnWarning: false",
        "    progressToStdout: true",
        f"    maxDuration: {max(60, int(duracao_s))}",
        "  proxy:",
        "    hostname: \"127.0.0.1\"",
        f"    port: {int(porta_porteiro)}",
        "    realm: \"sentinelscope\"",
        f"    username: {_q(usuario)}",
        f"    password: {_q(senha)}",
        "jobs:",
        "  - type: passiveScan-config",
        "    parameters:",
        "      scanOnlyInScope: true",
        "      maxAlertsPerRule: 10",
        "  - type: spider",
        "    parameters:",
        "      context: \"sentinelscope\"",
        f"      url: {_q(url.texto())}",
        f"      maxDuration: {minutos}",
        "      maxDepth: 3",
        "      maxChildren: 20",
        "      postForm: false",
        "      processForm: false",
        "      parseRobotsTxt: false",
        "      parseSitemapXml: false",
        "      parseSVNEntries: false",
        "      parseGit: false",
        "      handleODataParametersVisited: false",
        "      threadCount: 2",
        "  - type: passiveScan-wait",
        "    parameters:",
        f"      maxDuration: {minutos}",
        "  - type: report",
        "    parameters:",
        "      template: \"traditional-json\"",
        f"      reportDir: {_q(pasta_relatorio.as_posix())}",
        "      reportFile: \"relatorio\"",
    ]
    return "\n".join(linhas) + "\n"


def jobs_do_plano(texto: str) -> list[str]:
    return re.findall(r"^  - type: (\S+)$", texto, flags=re.M)


# ------------------------------------------------------------------ porteiro (proxy de saída do ZAP)

@dataclass
class _Estado:
    res: ResultadoChecagem
    trava: threading.Lock = field(default_factory=threading.Lock)
    parada: str = ""
    sem_credencial: int = 0
    pedidos: list[dict] = field(default_factory=list)   # tudo o que chegou (método, URL redigida, o que aconteceu)


class Porteiro:
    """Proxy HTTP em 127.0.0.1 que o ZAP usa como saída. Nada passa sem escopo, limites e cliente fixado."""

    def __init__(self, escopo: Escopo, controle: ControleExecucao, resolvedor: Resolvedor, res: ResultadoChecagem, *,
                 registrar: Callable[..., None], antes_de_cada: Callable[[], None],
                 fabrica: FabricaConexao = fabrica_padrao, so_loopback: bool = SO_LOOPBACK_ZAP):
        self.escopo = escopo
        self.controle = controle
        self.resolvedor = resolvedor
        self.registrar = registrar
        self.antes_de_cada = antes_de_cada
        self.fabrica = fabrica
        self.so_loopback = so_loopback
        self.usuario = "zap-" + secrets.token_hex(4)
        self.senha = secrets.token_urlsafe(24)
        self._esperado = "Basic " + base64.b64encode(f"{self.usuario}:{self.senha}".encode()).decode()
        self.estado = _Estado(res)
        self._servidor: ThreadingHTTPServer | None = None
        self._vagas = threading.BoundedSemaphore(MAX_TRATADORES)
        self.fechado = False  # depois do fim do alvo, nada mais sai (um pedido em andamento não conta mais)

    # --- ciclo
    def __enter__(self) -> "Porteiro":
        porteiro = self

        class Tratador(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"  # uma requisição por conexão
            timeout = TEMPO_SOCKET_PORTEIRO  # conexão parada não segura o tratador
            server_version = "SentinelScope-porteiro"
            sys_version = ""

            def log_message(self, *_a):
                pass

            def _tratar(self):
                if not porteiro._vagas.acquire(blocking=False):
                    status, motivo, cabecalhos, corpo = 503, "Ocupado", [], b""
                else:
                    try:
                        status, motivo, cabecalhos, corpo = porteiro.tratar(self.command, self.path, self.headers)
                    finally:
                        porteiro._vagas.release()
                self.send_response(status, motivo)
                for n, v in cabecalhos:
                    self.send_header(n, v)
                self.send_header("Content-Length", str(len(corpo)))
                self.send_header("Connection", "close")
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(corpo)

            do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_TRACE = do_CONNECT = _tratar

        self._servidor = ThreadingHTTPServer(("127.0.0.1", 0), Tratador)
        self._servidor.daemon_threads = False  # server_close() espera os tratadores (cada um tem prazo)
        self._servidor.block_on_close = True
        threading.Thread(target=self._servidor.serve_forever, name="porteiro-zap", daemon=True).start()
        return self

    def __exit__(self, *_exc) -> None:
        self.fechado = True
        if self._servidor is not None:
            self._servidor.shutdown()
            self._servidor.server_close()

    @property
    def porta(self) -> int:
        return self._servidor.server_address[1]

    @property
    def parada(self) -> str:
        return self.estado.parada

    # --- um pedido
    def _anotar(self, metodo: str, url: str, resultado: str) -> None:
        with self.estado.trava:
            if len(self.estado.pedidos) < 5000:
                self.estado.pedidos.append({"metodo": metodo[:16], "url": redigir_url(url)[:300], "resultado": resultado})

    def _bloquear(self, metodo: str, alvo: str, motivo: str, status: int = 403) -> tuple:
        item = {"alvo": redigir_url(alvo)[:300], "motivo": motivo, "metodo": metodo[:16]}
        with self.estado.trava:
            self.estado.res.bloqueios.append(item)
        self.registrar(acao="requisicao.bloqueada", resultado="bloqueado", detalhes={**item, "ferramenta": FERRAMENTA_ZAP})
        self._anotar(metodo, alvo, "bloqueado")
        return status, "Bloqueado pelo SentinelScope", [("Content-Type", "text/plain; charset=utf-8")], \
            f"bloqueado pelo porteiro do SentinelScope: {motivo}".encode("utf-8")

    def _parar(self, motivo: str) -> tuple:
        with self.estado.trava:
            if not self.estado.parada:
                self.estado.parada = motivo
        return 503, "Execucao parada", [("Content-Type", "text/plain; charset=utf-8")], b"execucao parada"

    def tratar(self, metodo: str, alvo: str, cabecalhos) -> tuple:
        if not hmac.compare_digest(str(cabecalhos.get("Proxy-Authorization", "")), self._esperado):
            with self.estado.trava:
                self.estado.sem_credencial += 1
            return 407, "Proxy Authentication Required", [("Proxy-Authenticate", 'Basic realm="sentinelscope"')], b""
        if self.estado.parada:
            return self._parar(self.estado.parada)
        if self.fechado:
            return 503, "Porteiro fechado", [], b""
        if metodo == "CONNECT":
            return self._bloquear(metodo, f"https://{alvo}/", "túnel CONNECT recusado (https e outros protocolos "
                                                               "ficam de fora nesta etapa)")
        if metodo != "GET":
            return self._bloquear(metodo, alvo, f"método {metodo[:16]} recusado: pelo ZAP só sai GET (nada de "
                                                "formulário nem escrita)", 405)
        if not re.match(r"^https?://", alvo, flags=re.I):
            return self._bloquear(metodo, alvo, "pedido sem URL absoluta", 400)
        try:
            self.antes_de_cada()
        except (ExecucaoParada, ForaDoPeriodo) as e:
            return self._parar(str(e))
        decisao = self.escopo.verificar_url(alvo, self.resolvedor)
        if not decisao.permitido:
            return self._bloquear(metodo, decisao.alvo, decisao.motivo)
        fora = motivo_fora_do_lab(decisao)
        if fora:
            return self._bloquear(metodo, decisao.alvo, fora)
        url = decisao.url
        try:
            with self.controle.requisicao(url.ativo):
                self.antes_de_cada()
                if self.fechado:  # o alvo terminou (ou o ZAP foi morto) enquanto este pedido esperava a vez
                    return 503, "Porteiro fechado", [], b""
                self.registrar(acao="requisicao.tentada", resultado="ok",
                               detalhes={"url": redigir_url(url.texto()), "ativo": url.ativo, "ferramenta": FERRAMENTA_ZAP})
                resp = get_fixado(decisao, tempo_limite=self.controle.limites.tempo_limite_s, fabrica=self.fabrica,
                                  so_loopback=self.so_loopback)
        except LimiteDoAlvo as e:
            with self.estado.trava:
                if not any(x.get("erro") == str(e) for x in self.estado.res.erros):
                    self.estado.res.erros.append({"alvo": url.ativo, "erro": str(e)})
            self._anotar(metodo, alvo, "limite do alvo")
            return 429, "Limite do alvo", [], b""
        except (ExecucaoParada, ForaDoPeriodo) as e:
            return self._parar(str(e))
        except (ConexaoRecusada, ErroEscopo) as e:
            return self._bloquear(metodo, decisao.alvo, str(e))
        except (OSError, ValueError, http.client.HTTPException) as e:
            erro = {"alvo": redigir_url(decisao.alvo)[:300], "erro": f"{type(e).__name__}: {redigir_texto(str(e))}"[:300]}
            with self.estado.trava:
                self.estado.res.erros.append(erro)
            self.registrar(acao="requisicao.erro", resultado="erro", detalhes=erro)
            self._anotar(metodo, alvo, "erro")
            return 502, "Erro no alvo", [], b""
        with self.estado.trava:
            self.estado.res.requisicoes += 1
        self.registrar(acao="requisicao.feita", resultado="ok",
                       detalhes={"url": redigir_url(url.texto()), "ativo": url.ativo, "ip": resp.ip, "status": resp.status,
                                 "ferramenta": FERRAMENTA_ZAP})
        self._anotar(metodo, url.texto(), f"HTTP {resp.status}")
        saida = [(n, v) for n, v in resp.cabecalhos if n.lower() not in _HOP]
        return resp.status, resp.motivo or "", saida, resp.corpo


# ------------------------------------------------------------------ vigia de rede (Windows)

def _host_porta(texto: str) -> tuple[str, str]:
    if texto.startswith("["):
        host, _, porta = texto[1:].partition("]:")
        return host.split("%")[0], porta
    host, _, porta = texto.rpartition(":")
    return host, porta


def _loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def violacoes(saida_netstat: str, pids, portas_permitidas=None) -> tuple[set[str], list[str]]:
    """Das linhas do `netstat -ano` dos processos `pids`: (endereços vistos, violações).

    Violação = porta local fora do loopback, ou o outro lado fora do loopback (o curinga 0.0.0.0:0 / [::]:0 / *:* de
    quem só escuta não conta). Com `portas_permitidas`, uma conexão em loopback também precisa ir para uma delas
    (porteiro, porta do ZAP) ou para uma porta que o próprio processo escuta, ou chegar numa porta dele: assim uma
    conexão direta do java a outro serviço local (pulando o porteiro) também é violação."""
    pids = {str(p) for p in ([pids] if isinstance(pids, int) else pids)}
    linhas = [c for c in (l.split() for l in saida_netstat.splitlines())
              if len(c) >= 4 and c[0].upper() in ("TCP", "UDP") and c[-1] in pids]
    escutas = set()
    for c in linhas:
        _, porta_r = _host_porta(c[2])
        if c[2] == "*:*" or porta_r == "0":
            escutas.add(_host_porta(c[1])[1])
    permitidas = None if portas_permitidas is None else {str(p) for p in portas_permitidas} | escutas
    vistos, ruins = set(), []
    for c in linhas:
        local, remoto = c[1], c[2]
        vistos.add(f"{c[0].upper()} {local} {remoto}")
        host_l, porta_l = _host_porta(local)
        if not _loopback(host_l):
            ruins.append(f"{c[0].upper()} porta local {local}")
        if remoto != "*:*":
            host_r, porta_r = _host_porta(remoto)
            curinga = porta_r == "0" and host_r in ("0.0.0.0", "::")
            if curinga:
                continue
            if not _loopback(host_r):
                ruins.append(f"{c[0].upper()} conexão para {remoto}")
            elif permitidas is not None and porta_r not in permitidas and porta_l not in escutas:
                ruins.append(f"{c[0].upper()} conexão direta para {remoto} (fora do porteiro)")
    return vistos, ruins


def _pids_do_trabalho(trabalho, pid: int) -> list[int]:
    """Os processos dentro do Job Object (o java e qualquer filho). Sem o trabalho: só o `pid`."""
    if not trabalho or os.name != "nt":
        return [pid]
    try:
        import ctypes
        from ctypes import wintypes

        class Lista(ctypes.Structure):
            _fields_ = [("Atribuidos", wintypes.DWORD), ("NaLista", wintypes.DWORD),
                        ("Ids", ctypes.c_size_t * 64)]

        k = ctypes.WinDLL("kernel32", use_last_error=True)
        k.QueryInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD,
                                                wintypes.LPVOID]
        lista = Lista()
        if not k.QueryInformationJobObject(trabalho, 3, ctypes.byref(lista), ctypes.sizeof(lista), None):
            return [pid]  # JobObjectBasicProcessIdList recusado: fica o java
        return sorted({pid, *(int(lista.Ids[i]) for i in range(min(lista.NaLista, 64)))})
    except (AttributeError, OSError, ValueError):
        return [pid]


def _netstat() -> str:
    raiz = os.environ.get("SystemRoot", r"C:\Windows")
    try:
        feito = subprocess.run([str(Path(raiz) / "System32" / "netstat.exe"), "-ano"], capture_output=True, timeout=20,
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.TimeoutExpired) as e:
        raise ViolacaoDeRede(f"vigia de rede: o netstat não rodou ({type(e).__name__}); processo encerrado") from None
    if feito.returncode != 0 or not feito.stdout.strip():
        raise ViolacaoDeRede(f"vigia de rede: o netstat falhou (código {feito.returncode}); processo encerrado")
    return feito.stdout.decode("utf-8", "replace")


# ------------------------------------------------------------------ rodar

@dataclass
class ExecucaoZap:
    codigo_saida: int
    relatorio: object
    segundos: float
    erro: str
    rede: set = field(default_factory=set)


def _porta_livre() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def argumentos(java: Path, trabalho: Path, porta_zap: int) -> list[str]:
    return [str(java), MEMORIA_JAVA, "-Djava.net.useSystemProxies=false", f"-Duser.home={trabalho}",
            f"-Djava.io.tmpdir={trabalho}", "-jar", str(pasta_zap() / JAR), "-cmd", "-silent",
            "-installdir", str(pasta_zap()), "-dir", str(trabalho / "home"), "-host", "127.0.0.1", "-port", str(porta_zap),
            "-config", "oast.callback.localaddr=127.0.0.1", "-config", "oast.callback.remoteaddr=127.0.0.1",
            "-config", "api.enabled=false", "-config", "api.uienabled=false",
            # sem isto o ZAP ignora o usuário e a senha do env.proxy e o porteiro responde 407 a tudo (visto em 19/12)
            "-config", "network.connection.httpProxy.authEnabled=true",
            "-autorun", str(trabalho / "plano.yaml")]


def rodar(decisao: Decisao, porteiro: Porteiro, *, tempo_limite_s: float, parar=lambda: False,
          netstat: Callable[[], str] = _netstat) -> ExecucaoZap:
    """Uma rodada do ZAP sobre o alvo, saindo só pelo porteiro. `parar()` verdadeiro mata o processo."""
    if os.name != "nt":
        raise FerramentaIndisponivel(f"{NOME}: nesta etapa só roda no Windows (a vigia de rede usa o netstat do Windows)")
    limite = max(60, int(tempo_limite_s))
    with tempfile.TemporaryDirectory(prefix="sentinelscope-zap-") as tmp, ExitStack() as pilha:
        trabalho = Path(tmp)
        (trabalho / "home").mkdir()
        texto = plano(decisao, porta_porteiro=porteiro.porta, usuario=porteiro.usuario, senha=porteiro.senha,
                      pasta_relatorio=trabalho, duracao_s=limite)
        if tuple(jobs_do_plano(texto)) != JOBS_PERMITIDOS:  # defesa em profundidade: o plano é só o permitido
            raise FerramentaIndisponivel("plano do ZAP fora da lista fechada de jobs; não roda")
        (trabalho / "plano.yaml").write_text(texto, encoding="utf-8")
        saida_arq = trabalho / "saida.txt"
        _travar_instalacao(pilha)
        java = executavel_java()
        inicio = time.monotonic()
        rede: set[str] = set()
        porta_zap = _porta_livre()
        permitidas = {porteiro.porta, porta_zap}
        viu_o_zap = False
        with open(saida_arq, "wb") as saida_f:
            proc = subprocess.Popen(argumentos(java, trabalho, porta_zap), cwd=trabalho, env=ambiente(trabalho),
                                    stdin=subprocess.DEVNULL, stdout=saida_f, stderr=subprocess.STDOUT,
                                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            job = _conter(proc)
            try:
                proxima_vigia = 0.0
                while proc.poll() is None:
                    if parar():
                        raise ExecucaoParada("parada durante o ZAP")
                    if porteiro.parada:
                        raise ExecucaoParada(porteiro.parada)
                    agora = time.monotonic()
                    if agora - inicio > limite + 30:
                        raise TimeoutError(f"o ZAP passou do tempo-limite ({limite} s)")
                    if saida_arq.stat().st_size > MAX_ERRO:
                        raise RuntimeError("saída do ZAP grande demais: parada no meio")
                    if agora >= proxima_vigia:
                        vistos, ruins = violacoes(netstat(), _pids_do_trabalho(job, proc.pid), permitidas)
                        rede |= vistos
                        viu_o_zap = viu_o_zap or any(f"127.0.0.1:{porta_zap} " in v for v in vistos)
                        if ruins:
                            raise ViolacaoDeRede("vigia de rede: o ZAP abriu porta ou conexão fora do permitido ("
                                                 + "; ".join(ruins[:3]) + "); processo encerrado")
                        proxima_vigia = agora + INTERVALO_VIGIA_S
                    time.sleep(0.1)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(15)
                _fechar_trabalho(job)
        segundos = round(time.monotonic() - inicio, 2)
        bruto = saida_arq.read_bytes()[-2000:].decode("utf-8", "replace")
        erro = redigir_texto(bruto.replace(porteiro.senha, "***").replace(porteiro.usuario, "***")).strip()
        if porteiro.parada:
            raise ExecucaoParada(porteiro.parada)
        if proc.returncode not in (0, 2):  # 0 = ok, 2 = terminou com aviso, 1 = erro (Automation Framework)
            raise RuntimeError(f"o ZAP saiu com código {proc.returncode}: {erro[-300:]}")
        if not viu_o_zap:  # a vigia nunca viu a porta do próprio ZAP: a leitura não serviu de prova
            raise ViolacaoDeRede(f"vigia de rede: não deu para ver as portas do processo do ZAP (porta {porta_zap}); "
                                 "sem essa prova, o resultado não vale")
        rel = trabalho / "relatorio.json"
        if not rel.exists():
            raise RuntimeError("o ZAP não gerou o relatório")
        if rel.stat().st_size > MAX_SAIDA:
            raise RuntimeError(f"relatório do ZAP grande demais (máximo {MAX_SAIDA // 1048576} MB)")
        try:
            relatorio = json.loads(rel.read_text(encoding="utf-8"))
        except ValueError:
            raise RuntimeError("relatório do ZAP não é JSON") from None
        if not isinstance(relatorio, dict):
            raise RuntimeError("relatório do ZAP vazio ou fora do formato esperado")
        return ExecucaoZap(proc.returncode, relatorio, segundos, erro, rede)


# ------------------------------------------------------------------ relatório -> achados

RISCO_ZAP = {"0": "informativa", "1": "baixa", "2": "media", "3": "alta"}
CONFIANCA_ZAP = {"1": "baixa", "2": "media", "3": "alta", "4": "alta"}


def _limpo(texto, n: int) -> str:
    """O ZAP escreve descrição e solução em HTML simples: tira as marcas, desfaz as entidades e passa pela redação."""
    t = re.sub(r"<[^>]{0,500}>", " ", str(texto or ""))
    t = re.sub(r"\s+", " ", html.unescape(t)).strip()
    return redigir_texto(t)[:n]


def achados_zap(relatorio, alvo: str) -> list[Achado]:
    if relatorio is None:
        return []
    if not isinstance(relatorio, dict) or not isinstance(relatorio.get("site", []), list):
        raise RuntimeError("relatório do ZAP fora do formato esperado (objeto com site)")
    saida: list[Achado] = []
    for site in relatorio.get("site", []):
        if not isinstance(site, dict) or not isinstance(site.get("alerts", []), list):
            continue
        for a in site.get("alerts", []):
            if not isinstance(a, dict) or str(a.get("confidence")) == "0":  # 0 = marcado como falso positivo
                continue
            regra = _limpo(a.get("alertRef") or a.get("pluginid"), 40) or "desconhecida"
            inst = [i for i in (a.get("instances") or []) if isinstance(i, dict)]
            uris = [redigir_url(str(i.get("uri", "")))[:200] for i in inst[:MAX_INSTANCIAS]]
            evid = [_limpo(i.get("evidence"), 200) for i in inst[:MAX_INSTANCIAS] if i.get("evidence")]
            refs = _limpo(a.get("reference"), 300)
            cwe = str(a.get("cweid") or "").strip()
            saida.append(Achado(
                regra_id=f"zap/{regra}", titulo=_limpo(a.get("name") or a.get("alert"), 200) or f"Alerta {regra}",
                severidade=RISCO_ZAP.get(str(a.get("riskcode")), "informativa"),
                confianca=CONFIANCA_ZAP.get(str(a.get("confidence")), "media"),
                ativo=alvo, local=uris[0] if uris else redigir_url(alvo),
                descricao=_limpo(a.get("desc"), 800) or "Alerta do scanner passivo do ZAP.",
                impacto=(f"Classe da falha: CWE-{cwe}. " if cwe.isdigit() and cwe != "0" else "")
                        + "O risco real depende de como a página é usada; o ZAP só observou as respostas.",
                recomendacao=(_limpo(a.get("solution"), 800) or "Veja a regra na documentação do ZAP.")
                             + (f" Referências: {refs}" if refs else ""),
                limitacoes=f"Scanner PASSIVO do {NOME} {VERSAO}: só lê as respostas das páginas que o spider achou "
                           "dentro do escopo (sem formulário, sem entrada de ataque). Pode ter falso positivo, e "
                           "o que o spider não alcançou não aparece.",
                evidencia=f"{_limpo(a.get('count') or len(inst), 10)} ocorrência(s); "
                          + "; ".join(uris) + (f"; trecho: {' | '.join(evid)}" if evid else ""),
                por_url=False))
            if len(saida) >= MAX_ACHADOS_POR_ALVO:
                return saida
    return saida


# ------------------------------------------------------------------ o executor que o serviço usa

class AnaliseZap:
    """Mesmo jeito da ChecagemPassiva e da AnaliseCodigo: o serviço usa as três igual."""

    def __init__(self, escopo: Escopo, controle: ControleExecucao, resolvedor: Resolvedor, *,
                 registrar: Callable[..., None], antes_de_cada: Callable[[], None],
                 fabrica: FabricaConexao = fabrica_padrao, netstat: Callable[[], str] = _netstat):
        self.escopo = escopo
        self.controle = controle
        self.resolvedor = resolvedor
        self.registrar = registrar
        self.antes_de_cada = antes_de_cada
        self.fabrica = fabrica
        self.netstat = netstat
        self.ultima_rede: set[str] = set()      # para os testes e a auditoria
        self.ultimos_pedidos: list[dict] = []

    def executar(self, alvos: list[str], ao_terminar_alvo=None) -> ResultadoChecagem:
        res = ResultadoChecagem()
        vistos: dict[str, Achado] = {}
        entregues: set[str] = set()
        try:
            for alvo in alvos:
                self._um_alvo(res, alvo, vistos)
                res.alvos_feitos.append(alvo)
                if ao_terminar_alvo is not None:
                    novos = [a for k, a in vistos.items() if k not in entregues]
                    entregues.update(a.chave_dedup for a in novos)
                    ao_terminar_alvo(alvo, novos, res)
        except (ExecucaoParada, ForaDoPeriodo) as e:
            res.parada = str(e)
            self.registrar(acao="execucao.interrompida", resultado="ok", detalhes={"motivo": str(e)})
        except FerramentaIndisponivel as e:
            res.parada = str(e)
            self.registrar(acao="ferramenta.recusada", resultado="negado", detalhes={"motivo": str(e)})
        res.achados = list(vistos.values())
        return res

    def _um_alvo(self, res: ResultadoChecagem, alvo: str, vistos: dict) -> None:
        self.antes_de_cada()
        decisao = self.escopo.verificar_url(alvo, self.resolvedor)
        motivo = motivo_fora_do_lab(decisao)
        if motivo:
            item = {"alvo": redigir_url(decisao.alvo)[:300], "motivo": motivo}
            res.bloqueios.append(item)
            self.registrar(acao="requisicao.bloqueada", resultado="bloqueado", detalhes=item)
            return
        self.registrar(acao="ferramenta.iniciar", resultado="ok",
                       detalhes={"ferramenta": FERRAMENTA_ZAP, "versao": VERSAO, "alvo": redigir_url(decisao.alvo),
                                 "jobs": list(JOBS_PERMITIDOS)})
        antes = res.requisicoes
        with Porteiro(self.escopo, self.controle, self.resolvedor, res, registrar=self.registrar,
                      antes_de_cada=self.antes_de_cada, fabrica=self.fabrica) as porteiro:
            try:
                feito = rodar(decisao, porteiro, tempo_limite_s=self.controle.restante_s(),
                              parar=lambda: self.controle.estado == "parada", netstat=self.netstat)
                novos = achados_zap(feito.relatorio, decisao.url.texto())
            except ViolacaoDeRede as e:
                self.registrar(acao="ferramenta.violacao", resultado="erro",
                               detalhes={"alvo": redigir_url(decisao.alvo)[:300], "erro": str(e)[:400]})
                raise  # nada de "concluída": sobe até o serviço, que grava a execução como "erro"
            except (RuntimeError, TimeoutError, OSError) as e:
                if isinstance(e, ExecucaoParada):
                    raise
                erro = {"alvo": redigir_url(decisao.alvo)[:300], "erro": redigir_texto(f"{type(e).__name__}: {e}")[:400]}
                res.erros.append(erro)
                self.registrar(acao="ferramenta.erro", resultado="erro", detalhes=erro)
                return
            finally:
                self.ultimos_pedidos = list(porteiro.estado.pedidos)
        self.ultima_rede = feito.rede
        if res.requisicoes == antes:  # o ZAP "terminou" sem conseguir pedir nada: relatório vazio não é resultado
            erro = {"alvo": redigir_url(decisao.alvo)[:300],
                    "erro": "o ZAP não fez nenhum pedido pelo porteiro (alvo fora do ar, limite já gasto ou proxy "
                            f"recusado {porteiro.estado.sem_credencial} vez(es) por falta de credencial)"}
            res.erros.append(erro)
            self.registrar(acao="ferramenta.erro", resultado="erro", detalhes=erro)
            return
        for a in novos:
            vistos.setdefault(a.chave_dedup, a)
        self.registrar(acao="ferramenta.executar", resultado="ok",
                       detalhes={"ferramenta": FERRAMENTA_ZAP, "versao": VERSAO, "alvo": redigir_url(decisao.alvo),
                                 "segundos": feito.segundos, "achados": len(novos),
                                 "pedidos_ao_porteiro": len(porteiro.estado.pedidos),
                                 "rede_do_processo": sorted(feito.rede)[:20]})
