"""Linha de comando do SentinelScope (tudo local).

    python -m sentinelscope app [--porta 8770] [--sem-laboratorio] [--sem-navegador]  # o app: API, interface e lab
    python -m sentinelscope usuario <nome> --papel operador [--papel aprovador]       # mostra o token UMA vez
    python -m sentinelscope api [--porta 8770]                                        # só API + interface
    python -m sentinelscope auditoria                                                 # confere a cadeia de hash
    python -m sentinelscope demo                                                      # fluxo inteiro, banco em memória

O banco fica fora da pasta do projeto (veja `sentinelscope/locais.py`; no Windows, %LOCALAPPDATA%\\SentinelScope);
`--banco` troca o caminho.
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import threading
import urllib.request
import webbrowser
from pathlib import Path

from . import locais
from .banco import Banco
from .erros import Negado
from .papeis import PAPEIS
from .servico import Servico

RAIZ = Path(__file__).resolve().parent.parent
HOST = "127.0.0.1"
PORTA_APP = 8770
PORTA_LABORATORIO = 8771
# aberto pelo atalho (pythonw): não há terminal. Medido ao carregar, antes de trocar a saída por um arquivo.
SEM_JANELA = sys.stdout is None or sys.stderr is None


def _banco(args) -> Path:
    return Path(args.banco) if args.banco else locais.banco_padrao()


def _usuario(args) -> int:
    srv = Servico(Banco(_banco(args)))
    usuario, token = srv.criar_usuario(args.nome, args.papel, por_sistema=True)
    print(f"Usuário {usuario.nome} criado com papéis: {', '.join(sorted(usuario.papeis))}.")
    print("Token (aparece só agora; guarde fora do git, nunca em arquivo do projeto):")
    print(token)
    return 0


def _api(args) -> int:
    from .api import ApiLocal
    srv = Servico(Banco(_banco(args)))
    codigo = srv.abrir_primeiro_acesso()
    api = ApiLocal(srv, porta=args.porta)
    print(f"SentinelScope em http://{HOST}:{api.porta}/ (só loopback; Ctrl+C para parar).")
    print("Modo passivo; testes ativos e ferramentas externas desligados.")
    if codigo:
        print(f"Nenhum usuário ainda. Código de primeiro acesso (vale até fechar): {codigo}")
    try:
        api.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        api.server_close()
    return 0


class _SemRedirecionar(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None  # quem responde na porta não manda o atalho para outro lugar


def _ja_no_ar(porta: int) -> bool | None:
    """True = o SentinelScope já responde na porta; None = a porta está com OUTRO programa; False = livre.
    Sem proxy do sistema (a pergunta é ao próprio computador), sem seguir redirecionamento, lendo no máximo 4 KB."""
    abridor = urllib.request.build_opener(urllib.request.ProxyHandler({}), _SemRedirecionar)
    try:
        with abridor.open(f"http://{HOST}:{porta}/api/saude", timeout=1.5) as r:
            corpo = json.loads(r.read(4096).decode("utf-8"))
        return True if isinstance(corpo, dict) and corpo.get("nome") == "SentinelScope" else None
    except Exception:  # noqa: BLE001 — qualquer resposta estranha: confere só se a porta está ocupada
        with socket.socket() as s:
            s.settimeout(0.5)
            return None if s.connect_ex((HOST, porta)) == 0 else False


def _abrir_navegador(url: str) -> None:
    """Edge em modo app (janela própria, como os outros atalhos); sem Edge, o navegador padrão."""
    if os.name == "nt":
        for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles")):
            edge = Path(base or "") / "Microsoft" / "Edge" / "Application" / "msedge.exe"
            if base and edge.is_file():
                subprocess.Popen([str(edge), f"--app={url}"], close_fds=True)
                return
    webbrowser.open(url)


def _pasta_privada(pasta: Path) -> Path:
    """Cria a pasta só para o dono (0700). No Windows, %LOCALAPPDATA% já é só do usuário e o modo não se aplica."""
    pasta.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name != "nt":
        os.chmod(pasta, 0o700)
    return pasta


def _escrever_privado(arquivo: Path, anexar: bool = False):
    """Arquivo só do dono (0600) desde a criação: o código ou o log nunca ficam legíveis por outro usuário."""
    bandeiras = os.O_WRONLY | os.O_CREAT | (os.O_APPEND if anexar else os.O_TRUNC) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(arquivo, bandeiras, 0o600)
    if os.name != "nt":
        os.fchmod(fd, 0o600)
    return open(fd, "a" if anexar else "w", encoding="utf-8", buffering=1)  # noqa: SIM115


def _saida_em_arquivo(pasta: Path) -> None:
    """Sem janela (pythonw), print e erro vão para logs/app.log; acima de 1 MB, o anterior vira app.log.1."""
    logs = _pasta_privada(_pasta_privada(pasta) / "logs")
    arq = logs / "app.log"
    if arq.exists() and arq.stat().st_size > 1_000_000:
        arq.replace(logs / "app.log.1")
    sys.stdout = sys.stderr = _escrever_privado(arq, anexar=True)  # vive com o processo


def _gravar_primeiro_acesso(arquivo: Path, codigo: str | None) -> None:
    if codigo is None:
        arquivo.unlink(missing_ok=True)  # já há usuário: código velho não fica no disco
        return
    _pasta_privada(arquivo.parent)
    with _escrever_privado(arquivo) as f:
        f.write("SentinelScope: código de primeiro acesso.\n"
                "Vale até o app fechar e some daqui quando for usado.\n\n"
                f"{codigo}\n")


def _app(args) -> int:
    banco = _banco(args)
    if SEM_JANELA:
        _saida_em_arquivo(banco.parent)
    url = f"http://{HOST}:{args.porta}/"
    no_ar = _ja_no_ar(args.porta)
    if no_ar:  # clicou no atalho com o app já aberto: só abre a janela
        if not args.sem_navegador:
            _abrir_navegador(url)
        return 0
    if no_ar is None:
        print(f"erro: a porta {args.porta} está com outro programa; feche-o ou use --porta", file=sys.stderr)
        return 1
    from .api import ApiLocal
    _pasta_privada(banco.parent)  # o banco nasce dentro de uma pasta só do dono
    srv = Servico(Banco(banco))
    arquivo = locais.arquivo_primeiro_acesso(banco)
    _gravar_primeiro_acesso(arquivo, srv.abrir_primeiro_acesso())
    lab = None
    if not args.sem_laboratorio:
        if str(RAIZ) not in sys.path:
            sys.path.insert(0, str(RAIZ))
        from laboratorio.servidor_lab import ServidorLaboratorio
        try:
            lab = ServidorLaboratorio(HOST, args.porta_laboratorio)
        except OSError as e:
            print(f"aviso: laboratório não subiu na porta {args.porta_laboratorio} ({e}); o app segue sem ele",
                  file=sys.stderr)
        else:
            threading.Thread(target=lab.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True).start()
    api = ApiLocal(srv, porta=args.porta, laboratorio_url=lab.url() if lab else None,
                   arquivo_primeiro_acesso=arquivo)
    print(f"SentinelScope em {url} (só loopback). Banco: {banco}")
    if lab:
        print(f"Laboratório local em {lab.url()}")
    if not args.sem_navegador:
        threading.Timer(0.5, _abrir_navegador, args=(url,)).start()
    try:
        api.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        api.server_close()
        if lab:
            lab.shutdown()
            lab.server_close()
    return 0


def _auditoria(args) -> int:
    r = Servico(Banco(_banco(args))).auditoria.verificar()
    if r.integra:
        print(f"Trilha íntegra: {r.total} evento(s).")
        return 0
    print(f"TRILHA ALTERADA a partir do evento {r.primeira_quebra}: {r.motivo}", file=sys.stderr)
    return 1


def _demo(args) -> int:
    """Fluxo inteiro num banco em memória, contra o laboratório local numa porta livre."""
    from datetime import datetime, timedelta, timezone

    if str(RAIZ) not in sys.path:
        sys.path.insert(0, str(RAIZ))
    from laboratorio.servidor_lab import Laboratorio

    from .projetos import formatar_horario, frase_criacao, frase_execucao

    srv = Servico(Banco(":memory:"))
    admin = srv.criar_usuario("admin-demo", ["admin"], por_sistema=True)[0]
    aprov = srv.criar_usuario("aprovadora-demo", ["aprovador"], por_sistema=True)[0]
    oper = srv.criar_usuario("operador-demo", ["operador"], por_sistema=True)[0]
    agora = datetime.now(timezone.utc)
    with Laboratorio() as lab:
        nome = "Demonstração no laboratório"
        p = srv.criar_projeto(admin, nome=nome, responsavel="Equipe de segurança (fictícia)",
                              objetivo="Mostrar a checagem passiva", autorizacao_ref="LAB-DEMO (fictício)",
                              inicio=formatar_horario(agora - timedelta(minutes=1)),
                              fim=formatar_horario(agora + timedelta(hours=1)), confirmacao=frase_criacao(nome))
        srv.adicionar_item(aprov, p["id"], "incluir", "ip", "127.0.0.1")
        srv.adicionar_item(aprov, p["id"], "incluir", "porta", str(lab.porta))
        alvos = [lab.url(c) for c in ("/", "/sobre", "/erro", "/antigo")] + ["http://127.0.0.1:22/"]
        print(f"Laboratório em {lab.url()}")
        try:
            srv.solicitar_execucao(oper, p["id"], alvos=alvos, confirmacao=frase_execucao(nome))
        except Exception as e:
            print(f"Solicitação com um alvo fora do escopo foi RECUSADA, como deve: {e}")
        ex = srv.solicitar_execucao(oper, p["id"], alvos=alvos[:-1], confirmacao=frase_execucao(nome),
                                    limites={"taxa_por_segundo": 5})
        srv.decidir_execucao(aprov, ex["id"], "aprovada", "laboratório local, demonstração")
        fim = srv.iniciar_execucao(oper, ex["id"])
        print(f"Execução {fim['estado']}: {fim['resumo_json']}")
        rotulo = {"critica": "CRÍTICA", "alta": "ALTA", "media": "MÉDIA", "baixa": "BAIXA", "informativa": "INFO"}
        for a in srv.achados(p["id"]):
            print(f"  [{rotulo[a['severidade']]:>7}] {a['titulo']}  ({a['local']})")
    r = srv.auditoria.verificar()
    print(f"Auditoria: {'íntegra' if r.integra else 'ALTERADA'} ({r.total} eventos).")
    return 0 if r.integra else 1


def main(argv=None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(prog="python -m sentinelscope", description="SentinelScope (só local, modo passivo)")
    ap.add_argument("--banco", default=None, help="arquivo SQLite (padrão: fora da pasta do projeto; veja locais.py)")
    sub = ap.add_subparsers(dest="comando", required=True)
    app = sub.add_parser("app", help="o app: API, interface e laboratório em 127.0.0.1, e abre a janela")
    app.add_argument("--porta", type=int, default=PORTA_APP)
    app.add_argument("--porta-laboratorio", type=int, default=PORTA_LABORATORIO)
    app.add_argument("--sem-laboratorio", action="store_true")
    app.add_argument("--sem-navegador", action="store_true")
    u = sub.add_parser("usuario", help="cria usuário e mostra o token uma vez")
    u.add_argument("nome")
    u.add_argument("--papel", action="append", choices=PAPEIS, required=True)
    a = sub.add_parser("api", help="sobe a API e a interface em 127.0.0.1")
    a.add_argument("--porta", type=int, default=PORTA_APP)
    sub.add_parser("auditoria", help="confere a cadeia de hash da trilha")
    sub.add_parser("demo", help="fluxo inteiro contra o laboratório local (banco em memória)")
    args = ap.parse_args(argv)
    try:
        comandos = {"app": _app, "usuario": _usuario, "api": _api, "auditoria": _auditoria, "demo": _demo}
        return comandos[args.comando](args)
    except (Negado, ValueError, OSError, RuntimeError) as e:  # recusa, dado inválido, porta ocupada: mensagem, sem rastreamento
        print(f"erro: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
