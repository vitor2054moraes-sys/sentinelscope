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
import hashlib
import hmac
import json
import os
import secrets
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


def _zerar_fator(args) -> int:
    """Perdeu o celular e os códigos, e não há outro admin com acesso: só quem está NESTE computador (dono da pasta
    de dados) tira o segundo fator. No próximo acesso, o admin entra com o token e cadastra de novo."""
    srv = Servico(Banco(_banco(args)))
    try:
        r = srv.zerar_fator(None, args.nome, por_sistema=True)
    except LookupError as e:
        print(f"erro: {e}", file=sys.stderr)
        return 1
    finally:
        srv.banco.fechar()
    print(f"Segundo fator de {r['nome']} {'zerado' if r['havia'] else 'não estava ativo'}; as sessões dele caíram.")
    return 0


def _api(args) -> int:
    from .api import ApiLocal
    banco = _banco(args)
    trava = _travar_instancia(locais.arquivo_trava_instancia(banco))
    if trava is None:
        _avisar(JA_ABERTO)
        return 1
    try:
        srv = Servico(Banco(banco))
        codigo = srv.abrir_primeiro_acesso()
        chave = locais.arquivo_chave_instancia(banco)
        segredo = secrets.token_bytes(32)
        api = ApiLocal(srv, porta=args.porta, segredo_instancia=segredo)
        _gravar_chave_instancia(chave, segredo)  # só depois do bind: porta ocupada não deixa chave para trás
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
            chave.unlink(missing_ok=True)
    finally:
        trava.close()
    return 0


JA_ABERTO = ("Já há um SentinelScope aberto com esta pasta de dados (talvez noutra porta). Use a janela dele, ou "
             "desligue-o, e abra de novo.")


def _travar_instancia(arquivo: Path):
    """Trava exclusiva da pasta de dados, guardada enquanto o processo vive (o sistema solta se ele cair). Sem ela,
    dois apps no mesmo banco marcariam como interrompida a execução viva do outro e trocariam o segredo um do
    outro. Devolve o arquivo aberto (feche para soltar) ou None se outro processo já tem a trava."""
    _pasta_privada(arquivo.parent)
    f = open(arquivo, "a+b")  # noqa: SIM115 — fica aberto de propósito
    try:
        if os.name == "nt":
            import msvcrt
            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        f.close()
        return None
    return f


class _SemRedirecionar(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None  # quem responde na porta não manda o atalho para outro lugar


LIVRE, NOSSO, OUTRO, SEM_PROVA = "livre", "nosso", "outro", "sem_prova"


def _ja_no_ar(porta: int, arquivo_chave: Path) -> str:
    """Quem está na porta: LIVRE; NOSSO (o app deste banco, que PROVOU ter o segredo de `instancia.chave`); OUTRO
    programa; ou SEM_PROVA (diz ser SentinelScope, mas não prova: pode ser um impostor esperando o token).

    A prova é HMAC-SHA256 de um desafio aleatório com o segredo que só o app no ar e o dono da pasta de dados leem.
    Sem proxy do sistema (a pergunta é ao próprio computador), sem seguir redirecionamento, lendo no máximo 4 KB."""
    desafio = secrets.token_hex(16)
    abridor = urllib.request.build_opener(urllib.request.ProxyHandler({}), _SemRedirecionar)
    try:
        with abridor.open(f"http://{HOST}:{porta}/api/saude?desafio={desafio}", timeout=1.5) as r:
            corpo = json.loads(r.read(4096).decode("utf-8"))
    except Exception:  # noqa: BLE001 — qualquer resposta estranha: confere só se a porta está ocupada
        with socket.socket() as s:
            s.settimeout(0.5)
            return OUTRO if s.connect_ex((HOST, porta)) == 0 else LIVRE
    if not isinstance(corpo, dict) or corpo.get("nome") != "SentinelScope":
        return OUTRO
    try:
        segredo = bytes.fromhex(arquivo_chave.read_text(encoding="ascii").strip())
    except (OSError, ValueError):
        return SEM_PROVA
    esperado = hmac.new(segredo, desafio.encode("ascii"), hashlib.sha256).hexdigest()
    prova = corpo.get("prova")
    return NOSSO if isinstance(prova, str) and hmac.compare_digest(prova, esperado) else SEM_PROVA


def _avisar(mensagem: str) -> None:
    """Erro para quem abriu pelo atalho: sem janela de terminal, vira uma caixa de aviso do Windows."""
    print(f"erro: {mensagem}", file=sys.stderr)
    if SEM_JANELA and os.name == "nt":
        import ctypes
        ctypes.windll.user32.MessageBoxW(None, mensagem, "SentinelScope", 0x30)  # 0x30 = ícone de aviso


def _gravar_chave_instancia(arquivo: Path, segredo: bytes | None = None) -> bytes:
    segredo = segredo or secrets.token_bytes(32)
    _pasta_privada(arquivo.parent)
    with _escrever_privado(arquivo) as f:
        f.write(segredo.hex() + "\n")
    return segredo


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
    chave = locais.arquivo_chave_instancia(banco)
    no_ar = _ja_no_ar(args.porta, chave)
    if no_ar == NOSSO:  # clicou no atalho com o app já aberto: só abre a janela
        if not args.sem_navegador:
            _abrir_navegador(url)
        return 0
    if no_ar == SEM_PROVA:
        _avisar(f"Na porta {args.porta} há um programa que se apresenta como SentinelScope, mas não provou ser este "
                "app (não tem o segredo da pasta de dados). Por segurança a janela não foi aberta: não digite seu "
                "token ali. Feche esse programa (Gerenciador de Tarefas) e abra o SentinelScope de novo.")
        return 1
    if no_ar == OUTRO:
        _avisar(f"A porta {args.porta} está com outro programa. Feche-o (ou use --porta) e abra o SentinelScope "
                "de novo.")
        return 1
    _pasta_privada(banco.parent)  # o banco nasce dentro de uma pasta só do dono
    trava = _travar_instancia(locais.arquivo_trava_instancia(banco))
    if trava is None:  # outro app no ar com esta pasta, noutra porta
        _avisar(JA_ABERTO)
        return 1
    try:
        return _app_no_ar(args, banco, url, chave)
    finally:
        trava.close()


def _app_no_ar(args, banco: Path, url: str, chave: Path) -> int:
    """O app de fato, já com a trava da pasta de dados."""
    from .api import ApiLocal
    srv = Servico(Banco(banco))
    interrompidas = srv.recuperar_interrompidas()  # só aqui, com a trava: nenhum outro app usa este banco
    if interrompidas:
        print(f"Execuções que ficaram pela metade, agora interrompidas: {interrompidas} (a interface pergunta se "
              "continua)")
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
    segredo = secrets.token_bytes(32)
    try:
        api = ApiLocal(srv, porta=args.porta, laboratorio_url=lab.url() if lab else None,
                       arquivo_primeiro_acesso=arquivo, segredo_instancia=segredo)
    except BaseException:
        if lab:
            lab.shutdown()
            lab.server_close()
        raise
    _gravar_chave_instancia(chave, segredo)  # só depois do bind: porta ocupada não deixa chave para trás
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
        chave.unlink(missing_ok=True)  # o app saiu do ar: o segredo dele não vale mais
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
    z = sub.add_parser("zerar-segundo-fator", help="tira o segundo fator de um usuário (perdeu o celular e os códigos)")
    z.add_argument("nome")
    a = sub.add_parser("api", help="sobe a API e a interface em 127.0.0.1")
    a.add_argument("--porta", type=int, default=PORTA_APP)
    sub.add_parser("auditoria", help="confere a cadeia de hash da trilha")
    sub.add_parser("demo", help="fluxo inteiro contra o laboratório local (banco em memória)")
    args = ap.parse_args(argv)
    try:
        comandos = {"app": _app, "usuario": _usuario, "zerar-segundo-fator": _zerar_fator, "api": _api, "auditoria": _auditoria, "demo": _demo}
        return comandos[args.comando](args)
    except (Negado, ValueError, OSError, RuntimeError) as e:  # recusa, dado inválido, porta ocupada: mensagem, sem rastreamento
        print(f"erro: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
