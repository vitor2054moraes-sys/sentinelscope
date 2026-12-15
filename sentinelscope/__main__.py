"""Linha de comando do SentinelScope (tudo local).

    python -m sentinelscope usuario <nome> --papel operador [--papel aprovador]   # mostra o token UMA vez
    python -m sentinelscope api [--porta 8770]                                    # API + interface em 127.0.0.1
    python -m sentinelscope auditoria                                             # confere a cadeia de hash
    python -m sentinelscope demo                                                  # fluxo inteiro contra o laboratório

O banco fica em dados/sentinelscope.sqlite3 (fora do git); `--banco` troca o caminho.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .banco import Banco
from .erros import Negado
from .papeis import PAPEIS
from .servico import Servico

RAIZ = Path(__file__).resolve().parent.parent
BANCO_PADRAO = RAIZ / "dados" / "sentinelscope.sqlite3"


def _usuario(args) -> int:
    srv = Servico(Banco(args.banco))
    usuario, token = srv.criar_usuario(args.nome, args.papel, por_sistema=True)
    print(f"Usuário {usuario.nome} criado com papéis: {', '.join(sorted(usuario.papeis))}.")
    print("Token (aparece só agora; guarde fora do git, nunca em arquivo do projeto):")
    print(token)
    return 0


def _api(args) -> int:
    from .api import ApiLocal
    api = ApiLocal(Servico(Banco(args.banco)), porta=args.porta)
    print(f"SentinelScope em http://127.0.0.1:{api.porta}/ (só loopback; Ctrl+C para parar).")
    print("Modo passivo; testes ativos e ferramentas externas desligados.")
    try:
        api.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        api.server_close()
    return 0


def _auditoria(args) -> int:
    r = Servico(Banco(args.banco)).auditoria.verificar()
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
    ap.add_argument("--banco", default=str(BANCO_PADRAO), help="arquivo SQLite (padrão: dados/sentinelscope.sqlite3)")
    sub = ap.add_subparsers(dest="comando", required=True)
    u = sub.add_parser("usuario", help="cria usuário e mostra o token uma vez")
    u.add_argument("nome")
    u.add_argument("--papel", action="append", choices=PAPEIS, required=True)
    a = sub.add_parser("api", help="sobe a API e a interface em 127.0.0.1")
    a.add_argument("--porta", type=int, default=8770)
    sub.add_parser("auditoria", help="confere a cadeia de hash da trilha")
    sub.add_parser("demo", help="fluxo inteiro contra o laboratório local (banco em memória)")
    args = ap.parse_args(argv)
    try:
        return {"usuario": _usuario, "api": _api, "auditoria": _auditoria, "demo": _demo}[args.comando](args)
    except (Negado, ValueError, OSError) as e:  # recusa, dado inválido, porta ocupada: mensagem, sem rastreamento
        print(f"erro: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
