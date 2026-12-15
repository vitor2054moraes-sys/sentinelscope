"""Serviço da aplicação: junta banco, auditoria, papéis, escopo, limites e a checagem passiva.

Toda ação passa por aqui (a API e a linha de comando só chamam o serviço). Toda recusa por regra também é
registrada na auditoria, com resultado `negado`.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from typing import Callable

from . import adaptadores
from .auditoria import Auditoria
from .banco import Banco
from .erros import Negado
from .escopo import Decisao, ErroEscopo, Escopo, ItemEscopo, ResolvedorSoLocal, criar_item
from .http_fixado import FabricaConexao, fabrica_padrao
from .limites import ControleExecucao, ExecucaoParada, Limites, LimiteInvalido
from .papeis import PAPEIS, PermissaoNegada, Usuario, exigir
from .passivo import FERRAMENTA, MAX_REDIRECIONAMENTOS, ChecagemPassiva
from .projetos import (DadosInvalidos, Periodo, conferir_frase, formatar_horario, frase_criacao, frase_execucao,
                       texto_obrigatorio)
from .redacao import redigir_obj, redigir_url

MAX_ALVOS = 50
PAPEIS_PRIMEIRO_ACESSO = ("admin", "aprovador", "operador")
TENTATIVAS_PRIMEIRO_ACESSO = 5
MAX_LISTA_EXECUCOES = 100
RETENCAO_EVIDENCIA = timedelta(days=90)


class NaoEncontrado(LookupError):
    pass


class Conflito(Negado):
    pass


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class Servico:
    def __init__(self, banco: Banco, *, resolvedor: Callable | None = None,
                 relogio: Callable[[], datetime] | None = None, fabrica: FabricaConexao = fabrica_padrao,
                 so_loopback: bool | None = None):
        self.banco = banco
        self.resolvedor = resolvedor or ResolvedorSoLocal()
        self.agora = relogio or (lambda: datetime.now(timezone.utc))
        self.fabrica = fabrica
        self.so_loopback = so_loopback
        self.auditoria = Auditoria(banco, relogio=lambda: formatar_horario(self.agora()))
        self._controles: dict[int, ControleExecucao] = {}
        self._threads: dict[int, threading.Thread] = {}
        self._primeiro_acesso: dict | None = None
        self._trava_primeiro_acesso = threading.Lock()

    def _agora_txt(self) -> str:
        return formatar_horario(self.agora())

    def _negar(self, usuario: str, acao: str, erro: Exception, **campos) -> None:
        self.auditoria.registrar(usuario=usuario, acao=acao, resultado="negado",
                                 detalhes={"motivo": str(erro), **campos.pop("detalhes", {})}, **campos)

    # ------------------------------------------------------------------ usuários
    def criar_usuario(self, nome: str, papeis: list[str], *, autor: Usuario | None = None,
                      por_sistema: bool = False) -> tuple[Usuario, str]:
        """Cria usuário e devolve o token UMA vez (só o hash fica no banco). `por_sistema` = linha de comando local."""
        quem = "sistema" if por_sistema else (autor.nome if autor else "anonimo")
        try:
            if not por_sistema:
                exigir(autor, "usuario.gerenciar")
            nome = texto_obrigatorio("nome", nome, 64)
            # só ASCII: nome com acento não casaria a rota de desativar, e "аdmin" (cirílico) imitaria "admin"
            if not all(c.isascii() and (c.isalnum() or c in "-_.") for c in nome) or len(nome) < 2:
                raise DadosInvalidos("nome: use letras sem acento, números, - _ . (2 a 64)")
            papeis = sorted(set(papeis or []))
            if not papeis or any(p not in PAPEIS for p in papeis):
                raise DadosInvalidos(f"papéis válidos: {', '.join(PAPEIS)}")
            if self.banco.um("SELECT 1 FROM usuarios WHERE nome = ?", (nome,)):
                raise Conflito(f"usuário já existe: {nome}")
        except (Negado, DadosInvalidos) as e:
            self._negar(quem, "usuario.criar", e)
            raise
        token = secrets.token_urlsafe(32)
        try:
            with self.banco.transacao():  # usuário sem papel nunca fica pela metade
                cur = self.banco.executar("INSERT INTO usuarios (nome, token_hash, criado_em) VALUES (?, ?, ?)",
                                          (nome, hash_token(token), self._agora_txt()))
                uid = cur.lastrowid
                for p in papeis:
                    self.banco.executar("INSERT INTO papeis_usuario (usuario_id, papel) VALUES (?, ?)", (uid, p))
                self.auditoria.registrar(usuario=quem, acao="usuario.criar", resultado="ok",
                                         detalhes={"nome": nome, "papeis": papeis})
        except sqlite3.IntegrityError:  # outra chamada criou o mesmo nome entre a checagem e o INSERT
            erro = Conflito(f"usuário já existe: {nome}")
            self._negar(quem, "usuario.criar", erro)
            raise erro from None
        return Usuario(uid, nome, frozenset(papeis)), token

    def _usuario(self, linha) -> Usuario:
        papeis = {r["papel"] for r in self.banco.todos("SELECT papel FROM papeis_usuario WHERE usuario_id = ?",
                                                        (linha["id"],))}
        return Usuario(linha["id"], linha["nome"], frozenset(papeis))

    def autenticar(self, token: str | None) -> Usuario | None:
        if not token or len(token) > 200:
            return None
        linha = self.banco.um("SELECT * FROM usuarios WHERE token_hash = ? AND ativo = 1", (hash_token(token),))
        return self._usuario(linha) if linha else None

    def tem_usuarios(self) -> bool:
        return self.banco.um("SELECT 1 FROM usuarios LIMIT 1") is not None

    def listar_usuarios(self, autor: Usuario | None) -> list[dict]:
        exigir(autor, "usuario.gerenciar")
        linhas = self.banco.todos("SELECT * FROM usuarios ORDER BY id")
        return [{"nome": l["nome"], "papeis": sorted(self._usuario(l).papeis), "ativo": bool(l["ativo"]),
                 "criado_em": l["criado_em"]} for l in linhas]

    def desativar_usuario(self, autor: Usuario | None, nome: str) -> dict:
        """O token deixa de valer na hora. Não há reativar: quem precisa de acesso de novo ganha usuário novo."""
        quem = autor.nome if autor else "anonimo"
        try:
            exigir(autor, "usuario.gerenciar")
            alvo = self.usuario_por_nome(nome)
            if alvo.id == autor.id:
                raise Negado("ninguém desativa o próprio usuário (evita ficar sem admin)")
        except (Negado, NaoEncontrado) as e:
            self._negar(quem, "usuario.desativar", e, detalhes={"nome": str(nome)[:64]})
            raise
        with self.banco.transacao():
            # o autor foi autenticado antes da trava: dois admins desativando um ao outro ao mesmo tempo deixariam
            # o sistema sem admin. Só desativa quem AINDA está ativo; o outro pedido vira conflito.
            cur = self.banco.executar("UPDATE usuarios SET ativo = 0 WHERE id = ? AND EXISTS "
                                      "(SELECT 1 FROM usuarios WHERE id = ? AND ativo = 1)", (alvo.id, autor.id))
            if cur.rowcount == 1:
                self.auditoria.registrar(usuario=autor.nome, acao="usuario.desativar", resultado="ok",
                                         detalhes={"nome": alvo.nome})
        if cur.rowcount != 1:
            erro = Conflito(f"{autor.nome} não está mais ativo: nada foi desativado")
            self._negar(quem, "usuario.desativar", erro, detalhes={"nome": alvo.nome})
            raise erro
        return {"nome": alvo.nome, "ativo": False}

    # ------------------------------------------------------------------ primeiro acesso
    def abrir_primeiro_acesso(self) -> str | None:
        """Banco sem nenhum usuário: gera o código de primeiro acesso e o devolve UMA vez (só o hash fica, na
        memória). Com usuário no banco, não há primeiro acesso: devolve None."""
        with self._trava_primeiro_acesso:
            if self.tem_usuarios():
                self._primeiro_acesso = None
                return None
            codigo = secrets.token_urlsafe(12)
            self._primeiro_acesso = {"hash": hash_token(codigo), "tentativas": 0}
            return codigo

    @property
    def primeiro_acesso_aberto(self) -> bool:
        return self._primeiro_acesso is not None and not self.tem_usuarios()

    def primeiro_acesso(self, nome: str, codigo: str | None) -> tuple[Usuario, str]:
        """Cria o primeiro usuário (admin, aprovador e operador) com o código de `abrir_primeiro_acesso`.
        Depois de TENTATIVAS_PRIMEIRO_ACESSO códigos errados, o código morre: só abrindo o app de novo."""
        with self._trava_primeiro_acesso:
            estado = self._primeiro_acesso
            try:
                if estado is None or self.tem_usuarios():
                    raise Conflito("o primeiro acesso não está aberto (já existe usuário, ou o código expirou: "
                                   "feche e abra o app)")
                if not isinstance(codigo, str) or not hmac.compare_digest(hash_token(codigo.strip()), estado["hash"]):
                    estado["tentativas"] += 1
                    if estado["tentativas"] >= TENTATIVAS_PRIMEIRO_ACESSO:
                        self._primeiro_acesso = None
                        raise Negado("código errado demais vezes: feche e abra o app para gerar outro")
                    raise Negado("código de primeiro acesso não confere")
            except Negado as e:
                self._negar("primeiro-acesso", "usuario.primeiro_acesso", e)
                raise
            usuario, token = self.criar_usuario(nome, list(PAPEIS_PRIMEIRO_ACESSO), por_sistema=True)
            self._primeiro_acesso = None
            return usuario, token

    def usuario_por_nome(self, nome: str) -> Usuario:
        linha = self.banco.um("SELECT * FROM usuarios WHERE nome = ?", (nome,))
        if not linha:
            raise NaoEncontrado(f"usuário não encontrado: {nome}")
        return self._usuario(linha)

    # ------------------------------------------------------------------ projetos
    def criar_projeto(self, autor: Usuario | None, *, nome: str, responsavel: str, objetivo: str,
                      autorizacao_ref: str, inicio: str, fim: str, confirmacao: str | None) -> dict:
        quem = autor.nome if autor else "anonimo"
        try:
            exigir(autor, "projeto.criar")
            nome = texto_obrigatorio("nome", nome, 120)
            responsavel = texto_obrigatorio("responsável", responsavel, 200)
            objetivo = texto_obrigatorio("objetivo", objetivo, 1000)
            autorizacao_ref = texto_obrigatorio("referência da autorização", autorizacao_ref, 300)
            periodo = Periodo.de_texto(inicio, fim)
            frase = conferir_frase(confirmacao, frase_criacao(nome))
            if self.banco.um("SELECT 1 FROM projetos WHERE nome = ?", (nome,)):
                raise Conflito(f"projeto já existe: {nome}")
        except (Negado, DadosInvalidos) as e:
            self._negar(quem, "projeto.criar", e, detalhes={"nome": str(nome)[:120]})
            raise
        try:
            with self.banco.transacao():
                cur = self.banco.executar(
                    "INSERT INTO projetos (nome, responsavel, objetivo, autorizacao_ref, inicio, fim, frase_confirmacao, "
                    "confirmado_por, confirmado_em) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (nome, responsavel, objetivo, autorizacao_ref, formatar_horario(periodo.inicio),
                     formatar_horario(periodo.fim), frase, autor.id, self._agora_txt()))
                pid = cur.lastrowid
                self.auditoria.registrar(usuario=autor.nome, acao="projeto.criar", resultado="ok", projeto_id=pid,
                                         detalhes={"nome": nome, "inicio": formatar_horario(periodo.inicio),
                                                   "fim": formatar_horario(periodo.fim),
                                                   "confirmacao": "frase conferida"})
        except sqlite3.IntegrityError:
            erro = Conflito(f"projeto já existe: {nome}")
            self._negar(quem, "projeto.criar", erro, detalhes={"nome": str(nome)[:120]})
            raise erro from None
        return self.projeto(pid)

    def projeto(self, projeto_id: int) -> dict:
        linha = self.banco.um("SELECT * FROM projetos WHERE id = ?", (projeto_id,))
        if not linha:
            raise NaoEncontrado(f"projeto não encontrado: {projeto_id}")
        return dict(linha)

    def listar_projetos(self) -> list[dict]:
        return [dict(l) for l in self.banco.todos("SELECT * FROM projetos ORDER BY id")]

    def _periodo(self, projeto: dict) -> Periodo:
        return Periodo.de_texto(projeto["inicio"], projeto["fim"])

    def _exigir_projeto_vigente(self, projeto: dict) -> None:
        if projeto["estado"] != "ativo":
            raise Negado(f"projeto {projeto['nome']} está {projeto['estado']}")
        self._periodo(projeto).exigir_dentro(self.agora())

    # ------------------------------------------------------------------ escopo
    def adicionar_item(self, autor: Usuario | None, projeto_id: int, efeito: str, tipo: str, valor: str,
                       observacao: str = "") -> ItemEscopo:
        quem = autor.nome if autor else "anonimo"
        projeto = self.projeto(projeto_id)
        try:
            exigir(autor, "escopo.editar")
            if projeto["estado"] != "ativo":
                raise Negado("projeto encerrado: escopo não muda")
            item = criar_item(efeito, tipo, valor)
            if self.banco.um("SELECT 1 FROM escopo_itens WHERE projeto_id = ? AND efeito = ? AND tipo = ? AND valor = ?",
                             (projeto_id, item.efeito, item.tipo, item.valor)):
                raise Conflito(f"item já está no escopo: {item.efeito} {item.tipo} {item.valor}")
        except (Negado, ErroEscopo) as e:
            self._negar(quem, f"escopo.{efeito if efeito in ('incluir', 'excluir') else 'item'}", e,
                        projeto_id=projeto_id, detalhes={"tipo": str(tipo)[:20], "valor": redigir_url(str(valor))[:300]})
            raise
        self.banco.executar("INSERT INTO escopo_itens (projeto_id, efeito, tipo, valor, observacao, criado_por, "
                            "criado_em) VALUES (?, ?, ?, ?, ?, ?, ?)",
                            (projeto_id, item.efeito, item.tipo, item.valor, (observacao or "")[:300], autor.id,
                             self._agora_txt()))
        escopo = self.escopo(projeto_id)
        self.auditoria.registrar(usuario=autor.nome, acao=f"escopo.{item.efeito}", resultado="ok",
                                 projeto_id=projeto_id, escopo_hash=escopo.hash,
                                 detalhes={"tipo": item.tipo, "valor": item.valor})
        return item

    def escopo(self, projeto_id: int) -> Escopo:
        linhas = self.banco.todos("SELECT efeito, tipo, valor FROM escopo_itens WHERE projeto_id = ?", (projeto_id,))
        return Escopo(ItemEscopo(l["efeito"], l["tipo"], l["valor"]) for l in linhas)

    def verificar_alvo(self, usuario: Usuario | None, projeto_id: int, alvo: str) -> Decisao:
        exigir(usuario, "ler")
        escopo = self.escopo(projeto_id)
        decisao = escopo.verificar_url(alvo, self.resolvedor)
        self.auditoria.registrar(usuario=usuario.nome, acao="escopo.verificar", projeto_id=projeto_id,
                                 resultado="ok" if decisao.permitido else "bloqueado", escopo_hash=escopo.hash,
                                 detalhes={"alvo": redigir_url(str(alvo))[:300], "motivo": decisao.motivo})
        return decisao

    # ------------------------------------------------------------------ execuções
    def solicitar_execucao(self, autor: Usuario | None, projeto_id: int, *, alvos: list[str],
                           confirmacao: str | None, limites: dict | None = None, modo: str = "passivo",
                           ferramenta: str = FERRAMENTA) -> dict:
        quem = autor.nome if autor else "anonimo"
        projeto = self.projeto(projeto_id)
        escopo = self.escopo(projeto_id)
        try:
            exigir(autor, "execucao.solicitar")
            if modo != "passivo":
                raise Negado("testes ativos estão desligados nesta etapa (só com o ok do adm, depois do portão)")
            if ferramenta != FERRAMENTA:
                adaptadores.obter(ferramenta).executar()  # levanta FerramentaDesligada com o motivo
            self._exigir_projeto_vigente(projeto)
            frase = conferir_frase(confirmacao, frase_execucao(projeto["nome"]))
            lim = Limites.de_dict(limites)
            if not isinstance(alvos, list) or not alvos or len(alvos) > MAX_ALVOS or \
                    not all(isinstance(a, str) for a in alvos):
                raise DadosInvalidos(f"alvos: lista de 1 a {MAX_ALVOS} URLs")
            bloqueados = []
            for a in alvos:
                d = escopo.verificar_url(a, self.resolvedor)
                if not d.permitido:
                    bloqueados.append({"alvo": redigir_url(a)[:300], "motivo": d.motivo})
            if bloqueados:
                raise Negado(f"{len(bloqueados)} alvo(s) fora do escopo: "
                             + "; ".join(f"{b['alvo']} ({b['motivo']})" for b in bloqueados))
        except (Negado, DadosInvalidos, LimiteInvalido, KeyError) as e:
            self._negar(quem, "execucao.solicitar", e, projeto_id=projeto_id, escopo_hash=escopo.hash,
                        ferramenta=str(ferramenta)[:40])
            raise
        cur = self.banco.executar(
            "INSERT INTO execucoes (projeto_id, ferramenta, modo, alvos_json, limites_json, escopo_hash, solicitada_por,"
            " solicitada_em, frase_confirmacao, estado) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'aguardando_aprovacao')",
            (projeto_id, ferramenta, modo, json.dumps(alvos, ensure_ascii=False), json.dumps(lim.como_dict()),
             escopo.hash, autor.id, self._agora_txt(), frase))
        eid = cur.lastrowid
        self.auditoria.registrar(usuario=autor.nome, acao="execucao.solicitar", resultado="ok", projeto_id=projeto_id,
                                 ferramenta=ferramenta, escopo_hash=escopo.hash, configuracao=lim.como_dict(),
                                 detalhes={"execucao_id": eid, "alvos": [redigir_url(a) for a in alvos],
                                           "modo": modo})
        return self.execucao(eid)

    def execucao(self, execucao_id: int) -> dict:
        linha = self.banco.um("SELECT * FROM execucoes WHERE id = ?", (execucao_id,))
        if not linha:
            raise NaoEncontrado(f"execução não encontrada: {execucao_id}")
        dados = dict(linha)
        controle = self._controles.get(execucao_id)
        if controle:
            dados["progresso"] = {"estado_controle": controle.estado, "requisicoes": controle.total}
        return dados

    def execucoes(self, projeto_id: int, limite: int = MAX_LISTA_EXECUCOES) -> list[dict]:
        self.projeto(projeto_id)
        limite = max(1, min(int(limite), MAX_LISTA_EXECUCOES))
        ids = [l["id"] for l in self.banco.todos("SELECT id FROM execucoes WHERE projeto_id = ? ORDER BY id DESC "
                                                 "LIMIT ?", (projeto_id, limite))]
        return [self.execucao(i) for i in ids]

    def decidir_execucao(self, aprovador: Usuario | None, execucao_id: int, decisao: str, justificativa: str) -> dict:
        quem = aprovador.nome if aprovador else "anonimo"
        ex = self.execucao(execucao_id)
        try:
            exigir(aprovador, "execucao.aprovar")
            if decisao not in ("aprovada", "recusada"):
                raise DadosInvalidos("decisão: aprovada ou recusada")
            justificativa = texto_obrigatorio("justificativa", justificativa, 1000)
            if ex["estado"] != "aguardando_aprovacao":
                raise Conflito(f"execução está {ex['estado']}, não aguardando aprovação")
            autoaprovacao = aprovador.id == ex["solicitada_por"]
            if autoaprovacao and ex["modo"] != "passivo":
                raise Negado("execução ativa precisa ser aprovada por outra pessoa")
        except (Negado, DadosInvalidos) as e:
            self._negar(quem, "execucao.decidir", e, projeto_id=ex["projeto_id"], detalhes={"execucao_id": execucao_id})
            raise
        with self.banco.transacao():
            # a leitura de cima foi sem trava: duas decisões ao mesmo tempo passam por ela. Quem muda o estado é só
            # quem achar a execução AINDA aguardando; a outra vira conflito (e nada dela entra no banco).
            cur = self.banco.executar("UPDATE execucoes SET estado = ? WHERE id = ? AND estado = 'aguardando_aprovacao'",
                                      (decisao, execucao_id))
            if cur.rowcount == 1:
                self.banco.executar("INSERT INTO aprovacoes (execucao_id, aprovador_id, decisao, justificativa, "
                                    "decidido_em) VALUES (?, ?, ?, ?, ?)",
                                    (execucao_id, aprovador.id, decisao, justificativa, self._agora_txt()))
                self.auditoria.registrar(usuario=aprovador.nome,
                                         acao=f"execucao.{'aprovar' if decisao == 'aprovada' else 'recusar'}",
                                         resultado="ok", projeto_id=ex["projeto_id"], ferramenta=ex["ferramenta"],
                                         escopo_hash=ex["escopo_hash"],
                                         detalhes={"execucao_id": execucao_id, "justificativa": justificativa,
                                                   "autoaprovacao": autoaprovacao})
        if cur.rowcount != 1:
            erro = Conflito("execução já foi decidida por outra chamada")
            self._negar(quem, "execucao.decidir", erro, projeto_id=ex["projeto_id"], detalhes={"execucao_id": execucao_id})
            raise erro
        return self.execucao(execucao_id)

    def iniciar_execucao(self, autor: Usuario | None, execucao_id: int, *, em_segundo_plano: bool = False,
                         max_redirecionamentos: int = 0) -> dict:
        quem = autor.nome if autor else "anonimo"
        ex = self.execucao(execucao_id)
        projeto = self.projeto(ex["projeto_id"])
        escopo = self.escopo(ex["projeto_id"])
        try:
            exigir(autor, "execucao.iniciar")
            if ex["estado"] in ("aguardando_aprovacao", "recusada"):
                raise Negado(f"execução sem aprovação (estado: {ex['estado']})")
            if ex["estado"] != "aprovada":
                raise Conflito(f"execução já saiu do estado aprovada (estado: {ex['estado']})")
            aprov = self.banco.um("SELECT 1 FROM aprovacoes WHERE execucao_id = ? AND decisao = 'aprovada'",
                                  (execucao_id,))
            if not aprov:
                raise Negado("execução sem registro de aprovação")
            if ex["modo"] != "passivo" or ex["ferramenta"] != FERRAMENTA:
                raise Negado("só a checagem passiva está ligada nesta etapa")
            self._exigir_projeto_vigente(projeto)
            if escopo.hash != ex["escopo_hash"]:
                raise Negado("o escopo mudou depois da solicitação: peça nova execução e nova aprovação")
            if not 0 <= int(max_redirecionamentos) <= MAX_REDIRECIONAMENTOS:
                raise DadosInvalidos(f"max_redirecionamentos entre 0 e {MAX_REDIRECIONAMENTOS}")
        except (Negado, DadosInvalidos) as e:
            self._negar(quem, "execucao.iniciar", e, projeto_id=ex["projeto_id"], escopo_hash=escopo.hash,
                        detalhes={"execucao_id": execucao_id})
            raise
        limites = Limites.de_dict(json.loads(ex["limites_json"]))
        controle = ControleExecucao(limites)
        config = {"limites": limites.como_dict(), "max_redirecionamentos": int(max_redirecionamentos)}
        with self.banco.transacao():
            # a checagem de estado de cima foi sem trava: dois "iniciar" ao mesmo tempo passam por ela. Só quem
            # mudar o estado de 'aprovada' para 'executando' ganha o controle; o outro vira conflito, sem tráfego.
            cur = self.banco.executar("UPDATE execucoes SET estado = 'executando', iniciada_em = ? "
                                      "WHERE id = ? AND estado = 'aprovada'", (self._agora_txt(), execucao_id))
            if cur.rowcount == 1:
                self.auditoria.registrar(usuario=autor.nome, acao="execucao.iniciar", resultado="ok",
                                         projeto_id=ex["projeto_id"], ferramenta=ex["ferramenta"],
                                         escopo_hash=escopo.hash, configuracao=config,
                                         detalhes={"execucao_id": execucao_id})
                self._controles[execucao_id] = controle
                controle.iniciar()
        if cur.rowcount != 1:
            erro = Conflito("execução já foi iniciada por outra chamada")
            self._negar(quem, "execucao.iniciar", erro, projeto_id=ex["projeto_id"], escopo_hash=escopo.hash,
                        detalhes={"execucao_id": execucao_id})
            raise erro
        trabalho = lambda: self._rodar(autor, ex, projeto, escopo, controle, int(max_redirecionamentos), config)
        if em_segundo_plano:
            t = threading.Thread(target=trabalho, name=f"execucao-{execucao_id}", daemon=True)
            self._threads[execucao_id] = t
            t.start()
            return self.execucao(execucao_id)
        trabalho()
        return self.execucao(execucao_id)

    def _rodar(self, autor: Usuario, ex: dict, projeto: dict, escopo: Escopo, controle: ControleExecucao,
               max_redirecionamentos: int, config: dict) -> None:
        eid, pid = ex["id"], ex["projeto_id"]
        periodo = self._periodo(projeto)

        def registrar(*, acao: str, resultado: str, detalhes: dict | None = None):
            self.auditoria.registrar(usuario=autor.nome, acao=acao, resultado=resultado, projeto_id=pid,
                                     ferramenta=ex["ferramenta"], escopo_hash=escopo.hash,
                                     detalhes={"execucao_id": eid, **(detalhes or {})})

        def antes_de_cada():
            periodo.exigir_dentro(self.agora())
            atual = self.escopo(pid).hash
            if atual != escopo.hash:  # uma exclusão nova vale já, não só na próxima execução
                raise ExecucaoParada(f"o escopo mudou durante a execução ({escopo.hash[:12]} -> {atual[:12]})")

        checagem = ChecagemPassiva(escopo, controle, self.resolvedor, registrar=registrar,
                                   antes_de_cada=antes_de_cada, fabrica=self.fabrica,
                                   max_redirecionamentos=max_redirecionamentos, so_loopback=self.so_loopback)
        try:
            resultado = checagem.executar(json.loads(ex["alvos_json"]))
            self._gravar_achados(pid, eid, resultado.achados)
            estado = "parada" if (resultado.parada or controle.estado == "parada") else "concluida"
            controle.concluir()
            resumo = resultado.resumo()
            status_audit = "ok"
        except Exception as e:  # erro inesperado: a execução para e o erro vai (redigido) para a auditoria
            controle.parar(f"erro: {type(e).__name__}")
            estado, resumo, status_audit = "erro", {"erro": f"{type(e).__name__}: {e}"}, "erro"
        resumo = redigir_obj(resumo)
        try:
            with self.banco.transacao():
                self.banco.executar("UPDATE execucoes SET estado = ?, terminada_em = ?, resumo_json = ? WHERE id = ?",
                                    (estado, self._agora_txt(), json.dumps(resumo, ensure_ascii=False), eid))
                self.auditoria.registrar(usuario=autor.nome, acao="execucao.terminar", resultado=status_audit,
                                         projeto_id=pid, ferramenta=ex["ferramenta"], escopo_hash=escopo.hash,
                                         configuracao=config,
                                         detalhes={"execucao_id": eid, "estado": estado, "resumo": resumo})
        except Exception as e:  # a gravação final falhou: tenta ao menos deixar o erro na trilha
            try:
                self.auditoria.registrar(usuario=autor.nome, acao="execucao.terminar", resultado="erro",
                                         projeto_id=pid, ferramenta=ex["ferramenta"], escopo_hash=escopo.hash,
                                         detalhes={"execucao_id": eid, "erro": f"gravação final: {type(e).__name__}"})
            except Exception:
                pass
            raise
        finally:  # a execução acabou: este processo não guarda mais o controle nem a thread
            self._controles.pop(eid, None)
            self._threads.pop(eid, None)

    def _gravar_achados(self, projeto_id: int, execucao_id: int, achados) -> None:
        agora = self._agora_txt()
        reter = formatar_horario(self.agora() + RETENCAO_EVIDENCIA)
        with self.banco.trava:
            for a in achados:
                linha = self.banco.um("SELECT id FROM achados WHERE projeto_id = ? AND chave_dedup = ?",
                                      (projeto_id, a.chave_dedup))
                if linha:
                    aid = linha["id"]
                    self.banco.executar("UPDATE achados SET ultima_vez = ? WHERE id = ?", (agora, aid))
                else:
                    aid = self.banco.executar(
                        "INSERT INTO achados (projeto_id, execucao_id, regra_id, titulo, severidade, confianca, ativo, "
                        "local, descricao, impacto, recomendacao, limitacoes, chave_dedup, primeira_vez, ultima_vez) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (projeto_id, execucao_id, a.regra_id, a.titulo, a.severidade, a.confianca, a.ativo, a.local,
                         a.descricao, a.impacto, a.recomendacao, a.limitacoes, a.chave_dedup, agora, agora)).lastrowid
                conteudo = a.evidencia[:4096]
                self.banco.executar(
                    "INSERT INTO evidencias (achado_id, execucao_id, tipo, conteudo_redigido, sha256, criada_em, "
                    "reter_ate) VALUES (?, ?, 'resposta_http', ?, ?, ?, ?)",
                    (aid, execucao_id, conteudo, hashlib.sha256(conteudo.encode("utf-8")).hexdigest(), agora, reter))

    def esperar(self, execucao_id: int, tempo: float = 30.0) -> dict:
        t = self._threads.get(execucao_id)
        if t:
            t.join(tempo)
        return self.execucao(execucao_id)

    def _controlar(self, autor: Usuario | None, execucao_id: int, acao: str) -> dict:
        quem = autor.nome if autor else "anonimo"
        ex = self.execucao(execucao_id)
        try:
            exigir(autor, "execucao.controlar")
            controle = self._controles.get(execucao_id)
            if controle is None:
                raise Conflito("execução não está rodando neste processo")
        except Negado as e:
            self._negar(quem, f"execucao.{acao}", e, projeto_id=ex["projeto_id"], detalhes={"execucao_id": execucao_id})
            raise
        if acao == "pausar":
            controle.pausar()
        elif acao == "retomar":
            controle.retomar()
        else:
            controle.parar(f"parada por {autor.nome}")
        novo = {"pausada": "pausada", "executando": "executando", "parada": "parada"}.get(controle.estado)
        if novo and ex["estado"] in ("executando", "pausada"):
            self.banco.executar("UPDATE execucoes SET estado = ? WHERE id = ? AND estado IN ('executando', 'pausada')",
                                (novo, execucao_id))
        self.auditoria.registrar(usuario=autor.nome, acao=f"execucao.{acao}", resultado="ok",
                                 projeto_id=ex["projeto_id"], ferramenta=ex["ferramenta"],
                                 escopo_hash=ex["escopo_hash"],
                                 detalhes={"execucao_id": execucao_id, "estado": controle.estado})
        return self.execucao(execucao_id)

    def pausar(self, autor, execucao_id):
        return self._controlar(autor, execucao_id, "pausar")

    def retomar(self, autor, execucao_id):
        return self._controlar(autor, execucao_id, "retomar")

    def parar(self, autor, execucao_id):
        return self._controlar(autor, execucao_id, "parar")

    # ------------------------------------------------------------------ achados
    def achados(self, projeto_id: int) -> list[dict]:
        return [dict(l) for l in self.banco.todos("SELECT * FROM achados WHERE projeto_id = ? ORDER BY id",
                                                   (projeto_id,))]

    def evidencias(self, achado_id: int) -> list[dict]:
        return [dict(l) for l in self.banco.todos("SELECT * FROM evidencias WHERE achado_id = ? ORDER BY id",
                                                   (achado_id,))]

    def decidir_achado(self, autor: Usuario | None, achado_id: int, status: str, justificativa: str) -> dict:
        quem = autor.nome if autor else "anonimo"
        linha = self.banco.um("SELECT * FROM achados WHERE id = ?", (achado_id,))
        if not linha:
            raise NaoEncontrado(f"achado não encontrado: {achado_id}")
        try:
            exigir(autor, "achado.decidir")
            if status not in ("aberto", "aceito", "corrigido", "falso_positivo"):
                raise DadosInvalidos("status: aberto, aceito, corrigido ou falso_positivo")
            justificativa = texto_obrigatorio("justificativa", justificativa, 1000)
        except (Negado, DadosInvalidos) as e:
            self._negar(quem, "achado.decidir", e, projeto_id=linha["projeto_id"], detalhes={"achado_id": achado_id})
            raise
        self.banco.executar("UPDATE achados SET status = ?, status_justificativa = ? WHERE id = ?",
                            (status, justificativa, achado_id))
        self.auditoria.registrar(usuario=autor.nome, acao="achado.decidir", resultado="ok",
                                 projeto_id=linha["projeto_id"],
                                 detalhes={"achado_id": achado_id, "de": linha["status"], "para": status,
                                           "justificativa": justificativa})
        return dict(self.banco.um("SELECT * FROM achados WHERE id = ?", (achado_id,)))


__all__ = ["Servico", "NaoEncontrado", "Conflito", "PermissaoNegada", "hash_token"]
