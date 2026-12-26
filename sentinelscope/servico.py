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

from . import adaptadores, codigo, relatorio, zap
from .auditoria import Auditoria
from .banco import Banco
from .cofre import Cofre
from .erros import Negado
from .escopo import Decisao, ErroEscopo, Escopo, ItemEscopo, ResolvedorSoLocal, criar_item
from .http_fixado import FabricaConexao, fabrica_padrao
from .limites import ControleExecucao, ExecucaoParada, Limites, LimiteInvalido
from .papeis import PAPEIS, PermissaoNegada, Usuario, exigir
from .passivo import FERRAMENTA, MAX_REDIRECIONAMENTOS, ChecagemPassiva
from .projetos import (DadosInvalidos, Periodo, conferir_frase, formatar_horario, frase_criacao, frase_execucao,
                       texto_obrigatorio)
from .redacao import redigir_obj, redigir_url
from .segundo_fator import PREFIXO_SESSAO, CodigoInvalido, SegundoFator

MAX_ALVOS = 50
PAPEIS_PRIMEIRO_ACESSO = ("admin", "aprovador", "operador")
TENTATIVAS_PRIMEIRO_ACESSO = 5
MAX_LISTA_EXECUCOES = 100
RETENCAO_EVIDENCIA = timedelta(days=90)


class NaoEncontrado(LookupError):
    pass


class Conflito(Negado):
    pass


def _restantes(alvos: list[str], feitos: list[str]) -> list[str]:
    """Os alvos que não terminaram, na ordem. A checagem segue a ordem, então os feitos são o começo da lista; se
    não forem (lista editada à mão), tira um de cada feito."""
    if alvos[:len(feitos)] == list(feitos):
        return alvos[len(feitos):]
    falta = list(alvos)
    for f in feitos:
        if f in falta:
            falta.remove(f)
    return falta


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class Servico:
    def __init__(self, banco: Banco, *, resolvedor: Callable | None = None,
                 relogio: Callable[[], datetime] | None = None, fabrica: FabricaConexao = fabrica_padrao,
                 so_loopback: bool | None = None, cofre: Cofre | None = None):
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
        self._desligando = False
        self.fator = SegundoFator(banco, self.agora, cofre)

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
        return self.identificar(token)[0]

    def identificar(self, token: str | None) -> tuple[Usuario | None, str]:
        """(usuário, "") — ou (None, motivo). Token de SESSÃO (do segundo fator) ou token do usuário; com o 2º fator
        ativo, o token do usuário sozinho não entra (motivo "precisa_codigo": abra uma sessão com `entrar`)."""
        if not token or len(token) > 200:
            return None, ""
        if token.startswith(PREFIXO_SESSAO):
            uid = self.fator.usuario_da_sessao(token)
            linha = self.banco.um("SELECT * FROM usuarios WHERE id = ? AND ativo = 1", (uid,)) if uid else None
            return (self._usuario(linha), "") if linha else (None, "")
        linha = self.banco.um("SELECT * FROM usuarios WHERE token_hash = ? AND ativo = 1", (hash_token(token),))
        if linha is None:
            return None, ""
        if self.fator.ativo(linha["id"]):
            return None, "precisa_codigo"
        return self._usuario(linha), ""

    # ------------------------------------------------------------------ segundo fator (sessão 02)
    def precisa_2fa(self, u: Usuario) -> bool:
        """Admin sem segundo fator: fica em pendência na API até cadastrar."""
        return "admin" in u.papeis and not self.fator.ativo(u.id)

    def situacao_fator(self, u: Usuario) -> dict:
        exigir(u, "ler")
        return {"ativo": self.fator.ativo(u.id), "obrigatorio": "admin" in u.papeis,
                "codigos_restantes": self.fator.restantes(u.id)}

    def entrar(self, token: str | None, codigo: str | None) -> dict:
        """Token do usuário + código do aplicativo (ou de recuperação) → sessão. Erro conta nas tentativas."""
        linha = None
        if token and len(token) <= 200 and not token.startswith(PREFIXO_SESSAO):
            linha = self.banco.um("SELECT * FROM usuarios WHERE token_hash = ? AND ativo = 1", (hash_token(token),))
        if linha is None:
            raise Negado("token ausente ou inválido")
        u = self._usuario(linha)
        try:
            tipo = self.fator.conferir(u.id, codigo)
        except CodigoInvalido as e:
            self._negar(u.nome, "sessao.entrar", e)
            raise
        sessao = self.fator.abrir_sessao(u.id)
        detalhes = {"com": tipo}
        if tipo == "recuperacao":
            sessao["recuperacao_restantes"] = detalhes["restam"] = self.fator.restantes(u.id)
        self.auditoria.registrar(usuario=u.nome, acao="sessao.entrar", resultado="ok", detalhes=detalhes)
        return sessao

    def sair(self, token: str | None) -> dict:
        return {"saiu": bool(token and token.startswith(PREFIXO_SESSAO) and self.fator.fechar_sessao(token))}

    def iniciar_fator(self, u: Usuario, codigo: str | None = None) -> dict:
        """Começa o cadastro. Com o 2º fator já ativo é a TROCA de celular: pede um código válido (do aplicativo ou de
        recuperação), para quem só pegou a sessão aberta não trocar o celular de ninguém."""
        exigir(u, "ler")
        if self.fator.ativo(u.id):
            try:
                self.fator.conferir(u.id, codigo)
            except CodigoInvalido as e:
                self._negar(u.nome, "segundo_fator.trocar", e)
                raise
        return self.fator.iniciar(u.id, u.nome)

    def confirmar_fator(self, u: Usuario, codigo: str | None) -> dict:
        """Ativa (ou troca) e devolve os 10 códigos de recuperação UMA vez e uma sessão nova (as outras caem)."""
        exigir(u, "ler")
        trocou = self.fator.ativo(u.id)
        try:
            codigos = self.fator.confirmar(u.id, codigo)
        except CodigoInvalido as e:
            self._negar(u.nome, "segundo_fator.ativar", e)
            raise
        self.auditoria.registrar(usuario=u.nome, acao="segundo_fator.trocar" if trocou else "segundo_fator.ativar",
                                 resultado="ok", detalhes={"codigos": len(codigos)})
        return {"codigos_recuperacao": codigos, **self.fator.abrir_sessao(u.id)}

    def novos_codigos(self, u: Usuario, codigo: str | None) -> dict:
        """Pede o código do APLICATIVO (não um de recuperação): os antigos deixam de valer."""
        exigir(u, "ler")
        try:
            self.fator.conferir(u.id, codigo, recuperacao=False)
        except CodigoInvalido as e:
            self._negar(u.nome, "segundo_fator.codigos", e)
            raise
        codigos = self.fator.novos_codigos(u.id)
        self.auditoria.registrar(usuario=u.nome, acao="segundo_fator.codigos", resultado="ok",
                                 detalhes={"codigos": len(codigos)})
        return {"codigos_recuperacao": codigos}

    def desativar_fator(self, u: Usuario, codigo: str | None) -> dict:
        exigir(u, "ler")
        try:
            if "admin" in u.papeis:
                raise Negado("o segundo fator é obrigatório para o admin: para mudar de celular, use \"Trocar de celular\"")
            self.fator.conferir(u.id, codigo)
        except Negado as e:
            self._negar(u.nome, "segundo_fator.desativar", e)
            raise
        self.fator.zerar(u.id, sessoes=False)   # a sessão aberta continua; o token volta a entrar sozinho
        self.auditoria.registrar(usuario=u.nome, acao="segundo_fator.desativar", resultado="ok")
        return {"ativo": False}

    def zerar_fator(self, autor: Usuario | None, nome: str, *, por_sistema: bool = False) -> dict:
        """Tira o 2º fator de OUTRO usuário (perdeu o celular e os códigos; confira a identidade fora do sistema).
        `por_sistema` = linha de comando no computador do app, para o caso de não sobrar admin com acesso."""
        quem = "sistema" if por_sistema else (autor.nome if autor else "anonimo")
        try:
            if not por_sistema:
                exigir(autor, "usuario.gerenciar")
            alvo = self.usuario_por_nome(nome)
            if not por_sistema and alvo.id == autor.id:
                raise Negado("ninguém zera o próprio segundo fator pela API (quem pegou a sessão não tira a proteção): "
                             "troque de celular, ou use a linha de comando no computador do app")
        except (Negado, NaoEncontrado) as e:
            self._negar(quem, "segundo_fator.zerar", e, detalhes={"nome": str(nome)[:64]})
            raise
        havia = self.fator.zerar(alvo.id)
        self.auditoria.registrar(usuario=quem, acao="segundo_fator.zerar", resultado="ok",
                                 detalhes={"nome": alvo.nome, "havia": havia})
        return {"nome": alvo.nome, "havia": havia}

    def guia_visto(self, autor: Usuario) -> bool:
        return self.banco.um("SELECT 1 FROM guia_visto WHERE usuario_id = ?", (autor.id,)) is not None

    def marcar_guia_visto(self, autor: Usuario | None) -> dict:
        """O guia de primeiro acesso não aparece mais sozinho para este usuário (o botão "Guia rápido" continua)."""
        exigir(autor, "ler")
        self.banco.executar("INSERT OR IGNORE INTO guia_visto (usuario_id, visto_em) VALUES (?, ?)",
                            (autor.id, self._agora_txt()))
        return {"guia_visto": True}

    def tem_usuarios(self) -> bool:
        return self.banco.um("SELECT 1 FROM usuarios LIMIT 1") is not None

    def listar_usuarios(self, autor: Usuario | None) -> list[dict]:
        exigir(autor, "usuario.gerenciar")
        linhas = self.banco.todos("SELECT * FROM usuarios ORDER BY id")
        return [{"nome": l["nome"], "papeis": sorted(self._usuario(l).papeis), "ativo": bool(l["ativo"]),
                 "criado_em": l["criado_em"], "segundo_fator": self.fator.ativo(l["id"])} for l in linhas]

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
                self.fator.fechar_sessoes(alvo.id)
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

    def verificar_alvo(self, usuario: Usuario | None, projeto_id: int, alvo: str, tipo: str = "url") -> Decisao:
        exigir(usuario, "ler")
        escopo = self.escopo(projeto_id)
        decisao = escopo.verificar_pasta(alvo) if tipo == "pasta" else escopo.verificar_url(alvo, self.resolvedor)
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
            de_codigo = ferramenta in codigo.FERRAMENTAS_CODIGO
            de_zap = ferramenta == zap.FERRAMENTA_ZAP
            if de_codigo:
                codigo.conferir(ferramenta, usar_cache=True)  # FerramentaIndisponivel: não instalada ou trocada
            elif de_zap:
                zap.conferir(usar_cache=True)  # FerramentaIndisponivel: não instalado ou trocado
            elif ferramenta != FERRAMENTA:
                adaptadores.obter(ferramenta).executar()  # levanta FerramentaDesligada com o motivo
            self._exigir_projeto_vigente(projeto)
            frase = conferir_frase(confirmacao, frase_execucao(projeto["nome"]))
            lim = Limites.de_dict(limites)
            if not isinstance(alvos, list) or not alvos or len(alvos) > MAX_ALVOS or \
                    not all(isinstance(a, str) for a in alvos):
                raise DadosInvalidos(f"alvos: lista de 1 a {MAX_ALVOS} {'pastas' if de_codigo else 'URLs'}")
            bloqueados, normalizados = [], []
            for a in alvos:
                # análise de código só em pasta local; checagem passiva só em URL (uma não serve de atalho para a outra)
                d = escopo.verificar_pasta(a) if de_codigo else escopo.verificar_url(a, self.resolvedor)
                motivo = d.motivo if not d.permitido else (zap.motivo_fora_do_lab(d) if de_zap else "")
                if motivo:  # o ZAP, além do escopo do projeto, só roda contra o laboratório (http em loopback)
                    bloqueados.append({"alvo": redigir_url(a)[:300], "motivo": motivo})
                normalizados.append(d.alvo if de_codigo else a)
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
            (projeto_id, ferramenta, modo, json.dumps(normalizados, ensure_ascii=False), json.dumps(lim.como_dict()),
             escopo.hash, autor.id, self._agora_txt(), frase))
        eid = cur.lastrowid
        self.auditoria.registrar(usuario=autor.nome, acao="execucao.solicitar", resultado="ok", projeto_id=projeto_id,
                                 ferramenta=ferramenta, escopo_hash=escopo.hash, configuracao=lim.como_dict(),
                                 detalhes={"execucao_id": eid, "alvos": [redigir_url(a) for a in normalizados],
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

    def _conferir_disparo(self, ex: dict, projeto: dict, escopo: Escopo, max_redirecionamentos: int) -> None:
        """O que vale para iniciar E para continuar: aprovação registrada, só passivo, período e escopo da aprovação."""
        if self._desligando:
            raise Conflito("o app está desligando: nada novo começa")
        aprov = self.banco.um("SELECT 1 FROM aprovacoes WHERE execucao_id = ? AND decisao = 'aprovada'", (ex["id"],))
        if not aprov:
            raise Negado("execução sem registro de aprovação")
        if ex["modo"] != "passivo" or \
                ex["ferramenta"] not in {FERRAMENTA, zap.FERRAMENTA_ZAP} | codigo.FERRAMENTAS_CODIGO:
            raise Negado("só a checagem passiva, o ZAP em spider + passivo e a análise de código (Gitleaks, Trivy, "
                         "Semgrep) estão ligados nesta etapa")
        if ex["ferramenta"] in codigo.FERRAMENTAS_CODIGO:
            codigo.conferir(ex["ferramenta"], usar_cache=True)  # sumiu ou foi trocada depois do pedido: não começa
        elif ex["ferramenta"] == zap.FERRAMENTA_ZAP:
            zap.conferir(usar_cache=True)
        self._exigir_projeto_vigente(projeto)
        if escopo.hash != ex["escopo_hash"]:
            raise Negado("o escopo mudou depois da aprovação: peça nova execução e nova aprovação")
        if not 0 <= int(max_redirecionamentos) <= MAX_REDIRECIONAMENTOS:
            raise DadosInvalidos(f"max_redirecionamentos entre 0 e {MAX_REDIRECIONAMENTOS}")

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
            self._conferir_disparo(ex, projeto, escopo, max_redirecionamentos)
        except (Negado, DadosInvalidos) as e:
            self._negar(quem, "execucao.iniciar", e, projeto_id=ex["projeto_id"], escopo_hash=escopo.hash,
                        detalhes={"execucao_id": execucao_id})
            raise
        limites = Limites.de_dict(json.loads(ex["limites_json"]))
        return self._disparar(autor, ex, projeto, escopo, ControleExecucao(limites), limites,
                              int(max_redirecionamentos), alvos=json.loads(ex["alvos_json"]), anterior={},
                              acao="execucao.iniciar", em_segundo_plano=em_segundo_plano)

    def continuar_execucao(self, autor: Usuario | None, execucao_id: int, *, em_segundo_plano: bool = False) -> dict:
        """Continua uma execução interrompida (app desligado, ou processo que caiu) com a MESMA aprovação: só os alvos
        que não terminaram, e as requisições já feitas contam para os tetos aprovados. A duração máxima conta de novo
        a partir da continuação. Escopo mudado, período vencido ou aprovação ausente: recusa (peça execução nova)."""
        quem = autor.nome if autor else "anonimo"
        ex = self.execucao(execucao_id)
        projeto = self.projeto(ex["projeto_id"])
        escopo = self.escopo(ex["projeto_id"])
        anterior = json.loads(ex["resumo_json"] or "{}")
        mr = int(anterior.get("max_redirecionamentos", 0))
        try:
            exigir(autor, "execucao.iniciar")
            if ex["estado"] != "interrompida":
                raise Conflito(f"só continua execução interrompida (estado: {ex['estado']})")
            self._conferir_disparo(ex, projeto, escopo, mr)
        except (Negado, DadosInvalidos) as e:
            self._negar(quem, "execucao.continuar", e, projeto_id=ex["projeto_id"], escopo_hash=escopo.hash,
                        detalhes={"execucao_id": execucao_id})
            raise
        limites = Limites.de_dict(json.loads(ex["limites_json"]))
        total, por_alvo = self._requisicoes_feitas(ex, anterior)
        controle = ControleExecucao(limites, ja_feitas=total, por_alvo_feitas=por_alvo)
        todos = json.loads(ex["alvos_json"])
        n = anterior.get("n_alvos_feitos")
        # pela posição: a lista `alvos_feitos` é gravada redigida e um alvo com `?token=` não bateria com o original
        alvos = todos[n:] if isinstance(n, int) and 0 <= n <= len(todos) else _restantes(todos, anterior.get(
            "alvos_feitos", []))
        return self._disparar(autor, ex, projeto, escopo, controle, limites, mr, alvos=alvos,
                              anterior=anterior, acao="execucao.continuar", em_segundo_plano=em_segundo_plano)

    def _requisicoes_feitas(self, ex: dict, anterior: dict) -> tuple[int, dict[str, int]]:
        """Quantas requisições esta execução já gastou, para continuar sem orçamento novo. Fonte: a auditoria (não se
        perde quando o processo cai). Vale `requisicao.tentada`, gravada antes de conectar (conta também a que deu
        erro e a que estava no ar na queda); `requisicao.feita` cobre execução gravada antes dela existir. O resumo
        (`controle.total`) entra como piso."""
        contas = {"requisicao.tentada": [0, {}], "requisicao.feita": [0, {}]}
        for linha in self.banco.todos("SELECT acao, detalhes_json FROM auditoria WHERE acao IN "
                                      "('requisicao.tentada', 'requisicao.feita') AND projeto_id = ?",
                                      (ex["projeto_id"],)):
            d = json.loads(linha["detalhes_json"])
            if d.get("execucao_id") != ex["id"]:
                continue
            conta = contas[linha["acao"]]
            conta[0] += 1
            if d.get("ativo"):
                conta[1][d["ativo"]] = conta[1].get(d["ativo"], 0) + 1
        total, por_alvo = max(contas.values(), key=lambda c: c[0])
        return max(total, int(anterior.get("requisicoes", 0) or 0)), por_alvo

    def _disparar(self, autor: Usuario, ex: dict, projeto: dict, escopo: Escopo, controle: ControleExecucao,
                  limites: Limites, mr: int, *, alvos: list[str], anterior: dict, acao: str,
                  em_segundo_plano: bool) -> dict:
        execucao_id = ex["id"]
        de_estado = "aprovada" if acao == "execucao.iniciar" else "interrompida"
        config = {"limites": limites.como_dict(), "max_redirecionamentos": mr}
        detalhes = {"execucao_id": execucao_id}
        if acao == "execucao.continuar":
            detalhes |= {"alvos_restantes": len(alvos), "requisicoes_ja_feitas": controle.total}
        with self.banco.transacao():
            # a checagem de estado de cima foi sem trava: dois pedidos ao mesmo tempo passam por ela. Só quem mudar o
            # estado para 'executando' ganha o controle; o outro vira conflito, sem tráfego. `desligar` liga a flag
            # e tira a lista de controles sob esta mesma trava: ou a execução entra na lista dele, ou não começa.
            if self._desligando:
                cur = None
            elif de_estado == "aprovada":
                cur = self.banco.executar("UPDATE execucoes SET estado = 'executando', iniciada_em = ? "
                                          "WHERE id = ? AND estado = 'aprovada'", (self._agora_txt(), execucao_id))
            else:
                cur = self.banco.executar("UPDATE execucoes SET estado = 'executando', terminada_em = NULL "
                                          "WHERE id = ? AND estado = 'interrompida'", (execucao_id,))
            if cur is not None and cur.rowcount == 1:
                self.auditoria.registrar(usuario=autor.nome, acao=acao, resultado="ok", projeto_id=ex["projeto_id"],
                                         ferramenta=ex["ferramenta"], escopo_hash=escopo.hash, configuracao=config,
                                         detalhes=detalhes)
                self._controles[execucao_id] = controle
                controle.iniciar()
        if cur is None:
            erro = Conflito("o app está desligando: nada novo começa")
            self._negar(autor.nome, acao, erro, projeto_id=ex["projeto_id"], escopo_hash=escopo.hash,
                        detalhes={"execucao_id": execucao_id})
            raise erro
        if cur.rowcount != 1:
            erro = Conflito(f"execução já foi {'iniciada' if de_estado == 'aprovada' else 'continuada'} por outra chamada")
            self._negar(autor.nome, acao, erro, projeto_id=ex["projeto_id"], escopo_hash=escopo.hash,
                        detalhes={"execucao_id": execucao_id})
            raise erro
        trabalho = lambda: self._rodar(autor, ex, projeto, escopo, controle, mr, config, alvos, anterior)
        if em_segundo_plano:
            t = threading.Thread(target=trabalho, name=f"execucao-{execucao_id}", daemon=True)
            self._threads[execucao_id] = t
            t.start()
            return self.execucao(execucao_id)
        trabalho()
        return self.execucao(execucao_id)

    def _rodar(self, autor: Usuario, ex: dict, projeto: dict, escopo: Escopo, controle: ControleExecucao,
               max_redirecionamentos: int, config: dict, alvos: list[str], anterior: dict) -> None:
        eid, pid = ex["id"], ex["projeto_id"]
        periodo = self._periodo(projeto)
        feitos = list(anterior.get("alvos_feitos", []))
        soma = {k: int(anterior.get(k, 0)) for k in ("bloqueios", "erros", "achados", "redirecionamentos")}
        salvos: set[str] = set()

        def registrar(*, acao: str, resultado: str, detalhes: dict | None = None):
            self.auditoria.registrar(usuario=autor.nome, acao=acao, resultado=resultado, projeto_id=pid,
                                     ferramenta=ex["ferramenta"], escopo_hash=escopo.hash,
                                     detalhes={"execucao_id": eid, **(detalhes or {})})

        def antes_de_cada():
            periodo.exigir_dentro(self.agora())
            atual = self.escopo(pid).hash
            if atual != escopo.hash:  # uma exclusão nova vale já, não só na próxima execução
                raise ExecucaoParada(f"o escopo mudou durante a execução ({escopo.hash[:12]} -> {atual[:12]})")

        def resumo_de(res, parada: str = "") -> dict:
            return {"requisicoes": controle.total, "bloqueios": soma["bloqueios"] + len(res.bloqueios),
                    "erros": soma["erros"] + len(res.erros), "achados": soma["achados"] + len(salvos),
                    "redirecionamentos": soma["redirecionamentos"] + len(res.redirecionamentos), "parada": parada,
                    "alvos_feitos": feitos, "n_alvos_feitos": len(feitos),
                    "max_redirecionamentos": max_redirecionamentos}

        def ao_terminar_alvo(alvo, novos, res):  # grava já: se o processo cair, o que terminou não se perde
            self._gravar_achados(pid, eid, novos)
            salvos.update(a.chave_dedup for a in novos)
            feitos.append(alvo)
            self.banco.executar("UPDATE execucoes SET resumo_json = ? WHERE id = ?",
                                (json.dumps(redigir_obj(resumo_de(res)), ensure_ascii=False), eid))

        if ex["ferramenta"] in codigo.FERRAMENTAS_CODIGO:  # o executável é conferido de novo antes de cada pasta
            checagem = codigo.AnaliseCodigo(ex["ferramenta"], escopo, controle, registrar=registrar,
                                            antes_de_cada=antes_de_cada)
        elif ex["ferramenta"] == zap.FERRAMENTA_ZAP:  # instalação conferida de novo, travada, antes de cada alvo
            checagem = zap.AnaliseZap(escopo, controle, self.resolvedor, registrar=registrar,
                                      antes_de_cada=antes_de_cada, fabrica=self.fabrica)
        else:
            checagem = ChecagemPassiva(escopo, controle, self.resolvedor, registrar=registrar,
                                       antes_de_cada=antes_de_cada, fabrica=self.fabrica,
                                       max_redirecionamentos=max_redirecionamentos, so_loopback=self.so_loopback)
        try:
            resultado = checagem.executar(alvos, ao_terminar_alvo=ao_terminar_alvo)
            resto = [a for a in resultado.achados if a.chave_dedup not in salvos]  # do alvo que parou no meio
            self._gravar_achados(pid, eid, resto)
            salvos.update(a.chave_dedup for a in resto)
            estado = "parada" if (resultado.parada or controle.estado == "parada") else "concluida"
            if estado == "parada" and self._desligando:
                estado = "interrompida"  # o app foi desligado: ao abrir de novo, pergunta se continua
            controle.concluir()
            resumo = resumo_de(resultado, resultado.parada)
            status_audit = "ok"
        except Exception as e:  # erro inesperado: a execução para e o erro vai (redigido) para a auditoria
            controle.parar(f"erro: {type(e).__name__}")
            estado, resumo, status_audit = "erro", {"erro": f"{type(e).__name__}: {e}"}, "erro"
        resumo = redigir_obj(resumo)
        try:
            with self.banco.transacao():
                # só sobre o estado desta execução viva ('parada' = o botão Parar, que grava antes de a thread sair)
                self.banco.executar("UPDATE execucoes SET estado = ?, terminada_em = ?, resumo_json = ? WHERE id = ? "
                                    "AND estado IN ('executando', 'pausada', 'parada')",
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

    # ------------------------------------------------------------------ desligar, interrompidas
    def recuperar_interrompidas(self) -> list[int]:
        """Ao abrir o app: execução que ficou 'executando' ou 'pausada' é de um processo que caiu (ou foi encerrado
        sem desligar). Vira 'interrompida', com registro. Só o app chama isto, depois de conferir que não há outro
        app no ar com o mesmo banco: um comando avulso (auditoria, usuario) nunca mexe em execução alheia."""
        ids = []
        for linha in self.banco.todos("SELECT * FROM execucoes WHERE estado IN ('executando', 'pausada') ORDER BY id"):
            if linha["id"] in self._controles:
                continue  # roda neste processo
            resumo = json.loads(linha["resumo_json"] or "{}")
            resumo["parada"] = "o app fechou no meio da execução (sem desligar pelo botão)"
            with self.banco.transacao():
                cur = self.banco.executar("UPDATE execucoes SET estado = 'interrompida', terminada_em = ?, "
                                          "resumo_json = ? WHERE id = ? AND estado IN ('executando', 'pausada')",
                                          (self._agora_txt(), json.dumps(resumo, ensure_ascii=False), linha["id"]))
                if cur.rowcount == 1:
                    self.auditoria.registrar(usuario="sistema", acao="execucao.interrompida", resultado="ok",
                                             projeto_id=linha["projeto_id"], ferramenta=linha["ferramenta"],
                                             escopo_hash=linha["escopo_hash"],
                                             detalhes={"execucao_id": linha["id"], "motivo": resumo["parada"]})
                    ids.append(linha["id"])
        return ids

    def pendentes(self) -> dict:
        """Execuções rodando e interrompidas, de todos os projetos (o aviso de desligar e a pergunta ao abrir)."""
        saida = {"rodando": [], "interrompidas": []}
        for l in self.banco.todos("SELECT e.*, p.nome AS projeto_nome FROM execucoes e JOIN projetos p ON "
                                  "p.id = e.projeto_id WHERE e.estado IN ('executando', 'pausada', 'interrompida') "
                                  "ORDER BY e.id"):
            resumo = json.loads(l["resumo_json"] or "{}")
            item = {"id": l["id"], "projeto_id": l["projeto_id"], "projeto_nome": l["projeto_nome"],
                    "estado": l["estado"], "alvos_total": len(json.loads(l["alvos_json"])),
                    "alvos_feitos": len(resumo.get("alvos_feitos", [])), "requisicoes": resumo.get("requisicoes", 0),
                    "parada": resumo.get("parada", ""), "terminada_em": l["terminada_em"]}
            saida["interrompidas" if l["estado"] == "interrompida" else "rodando"].append(item)
        return saida

    def desligar(self, autor: Usuario | None, espera: float = 15.0) -> list[int]:
        """Para tudo o que roda neste processo: cada execução vira 'interrompida' (não 'parada'), e o app pergunta se
        continua quando abrir de novo. Depois disto nada novo começa."""
        quem = autor.nome if autor else "anonimo"
        try:
            exigir(autor, "execucao.controlar")
        except Negado as e:
            self._negar(quem, "app.desligar", e)
            raise
        with self.banco.transacao():  # a mesma trava de _disparar: nada começa entre ligar a flag e tirar a lista
            self._desligando = True
            ids = sorted(self._controles)
            self.auditoria.registrar(usuario=autor.nome, acao="app.desligar", resultado="ok",
                                     detalhes={"interrompendo": ids})
        for eid in ids:
            controle = self._controles.get(eid)
            if controle:
                controle.parar("o app foi desligado")
        for eid in ids:
            t = self._threads.get(eid)
            if t:
                t.join(espera)
        return ids

    def encerrar_interrompida(self, autor: Usuario | None, execucao_id: int) -> dict:
        """Resposta "não continuar": a interrompida vira 'parada' de vez (os achados já gravados ficam)."""
        quem = autor.nome if autor else "anonimo"
        ex = self.execucao(execucao_id)
        try:
            exigir(autor, "execucao.controlar")
            if ex["estado"] != "interrompida":
                raise Conflito(f"só se encerra execução interrompida (estado: {ex['estado']})")
        except Negado as e:
            self._negar(quem, "execucao.encerrar", e, projeto_id=ex["projeto_id"], detalhes={"execucao_id": execucao_id})
            raise
        resumo = json.loads(ex["resumo_json"] or "{}")
        resumo["parada"] = f"interrompida; {autor.nome} decidiu não continuar"
        with self.banco.transacao():
            cur = self.banco.executar("UPDATE execucoes SET estado = 'parada', resumo_json = ? WHERE id = ? AND "
                                      "estado = 'interrompida'", (json.dumps(resumo, ensure_ascii=False), execucao_id))
            if cur.rowcount == 1:
                self.auditoria.registrar(usuario=autor.nome, acao="execucao.encerrar", resultado="ok",
                                         projeto_id=ex["projeto_id"], ferramenta=ex["ferramenta"],
                                         escopo_hash=ex["escopo_hash"], detalhes={"execucao_id": execucao_id})
        if cur.rowcount != 1:
            erro = Conflito("execução já foi decidida por outra chamada")
            self._negar(quem, "execucao.encerrar", erro, projeto_id=ex["projeto_id"],
                        detalhes={"execucao_id": execucao_id})
            raise erro
        return self.execucao(execucao_id)

    def _reabrir(self, linha, execucao_id: int) -> None:
        """Um achado dado como corrigido apareceu de novo: volta para "aberto", com a decisão antiga no motivo. Sem isto, a
        falha que voltou ficaria escondida entre os corrigidos. Risco aceito e falso positivo ficam como a pessoa decidiu."""
        motivo = f"Voltou a aparecer na execução {execucao_id}. Antes, corrigido: {linha['status_justificativa']}"[:1000]
        self.banco.executar("UPDATE achados SET status = 'aberto', status_justificativa = ? WHERE id = ?", (motivo, linha["id"]))
        self.auditoria.registrar(usuario="sistema", acao="achado.reabrir", resultado="ok", projeto_id=linha["projeto_id"],
                                 detalhes={"achado_id": linha["id"], "execucao_id": execucao_id})

    def _gravar_achados(self, projeto_id: int, execucao_id: int, achados) -> None:
        agora = self._agora_txt()
        reter = formatar_horario(self.agora() + RETENCAO_EVIDENCIA)
        with self.banco.trava:
            for a in achados:
                linha = self.banco.um("SELECT * FROM achados WHERE projeto_id = ? AND chave_dedup = ?",
                                      (projeto_id, a.chave_dedup))
                if linha:
                    aid = linha["id"]
                    if linha["status"] == "corrigido":
                        self._reabrir(linha, execucao_id)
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

    def relatorio(self, autor: Usuario | None, projeto_id: int) -> dict:
        """O arquivo HTML para o cliente. O SHA-256 dele vai para a trilha: dá para provar depois qual versão foi entregue."""
        quem = autor.nome if autor else "anonimo"
        projeto = self.projeto(projeto_id)
        try:
            exigir(autor, "relatorio.gerar")
        except Negado as e:
            self._negar(quem, "relatorio.gerar", e, projeto_id=projeto_id)
            raise
        with self.banco.trava:                       # um retrato só: nenhuma varredura grava no meio da leitura
            achados = self.achados(projeto_id)
            vistos: dict[int, set[int]] = {}
            evidencias: dict[int, dict] = {}
            for l in self.banco.todos("SELECT e.* FROM evidencias e JOIN achados a ON a.id = e.achado_id WHERE a.projeto_id = ? ORDER BY e.id", (projeto_id,)):
                vistos.setdefault(l["achado_id"], set()).add(l["execucao_id"])
                evidencias[l["achado_id"]] = dict(l)
            reabertos = {json.loads(l["detalhes_json"]).get("achado_id") for l in self.banco.todos(
                "SELECT detalhes_json FROM auditoria WHERE projeto_id = ? AND acao = 'achado.reabrir'", (projeto_id,))}
            execucoes = [dict(l) for l in self.banco.todos("SELECT * FROM execucoes WHERE projeto_id = ? ORDER BY id", (projeto_id,))]
            escopo = [dict(l) for l in self.banco.todos("SELECT * FROM escopo_itens WHERE projeto_id = ? ORDER BY efeito DESC, id", (projeto_id,))]
            v = self.auditoria.verificar()
            ultimo = self.banco.um("SELECT hash FROM auditoria ORDER BY seq DESC LIMIT 1")
        agora = self._agora_txt()
        texto = relatorio.html(
            relatorio.montar(projeto=projeto, escopo=escopo, execucoes=execucoes, achados=achados, vistos=vistos, reabertos=reabertos,
                             evidencias=evidencias),
            gerado_em=agora, gerado_por=autor.nome,
            auditoria={"integra": v.integra, "total": v.total, "primeira_quebra": v.primeira_quebra, "ultimo_hash": ultimo["hash"] if ultimo else ""})
        resumo = hashlib.sha256(texto.encode("utf-8")).hexdigest()
        self.auditoria.registrar(usuario=autor.nome, acao="relatorio.gerar", resultado="ok", projeto_id=projeto_id,
                                 detalhes={"sha256": resumo, "achados": len(achados)})
        return {"html": texto, "sha256": resumo, "gerado_em": agora}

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
