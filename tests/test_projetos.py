"""Projeto com autorização, papéis, aprovação e período. Rede: nenhuma (DNS simulado e conexão falsa)."""
import json
import unittest
from contextlib import contextmanager
from unittest import mock
from datetime import datetime, timedelta, timezone

from apoio import FabricaFalsa, ResolvedorSimulado

from sentinelscope.adaptadores import FerramentaDesligada
from sentinelscope.banco import Banco
from sentinelscope.erros import Negado
from sentinelscope.escopo import ErroEscopo
from sentinelscope.limites import ControleExecucao, LimiteInvalido
from sentinelscope.papeis import PermissaoNegada
from sentinelscope.projetos import AutorizacaoAusente, DadosInvalidos, ForaDoPeriodo, frase_criacao, frase_execucao
from sentinelscope.servico import Conflito, Servico

AGORA = datetime(2026, 12, 15, 12, 0, tzinfo=timezone.utc)
NOME = "Laboratório local"


class Relogio:
    def __init__(self, quando):
        self.quando = quando

    def __call__(self):
        return self.quando


class Base(unittest.TestCase):
    def setUp(self):
        self.relogio = Relogio(AGORA)
        self.fabrica = FabricaFalsa(cabecalhos=(("Content-Type", "text/html"),), corpo=b"<p>oi</p>")
        self.srv = Servico(Banco(":memory:"), resolvedor=ResolvedorSimulado({"localhost": ["127.0.0.1"]}),
                           relogio=self.relogio, fabrica=self.fabrica)
        cria = lambda nome, *papeis: self.srv.criar_usuario(nome, list(papeis), por_sistema=True)[0]
        self.admin = cria("admin", "admin")
        self.aprovadora = cria("aprovadora", "aprovador")
        self.operador = cria("operador", "operador")
        self.leitor = cria("leitor", "leitor")
        self.dupla = cria("dupla", "aprovador", "operador")

    def criar_projeto(self, autor=None, **kw):
        dados = dict(nome=NOME, responsavel="Equipe de segurança (fictícia)", objetivo="Demonstrar a checagem passiva",
                     autorizacao_ref="Termo LAB-001 (fictício)", inicio="2026-12-15T00:00:00Z",
                     fim="2026-12-16T00:00:00Z", confirmacao=frase_criacao(kw.get("nome", NOME)))
        dados.update(kw)
        return self.srv.criar_projeto(autor or self.admin, **dados)

    def projeto_com_escopo(self):
        p = self.criar_projeto()
        for efeito, tipo, valor in (("incluir", "ip", "127.0.0.1"), ("incluir", "porta", "8080")):
            self.srv.adicionar_item(self.aprovadora, p["id"], efeito, tipo, valor)
        return p

    def solicitar(self, p, autor=None, **kw):
        dados = dict(alvos=["http://127.0.0.1:8080/"], confirmacao=frase_execucao(p["nome"]),
                     limites={"taxa_por_segundo": 10})
        dados.update(kw)
        return self.srv.solicitar_execucao(autor or self.operador, p["id"], **dados)

    def negados(self, acao):
        return [e for e in self.srv.auditoria.listar() if e["acao"] == acao and e["resultado"] == "negado"]


class TestCriarProjeto(Base):
    def test_exige_confirmacao_exata(self):
        for frase in (None, "", "sim", "confirmo", frase_criacao("Outro projeto"), frase_criacao(NOME).lower()):
            with self.assertRaises(AutorizacaoAusente, msg=repr(frase)):
                self.criar_projeto(confirmacao=frase)
        self.assertEqual(self.srv.listar_projetos(), [])
        self.assertEqual(len(self.negados("projeto.criar")), 6)
        p = self.criar_projeto(confirmacao="  " + frase_criacao(NOME).replace(" ", "   ") + " ")  # espaços sobram
        self.assertEqual(p["frase_confirmacao"], frase_criacao(NOME))

    def test_papeis(self):
        for quem in (self.operador, self.leitor, None):
            with self.assertRaises(PermissaoNegada):
                self.criar_projeto(autor=quem) if quem else self.srv.criar_projeto(None, nome=NOME, responsavel="x",
                                                                                     objetivo="x", autorizacao_ref="x",
                                                                                     inicio="2026-12-15T00:00:00Z",
                                                                                     fim="2026-12-16T00:00:00Z",
                                                                                     confirmacao=frase_criacao(NOME))
        self.assertEqual(self.criar_projeto(autor=self.aprovadora)["nome"], NOME)

    def test_periodo(self):
        for inicio, fim in (("2026-12-16T00:00:00Z", "2026-12-15T00:00:00Z"),
                            ("2026-12-15T00:00:00Z", "2026-12-15T00:00:00Z"),
                            ("2026-12-15T00:00:00", "2026-12-16T00:00:00Z"),
                            ("ontem", "2026-12-16T00:00:00Z"),
                            ("2026-01-01T00:00:00Z", "2027-01-03T00:00:00Z")):
            with self.assertRaises(DadosInvalidos, msg=(inicio, fim)):
                self.criar_projeto(inicio=inicio, fim=fim)

    def test_campos_obrigatorios_e_duplicado(self):
        for campo in ("responsavel", "objetivo", "autorizacao_ref"):
            with self.assertRaises(DadosInvalidos, msg=campo):
                self.criar_projeto(**{campo: "  "})
        self.criar_projeto()
        with self.assertRaises(Conflito):
            self.criar_projeto()


class TestEscopoDoProjeto(Base):
    def test_so_quem_pode_edita(self):
        p = self.criar_projeto()
        for quem in (self.operador, self.leitor):
            with self.assertRaises(PermissaoNegada):
                self.srv.adicionar_item(quem, p["id"], "incluir", "ip", "127.0.0.1")
        with self.assertRaises(ErroEscopo):
            self.srv.adicionar_item(self.aprovadora, p["id"], "incluir", "rede", "0.0.0.0/0")
        self.srv.adicionar_item(self.aprovadora, p["id"], "incluir", "ip", "127.0.0.1")
        with self.assertRaises(Conflito):
            self.srv.adicionar_item(self.aprovadora, p["id"], "incluir", "ip", "127.0.0.1")
        self.assertEqual(len(self.negados("escopo.incluir")), 4)


class TestExecucao(Base):
    def test_fluxo_completo(self):
        p = self.projeto_com_escopo()
        ex = self.solicitar(p)
        self.assertEqual(ex["estado"], "aguardando_aprovacao")
        self.srv.decidir_execucao(self.aprovadora, ex["id"], "aprovada", "Termo LAB-001 confere")
        fim = self.srv.iniciar_execucao(self.operador, ex["id"])
        self.assertEqual(fim["estado"], "concluida")
        self.assertEqual(len(self.fabrica.conexoes), 1)
        self.assertEqual(self.fabrica.conexoes[0]["ip"], "127.0.0.1")
        self.assertTrue(self.srv.achados(p["id"]))
        acoes = [e["acao"] for e in reversed(self.srv.auditoria.listar())]
        for a in ("projeto.criar", "escopo.incluir", "execucao.solicitar", "execucao.aprovar", "execucao.iniciar",
                  "requisicao.feita", "execucao.terminar"):
            self.assertIn(a, acoes)
        inicio = next(e for e in self.srv.auditoria.listar() if e["acao"] == "execucao.iniciar")
        self.assertEqual(inicio["usuario"], "operador")
        self.assertEqual(inicio["ferramenta"], "checagem-passiva")
        self.assertEqual(inicio["escopo_hash"], self.srv.escopo(p["id"]).hash)
        self.assertIn("limites", json.loads(inicio["configuracao_json"]))
        self.assertTrue(self.srv.auditoria.verificar().integra)
        with self.assertRaises(Conflito):  # execução terminada não recomeça
            self.srv.iniciar_execucao(self.operador, ex["id"])

    def test_sem_aprovacao_nao_inicia(self):
        p = self.projeto_com_escopo()
        ex = self.solicitar(p)
        with self.assertRaises(Negado) as cm:
            self.srv.iniciar_execucao(self.operador, ex["id"])
        self.assertIn("sem aprovação", str(cm.exception))
        self.srv.decidir_execucao(self.aprovadora, ex["id"], "recusada", "alvo errado")
        with self.assertRaises(Negado) as cm:
            self.srv.iniciar_execucao(self.operador, ex["id"])
        self.assertIn("estado: recusada", str(cm.exception))
        self.assertEqual(self.fabrica.conexoes, [])
        self.assertEqual(len(self.negados("execucao.iniciar")), 2)

    def test_quem_aprova(self):
        p = self.projeto_com_escopo()
        ex = self.solicitar(p)
        for quem in (self.operador, self.leitor, self.admin):
            with self.assertRaises(PermissaoNegada):
                self.srv.decidir_execucao(quem, ex["id"], "aprovada", "ok")
        with self.assertRaises(DadosInvalidos):
            self.srv.decidir_execucao(self.aprovadora, ex["id"], "aprovada", "   ")
        with self.assertRaises(DadosInvalidos):
            self.srv.decidir_execucao(self.aprovadora, ex["id"], "talvez", "ok")
        self.srv.decidir_execucao(self.aprovadora, ex["id"], "aprovada", "ok")
        with self.assertRaises(Conflito):
            self.srv.decidir_execucao(self.aprovadora, ex["id"], "aprovada", "de novo")
        with self.assertRaises(PermissaoNegada):  # aprovador não executa
            self.srv.iniciar_execucao(self.aprovadora, ex["id"])

    def test_autoaprovacao_passiva_fica_registrada(self):
        p = self.projeto_com_escopo()
        ex = self.solicitar(p, autor=self.dupla)
        self.srv.decidir_execucao(self.dupla, ex["id"], "aprovada", "laboratório local")
        aprov = next(e for e in self.srv.auditoria.listar() if e["acao"] == "execucao.aprovar")
        self.assertTrue(json.loads(aprov["detalhes_json"])["autoaprovacao"])

    def test_solicitacao_recusada(self):
        p = self.projeto_com_escopo()
        casos = [
            (dict(confirmacao="sim"), AutorizacaoAusente),
            (dict(confirmacao=None), AutorizacaoAusente),
            (dict(modo="ativo"), Negado, "testes ativos"),
            (dict(ferramenta="zap-ativo"), FerramentaDesligada),
            (dict(ferramenta="nuclei"), FerramentaDesligada),
            (dict(alvos=["http://127.0.0.1:22/"]), Negado, "porta fora do escopo"),
            (dict(alvos=["http://127.0.0.1:8080/", "http://2130706433:8080/"]), Negado, "não canônica"),
            (dict(alvos=[]), DadosInvalidos),
            (dict(alvos="http://127.0.0.1:8080/"), DadosInvalidos),
            (dict(limites={"taxa_por_segundo": 1000}), LimiteInvalido),
            (dict(limites={"sem_limite": 1}), LimiteInvalido),
        ]
        for kw, erro, *trecho in casos:  # Negado é a classe-mãe de várias recusas: o motivo também é conferido
            with self.assertRaises(erro, msg=kw) as cm:
                self.solicitar(p, **kw)
            if trecho:
                self.assertIn(trecho[0], str(cm.exception), kw)
        with self.assertRaises(PermissaoNegada):
            self.solicitar(p, autor=self.leitor)
        self.assertEqual(self.srv.banco.um("SELECT count(*) AS n FROM execucoes")["n"], 0)
        self.assertEqual(len(self.negados("execucao.solicitar")), len(casos) + 1)

    def test_fora_do_periodo(self):
        p = self.projeto_com_escopo()
        self.relogio.quando = AGORA + timedelta(days=2)  # depois do fim
        with self.assertRaises(ForaDoPeriodo):
            self.solicitar(p)
        self.relogio.quando = AGORA - timedelta(days=2)  # antes do início
        with self.assertRaises(ForaDoPeriodo):
            self.solicitar(p)
        self.relogio.quando = AGORA
        ex = self.solicitar(p)
        self.srv.decidir_execucao(self.aprovadora, ex["id"], "aprovada", "ok")
        self.relogio.quando = AGORA + timedelta(days=2)  # venceu entre a aprovação e o início
        with self.assertRaises(ForaDoPeriodo):
            self.srv.iniciar_execucao(self.operador, ex["id"])
        self.assertEqual(self.fabrica.conexoes, [])

    def test_periodo_vence_no_meio(self):
        p = self.projeto_com_escopo()
        ex = self.solicitar(p, alvos=[f"http://127.0.0.1:8080/{i}" for i in range(5)])
        self.srv.decidir_execucao(self.aprovadora, ex["id"], "aprovada", "ok")

        def vence():  # depois da 1ª requisição, o relógio passa do fim do período
            self.relogio.quando = AGORA + timedelta(days=2)

        self.fabrica.efeito = vence
        fim = self.srv.iniciar_execucao(self.operador, ex["id"])
        self.assertEqual(len(self.fabrica.conexoes), 1)
        self.assertEqual(fim["estado"], "parada")
        self.assertIn("fora do período", json.loads(fim["resumo_json"])["parada"])

    def test_periodo_vence_durante_a_espera(self):
        """A pausa (ou a espera da taxa) passa do fim do período: a requisição NÃO sai."""
        p = self.projeto_com_escopo()
        ex = self.solicitar(p)
        self.srv.decidir_execucao(self.aprovadora, ex["id"], "aprovada", "ok")
        original, relogio = ControleExecucao.requisicao, self.relogio

        @contextmanager
        def espera_longa(controle, alvo):
            with original(controle, alvo):
                relogio.quando = AGORA + timedelta(days=2)  # o tempo que a espera levou
                yield

        with mock.patch.object(ControleExecucao, "requisicao", espera_longa):
            fim = self.srv.iniciar_execucao(self.operador, ex["id"])
        self.assertEqual(len(self.fabrica.conexoes), 0)
        self.assertEqual(fim["estado"], "parada")
        self.assertIn("fora do período", json.loads(fim["resumo_json"])["parada"])

    def test_exclusao_nova_para_a_execucao_em_andamento(self):
        p = self.projeto_com_escopo()
        ex = self.solicitar(p, alvos=[f"http://127.0.0.1:8080/{i}" for i in range(5)])
        self.srv.decidir_execucao(self.aprovadora, ex["id"], "aprovada", "ok")
        self.fabrica.efeito = lambda: self.srv.adicionar_item(self.aprovadora, p["id"], "excluir", "url",
                                                                     "http://127.0.0.1:8080/3")
        fim = self.srv.iniciar_execucao(self.operador, ex["id"])
        self.assertEqual(len(self.fabrica.conexoes), 1)
        self.assertEqual(fim["estado"], "parada")
        self.assertIn("escopo mudou durante", json.loads(fim["resumo_json"])["parada"])

    def test_escopo_mudou_depois_da_solicitacao(self):
        p = self.projeto_com_escopo()
        ex = self.solicitar(p)
        self.srv.decidir_execucao(self.aprovadora, ex["id"], "aprovada", "ok")
        self.srv.adicionar_item(self.aprovadora, p["id"], "incluir", "porta", "9090")
        with self.assertRaises(Negado) as cm:
            self.srv.iniciar_execucao(self.operador, ex["id"])
        self.assertIn("escopo mudou", str(cm.exception))

    def test_decidir_achado_exige_justificativa(self):
        p = self.projeto_com_escopo()
        ex = self.solicitar(p)
        self.srv.decidir_execucao(self.aprovadora, ex["id"], "aprovada", "ok")
        self.srv.iniciar_execucao(self.operador, ex["id"])
        achado = self.srv.achados(p["id"])[0]
        with self.assertRaises(DadosInvalidos):
            self.srv.decidir_achado(self.operador, achado["id"], "falso_positivo", "")
        with self.assertRaises(PermissaoNegada):
            self.srv.decidir_achado(self.leitor, achado["id"], "aceito", "x")
        r = self.srv.decidir_achado(self.operador, achado["id"], "falso_positivo", "cabeçalho vem do proxy")
        self.assertEqual(r["status"], "falso_positivo")


class TestUsuarios(Base):
    def test_token(self):
        u, token = self.srv.criar_usuario("nova", ["leitor"], autor=self.admin)
        self.assertEqual(self.srv.autenticar(token), u)
        self.assertIsNone(self.srv.autenticar(token + "x"))
        self.assertIsNone(self.srv.autenticar(""))
        linha = self.srv.banco.um("SELECT token_hash FROM usuarios WHERE nome = 'nova'")
        self.assertNotEqual(linha["token_hash"], token)  # só o hash fica guardado
        with self.assertRaises(PermissaoNegada):
            self.srv.criar_usuario("outra", ["admin"], autor=self.operador)
        with self.assertRaises(DadosInvalidos):
            self.srv.criar_usuario("x y", ["leitor"], autor=self.admin)
        with self.assertRaises(DadosInvalidos):
            self.srv.criar_usuario("semrole", ["dono"], autor=self.admin)


class TestCorridas(Base):
    """Duas chamadas ao mesmo tempo leem o mesmo estado antes de qualquer uma gravar. A leitura velha é simulada:
    a primeira consulta de `execucao()` devolve a foto de antes, como se a outra chamada ainda não tivesse gravado."""

    def leitura_velha(self, foto):
        real = self.srv.execucao
        chamadas = []

        def falsa(eid):
            chamadas.append(eid)
            return dict(foto) if len(chamadas) == 1 else real(eid)
        self.srv.execucao = falsa

    def test_dois_iniciar_so_um_faz_trafego(self):
        p = self.projeto_com_escopo()
        ex = self.solicitar(p)
        self.srv.decidir_execucao(self.aprovadora, ex["id"], "aprovada", "ok")
        foto = self.srv.execucao(ex["id"])
        self.srv.iniciar_execucao(self.operador, ex["id"])
        antes = len(self.fabrica.conexoes)
        self.leitura_velha(foto)
        with self.assertRaises(Conflito) as cm:
            self.srv.iniciar_execucao(self.operador, ex["id"])
        self.assertIn("já foi iniciada", str(cm.exception))
        self.assertEqual(len(self.fabrica.conexoes), antes)
        self.assertEqual(len(self.negados("execucao.iniciar")), 1)
        inicios = [e for e in self.srv.auditoria.listar() if e["acao"] == "execucao.iniciar" and e["resultado"] == "ok"]
        self.assertEqual(len(inicios), 1)

    def test_aprovar_e_recusar_ao_mesmo_tempo(self):
        p = self.projeto_com_escopo()
        ex = self.solicitar(p)
        foto = self.srv.execucao(ex["id"])
        self.srv.decidir_execucao(self.aprovadora, ex["id"], "aprovada", "ok")
        self.leitura_velha(foto)
        with self.assertRaises(Conflito) as cm:
            self.srv.decidir_execucao(self.dupla, ex["id"], "recusada", "não")
        self.assertIn("já foi decidida", str(cm.exception))
        linhas = self.srv.banco.todos("SELECT decisao FROM aprovacoes WHERE execucao_id = ?", (ex["id"],))
        self.assertEqual([l["decisao"] for l in linhas], ["aprovada"])
        self.assertEqual(self.srv.execucao(ex["id"])["estado"], "aprovada")
        self.assertEqual(len(self.negados("execucao.decidir")), 1)

    def test_transacao_desfaz_tudo_se_falhar(self):
        banco = self.srv.banco
        with self.assertRaises(RuntimeError):
            with banco.transacao():
                banco.executar("INSERT INTO usuarios (nome, token_hash, criado_em) VALUES ('fantasma', 'h', 'x')")
                raise RuntimeError("falha no meio")
        self.assertIsNone(banco.um("SELECT 1 FROM usuarios WHERE nome = 'fantasma'"))
        with banco.transacao():
            with banco.transacao():  # aninhada: junta-se à de fora
                banco.executar("INSERT INTO usuarios (nome, token_hash, criado_em) VALUES ('real', 'h2', 'x')")
        self.assertIsNotNone(banco.um("SELECT 1 FROM usuarios WHERE nome = 'real'"))


class TestEntradasRuins(Base):
    """Entrada inválida vira recusa registrada (negado), nunca erro interno."""

    def test_limites_que_nao_sao_objeto(self):
        p = self.projeto_com_escopo()
        for ruim in ([1, 2], "x", 5):
            with self.assertRaises(LimiteInvalido, msg=repr(ruim)):
                self.solicitar(p, limites=ruim)
        self.assertEqual(len(self.negados("execucao.solicitar")), 3)

    def test_nome_repetido_em_corrida_vira_conflito(self):
        real = self.srv.banco.um

        def sem_ver_repetido(sql, parametros=()):  # a checagem prévia não vê o nome que a outra chamada criou
            return None if sql.startswith("SELECT 1 FROM usuarios WHERE nome") else real(sql, parametros)
        self.srv.banco.um = sem_ver_repetido
        with self.assertRaises(Conflito):
            self.srv.criar_usuario("operador", ["leitor"], por_sistema=True)
        self.assertEqual(len(self.negados("usuario.criar")), 1)
        uid = real("SELECT id FROM usuarios WHERE nome = 'operador'")["id"]
        papeis = [l["papel"] for l in self.srv.banco.todos("SELECT papel FROM papeis_usuario WHERE usuario_id = ?",
                                                           (uid,))]
        self.assertEqual(papeis, ["operador"])  # o usuário de antes ficou como estava

    def test_projeto_repetido_em_corrida_vira_conflito(self):
        self.criar_projeto()
        real = self.srv.banco.um
        self.srv.banco.um = lambda sql, par=(): None if sql.startswith("SELECT 1 FROM projetos WHERE nome") \
            else real(sql, par)
        with self.assertRaises(Conflito):
            self.criar_projeto()
        self.assertEqual(len(self.negados("projeto.criar")), 1)

    def test_periodo_com_fracao_de_segundo(self):
        with self.assertRaises(DadosInvalidos):
            self.criar_projeto(inicio="2026-12-15T00:00:00.1Z", fim="2026-12-15T00:00:00.5Z")
        p = self.criar_projeto(inicio="2026-12-15T00:00:00.9Z", fim="2026-12-16T00:00:00Z")
        self.assertEqual(p["inicio"], "2026-12-15T00:00:00Z")

    def test_controle_some_no_fim_da_execucao(self):
        p = self.projeto_com_escopo()
        ex = self.solicitar(p)
        self.srv.decidir_execucao(self.aprovadora, ex["id"], "aprovada", "ok")
        fim = self.srv.iniciar_execucao(self.operador, ex["id"])
        self.assertEqual(fim["estado"], "concluida")
        self.assertEqual(self.srv._controles, {})
        self.assertEqual(self.srv._threads, {})


class TestLinhaDeComando(unittest.TestCase):
    def test_erro_do_usuario_vira_mensagem(self):
        import contextlib
        import io
        import tempfile

        from sentinelscope.__main__ import main
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            banco = f"{d}/t.sqlite3"
            erro = io.StringIO()
            with contextlib.redirect_stderr(erro), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(["--banco", banco, "usuario", "x y", "--papel", "leitor"]), 2)
                self.assertEqual(main(["--banco", banco, "usuario", "ana", "--papel", "leitor"]), 0)
                self.assertEqual(main(["--banco", banco, "usuario", "ana", "--papel", "leitor"]), 2)
            self.assertIn("erro:", erro.getvalue())
            self.assertNotIn("Traceback", erro.getvalue())


if __name__ == "__main__":
    unittest.main()
