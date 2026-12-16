"""Execução interrompida: desligar pelo app, processo que cai, a pergunta "continuar?" e a migração do banco.

Os alvos são do laboratório de teste em 127.0.0.1 (porta livre); nada sai da máquina.
"""
import sqlite3
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from apoio import ResolvedorSimulado, ServidorLocal
from test_api import Base

from sentinelscope import banco as modbanco
from sentinelscope import passivo
from sentinelscope.banco import Banco
from sentinelscope.erros import Negado
from sentinelscope.papeis import PermissaoNegada
from sentinelscope.projetos import formatar_horario, frase_criacao, frase_execucao
from sentinelscope.servico import Conflito, Servico

CAMINHOS = ["/a", "/b", "/c", "/d"]


def _sem_cabecalhos(caminho):  # resposta que gera achados (faltam os cabeçalhos de segurança)
    return 200, [("Content-Type", "text/html")], b"<p>ok</p>"


class _Cenario(unittest.TestCase):
    def setUp(self):
        self.lab = ServidorLocal(_sem_cabecalhos).__enter__()
        self.addCleanup(self.lab.__exit__, None, None, None)
        self.banco = Banco(":memory:")
        self.srv = self.novo_servico()
        self.adm = self.srv.criar_usuario("adm", ["admin", "aprovador", "operador"], por_sistema=True)[0]
        self.leitor = self.srv.criar_usuario("leitor", ["leitor"], por_sistema=True)[0]
        agora = datetime.now(timezone.utc)
        self.nome = "Interrupção"
        self.p = self.srv.criar_projeto(self.adm, nome=self.nome, responsavel="Equipe (fictícia)", objetivo="teste",
                                        autorizacao_ref="INT-1", inicio=formatar_horario(agora - timedelta(hours=1)),
                                        fim=formatar_horario(agora + timedelta(days=1)),
                                        confirmacao=frase_criacao(self.nome))
        self.srv.adicionar_item(self.adm, self.p["id"], "incluir", "ip", "127.0.0.1")
        self.srv.adicionar_item(self.adm, self.p["id"], "incluir", "porta", str(self.lab.porta))
        self.alvos = [f"http://127.0.0.1:{self.lab.porta}{c}" for c in CAMINHOS]

    def novo_servico(self):  # o mesmo banco num serviço novo = o app aberto de novo
        return Servico(self.banco, resolvedor=ResolvedorSimulado({}))

    def aprovada(self, srv=None, **limites):
        srv = srv or self.srv
        ex = srv.solicitar_execucao(self.adm, self.p["id"], alvos=self.alvos, confirmacao=frase_execucao(self.nome),
                                    limites={"taxa_por_segundo": 2, **limites})
        srv.decidir_execucao(self.adm, ex["id"], "aprovada", "laboratório de teste")
        return ex["id"]

    def esperar_feitos(self, eid, n, prazo=8.0):
        fim = time.monotonic() + prazo
        while time.monotonic() < fim:
            import json
            if len(json.loads(self.srv.execucao(eid)["resumo_json"]).get("alvos_feitos", [])) >= n:
                return
            time.sleep(0.02)
        self.fail(f"a execução {eid} não chegou a {n} alvo(s) feitos")

    def resumo(self, eid, srv=None):
        import json
        return json.loads((srv or self.srv).execucao(eid)["resumo_json"])


class TestDesligarEContinuar(_Cenario):
    def test_desligar_interrompe_e_continuar_termina_sem_repetir(self):
        eid = self.aprovada()
        self.srv.iniciar_execucao(self.adm, eid, em_segundo_plano=True)
        self.esperar_feitos(eid, 1)
        self.assertEqual(self.srv.desligar(self.adm), [eid])
        ex = self.srv.execucao(eid)
        self.assertEqual(ex["estado"], "interrompida")
        feitos = self.resumo(eid)["alvos_feitos"]
        self.assertTrue(1 <= len(feitos) < 4, feitos)
        self.assertEqual(feitos, self.alvos[:len(feitos)])
        self.assertTrue(self.srv.achados(self.p["id"]), "os alvos que terminaram já têm os achados gravados")
        self.assertEqual(len(self.lab.httpd.pedidos), len(feitos), "nenhum alvo pela metade")

        novo = self.novo_servico()  # o app aberto de novo
        self.assertEqual(novo.recuperar_interrompidas(), [], "já estava marcada")
        pend = novo.pendentes()
        self.assertEqual([i["id"] for i in pend["interrompidas"]], [eid])
        self.assertEqual(pend["interrompidas"][0]["alvos_feitos"], len(feitos))
        fim = novo.continuar_execucao(self.adm, eid)
        self.assertEqual(fim["estado"], "concluida")
        self.assertEqual(len(self.lab.httpd.pedidos), 4, "só os alvos que faltavam")
        self.assertEqual(self.resumo(eid, novo)["alvos_feitos"], self.alvos)
        self.assertEqual(self.resumo(eid, novo)["requisicoes"], 4)
        acoes = [e["acao"] for e in novo.auditoria.listar()]
        for acao in ("app.desligar", "execucao.continuar"):
            self.assertIn(acao, acoes)
        self.assertTrue(novo.auditoria.verificar().integra)

    def test_continuacao_nao_ganha_orcamento_novo(self):
        eid = self.aprovada(requisicoes_total=3)
        self.srv.iniciar_execucao(self.adm, eid, em_segundo_plano=True)
        self.esperar_feitos(eid, 1)
        self.srv.desligar(self.adm)
        antes = len(self.lab.httpd.pedidos)
        self.assertLess(antes, 3)
        fim = self.novo_servico().continuar_execucao(self.adm, eid)
        self.assertEqual(fim["estado"], "parada")
        self.assertIn("total de requisições atingido", self.resumo(eid)["parada"])
        self.assertEqual(len(self.lab.httpd.pedidos), 3, "o teto aprovado vale para a execução inteira")

    def test_depois_de_desligar_nada_novo_comeca(self):
        eid = self.aprovada()
        with self.assertRaises(PermissaoNegada):
            self.srv.desligar(self.leitor)
        self.srv.desligar(self.adm)
        with self.assertRaisesRegex(Conflito, "desligando"):
            self.srv.iniciar_execucao(self.adm, eid)
        self.assertEqual(len(self.lab.httpd.pedidos), 0)


class TestRevisao(_Cenario):
    """Achados da revisão de segurança de 15/12/2026 (ECC)."""

    def test_requisicao_com_erro_conta_no_orcamento(self):
        import socket
        with socket.socket() as s:  # porta livre: ninguém escuta, cada requisição dá erro de conexão
            s.bind(("127.0.0.1", 0))
            morta = s.getsockname()[1]
        self.srv.adicionar_item(self.adm, self.p["id"], "incluir", "porta", str(morta))
        self.alvos = [f"http://127.0.0.1:{morta}{c}" for c in CAMINHOS]
        eid = self.aprovada(requisicoes_total=3)
        self.srv.iniciar_execucao(self.adm, eid, em_segundo_plano=True)
        self.esperar_feitos(eid, 2)
        self.srv.desligar(self.adm)
        ex = self.srv.execucao(eid)
        feitas = self.resumo(eid)["requisicoes"]
        self.assertGreaterEqual(feitas, 2)
        # a auditoria sozinha (sem o piso do resumo) já conta as que deram erro
        self.assertEqual(self.srv._requisicoes_feitas(ex, {})[0], feitas)
        novo = self.novo_servico()
        novo.continuar_execucao(self.adm, eid)
        self.assertEqual(self.resumo(eid, novo)["requisicoes"], 3, "o teto aprovado (3) vale somando as duas partes")
        self.assertEqual(novo.execucao(eid)["estado"], "parada")

    def test_alvo_com_segredo_na_url_nao_roda_de_novo(self):
        self.alvos = [f"http://127.0.0.1:{self.lab.porta}{c}?token=segredo-de-teste-{i}" for i, c in enumerate(CAMINHOS)]
        eid = self.aprovada()
        self.srv.iniciar_execucao(self.adm, eid, em_segundo_plano=True)
        self.esperar_feitos(eid, 2)
        self.srv.desligar(self.adm)
        self.assertNotIn("segredo-de-teste", self.srv.execucao(eid)["resumo_json"], "o resumo grava redigido")
        novo = self.novo_servico()
        novo.continuar_execucao(self.adm, eid)
        self.assertEqual(novo.execucao(eid)["estado"], "concluida")
        self.assertEqual(self.resumo(eid, novo)["requisicoes"], 4, "4 alvos, 4 requisições: nenhum repetido")
        self.assertEqual(novo._requisicoes_feitas(novo.execucao(eid), {})[0], 4)


class TestProcessoQueCai(_Cenario):
    def test_achados_feitos_ficam_e_ao_abrir_vira_interrompida(self):
        eid = self.aprovada(taxa_por_segundo=10)
        original = passivo.ChecagemPassiva._uma
        chamadas = []

        def cai_no_terceiro(checagem, res, decisao):
            chamadas.append(decisao.alvo)
            if len(chamadas) == 3:
                raise KeyboardInterrupt("processo encerrado")  # BaseException: nada no serviço segura
            return original(checagem, res, decisao)

        with mock.patch.object(passivo.ChecagemPassiva, "_uma", cai_no_terceiro), \
                self.assertRaises(KeyboardInterrupt):
            self.srv.iniciar_execucao(self.adm, eid)
        self.assertEqual(self.srv.execucao(eid)["estado"], "executando", "ficou presa, como depois de cair")
        self.assertEqual(self.resumo(eid)["alvos_feitos"], self.alvos[:2])
        gravados = self.srv.achados(self.p["id"])
        self.assertTrue(gravados, "o que terminou antes de cair não se perdeu")
        self.assertEqual({a["execucao_id"] for a in gravados}, {eid})
        self.assertEqual(self.resumo(eid)["achados"], len(gravados))

        novo = self.novo_servico()
        self.assertEqual(novo.recuperar_interrompidas(), [eid])
        self.assertEqual(novo.execucao(eid)["estado"], "interrompida")
        self.assertIn("fechou no meio", self.resumo(eid, novo)["parada"])
        self.assertEqual(novo.recuperar_interrompidas(), [])
        evento = next(e for e in novo.auditoria.listar() if e["acao"] == "execucao.interrompida")
        self.assertEqual(evento["usuario"], "sistema")
        self.assertEqual(novo.continuar_execucao(self.adm, eid)["estado"], "concluida")
        self.assertEqual(self.resumo(eid, novo)["alvos_feitos"], self.alvos)
        self.assertEqual(len(self.lab.httpd.pedidos), 4, "2 antes de cair e os 2 que faltavam")


class TestRecusas(_Cenario):
    def interrompida(self):
        eid = self.aprovada()
        self.banco.executar("UPDATE execucoes SET estado = 'executando' WHERE id = ?", (eid,))
        self.srv.recuperar_interrompidas()
        return eid

    def test_continuar_recusado(self):
        eid = self.interrompida()
        with self.assertRaises(PermissaoNegada):
            self.srv.continuar_execucao(self.leitor, eid)
        aprovada = self.aprovada()
        with self.assertRaisesRegex(Conflito, "só continua execução interrompida"):
            self.srv.continuar_execucao(self.adm, aprovada)
        self.srv.adicionar_item(self.adm, self.p["id"], "excluir", "url", self.alvos[3])
        with self.assertRaisesRegex(Negado, "escopo mudou"):
            self.srv.continuar_execucao(self.adm, eid)
        self.assertEqual(len(self.lab.httpd.pedidos), 0)
        self.assertIn(("execucao.continuar", "negado"),
                      [(e["acao"], e["resultado"]) for e in self.srv.auditoria.listar()])

    def test_nao_continuar_encerra(self):
        eid = self.interrompida()
        fim = self.srv.encerrar_interrompida(self.adm, eid)
        self.assertEqual(fim["estado"], "parada")
        self.assertIn("decidiu não continuar", self.resumo(eid)["parada"])
        with self.assertRaises(Conflito):
            self.srv.encerrar_interrompida(self.adm, eid)
        with self.assertRaises(Conflito):
            self.srv.continuar_execucao(self.adm, eid)


class TestMigracao(unittest.TestCase):
    def test_banco_antigo_ganha_o_estado_novo_sem_perder_nada(self):
        antigo = modbanco.ESQUEMA.replace(", 'interrompida'", "").replace(", 'pasta'", "")  # antes dos dois CHECK
        self.assertNotEqual(antigo, modbanco.ESQUEMA)
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            arq = Path(d) / "antigo.sqlite3"
            con = sqlite3.connect(arq)
            con.executescript(antigo)
            con.execute("INSERT INTO usuarios (id, nome, token_hash, criado_em) VALUES (1, 'adm', 'h', 't')")
            con.execute("INSERT INTO projetos (id, nome, responsavel, objetivo, autorizacao_ref, inicio, fim, "
                        "frase_confirmacao, confirmado_por, confirmado_em) VALUES (1, 'P', 'r', 'o', 'a', "
                        "'2020-01-01T00:00:00Z', '2020-12-31T00:00:00Z', 'f', 1, 't')")
            con.execute("INSERT INTO execucoes (id, projeto_id, ferramenta, modo, alvos_json, limites_json, escopo_hash,"
                        " solicitada_por, solicitada_em, frase_confirmacao, estado) VALUES (7, 1, 'checagem-passiva', "
                        "'passivo', '[]', '{}', 'h', 1, 't', 'f', 'executando')")
            # um problema antigo sem relação com execucoes (item de escopo de projeto que não existe) não impede a
            # migração, nem o app de abrir
            con.commit()  # PRAGMA foreign_keys não muda no meio de uma transação
            con.execute("PRAGMA foreign_keys = OFF")  # o esquema liga; o problema antigo entrou sem a regra
            con.execute("INSERT INTO escopo_itens (projeto_id, efeito, tipo, valor, criado_por, criado_em) "
                        "VALUES (99, 'incluir', 'ip', '127.0.0.1', 1, 't')")
            con.execute("PRAGMA foreign_keys = ON")
            con.execute("INSERT INTO achados (projeto_id, execucao_id, regra_id, titulo, severidade, confianca, ativo, "
                        "local, descricao, impacto, recomendacao, limitacoes, chave_dedup, primeira_vez, ultima_vez) "
                        "VALUES (1, 7, 'r', 't', 'baixa', 'alta', 'a', 'l', 'd', 'i', 'r', 'l', 'k', 't', 't')")
            con.commit()
            with self.assertRaises(sqlite3.IntegrityError):
                con.execute("UPDATE execucoes SET estado = 'interrompida' WHERE id = 7")
            con.close()

            b = Banco(arq)
            sql = b.um("SELECT sql FROM sqlite_master WHERE name = 'execucoes'")["sql"]
            self.assertIn("'interrompida'", sql)
            self.assertIn("'pasta'", b.um("SELECT sql FROM sqlite_master WHERE name = 'escopo_itens'")["sql"])
            self.assertEqual(b.um("SELECT count(*) AS n FROM escopo_itens")["n"], 1, "o item antigo ficou")
            self.assertEqual(b.um("SELECT estado FROM execucoes WHERE id = 7")["estado"], "executando")
            self.assertEqual(b.um("SELECT count(*) AS n FROM achados WHERE execucao_id = 7")["n"], 1)
            self.assertEqual([r[2] for r in b.todos("PRAGMA foreign_key_check")], ["projetos"], "só o problema antigo")
            self.assertEqual(b.um("PRAGMA foreign_keys")[0], 1, "chaves estrangeiras ligadas de novo")
            srv = Servico(b)
            self.assertEqual(srv.recuperar_interrompidas(), [7])
            self.assertTrue(srv.auditoria.verificar().integra)
            b.fechar()
            Banco(arq).fechar()  # abrir de novo não migra outra vez


class TestPelaApi(Base):
    def test_pendentes_e_desligar(self):
        status, _, pend = self.pedir("GET", "/api/execucoes/pendentes", quem="leitor")
        self.assertEqual(status, 200)
        self.assertEqual(set(pend), {"rodando", "interrompidas"})
        self.assertEqual(self.pedir("POST", "/api/desligar", {}, quem="leitor")[0], 403)
        self.assertEqual(self.pedir("POST", "/api/execucoes/999/continuar", {}, quem="operador")[0], 404)
        status, _, r = self.pedir("POST", "/api/desligar", {}, quem="operador")
        self.assertEqual(status, 202)
        self.assertEqual(r["interrompidas"], [])
        self.thread.join(5)
        self.assertFalse(self.thread.is_alive(), "o servidor parou depois de responder")

    @classmethod
    def tearDownClass(cls):  # o servidor já parou pelo /api/desligar
        cls.api.server_close()
        cls.tmp.cleanup()


if __name__ == "__main__":
    unittest.main()
