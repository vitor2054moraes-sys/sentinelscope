"""Checagem passiva de ponta a ponta contra servidores locais (127.0.0.1, porta livre, derrubados no fim).

O DNS continua simulado: nomes como lab.empresa.example só existem no ResolvedorSimulado.
"""
import json
import re
import time
import unittest

from apoio import ResolvedorSimulado, ServidorLocal, redireciona_para

from laboratorio.servidor_lab import Laboratorio
from sentinelscope.banco import Banco
from sentinelscope.escopo import Escopo
from sentinelscope.limites import ControleExecucao, Limites
from sentinelscope.passivo import ChecagemPassiva
from sentinelscope.projetos import frase_criacao, frase_execucao
from sentinelscope.servico import Servico

ESPERADOS = {"cabecalho-csp-ausente", "cabecalho-nosniff-ausente", "cabecalho-enquadramento-ausente",
             "cabecalho-referrer-ausente", "cookie-sem-httponly:sessao_lab", "cookie-sem-secure:sessao_lab",
             "cookie-sem-samesite:sessao_lab", "cookie-sem-secure:preferencia", "banner-versao:server",
             "banner-versao:x-powered-by", "erro-verboso"}


def preparar(srv: Servico, itens, alvos, limites=None):
    admin = srv.criar_usuario("admin", ["admin"], por_sistema=True)[0]
    aprov = srv.criar_usuario("aprovadora", ["aprovador"], por_sistema=True)[0]
    oper = srv.criar_usuario("operador", ["operador"], por_sistema=True)[0]
    p = srv.criar_projeto(admin, nome="Lab", responsavel="Equipe (fictícia)", objetivo="teste",
                          autorizacao_ref="LAB-001", inicio="2020-01-01T00:00:00Z", fim="2020-12-31T00:00:00Z",
                          confirmacao=frase_criacao("Lab"))
    for item in itens:
        srv.adicionar_item(aprov, p["id"], *item)
    ex = srv.solicitar_execucao(oper, p["id"], alvos=alvos, confirmacao=frase_execucao("Lab"),
                                limites=limites or {"taxa_por_segundo": 10})
    srv.decidir_execucao(aprov, ex["id"], "aprovada", "laboratório local")
    return p, ex, oper


def relogio_fixo():
    from datetime import datetime, timezone
    return datetime(2020, 6, 1, tzinfo=timezone.utc)


def despejo(banco: Banco) -> str:
    tabelas = [l["name"] for l in banco.todos("SELECT name FROM sqlite_master WHERE type = 'table'")]
    return json.dumps({t: [dict(l) for l in banco.todos(f"SELECT * FROM {t}")] for t in tabelas}, ensure_ascii=False)


class TestChecagemNoLaboratorio(unittest.TestCase):
    def test_acha_as_falhas_e_redige(self):
        with Laboratorio() as lab:
            srv = Servico(Banco(":memory:"), resolvedor=ResolvedorSimulado({}), relogio=relogio_fixo)
            alvos = [lab.url(c) for c in ("/", "/sobre", "/erro", "/antigo")]
            p, ex, oper = preparar(srv, [("incluir", "ip", "127.0.0.1"), ("incluir", "porta", str(lab.porta))], alvos)
            fim = srv.iniciar_execucao(oper, ex["id"])
            self.assertEqual(fim["estado"], "concluida")
            # um GET por URL; /antigo não é seguido (padrão)
            self.assertEqual([q["caminho"] for q in lab.pedidos], ["/", "/sobre", "/erro", "/antigo"])
            self.assertTrue(all(q["ua"].startswith("SentinelScope/") for q in lab.pedidos))
            achados = srv.achados(p["id"])
            regras = {a["regra_id"] for a in achados}
            self.assertEqual(regras, ESPERADOS)
            self.assertNotIn("cookie-sem-httponly:preferencia", regras)
            self.assertNotIn("cabecalho-hsts-ausente", regras)  # só vale em HTTPS
            self.assertEqual(len(achados), len(regras))  # deduplicado por ativo
            for a in achados:
                self.assertIn(a["severidade"], ("media", "baixa", "informativa"))
                self.assertTrue(a["limitacoes"])
                self.assertTrue(srv.evidencias(a["id"]))
            erro = next(a for a in achados if a["regra_id"] == "erro-verboso")
            evid = srv.evidencias(erro["id"])[0]["conteudo_redigido"]
            self.assertIn("Traceback", evid)
            self.assertIn("[REDIGIDO]", evid)
            tudo = despejo(srv.banco)
            self.assertNotIn(lab.segredo_falso, tudo)
            self.assertNotIn(lab.token_falso, tudo)
            self.assertIsNone(re.search(r"sessao_lab=[0-9a-f]{32}", tudo))  # valor do cookie nunca gravado
            resumo = json.loads(fim["resumo_json"])
            self.assertEqual(resumo["requisicoes"], 4)
            self.assertEqual(resumo["redirecionamentos"], 1)
            self.assertTrue(srv.auditoria.verificar().integra)

    def test_redirecionamento_dentro_do_escopo_seguido_so_se_pedido(self):
        with Laboratorio() as lab:
            escopo = Escopo.de_lista([("incluir", "ip", "127.0.0.1"), ("incluir", "porta", str(lab.porta))])
            for maximo, caminhos in ((0, ["/antigo"]), (1, ["/antigo", "/"])):
                lab.pedidos.clear()
                c = ControleExecucao(Limites(taxa_por_segundo=10))
                c.iniciar()
                res = ChecagemPassiva(escopo, c, ResolvedorSimulado({}), max_redirecionamentos=maximo).executar(
                    [lab.url("/antigo")])
                self.assertEqual([q["caminho"] for q in lab.pedidos], caminhos)
                self.assertEqual(res.redirecionamentos[0]["seguido"], bool(maximo))


class TestRedirecionamentoParaFora(unittest.TestCase):
    """O servidor 'fora' está em outra porta, fora do escopo: precisa receber ZERO requisições."""

    def rodar(self, escopo, alvos, dns=None, maximo=3):
        c = ControleExecucao(Limites(taxa_por_segundo=10, requisicoes_por_alvo=20))
        c.iniciar()
        eventos = []
        res = ChecagemPassiva(escopo, c, dns or ResolvedorSimulado({}), max_redirecionamentos=maximo,
                              registrar=lambda **e: eventos.append(e)).executar(alvos)
        return res, eventos

    def test_para_outra_porta(self):
        with ServidorLocal() as fora, ServidorLocal(redireciona_para(None)) as origem:
            origem.httpd.responder = redireciona_para(fora.url("/capturado"))
            escopo = Escopo.de_lista([("incluir", "ip", "127.0.0.1"), ("incluir", "porta", str(origem.porta))])
            res, eventos = self.rodar(escopo, [origem.url("/")])
            self.assertEqual(len(origem.pedidos), 1)
            self.assertEqual(fora.pedidos, [])
            self.assertEqual(len(res.bloqueios), 1)
            self.assertIn("porta fora do escopo", res.bloqueios[0]["motivo"])
            self.assertIn("redirecionamento.bloqueado", [e["acao"] for e in eventos])

    def test_para_dominio_de_fora_nem_resolve(self):
        dns = ResolvedorSimulado({"atacante.invalid": ["127.0.0.1"]})  # mesmo que resolvesse para o loopback
        with ServidorLocal(redireciona_para("http://atacante.invalid/")) as origem:
            escopo = Escopo.de_lista([("incluir", "ip", "127.0.0.1"), ("incluir", "porta", str(origem.porta)),
                                      ("incluir", "porta", "80")])
            res, _ = self.rodar(escopo, [origem.url("/")], dns)
            self.assertEqual(len(origem.pedidos), 1)
            self.assertEqual(dns.chamadas["atacante.invalid"], 0)
            self.assertIn("domínio fora do escopo", res.bloqueios[0]["motivo"])

    def test_location_ambiguo(self):
        with ServidorLocal() as fora:
            for loc in (f"http://2130706433:{fora.porta}/", f"http://0x7f.1:{fora.porta}/", "\\\\atacante.invalid/",
                        f"http://[::ffff:127.0.0.1]:{fora.porta}/"):
                with ServidorLocal(redireciona_para(loc)) as origem:
                    escopo = Escopo.de_lista([("incluir", "ip", "127.0.0.1"),
                                              ("incluir", "porta", str(origem.porta))])
                    res, _ = self.rodar(escopo, [origem.url("/")])
                    self.assertEqual(len(res.bloqueios), 1, loc)
            self.assertEqual(fora.pedidos, [])

    def test_cadeia_tem_teto(self):
        n = {"i": 0}

        def responder(caminho):
            n["i"] += 1
            return redireciona_para(f"/passo{n['i']}")(caminho)

        with ServidorLocal(responder) as origem:
            escopo = Escopo.de_lista([("incluir", "ip", "127.0.0.1"), ("incluir", "porta", str(origem.porta))])
            res, _ = self.rodar(escopo, [origem.url("/")], maximo=3)
            self.assertEqual(len(origem.pedidos), 4)  # o original + 3 saltos
            self.assertFalse(res.redirecionamentos[-1]["seguido"])


class TestRebindingReal(unittest.TestCase):
    def test_ip_fixado_na_conexao(self):
        dns = ResolvedorSimulado({"lab.empresa.example": [["127.0.0.1"], ["198.51.100.7"]]})
        with Laboratorio() as lab:
            escopo = Escopo.de_lista([("incluir", "dominio", "lab.empresa.example"), ("incluir", "ip", "127.0.0.1"),
                                      ("incluir", "porta", str(lab.porta))])
            c = ControleExecucao(Limites(taxa_por_segundo=10))
            c.iniciar()
            res = ChecagemPassiva(escopo, c, dns).executar([f"http://lab.empresa.example:{lab.porta}/sobre"])
            self.assertEqual(res.requisicoes, 1)
            self.assertEqual(dns.chamadas["lab.empresa.example"], 1)
            self.assertEqual(lab.pedidos[0]["host"], f"lab.empresa.example:{lab.porta}")

    def test_resposta_trocada_entre_solicitar_e_executar(self):
        dns = ResolvedorSimulado({"lab.empresa.example": [["127.0.0.1"], ["198.51.100.7"]]})
        with Laboratorio() as lab:
            srv = Servico(Banco(":memory:"), resolvedor=dns, relogio=relogio_fixo)
            itens = [("incluir", "dominio", "lab.empresa.example"), ("incluir", "ip", "127.0.0.1"),
                     ("incluir", "porta", str(lab.porta))]
            p, ex, oper = preparar(srv, itens, [f"http://lab.empresa.example:{lab.porta}/"])
            fim = srv.iniciar_execucao(oper, ex["id"])
            self.assertEqual(lab.pedidos, [])
            self.assertEqual(json.loads(fim["resumo_json"])["bloqueios"], 1)


class TestControleNoLaboratorio(unittest.TestCase):
    def iniciar(self, lab, taxa):
        srv = Servico(Banco(":memory:"), resolvedor=ResolvedorSimulado({}), relogio=relogio_fixo)
        alvos = [lab.url(f"/sobre?n={i}") for i in range(6)]
        p, ex, oper = preparar(srv, [("incluir", "ip", "127.0.0.1"), ("incluir", "porta", str(lab.porta))], alvos,
                               {"taxa_por_segundo": taxa})
        srv.iniciar_execucao(oper, ex["id"], em_segundo_plano=True)
        return srv, ex, oper

    def esperar_pedidos(self, lab, n, tempo=5.0):
        fim = time.monotonic() + tempo
        while len(lab.pedidos) < n and time.monotonic() < fim:
            time.sleep(0.02)

    def test_parar(self):
        with Laboratorio() as lab:
            srv, ex, oper = self.iniciar(lab, taxa=2)
            self.esperar_pedidos(lab, 1)
            srv.parar(oper, ex["id"])
            final = srv.esperar(ex["id"], 5)
            self.assertEqual(final["estado"], "parada")
            feitos = len(lab.pedidos)
            self.assertLess(feitos, 6)
            time.sleep(0.6)
            self.assertEqual(len(lab.pedidos), feitos)  # nada começa depois da parada

    def test_pausar_e_retomar(self):
        with Laboratorio() as lab:
            srv, ex, oper = self.iniciar(lab, taxa=5)
            self.esperar_pedidos(lab, 1)
            srv.pausar(oper, ex["id"])
            self.assertEqual(srv.execucao(ex["id"])["estado"], "pausada")
            time.sleep(0.3)
            congelado = len(lab.pedidos)
            time.sleep(0.6)
            self.assertEqual(len(lab.pedidos), congelado)
            srv.retomar(oper, ex["id"])
            final = srv.esperar(ex["id"], 10)
            self.assertEqual(final["estado"], "concluida")
            self.assertEqual(len(lab.pedidos), 6)


if __name__ == "__main__":
    unittest.main()
