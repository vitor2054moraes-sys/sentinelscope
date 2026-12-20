"""ZAP em spider + passivo, só contra o laboratório (sentinelscope/zap.py).

A primeira parte roda em qualquer computador (plano, porteiro, vigia de rede, relatório, recusas do serviço). A última
(`TestZapDeVerdade`) roda o ZAP instalado contra um servidor local em 127.0.0.1 com links para fora do escopo e um
formulário, e prova: nenhum pedido fora do escopo saiu, nenhum POST chegou, o processo só abriu porta em loopback e a
instalação continuou a fixada. Sem o ZAP conferido (ou fora do Windows), essa parte é pulada.
"""
import base64
import http.client
import json
import os
import secrets
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from apoio import ResolvedorSimulado, ServidorLocal

from sentinelscope import zap
from sentinelscope.banco import Banco
from sentinelscope.codigo import FerramentaIndisponivel
from sentinelscope.erros import Negado
from sentinelscope.escopo import Escopo
from sentinelscope.limites import ControleExecucao, Limites
from sentinelscope.passivo import ResultadoChecagem
from sentinelscope.projetos import frase_criacao, frase_execucao
from sentinelscope.servico import Servico

PAGINA = """<html><head><title>lab</title></head><body>
<a href="/a">a</a> <a href="/b?x=1">b</a> <a href="/fora-do-escopo/x">excluída</a>
<a href="http://atacante.invalid/fora">fora</a> <a href="http://203.0.113.7/ip">ip</a>
<a href="https://empresa.example/">https</a>
<form action="/enviar" method="post"><input name="q"></form>
<img src="http://198.51.100.9/img.png"><script src="https://cdn.empresa.example/x.js"></script>
</body></html>"""


def responder(caminho):
    cab = [("Content-Type", "text/html"), ("Server", "Lab/1.0"), ("Set-Cookie", "sessao=1; Path=/")]
    return (200 if caminho in ("/", "/a", "/b?x=1") else 404), cab, PAGINA.encode()


def relogio_fixo():
    from datetime import datetime, timezone
    return datetime(2020, 6, 1, tzinfo=timezone.utc)


def escopo_do(porta: int, *extra) -> Escopo:
    return Escopo.de_lista([("incluir", "ip", "127.0.0.1"), ("incluir", "porta", str(porta)), *extra])


def _zap_instalado() -> bool:
    try:
        zap.conferir(usar_cache=True)
        return os.name == "nt"
    except FerramentaIndisponivel:
        return False


class TestPlano(unittest.TestCase):
    def setUp(self):
        self.decisao = escopo_do(8080).verificar_url("http://127.0.0.1:8080/", ResolvedorSimulado({}))

    def plano(self, **kw):
        return zap.plano(self.decisao, porta_porteiro=5555, usuario="zap-x", senha="s3nha", pasta_relatorio=Path("r"),
                         duracao_s=kw.get("duracao_s", 300))

    def test_so_os_jobs_permitidos(self):
        texto = self.plano()
        self.assertEqual(tuple(zap.jobs_do_plano(texto)), zap.JOBS_PERMITIDOS)
        for proibido in ("activeScan", "ajax", "fuzz", "script", "openapi", "graphql", "requestor", "import"):
            self.assertNotIn(proibido.lower(), texto.lower(), proibido)

    def test_spider_sem_formulario_e_saida_pelo_porteiro(self):
        texto = self.plano()
        for linha in ("postForm: false", "processForm: false", "parseRobotsTxt: false", "parseSitemapXml: false",
                      "scanOnlyInScope: true", 'hostname: "127.0.0.1"', "port: 5555", 'username: "zap-x"'):
            self.assertIn(linha, texto)
        self.assertIn(r'"^\\Qhttp://127.0.0.1:8080\\E(/.*)?$"', texto, "a origem vale como texto (\\Q…\\E)")

    def test_tempo_dentro_do_limite(self):
        self.assertIn("maxDuration: 1\n", self.plano(duracao_s=60))
        self.assertIn("maxDuration: 10\n", self.plano(duracao_s=3600))

    def test_so_laboratorio(self):
        res = ResolvedorSimulado({"lab.empresa.example": ["203.0.113.5"]})
        fora = Escopo.de_lista([("incluir", "dominio", "lab.empresa.example"), ("incluir", "porta", "80"),
                                ("incluir", "porta", "443"), ("incluir", "rede", "203.0.113.0/24")])
        d = fora.verificar_url("http://lab.empresa.example/", res)
        self.assertTrue(d.permitido, d.motivo)  # o escopo do projeto deixaria...
        self.assertIn("laboratório", zap.motivo_fora_do_lab(d))  # ...mas o ZAP não
        d = fora.verificar_url("https://lab.empresa.example/", res)
        self.assertIn("http://", zap.motivo_fora_do_lab(d))
        self.assertEqual(zap.motivo_fora_do_lab(self.decisao), "")


class TestPorteiro(unittest.TestCase):
    """O porteiro de verdade, na frente de um servidor local; o ZAP não entra aqui."""

    def setUp(self):
        self.lab = ServidorLocal(responder).__enter__()
        self.addCleanup(self.lab.__exit__, None, None, None)
        self.escopo = escopo_do(self.lab.porta, ("excluir", "url", self.lab.url("/fora-do-escopo/")))
        self.controle = ControleExecucao(Limites(taxa_por_segundo=10, requisicoes_por_alvo=2))
        self.controle.iniciar()
        self.res = ResultadoChecagem()
        self.auditoria = []
        resolvedor = ResolvedorSimulado({"atacante.invalid": ["203.0.113.9"]})
        self.porteiro = zap.Porteiro(self.escopo, self.controle, resolvedor, self.res,
                                     registrar=lambda **kw: self.auditoria.append(kw), antes_de_cada=lambda: None)
        self.porteiro.__enter__()
        self.addCleanup(self.porteiro.__exit__, None, None, None)

    def pedir(self, metodo, alvo, credencial=True):
        c = http.client.HTTPConnection("127.0.0.1", self.porteiro.porta, timeout=10)
        cab = {}
        if credencial:
            cru = f"{self.porteiro.usuario}:{self.porteiro.senha}".encode()
            cab["Proxy-Authorization"] = "Basic " + base64.b64encode(cru).decode()
        c.request(metodo, alvo, body=b"q=1" if metodo == "POST" else None, headers=cab)
        r = c.getresponse()
        corpo = r.read()
        c.close()
        return r.status, corpo, dict(r.getheaders())

    def test_sem_credencial_407_e_nada_sai(self):
        status, _, cab = self.pedir("GET", self.lab.url("/"), credencial=False)
        self.assertEqual(status, 407)
        self.assertIn("Basic", cab.get("Proxy-Authenticate", ""))
        self.assertEqual(self.lab.pedidos, [])

    def test_dentro_do_escopo_passa_pelo_cliente_fixado(self):
        status, corpo, cab = self.pedir("GET", self.lab.url("/a"))
        self.assertEqual(status, 200)
        self.assertIn(b"<form", corpo)
        self.assertEqual(cab.get("Server"), "Lab/1.0")
        [p] = self.lab.pedidos
        self.assertEqual(p["caminho"], "/a")
        self.assertIn("SentinelScope", p["ua"], "sai com o User-Agent do app, não o do ZAP")
        self.assertEqual(self.res.requisicoes, 1)
        self.assertEqual(self.controle.total, 1, "cada pedido do ZAP conta nos limites")
        self.assertIn("requisicao.feita", [a["acao"] for a in self.auditoria])

    def test_fora_do_escopo_bloqueado_sem_conexao(self):
        for alvo in ("http://atacante.invalid/fora", "http://203.0.113.7/ip", self.lab.url("/fora-do-escopo/x"),
                     "http://127.0.0.1:1/"):
            with self.subTest(alvo):
                status, _, _ = self.pedir("GET", alvo)
                self.assertEqual(status, 403)
        self.assertEqual(self.lab.pedidos, [])
        self.assertEqual(len(self.res.bloqueios), 4)
        self.assertEqual(self.res.requisicoes, 0)

    def test_connect_e_escrita_recusados(self):
        status, _, _ = self.pedir("CONNECT", "empresa.example:443")
        self.assertEqual(status, 403)
        for metodo in ("POST", "PUT", "DELETE", "HEAD", "OPTIONS"):
            with self.subTest(metodo):
                status, _, _ = self.pedir(metodo, self.lab.url("/enviar"))
                self.assertEqual(status, 405)
        self.assertEqual(self.lab.pedidos, [], "nada de escrita nem túnel chega ao alvo")
        self.assertTrue(all("recusad" in b["motivo"] for b in self.res.bloqueios))

    def test_limite_do_alvo_e_parada(self):
        for _ in range(2):
            self.assertEqual(self.pedir("GET", self.lab.url("/"))[0], 200)
        self.assertEqual(self.pedir("GET", self.lab.url("/"))[0], 429)
        self.assertEqual(len(self.lab.pedidos), 2)
        self.controle.parar("parada pelo operador")
        self.assertEqual(self.pedir("GET", self.lab.url("/a"))[0], 503)
        self.assertTrue(self.porteiro.parada)
        self.assertEqual(len(self.lab.pedidos), 2)


NETSTAT = """
  Proto  Endereço local          Endereço externo       Estado         PID
  TCP    127.0.0.1:57561        0.0.0.0:0              LISTENING       4242
  TCP    127.0.0.1:57600        127.0.0.1:57555        ESTABLISHED     4242
  TCP    [::1]:57562            [::]:0                 LISTENING       4242
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1000
  TCP    198.51.100.10:50000    203.0.113.9:443        ESTABLISHED     1000
  UDP    127.0.0.1:50001        *:*                                    4242
"""


class TestVigiaDeRede(unittest.TestCase):
    def test_so_loopback_passa(self):
        vistos, ruins = zap.violacoes(NETSTAT, 4242)
        self.assertEqual(len(vistos), 4)
        self.assertEqual(ruins, [], "outros processos (pid 1000) não contam")

    def test_porta_aberta_para_fora_ou_conexao_externa(self):
        casos = ["  TCP    0.0.0.0:57561          0.0.0.0:0              LISTENING       4242",
                 "  TCP    [::]:57561             [::]:0                 LISTENING       4242",
                 "  TCP    127.0.0.1:57600        203.0.113.9:443        ESTABLISHED     4242",
                 "  UDP    0.0.0.0:5353           *:*                                    4242"]
        for linha in casos:
            with self.subTest(linha):
                _, ruins = zap.violacoes(linha, 4242)
                self.assertTrue(ruins)


    def test_conexao_direta_em_loopback_pulando_o_porteiro(self):
        linhas = ("  TCP    127.0.0.1:57561        0.0.0.0:0              LISTENING       4242\n"
                  "  TCP    127.0.0.1:57600        127.0.0.1:5000         ESTABLISHED     4242\n"   # porteiro
                  "  TCP    127.0.0.1:57601        127.0.0.1:57561        ESTABLISHED     4242\n"   # o próprio ZAP
                  "  TCP    127.0.0.1:57561        127.0.0.1:61000        ESTABLISHED     4242\n")  # chegando no ZAP
        self.assertEqual(zap.violacoes(linhas, [4242], {5000, 57561})[1], [])
        direto = "  TCP    127.0.0.1:57602        127.0.0.1:8771         ESTABLISHED     4242"
        [ruim] = zap.violacoes(direto, [4242], {5000, 57561})[1]
        self.assertIn("fora do porteiro", ruim)
        self.assertEqual(zap.violacoes(direto, [4242])[1], [], "sem a lista de portas, só o loopback é conferido")

    def test_filho_do_trabalho_tambem_e_vigiado(self):
        linha = "  TCP    0.0.0.0:9999           0.0.0.0:0              LISTENING       777"
        self.assertEqual(zap.violacoes(linha, [4242])[1], [])
        self.assertTrue(zap.violacoes(linha, [4242, 777])[1])


class TestRelatorio(unittest.TestCase):
    def test_normaliza_e_redige(self):
        token = "ghp_" + secrets.token_hex(18)  # forma de token do GitHub, gerado agora (não é de ninguém)
        relatorio = {"site": [{"@name": "http://127.0.0.1:8080", "alerts": [
            {"pluginid": "10038", "alertRef": "10038-1", "name": "Content Security Policy (CSP) Header Not Set",
             "riskcode": "2", "confidence": "3", "desc": "<p>CSP &amp; mais</p>", "solution": "<p>Defina o CSP.</p>",
             "reference": "<p>https://developer.mozilla.org/</p>", "cweid": "693", "count": "1",
             "instances": [{"uri": f"http://127.0.0.1:8080/?token={token}", "evidence": f"x {token}"}]},
            {"pluginid": "10010", "name": "Cookie No HttpOnly Flag", "riskcode": "1", "confidence": "0",
             "instances": []}]}]}
        [a] = zap.achados_zap(relatorio, "http://127.0.0.1:8080/")
        self.assertEqual((a.regra_id, a.severidade, a.confianca), ("zap/10038-1", "media", "alta"))
        self.assertEqual(a.descricao, "CSP & mais")
        self.assertIn("CWE-693", a.impacto)
        self.assertIn("developer.mozilla.org", a.recomendacao)
        for v in a.__dict__.values():
            self.assertNotIn(token, str(v), "token redigido")
        self.assertEqual(zap.achados_zap(None, "x"), [])
        with self.assertRaises(RuntimeError):
            zap.achados_zap([1], "x")


class TestErrosDoAlvo(unittest.TestCase):
    """Violação de rede para a execução inteira (estado "erro"); relatório vazio é erro, não "sem achados"."""

    def setUp(self):
        self.lab = ServidorLocal(responder).__enter__()
        self.addCleanup(self.lab.__exit__, None, None, None)
        self.controle = ControleExecucao(Limites(taxa_por_segundo=10))
        self.controle.iniciar()
        self.auditoria = []
        self.analise = zap.AnaliseZap(escopo_do(self.lab.porta), self.controle, ResolvedorSimulado({}),
                                      registrar=lambda **kw: self.auditoria.append(kw), antes_de_cada=lambda: None)

    def test_violacao_sobe_e_nao_segue_para_o_proximo_alvo(self):
        chamadas = []

        def rodar(*_a, **_k):
            chamadas.append(1)
            raise zap.ViolacaoDeRede("vigia de rede: conexão para 203.0.113.9:443")

        with mock.patch.object(zap, "rodar", rodar), self.assertRaises(zap.ViolacaoDeRede):
            self.analise.executar([self.lab.url("/"), self.lab.url("/a")])
        self.assertEqual(len(chamadas), 1)
        self.assertIn("ferramenta.violacao", [a["acao"] for a in self.auditoria])

    def test_relatorio_vazio_vira_erro(self):
        def rodar(_d, porteiro, **_k):
            porteiro.estado.res.requisicoes += 1  # como se tivesse pedido uma página
            raise RuntimeError("relatório do ZAP vazio ou fora do formato esperado")

        with mock.patch.object(zap, "rodar", rodar):
            res = self.analise.executar([self.lab.url("/")])
        self.assertEqual(res.achados, [])
        self.assertIn("vazio", res.erros[0]["erro"])

    def test_porteiro_fechado_nao_deixa_sair(self):
        res = ResultadoChecagem()
        with zap.Porteiro(escopo_do(self.lab.porta), self.controle, ResolvedorSimulado({}), res,
                          registrar=lambda **kw: None, antes_de_cada=lambda: None) as porteiro:
            porteiro.fechado = True
            cab = {"Proxy-Authorization": "Basic " + base64.b64encode(
                f"{porteiro.usuario}:{porteiro.senha}".encode()).decode()}
            self.assertEqual(porteiro.tratar("GET", self.lab.url("/"), cab)[0], 503)
        self.assertEqual(self.lab.pedidos, [])


class TestInstalacao(unittest.TestCase):
    def test_instalacao_trocada_ou_ausente_nao_roda(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"SENTINELSCOPE_PASTA_FERRAMENTAS": tmp}):
                with self.assertRaisesRegex(FerramentaIndisponivel, "não está instalado|sem impressão"):
                    zap.conferir()
                for pasta in (zap.PASTA_JAVA, zap.PASTA_ZAP):
                    (Path(tmp) / pasta / "bin").mkdir(parents=True)
                    (Path(tmp) / pasta / "bin" / "java.exe").write_bytes(b"outro programa")
                with self.assertRaisesRegex(FerramentaIndisponivel, "não é a fixada|sem impressão"):
                    zap.conferir()
                self.assertFalse(zap.situacao()["ligada"])


class TestServicoComZap(unittest.TestCase):
    def setUp(self):
        self.srv = Servico(Banco(":memory:"), resolvedor=ResolvedorSimulado({"lab.empresa.example": ["203.0.113.5"]}),
                           relogio=relogio_fixo)
        self.adm = self.srv.criar_usuario("admin", ["admin"], por_sistema=True)[0]
        self.aprov = self.srv.criar_usuario("aprovadora", ["aprovador"], por_sistema=True)[0]
        self.oper = self.srv.criar_usuario("operador", ["operador"], por_sistema=True)[0]
        self.p = self.srv.criar_projeto(self.adm, nome="Lab", responsavel="Equipe (fictícia)", objetivo="teste",
                                        autorizacao_ref="LAB-001", inicio="2020-01-01T00:00:00Z",
                                        fim="2020-12-31T00:00:00Z", confirmacao=frase_criacao("Lab"))

    def incluir(self, *itens):
        for item in itens:
            self.srv.adicionar_item(self.aprov, self.p["id"], *item)

    def pedir(self, alvos, **kw):
        return self.srv.solicitar_execucao(self.oper, self.p["id"], alvos=alvos, confirmacao=frase_execucao("Lab"),
                                           ferramenta="zap", limites=kw.pop("limites", {"taxa_por_segundo": 10}), **kw)

    def test_fora_do_laboratorio_recusado_no_pedido(self):
        self.incluir(("incluir", "dominio", "lab.empresa.example"), ("incluir", "rede", "203.0.113.0/24"),
                     ("incluir", "porta", "80"), ("incluir", "porta", "443"))
        with mock.patch.object(zap, "conferir", return_value=Path("java.exe")):
            for alvo, trecho in (("http://lab.empresa.example/", "laboratório"),
                                 ("https://lab.empresa.example/", "http://")):
                with self.subTest(alvo), self.assertRaisesRegex(Negado, trecho):
                    self.pedir([alvo])

    def test_instalacao_trocada_recusa_pedido_e_inicio(self):
        self.incluir(("incluir", "ip", "127.0.0.1"), ("incluir", "porta", "8080"))
        with mock.patch.object(zap, "conferir", side_effect=FerramentaIndisponivel("ZAP trocado")):
            with self.assertRaisesRegex(Negado, "ZAP trocado"):
                self.pedir(["http://127.0.0.1:8080/"])
        with mock.patch.object(zap, "conferir", return_value=Path("java.exe")):
            ex = self.pedir(["http://127.0.0.1:8080/"])
        self.srv.decidir_execucao(self.aprov, ex["id"], "aprovada", "laboratório local")
        with mock.patch.object(zap, "conferir", side_effect=FerramentaIndisponivel("ZAP trocado")):
            with self.assertRaisesRegex(Negado, "ZAP trocado"):
                self.srv.iniciar_execucao(self.oper, ex["id"])
        self.assertEqual(self.srv.execucao(ex["id"])["estado"], "aprovada", "não começou")

    def test_violacao_de_rede_termina_em_erro(self):
        self.incluir(("incluir", "ip", "127.0.0.1"), ("incluir", "porta", "8080"))
        with mock.patch.object(zap, "conferir", return_value=Path("java.exe")):
            ex = self.pedir(["http://127.0.0.1:8080/"])
            self.srv.decidir_execucao(self.aprov, ex["id"], "aprovada", "laboratório local")
            with mock.patch.object(zap, "rodar", side_effect=zap.ViolacaoDeRede("vigia de rede: porta 0.0.0.0:1")):
                fim = self.srv.iniciar_execucao(self.oper, ex["id"])
        self.assertEqual(fim["estado"], "erro", "tráfego fora do permitido nunca termina como concluída")
        self.assertIn("vigia de rede", fim["resumo_json"])

    def test_modo_ativo_continua_desligado(self):
        self.incluir(("incluir", "ip", "127.0.0.1"), ("incluir", "porta", "8080"))
        with mock.patch.object(zap, "conferir", return_value=Path("java.exe")):
            with self.assertRaisesRegex(Negado, "testes ativos"):
                self.pedir(["http://127.0.0.1:8080/"], modo="ativo")


@unittest.skipUnless(_zap_instalado(), "ZAP 2.17.1 e Java fixados não estão instalados neste computador")
class TestZapDeVerdade(unittest.TestCase):
    """Uma rodada real (≈1 min): o fluxo inteiro pelo serviço, contra um servidor local com links para fora."""

    @classmethod
    def setUpClass(cls):
        cls.lab = ServidorLocal(responder).__enter__()
        cls.srv = Servico(Banco(":memory:"), resolvedor=ResolvedorSimulado({}), relogio=relogio_fixo)
        adm = cls.srv.criar_usuario("admin", ["admin"], por_sistema=True)[0]
        aprov = cls.srv.criar_usuario("aprovadora", ["aprovador"], por_sistema=True)[0]
        oper = cls.srv.criar_usuario("operador", ["operador"], por_sistema=True)[0]
        p = cls.srv.criar_projeto(adm, nome="Lab", responsavel="Equipe (fictícia)", objetivo="teste",
                                  autorizacao_ref="LAB-001", inicio="2020-01-01T00:00:00Z", fim="2020-12-31T00:00:00Z",
                                  confirmacao=frase_criacao("Lab"))
        for item in (("incluir", "ip", "127.0.0.1"), ("incluir", "porta", str(cls.lab.porta)),
                     ("excluir", "url", cls.lab.url("/fora-do-escopo/"))):
            cls.srv.adicionar_item(aprov, p["id"], *item)
        ex = cls.srv.solicitar_execucao(oper, p["id"], alvos=[cls.lab.url("/")], confirmacao=frase_execucao("Lab"),
                                        ferramenta="zap", limites={"taxa_por_segundo": 10, "concorrencia": 2,
                                                                   "duracao_s": 300, "tempo_limite_s": 10})
        cls.srv.decidir_execucao(aprov, ex["id"], "aprovada", "laboratório local")
        cls.fim = cls.srv.iniciar_execucao(oper, ex["id"])
        cls.pid = p["id"]
        cls.auditoria = cls.srv.auditoria.listar()

    @classmethod
    def tearDownClass(cls):
        cls.lab.__exit__(None, None, None)

    def test_concluiu_com_achados_do_passivo(self):
        self.assertEqual(self.fim["estado"], "concluida", self.fim.get("resumo_json"))
        regras = {a["regra_id"] for a in self.srv.achados(self.pid)}
        self.assertTrue(regras and all(r.startswith("zap/") for r in regras), regras)
        self.assertTrue({"zap/10038-1", "zap/10021"} & regras, "CSP ou nosniff ausentes no laboratório")
        executar = [json.loads(e["detalhes_json"]) for e in self.auditoria if e["acao"] == "ferramenta.executar"]
        self.assertEqual(len(executar), 1)
        self.assertGreater(executar[0]["achados"], 0)

    def test_so_get_no_laboratorio_e_nada_fora_do_escopo(self):
        caminhos = [p["caminho"] for p in self.lab.pedidos]
        self.assertIn("/", caminhos)
        self.assertTrue(set(caminhos) <= {"/", "/a", "/b?x=1"}, caminhos)  # nem /enviar (formulário) nem excluída
        feitas = [json.loads(e["detalhes_json"]) for e in self.auditoria if e["acao"] == "requisicao.feita"]
        self.assertEqual(len(feitas), len(caminhos))
        origem = f"http://127.0.0.1:{self.lab.porta}/"
        self.assertTrue(all(f["url"].startswith(origem) for f in feitas))
        bloqueados = [json.loads(e["detalhes_json"]) for e in self.auditoria if e["acao"] == "requisicao.bloqueada"]
        self.assertTrue(all(b["alvo"].startswith(origem) for b in bloqueados), "link de fora nem chega a ser pedido")
        self.assertIn(self.lab.url("/fora-do-escopo/x"), [b["alvo"] for b in bloqueados], "exclusão vale no porteiro")

    def test_processo_so_em_loopback(self):
        [executar] = [json.loads(e["detalhes_json"]) for e in self.auditoria if e["acao"] == "ferramenta.executar"]
        rede = executar["rede_do_processo"]
        self.assertTrue(rede, "a vigia viu as portas do java")
        self.assertEqual(zap.violacoes("\n".join(f"{r} 1" for r in rede), 1)[1], [])

    def test_instalacao_continua_a_fixada(self):
        zap.conferir(usar_cache=False)


if __name__ == "__main__":
    unittest.main()
