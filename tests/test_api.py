"""API local: só loopback, Host e Origin conferidos, token em cabeçalho, JSON obrigatório, sem detalhe interno."""
import http.client
import json
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path

from apoio import ResolvedorSimulado, sessao_com_fator

from laboratorio.servidor_lab import Laboratorio
from sentinelscope.api import ApiLocal, servir_em_thread
from sentinelscope.banco import Banco
from sentinelscope.projetos import frase_criacao, frase_execucao
from sentinelscope.servico import Servico


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        pasta = Path(cls.tmp.name) / "interface"
        pasta.mkdir()
        (pasta / "index.html").write_text("<!DOCTYPE html><title>teste</title>", encoding="utf-8")
        (pasta / "segredo.txt").write_text("não servir", encoding="utf-8")
        (Path(cls.tmp.name) / "fora.html").write_text("fora da pasta", encoding="utf-8")
        cls.srv = Servico(Banco(":memory:"), resolvedor=ResolvedorSimulado({}),
                          relogio=lambda: datetime(2020, 6, 1, tzinfo=timezone.utc))
        cls.tokens = {n: cls.srv.criar_usuario(n, papeis, por_sistema=True)[1]
                      for n, papeis in (("admin", ["admin"]), ("aprovadora", ["aprovador"]),
                                        ("operador", ["operador"]), ("leitor", ["leitor"]))}
        # o admin tem o segundo fator obrigatório: usa a sessão aberta com ele (sessão 02)
        cls.tokens["admin_sem_sessao"] = cls.tokens["admin"]
        cls.tokens["admin"] = sessao_com_fator(cls.srv, cls.srv.usuario_por_nome("admin"))
        cls.api = ApiLocal(cls.srv, porta=0, pasta_interface=pasta)
        cls.thread = servir_em_thread(cls.api)
        cls.host = f"127.0.0.1:{cls.api.porta}"

    @classmethod
    def tearDownClass(cls):
        cls.api.shutdown()
        cls.api.server_close()
        cls.thread.join(5)
        cls.tmp.cleanup()

    def pedir(self, metodo, caminho, corpo=None, quem=None, host=None, origem=None, tipo="application/json",
              bruto=None, extra=None):
        c = http.client.HTTPConnection("127.0.0.1", self.api.porta, timeout=5)
        try:
            c.putrequest(metodo, caminho, skip_host=True, skip_accept_encoding=True)
            c.putheader("Host", self.host if host is None else host)
            dados = bruto if bruto is not None else (json.dumps(corpo).encode() if corpo is not None else b"")
            if quem:
                c.putheader("Authorization", f"Bearer {self.tokens[quem]}")
            if origem:
                c.putheader("Origin", origem)
            if metodo == "POST":
                c.putheader("Content-Type", tipo)
                c.putheader("Content-Length", str(len(dados)))
            for n, v in (extra or {}).items():
                c.putheader(n, v)
            c.endheaders(dados if metodo == "POST" else None)
            r = c.getresponse()
            texto = r.read()
            try:
                carga = json.loads(texto)
            except ValueError:
                carga = texto
            return r.status, dict(r.getheaders()), carga
        finally:
            c.close()


class TestGuardas(Base):
    def test_so_loopback(self):
        for host in ("0.0.0.0", "192.168.0.10", "::", "localhost"):
            with self.assertRaises(ValueError, msg=host):
                ApiLocal(self.srv, porta=0, host=host)

    def test_saude_e_cabecalhos(self):
        status, cab, carga = self.pedir("GET", "/api/saude")
        self.assertEqual(status, 200)
        self.assertFalse(carga["testes_ativos"])
        self.assertEqual(cab["Server"], "SentinelScope")
        for n in ("Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy"):
            self.assertIn(n, cab)
        self.assertIn("frame-ancestors 'none'", cab["Content-Security-Policy"])
        self.assertNotIn("Access-Control-Allow-Origin", cab)

    def test_host_errado(self):
        for host in ("atacante.invalid", f"atacante.invalid:{self.api.porta}", "127.0.0.1:1",
                     f"10.0.0.1:{self.api.porta}", ""):
            self.assertEqual(self.pedir("GET", "/api/saude", host=host)[0], 421, host)
        self.assertEqual(self.pedir("GET", "/api/saude", host=f"localhost:{self.api.porta}")[0], 200)

    def test_origem_de_fora(self):
        self.assertEqual(self.pedir("GET", "/api/saude", origem="http://atacante.invalid")[0], 403)
        self.assertEqual(self.pedir("GET", "/api/saude", extra={"Sec-Fetch-Site": "cross-site"})[0], 403)
        self.assertEqual(self.pedir("GET", "/api/saude", origem=f"http://{self.host}")[0], 200)

    def test_token(self):
        self.assertEqual(self.pedir("GET", "/api/projetos")[0], 401)
        status, cab, _ = self.pedir("GET", "/api/projetos", extra={"Authorization": "Bearer errado"})
        self.assertEqual(status, 401)
        self.assertEqual(cab.get("WWW-Authenticate"), "Bearer")
        self.assertEqual(self.pedir("GET", "/api/projetos", extra={"Cookie": "token=" + self.tokens["admin"]})[0], 401)
        self.assertEqual(self.pedir("GET", "/api/projetos", quem="leitor")[0], 200)

    def test_corpo(self):
        self.assertEqual(self.pedir("POST", "/api/projetos", {"nome": "x"}, quem="admin", tipo="text/plain")[0], 415)
        self.assertEqual(self.pedir("POST", "/api/projetos", quem="admin",
                                    tipo="application/x-www-form-urlencoded", bruto=b"nome=x")[0], 415)
        self.assertEqual(self.pedir("POST", "/api/projetos", quem="admin", bruto=b"{nao json")[0], 400)
        self.assertEqual(self.pedir("POST", "/api/projetos", quem="admin", bruto=b"[1, 2]")[0], 400)
        self.assertEqual(self.pedir("POST", "/api/projetos", quem="admin", bruto=b" " * (65 * 1024))[0], 413)


    def test_recusa_com_corpo_grande_chega_inteira(self):
        """A recusa precisa chegar ao cliente, não virar "conexão anulada": o servidor descarta o corpo não lido
        antes de responder (no Windows, fechar com dado não lido manda RST e o cliente às vezes perde a resposta)."""
        for _ in range(15):
            self.assertEqual(self.pedir("POST", "/api/projetos", quem="admin", bruto=b" " * (300 * 1024))[0], 413)
            self.assertEqual(self.pedir("POST", "/api/projetos", bruto=b" " * (200 * 1024))[0], 401)

    def test_metodos_e_rotas(self):
        self.assertEqual(self.pedir("DELETE", "/api/projetos", quem="admin")[0], 405)
        self.assertEqual(self.pedir("POST", "/api/saude", {}, quem="admin")[0], 405)
        self.assertEqual(self.pedir("GET", "/api/nada", quem="admin")[0], 404)
        self.assertEqual(self.pedir("GET", "/api/projetos/999", quem="admin")[0], 404)

    def test_estatico(self):
        status, cab, corpo = self.pedir("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"<title>teste</title>", corpo)
        self.assertIn("Content-Security-Policy", cab)
        for caminho in ("/../fora.html", "/%2e%2e/fora.html", "/..%2ffora.html", "/segredo.txt", "/index.html%00",
                        "/..\\fora.html", "/./index.html", "/nada.html"):
            self.assertEqual(self.pedir("GET", caminho)[0], 404, caminho)


class TestGuia(Base):
    def test_guia_de_primeiro_acesso_por_usuario(self):
        s, _, eu = self.pedir("GET", "/api/eu", quem="leitor")
        self.assertEqual((s, eu["guia_visto"]), (200, False))
        for _ in range(2):  # marcar de novo não falha nem duplica
            s, _, r = self.pedir("POST", "/api/eu/guia", {}, quem="leitor")
            self.assertEqual((s, r), (200, {"guia_visto": True}))
        self.assertTrue(self.pedir("GET", "/api/eu", quem="leitor")[2]["guia_visto"])
        self.assertFalse(self.pedir("GET", "/api/eu", quem="operador")[2]["guia_visto"], "é de cada usuário")
        self.assertEqual(self.pedir("POST", "/api/eu/guia", {})[0], 401)


class TestFluxoPelaApi(Base):
    def test_projeto_exige_confirmacao(self):
        dados = {"nome": "Pela API", "responsavel": "Equipe (fictícia)", "objetivo": "teste",
                 "autorizacao_ref": "LAB-API", "inicio": "2020-01-01T00:00:00Z", "fim": "2020-12-31T00:00:00Z"}
        status, _, carga = self.pedir("POST", "/api/projetos", dados, quem="admin")
        self.assertEqual(status, 403)
        self.assertIn("confirmação", carga["erro"])
        self.assertEqual(self.pedir("POST", "/api/projetos", {**dados, "confirmacao": frase_criacao("Pela API")},
                                    quem="operador")[0], 403)
        status, _, p = self.pedir("POST", "/api/projetos", {**dados, "confirmacao": frase_criacao("Pela API")},
                                  quem="admin")
        self.assertEqual(status, 201)
        status, _, item = self.pedir("POST", f"/api/projetos/{p['id']}/escopo",
                                     {"efeito": "incluir", "tipo": "rede", "valor": "8.0.0.0/8"}, quem="aprovadora")
        self.assertEqual(status, 400)
        self.assertIn("larga demais", item["erro"])

    def test_fluxo_contra_o_laboratorio(self):
        with Laboratorio() as lab:
            nome = "Lab pela API"
            _, _, p = self.pedir("POST", "/api/projetos", {
                "nome": nome, "responsavel": "Equipe (fictícia)", "objetivo": "teste", "autorizacao_ref": "LAB-API-2",
                "inicio": "2020-01-01T00:00:00Z", "fim": "2020-12-31T00:00:00Z", "confirmacao": frase_criacao(nome)},
                quem="admin")
            for tipo, valor in (("ip", "127.0.0.1"), ("porta", str(lab.porta))):
                self.assertEqual(self.pedir("POST", f"/api/projetos/{p['id']}/escopo",
                                            {"efeito": "incluir", "tipo": tipo, "valor": valor}, quem="aprovadora")[0], 201)
            _, _, d = self.pedir("POST", f"/api/projetos/{p['id']}/verificar", {"url": "http://2130706433/"},
                                 quem="leitor")
            self.assertFalse(d["permitido"])
            _, _, proj = self.pedir("GET", f"/api/projetos/{p['id']}", quem="operador")
            self.assertEqual(proj["frase_execucao"], frase_execucao(nome))
            status, _, ex = self.pedir("POST", f"/api/projetos/{p['id']}/execucoes",
                                       {"alvos": [lab.url("/"), lab.url("/erro")], "confirmacao": proj["frase_execucao"],
                                        "limites": {"taxa_por_segundo": 10}}, quem="operador")
            self.assertEqual(status, 201)
            self.assertEqual(self.pedir("POST", f"/api/execucoes/{ex['id']}/iniciar", {}, quem="operador")[0], 403)
            self.assertEqual(self.pedir("POST", f"/api/execucoes/{ex['id']}/decisao",
                                        {"decisao": "aprovada", "justificativa": "ok"}, quem="operador")[0], 403)
            self.assertEqual(self.pedir("POST", f"/api/execucoes/{ex['id']}/decisao",
                                        {"decisao": "aprovada", "justificativa": "laboratório"}, quem="aprovadora")[0],
                             200)
            self.assertEqual(self.pedir("POST", f"/api/execucoes/{ex['id']}/iniciar", {}, quem="operador")[0], 202)
            fim = time.monotonic() + 10
            while time.monotonic() < fim:
                _, _, estado = self.pedir("GET", f"/api/execucoes/{ex['id']}", quem="leitor")
                if estado["estado"] in ("concluida", "parada", "erro"):
                    break
                time.sleep(0.05)
            self.assertEqual(estado["estado"], "concluida")
            self.assertEqual(len(lab.pedidos), 2)
            _, _, achados = self.pedir("GET", f"/api/projetos/{p['id']}/achados", quem="leitor")
            self.assertIn("erro-verboso", {a["regra_id"] for a in achados})
            _, _, ferramentas = self.pedir("GET", "/api/ferramentas", quem="leitor")
            self.assertTrue(all(not f["ligada"] for f in ferramentas if f["tipo"] != "codigo" and f["id"] != "zap"),
                            "ferramenta de alvo web continua desligada (o ZAP em spider + passivo é a exceção)")
            from sentinelscope import zap
            ficha_zap = next(f for f in ferramentas if f["id"] == "zap")
            self.assertEqual(ficha_zap["ligada"], zap.situacao()["ligada"], "o ZAP só aparece ligado se conferido")
            self.assertEqual(next(f for f in ferramentas if f["id"] == "zap-ativo")["ligada"], False)
            from sentinelscope import codigo
            for f in ferramentas:
                if f["tipo"] == "codigo" and f["id"] in codigo.BINARIOS:
                    self.assertEqual(f["ligada"], codigo.situacao(f["id"])["ligada"], f["id"])
            status, _, ativo = self.pedir("POST", f"/api/projetos/{p['id']}/execucoes",
                                          {"alvos": [lab.url("/")], "confirmacao": proj["frase_execucao"],
                                           "modo": "ativo"}, quem="operador")
            self.assertEqual(status, 403)
            self.assertIn("desligados", ativo["erro"])
            _, _, integ = self.pedir("GET", "/api/auditoria/verificar", quem="leitor")
            self.assertTrue(integ["integra"])
            _, _, eventos = self.pedir("GET", f"/api/auditoria?projeto={p['id']}", quem="leitor")
            self.assertIn("requisicao.feita", {e["acao"] for e in eventos})
            self.assertNotIn(lab.segredo_falso, json.dumps(eventos))


if __name__ == "__main__":
    unittest.main()
