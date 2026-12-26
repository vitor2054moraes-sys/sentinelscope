"""O relatório para o cliente e o achado que volta. Tudo com o laboratório local ou com dados montados: nada sai da máquina."""
import hashlib
import json
import re
import unittest
from html.parser import HTMLParser

from apoio import ResolvedorSimulado, ServidorLocal
from test_api import Base
from test_passivo_lab import preparar, relogio_fixo

from laboratorio.servidor_lab import Laboratorio
from sentinelscope import relatorio
from sentinelscope.banco import Banco
from sentinelscope.papeis import PermissaoNegada
from sentinelscope.projetos import frase_criacao, frase_execucao
from sentinelscope.servico import Servico

SEGUROS = [("Content-Type", "text/html"), ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"), ("X-Content-Type-Options", "nosniff"),
           ("Referrer-Policy", "no-referrer")]


class _Conferidor(HTMLParser):
    VAZIAS = {"meta", "br"}

    def __init__(self):
        super().__init__()
        self.pilha, self.marcas, self.atributos, self.texto = [], set(), [], []

    def handle_starttag(self, tag, attrs):
        self.marcas.add(tag)
        self.atributos += [(tag, *a) for a in attrs]
        if tag not in self.VAZIAS:
            self.pilha.append(tag)

    def handle_endtag(self, tag):
        if not self.pilha or self.pilha.pop() != tag:
            raise AssertionError(f"marca fora do lugar: </{tag}>")

    def handle_data(self, d):
        self.texto.append(d)


def ler(texto):
    c = _Conferidor()
    c.feed(texto)
    c.close()
    if c.pilha:
        raise AssertionError(f"marca aberta: {c.pilha}")
    return c, re.sub(r"\s+", " ", "".join(c.texto))


def rodar(srv, projeto, alvos):
    oper, aprov = srv.usuario_por_nome("operador"), srv.usuario_por_nome("aprovadora")
    ex = srv.solicitar_execucao(oper, projeto["id"], alvos=alvos, confirmacao=frase_execucao("Lab"), limites={"taxa_por_segundo": 10})
    srv.decidir_execucao(aprov, ex["id"], "aprovada", "de novo")
    return srv.iniciar_execucao(oper, ex["id"])


class TestVoltou(unittest.TestCase):
    def setUp(self):
        self.srv = Servico(Banco(":memory:"), resolvedor=ResolvedorSimulado({}), relogio=relogio_fixo)

    def test_corrigido_que_volta_reabre_e_o_resto_nao(self):
        with ServidorLocal(lambda c: (200, [("Content-Type", "text/html")], b"<p>oi</p>")) as s:
            p, ex, oper = preparar(self.srv, [("incluir", "ip", "127.0.0.1"), ("incluir", "porta", str(s.porta))], [s.url()])
            self.srv.iniciar_execucao(oper, ex["id"])
            por_regra = {a["regra_id"]: a["id"] for a in self.srv.achados(p["id"])}
            csp, sniff, ref = (por_regra[f"cabecalho-{x}-ausente"] for x in ("csp", "nosniff", "referrer"))
            self.srv.decidir_achado(oper, csp, "corrigido", "subiu na versão 2")
            self.srv.decidir_achado(oper, sniff, "aceito", "proxy cuida disso")
            self.srv.decidir_achado(oper, ref, "falso_positivo", "não se aplica")
            rodar(self.srv, p, [s.url()])
        agora = {a["id"]: a for a in self.srv.achados(p["id"])}
        self.assertEqual((agora[csp]["status"], agora[sniff]["status"], agora[ref]["status"]), ("aberto", "aceito", "falso_positivo"))
        self.assertIn("Voltou a aparecer na execução 2. Antes, corrigido: subiu na versão 2", agora[csp]["status_justificativa"])
        self.assertEqual([a["acao"] for a in self.srv.auditoria.listar(p["id"], 500)].count("achado.reabrir"), 1)
        self.assertTrue(self.srv.auditoria.verificar().integra)
        r = self.srv.relatorio(oper, p["id"])
        _, texto = ler(r["html"])
        self.assertIn("1 voltou depois de corrigido", texto)
        self.assertIn("Voltou: já tinha sido dado como corrigido.", texto)

    def test_o_que_sumiu_so_com_os_mesmos_alvos(self):
        """Corrigiu o cabeçalho: o relatório avisa que ele não veio mais, mas não o dá por corrigido sozinho."""
        seguro = {"sim": False}

        def responder(c):
            return 200, (SEGUROS if seguro["sim"] else [("Content-Type", "text/html")]), b"<p>oi</p>"
        with ServidorLocal(responder) as s:
            p, ex, oper = preparar(self.srv, [("incluir", "ip", "127.0.0.1"), ("incluir", "porta", str(s.porta))], [s.url("/"), s.url("/b")])
            self.srv.iniciar_execucao(oper, ex["id"])
            seguro["sim"] = True
            rodar(self.srv, p, [s.url("/")])                             # só um dos dois alvos: não dá para dizer que sumiu
            self.assertNotIn("Não apareceu na varredura", ler(self.srv.relatorio(oper, p["id"])["html"])[1])
            rodar(self.srv, p, [s.url("/b"), s.url("/")])
        _, texto = ler(self.srv.relatorio(oper, p["id"])["html"])
        self.assertIn("Não apareceu na varredura mais recente dos mesmos alvos", texto)
        self.assertRegex(texto, r"não aparec(eu|eram) mais")
        self.assertTrue(all(a["status"] == "aberto" for a in self.srv.achados(p["id"])))
        self.assertNotIn("O que fazer primeiro", texto)                   # nada a fazer: só confirmar

    def test_sem_varredura(self):
        p, _, oper = preparar(self.srv, [("incluir", "ip", "127.0.0.1"), ("incluir", "porta", "8099")], ["http://127.0.0.1:8099/"])
        _, texto = ler(self.srv.relatorio(oper, p["id"])["html"])
        self.assertIn("Nenhuma varredura foi concluída", texto)
        self.assertIn("LAB-001", texto)


class TestArquivo(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with Laboratorio() as lab:
            cls.srv = Servico(Banco(":memory:"), resolvedor=ResolvedorSimulado({}), relogio=relogio_fixo)
            cls.p, ex, cls.oper = preparar(cls.srv, [("incluir", "ip", "127.0.0.1"), ("incluir", "porta", str(lab.porta)), ("excluir", "url", lab.url("/privado"))],
                                           [lab.url(c) for c in ("/", "/erro")])
            cls.srv.iniciar_execucao(cls.oper, ex["id"])
            cls.r = cls.srv.relatorio(cls.oper, cls.p["id"])
        cls.lido, cls.texto = ler(cls.r["html"])

    def test_diz_o_que_o_cliente_precisa(self):
        n = len(self.srv.achados(self.p["id"]))
        self.assertIn(f"Foram avaliados 2 alvos em 1 varredura concluída. Há {n} pontos em aberto", self.texto)
        for trecho in ("O que fazer primeiro", "O que esta avaliação não cobre", "não é um certificado", "Escopo autorizado", "LAB-001", "01/01/2020 a 31/12/2020",
                       "Content-Security-Policy ausente", "Como corrigir", "Excluído"):
            self.assertIn(trecho, self.texto)

    def test_sem_script_nem_rede(self):
        self.assertFalse(self.lido.marcas & {"script", "link", "img", "iframe", "form", "a", "object", "base"})
        self.assertFalse([a for a in self.lido.atributos if a[1].startswith("on") or a[1] in ("src", "href", "action")])
        self.assertIn("default-src 'none'", self.r["html"])
        self.assertNotRegex(relatorio.ESTILO, r"url\(|@import")

    def test_segredo_nao_vai_no_arquivo(self):
        """O laboratório devolve cookie e senha de mentira: na evidência, o valor já saiu."""
        self.assertIn("sessao_lab", self.texto)
        self.assertNotRegex(self.r["html"], r"sessao_lab=(?!\[REDIGIDO\])[^;&\s]")

    def test_a_impressao_digital_fica_na_trilha(self):
        self.assertEqual(self.r["sha256"], hashlib.sha256(self.r["html"].encode("utf-8")).hexdigest())
        ultimo = self.srv.auditoria.listar(self.p["id"], 1)[0]
        self.assertEqual((ultimo["acao"], json.loads(ultimo["detalhes_json"])["sha256"]), ("relatorio.gerar", self.r["sha256"]))

    def test_texto_do_alvo_nao_vira_html(self):
        mau = '"><img src=x onerror=alert(1)><script>alert(1)</script>'
        achado = {"id": 1, "execucao_id": 1, "regra_id": mau, "titulo": mau, "severidade": "alta", "confianca": mau, "local": mau, "descricao": mau, "impacto": mau,
                  "recomendacao": mau, "limitacoes": mau, "status": "aberto", "status_justificativa": mau, "primeira_vez": mau, "ultima_vez": mau}
        projeto = {k: mau for k in ("nome", "responsavel", "objetivo", "autorizacao_ref", "inicio", "fim")}
        ex = {"id": 1, "ferramenta": mau, "estado": "concluida", "iniciada_em": mau, "terminada_em": None, "resumo_json": json.dumps({"alvos_feitos": [mau], "requisicoes": mau})}
        lista = [{**achado, "id": i, "status": s} for i, s in enumerate(relatorio.ROTULO_STATUS, 1)]
        r = relatorio.montar(projeto=projeto, escopo=[{"efeito": "incluir", "tipo": mau, "valor": mau}], execucoes=[ex], achados=lista, vistos={}, reabertos=set(),
                             evidencias={1: {"conteudo_redigido": mau * 100, "criada_em": mau}})
        lido, _ = ler(relatorio.html(r, gerado_em=mau, gerado_por=mau, auditoria={"integra": True, "total": 1, "primeira_quebra": None, "ultimo_hash": mau}))
        self.assertFalse(lido.marcas & {"img", "script"})
        self.assertFalse([a for a in lido.atributos if a[1].startswith("on")])


class TestRota(Base):
    def test_quem_pode_e_o_que_volta(self):
        p = self.srv.criar_projeto(self.srv.usuario_por_nome("aprovadora"), nome="Rel", responsavel="Equipe (fictícia)", objetivo="teste", autorizacao_ref="LAB-9",
                                   inicio="2020-01-01T00:00:00Z", fim="2020-12-31T00:00:00Z", confirmacao=frase_criacao("Rel"))
        rota = f"/api/projetos/{p['id']}/relatorio"
        self.assertEqual(self.pedir("POST", rota, {})[0], 401)
        self.assertEqual(self.pedir("POST", rota, {}, quem="leitor")[0], 403)
        self.assertEqual(self.pedir("GET", rota, quem="operador")[0], 405)
        self.assertEqual(self.pedir("POST", "/api/projetos/999/relatorio", {}, quem="operador")[0], 404)
        status, _, corpo = self.pedir("POST", rota, {}, quem="operador")
        self.assertEqual((status, set(corpo)), (201, {"html", "sha256", "gerado_em"}))
        negado = [a for a in self.srv.auditoria.listar(p["id"], 50) if a["acao"] == "relatorio.gerar" and a["resultado"] == "negado"]
        self.assertEqual([a["usuario"] for a in negado], ["leitor"])
        with self.assertRaises(PermissaoNegada):
            self.srv.relatorio(None, p["id"])


if __name__ == "__main__":
    unittest.main()
