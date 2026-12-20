"""A interface não carrega nada da internet, só fala com a API local da mesma origem e tem as 11 seções do pedido."""
import re
import unittest

from apoio import RAIZ

PASTA = RAIZ / "interface"
SECOES = ["Visão geral", "Alvos e escopo", "Descoberta", "Varreduras", "Achados", "Evidências", "Remediação",
          "Relatórios", "Integrações", "Auditoria", "Configurações"]


class TestInterface(unittest.TestCase):
    def ler(self, nome):
        return (PASTA / nome).read_text(encoding="utf-8")

    def test_sem_recurso_externo(self):
        html = self.ler("index.html")
        self.assertIsNone(re.search(r"""(src|href)\s*=\s*["']\s*(https?:)?//""", html))
        self.assertIsNone(re.search(r"@import|url\(\s*['\"]?(https?:)?//", self.ler("estilo.css")))

    def test_rede_so_pela_api_local(self):
        js = self.ler("app.js")
        self.assertEqual(js.count("fetch("), 1, "uma só porta de rede: a função api()")
        self.assertIn('if (!caminho.startsWith("/api/")) throw', js)
        for proibido in ("XMLHttpRequest", "WebSocket", "EventSource", "sendBeacon", "import(", "eval(",
                         "new Function", "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"):
            self.assertNotIn(proibido, js, proibido)
        # endereço absoluto só o espaço de nomes do SVG (não é requisição)
        self.assertEqual(re.findall(r"https?://[^\s\"'`]+", js), ["http://www.w3.org/2000/svg"])

    def test_token_so_na_sessao(self):
        js = self.ler("app.js")
        self.assertNotIn("localStorage", js)
        self.assertNotIn("document.cookie", js)
        self.assertIn('sessionStorage.setItem("sentinelscope.token"', js)
        self.assertIn('credentials: "omit"', js)

    def test_sem_script_ou_estilo_embutido(self):  # a CSP da API (script-src/style-src 'self') bloquearia
        html = self.ler("index.html")
        self.assertIsNone(re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html))
        self.assertNotIn("<style", html)
        self.assertIsNone(re.search(r"\sstyle\s*=", html))
        self.assertIsNone(re.search(r"\son[a-z]+\s*=", html))

    def test_menu_com_as_11_secoes(self):
        menu = re.search(r'<nav class="menu".*?</nav>', self.ler("index.html"), re.S).group(0)
        itens = re.findall(r'<li><a href="#[a-z-]+">([^<]+)</a></li>', menu)
        self.assertEqual(itens, SECOES)

    def test_ids_usados_no_js_existem_no_html(self):
        html = self.ler("index.html")
        ids = set(re.findall(r'\sid="([^"]+)"', html))
        usados = set(re.findall(r'\$\("#([A-Za-z][\w-]*)', self.ler("app.js")))
        self.assertEqual(usados - ids, set())

    def test_analise_de_codigo_na_tela(self):  # escopo do tipo pasta, perfis Gitleaks/Trivy/Semgrep e a ferramenta no pedido
        html, js = self.ler("index.html"), self.ler("app.js")
        self.assertIn('<option value="pasta">', html)
        for f in ("gitleaks", "trivy", "semgrep", "zap"):
            self.assertRegex(html, rf'<input type="radio" name="perfil" value="{f}" id="w-perfil-{f}">')
        self.assertIn("ferramenta: perfilEscolhido()", js)
        self.assertIn("ehUrl(alvo) ? { url: alvo } : { pasta: alvo }", js)
        self.assertIn("radio.disabled = !ligada", js)  # radio só liga com o executável conferido pelo servidor

    def test_guia_de_primeiro_acesso(self):  # aparece por usuário (servidor), reabre pelo botão, sem disco do navegador
        html, js = self.ler("index.html"), self.ler("app.js")
        self.assertIn('id="b-guia"', html)
        self.assertRegex(html, r'<div class="guia" id="guia" role="dialog"')
        self.assertIn('api("POST", "/api/eu/guia", {})', js)
        self.assertIn("if (!E.eu || E.eu.guia_visto) return;", js)
        alvos = re.findall(r'alvo: "([^"]+)"', js)
        self.assertGreaterEqual(len(alvos), 10)
        ids = set(re.findall(r'\sid="([^"]+)"', html))
        for a in alvos:  # todo alvo do guia por id existe na tela
            for i in re.findall(r"#([A-Za-z][\w-]*)", a):
                self.assertIn(i, ids, a)

    def test_sem_dados_ficticios(self):
        self.assertFalse((PASTA / "dados-ficticios.js").exists())
        self.assertNotIn("dados-ficticios", self.ler("index.html"))


if __name__ == "__main__":
    unittest.main()
