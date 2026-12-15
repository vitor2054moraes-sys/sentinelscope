"""O protótipo não carrega nada da internet, não faz requisição de rede e tem as 11 seções do pedido."""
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

    def test_sem_requisicao_de_rede(self):
        for nome in ("app.js", "dados-ficticios.js"):
            js = self.ler(nome)
            for proibido in ("fetch(", "XMLHttpRequest", "WebSocket", "EventSource", "sendBeacon", "import("):
                self.assertNotIn(proibido, js, f"{nome}: {proibido}")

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

    def test_dados_marcados_como_ficticios(self):
        self.assertIn("DADOS FICTÍCIOS", self.ler("dados-ficticios.js"))
        self.assertIn("dados fictícios", self.ler("index.html"))


if __name__ == "__main__":
    unittest.main()
