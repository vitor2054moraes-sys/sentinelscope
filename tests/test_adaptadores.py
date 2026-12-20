"""Todas as ferramentas externas ficam desligadas nesta etapa e recusam qualquer uso, com o motivo."""
import unittest

import apoio  # noqa: F401

from sentinelscope import adaptadores
from sentinelscope.adaptadores import CATALOGO, FerramentaDesligada


class TestAdaptadores(unittest.TestCase):
    def test_catalogo_cobre_o_pedido(self):
        ids = {f.id for f in CATALOGO}
        self.assertEqual(ids, {"subfinder", "httpx", "katana", "nuclei", "zap-ativo", "ffuf", "testssl", "naabu", "nmap",
                               "mobsf"})  # Gitleaks, Trivy e Semgrep, ligadas, ficam em codigo.BINARIOS

    def test_todas_desligadas_com_motivo(self):
        for f in CATALOGO:
            self.assertFalse(f.ligada, f.id)
            self.assertTrue(f.motivo_desligada.strip(), f.id)
            a = adaptadores.obter(f.id)
            for metodo in (a.executar, a.montar_argumentos, a.normalizar):
                with self.assertRaises(FerramentaDesligada) as cm:
                    metodo(["http://127.0.0.1/"])
                self.assertIn("desligada", str(cm.exception))

    def test_desconhecida(self):
        with self.assertRaises(KeyError):
            adaptadores.obter("sqlmap")


if __name__ == "__main__":
    unittest.main()
