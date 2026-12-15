"""O laboratório só escuta em loopback e mostra exatamente as falhas de configuração descritas no README dele."""
import http.client
import unittest

import apoio  # noqa: F401

from laboratorio.servidor_lab import BANNER_SERVIDOR, Laboratorio, ServidorLaboratorio


class TestSoLoopback(unittest.TestCase):
    def test_recusa_outros_enderecos(self):
        for host in ("0.0.0.0", "192.168.0.10", "10.0.0.1", "::", "localhost", "", "203.0.113.1"):
            with self.assertRaises(ValueError, msg=host):
                ServidorLaboratorio(host, 0)

    def test_aceita_loopback(self):
        s = ServidorLaboratorio("127.0.0.1", 0)
        try:
            self.assertEqual(s.server_address[0], "127.0.0.1")
            self.assertGreater(s.porta, 0)
        finally:
            s.server_close()


class TestRespostas(unittest.TestCase):
    def pedir(self, lab, metodo, caminho):
        c = http.client.HTTPConnection("127.0.0.1", lab.porta, timeout=5)
        try:
            c.request(metodo, caminho)
            r = c.getresponse()
            return r.status, r.getheaders(), r.read()
        finally:
            c.close()

    def test_falhas_de_configuracao(self):
        with Laboratorio() as lab:
            status, cab, corpo = self.pedir(lab, "GET", "/")
            nomes = {n.lower() for n, _ in cab}
            self.assertEqual(status, 200)
            self.assertIn(("Server", BANNER_SERVIDOR), cab)
            self.assertIn("x-powered-by", nomes)
            for ausente in ("content-security-policy", "x-content-type-options", "x-frame-options", "referrer-policy"):
                self.assertNotIn(ausente, nomes)
            cookies = [v for n, v in cab if n.lower() == "set-cookie"]
            self.assertTrue(any(v.startswith("sessao_lab=") and "HttpOnly" not in v for v in cookies))

            status, _, corpo = self.pedir(lab, "GET", "/erro?x=<script>")
            self.assertEqual(status, 500)
            self.assertIn(b"Traceback (most recent call last)", corpo)
            self.assertIn(lab.segredo_falso.encode(), corpo)
            self.assertNotIn(b"<script>", corpo)  # nada do visitante volta na página

            status, cab, _ = self.pedir(lab, "GET", "/antigo?para=http://atacante.invalid/")
            self.assertEqual(status, 301)
            self.assertIn(("Location", "/"), cab)  # destino fixo: não é redirecionamento aberto

            self.assertEqual(self.pedir(lab, "GET", "/nao-existe")[0], 404)
            self.assertEqual(self.pedir(lab, "POST", "/")[0], 501)


if __name__ == "__main__":
    unittest.main()
