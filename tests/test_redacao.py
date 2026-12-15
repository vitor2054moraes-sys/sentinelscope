"""Redação de segredos. Os "segredos" são gerados na hora (nada parecido com segredo fica escrito no arquivo)."""
import base64
import json
import secrets
import unittest

from apoio import AT

from sentinelscope.auditoria import Auditoria
from sentinelscope.banco import Banco
from sentinelscope.redacao import (MARCA, redigir_cabecalho, redigir_cabecalhos, redigir_obj, redigir_texto,
                                   redigir_url)


def jwt_falso() -> str:
    parte = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{parte({'alg': 'HS256', 'typ': 'JWT'})}.{parte({'sub': secrets.token_hex(4)})}.{secrets.token_hex(16)}"


class TestRedacao(unittest.TestCase):
    def setUp(self):
        self.s = secrets.token_hex(12)

    def test_cabecalhos_de_credencial(self):
        self.assertEqual(redigir_cabecalho("Authorization", f"Bearer {self.s}"), f"Bearer {MARCA}")
        self.assertEqual(redigir_cabecalho("authorization", f"Basic {self.s}"), f"Basic {MARCA}")
        self.assertEqual(redigir_cabecalho("X-Api-Key", self.s), MARCA)
        self.assertEqual(redigir_cabecalho("X-Session-Id", self.s), MARCA)
        self.assertEqual(redigir_cabecalho("Content-Type", "text/html"), "text/html")

    def test_set_cookie_mantem_nome_e_flags(self):
        r = redigir_cabecalho("Set-Cookie", f"sessao={self.s}; Path=/; HttpOnly; SameSite=Lax")
        self.assertEqual(r, f"sessao={MARCA}; Path=/; HttpOnly; SameSite=Lax")
        self.assertNotIn(self.s, r)

    def test_cookie(self):
        r = redigir_cabecalho("Cookie", f"a={self.s}; b={self.s[::-1]}")
        self.assertEqual(r, f"a={MARCA}; b={MARCA}")

    def test_lista_de_cabecalhos(self):
        r = redigir_cabecalhos([("Server", "x"), ("Set-Cookie", f"t={self.s}")])
        self.assertEqual(r, [("Server", "x"), ("Set-Cookie", f"t={MARCA}")])

    def test_url(self):
        r = redigir_url(f"http://127.0.0.1/x?token={self.s}&pagina=2&api_key={self.s}")
        self.assertNotIn(self.s, r)
        self.assertIn("pagina=2", r)

    def test_texto(self):
        jwt = jwt_falso()
        chave = "AKIA" + secrets.token_hex(8).upper()
        bloco = "-----BEGIN " + "RSA PRIVATE KEY-----\n" + self.s + "\n-----END RSA " + "PRIVATE KEY-----"
        texto = (f"senha={self.s} token: {self.s}x jwt {jwt} chave {chave} {bloco} "
                 f"contato ana{AT}empresa.example cpf 123.456.789-09 Bearer {self.s}y")
        r = redigir_texto(texto)
        for segredo in (self.s, jwt, chave, f"ana{AT}empresa.example", "123.456.789-09"):
            self.assertNotIn(segredo, r)
        self.assertIn("[JWT REDIGIDO]", r)
        self.assertIn("[CHAVE PRIVADA REDIGIDA]", r)
        self.assertIn("[E-MAIL REDIGIDO]", r)
        self.assertIn("[CPF REDIGIDO]", r)

    def test_chave_entre_aspas(self):
        casos = [f'{{"password": "{self.s}"}}', f"{{'secret': '{self.s}'}}", f'"api_key" : "{self.s}"',
                 f"DB_PASS={self.s}", f"db.pass: {self.s}", f'{{"token": "a\\"{self.s}"}}',
                 f"client_secret='{self.s}'", f"X-Amz-Signature={self.s}"]
        for texto in casos:
            r = redigir_texto(texto)
            self.assertNotIn(self.s, r, texto)
            self.assertIn(MARCA, r, texto)
        self.assertEqual(redigir_texto(f'{{"password": "{self.s}"}}'), f'{{"password": {MARCA}}}')  # o valor some com as aspas

    def test_nao_redige_palavra_parecida(self):
        for texto in ("modo passivo: ligado", "passo=3", "compass: norte", "checagem-passiva"):
            self.assertEqual(redigir_texto(texto), texto)

    def test_prefixos_de_token(self):
        alnum = lambda n: secrets.token_hex(n)[:n]
        tokens = ["gh" + "p_" + alnum(36), "github" + "_pat_" + alnum(30), "sk" + "_live_" + alnum(24),
                  "rk" + "_test_" + alnum(24), "xo" + "xb-" + alnum(12) + "-" + alnum(12), "AI" + "za" + alnum(35),
                  "sk" + "-ant-" + alnum(40)]
        for t in tokens:
            r = redigir_texto(f"valor {t} fim")
            self.assertNotIn(t, r, t[:6])
            self.assertIn("[TOKEN REDIGIDO]", r)
        self.assertEqual(redigir_texto("o disco desk-top"), "o disco desk-top")

    def test_html_de_pagina_de_depuracao(self):
        tabela = (f"<tr><td>SECRET_KEY</td><td class=\"code\"><pre>&#x27;{self.s}&#x27;</pre></td></tr>"
                  f"<tr><th>DATABASE_PASSWORD</th><td>{self.s}</td></tr><tr><td>DEBUG</td><td>True</td></tr>")
        r = redigir_texto(tabela)
        self.assertNotIn(self.s, r)
        self.assertIn("<td>DEBUG</td><td>True</td>", r)
        campo = redigir_texto(f'<input type="password" name="senha" value="{self.s}">')
        self.assertNotIn(self.s, campo)
        self.assertIn(f'value={MARCA}', campo)

    def test_obj(self):
        obj = {"usuario": "ana", "senha": self.s, "aninhado": [{"api_key": self.s}, f"Bearer {self.s}"],
               "detalhe": f"password={self.s}", "vazio": None, "Session-Token": self.s}
        r = json.dumps(redigir_obj(obj))
        self.assertNotIn(self.s, r)
        self.assertIn('"usuario": "ana"', r)

    def test_auditoria_grava_redigido(self):
        banco = Banco(":memory:")
        aud = Auditoria(banco)
        aud.registrar(usuario="ana", acao="teste", resultado="ok",
                      configuracao={"token": self.s}, detalhes={"cabecalho": f"Authorization: Bearer {self.s}",
                                                                "url": f"http://127.0.0.1/?senha={self.s}"})
        bruto = json.dumps([dict(l) for l in banco.todos("SELECT * FROM auditoria")])
        self.assertNotIn(self.s, bruto)
        self.assertTrue(aud.verificar().integra)


if __name__ == "__main__":
    unittest.main()
