"""Segundo fator (sessão 02): aplicativo autenticador, códigos de recuperação, sessões e a pendência do admin."""
from __future__ import annotations

import base64
import http.client
import io
import json
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path

from apoio import ResolvedorSimulado, codigo_agora

from sentinelscope import __main__ as cli
from sentinelscope import qrcode, totp
from sentinelscope.api import ApiLocal, servir_em_thread
from sentinelscope.banco import Banco
from sentinelscope.cofre import Cofre, CofreRecusou
from sentinelscope.erros import Negado
from sentinelscope.papeis import PermissaoNegada
from sentinelscope.segundo_fator import ESPERA, PREFIXO_SESSAO, SESSAO_MAX, SESSAO_OCIOSA, TENTATIVAS, CodigoInvalido
from sentinelscope.servico import Servico


class Relogio:
    def __init__(self):
        self.t = datetime(2020, 6, 1, 12, 0, tzinfo=timezone.utc)

    def __call__(self):
        return self.t

    def andar(self, **delta):
        self.t += timedelta(**delta)


def _novo():
    relogio = Relogio()
    srv = Servico(Banco(":memory:"), resolvedor=ResolvedorSimulado({}), relogio=relogio)
    return srv, relogio


def _ativar(srv, usuario):
    cad = srv.iniciar_fator(usuario)
    r = srv.confirmar_fator(usuario, codigo_agora(srv, cad["segredo"]))
    return cad["segredo"], r


class TestPecas(unittest.TestCase):
    def test_totp_confere_com_os_vetores_da_rfc_6238(self):
        segredo = base64.b32encode(b"12345678901234567890").decode()
        g = totp.Totp("t", digitos=8)
        for instante, esperado in ((59, "94287082"), (1111111109, "07081804"), (1234567890, "89005924")):
            self.assertEqual(g.codigo(segredo, g.passo_de(instante)), esperado)

    def test_qr_code_e_uma_imagem_svg(self):
        self.assertTrue(qrcode.svg_data_uri("otpauth://totp/SentinelScope:adm?secret=ABC").startswith("data:image/svg+xml"))

    def test_cofre_amarra_ao_contexto(self):
        c = Cofre()
        guardado = c.proteger_texto("semente", "segundo-fator/1")
        self.assertNotIn("semente", guardado if c.nome != "claro" else "")
        self.assertEqual(c.abrir_texto(guardado, "segundo-fator/1"), "semente")
        with self.assertRaises(CofreRecusou):
            c.abrir_texto(guardado, "segundo-fator/2")
        with self.assertRaises(CofreRecusou):
            c.abrir_texto("outro:abc", "segundo-fator/1")


class TestServico(unittest.TestCase):
    def setUp(self):
        self.srv, self.relogio = _novo()
        self.adm, self.token_adm = self.srv.criar_usuario("adm", ["admin", "aprovador"], por_sistema=True)
        self.op, self.token_op = self.srv.criar_usuario("op", ["operador"], por_sistema=True)

    def test_admin_fica_em_pendencia_ate_cadastrar(self):
        self.assertTrue(self.srv.precisa_2fa(self.adm))
        self.assertFalse(self.srv.precisa_2fa(self.op), "para os outros papéis é escolha")
        segredo, r = _ativar(self.srv, self.adm)
        self.assertFalse(self.srv.precisa_2fa(self.adm))
        self.assertEqual(len(r["codigos_recuperacao"]), 10)
        self.assertEqual(len(set(r["codigos_recuperacao"])), 10)
        self.assertTrue(r["token_sessao"].startswith(PREFIXO_SESSAO))
        self.assertEqual(self.srv.identificar(self.token_adm), (None, "precisa_codigo"), "o token sozinho não entra mais")
        self.assertEqual(self.srv.autenticar(r["token_sessao"]).nome, "adm")
        self.assertEqual(self.srv.situacao_fator(self.adm), {"ativo": True, "obrigatorio": True, "codigos_restantes": 10})

    def test_cadastro_so_vale_com_codigo_certo(self):
        self.srv.iniciar_fator(self.adm)
        with self.assertRaises(CodigoInvalido):
            self.srv.confirmar_fator(self.adm, "000000")
        self.assertTrue(self.srv.precisa_2fa(self.adm), "escaneou errado: não fica trancado do lado de fora")

    def test_entrar_com_o_aplicativo_e_o_codigo_nao_vale_duas_vezes(self):
        segredo, _ = _ativar(self.srv, self.adm)
        self.relogio.andar(seconds=30)
        cod = codigo_agora(self.srv, segredo)
        s = self.srv.entrar(self.token_adm, cod)
        self.assertEqual(self.srv.autenticar(s["token_sessao"]).nome, "adm")
        with self.assertRaises(CodigoInvalido):
            self.srv.entrar(self.token_adm, cod)
        with self.assertRaises(Negado):
            self.srv.entrar("token-errado", cod)
        with self.assertRaises(Negado):
            self.srv.entrar(s["token_sessao"], cod)  # sessão não abre sessão

    def test_codigo_de_recuperacao_uma_vez(self):
        _, r = _ativar(self.srv, self.adm)
        cods = r["codigos_recuperacao"]
        s = self.srv.entrar(self.token_adm, cods[0].upper().replace("-", " "))
        self.assertEqual(s["recuperacao_restantes"], 9)
        with self.assertRaisesRegex(CodigoInvalido, "já usado"):
            self.srv.entrar(self.token_adm, cods[0])
        self.assertEqual(self.srv.situacao_fator(self.adm)["codigos_restantes"], 9)

    def test_codigo_de_recuperacao_na_corrida_passa_uma_vez(self):
        _, r = _ativar(self.srv, self.adm)
        resultados, largada = [], threading.Barrier(8)

        def tentar():
            largada.wait()
            try:
                self.srv.entrar(self.token_adm, r["codigos_recuperacao"][4])
                resultados.append("ok")
            except Negado:
                resultados.append("negado")
        fios = [threading.Thread(target=tentar) for _ in range(8)]
        for f in fios:
            f.start()
        for f in fios:
            f.join()
        self.assertEqual(resultados.count("ok"), 1, resultados)

    def test_erros_seguidos_travam_e_a_espera_destrava(self):
        segredo, r = _ativar(self.srv, self.adm)
        for _ in range(TENTATIVAS):
            with self.assertRaises(CodigoInvalido):
                self.srv.entrar(self.token_adm, "000000")
        self.relogio.andar(seconds=30)
        with self.assertRaisesRegex(CodigoInvalido, "errados demais"):
            self.srv.entrar(self.token_adm, codigo_agora(self.srv, segredo))
        with self.assertRaisesRegex(CodigoInvalido, "errados demais"):
            self.srv.entrar(self.token_adm, r["codigos_recuperacao"][0])
        self.relogio.andar(seconds=ESPERA.total_seconds())
        self.assertIn("token_sessao", self.srv.entrar(self.token_adm, codigo_agora(self.srv, segredo)))
        self.assertEqual(self.srv.situacao_fator(self.adm)["codigos_restantes"], 10, "tentativa travada não gasta código")

    def test_acerto_zera_a_contagem(self):
        segredo, _ = _ativar(self.srv, self.adm)
        for _ in range(2):
            for _ in range(TENTATIVAS - 1):
                with self.assertRaises(CodigoInvalido):
                    self.srv.entrar(self.token_adm, "000000")
            self.relogio.andar(seconds=30)
            self.srv.entrar(self.token_adm, codigo_agora(self.srv, segredo))

    def test_novos_codigos_pedem_o_aplicativo_e_invalidam_os_antigos(self):
        segredo, r = _ativar(self.srv, self.adm)
        antigos = r["codigos_recuperacao"]
        with self.assertRaises(CodigoInvalido):
            self.srv.novos_codigos(self.adm, antigos[1])  # código de recuperação não serve aqui
        self.relogio.andar(seconds=30)
        novos = self.srv.novos_codigos(self.adm, codigo_agora(self.srv, segredo))["codigos_recuperacao"]
        self.assertFalse(set(novos) & set(antigos))
        with self.assertRaises(CodigoInvalido):
            self.srv.entrar(self.token_adm, antigos[2])
        self.srv.entrar(self.token_adm, novos[0])

    def test_trocar_de_celular_pede_um_codigo_e_derruba_as_sessoes(self):
        segredo, r = _ativar(self.srv, self.adm)
        with self.assertRaises(CodigoInvalido):
            self.srv.iniciar_fator(self.adm)
        cad = self.srv.iniciar_fator(self.adm, r["codigos_recuperacao"][0])  # perdeu o celular: o de recuperação serve
        self.relogio.andar(seconds=30)
        nova = self.srv.confirmar_fator(self.adm, codigo_agora(self.srv, cad["segredo"]))
        self.assertIsNone(self.srv.autenticar(r["token_sessao"]), "a sessão de antes cai")
        self.assertEqual(self.srv.autenticar(nova["token_sessao"]).nome, "adm")
        self.relogio.andar(seconds=30)
        with self.assertRaises(CodigoInvalido):
            self.srv.entrar(self.token_adm, codigo_agora(self.srv, segredo))  # o celular antigo não vale mais
        acoes = [e["acao"] for e in self.srv.auditoria.listar()]
        self.assertIn("segundo_fator.trocar", acoes)

    def test_admin_nao_desativa_e_os_outros_podem(self):
        segredo, _ = _ativar(self.srv, self.adm)
        self.relogio.andar(seconds=30)
        with self.assertRaisesRegex(Negado, "obrigatório"):
            self.srv.desativar_fator(self.adm, codigo_agora(self.srv, segredo))
        seg_op, r_op = _ativar(self.srv, self.op)
        self.assertEqual(self.srv.identificar(self.token_op)[1], "precisa_codigo")
        self.relogio.andar(seconds=30)
        self.srv.desativar_fator(self.op, codigo_agora(self.srv, seg_op))
        self.assertEqual(self.srv.autenticar(self.token_op).nome, "op", "sem o 2º fator, o token volta a entrar")
        self.assertEqual(self.srv.autenticar(r_op["token_sessao"]).nome, "op", "a sessão aberta continua")
        self.assertEqual(self.srv.situacao_fator(self.op)["codigos_restantes"], 0)

    def test_zerar_so_o_de_outro_e_so_o_admin(self):
        _, r = _ativar(self.srv, self.adm)
        _ativar(self.srv, self.op)
        with self.assertRaisesRegex(Negado, "próprio"):
            self.srv.zerar_fator(self.adm, "adm")
        with self.assertRaises(PermissaoNegada):
            self.srv.zerar_fator(self.op, "adm")
        self.assertEqual(self.srv.zerar_fator(self.adm, "op"), {"nome": "op", "havia": True})
        self.assertEqual(self.srv.autenticar(self.token_op).nome, "op")
        self.assertEqual(self.srv.zerar_fator(None, "adm", por_sistema=True)["havia"], True)
        self.assertIsNone(self.srv.autenticar(r["token_sessao"]), "as sessões caem")
        self.assertTrue(self.srv.precisa_2fa(self.adm), "entra com o token e cai no cadastro de novo")

    def test_sessao_cai_por_inatividade_e_vence(self):
        _, r = _ativar(self.srv, self.adm)
        t = r["token_sessao"]
        self.relogio.andar(seconds=SESSAO_OCIOSA.total_seconds() - 60)
        self.assertIsNotNone(self.srv.autenticar(t))
        self.relogio.andar(seconds=SESSAO_OCIOSA.total_seconds())
        self.assertIsNone(self.srv.autenticar(t), "parada demais")
        _, r = self.srv.fator.zerar(self.adm.id), _ativar(self.srv, self.adm)[1]
        t = r["token_sessao"]
        for _ in range(int(SESSAO_MAX / timedelta(minutes=20))):
            self.relogio.andar(minutes=20)
            self.srv.autenticar(t)
        self.assertIsNone(self.srv.autenticar(t), "usada sem parar, ainda vence")
        self.assertEqual(self.srv.sair(t), {"saiu": False})

    def test_sair_e_desativar_usuario_derrubam_a_sessao(self):
        _, r = _ativar(self.srv, self.adm)
        self.assertEqual(self.srv.sair(r["token_sessao"]), {"saiu": True})
        self.assertIsNone(self.srv.autenticar(r["token_sessao"]))
        outro, tok = self.srv.criar_usuario("bia", ["admin"], por_sistema=True)
        _, rb = _ativar(self.srv, outro)
        self.srv.desativar_usuario(self.adm, "bia")
        self.assertIsNone(self.srv.autenticar(rb["token_sessao"]))

    def test_no_banco_e_na_auditoria_nada_em_claro(self):
        segredo, r = _ativar(self.srv, self.adm)
        self.srv.entrar(self.token_adm, r["codigos_recuperacao"][0])
        tudo = "\n".join(" ".join(str(v) for v in linha) for tabela in
                         ("segundo_fator", "codigos_recuperacao", "sessoes", "segredos_app", "auditoria")
                         for linha in self.srv.banco.todos(f"SELECT * FROM {tabela}"))
        for c in r["codigos_recuperacao"]:
            self.assertNotIn(c, tudo)
            self.assertNotIn(c.replace("-", ""), tudo)
        self.assertNotIn(r["token_sessao"], tudo)
        if sys.platform == "win32":
            self.assertNotIn(segredo, tudo, "no Windows a semente fica cifrada pelo DPAPI")


class TestLinhaDeComando(unittest.TestCase):
    def test_zerar_pela_linha_de_comando(self):
        with tempfile.TemporaryDirectory() as d:
            banco = str(Path(d) / "s.sqlite3")
            srv = Servico(Banco(banco))
            adm, _ = srv.criar_usuario("adm", ["admin"], por_sistema=True)
            _ativar(srv, adm)
            srv.banco.fechar()
            saida, erro = io.StringIO(), io.StringIO()
            with redirect_stdout(saida), redirect_stderr(erro):
                self.assertEqual(cli.main(["--banco", banco, "zerar-segundo-fator", "adm"]), 0)
                self.assertEqual(cli.main(["--banco", banco, "zerar-segundo-fator", "ninguem"]), 1)
            self.assertIn("zerado", saida.getvalue())
            self.assertIn("não encontrado", erro.getvalue())
            srv = Servico(Banco(banco))
            self.assertTrue(srv.precisa_2fa(srv.usuario_por_nome("adm")))
            srv.banco.fechar()


class TestPelaApi(unittest.TestCase):
    def setUp(self):
        self.srv, self.relogio = _novo()
        self.adm, self.token_adm = self.srv.criar_usuario("adm", ["admin"], por_sistema=True)
        self.api = ApiLocal(self.srv, porta=0, pasta_interface=None)
        self.thread = servir_em_thread(self.api)

    def tearDown(self):
        self.api.shutdown()
        self.api.server_close()
        self.thread.join(5)

    def pedir(self, metodo, caminho, token=None, corpo=None):
        c = http.client.HTTPConnection("127.0.0.1", self.api.porta, timeout=5)
        try:
            cab = {"Host": f"127.0.0.1:{self.api.porta}"}
            if token:
                cab["Authorization"] = f"Bearer {token}"
            dados = json.dumps(corpo or {}).encode() if metodo == "POST" else None
            if metodo == "POST":
                cab["Content-Type"] = "application/json"
            c.request(metodo, caminho, body=dados, headers=cab)
            r = c.getresponse()
            return r.status, json.loads(r.read() or b"null")
        finally:
            c.close()

    def test_fluxo_inteiro(self):
        st, eu = self.pedir("GET", "/api/eu", self.token_adm)
        self.assertEqual((st, eu["precisa_2fa"], eu["segundo_fator"]), (200, True, False))
        st, corpo = self.pedir("GET", "/api/projetos", self.token_adm)
        self.assertEqual((st, corpo["codigo"]), (403, "pendencia_2fa"))
        self.assertEqual(self.pedir("POST", "/api/usuarios", self.token_adm, {"nome": "x", "papeis": ["leitor"]})[0], 403)
        self.assertEqual(self.pedir("GET", "/api/segundo-fator", self.token_adm)[1]["obrigatorio"], True)
        st, cad = self.pedir("POST", "/api/segundo-fator/iniciar", self.token_adm)
        self.assertEqual(st, 200)
        self.assertTrue(cad["uri"].startswith("otpauth://totp/SentinelScope%3Aadm?"))
        self.assertEqual(self.pedir("POST", "/api/segundo-fator/confirmar", self.token_adm, {"codigo": "000000"})[0], 403)
        st, ok = self.pedir("POST", "/api/segundo-fator/confirmar", self.token_adm,
                            {"codigo": codigo_agora(self.srv, cad["segredo"])})
        self.assertEqual((st, len(ok["codigos_recuperacao"])), (200, 10))
        sessao = ok["token_sessao"]
        self.assertEqual(self.pedir("GET", "/api/projetos", sessao)[0], 200)
        st, corpo = self.pedir("GET", "/api/projetos", self.token_adm)
        self.assertEqual((st, corpo.get("precisa_codigo")), (401, True), "o token sozinho pede o código")
        st, corpo = self.pedir("POST", "/api/sessao", self.token_adm, {"codigo": "123456"})
        self.assertEqual((st, corpo.get("precisa_codigo")), (401, True))
        self.assertEqual(self.pedir("POST", "/api/sessao", "inventado", {"codigo": "123456"})[0], 401)
        st, nova = self.pedir("POST", "/api/sessao", self.token_adm, {"codigo": ok["codigos_recuperacao"][0]})
        self.assertEqual((st, nova["recuperacao_restantes"]), (200, 9))
        self.assertEqual(self.pedir("POST", "/api/sair", nova["token_sessao"])[1], {"saiu": True})
        self.assertEqual(self.pedir("GET", "/api/eu", nova["token_sessao"])[0], 401)
        st, corpo = self.pedir("POST", "/api/usuarios/adm/segundo-fator/zerar", sessao)
        self.assertEqual(st, 403)
        self.assertIn("próprio", corpo["erro"])


if __name__ == "__main__":
    unittest.main()
