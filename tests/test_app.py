"""O app de uso diário: primeiro acesso por código, usuários pela API, lista de execuções, pasta de dados e o
comando `app` (instância única)."""
import contextlib
import http.client
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from apoio import ResolvedorSimulado
from test_api import Base

from laboratorio.servidor_lab import Laboratorio
from sentinelscope import __main__ as cli
from sentinelscope import locais
from sentinelscope.api import ApiLocal, servir_em_thread
from sentinelscope.banco import Banco
from sentinelscope.servico import TENTATIVAS_PRIMEIRO_ACESSO, Servico


class _ApiVazia(Base):
    """API com banco SEM usuário e o arquivo do código numa pasta temporária."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.arquivo = Path(cls.tmp.name) / "primeiro-acesso.txt"
        cls.srv = Servico(Banco(":memory:"), resolvedor=ResolvedorSimulado({}))
        cls.tokens = {}
        cls.api = ApiLocal(cls.srv, porta=0, pasta_interface=None, arquivo_primeiro_acesso=cls.arquivo,
                           laboratorio_url="http://127.0.0.1:8771/")
        cls.thread = servir_em_thread(cls.api)
        cls.host = f"127.0.0.1:{cls.api.porta}"


class TestPrimeiroAcesso(_ApiVazia):
    def test_fluxo(self):
        self.assertFalse(self.pedir("GET", "/api/saude")[2]["primeiro_acesso"])  # ainda não aberto
        self.assertEqual(self.pedir("POST", "/api/primeiro-acesso", {"nome": "adm", "codigo": "x"})[0], 409)
        codigo = self.srv.abrir_primeiro_acesso()
        cli._gravar_primeiro_acesso(self.arquivo, codigo)
        self.assertIn(codigo, self.arquivo.read_text(encoding="utf-8"))
        _, _, saude = self.pedir("GET", "/api/saude")
        self.assertTrue(saude["primeiro_acesso"])
        self.assertEqual(saude["laboratorio"], "http://127.0.0.1:8771/")
        status, _, carga = self.pedir("POST", "/api/primeiro-acesso", {"nome": "adm", "codigo": "errado"})
        self.assertEqual(status, 403)
        self.assertIn("não confere", carga["erro"])
        status, _, carga = self.pedir("POST", "/api/primeiro-acesso", {"nome": "adm", "codigo": codigo})
        self.assertEqual(status, 201)
        self.assertEqual(carga["papeis"], ["admin", "aprovador", "operador"])
        self.assertFalse(self.arquivo.exists(), "o código usado não fica no disco")
        self.tokens["adm"] = carga["token"]
        self.assertEqual(self.pedir("GET", "/api/eu", quem="adm")[2]["nome"], "adm")
        self.assertFalse(self.pedir("GET", "/api/saude")[2]["primeiro_acesso"])
        status, _, carga = self.pedir("POST", "/api/primeiro-acesso", {"nome": "outro", "codigo": codigo})
        self.assertEqual(status, 409, "o mesmo código não cria um segundo usuário")
        self.assertIsNone(self.srv.abrir_primeiro_acesso(), "com usuário no banco não há primeiro acesso")
        acoes = [(e["acao"], e["resultado"]) for e in self.srv.auditoria.listar()]
        self.assertIn(("usuario.primeiro_acesso", "negado"), acoes)
        self.assertIn(("usuario.criar", "ok"), acoes)


class TestCodigoMorreDepoisDeErros(unittest.TestCase):
    def test_tentativas(self):
        srv = Servico(Banco(":memory:"))
        codigo = srv.abrir_primeiro_acesso()
        for _ in range(TENTATIVAS_PRIMEIRO_ACESSO):
            with self.assertRaises(Exception):
                srv.primeiro_acesso("adm", "errado")
        self.assertFalse(srv.primeiro_acesso_aberto)
        with self.assertRaisesRegex(Exception, "não está aberto"):
            srv.primeiro_acesso("adm", codigo)  # nem o certo vale mais: só reabrindo o app


    def test_usuario_criado_por_fora_fecha_o_codigo(self):
        srv = Servico(Banco(":memory:"))
        codigo = srv.abrir_primeiro_acesso()
        srv.criar_usuario("ana", ["leitor"], por_sistema=True)  # pela linha de comando, com o app aberto
        self.assertFalse(srv.primeiro_acesso_aberto)
        with self.assertRaisesRegex(Exception, "não está aberto"):
            srv.primeiro_acesso("adm", codigo)


class TestRevisaoDeSeguranca(unittest.TestCase):
    """Correções da revisão de segurança do app (ECC security-reviewer)."""

    def test_nome_so_ascii(self):
        srv = Servico(Banco(":memory:"))
        for nome in ("josé", "\u0430dmin"):  # acento; "а" cirílico imitando "admin"
            with self.assertRaisesRegex(Exception, "sem acento"):
                srv.criar_usuario(nome, ["leitor"], por_sistema=True)

    def test_dois_admins_nao_se_desativam_ao_mesmo_tempo(self):
        srv = Servico(Banco(":memory:"))
        a = srv.criar_usuario("ana", ["admin"], por_sistema=True)[0]
        b = srv.criar_usuario("bia", ["admin"], por_sistema=True)[0]
        srv.desativar_usuario(a, "bia")
        # b foi autenticada antes da desativação (pedido simultâneo): não pode mais desativar ninguém
        with self.assertRaisesRegex(Exception, "não está mais ativo"):
            srv.desativar_usuario(b, "ana")
        ativos = {l["nome"] for l in srv.banco.todos("SELECT nome FROM usuarios WHERE ativo = 1")}
        self.assertEqual(ativos, {"ana"})

    def test_lista_de_execucoes_tem_limite(self):
        from datetime import datetime, timezone

        from sentinelscope.projetos import frase_criacao, frase_execucao
        srv = Servico(Banco(":memory:"), resolvedor=ResolvedorSimulado({}),
                      relogio=lambda: datetime(2020, 6, 1, tzinfo=timezone.utc))
        adm = srv.criar_usuario("adm", ["admin", "aprovador", "operador"], por_sistema=True)[0]
        p = srv.criar_projeto(adm, nome="Limite", responsavel="Equipe (fictícia)", objetivo="teste",
                              autorizacao_ref="LIM", inicio="2020-01-01T00:00:00Z", fim="2020-12-31T00:00:00Z",
                              confirmacao=frase_criacao("Limite"))
        srv.adicionar_item(adm, p["id"], "incluir", "ip", "127.0.0.1")
        srv.adicionar_item(adm, p["id"], "incluir", "porta", "8080")
        ids = [srv.solicitar_execucao(adm, p["id"], alvos=["http://127.0.0.1:8080/"],
                                      confirmacao=frase_execucao("Limite"))["id"] for _ in range(3)]
        self.assertEqual([e["id"] for e in srv.execucoes(p["id"], limite=2)], ids[:0:-1])
        self.assertEqual(len(srv.execucoes(p["id"], limite=10**6)), 3)

    @unittest.skipIf(os.name == "nt", "no Windows a lista de acesso de %LOCALAPPDATA% já é só do usuário")
    def test_codigo_e_pasta_so_do_dono(self):
        with tempfile.TemporaryDirectory() as d:
            arq = Path(d) / "dados" / "primeiro-acesso.txt"
            cli._gravar_primeiro_acesso(arq, "abc")
            self.assertEqual(arq.stat().st_mode & 0o777, 0o600)
            self.assertEqual(arq.parent.stat().st_mode & 0o777, 0o700)


class TestCodigoMortoSaiDoDisco(_ApiVazia):
    def test_erros_demais_apagam_o_arquivo(self):
        cli._gravar_primeiro_acesso(self.arquivo, self.srv.abrir_primeiro_acesso())
        for i in range(TENTATIVAS_PRIMEIRO_ACESSO):
            self.assertTrue(self.arquivo.exists(), f"tentativa {i}")
            self.assertEqual(self.pedir("POST", "/api/primeiro-acesso", {"nome": "adm", "codigo": "errado"})[0], 403)
        self.assertFalse(self.arquivo.exists(), "código morto não fica no disco")


class TestUsuariosPelaApi(Base):
    def test_admin_cria_lista_e_desativa(self):
        status, _, novo = self.pedir("POST", "/api/usuarios", {"nome": "bruno", "papeis": ["operador"]}, quem="admin")
        self.assertEqual(status, 201)
        self.assertEqual(novo["papeis"], ["operador"])
        self.tokens["bruno"] = novo["token"]
        self.assertEqual(self.pedir("GET", "/api/eu", quem="bruno")[0], 200)
        _, _, lista = self.pedir("GET", "/api/usuarios", quem="admin")
        self.assertIn("bruno", {u["nome"] for u in lista})
        self.assertTrue(all("token" not in u and "token_hash" not in u for u in lista))
        self.assertEqual(self.pedir("GET", "/api/usuarios", quem="operador")[0], 403)
        self.assertEqual(self.pedir("POST", "/api/usuarios", {"nome": "x1", "papeis": ["admin"]}, quem="aprovadora")[0],
                         403)
        self.assertEqual(self.pedir("POST", "/api/usuarios", {"nome": "x2", "papeis": "admin"}, quem="admin")[0], 400)
        self.assertEqual(self.pedir("POST", "/api/usuarios/admin/desativar", {}, quem="admin")[0], 403)
        self.assertEqual(self.pedir("POST", "/api/usuarios/bruno/desativar", {}, quem="admin")[0], 200)
        self.assertEqual(self.pedir("GET", "/api/eu", quem="bruno")[0], 401, "token de usuário desativado não vale")
        self.assertEqual(self.pedir("POST", "/api/usuarios/ninguem/desativar", {}, quem="admin")[0], 404)
        self.assertEqual(self.pedir("POST", "/api/usuarios", {"nome": "josé", "papeis": ["leitor"]}, quem="admin")[0],
                         400)

    def test_lista_de_execucoes(self):
        _, _, p = self.pedir("POST", "/api/projetos", {
            "nome": "Lista", "responsavel": "Equipe (fictícia)", "objetivo": "teste", "autorizacao_ref": "LISTA",
            "inicio": "2020-01-01T00:00:00Z", "fim": "2020-12-31T00:00:00Z",
            "confirmacao": "Confirmo que tenho autorização por escrito para avaliar os ativos do projeto Lista"},
            quem="admin")
        for tipo, valor in (("ip", "127.0.0.1"), ("porta", "8080")):
            self.pedir("POST", f"/api/projetos/{p['id']}/escopo", {"efeito": "incluir", "tipo": tipo, "valor": valor},
                       quem="aprovadora")
        frase = self.pedir("GET", f"/api/projetos/{p['id']}", quem="leitor")[2]["frase_execucao"]
        ids = [self.pedir("POST", f"/api/projetos/{p['id']}/execucoes",
                          {"alvos": ["http://127.0.0.1:8080/"], "confirmacao": frase}, quem="operador")[2]["id"]
               for _ in range(2)]
        status, _, lista = self.pedir("GET", f"/api/projetos/{p['id']}/execucoes", quem="leitor")
        self.assertEqual(status, 200)
        self.assertEqual([e["id"] for e in lista], ids[::-1], "mais recente primeiro")
        self.assertEqual(self.pedir("GET", "/api/projetos/9999/execucoes", quem="leitor")[0], 404)


class TestPastaDeDados(unittest.TestCase):
    def test_variavel_troca_a_pasta(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"SENTINELSCOPE_PASTA_DADOS": d}):
            self.assertEqual(locais.banco_padrao(), Path(d) / "sentinelscope.sqlite3")
            self.assertEqual(locais.arquivo_primeiro_acesso(locais.banco_padrao()), Path(d) / "primeiro-acesso.txt")

    def test_nunca_na_pasta_do_projeto(self):
        raiz = Path(cli.__file__).resolve().parent.parent
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SENTINELSCOPE_PASTA_DADOS", None)
            if os.name == "nt" and not os.environ.get("LOCALAPPDATA"):
                self.skipTest("sem LOCALAPPDATA")
            self.assertFalse(locais.pasta_dados().resolve().is_relative_to(raiz))

    @unittest.skipUnless(os.name == "nt", "regra do Windows")
    def test_windows_sem_localappdata_recusa(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SENTINELSCOPE_PASTA_DADOS", None)
            os.environ.pop("LOCALAPPDATA", None)
            with self.assertRaises(RuntimeError):
                locais.pasta_dados()


class TestComandoApp(unittest.TestCase):
    def subir(self, segredo):
        api = ApiLocal(Servico(Banco(":memory:")), porta=0, pasta_interface=None, segredo_instancia=segredo)
        t = servir_em_thread(api)

        def fim():
            api.shutdown()
            api.server_close()
            t.join(5)
        self.addCleanup(fim)
        return api

    def test_ja_no_ar_so_abre_a_janela(self):
        with tempfile.TemporaryDirectory() as d:
            segredo = cli._gravar_chave_instancia(Path(d) / "instancia.chave")
            api = self.subir(segredo)
            self.assertEqual(cli._ja_no_ar(api.porta, Path(d) / "instancia.chave"), cli.NOSSO)
            with mock.patch.object(cli, "_abrir_navegador") as abrir:
                self.assertEqual(cli.main(["--banco", f"{d}/b.sqlite3", "app", "--porta", str(api.porta)]), 0)
                abrir.assert_called_once_with(f"http://127.0.0.1:{api.porta}/")
            self.assertFalse(Path(d, "b.sqlite3").exists(), "com o app no ar, o segundo clique não abre o banco")

    def test_impostor_na_porta_nao_ganha_a_janela(self):
        """Quem responde "SentinelScope" sem provar o segredo da pasta de dados não recebe a janela (nem o token)."""
        with tempfile.TemporaryDirectory() as d:
            chave = Path(d) / "instancia.chave"
            casos = {"sem segredo": None, "segredo de outro": b"x" * 32}
            for caso, segredo in casos.items():
                with self.subTest(caso):
                    cli._gravar_chave_instancia(chave)  # o arquivo existe (de uma abertura antiga), mas não bate
                    api = self.subir(segredo)
                    self.assertEqual(cli._ja_no_ar(api.porta, chave), cli.SEM_PROVA)
                    erro = io.StringIO()
                    with mock.patch.object(cli, "_abrir_navegador") as abrir, contextlib.redirect_stderr(erro), \
                            contextlib.redirect_stdout(io.StringIO()):
                        self.assertEqual(cli.main(["--banco", f"{d}/b.sqlite3", "app", "--porta", str(api.porta)]), 1)
                    abrir.assert_not_called()
                    self.assertIn("não provou ser este app", erro.getvalue())
            chave.unlink()
            api = self.subir(b"y" * 32)
            self.assertEqual(cli._ja_no_ar(api.porta, chave), cli.SEM_PROVA, "sem o arquivo, não há como provar")

    def test_saude_so_prova_com_desafio_valido(self):
        api = self.subir(b"z" * 32)
        c = http.client.HTTPConnection("127.0.0.1", api.porta, timeout=5)
        for desafio, tem in (("ab" * 16, True), ("curto", False), ("<script>" * 8, False), ("", False)):
            c.request("GET", f"/api/saude?desafio={desafio}", headers={"Host": f"127.0.0.1:{api.porta}"})
            self.assertEqual("prova" in json.loads(c.getresponse().read()), tem, desafio)
        c.close()

    def test_porta_com_outro_programa(self):
        with Laboratorio() as lab, tempfile.TemporaryDirectory() as d:
            self.assertEqual(cli._ja_no_ar(lab.porta, Path(d) / "instancia.chave"), cli.OUTRO)
            erro = io.StringIO()
            with contextlib.redirect_stderr(erro), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(["--banco", f"{d}/b.sqlite3", "app", "--porta", str(lab.porta),
                                           "--sem-navegador"]), 1)
            self.assertIn("outro programa", erro.getvalue())

    def test_um_app_por_pasta_de_dados(self):
        """Outro app no mesmo banco, noutra porta, não abre: marcaria como interrompida a execução viva do primeiro e
        trocaria o segredo dele."""
        import socket
        with tempfile.TemporaryDirectory() as d, socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            porta = s.getsockname()[1]
            s.close()
            trava = cli._travar_instancia(Path(d) / "instancia.lock")
            self.assertIsNotNone(trava)
            try:
                self.assertIsNone(cli._travar_instancia(Path(d) / "instancia.lock"), "a trava é exclusiva")
                for comando in (["app", "--sem-navegador", "--sem-laboratorio"], ["api"]):
                    with self.subTest(comando[0]):
                        erro = io.StringIO()
                        with contextlib.redirect_stderr(erro), contextlib.redirect_stdout(io.StringIO()):
                            self.assertEqual(cli.main(["--banco", f"{d}/b.sqlite3", *comando, "--porta", str(porta)]), 1)
                        self.assertIn("Já há um SentinelScope aberto", erro.getvalue())
                        self.assertFalse(Path(d, "b.sqlite3").exists(), "nem abre o banco")
                        self.assertFalse(Path(d, "instancia.chave").exists())
            finally:
                trava.close()
            outra = cli._travar_instancia(Path(d) / "instancia.lock")
            self.assertIsNotNone(outra, "fechou, soltou")
            outra.close()

    def test_porta_ocupada_no_bind_nao_deixa_chave(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d, mock.patch("sentinelscope.api.ApiLocal",
                                                            side_effect=OSError("porta ocupada")):
            erro = io.StringIO()
            with contextlib.redirect_stderr(erro), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(["--banco", f"{d}/b.sqlite3", "app", "--sem-navegador", "--sem-laboratorio",
                                           "--porta", "1"]), 2)
            self.assertIn("porta ocupada", erro.getvalue())
            self.assertFalse(Path(d, "instancia.chave").exists())
            trava = cli._travar_instancia(Path(d) / "instancia.lock")
            self.assertIsNotNone(trava, "a trava foi solta")
            trava.close()

    def test_porta_livre(self):
        import socket
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            porta = s.getsockname()[1]
        self.assertEqual(cli._ja_no_ar(porta, Path("nao-existe.chave")), cli.LIVRE)

    def test_codigo_de_primeiro_acesso_no_disco(self):
        with tempfile.TemporaryDirectory() as d:
            arq = Path(d) / "sub" / "primeiro-acesso.txt"
            cli._gravar_primeiro_acesso(arq, "abc123")
            self.assertIn("abc123", arq.read_text(encoding="utf-8"))
            cli._gravar_primeiro_acesso(arq, None)
            self.assertFalse(arq.exists())


if __name__ == "__main__":
    unittest.main()
