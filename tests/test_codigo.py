"""Análise de código (Gitleaks, Trivy e Semgrep): binário fixado, sem rede, segredo não vaza, achados normalizados.

Os testes "de verdade" só rodam onde os executáveis fixados estão instalados (no CI eles não existem: pulam). As
amostras com segredo e dependência vulnerável são geradas na hora, numa pasta temporária: nada disso fica no git.
"""
import os
import secrets
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from sentinelscope import codigo
from sentinelscope.codigo import FerramentaIndisponivel
from sentinelscope.escopo import Escopo
from sentinelscope.limites import ControleExecucao, ExecucaoParada, Limites

GITLEAKS = [{"RuleID": "github-pat", "Description": "Uncovered a GitHub Personal Access Token.", "StartLine": 3,
             "Match": "REDACTED", "Secret": "REDACTED", "File": "", "Fingerprint": "x"}]


def trivy(pasta):
    return {"SchemaVersion": 2, "Results": [
        {"Target": "requirements.txt", "Class": "lang-pkgs", "Type": "pip", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2019-14234", "PkgName": "django", "InstalledVersion": "2.2.0",
             "FixedVersion": "2.2.4", "Severity": "CRITICAL", "Title": "SQL injection", "PrimaryURL": "https://x.invalid/"},
            {"VulnerabilityID": "CVE-0000-0001", "PkgName": "p", "InstalledVersion": "1", "Severity": "ESTRANHA"}]},
        {"Target": "Dockerfile", "Class": "config", "Misconfigurations": [
            {"ID": "DS-0002", "Title": "Image user should not be 'root'", "Severity": "HIGH", "Status": "FAIL",
             "Message": "Specify at least 1 USER", "Resolution": "Add USER", "CauseMetadata": {"StartLine": 1}},
            {"ID": "DS-0001", "Title": "ok", "Severity": "LOW", "Status": "PASS"}]},
        {"Target": "config.py", "Class": "secret", "Secrets": [
            {"RuleID": "github-pat", "Title": "GitHub Personal Access Token", "Severity": "CRITICAL", "StartLine": 1,
             "Match": 'TOKEN = "****"', "Code": {"Lines": [{"Content": "nunca deve ser gravado"}]}}]},
    ]}


def semgrep(pasta):
    return {"version": "1.182.1", "errors": [], "results": [
        {"check_id": "python.lang.security.audit.subprocess-shell-true.subprocess-shell-true",
         "path": str(pasta / "app" / "a.py"), "start": {"line": 3, "col": 5}, "end": {"line": 3, "col": 40},
         "extra": {"message": "Found 'subprocess' function with 'shell=True'. password=xq7-nao-sai",
                   "severity": "ERROR", "lines": "requires login",
                   "metadata": {"cwe": ["CWE-78: OS Command Injection"], "confidence": "MEDIUM",
                                "references": ["https://docs.python.org/3/library/subprocess.html"]}}},
        {"check_id": "x.y.estranha", "path": "C:/outro/b.js", "start": {"line": 1},
         "extra": {"message": "m", "severity": "RARA", "metadata": {"cwe": "CWE-1"}}},
    ]}


class TestNormalizar(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.pasta = Path(self._tmp.name).resolve()

    def test_gitleaks(self):
        v = dict(GITLEAKS[0], File=str(self.pasta / "src" / "a.py"))
        [a] = codigo.achados_gitleaks([v], self.pasta)
        self.assertEqual((a.regra_id, a.severidade, a.local, a.ativo), ("gitleaks/github-pat", "alta", "src/a.py:3",
                                                                         str(self.pasta)))
        self.assertTrue(a.por_url)
        self.assertNotIn(str(self.pasta), a.local, "local relativo à pasta")
        self.assertEqual(codigo.achados_gitleaks(None, self.pasta), [])

    def test_semgrep(self):
        a, b = codigo.achados_semgrep(semgrep(self.pasta), self.pasta)
        self.assertEqual((a.regra_id.rsplit(".", 1)[-1], a.severidade, a.confianca, a.local),
                         ("subprocess-shell-true", "alta", "media", "app/a.py:3"))
        self.assertIn("CWE-78", a.evidencia)
        self.assertNotIn("xq7-nao-sai", a.descricao, "a mensagem passa pela redação")
        self.assertNotIn("requires login", " ".join(str(v) for v in a.__dict__.values()))
        self.assertEqual((b.severidade, b.local), ("informativa", "b.js:1"))
        self.assertEqual(codigo.achados_semgrep(None, self.pasta), [])
        with self.assertRaises(RuntimeError):
            codigo.achados_semgrep([1, 2], self.pasta)

    def test_caminho_de_fora_vira_so_o_nome(self):
        [a] = codigo.achados_gitleaks([dict(GITLEAKS[0], File="C:/outro/lugar/segredo.env")], self.pasta)
        self.assertEqual(a.local, "segredo.env:3")

    def test_trivy(self):
        achados = codigo.achados_trivy(trivy(self.pasta), self.pasta, "2026-12-08")
        por_regra = {a.regra_id: a for a in achados}
        self.assertEqual(set(por_regra), {"trivy/CVE-2019-14234", "trivy/CVE-0000-0001", "trivy-config/DS-0002",
                                          "trivy-segredo/github-pat"}, "PASS não vira achado")
        self.assertEqual(por_regra["trivy/CVE-2019-14234"].severidade, "critica")
        self.assertEqual(por_regra["trivy/CVE-0000-0001"].severidade, "informativa", "severidade estranha")
        self.assertIn("2.2.4", por_regra["trivy/CVE-2019-14234"].recomendacao)
        self.assertIn("2026-12-08", por_regra["trivy/CVE-2019-14234"].limitacoes, "a data da base aparece")
        self.assertEqual(por_regra["trivy-config/DS-0002"].local, "Dockerfile:1")
        todos = " ".join(str(v) for a in achados for v in a.__dict__.values())
        self.assertNotIn("nunca deve ser gravado", todos, "o campo Code (linhas do arquivo) não entra")

    def test_formato_errado_recusa(self):
        with self.assertRaises(RuntimeError):
            codigo.achados_gitleaks({"x": 1}, self.pasta)
        with self.assertRaises(RuntimeError):
            codigo.achados_trivy([1, 2], self.pasta, "")

    def test_gitleaks_nao_guarda_o_trecho(self):
        """Com regra própria (secretGroup), o Match pode trazer o segredo inteiro: só regra, arquivo e linha."""
        v = dict(GITLEAKS[0], File=str(self.pasta / "a.py"), Match="xq7-valor-que-nao-pode-sair")
        [a] = codigo.achados_gitleaks([v], self.pasta)
        todos = " ".join(str(x) for x in a.__dict__.values())
        self.assertNotIn("valor-que-nao-pode-sair", todos)

    def test_configuracao_da_pasta_avisa(self):
        self.assertEqual(codigo.avisos_da_pasta("gitleaks", self.pasta), [])
        (self.pasta / ".gitleaks.toml").write_text("[allowlist]\n", encoding="utf-8")
        [a] = codigo.avisos_da_pasta("gitleaks", self.pasta)
        self.assertEqual((a.local, a.severidade), (".gitleaks.toml", "informativa"))
        self.assertIn("não", a.descricao, "o app não aplica o .gitleaks.toml da pasta")
        (self.pasta / ".gitleaksignore").write_text("a.py:github-pat:1\n# comentário\n\n", encoding="utf-8")
        ignore = [x for x in codigo.avisos_da_pasta("gitleaks", self.pasta) if x.local == ".gitleaksignore"]
        self.assertEqual(len(ignore), 1)
        self.assertEqual(ignore[0].severidade, "media", "o Gitleaks honra o .gitleaksignore da raiz: pode esconder")
        self.assertIn("1 ", ignore[0].evidencia, "conta as linhas de exceção")
        (self.pasta / ".trivyignore").write_text("CVE-2019-14234\n", encoding="utf-8")
        [t] = codigo.avisos_da_pasta("trivy", self.pasta)
        self.assertEqual(t.severidade, "informativa")


class TestPastaSoLocal(unittest.TestCase):
    """Arquivo "só na nuvem" (OneDrive e parecidos): ler baixaria da internet. A pasta é recusada antes de rodar."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.pasta = Path(self._tmp.name).resolve()
        (self.pasta / "sub").mkdir()
        (self.pasta / "sub" / "a.py").write_text("x = 1\n", encoding="utf-8")
        (self.pasta / "b.py").write_text("y = 2\n", encoding="utf-8")

    def test_pasta_local_passa(self):
        self.assertEqual(codigo.motivo_fora_do_disco(self.pasta), "")

    def test_arquivo_so_na_nuvem_recusa(self):
        for marca in (0x400000, 0x40000, 0x1000):  # RECALL_ON_DATA_ACCESS, RECALL_ON_OPEN, OFFLINE
            with self.subTest(hex(marca)), mock.patch.object(
                    codigo, "_atributos", side_effect=lambda e, m=marca: m if e.name == "a.py" else 0):
                motivo = codigo.motivo_fora_do_disco(self.pasta)
                self.assertIn("nuvem", motivo)
                self.assertIn("1 arquivo", motivo)

    def test_pasta_grande_demais_recusa(self):
        with mock.patch.object(codigo, "MAX_ITENS_CONFERIDOS", 2):
            self.assertIn("itens", codigo.motivo_fora_do_disco(self.pasta))

    def test_analise_bloqueia_a_pasta(self):
        escopo = Escopo.de_lista([("incluir", "pasta", str(self.pasta))])
        controle = ControleExecucao(Limites(requisicoes_total=5, duracao_s=60))
        controle.iniciar()
        eventos = []
        with mock.patch.object(codigo, "_atributos", side_effect=lambda e: 0x400000 if e.name == "b.py" else 0), \
                mock.patch.object(codigo, "rodar", side_effect=AssertionError("não devia rodar")):
            res = codigo.AnaliseCodigo("gitleaks", escopo, controle, registrar=lambda **k: eventos.append(k["acao"]),
                                       antes_de_cada=lambda: None).executar([str(self.pasta)])
        self.assertEqual(len(res.bloqueios), 1)
        self.assertIn("nuvem", res.bloqueios[0]["motivo"])
        self.assertIn("pasta.bloqueada", eventos)
        self.assertEqual(controle.total, 0)


class TestProcessoContido(unittest.TestCase):
    """Saída grande para no meio, o filho morre junto com o app (Windows) e o executável não muda depois de conferido."""

    def _rodar_falso(self, script, **k):
        def args(_id, _exe, _pasta, saida, _lim):
            return [sys.executable, "-I", "-c", script, str(saida)]
        with tempfile.TemporaryDirectory() as d, mock.patch.object(codigo, "conferir", return_value=Path(sys.executable)), \
                mock.patch.object(codigo, "_executavel_travado", side_effect=lambda i: _nulo(Path(sys.executable))), \
                mock.patch.object(codigo, "argumentos", side_effect=args):
            return codigo.rodar("gitleaks", Path(d), tempo_limite_s=30, **k)

    def test_saida_grande_para_durante(self):
        escreve = ("import sys,time\nf=open(sys.argv[1],'wb')\n"
                   "for _ in range(600):\n f.write(b'x'*4096); f.flush(); time.sleep(0.01)\n")
        inicio = time.monotonic()
        with mock.patch.object(codigo, "MAX_SAIDA", 64 * 1024), self.assertRaisesRegex(RuntimeError, "grande demais"):
            self._rodar_falso(escreve)
        self.assertLess(time.monotonic() - inicio, 5, "parou no meio, sem esperar o fim")

    @unittest.skipUnless(os.name == "nt", "Job Object é do Windows")
    def test_filho_morre_quando_o_trabalho_fecha(self):
        import subprocess
        proc = subprocess.Popen([sys.executable, "-I", "-c", "import time; time.sleep(60)"],
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        self.addCleanup(lambda: proc.poll() is None and proc.kill())
        trabalho = codigo._conter(proc)
        self.assertIsNotNone(trabalho, "não pôs o processo num Job Object")
        codigo._fechar_trabalho(trabalho)  # é o que o Windows faz se o app morrer
        proc.wait(5)
        self.assertIsNotNone(proc.returncode)

    @unittest.skipUnless(os.name == "nt", "a trava de escrita é do Windows")
    def test_executavel_travado_contra_troca(self):
        with tempfile.TemporaryDirectory() as d:
            exe = Path(d) / "ferramenta.exe"
            exe.write_bytes(b"conteudo conferido")
            with codigo._abrir_sem_escrita(exe) as f:
                self.assertEqual(f.read(), b"conteudo conferido")
                with self.assertRaises(OSError):
                    open(exe, "r+b").close()
                with self.assertRaises(OSError):
                    os.replace(exe, Path(d) / "outro.exe")
            open(exe, "r+b").close()  # solto depois

    def test_hash_e_do_que_ficou_travado(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"SENTINELSCOPE_PASTA_FERRAMENTAS": d}), \
                mock.patch.object(codigo, "sistema", return_value="win32-amd64"):
            exe = Path(d) / codigo.BINARIOS["gitleaks"].relativo
            exe.parent.mkdir(parents=True)
            exe.write_bytes(b"outro programa")
            with self.assertRaisesRegex(FerramentaIndisponivel, "sha256 diferente"):
                with codigo._executavel_travado("gitleaks"):
                    pass


class _nulo:
    def __init__(self, valor):
        self.valor = valor

    def __enter__(self):
        return self.valor

    def __exit__(self, *a):
        return False


class TestBinarioFixado(unittest.TestCase):
    def test_nao_instalado_trocado_ou_sem_hash(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"SENTINELSCOPE_PASTA_FERRAMENTAS": d}), \
                mock.patch.object(codigo, "sistema", return_value="win32-amd64"):
            with self.assertRaisesRegex(FerramentaIndisponivel, "não está instalado"):
                codigo.conferir("gitleaks")
            exe = Path(d) / codigo.BINARIOS["gitleaks"].relativo
            exe.parent.mkdir(parents=True)
            exe.write_bytes(b"isto nao e o gitleaks")
            with self.assertRaisesRegex(FerramentaIndisponivel, "sha256 diferente"):
                codigo.conferir("gitleaks")
            self.assertFalse(codigo.situacao("gitleaks")["ligada"])
            with mock.patch.object(codigo, "sistema", return_value="linux-arm64"), \
                    self.assertRaisesRegex(FerramentaIndisponivel, "sem sha256 fixado"):
                codigo.conferir("gitleaks")
        with self.assertRaises(FerramentaIndisponivel):
            codigo.conferir("nuclei")

    def test_semgrep_instalacao_e_regras_fixadas(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"SENTINELSCOPE_SEMGREP": d,
                                                                               "SENTINELSCOPE_PASTA_FERRAMENTAS": d}), \
                mock.patch.object(codigo, "sistema", return_value="win32-amd64"):
            with self.assertRaisesRegex(FerramentaIndisponivel, "não está instalado"):
                codigo.conferir("semgrep")
            raiz = Path(d)
            (raiz / "Scripts").mkdir()
            (raiz / "Scripts" / "semgrep.exe").write_bytes(b"lancador")
            (raiz / "pyvenv.cfg").write_text("home = x\n", encoding="utf-8")
            pacote = raiz / "Lib" / "site-packages" / "semgrep" / "bin"
            pacote.mkdir(parents=True)
            (pacote / "semgrep-core.exe").write_bytes(b"motor")
            valor = codigo._sha256_instalacao(raiz)
            regras = raiz / codigo.PASTA_REGRAS_SEMGREP
            regras.mkdir()
            conteudo = {n: f"rules: [] # {n}\n".encode() for n in codigo.REGRAS_SEMGREP}
            for n, c in conteudo.items():
                (regras / n).write_bytes(c)
            fixado = {n: __import__("hashlib").sha256(c).hexdigest() for n, c in conteudo.items()}
            b = codigo.BINARIOS["semgrep"]
            falso = codigo.Binario(b.id, b.nome, b.versao, b.relativo, {"win32-amd64": valor}, b.finalidade, b.risco,
                                   instalacao="pip")
            with mock.patch.dict(codigo.BINARIOS, {"semgrep": falso}), mock.patch.object(codigo, "REGRAS_SEMGREP", fixado):
                self.assertEqual(codigo.conferir("semgrep"), raiz / "Scripts" / "semgrep.exe")
                (pacote / "extra.py").write_text("import os\n", encoding="utf-8")   # arquivo novo no pacote
                with self.assertRaisesRegex(FerramentaIndisponivel, "sha256 diferente"):
                    codigo.conferir("semgrep")
                (pacote / "extra.py").unlink()
                (pacote / "__pycache__").mkdir()
                (pacote / "__pycache__" / "x.pyc").write_bytes(b"cache")       # o cache do Python não conta
                codigo.conferir("semgrep")
                (regras / "python.yml").write_bytes(b"rules: [] # trocada\n")
                with self.assertRaisesRegex(FerramentaIndisponivel, "regra python.yml não é a fixada"):
                    codigo.conferir("semgrep")
                (regras / "python.yml").unlink()
                with self.assertRaisesRegex(FerramentaIndisponivel, "faltam as regras"):
                    codigo.conferir("semgrep")

    def test_argumentos_sem_rede_e_sem_shell(self):
        p = Path("/pasta")
        t = codigo.argumentos("trivy", Path("trivy"), p, Path("s.json"), 60)
        for flag in ("--skip-db-update", "--skip-java-db-update", "--skip-check-update", "--offline-scan",
                     "--disable-telemetry", "--skip-version-check"):
            self.assertIn(flag, t)
        trabalho = Path("/trabalho")
        g = codigo.argumentos("gitleaks", Path("gitleaks"), p, trabalho / "s.json", 60)
        self.assertIn("--redact", g)
        # as regras e exceções vêm da pasta de trabalho do app, nunca da pasta analisada
        self.assertEqual(Path(g[g.index("--config") + 1]).parent, trabalho)
        self.assertEqual(Path(g[g.index("--gitleaks-ignore-path") + 1]), trabalho)
        self.assertIn("--ignore-gitleaks-allow", g)
        t = codigo.argumentos("trivy", Path("trivy"), p, trabalho / "s.json", 60)
        self.assertEqual(Path(t[t.index("--ignorefile") + 1]).parent, trabalho)
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "regras").mkdir()
            (Path(d) / "regras" / "python.yml").write_text("rules: []\n", encoding="utf-8")
            sg = codigo.argumentos("semgrep", Path("semgrep"), p, Path(d) / "s.json", 60)
        for flag in ("--metrics=off", "--disable-version-check", "--oss-only", "--no-git-ignore",
                     "--x-ignore-semgrepignore-files", "--disable-nosem"):
            self.assertIn(flag, sg)
        configs = [sg[i + 1] for i, x in enumerate(sg) if x == "--config"]
        self.assertEqual([Path(c).parent.name for c in configs], ["regras"], "só as regras copiadas para o trabalho")
        self.assertNotIn("auto", configs)
        self.assertTrue(all(isinstance(x, str) for x in sg))
        self.assertTrue(all(isinstance(x, str) for x in t + g), "lista de argumentos, nunca texto para shell")

    def test_ambiente_minimo(self):
        with mock.patch.dict(os.environ, {"NVIDIA_API_KEY": "nao-passa", "GITLEAKS_CONFIG": "/outra/regra.toml",
                                          "SEMGREP_APP_TOKEN": "nao-passa"}):
            amb = codigo.ambiente(Path("/trabalho"))
        self.assertNotIn("SEMGREP_APP_TOKEN", amb)
        self.assertEqual((amb["SEMGREP_SEND_METRICS"], amb["SEMGREP_ENABLE_VERSION_CHECK"]), ("off", "0"))
        self.assertNotIn("NVIDIA_API_KEY", amb)
        self.assertEqual(amb["GITLEAKS_CONFIG"], "", "regra de fora não entra pelo ambiente")
        self.assertEqual(amb["HTTPS_PROXY"], codigo.PROXY_MORTO)


def _instaladas() -> bool:
    try:
        codigo.conferir("gitleaks", usar_cache=True)
        codigo.conferir("trivy", usar_cache=True)
        return True
    except FerramentaIndisponivel:
        return False


@unittest.skipUnless(_instaladas(), "Gitleaks e Trivy fixados não estão instalados aqui")
class TestDeVerdade(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.pasta = Path(self._tmp.name).resolve()
        self.segredo = "ghp_" + secrets.token_hex(18)  # forma de token do GitHub, gerado agora (não é de ninguém)
        (self.pasta / "config.py").write_text(f'TOKEN = "{self.segredo}"\n', encoding="utf-8")
        (self.pasta / "requirements.txt").write_text("django==2.2.0\n", encoding="utf-8")
        (self.pasta / "Dockerfile").write_text("FROM python:3.4\nADD . /app\n", encoding="utf-8")

    def assert_sem_segredo(self, achados):
        self.assertTrue(achados)
        for a in achados:
            for v in a.__dict__.values():
                self.assertNotIn(self.segredo, str(v))
                self.assertNotIn(self.segredo[4:], str(v))

    def test_gitleaks_acha_e_nao_vaza(self):
        r = codigo.rodar("gitleaks", self.pasta, tempo_limite_s=120)
        achados = codigo.achados_gitleaks(r.relatorio, self.pasta)
        self.assertEqual([a.regra_id for a in achados], ["gitleaks/github-pat"])
        self.assert_sem_segredo(achados)

    def test_regra_da_pasta_nao_esconde_achado(self):
        """.gitleaks.toml com exceção e comentário gitleaks:allow não escondem nada (o app usa a regra dele)."""
        (self.pasta / ".gitleaks.toml").write_text('[extend]\nuseDefault = true\n[allowlist]\npaths = [".*"]\n',
                                                    encoding="utf-8")
        (self.pasta / "b.py").write_text(f'T = "ghp_{secrets.token_hex(18)}"  # gitleaks:allow\n', encoding="utf-8")
        r = codigo.rodar("gitleaks", self.pasta, tempo_limite_s=120)
        arquivos = sorted(a.local.split(":")[0] for a in codigo.achados_gitleaks(r.relatorio, self.pasta))
        self.assertEqual(arquivos, ["b.py", "config.py"])

    def test_trivy_ignora_o_trivyignore_da_pasta(self):
        (self.pasta / ".trivyignore").write_text("DS-0002\nDS002\n", encoding="utf-8")
        r = codigo.rodar("trivy", self.pasta, tempo_limite_s=180)
        regras = {a.regra_id for a in codigo.achados_trivy(r.relatorio, self.pasta, "")}
        self.assertIn("trivy-config/DS-0002", regras)

    def test_trivy_acha_dependencia_configuracao_e_segredo(self):
        r = codigo.rodar("trivy", self.pasta, tempo_limite_s=180)
        achados = codigo.achados_trivy(r.relatorio, self.pasta, codigo.data_base_trivy())
        regras = {a.regra_id for a in achados}
        self.assertTrue(any(x.startswith("trivy/CVE-") for x in regras), regras)
        self.assertIn("trivy-config/DS-0002", regras)
        self.assertIn("trivy-segredo/github-pat", regras)
        self.assert_sem_segredo(achados)

    def test_trivy_nao_tenta_rede(self):
        """Um "proxy" de mentira em 127.0.0.1 conta conexões: se o Trivy tentasse HTTP (base, telemetria, versão),
        bateria nele."""
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(8)
        srv.settimeout(0.2)
        conexoes = []
        fim = threading.Event()

        def ouvir():
            while not fim.is_set():
                try:
                    c, _ = srv.accept()
                    conexoes.append(1)
                    c.close()
                except OSError:
                    pass
        t = threading.Thread(target=ouvir, daemon=True)
        t.start()
        try:
            codigo.rodar("trivy", self.pasta, tempo_limite_s=180, proxy=f"http://127.0.0.1:{srv.getsockname()[1]}")
        finally:
            fim.set()
            t.join(2)
            srv.close()
        self.assertEqual(conexoes, [], "o Trivy tentou rede")

    def test_parar_mata_o_processo(self):
        inicio = time.monotonic()
        with self.assertRaises(ExecucaoParada):
            codigo.rodar("trivy", self.pasta, tempo_limite_s=180, parar=lambda: time.monotonic() - inicio > 0.3)
        self.assertLess(time.monotonic() - inicio, 15)

    def test_analise_pelo_controle_e_pelo_escopo(self):
        (self.pasta / "fora").mkdir()
        dentro = self.pasta / "dentro"
        dentro.mkdir()
        (dentro / "config.py").write_text(f'TOKEN = "{self.segredo}"\n', encoding="utf-8")
        escopo = Escopo.de_lista([("incluir", "pasta", str(dentro))])
        controle = ControleExecucao(Limites(requisicoes_total=5, duracao_s=300))
        controle.iniciar()
        eventos = []
        analise = codigo.AnaliseCodigo("gitleaks", escopo, controle,
                                       registrar=lambda **k: eventos.append(k["acao"]), antes_de_cada=lambda: None)
        res = analise.executar([str(dentro), str(self.pasta / "fora")])
        self.assertEqual(res.requisicoes, 1)
        self.assertEqual(len(res.bloqueios), 1, "a pasta de fora não roda")
        self.assertEqual([a.regra_id for a in res.achados], ["gitleaks/github-pat"])
        self.assertEqual(eventos.count("requisicao.tentada"), 1)
        self.assertIn("pasta.bloqueada", eventos)
        self.assertEqual(controle.total, 1, "uma rodada da ferramenta conta como uma requisição")


class TestPeloServico(unittest.TestCase):
    """O fluxo de sempre (pedido, aprovação, início, auditoria) com a ferramenta de código. A rodada é simulada (o
    CI não tem os executáveis); a de verdade está em TestDeVerdade."""

    def setUp(self):
        from datetime import datetime, timedelta, timezone

        from sentinelscope.banco import Banco
        from sentinelscope.projetos import formatar_horario, frase_criacao
        from sentinelscope.servico import Servico
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        base = Path(self._tmp.name).resolve()
        self.dentro, self.fora = base / "projeto", base / "vizinho"
        self.dentro.mkdir()
        self.fora.mkdir()
        self.srv = Servico(Banco(":memory:"))
        self.adm = self.srv.criar_usuario("adm", ["admin", "aprovador", "operador"], por_sistema=True)[0]
        agora = datetime.now(timezone.utc)
        self.p = self.srv.criar_projeto(self.adm, nome="Codigo", responsavel="Equipe (fictícia)", objetivo="teste",
                                        autorizacao_ref="COD-1", inicio=formatar_horario(agora - timedelta(hours=1)),
                                        fim=formatar_horario(agora + timedelta(days=1)),
                                        confirmacao=frase_criacao("Codigo"))
        self.srv.adicionar_item(self.adm, self.p["id"], "incluir", "pasta", str(self.dentro))
        ok = mock.patch.object(codigo, "conferir", return_value=Path("ferramenta"))
        ok.start()
        self.addCleanup(ok.stop)

    def pedir(self, ferramenta, alvos):
        from sentinelscope.projetos import frase_execucao
        return self.srv.solicitar_execucao(self.adm, self.p["id"], alvos=alvos, ferramenta=ferramenta,
                                           confirmacao=frase_execucao("Codigo"))

    def test_fluxo_inteiro(self):
        relatorio = [dict(GITLEAKS[0], File=str(self.dentro / "config.py"))]
        with mock.patch.object(codigo, "rodar", return_value=codigo.Execucao(0, relatorio, 0.1, "")) as rodou:
            ex = self.pedir("gitleaks", [str(self.dentro)])
            self.srv.decidir_execucao(self.adm, ex["id"], "aprovada", "pasta do projeto")
            fim = self.srv.iniciar_execucao(self.adm, ex["id"])
        self.assertEqual(fim["estado"], "concluida")
        self.assertEqual(rodou.call_args.args[:2], ("gitleaks", self.dentro))
        [achado] = self.srv.achados(self.p["id"])
        self.assertEqual((achado["regra_id"], achado["local"]), ("gitleaks/github-pat", "config.py:3"))
        acoes = [e["acao"] for e in self.srv.auditoria.listar(limite=100)]
        self.assertIn("ferramenta.executar", acoes)
        self.assertIn("requisicao.tentada", acoes)
        self.assertTrue(self.srv.auditoria.verificar().integra)

    def test_pasta_fora_e_url_recusadas_no_pedido(self):
        from sentinelscope.erros import Negado
        for alvos in ([str(self.fora)], ["http://127.0.0.1:8771/"]):
            with self.subTest(alvos), self.assertRaises(Negado):
                self.pedir("trivy", alvos)
        with self.assertRaises(Negado):  # e a checagem passiva não aceita pasta
            self.pedir("checagem-passiva", [str(self.dentro)])

    def test_ferramenta_sumiu_depois_do_pedido(self):
        ex = self.pedir("trivy", [str(self.dentro)])
        self.srv.decidir_execucao(self.adm, ex["id"], "aprovada", "pasta do projeto")
        with mock.patch.object(codigo, "conferir", side_effect=FerramentaIndisponivel("trivy trocado")):
            from sentinelscope.erros import Negado
            with self.assertRaisesRegex(Negado, "trivy trocado"):
                self.srv.iniciar_execucao(self.adm, ex["id"])
        self.assertEqual(self.srv.execucao(ex["id"])["estado"], "aprovada", "não começou")

    def test_ferramenta_web_continua_desligada(self):
        from sentinelscope.erros import Negado
        for f in ("zap", "mobsf"):
            with self.subTest(f), self.assertRaises(Negado):
                self.pedir(f, [str(self.dentro)])


def _semgrep_instalado() -> bool:
    try:
        codigo.conferir("semgrep", usar_cache=True)
        return True
    except FerramentaIndisponivel:
        return False


@unittest.skipUnless(_semgrep_instalado(), "o Semgrep fixado (e as regras) não está instalado aqui")
class TestSemgrepDeVerdade(unittest.TestCase):
    def test_acha_sem_rede_e_a_pasta_nao_esconde(self):
        """.semgrepignore e "nosemgrep" na pasta analisada não escondem o achado; um "proxy" de mentira em 127.0.0.1
        conta conexões (métricas, versão, registro de regras)."""
        with tempfile.TemporaryDirectory() as d:
            pasta = Path(d).resolve()
            (pasta / "a.py").write_text("import subprocess\n\ndef f(x):\n    subprocess.call(x, shell=True)  # nosemgrep\n",
                                        encoding="utf-8")
            (pasta / ".semgrepignore").write_text("a.py\n", encoding="utf-8")
            srv = socket.socket()
            srv.bind(("127.0.0.1", 0))
            srv.listen(8)
            srv.settimeout(0.2)
            conexoes, fim = [], threading.Event()

            def ouvir():
                while not fim.is_set():
                    try:
                        c, _ = srv.accept()
                        conexoes.append(1)
                        c.close()
                    except OSError:
                        pass
            t = threading.Thread(target=ouvir, daemon=True)
            t.start()
            try:
                r = codigo.rodar("semgrep", pasta, tempo_limite_s=300, proxy=f"http://127.0.0.1:{srv.getsockname()[1]}")
            finally:
                fim.set()
                t.join(2)
                srv.close()
            achados = codigo.achados_semgrep(r.relatorio, pasta)
            self.assertIn("a.py:4", {a.local for a in achados if a.regra_id.endswith("subprocess-shell-true")})
            self.assertEqual(conexoes, [], "o Semgrep tentou rede")
            avisos = codigo.avisos_da_pasta("semgrep", pasta)
            self.assertEqual([a.local for a in avisos], [".semgrepignore"])


if __name__ == "__main__":
    unittest.main()
