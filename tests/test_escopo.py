"""Prova que alvo fora do escopo é SEMPRE bloqueado. Nenhum teste aqui faz rede: o DNS é simulado."""
import unittest
from pathlib import Path

from apoio import AT, FabricaFalsa, ResolvedorSimulado

from sentinelscope.escopo import (ErroEscopo, Escopo, ItemEscopo, ResolvedorSoLocal, analisar_url, criar_item,
                                  resolver_referencia)
from sentinelscope.http_fixado import ConexaoRecusada, get_fixado

DNS = {
    "empresa.example": ["203.0.113.10"],
    "app.empresa.example": ["10.0.0.7"],
    "www.empresa.example": ["10.0.0.7", "10.0.0.9"],
    "admin.empresa.example": ["10.0.0.8"],
    "fora.empresa.example": ["198.51.100.7"],
    "misto.empresa.example": ["10.0.0.7", "198.51.100.7"],
    "excluido-por-ip.empresa.example": ["10.0.0.5"],
    "metadados.empresa.example": ["169.254.169.254"],
    "mapeado.empresa.example": ["::ffff:10.0.0.5"],
    "vazio.empresa.example": [],
    "lixo.empresa.example": ["isto-nao-e-ip"],
    "octal.empresa.example": ["0177.0.0.1"],
    "atacante.invalid": ["198.51.100.66"],
    "empresa.example.atacante.invalid": ["10.0.0.7"],
    "atacanteempresa.example": ["10.0.0.7"],
}


def escopo_base(*extra) -> Escopo:
    return Escopo.de_lista([
        ("incluir", "dominio", "empresa.example"),
        ("incluir", "curinga", "*.empresa.example"),
        ("incluir", "ip", "127.0.0.1"),
        ("incluir", "rede", "10.0.0.0/24"),
        ("incluir", "ip", "203.0.113.10"),
        ("incluir", "porta", "80"),
        ("incluir", "porta", "443"),
        ("incluir", "porta", "8080"),
        ("excluir", "dominio", "admin.empresa.example"),
        ("excluir", "ip", "10.0.0.5"),
        ("excluir", "url", "http://app.empresa.example/privado"),
        *extra,
    ])


class Base(unittest.TestCase):
    escopo: Escopo

    def setUp(self):
        self.dns = ResolvedorSimulado(DNS)
        self.escopo = escopo_base()

    def permitido(self, url, escopo=None):
        d = (escopo or self.escopo).verificar_url(url, self.dns)
        self.assertTrue(d.permitido, f"deveria passar: {url} — {d.motivo}")
        return d

    def bloqueado(self, url, escopo=None, contem=None):
        d = (escopo or self.escopo).verificar_url(url, self.dns)
        self.assertFalse(d.permitido, f"deveria ser BLOQUEADO: {url}")
        self.assertEqual(d.ips, ())
        if contem:
            self.assertIn(contem, d.motivo)
        return d


class TestPermitidos(Base):
    """Controle: o que está no escopo passa (senão os bloqueios abaixo não provariam nada)."""

    def test_dentro(self):
        self.assertEqual(self.permitido("http://app.empresa.example/").ips, ("10.0.0.7",))
        self.assertEqual(self.permitido("https://empresa.example/login").ips, ("203.0.113.10",))
        self.assertEqual(self.permitido("http://127.0.0.1:8080/x?y=1").ips, ("127.0.0.1",))
        self.assertEqual(self.permitido("http://10.0.0.7/").ips, ("10.0.0.7",))
        self.assertEqual(self.permitido("http://www.empresa.example/").ips, ("10.0.0.7", "10.0.0.9"))

    def test_fragmento_nao_conta(self):
        d = self.permitido("http://app.empresa.example/publico?x=1#qualquer")
        self.assertEqual(d.url.alvo_requisicao, "/publico?x=1")

    def test_escopo_vazio_bloqueia_tudo(self):
        self.bloqueado("http://127.0.0.1/", Escopo(), "escopo vazio")

    def test_resolvedor_padrao_nao_faz_dns(self):
        r = ResolvedorSoLocal()
        self.assertEqual(r("localhost"), ["127.0.0.1"])
        d = self.escopo.verificar_url("http://app.empresa.example/", r)
        self.assertFalse(d.permitido)
        self.assertIn("DNS externa desligada", d.motivo)


class TestUrlConfusa(Base):
    def test_usuario_na_url(self):
        for url in (f"http://usuario{AT}app.empresa.example/",
                    f"http://usuario:senha{AT}127.0.0.1:8080/",
                    f"http://app.empresa.example{AT}atacante.invalid/",
                    f"http://app.empresa.example:80{AT}atacante.invalid/",
                    f"http://{AT}app.empresa.example/"):
            self.bloqueado(url, contem="usuario@host")

    def test_barra_invertida(self):
        self.bloqueado("http://atacante.invalid\\" + AT + "app.empresa.example/", contem="barra invertida")
        self.bloqueado("http://app.empresa.example\\.atacante.invalid/", contem="barra invertida")
        self.bloqueado("http://app.empresa.example/\\atacante.invalid", contem="barra invertida")

    def test_espaco_e_controle(self):
        for url in ("http://app.empresa.example /", "http://app.empresa.example/\t", "http://app.\nempresa.example/",
                    " http://app.empresa.example/", "http://app.empresa.example/\x00"):
            self.bloqueado(url, contem="controle")

    def test_host_codificado(self):
        self.bloqueado("http://%61pp.empresa.example/", contem="proibido")

    def test_esquemas(self):
        for url in ("ftp://app.empresa.example/", "file:///etc/passwd", "javascript:alert(1)",
                    "gopher://app.empresa.example/", "//app.empresa.example/", "app.empresa.example/", ""):
            self.bloqueado(url)

    def test_fragmento_e_consulta_nao_trocam_o_host(self):
        # o host é o que vem antes de / ? #: estes vão para atacante.invalid, que está fora
        self.bloqueado("http://atacante.invalid#.empresa.example/", contem="fora do escopo")
        self.bloqueado("http://atacante.invalid?.empresa.example/", contem="fora do escopo")
        # e aqui o host é o permitido (o resto é consulta), e é nele que o cliente conecta
        d = self.permitido("http://app.empresa.example?" + AT + "atacante.invalid/")
        self.assertEqual(d.url.host, "app.empresa.example")

    def test_segmentos_de_ponto(self):
        for caminho in ("/a/../privado", "/./privado", "/a/%2e%2e/privado", "/a/%2E%2E/x", "/a%2fb", "/a%5cb",
                        "//privado", "/a/..", "/%zz"):
            self.bloqueado("http://app.empresa.example" + caminho)

    def test_url_longa(self):
        self.bloqueado("http://app.empresa.example/" + "a" * 3000, contem="longa")


class TestDominio(Base):
    def test_parecidos(self):
        for url in ("http://empresa.example.atacante.invalid/", "http://atacanteempresa.example/",
                    "http://empresa-example.atacante.invalid/", "http://empresa.examplee/",
                    "http://xempresa.example/", "http://atacante.invalid/"):
            self.bloqueado(url)

    def test_maiusculas(self):
        d = self.permitido("HTTP://APP.EMPRESA.EXAMPLE/")
        self.assertEqual(d.url.host, "app.empresa.example")
        self.bloqueado("http://ADMIN.Empresa.Example/", contem="excluído")

    def test_ponto_final(self):
        self.assertEqual(self.permitido("http://app.empresa.example./").url.host, "app.empresa.example")
        self.bloqueado("http://admin.empresa.example./", contem="excluído")
        self.bloqueado("http://app.empresa.example../")
        self.bloqueado("http://.empresa.example/")
        self.bloqueado("http://app..empresa.example/")

    def test_curinga_nao_cobre_a_base(self):
        so_curinga = Escopo.de_lista([("incluir", "curinga", "*.empresa.example"),
                                      ("incluir", "rede", "10.0.0.0/24"), ("incluir", "ip", "203.0.113.10"),
                                      ("incluir", "porta", "80")])
        self.permitido("http://app.empresa.example/", so_curinga)
        self.bloqueado("http://empresa.example/", so_curinga, "fora do escopo")

    def test_punycode_e_unicode(self):
        dns = ResolvedorSimulado({"xn--bcher-kva.example": ["10.0.0.7"], "xn--mpresa-2of.example": ["10.0.0.7"],
                                  "admin.empresa.example": ["10.0.0.8"]})
        esc = Escopo.de_lista([("incluir", "dominio", "bücher.example"), ("incluir", "dominio", "empresa.example"),
                               ("incluir", "curinga", "*.empresa.example"),
                               ("excluir", "dominio", "admin.empresa.example"),
                               ("incluir", "rede", "10.0.0.0/24"), ("incluir", "porta", "80")])
        self.assertIn(ItemEscopo("incluir", "dominio", "xn--bcher-kva.example"), esc.itens)
        for url in ("http://xn--bcher-kva.example/", "http://BÜCHER.example/", "http://XN--BCHER-KVA.EXAMPLE/"):
            d = esc.verificar_url(url, dns)
            self.assertTrue(d.permitido, url)
            self.assertEqual(d.url.host, "xn--bcher-kva.example")
        # homógrafo com "е" cirílico: outro domínio
        self.assertFalse(esc.verificar_url("http://еmpresa.example/", dns).permitido)
        self.assertFalse(esc.verificar_url("http://xn--mpresa-2of.example/", dns).permitido)
        # forma larga (fullwidth) da exclusão continua excluída
        d = esc.verificar_url("http://ＡＤＭＩＮ.empresa.example/", dns)
        self.assertFalse(d.permitido)
        self.assertIn("excluído", d.motivo)
        # punycode inválido ou não canônico
        for url in ("http://xn--a.empresa.example/", "http://xn--.empresa.example/", "http://xn--zz--.example/"):
            self.assertFalse(esc.verificar_url(url, dns).permitido, url)

    def test_rotulo_invalido(self):
        for url in ("http://a_b.empresa.example/", "http://-a.empresa.example/", "http://a-.empresa.example/",
                    "http://" + "a" * 64 + ".empresa.example/", "http://*.empresa.example/"):
            self.bloqueado(url)


class TestNotacaoIp(Base):
    """127.0.0.1 está no escopo, e mesmo assim toda forma não canônica dele é recusada."""

    def test_formas_alternativas_de_ipv4(self):
        for host in ("2130706433", "0x7f000001", "0X7F000001", "0x7f.0.0.1", "0x7F.0x0.0x0.0x1", "0177.0.0.1",
                     "017700000001", "127.1", "127.0.1", "127.0.0.01", "127.000.000.001", "1.2.3.0x4", "127.0.0.1.",
                     "１２７.０.０.１", "127.0.0.1.0", "256.0.0.1", "app.0x", "app.123"):
            self.bloqueado(f"http://{host}:8080/")

    def test_controle(self):
        self.permitido("http://127.0.0.1:8080/")

    def test_ip_proibido_mesmo_se_forcado(self):
        # item montado à mão, sem passar por criar_item: a checagem na decisão ainda bloqueia
        forcado = Escopo([ItemEscopo("incluir", "ip", "169.254.169.254"), ItemEscopo("incluir", "rede", "0.0.0.0/8"),
                          ItemEscopo("incluir", "porta", "80")])
        self.bloqueado("http://169.254.169.254/latest/meta-data/", forcado, "proibido")
        self.bloqueado("http://0.0.0.0/", forcado, "proibido")


class TestIpv6(Base):
    def setUp(self):
        super().setUp()
        self.esc6 = escopo_base(("incluir", "ip", "::1"), ("incluir", "rede", "fd00:1::/120"),
                                ("excluir", "ip", "fd00:1::5"))

    def test_ipv6_dentro(self):
        self.assertEqual(self.permitido("http://[::1]:8080/", self.esc6).ips, ("::1",))
        self.assertEqual(self.permitido("http://[0:0:0:0:0:0:0:1]:8080/", self.esc6).ips, ("::1",))
        self.permitido("http://[fd00:1::7]/", self.esc6)

    def test_exclusao_em_todas_as_formas(self):
        for host in ("[fd00:1::5]", "[FD00:1::5]", "[fd00:1:0::5]", "[fd00:0001:0000:0000:0000:0000:0000:0005]"):
            self.bloqueado(f"http://{host}/", self.esc6, "excluído")

    def test_ipv4_mapeado(self):
        self.bloqueado("http://[::ffff:10.0.0.5]/", self.esc6, "excluído")
        self.bloqueado("http://[::ffff:a00:5]/", self.esc6, "excluído")
        self.bloqueado("http://[::ffff:198.51.100.7]/", self.esc6, "fora do escopo")
        d = self.permitido("http://[::ffff:10.0.0.7]/", self.esc6)
        self.assertEqual(d.ips, ("10.0.0.7",))  # conecta no IPv4, conferido como IPv4

    def test_formas_recusadas(self):
        for url in ("http://[::10.0.0.7]/", "http://[fe80::1%25eth0]/", "http://[fe80::1%eth0]/", "http://::1/",
                    "http://[::1/", "http://[::1]x/", "http://[fe80::1]/", "http://[ff02::1]/", "http://[::]/",
                    "http://[fd00:1::7/"):
            self.bloqueado(url, self.esc6)

    def test_itens_ipv6(self):
        self.assertEqual(criar_item("incluir", "ip", "::ffff:10.0.0.7").valor, "10.0.0.7")
        with self.assertRaises(ErroEscopo):
            criar_item("incluir", "rede", "::ffff:0:0/96")
        with self.assertRaises(ErroEscopo):
            criar_item("incluir", "ip", "fe80::1%eth0")


class TestResolucao(Base):
    def test_nome_que_resolve_para_fora(self):
        self.bloqueado("http://fora.empresa.example/", contem="resolve para fora")
        self.bloqueado("http://misto.empresa.example/", contem="198.51.100.7")  # um IP fora derruba tudo
        self.bloqueado("http://excluido-por-ip.empresa.example/", contem="excluído")
        self.bloqueado("http://metadados.empresa.example/", contem="proibido")
        self.bloqueado("http://mapeado.empresa.example/", contem="excluído")

    def test_respostas_ruins(self):
        self.bloqueado("http://vazio.empresa.example/", contem="sem resposta")
        self.bloqueado("http://lixo.empresa.example/", contem="inválido")
        self.bloqueado("http://octal.empresa.example/", contem="inválido")
        self.bloqueado("http://desconhecido.empresa.example/", contem="falhou")

    def test_dominio_fora_nem_chega_ao_dns(self):
        self.bloqueado("http://atacante.invalid/")
        self.assertEqual(self.dns.chamadas["atacante.invalid"], 0)


class TestRebinding(Base):
    """A 1ª resposta do DNS está no escopo; a 2ª não. A decisão fixa o IP da 1ª e o cliente não resolve de novo."""

    def test_ip_fixado_e_sem_segunda_resolucao(self):
        dns = ResolvedorSimulado({"app.empresa.example": [["10.0.0.7"], ["198.51.100.7"]]})
        d = self.escopo.verificar_url("http://app.empresa.example/", dns)
        self.assertTrue(d.permitido)
        self.assertEqual(d.ip_conexao, "10.0.0.7")
        fabrica = FabricaFalsa()
        get_fixado(d, tempo_limite=1, fabrica=fabrica, so_loopback=False)
        self.assertEqual(dns.chamadas["app.empresa.example"], 1)  # o cliente não resolveu de novo
        self.assertEqual(fabrica.conexoes[0]["ip"], "10.0.0.7")
        self.assertEqual(fabrica.conexoes[0]["cabecalhos"]["Host"], "app.empresa.example")
        # uma nova checagem vê a resposta trocada e bloqueia
        self.assertFalse(self.escopo.verificar_url("http://app.empresa.example/", dns).permitido)

    def test_decisao_bloqueada_nao_conecta(self):
        d = self.escopo.verificar_url("http://fora.empresa.example/", self.dns)
        fabrica = FabricaFalsa()
        with self.assertRaises(ConexaoRecusada):
            get_fixado(d, tempo_limite=1, fabrica=fabrica, so_loopback=False)
        self.assertEqual(fabrica.conexoes, [])
        with self.assertRaises(ErroEscopo):
            _ = d.ip_conexao

    def test_etapa1_so_loopback(self):
        d = self.permitido("http://app.empresa.example/")
        fabrica = FabricaFalsa()
        with self.assertRaises(ConexaoRecusada) as cm:
            get_fixado(d, tempo_limite=1, fabrica=fabrica)  # padrão da etapa: só loopback
        self.assertIn("loopback", str(cm.exception))
        self.assertEqual(fabrica.conexoes, [])


class TestPortas(Base):
    def test_porta_fora_da_lista(self):
        for url in ("http://127.0.0.1:22/", "http://127.0.0.1:8443/", "https://127.0.0.1:8080x/",
                    "http://app.empresa.example:3306/"):
            self.bloqueado(url)

    def test_porta_implicita(self):
        sem_80 = Escopo.de_lista([("incluir", "ip", "127.0.0.1"), ("incluir", "porta", "8080")])
        self.bloqueado("http://127.0.0.1/", sem_80, "porta fora")
        self.bloqueado("https://127.0.0.1/", sem_80, "porta fora")
        self.permitido("http://127.0.0.1:8080/", sem_80)
        self.bloqueado("http://127.0.0.1/", Escopo.de_lista([("incluir", "ip", "127.0.0.1")]), "porta fora")

    def test_porta_malformada(self):
        for porta in ("0", "65536", "99999", "+80", "-1", "80a", " 80", "", "8080:80"):
            self.bloqueado(f"http://127.0.0.1:{porta}/")
        self.assertEqual(self.permitido("http://127.0.0.1:0080/").url.porta, 80)

    def test_exclusao_de_porta(self):
        esc = Escopo.de_lista([("incluir", "ip", "127.0.0.1"), ("incluir", "porta", "8000-8010"),
                               ("excluir", "porta", "8005")])
        self.permitido("http://127.0.0.1:8004/", esc)
        self.bloqueado("http://127.0.0.1:8005/", esc, "excluída")
        self.bloqueado("http://127.0.0.1:8011/", esc, "fora")

    def test_faixas(self):
        for faixa in ("1-65535", "8000-8100", "0", "70000", "90-80", "80,443", "a", "*"):
            with self.assertRaises(ErroEscopo, msg=faixa):
                criar_item("incluir", "porta", faixa)
        self.assertEqual(criar_item("incluir", "porta", "8000-8099").valor, "8000-8099")
        self.assertEqual(criar_item("excluir", "porta", "1-65535").valor, "1-65535")  # exclusão larga pode


class TestCadastro(unittest.TestCase):
    """Curinga largo demais, range público arbitrário e itens malformados são recusados na criação."""

    def recusa(self, efeito, tipo, valor):
        with self.assertRaises(ErroEscopo, msg=f"{efeito} {tipo} {valor}"):
            criar_item(efeito, tipo, valor)

    def test_curinga_largo(self):
        for v in ("*", "*.", "*.com", "*.example", "*.com.br", "*.gov.br", "*.co.uk", "*.github.io", "*.org.uk",
                  "*.net.br", "*empresa.example", "a.*.empresa.example", "*.*.empresa.example", "*.10.0.0.1",
                  "empresa.*", "**.empresa.example"):
            self.recusa("incluir", "curinga", v)
        self.assertEqual(criar_item("incluir", "curinga", "*.Empresa.Example").valor, "*.empresa.example")
        self.assertEqual(criar_item("incluir", "curinga", "*.empresa.com.br").valor, "*.empresa.com.br")
        self.assertEqual(criar_item("excluir", "curinga", "*.com").valor, "*.com")  # exclusão larga pode

    def test_range_publico_arbitrario(self):
        for v in ("0.0.0.0/0", "8.0.0.0/8", "203.0.113.0/23", "198.51.100.0/22", "100.64.0.0/10", "::/0",
                  "2001:db8::/32", "2001:db8::/119", "10.0.0.0/8", "172.16.0.0/12", "fd00::/8",
                  "203.0.113.5/24", "169.254.0.0/24", "224.0.0.0/24", "0.0.0.0/8", "240.0.0.0/24", "10.0.0.0/24 "):
            if v == "10.0.0.0/24 ":
                continue  # espaço nas pontas é aparado (este é válido)
            self.recusa("incluir", "rede", v)
        for v, esperado in (("203.0.113.0/24", "203.0.113.0/24"), ("10.0.0.0/16", "10.0.0.0/16"),
                            ("192.168.0.0/16", "192.168.0.0/16"), ("2001:db8::/120", "2001:db8::/120"),
                            ("fd00::/112", "fd00::/112"), (" 10.0.0.0/24 ", "10.0.0.0/24")):
            self.assertEqual(criar_item("incluir", "rede", v).valor, esperado)
        self.assertEqual(criar_item("excluir", "rede", "0.0.0.0/0").valor, "0.0.0.0/0")

    def test_exclusao_larga_bloqueia_tudo(self):
        esc = Escopo.de_lista([("incluir", "ip", "127.0.0.1"), ("incluir", "porta", "80"),
                               ("excluir", "rede", "0.0.0.0/0")])
        self.assertFalse(esc.verificar_url("http://127.0.0.1/", ResolvedorSimulado({})).permitido)

    def test_ips_proibidos_e_malformados(self):
        for v in ("169.254.169.254", "0.0.0.0", "224.0.0.1", "255.255.255.255", "240.0.0.1", "::", "fe80::1",
                  "ff02::1", "2130706433", "127.1", "0x7f.0.0.1", "127.0.0.01", "１２７.0.0.1", "abc"):
            self.recusa("incluir", "ip", v)

    def test_outros(self):
        self.recusa("incluir", "dominio", "127.0.0.1")
        self.recusa("incluir", "dominio", "")
        self.recusa("incluir", "dominio", "a b.example")
        self.recusa("incluir", "url", "http://127.0.0.1:8080/app?x=1")
        self.recusa("incluir", "url", f"http://usuario{AT}127.0.0.1/")
        self.recusa("incluir", "tudo", "x")
        self.recusa("permitir", "dominio", "empresa.example")
        self.assertEqual(criar_item("incluir", "url", "HTTP://127.0.0.1:8080/app/").valor, "http://127.0.0.1:8080/app")


class TestExclusao(Base):
    def test_exclusao_vence_inclusao(self):
        esc = escopo_base(("incluir", "dominio", "admin.empresa.example"), ("incluir", "ip", "10.0.0.5"))
        self.bloqueado("http://admin.empresa.example/", esc, "excluído")
        self.bloqueado("http://10.0.0.5/", esc, "excluído")
        self.bloqueado("http://sub.admin.empresa.example/", esc)  # curinga inclui, mas o nome não resolve

    def test_ip_excluido_dentro_da_rede(self):
        self.bloqueado("http://10.0.0.5/", contem="excluído")
        self.permitido("http://10.0.0.6/")

    def test_url_excluida(self):
        for caminho in ("/privado", "/privado/", "/privado/x", "/PRIVADO", "/Privado/x", "/%70rivado", "/%50RIVADO"):
            self.bloqueado("http://app.empresa.example" + caminho, contem="excluída")
        # a exclusão de URL vale para outro esquema e outra porta do mesmo host
        self.bloqueado("https://app.empresa.example/privado")
        self.bloqueado("http://app.empresa.example:8080/privado")
        # prefixo respeita o limite do segmento
        self.permitido("http://app.empresa.example/privadox")
        self.permitido("http://app.empresa.example/publico/privado")


    def test_parametro_de_segmento_nao_fura_exclusao(self):
        for caminho in ("/privado;x=1", "/privado;jsessionid=1/x", "/PRIVADO;a", "/privado;"):
            self.bloqueado("http://app.empresa.example" + caminho, contem="excluída")
        self.permitido("http://app.empresa.example/privadox;y")


class TestExclusaoPorOutroNome(Base):
    """A exclusão vale para o servidor, não só para o texto do host: o mesmo IP por outro nome também é barrado."""

    def test_ip_de_dominio_excluido(self):
        self.bloqueado("http://10.0.0.8/", contem="domínio excluído")
        self.permitido("http://10.0.0.6/")

    def test_url_excluida_pelo_ip_ou_por_outro_nome(self):
        self.bloqueado("http://10.0.0.7/privado", contem="mesmo IP")
        self.bloqueado("http://www.empresa.example/privado/x", contem="mesmo IP")  # www inclui 10.0.0.7
        self.permitido("http://10.0.0.9/privado")
        self.permitido("http://10.0.0.7/publico")

    def test_exclusao_que_nao_da_para_conferir_bloqueia(self):
        curinga = escopo_base(("excluir", "curinga", "*.interno.empresa.example"))
        self.bloqueado("http://10.0.0.6/", curinga, "curinga")
        self.permitido("http://app.empresa.example/", curinga)  # por nome, a exclusão curinga é conferida
        sem_dns = escopo_base(("excluir", "dominio", "sumiu.empresa.example"))
        self.bloqueado("http://10.0.0.6/", sem_dns, "não resolve")
        url_sem_dns = escopo_base(("excluir", "url", "http://sumiu.empresa.example/privado"))
        self.bloqueado("http://10.0.0.6/privado", url_sem_dns, "não resolve")
        self.permitido("http://10.0.0.6/publico", url_sem_dns)


class TestPrefixosDeUrl(Base):
    def test_prefixo(self):
        esc = Escopo.de_lista([("incluir", "ip", "127.0.0.1"), ("incluir", "porta", "8080"),
                               ("incluir", "url", "http://127.0.0.1:8080/app/")])
        for c in ("/app", "/app/", "/app/x/y"):
            self.permitido("http://127.0.0.1:8080" + c, esc)
        for url in ("http://127.0.0.1:8080/application", "http://127.0.0.1:8080/", "https://127.0.0.1:8080/app",
                    "http://127.0.0.1:8080/APP"):
            self.bloqueado(url, esc)


class TestReferencias(Base):
    """Destino de redirecionamento passa pelo mesmo analisador estrito (a rede de verdade fica em test_passivo_lab)."""

    def setUp(self):
        super().setUp()
        self.base = analisar_url("http://app.empresa.example/a/b")

    def destino(self, location):
        return self.escopo.verificar_url(resolver_referencia(self.base, location), self.dns)

    def test_destinos(self):
        self.assertTrue(self.destino("/publico").permitido)
        self.assertTrue(self.destino("c").permitido)
        self.assertEqual(resolver_referencia(self.base, "../../x").caminho, "/x")
        for loc in ("//atacante.invalid/", "http://atacante.invalid/", "https://fora.empresa.example/",
                    "http://app.empresa.example:22/", "/privado", "http://10.0.0.5/"):
            self.assertFalse(self.destino(loc).permitido, loc)

    def test_location_recusado(self):
        for loc in ("\\\\atacante.invalid/", "/\\atacante.invalid", "javascript:alert(1)", "", " /x",
                    "http://atacante.invalid\t/", "http://2130706433/", f"http://x{AT}app.empresa.example/"):
            with self.assertRaises(ErroEscopo, msg=repr(loc)):
                resolver_referencia(self.base, loc)


class TestHash(unittest.TestCase):
    def test_hash_estavel(self):
        a = Escopo.de_lista([("incluir", "ip", "127.0.0.1"), ("incluir", "porta", "80")])
        b = Escopo.de_lista([("incluir", "porta", "80"), ("incluir", "ip", "127.0.0.1")])
        c = Escopo.de_lista([("incluir", "porta", "81"), ("incluir", "ip", "127.0.0.1")])
        self.assertEqual(a.hash, b.hash)
        self.assertNotEqual(a.hash, c.hash)
        self.assertEqual(len(a.hash), 64)


class TestPrazoTotal(unittest.TestCase):
    def test_corpo_devagar_estoura_o_prazo(self):
        import time

        from sentinelscope.http_fixado import _ler_corpo

        class Pingando:  # um byte por vez, cada um dentro do tempo limite de socket
            def read1(self, n):
                time.sleep(0.01)
                return b"x"
        with self.assertRaises(TimeoutError):
            _ler_corpo(Pingando(), 10_000, time.monotonic() + 0.1)

        class Normal:
            def __init__(self):
                self.partes = [b"abc", b"def", b""]

            def read1(self, n):
                return self.partes.pop(0)[:n]
        self.assertEqual(_ler_corpo(Normal(), 100, time.monotonic() + 5), b"abcdef")
        self.assertEqual(_ler_corpo(Normal(), 4, time.monotonic() + 5), b"abcd")


class TestPasta(unittest.TestCase):
    """Pasta local (análise de código): só deste computador, nunca larga demais, exclusão vence e não se contorna."""

    def setUp(self):
        import tempfile
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.raiz = Path(self._tmp.name).resolve()
        for sub in ("projeto/src", "projeto/segredos", "vizinho"):
            (self.raiz / sub).mkdir(parents=True)
        self.projeto = self.raiz / "projeto"
        self.escopo = Escopo.de_lista([("incluir", "pasta", str(self.projeto)),
                                       ("excluir", "pasta", str(self.projeto / "segredos"))])

    def ok(self, alvo):
        d = self.escopo.verificar_pasta(str(alvo))
        self.assertTrue(d.permitido, d.motivo)
        return d

    def bloqueia(self, alvo, trecho=""):
        d = self.escopo.verificar_pasta(str(alvo))
        self.assertFalse(d.permitido, f"deveria bloquear {alvo}")
        if trecho:
            self.assertIn(trecho, d.motivo)
        return d

    def test_dentro_da_pasta_incluida(self):
        self.assertEqual(self.ok(self.projeto / "src").alvo, str(self.projeto / "src"))
        self.ok(self.projeto / "src" / ".." / "src")  # normalizada antes de decidir

    def test_fora_bloqueia(self):
        self.bloqueia(self.raiz / "vizinho", "fora do escopo")
        self.bloqueia(self.raiz, "fora do escopo")

    def test_exclusao_vence_e_nao_se_contorna_pela_pasta_de_cima(self):
        self.bloqueia(self.projeto / "segredos", "excluída")
        # a pasta de cima levaria a ferramenta para dentro da excluída
        self.bloqueia(self.projeto, "contém uma pasta excluída")

    def test_caminho_relativo_inexistente_ou_arquivo(self):
        self.bloqueia("projeto/src", "absoluto")
        self.bloqueia(self.projeto / "nao-existe", "não existe")
        arq = self.projeto / "src" / "a.txt"
        arq.write_text("x", encoding="utf-8")
        self.bloqueia(arq, "não é pasta")
        self.bloqueia(str(self.projeto / "src") + "\x00", "")

    def test_pasta_de_rede_nunca(self):
        for valor in ("\\\\servidor.invalid\\compartilhada", "//servidor.invalid/compartilhada"):
            with self.subTest(valor):
                with self.assertRaises(ErroEscopo):
                    criar_item("incluir", "pasta", valor)
                self.bloqueia(valor, "rede")

    def _sem_disco(self):
        """Falha o teste se algo abrir o caminho: rede disfarçada tem de cair ANTES de tocar o disco (o próprio
        resolve() já seria tráfego SMB, com o hash NTLM do usuário)."""
        from unittest import mock

        def proibido(*a, **k):
            raise AssertionError(f"tocou o disco: {a!r}")
        pilha = __import__("contextlib").ExitStack()
        pilha.enter_context(mock.patch("pathlib.Path.resolve", proibido))
        pilha.enter_context(mock.patch("os.lstat", proibido))
        pilha.enter_context(mock.patch("os.stat", proibido))
        self.addCleanup(pilha.close)
        return pilha

    def test_rede_disfarcada_cai_antes_de_tocar_o_disco(self):
        import os
        valores = ["//servidor.invalid/compartilhada/x"]
        if os.name == "nt":
            valores += ["/\\servidor.invalid\\compartilhada\\x", "\\/servidor.invalid/compartilhada/x",
                        "\\\\?\\UNC\\servidor.invalid\\compartilhada", "\\\\?\\C:\\projeto",
                        "\\\\.\\C:\\projeto", "\\\\servidor.invalid\\compartilhada"]
        for valor in valores:
            with self.subTest(valor):
                with self._sem_disco():
                    with self.assertRaises(ErroEscopo) as erro:
                        criar_item("incluir", "pasta", valor)
                    self.assertIn("rede", str(erro.exception))
                    with self.assertRaises(ErroEscopo):
                        criar_item("excluir", "pasta", valor)
                    self.bloqueia(valor, "")

    def test_ligacao_para_rede_bloqueia_sem_seguir(self):
        """Ligação simbólica (ou junção) no meio do caminho é lida com readlink, sem abrir o destino."""
        import os
        import stat as st
        from types import SimpleNamespace

        from sentinelscope.escopo import _conferir_caminho
        nt = os.name == "nt"
        raiz = "C:\\" if nt else "/"
        sep = "\\" if nt else "/"
        unc = ["\\\\?\\UNC\\servidor.invalid\\c", "\\\\servidor.invalid\\c", "//servidor.invalid/c",
               "\\??\\UNC\\servidor.invalid\\c"] if nt else ["//servidor.invalid/c"]

        def fs(ligacoes):
            def lstat(p):
                chave = os.path.normcase(str(p))
                if chave in ligacoes:
                    return SimpleNamespace(st_mode=st.S_IFLNK, st_reparse_tag=0)
                return SimpleNamespace(st_mode=st.S_IFDIR, st_reparse_tag=0)

            def readlink(p):
                return ligacoes[os.path.normcase(str(p))]
            return {"lstat": lstat, "readlink": readlink}

        link = os.path.normcase(raiz + "proj" + sep + "fuga")
        for destino in unc:
            with self.subTest(destino):
                with self.assertRaises(ErroEscopo) as erro:
                    _conferir_caminho(raiz + "proj" + sep + "fuga" + sep + "src", **fs({link: destino}))
                self.assertIn("rede", str(erro.exception))
        # cadeia: ligação para ligação para rede
        segunda = os.path.normcase(raiz + "outra")
        with self.assertRaises(ErroEscopo):
            _conferir_caminho(raiz + "proj" + sep + "fuga", **fs({link: raiz + "outra", segunda: unc[0]}))
        # laço: para depois de um número fixo de saltos
        with self.assertRaises(ErroEscopo):
            _conferir_caminho(raiz + "proj" + sep + "fuga", **fs({link: raiz + "outra", segunda: link}))
        # ligação local passa
        _conferir_caminho(raiz + "proj" + sep + "fuga" + sep + "src", **fs({link: raiz + "dados"}))
        if nt:  # junção devolve \\?\C:\...: é local
            _conferir_caminho("C:\\proj\\fuga", **fs({link: "\\\\?\\C:\\dados"}))
            with self.assertRaises(ErroEscopo):  # volume sem letra: não dá para conferir
                _conferir_caminho("C:\\proj\\fuga", **fs({link: "\\\\?\\Volume{0000}\\dados"}))

    def test_ligacao_real_para_rede(self):
        import os
        ligacao = self.projeto / "src" / "rede"
        try:
            os.symlink("\\\\servidor.invalid\\c" if os.name == "nt" else "//servidor.invalid/c", ligacao,
                       target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("o sistema não deixou criar ligação simbólica")
        from unittest import mock

        def proibido(*a, **k):
            raise AssertionError("resolve() seguiria a ligação até a rede")
        with mock.patch("pathlib.Path.resolve", proibido):
            self.bloqueia(ligacao / "x", "rede")

    def test_fora_do_escopo_nao_toca_o_disco(self):
        """Quem só lê não descobre o que existe fora do escopo: o motivo é um só, e nada é aberto."""
        arq = self.raiz / "vizinho" / "a.txt"
        arq.write_text("x", encoding="utf-8")
        motivos = set()
        with self._sem_disco():
            for alvo in (self.raiz / "vizinho", self.raiz / "nao-existe", arq, self.raiz / "vizinho" / ".." / "x"):
                motivos.add(self.bloqueia(alvo, "fora do escopo").motivo)
        self.assertEqual(len(motivos), 1, motivos)

    def test_inclusao_larga_demais(self):
        import os
        largas = [Path(self.raiz.anchor), Path.home(), Path.home().parent]
        if os.name == "nt":
            largas.append(Path(os.environ.get("SystemRoot", "C:\\Windows")))
        else:
            largas.append(Path("/etc"))
        for pasta in largas:
            if not pasta.is_dir():
                continue
            with self.subTest(str(pasta)):
                with self.assertRaises(ErroEscopo):
                    criar_item("incluir", "pasta", str(pasta))
        criar_item("excluir", "pasta", str(Path.home()))  # excluir pode ser largo

    def test_inclusao_precisa_existir(self):
        with self.assertRaises(ErroEscopo):
            criar_item("incluir", "pasta", str(self.raiz / "nao-existe"))
        with self.assertRaises(ErroEscopo):
            criar_item("incluir", "pasta", "relativa/demais")

    def test_atalho_simbolico_para_fora_bloqueia(self):
        import os
        ligacao = self.projeto / "src" / "fuga"
        try:
            os.symlink(self.raiz / "vizinho", ligacao, target_is_directory=True)
        except (OSError, NotImplementedError):
            try:  # no Windows sem permissão de ligação simbólica: junção de pasta, que não pede permissão
                import _winapi
                _winapi.CreateJunction(str(self.raiz / "vizinho"), str(ligacao))
            except (ImportError, OSError):
                self.skipTest("o sistema não deixou criar ligação simbólica nem junção")
        self.bloqueia(ligacao, "fora do escopo")

    def test_url_nao_e_pasta_e_pasta_nao_e_url(self):
        self.bloqueia("http://127.0.0.1:8771/", "absoluto")
        d = self.escopo.verificar_url(str(self.projeto), ResolvedorSimulado({}))
        self.assertFalse(d.permitido)

    def test_hash_muda_com_a_pasta(self):
        outro = Escopo.de_lista([("incluir", "pasta", str(self.projeto / "src"))])
        self.assertNotEqual(self.escopo.hash, outro.hash)

    def test_nao_maiusculas_no_windows(self):
        import os
        if os.name != "nt":
            self.skipTest("só o Windows ignora maiúsculas no caminho")
        self.ok(str(self.projeto / "src").upper())
        self.bloqueia(str(self.projeto / "SEGREDOS"), "excluída")


if __name__ == "__main__":
    unittest.main()
