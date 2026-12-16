"""Checagem passiva própria do SentinelScope (o único executor ligado na Etapa 1).

Um GET por URL pedida, cada uma passando antes pelo validador de escopo e pelo controle de limites. A resposta é
só OBSERVADA: cabeçalhos de segurança, flags de cookie, banner de versão e página de erro verbosa. Nenhuma entrada
é manipulada, nenhum formulário é enviado.

Redirecionamento: por padrão não é seguido (o destino é conferido no escopo e anotado). Com
`max_redirecionamentos` > 0 (teto 3), só um destino DENTRO do escopo é visitado, e cada salto conta nos limites;
destino fora do escopo é bloqueado sem nenhuma conexão.
"""
from __future__ import annotations

import hashlib
import http.client
import re
from dataclasses import dataclass, field
from typing import Callable

from .escopo import Decisao, ErroEscopo, Escopo, Resolvedor, UrlNormalizada, resolver_referencia
from .http_fixado import ConexaoRecusada, FabricaConexao, RespostaHttp, fabrica_padrao, get_fixado
from .limites import ControleExecucao, ExecucaoParada, LimiteDoAlvo
from .projetos import ForaDoPeriodo
from .redacao import redigir_cabecalho, redigir_texto, redigir_url

FERRAMENTA = "checagem-passiva"
MAX_REDIRECIONAMENTOS = 3
MAX_EVIDENCIA = 4096

LIMITACAO_GERAL = ("Baseado em uma única resposta a um GET. Outras rotas, métodos ou usuários podem ter "
                   "configuração diferente, e um proxy ou CDN pode mudar os cabeçalhos. Confirme manualmente.")


@dataclass
class Achado:
    regra_id: str
    titulo: str
    severidade: str
    confianca: str
    ativo: str
    local: str
    descricao: str
    impacto: str
    recomendacao: str
    limitacoes: str
    evidencia: str
    por_url: bool = False

    @property
    def chave_dedup(self) -> str:
        base = "|".join([self.regra_id, self.ativo, self.local if self.por_url else ""])
        return hashlib.sha256(base.encode("utf-8")).hexdigest()


@dataclass
class ResultadoChecagem:
    achados: list[Achado] = field(default_factory=list)
    requisicoes: int = 0
    bloqueios: list[dict] = field(default_factory=list)
    erros: list[dict] = field(default_factory=list)
    redirecionamentos: list[dict] = field(default_factory=list)
    parada: str = ""
    alvos_feitos: list[str] = field(default_factory=list)  # na ordem; um alvo interrompido no meio não entra

    def resumo(self) -> dict:
        return {"requisicoes": self.requisicoes, "bloqueios": len(self.bloqueios), "erros": len(self.erros),
                "achados": len(self.achados), "redirecionamentos": len(self.redirecionamentos),
                "parada": self.parada}


# --------------------------------------------------------------------------------------------- regras

def _evidencia(resp: RespostaHttp, nomes: tuple[str, ...] = (), trecho: str = "") -> str:
    linhas = [f"GET {redigir_url(resp.url)} -> HTTP {resp.status} {resp.motivo}"]
    for n, v in resp.cabecalhos:
        if not nomes or n.lower() in nomes:
            linhas.append(f"{n}: {redigir_cabecalho(n, v)}")
    if trecho:
        linhas += ["", "Trecho do corpo (redigido):", redigir_texto(trecho)]
    texto = "\n".join(linhas)
    return texto if len(texto) <= MAX_EVIDENCIA else texto[: MAX_EVIDENCIA - 20] + "\n[...cortado]"


def _e_html(resp: RespostaHttp) -> bool:
    return "text/html" in (resp.cabecalho("Content-Type") or "").lower()


CABECALHOS_REGRAS = [
    # (regra, cabeçalho, só HTML?, só HTTPS?, severidade, título, impacto, recomendação)
    ("cabecalho-csp-ausente", "content-security-policy", True, False, "media",
     "Content-Security-Policy ausente",
     "Sem CSP, uma falha de injeção de script (XSS) tem efeito maior: o navegador executa qualquer script.",
     "Defina uma Content-Security-Policy restritiva (comece por default-src 'self' e ajuste)."),
    ("cabecalho-nosniff-ausente", "x-content-type-options", False, False, "baixa",
     "X-Content-Type-Options ausente",
     "O navegador pode adivinhar o tipo do conteúdo (MIME sniffing) e interpretar um arquivo como script.",
     "Envie X-Content-Type-Options: nosniff em todas as respostas."),
    ("cabecalho-referrer-ausente", "referrer-policy", True, False, "informativa",
     "Referrer-Policy ausente",
     "A URL completa (com parâmetros) pode vazar para outros sites no cabeçalho Referer.",
     "Envie Referrer-Policy: no-referrer ou strict-origin-when-cross-origin."),
    ("cabecalho-hsts-ausente", "strict-transport-security", False, True, "baixa",
     "Strict-Transport-Security ausente",
     "Sem HSTS, o primeiro acesso pode ser rebaixado para HTTP por quem está no meio do caminho.",
     "Envie Strict-Transport-Security com max-age longo depois de confirmar que todo o site funciona em HTTPS."),
]


def _regra_enquadramento(url: UrlNormalizada, resp: RespostaHttp) -> list[Achado]:
    if not _e_html(resp):
        return []
    csp = (resp.cabecalho("Content-Security-Policy") or "").lower()
    if resp.cabecalho("X-Frame-Options") or "frame-ancestors" in csp:
        return []
    return [Achado("cabecalho-enquadramento-ausente", "Proteção contra enquadramento ausente", "baixa", "media",
                   url.ativo, redigir_url(url.texto()),
                   "Nem X-Frame-Options nem a diretiva frame-ancestors da CSP foram enviados.",
                   "A página pode ser posta dentro de um iframe de outro site (clickjacking).",
                   "Envie Content-Security-Policy: frame-ancestors 'none' (ou 'self'); X-Frame-Options: DENY "
                   "como apoio para navegadores antigos.",
                   LIMITACAO_GERAL, _evidencia(resp, ("content-type", "x-frame-options", "content-security-policy")))]


def _regras_cabecalhos(url: UrlNormalizada, resp: RespostaHttp) -> list[Achado]:
    achados = []
    for regra, nome, so_html, so_https, sev, titulo, impacto, recomendacao in CABECALHOS_REGRAS:
        if (so_html and not _e_html(resp)) or (so_https and url.esquema != "https"):
            continue
        if resp.cabecalho(nome) is None:
            achados.append(Achado(regra, titulo, sev, "alta", url.ativo, redigir_url(url.texto()),
                                  f"A resposta não traz o cabeçalho {nome}.", impacto, recomendacao,
                                  LIMITACAO_GERAL, _evidencia(resp, ("content-type",))))
    return achados + _regra_enquadramento(url, resp)


def _atributos_cookie(valor: str) -> tuple[str, set[str], dict[str, str]]:
    partes = [p.strip() for p in valor.split(";")]
    nome = partes[0].split("=", 1)[0].strip()
    flags, atributos = set(), {}
    for p in partes[1:]:
        chave, igual, v = p.partition("=")
        chave = chave.strip().lower()
        if igual:
            atributos[chave] = v.strip().lower()
        else:
            flags.add(chave)
    return nome, flags, atributos


def _regras_cookies(url: UrlNormalizada, resp: RespostaHttp) -> list[Achado]:
    achados = []
    for valor in resp.todos("Set-Cookie"):
        nome, flags, atributos = _atributos_cookie(valor)
        if not nome:
            continue
        evid = f"GET {redigir_url(resp.url)} -> HTTP {resp.status}\nSet-Cookie: {redigir_cabecalho('Set-Cookie', valor)}"
        local = redigir_url(url.texto())
        lim = (LIMITACAO_GERAL + " Um cookie sem dado sensível (ex.: preferência de tema) pode não precisar da flag; "
               "avalie o uso do cookie antes de priorizar.")
        if "httponly" not in flags:
            achados.append(Achado(f"cookie-sem-httponly:{nome}", f"Cookie {nome} sem HttpOnly", "media", "alta",
                                  url.ativo, local, f"O cookie {nome} é legível por JavaScript.",
                                  "Uma falha de XSS consegue ler o cookie (por exemplo, uma sessão).",
                                  "Marque cookies de sessão e de autenticação com HttpOnly.", lim, evid))
        if "secure" not in flags:
            achados.append(Achado(f"cookie-sem-secure:{nome}", f"Cookie {nome} sem Secure",
                                  "media" if url.esquema == "https" else "baixa", "alta", url.ativo, local,
                                  f"O cookie {nome} pode ser enviado por HTTP sem criptografia.",
                                  "Quem observa a rede pode ver o cookie em uma conexão HTTP.",
                                  "Marque o cookie com Secure e sirva o site só por HTTPS.", lim, evid))
        if "samesite" not in atributos:
            achados.append(Achado(f"cookie-sem-samesite:{nome}", f"Cookie {nome} sem SameSite", "baixa", "alta",
                                  url.ativo, local, f"O cookie {nome} não declara SameSite.",
                                  "O comportamento contra requisições de outros sites (CSRF) fica por conta do "
                                  "padrão de cada navegador.",
                                  "Declare SameSite=Lax (ou Strict) explicitamente.", lim, evid))
    return achados


_VERSAO = re.compile(r"\d+\.\d+")
BANNERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator")


def _regras_banner(url: UrlNormalizada, resp: RespostaHttp) -> list[Achado]:
    achados = []
    for nome in BANNERS:
        valor = resp.cabecalho(nome)
        if valor and (_VERSAO.search(valor) or nome != "server"):
            achados.append(Achado(f"banner-versao:{nome}", f"Banner de versão no cabeçalho {nome}", "baixa", "alta",
                                  url.ativo, redigir_url(url.texto()),
                                  f"O cabeçalho {nome} revela software e versão: {redigir_texto(valor)[:120]}",
                                  "Facilita procurar falhas conhecidas daquela versão; não é falha sozinho.",
                                  f"Remova ou generalize o cabeçalho {nome} e mantenha o software atualizado.",
                                  LIMITACAO_GERAL + " A versão anunciada pode ser falsa ou desatualizada.",
                                  _evidencia(resp, (nome,))))
    return achados


ASSINATURAS_ERRO = [
    ("Traceback (most recent call last)", "rastreamento de pilha do Python"),
    ("Exception in thread", "exceção de Java"),
    ("at java.", "rastreamento de pilha de Java"),
    ("Stack trace:", "rastreamento de pilha"),
    ("Fatal error:", "erro fatal de PHP"),
    ("SQLSTATE[", "erro de banco de dados"),
    ("Server Error in '/' Application", "página de erro de ASP.NET"),
]


def _regra_erro_verboso(url: UrlNormalizada, resp: RespostaHttp) -> list[Achado]:
    corpo = resp.corpo.decode("utf-8", errors="replace")
    for assinatura, tipo in ASSINATURAS_ERRO:
        pos = corpo.find(assinatura)
        if pos >= 0:
            trecho = corpo[max(0, pos - 200): pos + 600]
            return [Achado("erro-verboso", "Página de erro verbosa", "media", "media", url.ativo,
                           redigir_url(url.texto()),
                           f"A resposta HTTP {resp.status} mostra {tipo} ao visitante.",
                           "Detalhes internos (caminhos, versões, trechos de código, às vezes configuração) ajudam "
                           "quem ataca a planejar o próximo passo.",
                           "Desligue o modo de depuração em produção e mostre uma página de erro genérica; "
                           "registre o detalhe só no log do servidor.",
                           LIMITACAO_GERAL + " A assinatura procurada é textual: pode haver falso positivo em "
                           "páginas que falam de erros (documentação, por exemplo).",
                           _evidencia(resp, ("content-type",), trecho), por_url=True)]
    return []


def analisar_resposta(url: UrlNormalizada, resp: RespostaHttp) -> list[Achado]:
    return (_regras_cabecalhos(url, resp) + _regras_cookies(url, resp) + _regras_banner(url, resp)
            + _regra_erro_verboso(url, resp))


# --------------------------------------------------------------------------------------------- executor

class ChecagemPassiva:
    def __init__(self, escopo: Escopo, controle: ControleExecucao, resolvedor: Resolvedor, *,
                 registrar: Callable[..., None] | None = None, antes_de_cada: Callable[[], None] | None = None,
                 fabrica: FabricaConexao = fabrica_padrao, max_redirecionamentos: int = 0,
                 so_loopback: bool | None = None):
        if not 0 <= max_redirecionamentos <= MAX_REDIRECIONAMENTOS:
            raise ValueError(f"max_redirecionamentos entre 0 e {MAX_REDIRECIONAMENTOS}")
        self.escopo = escopo
        self.controle = controle
        self.resolvedor = resolvedor
        self.registrar = registrar or (lambda **_: None)
        self.antes_de_cada = antes_de_cada or (lambda: None)
        self.fabrica = fabrica
        self.max_redirecionamentos = max_redirecionamentos
        self.so_loopback = so_loopback

    def _bloquear(self, res: ResultadoChecagem, decisao: Decisao, acao: str = "requisicao.bloqueada") -> None:
        item = {"alvo": redigir_url(decisao.alvo), "motivo": decisao.motivo}
        res.bloqueios.append(item)
        self.registrar(acao=acao, resultado="bloqueado", detalhes=item)

    def _uma(self, res: ResultadoChecagem, decisao: Decisao) -> RespostaHttp | None:
        self.antes_de_cada()  # falha cedo, sem ocupar vaga
        url = decisao.url
        with self.controle.requisicao(url.ativo):
            # de novo DEPOIS da espera: uma pausa ou a espera da taxa podem durar minutos, e o período (ou o escopo)
            # pode vencer nesse meio. A conferência que vale é a da hora de conectar.
            self.antes_de_cada()
            # registrada antes de conectar: se a requisição falhar, ou o processo cair com ela no ar, ela conta igual
            # para os tetos aprovados quando a execução continuar (veja Servico._requisicoes_feitas)
            self.registrar(acao="requisicao.tentada", resultado="ok",
                           detalhes={"url": redigir_url(url.texto()), "ativo": url.ativo})
            resp = get_fixado(decisao, tempo_limite=self.controle.limites.tempo_limite_s, fabrica=self.fabrica,
                              so_loopback=self.so_loopback)
        res.requisicoes += 1
        self.registrar(acao="requisicao.feita", resultado="ok",
                       detalhes={"url": redigir_url(url.texto()), "ativo": url.ativo, "ip": resp.ip,
                                 "status": resp.status})
        return resp

    def executar(self, alvos: list[str], ao_terminar_alvo=None) -> ResultadoChecagem:
        """`ao_terminar_alvo(alvo, achados_novos, res)` é chamado quando cada alvo termina (com ou sem achado): quem
        chama grava na hora, e um processo que cai no meio não perde o que já foi feito."""
        res = ResultadoChecagem()
        vistos: dict[str, Achado] = {}
        entregues: set[str] = set()
        try:
            for alvo in alvos:
                self._um_alvo(res, alvo, vistos)
                res.alvos_feitos.append(alvo)
                if ao_terminar_alvo is not None:
                    novos = [a for k, a in vistos.items() if k not in entregues]
                    entregues.update(a.chave_dedup for a in novos)
                    ao_terminar_alvo(alvo, novos, res)
        except (ExecucaoParada, ForaDoPeriodo) as e:  # parada, limite global ou período vencido: para tudo
            res.parada = str(e)
            self.registrar(acao="execucao.interrompida", resultado="ok", detalhes={"motivo": str(e)})
        res.achados = list(vistos.values())
        return res

    def _um_alvo(self, res: ResultadoChecagem, alvo: str, vistos: dict[str, Achado]) -> None:
        """Um alvo (com os redirecionamentos seguidos). Parada, limite global e período vencido sobem para executar."""
        decisao = self.escopo.verificar_url(alvo, self.resolvedor)
        saltos = 0
        while True:
            if not decisao.permitido:
                self._bloquear(res, decisao, "redirecionamento.bloqueado" if saltos else "requisicao.bloqueada")
                break
            try:
                resp = self._uma(res, decisao)
            except LimiteDoAlvo as e:
                res.erros.append({"alvo": redigir_url(decisao.alvo), "erro": str(e)})
                self.registrar(acao="requisicao.limite_do_alvo", resultado="negado",
                               detalhes={"alvo": redigir_url(decisao.alvo), "erro": str(e)})
                break
            except (ConexaoRecusada, ErroEscopo) as e:
                self._bloquear(res, Decisao(False, str(e), decisao.alvo))
                break
            except (OSError, ValueError, http.client.HTTPException) as e:  # conexão recusada, tempo, resposta inválida
                erro = {"alvo": redigir_url(decisao.alvo), "erro": f"{type(e).__name__}: {redigir_texto(str(e))}"}
                res.erros.append(erro)
                self.registrar(acao="requisicao.erro", resultado="erro", detalhes=erro)
                break
            for a in analisar_resposta(decisao.url, resp):
                vistos.setdefault(a.chave_dedup, a)
            destino_txt = resp.cabecalho("Location") if 300 <= resp.status < 400 else None
            if not destino_txt:
                break
            try:
                destino = resolver_referencia(decisao.url, destino_txt)
                nova = self.escopo.verificar_url(destino, self.resolvedor)
            except ErroEscopo as e:
                nova = Decisao(False, f"Location recusado: {e}", destino_txt, None, (), self.escopo.hash)
            seguido = nova.permitido and saltos < self.max_redirecionamentos
            registro = {"de": redigir_url(decisao.url.texto()), "para": redigir_url(nova.alvo),
                        "dentro_do_escopo": nova.permitido, "seguido": seguido, "motivo": nova.motivo}
            res.redirecionamentos.append(registro)
            if not nova.permitido:
                self._bloquear(res, nova, "redirecionamento.bloqueado")
                break
            if not seguido:
                self.registrar(acao="redirecionamento.anotado", resultado="ok", detalhes=registro)
                break
            saltos += 1
            decisao = nova
