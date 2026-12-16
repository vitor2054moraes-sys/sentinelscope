"""Adaptadores das ferramentas externas: SÓ DESENHADOS nesta etapa, todos desligados.

Nenhuma ferramenta externa está instalada, e ligar qualquer uma depende do portão descrito em
docs/05_seguranca_ameacas_testes.md (testes verdes, porteiro de escopo, Docker com o ok do adm, documentação
oficial lida e o ok explícito do adm). Fatos de cada ferramenta (opções, licença, versão) estão como "a confirmar na
documentação oficial" em docs/03_matriz_ferramentas.md.

A interface futura (`Adaptador`) já fica escrita para orientar quem implementar:
- `montar_argumentos` devolve LISTA de argumentos (nunca texto para shell), com alvos vindos só de decisões de escopo;
- `normalizar` transforma a saída estruturada da ferramenta em achados, sempre passando pela redação.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, Sequence

from .erros import Negado
from .escopo import Decisao
from .limites import Limites


class FerramentaDesligada(Negado):
    pass


@dataclass(frozen=True)
class FichaFerramenta:
    id: str
    nome: str
    finalidade: str
    risco: str
    motivo_desligada: str
    ligada: bool = False
    tipo: str = "web"       # web (alvo URL) ou codigo (alvo pasta local)


class Adaptador(Protocol):  # interface futura; nenhuma implementação real nesta etapa
    ficha: FichaFerramenta

    def montar_argumentos(self, alvos: Sequence[Decisao], limites: Limites) -> list[str]: ...

    def normalizar(self, saida: bytes) -> list[dict]: ...


_SEM_INSTALACAO = "não instalada; ligar depende do portão de testes ativos e do ok do adm"

CATALOGO: tuple[FichaFerramenta, ...] = (
    FichaFerramenta("subfinder", "ProjectDiscovery Subfinder", "descoberta passiva de subdomínios", "R0",
                    f"faz tráfego para fontes de terceiros (rede externa proibida nesta etapa); {_SEM_INSTALACAO}"),
    FichaFerramenta("httpx", "ProjectDiscovery httpx", "identificação de serviços HTTP/HTTPS", "R1",
                    f"falta o porteiro de escopo e a imagem fixada; {_SEM_INSTALACAO}"),
    FichaFerramenta("katana", "ProjectDiscovery Katana", "crawling de páginas e endpoints", "R2",
                    f"crawler acha links fora do escopo por natureza; sem o porteiro não liga; {_SEM_INSTALACAO}"),
    FichaFerramenta("nuclei", "ProjectDiscovery Nuclei", "verificações por templates", "R1-R3",
                    f"falta curadoria dos templates e prova de que os intrusivos ficam de fora; {_SEM_INSTALACAO}"),
    FichaFerramenta("zap", "OWASP ZAP", "spider e scanner passivo/ativo", "R1-R3",
                    "não instalado; o Java deste computador é o 8, e o ZAP atual pede um mais novo (conferir a "
                    "versão mínima na documentação oficial). Instalar pede o ok do adm. O scanner ativo envia "
                    "entradas de ataque: só depois do portão de testes ativos; antes disso, no máximo spider e "
                    "passivo contra o laboratório"),
    FichaFerramenta("ffuf", "ffuf", "descoberta controlada de conteúdo e parâmetros", "R2",
                    f"volume alto por natureza; nunca em login (brute force é proibido); {_SEM_INSTALACAO}"),
    FichaFerramenta("testssl", "testssl.sh", "avaliação de TLS/SSL", "R2",
                    f"falta separar, pela documentação oficial, o que é só leitura de configuração; {_SEM_INSTALACAO}"),
    FichaFerramenta("naabu", "Naabu", "portas, só com autorização expressa", "R3",
                    f"varredura de portas exige autorização expressa no projeto; {_SEM_INSTALACAO}"),
    FichaFerramenta("nmap", "Nmap", "portas, só com autorização expressa", "R3",
                    f"varredura de portas exige autorização expressa no projeto; {_SEM_INSTALACAO}"),
    FichaFerramenta("semgrep", "Semgrep", "análise estática do código (SAST)", "R0",
                    "não instalado; instalar (pacote do Python, versão fixada com 2+ semanas) pede o ok do adm. Só "
                    "com regras locais e métricas desligadas: a configuração automática baixa regras da internet",
                    tipo="codigo"),
    FichaFerramenta("mobsf", "MobSF", "análise de app de celular (APK, IPA)", "R0",
                    "não instalado; o caminho oficial usa Docker, que não existe neste computador, e não há app de "
                    "celular no escopo. Instalar pede o ok do adm", tipo="codigo"),
)


def ficha(id_ferramenta: str) -> FichaFerramenta:
    for f in CATALOGO:
        if f.id == id_ferramenta:
            return f
    raise KeyError(f"ferramenta desconhecida: {id_ferramenta}")


class AdaptadorDesligado:
    """Ocupa o lugar do adaptador real: qualquer tentativa de uso é recusada com o motivo."""

    def __init__(self, ficha_: FichaFerramenta):
        self.ficha = ficha_

    def _recusar(self, *_args, **_kwargs):
        raise FerramentaDesligada(f"{self.ficha.nome} está desligada: {self.ficha.motivo_desligada}")

    montar_argumentos = _recusar
    normalizar = _recusar
    executar = _recusar


def obter(id_ferramenta: str) -> AdaptadorDesligado:
    return AdaptadorDesligado(ficha(id_ferramenta))
