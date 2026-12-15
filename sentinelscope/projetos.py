"""Regras puras de projeto e autorização: frases de confirmação e período permitido."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from .erros import Negado

DURACAO_MAXIMA = timedelta(days=366)


class AutorizacaoAusente(Negado):
    """Falta a confirmação explícita, ou ela não confere."""


class ForaDoPeriodo(Negado):
    """O projeto não está dentro do período autorizado."""


class DadosInvalidos(ValueError):
    pass


def frase_criacao(nome_projeto: str) -> str:
    return f"Confirmo que tenho autorização por escrito para avaliar os ativos do projeto {nome_projeto}"


def frase_execucao(nome_projeto: str) -> str:
    return f"Confirmo que esta execução está dentro do escopo e do período autorizados do projeto {nome_projeto}"


def conferir_frase(digitada: str | None, esperada: str) -> str:
    if not isinstance(digitada, str) or " ".join(digitada.split()) != esperada:
        raise AutorizacaoAusente(f"confirmação explícita ausente ou diferente; digite exatamente: {esperada}")
    return esperada


def ler_horario(texto: str) -> datetime:
    """Horário ISO 8601 COM fuso (ex.: 2026-12-15T14:00:00Z). Sem fuso é recusado: período ambíguo."""
    if not isinstance(texto, str):
        raise DadosInvalidos("horário precisa ser texto ISO 8601")
    try:
        dt = datetime.fromisoformat(texto.replace("Z", "+00:00"))
    except ValueError:
        raise DadosInvalidos(f"horário inválido: {texto!r}") from None
    if dt.tzinfo is None:
        raise DadosInvalidos(f"horário sem fuso: {texto!r} (use Z ou +00:00)")
    return dt.astimezone(timezone.utc).replace(microsecond=0)  # o banco guarda em segundos: compara igual a ele


def formatar_horario(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class Periodo:
    inicio: datetime
    fim: datetime

    @classmethod
    def de_texto(cls, inicio: str, fim: str) -> "Periodo":
        p = cls(ler_horario(inicio), ler_horario(fim))
        if not p.inicio < p.fim:
            raise DadosInvalidos("o início do período precisa ser antes do fim")
        if p.fim - p.inicio > DURACAO_MAXIMA:
            raise DadosInvalidos("período autorizado maior que 366 dias: renove a autorização em outro projeto")
        return p

    def contem(self, quando: datetime) -> bool:
        return self.inicio <= quando < self.fim

    def exigir_dentro(self, quando: datetime) -> None:
        if not self.contem(quando):
            raise ForaDoPeriodo(f"fora do período autorizado ({formatar_horario(self.inicio)} a "
                                f"{formatar_horario(self.fim)}); agora: {formatar_horario(quando)}")


def texto_obrigatorio(nome: str, valor, maximo: int = 500) -> str:
    if not isinstance(valor, str) or not valor.strip():
        raise DadosInvalidos(f"{nome} é obrigatório")
    valor = " ".join(valor.split())
    if len(valor) > maximo:
        raise DadosInvalidos(f"{nome} passa de {maximo} caracteres")
    return valor
