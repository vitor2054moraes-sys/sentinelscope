"""Papéis e permissões (tabela em docs/05_seguranca_ameacas_testes.md, seção "Papéis")."""
from __future__ import annotations

from dataclasses import dataclass

from .erros import Negado

PAPEIS = ("admin", "aprovador", "operador", "leitor")

PERMISSOES: dict[str, frozenset[str]] = {
    "usuario.gerenciar": frozenset({"admin"}),
    "projeto.criar": frozenset({"admin", "aprovador"}),
    "escopo.editar": frozenset({"admin", "aprovador"}),
    "execucao.solicitar": frozenset({"operador"}),
    "execucao.aprovar": frozenset({"aprovador"}),
    "execucao.iniciar": frozenset({"operador"}),
    "execucao.controlar": frozenset({"admin", "aprovador", "operador"}),  # pausar, retomar, parar
    "achado.decidir": frozenset({"aprovador", "operador"}),
    "relatorio.gerar": frozenset({"admin", "aprovador", "operador"}),   # sai do app, para o cliente: o leitor só vê a tela
    "ler": frozenset(PAPEIS),
}


class PermissaoNegada(Negado):
    pass


@dataclass(frozen=True)
class Usuario:
    id: int
    nome: str
    papeis: frozenset[str]

    def pode(self, permissao: str) -> bool:
        if permissao not in PERMISSOES:
            raise KeyError(f"permissão desconhecida: {permissao}")
        return bool(self.papeis & PERMISSOES[permissao])


def exigir(usuario: Usuario | None, permissao: str) -> Usuario:
    if usuario is None:
        raise PermissaoNegada("usuário não autenticado")
    if not usuario.pode(permissao):
        raise PermissaoNegada(f"{usuario.nome} não tem permissão para {permissao}")
    return usuario
