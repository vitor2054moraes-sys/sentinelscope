"""Exceções comuns. `Negado` NÃO é subclasse de OSError/PermissionError de propósito: uma recusa por regra de
segurança nunca pode ser confundida com um erro de rede e engolida por um `except OSError`."""


class Negado(Exception):
    """Ação recusada por regra de segurança (permissão, autorização, período, escopo, conexão)."""
