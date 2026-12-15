"""SentinelScope: avaliação de segurança AUTORIZADA, self-hosted e defensiva.

Etapa 1: projetos com autorização, escopo, auditoria, limites e a checagem passiva própria.
Testes ativos e ferramentas externas ficam desligados (ver docs/03_matriz_ferramentas.md).
"""

__version__ = "0.1.0"

# Nesta etapa o cliente HTTP só conecta em loopback, mesmo que o escopo permita outro IP.
# Mudar isto é decisão do adm, em outra sessão (docs/05_seguranca_ameacas_testes.md, "Portão").
SO_LOOPBACK = True
