# Laboratório local

App pequeno, **intencionalmente mal configurado**, feito com a biblioteca padrão do Python para treinar e testar a
checagem passiva do SentinelScope.

> **Só para o loopback.** O servidor recusa escutar em qualquer endereço que não seja `127.0.0.0/8` ou `::1`
> (o código levanta erro). Não exponha este app na rede, não o coloque atrás de um proxy público e não o use como
> modelo de app de verdade.

## Como subir

```
python -m laboratorio.servidor_lab            # http://127.0.0.1:8771/
python -m laboratorio.servidor_lab --porta 0  # porta livre escolhida pelo sistema
```

Ctrl+C para parar. Os testes sobem o laboratório sozinhos, numa porta livre, e o derrubam no fim.

## O que está mal configurado (de propósito)

| Rota | O que a checagem passiva deve achar |
|---|---|
| `/` | sem `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`/`frame-ancestors`, `Referrer-Policy`; cookie `sessao_lab` sem `HttpOnly`, `Secure` e `SameSite`; cookie `preferencia` sem `Secure` |
| todas | banner de versão fictício em `Server` (`LabServidor/2.4.1`) e `X-Powered-By` (`LabFramework/0.9.3`) |
| `/erro` | página de erro verbosa (HTTP 500) com rastreamento de pilha fictício e um "segredo" de mentira gerado na hora; a evidência gravada precisa mostrar o valor **redigido** |
| `/antigo` | redirecionamento fixo (301) para `/`, para testar o tratamento de redirecionamento |
| `/sobre`, `/saude` | páginas simples |

## O que ele NÃO tem

Nenhuma falha explorável: nenhuma entrada do visitante é usada (sem SQL, comando, leitura de arquivo, upload ou
parâmetro refletido na página) e o redirecionamento não aceita destino vindo de fora. O valor de "senha" e de
"token" que aparece em `/erro` é aleatório, gerado a cada vez que o servidor sobe.
