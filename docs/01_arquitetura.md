# 1. Arquitetura e fluxo de dados

Entregável 1 da especificação ("diagrama textual da arquitetura e fluxo de dados"). Escrito em 15/12/2026, antes de
qualquer código.

## Princípios

1. **Escopo antes de tudo.** Nenhum componente abre conexão sem uma decisão do validador de escopo. A decisão é
   tomada uma vez, sobre o alvo já normalizado, e o que se conecta é exatamente o que foi aprovado (o IP fica fixado
   na decisão: não há segunda resolução de DNS entre a checagem e o uso).
2. **Passivo por padrão.** O único executor ligado nesta etapa é a checagem passiva própria (um GET por URL). Toda
   ferramenta externa começa desligada; ligar exige teste automatizado verde, configuração de intensidade e o ok do
   adm.
3. **Duas chaves.** Criar projeto e iniciar execução exigem confirmação explícita de autorização; execução exige
   também aprovação de quem tem o papel de aprovador.
4. **Tudo auditado, nada secreto no registro.** Cada ação gera um evento na trilha só de acréscimo, encadeada por
   hash; o que vai para o registro e para as evidências passa antes pela redação de segredos.
5. **Isolamento.** Cada ferramenta (no futuro) roda num container sem privilégio, numa rede interna sem saída, e só
   alcança o alvo por um porteiro de escopo que repete a checagem conexão por conexão.

## Diagrama (alvo final; o que existe nesta etapa está marcado com [E1])

```
 Navegador (só 127.0.0.1)
 ┌────────────────────────────────────┐
 │ Interface estática [E1: ligada à   │
 │ API local, sem CDN]                │
 └───────────────┬────────────────────┘
                 │ HTTP local, token no cabeçalho (nunca em cookie)
                 ▼
 ┌──────────────────────────────────────────────────────────────────────┐
 │ API local (http.server, presa em 127.0.0.1)                     [E1] │
 │  - confere Host e Origin (contra DNS rebinding na própria API)       │
 │  - autenticação por token; papéis: admin, aprovador, operador, leitor│
 │  - projetos + autorização (responsável, objetivo, período)           │
 │  - validador de escopo (allowlist + exclusões)                       │
 │  - limites (taxa, concorrência, duração, requisições) e controle     │
 │    de pausa / retomada / parada                                      │
 │  - redação de segredos                                               │
 │  - trilha de auditoria encadeada por hash                            │
 └───────┬──────────────────────────┬───────────────────────┬──────────┘
         │ grava                    │ enfileira tarefa      │ lê/escreve
         ▼                          ▼ (alvos já validados)  ▼
 ┌───────────────┐        ┌────────────────────────┐   ┌─────────────────────────┐
 │ Banco SQLite  │        │ Fila de tarefas        │   │ Evidências (arquivos)   │
 │ [E1]          │        │ [E1: em processo;      │   │ redigidas, nome = sha256│
 │ projetos,     │        │  futura: a decidir]    │   │ retenção configurável   │
 │ escopo,       │        └──────────┬─────────────┘   │ [planejado]             │
 │ execuções,    │                   │                 └─────────────────────────┘
 │ achados,      │                   ▼
 │ auditoria     │        ┌────────────────────────────────────────────────┐
 └───────────────┘        │ Workers (um por ferramenta ou classe)          │
                          │  [E1] checagem passiva própria (em processo)   │
                          │  [planejado, DESLIGADOS] adaptadores: Subfinder│
                          │  httpx, Katana, Nuclei, ZAP, ffuf, testssl.sh, │
                          │  Naabu/Nmap — cada um em container sem         │
                          │  privilégio, rede interna sem saída            │
                          └──────────┬─────────────────────────────────────┘
                                     │ toda conexão de saída
                                     ▼
                          ┌────────────────────────────────────────────────┐
                          │ Porteiro de escopo (proxy de saída) [planejado]│
                          │  repete a checagem de escopo por conexão,      │
                          │  aplica limites por alvo, registra e bloqueia  │
                          └──────────┬─────────────────────────────────────┘
                                     ▼
                          ┌────────────────────────────────────────────────┐
                          │ Alvos autorizados                              │
                          │  [E1] SÓ o laboratório local em 127.0.0.1      │
                          └────────────────────────────────────────────────┘

 Saída do normalizador → Achados (dedup por regra + ativo) → Remediação → Revalidação → Relatórios (HTML/JSON/CSV)
```

## Fluxo de dados, passo a passo (o fluxo do produto da especificação)

| # | Passo do produto | Entra | Controle aplicado | Sai | Etapa |
|---|---|---|---|---|---|
| 1 | Criar projeto e registrar autorização | responsável, objetivo, período, referência do documento de autorização, frase de confirmação | papel (admin ou aprovador), confirmação explícita, período coerente (início < fim, duração máxima) | `projetos` + evento de auditoria | E1 |
| 2 | Definir e validar escopo | itens de inclusão e exclusão | validador: curinga largo, range público, porta, notação de IP; exclusão vence | `escopo_itens` + hash do escopo na auditoria | E1 |
| 3 | Descoberta passiva de ativos | resultados de fonte passiva | resultado entra como **proposto**, nunca como alvo | `ativos` (estado proposto) | planejado |
| 4 | Revisar e aprovar ativos | ativo proposto | aprovador decide; só ativo aprovado e dentro do escopo vira alvo | `ativos` (aprovado/rejeitado) | planejado |
| 5 | Verificar serviços web, inventário | alvos aprovados | escopo + limites + porteiro | `endpoints` | planejado |
| 6 | Análises passivas; depois ativas selecionadas | execução solicitada | período, confirmação do operador, aprovação, limites; ativo exige aprovação de outra pessoa e o ok do adm | `execucoes`, achados, evidências | E1: só passiva própria |
| 7 | Normalizar e deduplicar achados | saída da ferramenta | chave de deduplicação (regra + ativo + local) | `achados` ligados a `evidencias` | E1 (passiva) |
| 8 | Severidade, confiança, impacto, recomendação | achado normalizado | severidade sempre com rótulo de texto; limitações escritas | tela de achados | E1 |
| 9 | Aceito / corrigido / falso positivo | decisão humana | justificativa obrigatória; auditoria | `achados.status` + evento | E1 |
| 10 | Revalidar correção | achado corrigido | só checagens seguras (passivas) | nova execução ligada ao achado | E1: a tela prepara um pedido passivo do mesmo endereço; o vínculo com o achado é planejado |
| 11 | Exportar relatório | achados, evidências redigidas | redação antes de exportar | HTML, JSON, CSV | E1: JSON e CSV montados na interface; HTML planejado |

## Fronteiras de confiança

1. **Navegador → API.** A API só escuta em 127.0.0.1, recusa `Host` diferente de `127.0.0.1:<porta>` ou
   `localhost:<porta>` e recusa `Origin` de outro lugar. Isso fecha o caminho de um site qualquer aberto no navegador
   do operador usar a API por DNS rebinding ou formulário (CSRF). O token vai em cabeçalho, nunca em cookie.
2. **API → rede.** Só o cliente HTTP do SentinelScope (`sentinelscope/http_fixado.py`) abre conexão, sempre para o IP
   fixado pela decisão do escopo, sem seguir redirecionamento sozinho e com tamanho máximo de resposta.
3. **Worker → rede (futuro).** O worker não tem rota para fora: só fala com o porteiro, que decide de novo. Uma
   ferramenta que "descobre" um link fora do escopo (crawler, spider) é barrada no porteiro, não na boa vontade da
   ferramenta.
4. **Registro e evidência → disco.** Tudo passa pela redação antes de ser gravado; o banco e as evidências ficam
   na pasta de dados do computador (`sentinelscope/locais.py`), fora do projeto e do git.

## Decisões desta etapa

- **Só biblioteca padrão do Python 3.12** (o que já está instalado): `http.server`, `sqlite3`, `unittest`, `hashlib`,
  `secrets`, `ipaddress`. Nenhuma instalação.
- **Fila em processo** (uma thread por execução, com o controle de pausa e parada). A fila definitiva (e se ela vai
  precisar de um serviço próprio) fica para quando houver workers em container; é decisão do adm, porque pede
  instalação.
- **Resolução de DNS só local nesta etapa:** o resolvedor padrão aceita IP literal e `localhost` e recusa o resto.
  Isso garante, no código, que nada sai da máquina durante o desenvolvimento.
- **Porteiro de escopo** é o próximo componente de segurança antes de qualquer ferramenta externa: sem ele, nenhuma
  ferramenta de crawling ou varredura é ligada.
