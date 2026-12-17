# 2. Modelo de dados principal

Entregável 2 da especificação. Banco: SQLite (biblioteca padrão), arquivo na pasta de dados do computador
(`sentinelscope/locais.py`; fora do projeto e do git). Horários sempre
em UTC, texto ISO 8601 (`2026-12-15T14:00:00Z`). As tabelas marcadas **[E1]** existem nesta etapa
(`sentinelscope/banco.py`); as outras são o desenho para as próximas.

## Relações

```
usuarios 1──n papeis_usuario
usuarios 1──n projetos (confirmado_por)
projetos 1──n escopo_itens
projetos 1──n ativos 1──n endpoints                         [planejado]
projetos 1──n execucoes 1──n aprovacoes
execucoes 1──n achados 1──n evidencias
achados 1──n remediacoes, 1──n revalidacoes                  [planejado]
projetos 1──n relatorios                                     [planejado]
auditoria: sequência única, cada linha aponta para o hash da anterior
```

## Tabelas

### usuarios [E1]
| Coluna | Tipo | Regra |
|---|---|---|
| id | inteiro, chave | |
| nome | texto, único | identificador de login, sem e-mail |
| token_hash | texto | SHA-256 do token; o token em si só aparece uma vez, na criação |
| ativo | inteiro (0/1) | usuário desligado não autentica |
| criado_em | texto (UTC) | |

### papeis_usuario [E1]
| Coluna | Tipo | Regra |
|---|---|---|
| usuario_id | inteiro → usuarios | |
| papel | texto | `admin`, `aprovador`, `operador`, `leitor` |
| | | chave: (usuario_id, papel) |

O que cada papel pode fazer está em `docs/05_seguranca_ameacas_testes.md` (seção "Papéis").

### guia_visto [E1]
| Coluna | Tipo | Regra |
|---|---|---|
| usuario_id | inteiro → usuarios, chave | |
| visto_em | texto (UTC) | quando o usuário concluiu ou pulou o guia de primeiro acesso |

Só preferência da interface: não dá nem tira permissão. Banco antigo ganha a tabela ao abrir (vazia: o guia aparece
uma vez para cada usuário).

### segundo_fator [E1]
| Coluna | Tipo | Regra |
|---|---|---|
| usuario_id | inteiro → usuarios, chave | |
| semente | texto | a semente do aplicativo, cifrada pelo cofre (DPAPI no Windows) e amarrada ao usuário; vazio = desligado |
| pendente | texto | cadastro começado e ainda sem o código certo (mesma cifra) |
| ultimo_passo | inteiro | o passo de 30 s aceito por último: o mesmo código, ou um anterior, não vale de novo |
| erros, bloqueado_ate | inteiro, texto (UTC) | 5 códigos errados seguidos travam por 15 minutos; o acerto zera |
| ativo_em | texto (UTC) | |

### codigos_recuperacao [E1]
| Coluna | Tipo | Regra |
|---|---|---|
| codigo_hmac | texto, chave | HMAC-SHA256 de `id:código` com a chave `segredos_app.recuperacao`; o código em claro nunca é gravado |
| usuario_id | inteiro → usuarios | 10 por usuário; ativar, trocar de celular ou gerar novos troca todos |
| usado_em | texto (UTC) | uso único: `UPDATE … WHERE usado_em IS NULL` |

### sessoes [E1]
| Coluna | Tipo | Regra |
|---|---|---|
| token_hash | texto, chave | SHA-256 do token de sessão (`s1.` + 256 bits) |
| usuario_id | inteiro → usuarios | usuário desativado: as sessões caem |
| criada_em, expira_em, ultimo_uso | texto (UTC) | vence em 8 horas; cai com 30 minutos sem uso |

### segredos_app [E1]
| Coluna | Tipo | Regra |
|---|---|---|
| nome | texto, chave | hoje só `recuperacao` (a chave dos HMAC dos códigos) |
| valor | texto | guardado pelo cofre |

### projetos [E1]
| Coluna | Tipo | Regra |
|---|---|---|
| id | inteiro, chave | |
| nome | texto, único | |
| responsavel | texto | quem responde pela avaliação (nome ou função, sem dado pessoal desnecessário) |
| objetivo | texto | |
| autorizacao_ref | texto | referência ao documento de autorização (número, data, quem assinou); o documento não é guardado aqui |
| inicio, fim | texto (UTC) | período permitido; `inicio < fim`; duração máxima de 366 dias |
| frase_confirmacao | texto | a frase de confirmação digitada, igual à exigida |
| confirmado_por | inteiro → usuarios | |
| confirmado_em | texto (UTC) | |
| estado | texto | `ativo`, `encerrado` |

### escopo_itens [E1]
| Coluna | Tipo | Regra |
|---|---|---|
| id | inteiro, chave | |
| projeto_id | inteiro → projetos | |
| efeito | texto | `incluir` ou `excluir` (exclusão sempre vence) |
| tipo | texto | `dominio`, `curinga`, `ip`, `rede`, `url`, `porta`, `pasta` |
| valor | texto | forma **normalizada** (minúsculas, IDNA/punycode, IP canônico, URL sem `..`; pasta: caminho absoluto resolvido, sem atalho) |
| observacao | texto | |
| criado_por, criado_em | | |
| | | único: (projeto_id, efeito, tipo, valor) |

O **hash do escopo** (SHA-256 do JSON canônico dos itens ordenados) vai em cada execução e em cada evento de
auditoria: dá para provar com qual escopo cada execução rodou.

O tipo `pasta` (análise de código com Gitleaks e Trivy) entrou depois. Um banco antigo é migrado ao abrir: a
tabela é refeita com a regra nova e as linhas são copiadas, com a conferência das chaves estrangeiras no fim.

### ativos [planejado]
id, projeto_id, tipo, valor normalizado, origem (ferramenta e execução que achou), estado (`proposto`, `aprovado`,
`rejeitado`), decidido_por, decidido_em, justificativa. Nada descoberto vira alvo sem passar por `aprovado` **e**
pelo validador de escopo.

### endpoints [planejado]
id, ativo_id, url normalizada, método, tecnologia observada, visto_em.

### execucoes [E1]
| Coluna | Tipo | Regra |
|---|---|---|
| id | inteiro, chave | |
| projeto_id | inteiro → projetos | |
| ferramenta | texto | nesta etapa só `checagem-passiva` |
| modo | texto | `passivo` ou `ativo` (ativo recusado nesta etapa) |
| alvos_json | texto | lista de URLs pedidas |
| limites_json | texto | taxa, concorrência, duração, requisições (dentro do teto do código) |
| escopo_hash | texto | |
| solicitada_por, solicitada_em | | |
| frase_confirmacao | texto | confirmação explícita do operador |
| estado | texto | `aguardando_aprovacao`, `aprovada`, `recusada`, `executando`, `pausada`, `parada`, `concluida`, `erro`, `interrompida` |
| iniciada_em, terminada_em | texto (UTC) | |
| resumo_json | texto | contagem de requisições, bloqueios e achados (redigido); durante a execução, também os alvos já feitos (`alvos_feitos`), gravados alvo a alvo |

`interrompida`: o app foi desligado pelo botão no meio da execução, ou fechou de outro jeito (na abertura seguinte,
`executando`/`pausada` sem processo vira `interrompida`). Dela só se sai por **continuar** (volta a `executando`, só
com os alvos que faltam e a mesma aprovação) ou **não continuar** (vira `parada`). Banco criado antes deste estado é
migrado na abertura: a tabela é refeita com o novo CHECK numa transação, conferindo a contagem de linhas e as chaves
estrangeiras.

### aprovacoes [E1]
| Coluna | Tipo | Regra |
|---|---|---|
| id | inteiro, chave | |
| execucao_id | inteiro → execucoes | |
| aprovador_id | inteiro → usuarios | precisa do papel `aprovador` |
| decisao | texto | `aprovada` ou `recusada` |
| justificativa | texto, obrigatório | |
| decidido_em | texto (UTC) | |

### achados [E1]
| Coluna | Tipo | Regra |
|---|---|---|
| id | inteiro, chave | |
| projeto_id, execucao_id | inteiros | |
| regra_id | texto | ex.: `cabecalho-csp-ausente` |
| titulo, descricao, impacto, recomendacao, limitacoes | texto | limitações e chance de falso positivo sempre escritas |
| severidade | texto | `critica`, `alta`, `media`, `baixa`, `informativa` (a interface sempre mostra o rótulo) |
| confianca | texto | `alta`, `media`, `baixa` |
| ativo | texto | `host:porta` |
| local | texto | URL redigida |
| chave_dedup | texto | SHA-256 de (regra_id, ativo, local quando a regra é por URL) |
| status | texto | `aberto`, `aceito`, `corrigido`, `falso_positivo` |
| status_justificativa | texto | obrigatória para mudar de `aberto` |
| primeira_vez, ultima_vez | texto (UTC) | |
| | | único: (projeto_id, chave_dedup) — a repetição atualiza `ultima_vez` |

### evidencias [E1]
| Coluna | Tipo | Regra |
|---|---|---|
| id | inteiro, chave | |
| achado_id | inteiro → achados | |
| tipo | texto | `resposta_http` |
| conteudo_redigido | texto | linha de status, cabeçalhos relevantes e trecho do corpo, **depois** da redação; no máximo 4 KiB |
| sha256 | texto | do conteúdo redigido |
| criada_em | texto (UTC) | |
| reter_ate | texto (UTC) | retenção padrão de 90 dias (configurável; limpeza automática planejada) |

Nesta etapa a evidência é pequena e fica no próprio banco. Evidência grande (planejado) vai para arquivo em
`<pasta de dados>/evidencias/<sha256>`, com a mesma redação antes.

### remediacoes, revalidacoes, relatorios [planejado]
- `remediacoes`: id, achado_id, responsável, prazo, estado (`a_fazer`, `em_andamento`, `feito`), notas.
- `revalidacoes`: id, achado_id, execucao_id, resultado (`resolvido`, `persiste`, `inconclusivo`).
- `relatorios`: id, projeto_id, formato (`html`, `json`, `csv`), sha256, gerado_por, gerado_em.

### auditoria [E1]
| Coluna | Tipo | Regra |
|---|---|---|
| seq | inteiro, chave crescente | |
| horario | texto (UTC) | |
| usuario | texto | nome do usuário (ou `sistema`) |
| projeto_id | inteiro ou nulo | |
| acao | texto | ex.: `projeto.criar`, `escopo.incluir`, `execucao.aprovar`, `requisicao.bloqueada` |
| ferramenta | texto ou nulo | |
| escopo_hash | texto ou nulo | |
| configuracao_json | texto | configuração usada, **redigida** |
| resultado | texto | `ok`, `negado`, `bloqueado`, `erro` |
| detalhes_json | texto | **redigido** |
| hash_anterior | texto | hash da linha anterior (a primeira usa 64 zeros) |
| hash | texto, único | SHA-256 de `hash_anterior` + JSON canônico da linha |

Gatilhos do SQLite recusam `UPDATE` e `DELETE` nessa tabela. A função de verificação refaz a cadeia e aponta a
primeira linha alterada. Limite conhecido: quem tem o arquivo do banco pode apagar os gatilhos e reescrever a cadeia
inteira; a defesa contra isso (guardar o último hash fora do banco, de tempos em tempos) está no plano de segurança.
