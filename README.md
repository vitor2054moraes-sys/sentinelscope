# SentinelScope

[![CI](https://github.com/vitor2054moraes-sys/sentinelscope/actions/workflows/ci.yml/badge.svg)](https://github.com/vitor2054moraes-sys/sentinelscope/actions/workflows/ci.yml)
![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![Sem dependências](https://img.shields.io/badge/depend%C3%AAncias-s%C3%B3%20biblioteca%20padr%C3%A3o-2E7D32)
![Licença MIT](https://img.shields.io/badge/licen%C3%A7a-MIT-blue)

Plataforma **self-hosted** para avaliação de segurança de aplicações web **autorizada**, com foco defensivo.
Ela organiza o fluxo de um pentest autorizado: projeto com autorização registrada, escopo validado, execução
controlada, achados com evidência redigida, remediação e trilha de auditoria.

**Hoje ela só faz análise passiva, e só contra um laboratório que roda no próprio computador.** Ela olha cabeçalhos, cookies e respostas, e não ataca nada. Nenhum site de
verdade foi avaliado com ela. À parte, analisa o código de uma pasta local (Gitleaks, Trivy e Semgrep), sem usar a rede.

> **Uso permitido: só em sistemas que você tem autorização por escrito para avaliar.** O SentinelScope não tem e
> não terá exploração automática, payload destrutivo, brute force, evasão de controles, persistência, roubo de
> credencial ou exfiltração de dados.

## Situação: etapa 1 (modo passivo)

| Parte | Estado |
|---|---|
| Projetos com autorização (responsável, objetivo, período, confirmação explícita) | pronto |
| Escopo: allowlist de domínios, IPs, redes, URLs e portas, com exclusões | pronto |
| Papéis (admin, aprovador, operador, leitor) e aprovação antes de qualquer execução | pronto |
| Limites de taxa, concorrência, duração e requisições, com pausa e parada imediatas | pronto |
| Trilha de auditoria só de acréscimo, encadeada por hash | pronto |
| Redação de segredos em registros e evidências | pronto |
| Checagem passiva própria (cabeçalhos, cookies, banner de versão, página de erro verbosa) | pronto, só contra o laboratório local |
| Análise de código numa pasta local com Gitleaks, Trivy e Semgrep (sem rede) | pronto, se estiverem instalados (ver abaixo) |
| Relatório para o cliente em HTML (vira PDF pelo Imprimir), com o que fazer primeiro e o que mudou | pronto |
| App local: API, interface no navegador, primeiro acesso e usuários | pronto |
| OWASP ZAP em spider + scanner passivo, só contra o laboratório (saída pelo porteiro de escopo) | pronto, se estiver instalado (ver abaixo) |
| Scanner ativo do ZAP e as outras ferramentas externas (MobSF, Nuclei, Subfinder, httpx, Katana, ffuf, testssl.sh, Naabu/Nmap) | **desligados**: só desenhados |
| Testes ativos | **desligados** |

Nesta etapa o cliente HTTP só conecta em loopback (127.0.0.1/::1) e o resolvedor de nomes não faz DNS externo,
mesmo que o escopo permita outro alvo: nada sai da máquina.

## Requisitos

Só o Python 3.12 (biblioteca padrão). Nenhuma dependência para instalar, nenhum recurso carregado da internet.

## Como usar (tudo local)

```
python -m sentinelscope app                           # o app: API, interface e laboratório; abre a janela
python -m sentinelscope demo                          # fluxo inteiro contra o laboratório local, banco em memória
python -m unittest discover -s tests -v               # testes (sem rede externa)
python -m laboratorio.servidor_lab                    # laboratório mal configurado em http://127.0.0.1:8771/
python -m sentinelscope usuario ana --papel admin --papel aprovador   # mostra o token UMA vez
python -m sentinelscope usuario bruno --papel operador
python -m sentinelscope api                           # só API e interface em http://127.0.0.1:8770/
python -m sentinelscope auditoria                     # confere a cadeia de hash da trilha
```

O `app` sobe a API e a interface em http://127.0.0.1:8770/, o laboratório em http://127.0.0.1:8771/ e abre o
navegador (no Windows, o Edge em modo app). Rodar de novo com o app no ar só abre a janela, e só se quem responde na
porta provar que é este app: o app grava um segredo em `instancia.chave`, na pasta de dados (só do dono, apagado ao
sair), e responde ao desafio do atalho com um HMAC dele. Outro programa na porta, mesmo dizendo "SentinelScope", não
recebe a janela (nem o token): aparece um aviso. Um só app por pasta de dados (trava em `instancia.lock`): abrir
outro, mesmo noutra porta, também só avisa. Opções: `--sem-laboratorio`, `--sem-navegador`, `--porta`,
`--porta-laboratorio`.

**Guia de primeiro acesso.** No primeiro acesso de cada usuário, um guia curto passa pelas telas e destaca cada
botão: para que serve e o que acontece ao usar. Dá para pular, e o botão "Guia rápido", no topo, abre de novo. O
servidor guarda só que o usuário já viu (tabela `guia_visto`); nada fica no disco do navegador.

**Desligar e execuções interrompidas.** Fechar a janela não desliga o app. O botão "Desligar o app" (admin, aprovador
ou operador) avisa antes quais execuções vão ser interrompidas; o que já terminou fica gravado, alvo a alvo. Se o app
fechar de outro jeito (queda, desligar o computador), a execução que ficou "executando" vira "interrompida" na próxima
abertura. Ao entrar, a interface pergunta se deseja continuar: **Continuar** roda só os alvos que faltam, com a mesma
aprovação, e confere de novo aprovação, escopo e período (escopo mudado = peça execução nova); as requisições já
feitas contam para os tetos aprovados, e a duração máxima conta de novo. **Não continuar** deixa a execução como
parada.

Os dados ficam fora da pasta do projeto e do git: no Windows, `%LOCALAPPDATA%\SentinelScope`; em outro sistema,
`$XDG_DATA_HOME/sentinelscope` (ou `~/.local/share/sentinelscope`). `SENTINELSCOPE_PASTA_DADOS` ou `--banco` trocam
o lugar.

**Primeiro acesso.** Com o banco sem usuário, o app grava um código em `primeiro-acesso.txt`, na pasta de dados. Na
tela de entrada, o código cria o primeiro usuário (admin, aprovador e operador) e mostra o token uma vez; o arquivo
some. Cinco códigos errados matam o código (só abrindo o app de novo). Os outros usuários o admin cria em
Configurações, ou pela linha de comando (`usuario`).

**Na interface**, o token fica só na janela (`sessionStorage`) e vai no cabeçalho; ao fechar, é preciso colá-lo de
novo. A página não carrega nada de fora e só fala com `/api/` da mesma origem.

**Segundo fator.** Cada usuário pode ligar o código do celular (aplicativo autenticador, TOTP) em Configurações; para
o papel **admin** ele é obrigatório: sem ele, a API só deixa cadastrar. Com o segundo fator ligado, o token sozinho não
entra mais: token + código abrem uma **sessão** de até 8 horas, que cai com 30 minutos parada, e é ela que a janela
guarda. Ao ativar, o app mostra **10 códigos de recuperação** uma vez (cada um vale uma entrada; no banco só o HMAC).
Cinco códigos errados seguidos travam o segundo fator do usuário por 15 minutos. Perdeu o celular e os códigos? Outro
admin zera em Configurações; sem admin com acesso, no computador do app:
`python -m sentinelscope zerar-segundo-fator <nome>`. No Windows, a semente fica cifrada pelo DPAPI; noutro sistema,
em claro na pasta de dados (o núcleo só usa a biblioteca padrão).

A API pede o token (ou o token de sessão) no cabeçalho `Authorization: Bearer <token>` e só aceita `Host` 127.0.0.1
ou localhost. Com o segundo fator: `POST /api/sessao` (`{"codigo": …}`, com o token do usuário) devolve o token de
sessão; `POST /api/sair` o encerra.
Rotas principais: `POST /api/projetos` (com a frase de confirmação), `POST /api/projetos/<id>/escopo`,
`POST /api/projetos/<id>/verificar`, `POST /api/projetos/<id>/execucoes`, `POST /api/execucoes/<id>/decisao`,
`POST /api/execucoes/<id>/iniciar|pausar|retomar|parar`, `POST /api/execucoes/<id>/continuar|encerrar`,
`GET /api/execucoes/pendentes`, `POST /api/desligar`, `GET /api/projetos/<id>/execucoes`,
`GET /api/projetos/<id>/achados`, `GET /api/auditoria/verificar`, `GET|POST /api/usuarios` (admin) e
`POST /api/primeiro-acesso` (só com banco sem usuário e o código).

## O relatório para o cliente

Em **Relatórios**, "Gerar relatório para o cliente" baixa um arquivo HTML só, sem script e sem nada de fora. Abra no navegador e use Imprimir para
salvar em PDF. A primeira página é para quem decide: quantos pontos estão em aberto, o que mudou e as cinco primeiras correções. O resto é para quem
corrige: cada ponto com onde, por que importa, como corrigir e a evidência já sem segredos.

- **Sem nota e sem selo.** O relatório diz o que a avaliação não cobre, na primeira página.
- **O que sumiu não vira "corrigido" sozinho.** Só com a mesma ferramenta e os mesmos alvos o relatório diz que um ponto não apareceu mais, e pede a
  confirmação de uma pessoa.
- **O corrigido que volta reabre sozinho,** com a decisão antiga no motivo.
- **O SHA-256 do arquivo fica na trilha de auditoria:** dá para provar qual versão foi entregue.

Rota: `POST /api/projetos/<id>/relatorio` (admin, aprovador ou operador).

## Como o escopo é validado

- A URL é lida **uma vez**, por um analisador estrito, e o mesmo objeto normalizado é o que se usa para conectar.
- Toda dimensão precisa passar: host (domínio exato ou curinga `*.dominio`; IP ou rede), IPs resolvidos (todos
  dentro da allowlist), porta efetiva e, se houver, prefixo de URL. A exclusão vence sempre.
- A decisão **fixa o IP**: o cliente conecta nele e não resolve o nome de novo (defesa contra DNS rebinding).
- É recusado, mesmo que pudesse cair dentro do escopo: `usuario@host`, barra invertida, `%` no host, IPv4 em
  decimal/octal/hexadecimal/abreviado, IPv4 compatível em IPv6, zona IPv6, segmentos `.`/`..`, ponto ou barra
  codificados no caminho.
- Itens largos demais não entram: curinga sobre sufixo público (`*.com`, `*.com.br`), IPv4 público maior que /24,
  rede privada maior que /16, faixa com mais de 100 portas, e faixas sempre proibidas (link-local, que inclui os
  metadados de nuvem, multicast, reservada).
- Redirecionamento não é seguido sozinho: o destino é conferido no escopo e anotado; fora do escopo, nenhuma conexão.

Os casos estão em `tests/test_escopo.py` e `tests/test_passivo_lab.py`.

## Análise de código (Gitleaks, Trivy e Semgrep)

Três ferramentas de terceiros rodam numa **pasta local**, sem tocar rede nenhuma:

- **Gitleaks 8.30.1:** segredos esquecidos no código.
- **Trivy 0.76.1:** dependências com vulnerabilidade conhecida, configuração insegura (Dockerfile, IaC) e
  segredos.
- **Semgrep 1.182.1:** falhas comuns no código (Python, JavaScript e OWASP Top 10), com regras locais.

Como usar:

1. Em **Alvos e escopo**, inclua a pasta com o tipo *Pasta local (análise de código)*.
2. Em **Varreduras**, ponha o caminho da pasta como alvo e escolha Gitleaks, Trivy ou Semgrep no passo 2.
3. O pedido segue o mesmo fluxo da checagem passiva: aprovação, limites e auditoria.

O app não baixa nem instala nada. As ferramentas precisam estar em `~/.ferramentas-seguranca` (ou na pasta da
variável `SENTINELSCOPE_PASTA_FERRAMENTAS`), e o executável só roda se o sha256 for o fixado em
`sentinelscope/codigo.py`. O Semgrep é um pacote do Python: o app procura o ambiente em `~/.venvs/semgrep` (ou na
variável `SENTINELSCOPE_SEMGREP`) e confere um sha256 do pacote inteiro. As regras do Semgrep ficam em
`~/.ferramentas-seguranca/semgrep-regras-2026-12-16/` (`python.yml`, `javascript.yml`, `owasp-top-ten.yml`), cada uma
com o sha256 fixado; elas não vêm neste repositório por causa da licença das regras. Sem isso, aparecem desligadas
em **Integrações**, com o motivo.

Defesas:

- **Pasta:** só do escopo. Pasta de rede, raiz de disco, pasta pessoal inteira e pasta do sistema são recusadas.
- **Rede:** o Trivy usa a base local, sem atualizar, sem telemetria, e com um proxy morto em 127.0.0.1. O Semgrep
  roda sem métricas, sem consultar versão e só com as regras locais, com o mesmo proxy morto.
- **Segredo:** o valor sai mascarado.
- **Configuração da pasta:** arquivos de configuração da própria pasta não mudam a regra e geram um aviso
  (`.semgrepignore` e o comentário `nosemgrep` também não escondem achado).

Detalhes nas ameaças A22 a A26 de [docs/05](docs/05_seguranca_ameacas_testes.md).

## ZAP: spider e scanner passivo, só contra o laboratório

O **OWASP ZAP 2.17.1** (com o Java Temurin 21.0.13.1) roda pelo app só em dois modos: o *spider* (segue os links das
páginas) e o *scanner passivo* (só lê as respostas). O scanner ativo, que envia entradas de ataque, segue desligado.
Nesta etapa o alvo só pode ser o laboratório: `http://` em 127.0.0.1 ou ::1.

Como usar:

1. Em **Alvos e escopo**, inclua o IP 127.0.0.1 e a porta do laboratório (o botão "Laboratório" do passo 1 preenche
   as URLs).
2. Em **Varreduras**, escolha ZAP no passo 2. Cada página pedida conta nos limites (taxa, total, por alvo, duração).
3. Aprovação, limites e auditoria são os mesmos da checagem passiva. Uma rodada leva cerca de 30 a 60 s (o Java e os
   add-ons do ZAP sobem a cada alvo).

Como fica contido:

- **Porteiro de escopo:** o ZAP não fala com a rede. A saída dele é um proxy do app em 127.0.0.1, com usuário e senha
  sorteados a cada rodada. Cada pedido passa pelo escopo, pelos limites e pelo mesmo cliente fixado da checagem
  passiva. Só sai GET: CONNECT (túnel), POST e os outros métodos são recusados e anotados na auditoria.
- **Plano gerado pelo app:** o Automation Framework do ZAP recebe um plano com uma lista fechada de jobs
  (`passiveScan-config`, `spider`, `passiveScan-wait`, `report`). O spider não envia formulário nem lê robots.txt ou
  sitemap.
- **Vigia de rede:** a cada segundo o app confere as portas dos processos do ZAP (netstat do Windows). Porta aberta
  fora do loopback, conexão para fora de 127.0.0.1/::1 ou conexão direta a outra porta local (pulando o porteiro)
  mata o processo na hora, e a execução termina em erro.
- **Instalação fixa:** o app confere o sha256 de cada arquivo das duas instalações (cerca de 3 s) antes de rodar.
  Todos esses arquivos ficam abertos sem escrita durante a rodada. O ZAP roda com `-cmd -silent` (sem checar
  atualização, sem notícias, sem telemetria), API desligada, OAST só em 127.0.0.1, pasta de trabalho temporária e
  ambiente mínimo.

As instalações ficam em `~/.ferramentas-seguranca/zap-2.17.1/` e `~/.ferramentas-seguranca/temurin-jre-21.0.13.1/`.
Sem elas, ou fora do Windows, o ZAP aparece desligado em **Integrações**, com o motivo. Detalhes nas ameaças A27 a
A31 de [docs/05](docs/05_seguranca_ameacas_testes.md).

## Estrutura

```
sentinelscope/   núcleo (escopo, projetos, papéis, limites, redação, auditoria, checagem passiva, análise de código, ZAP, API, linha de comando)
laboratorio/     app intencionalmente mal configurado, só para o loopback (ver laboratorio/README.md)
interface/       interface no navegador (HTML, CSS e JS sem dependência), servida pela API
tests/           testes com unittest (DNS simulado; servidores só em 127.0.0.1)
docs/            arquitetura, modelo de dados, matriz de ferramentas, plano de implantação, plano de segurança
```

## Documentação

1. [Arquitetura e fluxo de dados](docs/01_arquitetura.md)
2. [Modelo de dados](docs/02_modelo_de_dados.md)
3. [Matriz ferramenta × finalidade × risco × controles](docs/03_matriz_ferramentas.md)
4. [Plano de implantação com Docker Compose](docs/04_implantacao_docker_compose.md) (só plano)
5. [Plano de segurança, ameaças e testes](docs/05_seguranca_ameacas_testes.md), incluindo o portão para ligar
   testes ativos

## Limites conhecidos

- Parar impede qualquer requisição nova na hora; uma requisição já em andamento termina pelo tempo-limite.
- A cadeia de hash detecta edição, mas quem tem o arquivo do banco pode reescrevê-la inteira (âncora externa
  planejada).
- A lista de sufixos públicos embutida é pequena e incompleta.
- HTTPS está implementado no cliente, mas só HTTP foi testado de ponta a ponta.
- A base de vulnerabilidades do Trivy é a local e não se atualiza (atualizar é rede externa).

## Sobre os documentos

Os documentos em `docs/` citam "a especificação" (o pedido original, que não está publicado) e "o adm" (quem administra o projeto e decide o que liga: Docker, ferramentas externas, testes ativos).

## Sobre o projeto

Projeto pessoal, construído com apoio de IA (Claude Code) como par de programação: por isso os commits o trazem como coautor.

## Licença

MIT ([LICENSE](LICENSE)). A licença cobre o código; ela não autoriza testar sistema de terceiros. Use só contra alvos que você tem autorização por escrito para avaliar.
